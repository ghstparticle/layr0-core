use std::collections::HashMap;
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};

use crate::auth::oversight::OversightAction;
use crate::error::{ProofNetError, Result};
use crate::protocol::wire::{TypeSixHeader, WireEncode, TYPE_SIX_HEADER_SIZE};
use crate::routing::allowed_ips::PeerId;
use crate::types::{Counter, ReceiverIndex, SignalByte};

/// How long an unfinished message waits for its next new fragment before it is dropped.
///
/// A relay carries one fragment per HTTP request, so a message arrives over many seconds, and a
/// single fragment can be held up by a client timeout or a poll backoff. One minute covers either.
/// Only a fragment that adds data restarts this wait. A duplicate does not.
pub const FRAGMENT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// How long an unfinished message may be held in total, however steadily its fragments arrive.
///
/// This stops a peer that trickles fragments from holding memory forever. Memory in the meantime
/// is bounded by [`DEFAULT_MAX_IN_PROGRESS`] and [`DEFAULT_MAX_RETAINED_BYTES`]. A sender that
/// needs longer than this for one message cannot deliver it.
pub const MAX_ASSEMBLY_LIFETIME: Duration = Duration::from_secs(5 * 60);

const _: () = assert!(FRAGMENT_IDLE_TIMEOUT.as_secs() < MAX_ASSEMBLY_LIFETIME.as_secs());

/// Default cap on concurrent in-progress fragment assemblies.
///
/// Calibrated against observed 147 msg/min flooding in adversarial testing;
/// 256 allows legitimate burst traffic while bounding memory to
/// 256 * MAX_FRAGMENTS * MTU ≈ 375 MiB worst-case.
pub const DEFAULT_MAX_IN_PROGRESS: usize = 256;

/// Maximum number of fragments per message (prevents memory exhaustion).
/// Shared by the assembler (inbound) and `SessionManager` outbound
/// fragmentation so both sides agree on the same bound.
pub const MAX_FRAGMENTS: u16 = 1024;

/// Default cap on total bytes retained across ALL in-progress assemblies
/// (round-2 review I4). The in-progress *count* cap alone left worst-case
/// memory at ~375 MiB; a hostile peer set could actually allocate it. 64 MiB
/// bounds the assembler while comfortably covering legitimate bursts —
/// `4 × MAX_MESSAGE_BYTES`, so four maximum-size messages can be in flight
/// concurrently before the global budget pushes back.
pub const DEFAULT_MAX_RETAINED_BYTES: usize = 64 * 1024 * 1024;

/// Canonical per-message plaintext cap, enforced symmetrically on BOTH sides
/// (GHST-1166 B3): the sender (`SessionManager::prepare_outbound_fragmented`
/// and [`fragment_message`]) rejects larger payloads with `MessageTooLarge`
/// before fragmenting, and [`FragmentAssembler::insert`] discards any assembly
/// whose accumulated bytes would exceed it. This closes the previous
/// asymmetry where the relay send path admitted up to
/// `MAX_FRAGMENTS (1024) × ~256 KiB ≈ 256 MiB` while the receiver's 64 MiB
/// global retained-bytes ceiling ([`DEFAULT_MAX_RETAINED_BYTES`]) made such a
/// message undeliverable — a "successful" send that could never arrive.
///
/// Arithmetic: 16 MiB = `DEFAULT_MAX_RETAINED_BYTES / 4`, so several
/// (four) concurrent max-size assemblies fit under the global ceiling. The
/// end-to-end maximum message size is therefore
/// `min(MAX_MESSAGE_BYTES, MAX_FRAGMENTS × per-fragment payload)` — for the
/// relay budgets (45 KiB and 256 KiB packets) `MAX_MESSAGE_BYTES` is the binding limit;
/// for the 1400-byte UDP budget the `MAX_FRAGMENTS` bound (~1.3 MiB) still
/// binds first.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

// Keep the documented arithmetic true by construction.
const _: () = assert!(4 * MAX_MESSAGE_BYTES <= DEFAULT_MAX_RETAINED_BYTES);

/// Key for identifying an in-progress message reassembly.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct FragmentKey {
    peer_id: PeerId,
    msg_id: u64,
}

/// Generation stamps that pin an assembly to one crypto session and one
/// oversight-policy epoch (GHST-1176 B2).
///
/// `session` changes whenever the peer's crypto session object is replaced
/// or removed; `policy` changes on every oversight-mode update. The caller
/// captures both from the SAME session entry it decrypted a fragment with,
/// and re-loads the entry's current values while holding the assembler lock,
/// so a decrypt result that was paused across a session/policy transition
/// can never be inserted after the transition's flush.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AssemblyGeneration {
    /// Crypto-session generation of the entry the fragment decrypted under.
    pub session: u64,
    /// Oversight-policy generation of the entry the fragment decrypted under.
    pub policy: u64,
}

/// Tracks fragment state for a single message being reassembled.
struct InProgressMessage {
    /// Generation stamps captured when the FIRST fragment was inserted; every
    /// later fragment — and the final delivery — must match (GHST-1176 B2).
    generation: AssemblyGeneration,
    fragments: Vec<Option<Vec<u8>>>,
    total: u16,
    received_count: u16,
    created_at: Instant,
    /// When the last fragment that added data arrived.
    last_fragment_at: Instant,
    /// Sum of stored fragment payload lengths, mirrored into the assembler's
    /// global `retained_bytes` on insert/removal.
    bytes: usize,
    /// Oversight action in effect when the FIRST fragment arrived (GHST-1166
    /// B2). The whole assembly is bound to this action: a fragment arriving
    /// under a different action discards the assembly (fail closed), and a
    /// completed message is delivered under this action — never the action of
    /// a later fragment observed after a policy switch.
    action: OversightAction,
}

impl InProgressMessage {
    fn is_expired(&self, now: Instant, idle_timeout: Duration, max_lifetime: Duration) -> bool {
        now.saturating_duration_since(self.last_fragment_at) >= idle_timeout
            || now.saturating_duration_since(self.created_at) >= max_lifetime
    }
}

/// Reassembles fragmented Type 0x06 application messages from multiple packets.
///
/// Each message is identified by (PeerId, msg_id). Fragments arrive as individual
/// Type 0x06 packets and are buffered until all fragments are present, at which
/// point the complete message bytes are returned. An unfinished message is dropped when no new
/// fragment arrives for the idle timeout, or when it reaches the maximum lifetime.
pub struct FragmentAssembler {
    in_progress: HashMap<FragmentKey, InProgressMessage>,
    idle_timeout: Duration,
    max_lifetime: Duration,
    max_in_progress: usize,
    max_retained_bytes: usize,
    max_message_bytes: usize,
    retained_bytes: usize,
}

impl FragmentAssembler {
    /// Create a new assembler with the given in-progress cap.
    ///
    /// # Panics
    /// Panics if `max_in_progress` is zero.
    pub fn new(max_in_progress: usize) -> Self {
        Self::with_timeout(FRAGMENT_IDLE_TIMEOUT, max_in_progress)
    }

    /// Create a new assembler with a custom idle timeout and in-progress cap. The maximum
    /// lifetime is [`MAX_ASSEMBLY_LIFETIME`], or the idle timeout when that is longer.
    ///
    /// # Panics
    /// Panics if `max_in_progress` is zero.
    pub fn with_timeout(timeout: Duration, max_in_progress: usize) -> Self {
        assert!(max_in_progress > 0, "max_in_progress must be > 0");
        Self {
            in_progress: HashMap::new(),
            idle_timeout: timeout,
            max_lifetime: timeout.max(MAX_ASSEMBLY_LIFETIME),
            max_in_progress,
            max_retained_bytes: DEFAULT_MAX_RETAINED_BYTES,
            max_message_bytes: MAX_MESSAGE_BYTES,
            retained_bytes: 0,
        }
    }

    /// Override the retained-bytes budget (mainly for tests and constrained
    /// deployments).
    ///
    /// # Panics
    /// Panics if `max_retained_bytes` is zero.
    pub fn set_max_retained_bytes(&mut self, max_retained_bytes: usize) {
        assert!(max_retained_bytes > 0, "max_retained_bytes must be > 0");
        self.max_retained_bytes = max_retained_bytes;
    }

    /// Override the per-message plaintext cap (mainly for tests — mirrors
    /// [`Self::set_max_retained_bytes`]). Defaults to [`MAX_MESSAGE_BYTES`].
    ///
    /// # Panics
    /// Panics if `max_message_bytes` is zero.
    pub fn set_max_message_bytes(&mut self, max_message_bytes: usize) {
        assert!(max_message_bytes > 0, "max_message_bytes must be > 0");
        self.max_message_bytes = max_message_bytes;
    }

    /// Total bytes currently buffered across all in-progress assemblies.
    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    /// Insert a fragment and return the complete reassembled message (with the
    /// oversight action bound at assembly creation) once all fragments have
    /// been received. Returns `None` if more fragments are still expected.
    ///
    /// `action` is the oversight action in effect for THIS fragment. The first
    /// fragment's action is stored on the assembly; any later fragment whose
    /// action differs discards the whole assembly and errors (fail closed).
    /// The action returned on completion is the stored (creation-time) one.
    #[cfg(test)]
    pub(crate) fn insert(
        &mut self,
        peer_id: PeerId,
        msg_id: u64,
        fragment_index: u16,
        total: u16,
        action: OversightAction,
        data: Vec<u8>,
    ) -> Result<Option<(Vec<u8>, OversightAction)>> {
        let gen = AssemblyGeneration::default();
        self.insert_with_generation(
            peer_id,
            msg_id,
            fragment_index,
            total,
            action,
            data,
            gen,
            gen,
        )
    }

    /// [`Self::insert`] with generation-stamp validation (GHST-1176 B2).
    ///
    /// `generation` is the stamp captured alongside the decrypt that produced
    /// `data`; `current` is the SAME entry's stamp re-loaded by the caller
    /// *while holding the lock that serialises this assembler* (lock order:
    /// assembler lock → generation loads). Fail-closed rules, in order:
    /// 1. `generation != current` — the decrypt is stale (a session/policy
    ///    transition landed between decrypt and insert): error, nothing
    ///    buffered, any existing assembly under this key discarded.
    /// 2. `generation != existing assembly's stamp` — cross-epoch splice:
    ///    assembly discarded (bytes refunded), error.
    /// 3. On completion, the assembly's stamp is re-checked against `current`
    ///    — if a transition landed between the last insert and delivery the
    ///    plaintext is discarded and an error returned. (Rules 1+2 already
    ///    imply this within one call; it is defence in depth for any future
    ///    path that completes an assembly without passing rule 1.)
    #[allow(clippy::too_many_arguments)]
    pub fn insert_with_generation(
        &mut self,
        peer_id: PeerId,
        msg_id: u64,
        fragment_index: u16,
        total: u16,
        action: OversightAction,
        data: Vec<u8>,
        generation: AssemblyGeneration,
        current: AssemblyGeneration,
    ) -> Result<Option<(Vec<u8>, OversightAction)>> {
        self.insert_at(
            peer_id,
            msg_id,
            fragment_index,
            total,
            action,
            data,
            generation,
            current,
            Instant::now(),
        )
    }

    /// [`Self::insert_with_generation`] at a given time, so tests need not wait.
    #[allow(clippy::too_many_arguments)]
    fn insert_at(
        &mut self,
        peer_id: PeerId,
        msg_id: u64,
        fragment_index: u16,
        total: u16,
        action: OversightAction,
        data: Vec<u8>,
        generation: AssemblyGeneration,
        current: AssemblyGeneration,
        now: Instant,
    ) -> Result<Option<(Vec<u8>, OversightAction)>> {
        // Expiry of stale assemblies on the hot path (GHST-1166 B1): an expired partial must
        // never be completed by a fresh fragment, and nothing in the SDK/MCP inbound paths calls
        // cleanup() periodically. Cheap relative to the AEAD the caller just performed.
        self.cleanup_at(now);

        if total == 0 {
            return Err(ProofNetError::FragmentReassembly(
                "total fragment count cannot be zero".into(),
            ));
        }
        if total > MAX_FRAGMENTS {
            return Err(ProofNetError::FragmentReassembly(format!(
                "total fragment count {total} exceeds maximum {MAX_FRAGMENTS}"
            )));
        }
        if fragment_index >= total {
            return Err(ProofNetError::FragmentReassembly(format!(
                "fragment index {fragment_index} >= total {total}"
            )));
        }

        let key = FragmentKey { peer_id, msg_id };

        // Stale-decrypt guard (GHST-1176 B2, rule 1): the fragment was
        // decrypted under an entry whose session/policy generation has since
        // moved. Its plaintext belongs to a dead epoch — never buffer or
        // deliver it, and drop whatever it might have been spliced into.
        if generation != current {
            if let Some(dropped) = self.in_progress.remove(&key) {
                self.retained_bytes = self.retained_bytes.saturating_sub(dropped.bytes);
            }
            return Err(ProofNetError::FragmentReassembly(format!(
                "stale decrypt: fragment generation {generation:?} != current {current:?}; discarded"
            )));
        }

        // Single-fragment message: return immediately, no buffering needed
        // (still subject to the symmetric per-message cap, GHST-1166 B3).
        if total == 1 {
            if data.len() > self.max_message_bytes {
                return Err(ProofNetError::MessageTooLarge {
                    size: data.len(),
                    max: self.max_message_bytes,
                });
            }
            return Ok(Some((data, action)));
        }

        // Oversight-epoch binding (GHST-1166 B2): a fragment arriving under a
        // different oversight action than the one the assembly was created
        // under invalidates the whole assembly — fail closed.
        // Generation binding (GHST-1176 B2, rule 2): an assembly started under
        // one session/policy generation must never absorb a fragment from
        // another — cross-session splice / cross-epoch delivery. Fail closed.
        if let Some(existing) = self.in_progress.get(&key) {
            if existing.generation != generation {
                let dropped = self.in_progress.remove(&key).unwrap();
                self.retained_bytes = self.retained_bytes.saturating_sub(dropped.bytes);
                return Err(ProofNetError::FragmentReassembly(format!(
                    "generation changed mid-assembly ({:?} -> {:?}); assembly discarded",
                    dropped.generation, generation
                )));
            }
        }

        if let Some(existing) = self.in_progress.get(&key) {
            if existing.action != action {
                let dropped = self.in_progress.remove(&key).unwrap();
                self.retained_bytes = self.retained_bytes.saturating_sub(dropped.bytes);
                return Err(ProofNetError::FragmentReassembly(format!(
                    "oversight action changed mid-assembly ({:?} -> {:?}); assembly discarded",
                    dropped.action, action
                )));
            }
        }

        // Cap check: only for NEW assemblies (existing keys bypass the cap)
        if !self.in_progress.contains_key(&key) && self.in_progress.len() >= self.max_in_progress {
            return Err(ProofNetError::FragmentCapExceeded {
                current: self.in_progress.len(),
                max: self.max_in_progress,
            });
        }

        // Duplicate fragments are free — drop them before charging the byte
        // budget (a re-sent fragment must never be
        // rejected as over-budget).
        if let Some(existing) = self.in_progress.get(&key) {
            if existing.total == total && existing.fragments[fragment_index as usize].is_some() {
                return Ok(None);
            }
        }

        // Symmetric per-message cap (GHST-1166 B3): mirror the sender's
        // MAX_MESSAGE_BYTES so any message the sender may transmit is
        // assemblable, and one it may not is never buffered. The
        // accumulated-bytes check is exact: exceed the cap and the whole
        // assembly is discarded (bytes refunded), fail closed.
        let accumulated = self.in_progress.get(&key).map(|e| e.bytes).unwrap_or(0);
        if accumulated.saturating_add(data.len()) > self.max_message_bytes {
            if let Some(dropped) = self.in_progress.remove(&key) {
                self.retained_bytes = self.retained_bytes.saturating_sub(dropped.bytes);
            }
            return Err(ProofNetError::MessageTooLarge {
                size: accumulated.saturating_add(data.len()),
                max: self.max_message_bytes,
            });
        }

        // Byte budget (round-2 review I4): the count cap bounds assemblies,
        // not memory. Every stored fragment charges the global budget;
        // completion and timeout cleanup refund it.
        if self.retained_bytes.saturating_add(data.len()) > self.max_retained_bytes {
            return Err(ProofNetError::FragmentBytesExceeded {
                retained: self.retained_bytes,
                incoming: data.len(),
                max: self.max_retained_bytes,
            });
        }

        let entry = self
            .in_progress
            .entry(key)
            .or_insert_with(|| InProgressMessage {
                generation,
                fragments: vec![None; total as usize],
                total,
                received_count: 0,
                created_at: now,
                last_fragment_at: now,
                bytes: 0,
                action,
            });

        // Validate total matches what we saw in earlier fragments
        if entry.total != total {
            return Err(ProofNetError::FragmentReassembly(format!(
                "total mismatch: expected {}, got {total}",
                entry.total
            )));
        }

        // Deduplicate: ignore duplicate fragments
        let slot = &mut entry.fragments[fragment_index as usize];
        if slot.is_some() {
            return Ok(None);
        }
        let stored_len = data.len();
        *slot = Some(data);
        entry.received_count += 1;
        entry.last_fragment_at = now;
        entry.bytes += stored_len;
        self.retained_bytes += stored_len;

        // Check if all fragments are present
        if entry.received_count == entry.total {
            let msg = self.in_progress.remove(&key).unwrap();
            self.retained_bytes = self.retained_bytes.saturating_sub(msg.bytes);
            // Completion re-validation (GHST-1176 B2, rule 3): the assembly's
            // stamp must still be current at delivery time. `current` was
            // loaded under the assembler lock, so nothing can have moved
            // between this check and the return.
            if msg.generation != current {
                return Err(ProofNetError::FragmentReassembly(format!(
                    "generation changed before delivery ({:?} -> {:?}); assembly discarded",
                    msg.generation, current
                )));
            }
            let mut assembled = Vec::new();
            for frag in msg.fragments {
                assembled.extend_from_slice(&frag.unwrap());
            }
            // Deliver under the action bound at assembly creation, NOT the
            // last fragment's action (GHST-1166 B2).
            Ok(Some((assembled, msg.action)))
        } else {
            Ok(None)
        }
    }

    /// Remove every in-progress assembly for `peer_id`, refunding its bytes.
    ///
    /// Must be called whenever the peer's crypto session is removed or
    /// re-established (see `SessionManager::add_peer` / `remove_peer`): the
    /// assembly key is `(PeerId, msg_id)`, so a partial buffered under an old
    /// session could otherwise be completed by fragments encrypted under a
    /// replacement session whose fresh `msg_id` counter (or a wrapped one)
    /// collides — each fragment individually authenticated, but the delivered
    /// message spliced from two different plaintexts.
    pub fn flush_peer(&mut self, peer_id: PeerId) {
        let mut freed = 0usize;
        self.in_progress.retain(|k, v| {
            let keep = k.peer_id != peer_id;
            if !keep {
                freed += v.bytes;
            }
            keep
        });
        self.retained_bytes = self.retained_bytes.saturating_sub(freed);
    }

    /// Drop unfinished messages that are past the idle timeout or the maximum lifetime.
    /// Call periodically.
    pub fn cleanup(&mut self) {
        self.cleanup_at(Instant::now());
    }

    fn cleanup_at(&mut self, now: Instant) {
        let (idle_timeout, max_lifetime) = (self.idle_timeout, self.max_lifetime);
        let mut freed = 0usize;
        self.in_progress.retain(|_, v| {
            let live = !v.is_expired(now, idle_timeout, max_lifetime);
            if !live {
                freed += v.bytes;
            }
            live
        });
        self.retained_bytes = self.retained_bytes.saturating_sub(freed);
    }

    /// Number of in-progress message reassemblies.
    pub fn pending_count(&self) -> usize {
        self.in_progress.len()
    }
}

/// Split a message into MTU-sized fragments with Type 0x06 headers.
///
/// Each fragment is a complete wire-format packet (header + fragment payload)
/// ready to be AEAD-encrypted and sent. The caller is responsible for
/// encryption and setting the correct counter on each fragment.
///
/// `msg_id` should be a unique identifier for this message (e.g., from a counter).
/// `mtu` is the maximum payload size per UDP datagram (excluding UDP/IP overhead).
/// The effective payload per fragment = mtu - TYPE_SIX_HEADER_SIZE - 16 (AEAD tag).
pub fn fragment_message(
    message: &[u8],
    msg_id: u64,
    receiver_index: ReceiverIndex,
    mtu: usize,
) -> Result<Vec<BytesMut>> {
    // Symmetric per-message cap (GHST-1166 B3): the receiver's assembler
    // enforces the same MAX_MESSAGE_BYTES, so reject before fragmenting.
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(ProofNetError::MessageTooLarge {
            size: message.len(),
            max: MAX_MESSAGE_BYTES,
        });
    }

    let aead_overhead = 16;
    let max_payload = mtu
        .checked_sub(TYPE_SIX_HEADER_SIZE + aead_overhead)
        .ok_or(ProofNetError::PacketTooLarge { attempted: mtu })?;

    if max_payload == 0 {
        return Err(ProofNetError::PacketTooLarge { attempted: mtu });
    }

    let total_fragments = message.len().div_ceil(max_payload);
    // Handle empty message: 1 fragment with empty payload
    let total_fragments = total_fragments.max(1);

    if total_fragments > MAX_FRAGMENTS as usize {
        return Err(ProofNetError::MessageTooLarge {
            size: message.len(),
            max: MAX_FRAGMENTS as usize * max_payload,
        });
    }

    let total = total_fragments as u16;
    let mut fragments = Vec::with_capacity(total_fragments);

    for i in 0..total_fragments {
        let start = i * max_payload;
        let end = (start + max_payload).min(message.len());
        let chunk = if start < message.len() {
            &message[start..end]
        } else {
            &[]
        };

        let header = TypeSixHeader {
            signal: SignalByte::default(),
            receiver_index,
            counter: Counter(0), // caller sets the real counter before encryption
            msg_id,
            fragment: i as u16,
            total,
        };

        let mut buf = BytesMut::with_capacity(TYPE_SIX_HEADER_SIZE + chunk.len());
        header.encode_into(&mut buf)?;
        buf.put_slice(chunk);
        fragments.push(buf);
    }

    Ok(fragments)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_fragment_passthrough() {
        let mut assembler = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);
        let data = b"hello".to_vec();
        let result = assembler
            .insert(PeerId(1), 42, 0, 1, OversightAction::Allow, data.clone())
            .unwrap();
        assert_eq!(result, Some((data, OversightAction::Allow)));
        assert_eq!(assembler.pending_count(), 0);
    }

    #[test]
    fn multi_fragment_reassembly() {
        let mut assembler = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);

        // 3-fragment message
        assert_eq!(
            assembler
                .insert(PeerId(1), 10, 0, 3, OversightAction::Allow, b"aaa".to_vec())
                .unwrap(),
            None
        );
        assert_eq!(assembler.pending_count(), 1);

        assert_eq!(
            assembler
                .insert(PeerId(1), 10, 2, 3, OversightAction::Allow, b"ccc".to_vec())
                .unwrap(),
            None
        );

        // Final fragment completes the message
        let result = assembler
            .insert(PeerId(1), 10, 1, 3, OversightAction::Allow, b"bbb".to_vec())
            .unwrap();
        assert_eq!(
            result,
            Some((b"aaabbbccc".to_vec(), OversightAction::Allow))
        );
        assert_eq!(assembler.pending_count(), 0);
    }

    #[test]
    fn duplicate_fragment_ignored() {
        let mut assembler = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);

        assembler
            .insert(
                PeerId(1),
                10,
                0,
                2,
                OversightAction::Allow,
                b"first".to_vec(),
            )
            .unwrap();
        // Duplicate of fragment 0
        let result = assembler
            .insert(
                PeerId(1),
                10,
                0,
                2,
                OversightAction::Allow,
                b"dupe".to_vec(),
            )
            .unwrap();
        assert_eq!(result, None);

        // Complete with fragment 1
        let result = assembler
            .insert(
                PeerId(1),
                10,
                1,
                2,
                OversightAction::Allow,
                b"second".to_vec(),
            )
            .unwrap();
        assert_eq!(
            result,
            Some((b"firstsecond".to_vec(), OversightAction::Allow))
        );
    }

    #[test]
    fn different_peers_independent() {
        let mut assembler = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);

        assembler
            .insert(
                PeerId(1),
                10,
                0,
                2,
                OversightAction::Allow,
                b"p1f0".to_vec(),
            )
            .unwrap();
        assembler
            .insert(
                PeerId(2),
                10,
                0,
                2,
                OversightAction::Allow,
                b"p2f0".to_vec(),
            )
            .unwrap();

        let r1 = assembler
            .insert(
                PeerId(1),
                10,
                1,
                2,
                OversightAction::Allow,
                b"p1f1".to_vec(),
            )
            .unwrap();
        assert_eq!(r1, Some((b"p1f0p1f1".to_vec(), OversightAction::Allow)));

        let r2 = assembler
            .insert(
                PeerId(2),
                10,
                1,
                2,
                OversightAction::Allow,
                b"p2f1".to_vec(),
            )
            .unwrap();
        assert_eq!(r2, Some((b"p2f0p2f1".to_vec(), OversightAction::Allow)));
    }

    #[test]
    fn timeout_cleanup() {
        let mut assembler =
            FragmentAssembler::with_timeout(Duration::from_millis(1), DEFAULT_MAX_IN_PROGRESS);

        assembler
            .insert(
                PeerId(1),
                10,
                0,
                3,
                OversightAction::Allow,
                b"data".to_vec(),
            )
            .unwrap();
        assert_eq!(assembler.pending_count(), 1);

        // Wait for timeout
        std::thread::sleep(Duration::from_millis(5));
        assembler.cleanup();
        assert_eq!(assembler.pending_count(), 0);
    }

    #[test]
    fn fragment_index_out_of_range() {
        let mut assembler = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);
        let result = assembler.insert(PeerId(1), 10, 3, 3, OversightAction::Allow, b"bad".to_vec());
        assert!(result.is_err());
    }

    #[test]
    fn zero_total_rejected() {
        let mut assembler = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);
        let result = assembler.insert(PeerId(1), 10, 0, 0, OversightAction::Allow, b"bad".to_vec());
        assert!(result.is_err());
    }

    #[test]
    fn total_mismatch_rejected() {
        let mut assembler = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);
        assembler
            .insert(PeerId(1), 10, 0, 3, OversightAction::Allow, b"ok".to_vec())
            .unwrap();
        let result = assembler.insert(PeerId(1), 10, 1, 4, OversightAction::Allow, b"bad".to_vec());
        assert!(result.is_err());
    }

    #[test]
    fn fragment_message_single() {
        let msg = b"small message";
        let frags = fragment_message(msg, 1, ReceiverIndex(42), 1400).unwrap();
        assert_eq!(frags.len(), 1);
        assert_eq!(frags[0].len(), TYPE_SIX_HEADER_SIZE + msg.len());
        // Verify header type byte
        assert_eq!(frags[0][0], 0x06);
    }

    #[test]
    fn fragment_message_splits_correctly() {
        // MTU of 66: header(26) + aead(16) = 42 overhead, so 24 bytes payload per fragment
        let msg = vec![0xAB; 60]; // 60 bytes, should need 3 fragments (24+24+12)
        let frags = fragment_message(&msg, 5, ReceiverIndex(1), 66).unwrap();
        assert_eq!(frags.len(), 3);

        // Verify fragment indices in headers
        for (i, frag) in frags.iter().enumerate() {
            let header = TypeSixHeader::decode_from(frag).unwrap();
            assert_eq!(header.msg_id, 5);
            assert_eq!(header.fragment, i as u16);
            assert_eq!(header.total, 3);
        }
    }

    #[test]
    fn fragment_message_empty() {
        let frags = fragment_message(&[], 0, ReceiverIndex(1), 1400).unwrap();
        assert_eq!(frags.len(), 1);
        assert_eq!(frags[0].len(), TYPE_SIX_HEADER_SIZE); // header only
    }

    #[test]
    fn fragment_and_reassemble_roundtrip() {
        let original = b"The quick brown fox jumps over the lazy dog. This is a longer message to test multi-fragment reassembly.";
        // Small MTU to force multiple fragments
        let frags = fragment_message(original, 99, ReceiverIndex(7), 60).unwrap();
        assert!(frags.len() > 1);

        let mut assembler = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);
        let mut result = None;

        for frag in &frags {
            let header = TypeSixHeader::decode_from(frag).unwrap();
            let payload = frag[TYPE_SIX_HEADER_SIZE..].to_vec();
            if let Some(complete) = assembler
                .insert(
                    PeerId(1),
                    header.msg_id,
                    header.fragment,
                    header.total,
                    OversightAction::Allow,
                    payload,
                )
                .unwrap()
            {
                result = Some(complete);
            }
        }

        assert_eq!(result.unwrap(), (original.to_vec(), OversightAction::Allow));
    }

    #[test]
    fn cap_rejects_when_full() {
        let mut assembler = FragmentAssembler::new(2);
        // Fill to cap with 2 different in-progress messages
        assembler
            .insert(PeerId(1), 1, 0, 2, OversightAction::Allow, b"a".to_vec())
            .unwrap();
        assembler
            .insert(PeerId(1), 2, 0, 2, OversightAction::Allow, b"b".to_vec())
            .unwrap();
        assert_eq!(assembler.pending_count(), 2);
        // Third in-progress message should fail (cleanup won't help — entries are fresh)
        let result = assembler.insert(PeerId(1), 3, 0, 2, OversightAction::Allow, b"c".to_vec());
        assert!(matches!(
            result,
            Err(ProofNetError::FragmentCapExceeded { .. })
        ));
    }

    #[test]
    fn cap_allows_after_cleanup_frees_stale() {
        let mut assembler = FragmentAssembler::with_timeout(Duration::from_millis(1), 2);
        assembler
            .insert(PeerId(1), 1, 0, 2, OversightAction::Allow, b"a".to_vec())
            .unwrap();
        assembler
            .insert(PeerId(1), 2, 0, 2, OversightAction::Allow, b"b".to_vec())
            .unwrap();
        std::thread::sleep(Duration::from_millis(5));
        // New message should succeed — cleanup evicts the stale entries
        let result = assembler.insert(PeerId(1), 3, 0, 2, OversightAction::Allow, b"c".to_vec());
        assert!(result.is_ok());
    }

    #[test]
    fn cap_of_one_allows_single_assembly() {
        let mut assembler = FragmentAssembler::new(1);
        assembler
            .insert(PeerId(1), 1, 0, 2, OversightAction::Allow, b"a".to_vec())
            .unwrap();
        let result = assembler.insert(PeerId(1), 2, 0, 2, OversightAction::Allow, b"b".to_vec());
        assert!(matches!(
            result,
            Err(ProofNetError::FragmentCapExceeded { .. })
        ));
    }

    #[test]
    fn existing_key_insert_bypasses_cap_check() {
        let mut assembler = FragmentAssembler::new(1);
        // First fragment of msg 1
        assembler
            .insert(PeerId(1), 1, 0, 3, OversightAction::Allow, b"a".to_vec())
            .unwrap();
        // Second fragment of SAME msg 1 — should succeed even though cap is 1
        let result = assembler.insert(PeerId(1), 1, 1, 3, OversightAction::Allow, b"b".to_vec());
        assert!(result.is_ok());
    }

    #[test]
    fn pending_count_accurate_after_cap() {
        let mut assembler = FragmentAssembler::new(2);
        assembler
            .insert(PeerId(1), 1, 0, 2, OversightAction::Allow, b"a".to_vec())
            .unwrap();
        assembler
            .insert(PeerId(1), 2, 0, 2, OversightAction::Allow, b"b".to_vec())
            .unwrap();
        assert_eq!(assembler.pending_count(), 2);
        let _ = assembler.insert(PeerId(1), 3, 0, 2, OversightAction::Allow, b"c".to_vec()); // fails
        assert_eq!(assembler.pending_count(), 2); // unchanged
    }

    #[test]
    #[should_panic(expected = "max_in_progress must be > 0")]
    fn zero_cap_panics() {
        FragmentAssembler::new(0);
    }

    #[test]
    #[should_panic(expected = "max_in_progress must be > 0")]
    fn zero_cap_with_timeout_panics() {
        FragmentAssembler::with_timeout(Duration::from_secs(30), 0);
    }

    use crate::protocol::wire::WireDecode;

    /// Round-2 review I4 regression (fails on 04bff7c, which had no byte
    /// budget): fragments beyond the retained-byte cap are rejected with a
    /// distinct error and the assembler's memory stays bounded.
    #[test]
    fn retained_bytes_cap_rejects_hostile_growth() {
        let mut asm = FragmentAssembler::new(16);
        asm.set_max_retained_bytes(1024);

        // First fragment (600 B of a 3-fragment message) fits.
        asm.insert(PeerId(1), 1, 0, 3, OversightAction::Allow, vec![0u8; 600])
            .unwrap();
        assert_eq!(asm.retained_bytes(), 600);

        // A second peer's oversized fragment would blow the budget.
        let err = asm
            .insert(PeerId(2), 1, 0, 3, OversightAction::Allow, vec![0u8; 600])
            .unwrap_err();
        assert!(matches!(err, ProofNetError::FragmentBytesExceeded { .. }));
        assert_eq!(
            asm.retained_bytes(),
            600,
            "rejected fragment must not be retained"
        );
    }

    #[test]
    fn completion_refunds_retained_bytes() {
        let mut asm = FragmentAssembler::new(16);
        asm.set_max_retained_bytes(1024);
        asm.insert(PeerId(1), 7, 0, 2, OversightAction::Allow, vec![1u8; 300])
            .unwrap();
        assert_eq!(asm.retained_bytes(), 300);
        let done = asm
            .insert(PeerId(1), 7, 1, 2, OversightAction::Allow, vec![2u8; 300])
            .unwrap();
        assert_eq!(done.unwrap().0.len(), 600);
        assert_eq!(
            asm.retained_bytes(),
            0,
            "completed assembly must refund its bytes"
        );
    }

    /// W1 (GHST-1165 follow-up): flushing a peer drops only that peer's
    /// partials and refunds their bytes; other peers' assemblies survive.
    #[test]
    fn flush_peer_drops_partials_and_refunds_bytes() {
        let mut asm = FragmentAssembler::new(16);
        asm.insert(PeerId(1), 5, 0, 2, OversightAction::Allow, vec![0u8; 100])
            .unwrap();
        asm.insert(PeerId(2), 5, 0, 2, OversightAction::Allow, vec![0u8; 40])
            .unwrap();
        assert_eq!(asm.pending_count(), 2);
        assert_eq!(asm.retained_bytes(), 140);

        asm.flush_peer(PeerId(1));
        assert_eq!(asm.pending_count(), 1);
        assert_eq!(asm.retained_bytes(), 40);

        // Peer 2's assembly still completes normally.
        let done = asm
            .insert(PeerId(2), 5, 1, 2, OversightAction::Allow, vec![1u8; 40])
            .unwrap();
        assert_eq!(done.unwrap().0.len(), 80);

        // A post-flush fragment from peer 1 starts a FRESH assembly.
        assert_eq!(
            asm.insert(PeerId(1), 5, 1, 2, OversightAction::Allow, vec![2u8; 3])
                .unwrap(),
            None
        );
        assert_eq!(asm.retained_bytes(), 3);
    }

    #[test]
    fn timeout_cleanup_refunds_retained_bytes() {
        let mut asm = FragmentAssembler::with_timeout(Duration::from_millis(0), 16);
        asm.set_max_retained_bytes(1024);
        asm.insert(PeerId(1), 9, 0, 2, OversightAction::Allow, vec![3u8; 400])
            .unwrap();
        assert_eq!(asm.retained_bytes(), 400);
        std::thread::sleep(Duration::from_millis(5));
        asm.cleanup();
        assert_eq!(asm.pending_count(), 0);
        assert_eq!(
            asm.retained_bytes(),
            0,
            "timed-out assembly must refund its bytes"
        );
    }

    /// GHST-1166 B1 regression: a stale partial assembly is expired ON INSERT
    /// (no external cleanup call) — a later fragment under the same key must
    /// start a fresh assembly instead of completing the stale one.
    #[test]
    fn stale_assembly_expired_on_insert() {
        let mut asm = FragmentAssembler::with_timeout(Duration::from_millis(1), 16);
        asm.insert(PeerId(1), 7, 0, 2, OversightAction::Allow, b"old".to_vec())
            .unwrap();
        assert_eq!(asm.pending_count(), 1);
        std::thread::sleep(Duration::from_millis(5));

        // Fragment 1 arrives after the timeout: must NOT complete "old"+"new".
        let r = asm
            .insert(PeerId(1), 7, 1, 2, OversightAction::Allow, b"new".to_vec())
            .unwrap();
        assert_eq!(r, None, "stale partial must not be completed");
        assert_eq!(asm.pending_count(), 1);
        assert_eq!(asm.retained_bytes(), 3, "stale bytes must be refunded");

        // The fresh assembly completes from its own fragments only.
        let r = asm
            .insert(PeerId(1), 7, 0, 2, OversightAction::Allow, b"NEW".to_vec())
            .unwrap();
        assert_eq!(r, Some((b"NEWnew".to_vec(), OversightAction::Allow)));
    }

    /// GHST-1166 B2 regression: an oversight action change mid-assembly
    /// discards the whole assembly (bytes refunded) and fails closed.
    #[test]
    fn policy_change_mid_assembly_discards_assembly() {
        let mut asm = FragmentAssembler::new(16);
        asm.insert(PeerId(1), 3, 0, 3, OversightAction::Queue, b"q0".to_vec())
            .unwrap();
        assert_eq!(asm.retained_bytes(), 2);

        let err = asm
            .insert(PeerId(1), 3, 1, 3, OversightAction::Allow, b"a1".to_vec())
            .unwrap_err();
        assert!(matches!(err, ProofNetError::FragmentReassembly(_)));
        assert_eq!(asm.pending_count(), 0, "assembly must be discarded");
        assert_eq!(asm.retained_bytes(), 0, "discarded bytes must be refunded");
    }

    /// GHST-1166 B2: a completed assembly is delivered under the action bound
    /// at creation time.
    #[test]
    fn completed_assembly_delivers_creation_time_action() {
        let mut asm = FragmentAssembler::new(16);
        asm.insert(PeerId(1), 9, 0, 2, OversightAction::Log, b"lo".to_vec())
            .unwrap();
        let done = asm
            .insert(PeerId(1), 9, 1, 2, OversightAction::Log, b"gs".to_vec())
            .unwrap();
        assert_eq!(done, Some((b"logs".to_vec(), OversightAction::Log)));
    }

    /// GHST-1166 B3: `fragment_message` (the second fragmented entry point,
    /// alongside `SessionManager::prepare_outbound_fragmented`) rejects a
    /// payload just over the per-message cap before fragmenting.
    #[test]
    fn fragment_message_rejects_over_message_cap() {
        let msg = vec![0u8; MAX_MESSAGE_BYTES + 1];
        let err = fragment_message(&msg, 1, ReceiverIndex(1), 300 * 1024).unwrap_err();
        assert!(matches!(
            err,
            ProofNetError::MessageTooLarge {
                size,
                max: MAX_MESSAGE_BYTES,
            } if size == MAX_MESSAGE_BYTES + 1
        ));
    }

    /// GHST-1166 B3: the receiver discards an assembly whose accumulated
    /// bytes would exceed the per-message cap — error, bytes refunded.
    #[test]
    fn assembler_discards_over_cap_assembly() {
        let mut asm = FragmentAssembler::new(16);
        asm.set_max_message_bytes(100);
        asm.insert(PeerId(1), 1, 0, 3, OversightAction::Allow, vec![0u8; 60])
            .unwrap();
        assert_eq!(asm.retained_bytes(), 60);

        let err = asm
            .insert(PeerId(1), 1, 1, 3, OversightAction::Allow, vec![0u8; 60])
            .unwrap_err();
        assert!(matches!(
            err,
            ProofNetError::MessageTooLarge {
                size: 120,
                max: 100
            }
        ));
        assert_eq!(
            asm.pending_count(),
            0,
            "over-cap assembly must be discarded"
        );
        assert_eq!(asm.retained_bytes(), 0, "discarded bytes must be refunded");

        // Other assemblies are unaffected (per-message, not global).
        asm.insert(PeerId(2), 1, 0, 2, OversightAction::Allow, vec![0u8; 60])
            .unwrap();
    }

    /// GHST-1166 B3: a single-fragment message over the cap is rejected too.
    #[test]
    fn assembler_rejects_over_cap_single_fragment() {
        let mut asm = FragmentAssembler::new(16);
        asm.set_max_message_bytes(10);
        let err = asm
            .insert(PeerId(1), 1, 0, 1, OversightAction::Allow, vec![0u8; 11])
            .unwrap_err();
        assert!(matches!(err, ProofNetError::MessageTooLarge { .. }));
    }

    /// GHST-1166 B3: a payload exactly at the cap round-trips through
    /// fragment/assemble (small cap via the test setter).
    #[test]
    fn payload_exactly_at_cap_roundtrips() {
        let cap = 48usize;
        let original = vec![0xC3u8; cap];
        // MTU 66 => 24-byte payload per fragment => exactly 2 fragments.
        let frags = fragment_message(&original, 77, ReceiverIndex(9), 66).unwrap();
        assert_eq!(frags.len(), 2);

        let mut asm = FragmentAssembler::new(16);
        asm.set_max_message_bytes(cap);
        let mut result = None;
        for frag in &frags {
            let header = TypeSixHeader::decode_from(frag).unwrap();
            if let Some(done) = asm
                .insert(
                    PeerId(1),
                    header.msg_id,
                    header.fragment,
                    header.total,
                    OversightAction::Allow,
                    frag[TYPE_SIX_HEADER_SIZE..].to_vec(),
                )
                .unwrap()
            {
                result = Some(done);
            }
        }
        assert_eq!(result, Some((original, OversightAction::Allow)));
        assert_eq!(asm.retained_bytes(), 0);
    }

    #[test]
    #[should_panic(expected = "max_message_bytes must be > 0")]
    fn zero_message_cap_panics() {
        let mut asm = FragmentAssembler::new(1);
        asm.set_max_message_bytes(0);
    }

    /// GHST-1166 B1: u64 msg_id (> u16::MAX) round-trips through the Type 0x06
    /// header encode/decode and reassembly.
    #[test]
    fn u64_msg_id_roundtrips_through_header() {
        let msg_id: u64 = (u16::MAX as u64) + 12_345;
        let original = vec![0x5Au8; 120];
        let frags = fragment_message(&original, msg_id, ReceiverIndex(7), 66).unwrap();
        assert!(frags.len() > 1);

        let mut asm = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);
        let mut result = None;
        for frag in &frags {
            let header = TypeSixHeader::decode_from(frag).unwrap();
            assert_eq!(header.msg_id, msg_id);
            if let Some(done) = asm
                .insert(
                    PeerId(1),
                    header.msg_id,
                    header.fragment,
                    header.total,
                    OversightAction::Allow,
                    frag[TYPE_SIX_HEADER_SIZE..].to_vec(),
                )
                .unwrap()
            {
                result = Some(done);
            }
        }
        assert_eq!(result, Some((original, OversightAction::Allow)));
    }

    /// Insert 1 KiB fragment `index` of message 7 at `now`.
    fn insert_kib(
        asm: &mut FragmentAssembler,
        index: u16,
        total: u16,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let gen = AssemblyGeneration::default();
        asm.insert_at(
            PeerId(1),
            7,
            index,
            total,
            OversightAction::Allow,
            vec![index as u8; 1024],
            gen,
            gen,
            now,
        )
        .unwrap()
        .map(|(message, _)| message)
    }

    /// A 16 MiB message is 365 relay packets. At 300 ms each it takes 110 seconds to arrive.
    #[test]
    fn a_message_that_keeps_arriving_is_not_dropped() {
        const TOTAL: u16 = 365;
        let start = Instant::now();
        let mut asm = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);
        for i in 0..TOTAL - 1 {
            let now = start + Duration::from_millis(300) * u32::from(i);
            assert!(insert_kib(&mut asm, i, TOTAL, now).is_none());
            assert_eq!(asm.retained_bytes(), 1024 * (usize::from(i) + 1));
        }
        let end = start + Duration::from_millis(300) * u32::from(TOTAL);
        let message = insert_kib(&mut asm, TOTAL - 1, TOTAL, end).expect("complete message");
        assert_eq!(message.len(), 1024 * usize::from(TOTAL));
        assert_eq!(asm.retained_bytes(), 0);
    }

    #[test]
    fn a_message_that_stops_arriving_is_dropped_after_the_idle_timeout() {
        let start = Instant::now();
        let mut asm = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);
        insert_kib(&mut asm, 0, 3, start);
        let second = start + FRAGMENT_IDLE_TIMEOUT - Duration::from_millis(1);
        insert_kib(&mut asm, 1, 3, second);
        asm.cleanup_at(second + FRAGMENT_IDLE_TIMEOUT - Duration::from_millis(1));
        assert_eq!(asm.pending_count(), 1);
        asm.cleanup_at(second + FRAGMENT_IDLE_TIMEOUT);
        assert_eq!((asm.pending_count(), asm.retained_bytes()), (0, 0));
    }

    /// A peer that sends a new fragment just often enough still loses the memory it holds.
    #[test]
    fn a_trickled_message_is_dropped_at_the_maximum_lifetime() {
        let start = Instant::now();
        let step = FRAGMENT_IDLE_TIMEOUT / 2;
        let mut asm = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);
        let mut now = start;
        let mut index = 0;
        while now < start + MAX_ASSEMBLY_LIFETIME {
            assert!(insert_kib(&mut asm, index, MAX_FRAGMENTS, now).is_none());
            index += 1;
            assert_eq!(asm.retained_bytes(), 1024 * usize::from(index));
            now += step;
        }
        asm.cleanup_at(start + MAX_ASSEMBLY_LIFETIME);
        assert_eq!((asm.pending_count(), asm.retained_bytes()), (0, 0));
    }

    #[test]
    fn a_duplicate_fragment_does_not_extend_the_idle_timeout() {
        let start = Instant::now();
        let mut asm = FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS);
        insert_kib(&mut asm, 0, 2, start);
        insert_kib(&mut asm, 0, 2, start + FRAGMENT_IDLE_TIMEOUT / 2);
        asm.cleanup_at(start + FRAGMENT_IDLE_TIMEOUT);
        assert_eq!(asm.pending_count(), 0);
    }
}
