//! Durable, bounded monotonic `did:webvh` log-tip pin store (`<state_dir>/webvh_tips.cbor`).
//!
//! Tracks `(last_seq, last_version_id, deactivated, protected, peer_verified)` for every
//! authenticated `did:webvh` DID observed by the custody daemon — including unpinned
//! `sealed_pq_v1` senders, delegation issuers, and retired/quarantined peers that are no longer
//! in `peers.cbor`.
//!
//! Security & durability invariants:
//! - Only initializes empty on genuine `io::ErrorKind::NotFound`; permission, read, CBOR decode,
//!   trailing bytes, unsupported schema version, missing required fields, duplicate DIDs, or
//!   malformed versionId errors fail closed rather than silently resetting trust.
//! - Every mutation is serialized under a single mutex from snapshot through
//!   [`atomic_write_bytes_checked`] (parent dir opened BEFORE `rename()`, `sync_all` + rename +
//!   parent-dir fsync). If `rename()` already occurred and parent fsync fails, callers receive
//!   [`WebvhTipError::PostRenameSyncFailed`] so they freeze/quarantine affected state instead of
//!   retrying from stale RAM.
//! - Bounded to [`MAX_PERSISTED_WEBVH_TIPS`] (`4,096`) entries. Eviction ONLY evicts ordinary
//!   unprotected unregistered sender records (`!protected && !deactivated && !peer_verified`
//!   and not in `protected_dids`); if every slot is protected, new admissions fail closed rather
//!   than forgetting any disabled, quarantined, or registered peer.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, ErrorKind};
use std::path::Path;

use chrono::Utc;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use layr0_sdk::webvh::scid::validate_sha256_multihash_b58;

use crate::agent::{resolve_next_webvh_pin, PeerKeySource, PersistedPeerBookEntry};
use crate::custody::{atomic_write_bytes_checked, AtomicWriteError, CustodyError};

/// Maximum number of `did:webvh` tip records persisted in `webvh_tips.cbor`.
pub const MAX_PERSISTED_WEBVH_TIPS: usize = 4096;

/// Supported `webvh_tips.cbor` schema version.
pub const WEBVH_TIPS_SCHEMA_VERSION: u8 = 1;

/// Persisted tip record for one `did:webvh` identifier.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PersistedWebvhTip {
    pub did: String,
    pub last_seq: u64,
    pub last_version_id: String,
    #[serde(default)]
    pub updated_at_unix: i64,
    /// `true` once verified resolution observed this DID as deactivated.
    #[serde(default)]
    pub deactivated: bool,
    /// `true` for disabled (deactivated or X25519-withdrawn) and quarantined peers so their
    /// revocation/quarantine tip can NEVER be evicted even after removal from `peers.cbor`.
    #[serde(default)]
    pub protected: bool,
    /// `true` once a verified `WebvhLogBundle` has been used to register or upgrade this DID
    /// in the peer book (never set by unrelated delegation or sealed-sender lookups). If startup
    /// observes a `Manual` entry in `peers.cbor` alongside `peer_verified == true`, that manual
    /// snapshot predates an interrupted verified upgrade and is quarantined until a matching or
    /// extending verified `WebvhLogBundle` reconciles it.
    #[serde(default)]
    pub peer_verified: bool,
    /// `true` when verified resolution observed all X25519 transport keys withdrawn. Cleared only
    /// when a later continuing verified log restores an active X25519 key.
    #[serde(default)]
    pub transport_revoked: bool,
    /// `true` while an explicit `Manual` peer signing-key removal is in flight (persisted BEFORE
    /// writing `peers.cbor` with `mldsa65_pub = None`, cleared AFTER `peers.cbor` commits). If
    /// startup sees `Manual` + `pending_signing_key_removal == true`, the stale `mldsa65_pub` is
    /// suppressed on load while preserving independent manual transport.
    #[serde(default)]
    pub pending_signing_key_removal: bool,
}

impl PersistedWebvhTip {
    /// Returns `true` if this tip record is inherently protected from capacity eviction.
    pub fn is_protected(&self) -> bool {
        self.protected
            || self.deactivated
            || self.peer_verified
            || self.transport_revoked
            || self.pending_signing_key_removal
    }
}

/// Startup reconciliation result between `peers.cbor` and `webvh_tips.cbor`.
#[derive(Debug, Default)]
pub struct ReconcileOutcome {
    /// Peers whose transport registration is stale, deactivated, revoked, or mid-upgrade and
    /// MUST be quarantined (never loaded into `peers_by_did` or `v2_peer_dir`).
    pub quarantined_peers: HashSet<String>,
    /// `Manual` peers whose tip recorded `pending_signing_key_removal == true` while `peers.cbor`
    /// still carries a stale `mldsa65_pub`. Startup keeps their independent manual transport
    /// registration intact while suppressing `mldsa65_pub` to `None`.
    pub suppress_manual_signer_peers: HashSet<String>,
}

/// Options controlling tip protection and upgrade state transitions during [`WebvhTipStore::check_and_persist`].
#[derive(Clone, Copy, Debug, Default)]
pub struct TipUpdateOptions {
    /// Mark this DID permanently deactivated (also forces `protected = true`).
    pub deactivated: bool,
    /// Protect this tip from capacity eviction independently of `peers_by_did` (e.g. X25519
    /// withdrawal, final ML-DSA-65 signing-key withdrawal, deactivation, or quarantine).
    pub protected: bool,
    /// Mark that this DID has entered verified peer-book registration/upgrade (`Connect` /
    /// `EnsurePeer` with a verified `WebvhLogBundle`). Never set on unrelated delegation or
    /// sealed-sender lookups so independent `Manual` provenance is preserved.
    pub peer_verified: bool,
    /// Mark that all X25519 transport keys were withdrawn on a verified log.
    pub transport_revoked: bool,
    /// Clear `transport_revoked` once a continuing verified log restores an active X25519 key.
    pub clear_transport_revoked: bool,
    /// Mark an in-flight `Manual` peer signing-key removal (persisted before `peers.cbor`).
    pub pending_signing_key_removal: bool,
    /// Clear `pending_signing_key_removal` once `peers.cbor` (with `mldsa65 = None`) commits.
    pub clear_pending_signing_key_removal: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedWebvhTipFile {
    version: u8,
    tips: Vec<PersistedWebvhTip>,
}

/// Failure modes when checking or advancing a durable `did:webvh` tip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebvhTipError {
    /// Rollback, forked history, deactivated DID resurrection, or malformed version history.
    PinViolation(String),
    /// Durable disk persistence (`webvh_tips.cbor`) failed *before* `rename()`; disk & RAM untouched.
    PersistenceFailed(String),
    /// `rename()` already mutated disk, then parent-dir `sync_all()` failed; state is uncertain
    /// and caller MUST freeze/quarantine affected state instead of retrying from stale RAM.
    PostRenameSyncFailed(String),
}

impl std::fmt::Display for WebvhTipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PinViolation(m) | Self::PersistenceFailed(m) | Self::PostRenameSyncFailed(m) => {
                f.write_str(m)
            }
        }
    }
}

/// Thread-safe, crash-durable store of observed `did:webvh` tips.
pub struct WebvhTipStore {
    tips: Mutex<HashMap<String, PersistedWebvhTip>>,
}

impl WebvhTipStore {
    /// Load `<state_dir>/webvh_tips.cbor` fail-closed.
    ///
    /// Returns an empty store ONLY when the file genuinely does not exist (`NotFound`).
    /// Rejects trailing CBOR bytes, unsupported schema versions, missing required top-level
    /// fields (`tips`), unknown fields, duplicate DIDs, and malformed tip entries.
    pub fn load(state_dir: &Path) -> Result<Self, CustodyError> {
        let path = state_dir.join("webvh_tips.cbor");
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(Self {
                    tips: Mutex::new(HashMap::new()),
                });
            }
            Err(e) => {
                return Err(CustodyError::Io(format!(
                    "failed to read {}: {e}",
                    path.display()
                )));
            }
        };

        let mut cursor = Cursor::new(bytes.as_slice());
        let file: PersistedWebvhTipFile = ciborium::from_reader(&mut cursor).map_err(|e| {
            CustodyError::Codec(format!(
                "corrupt webvh_tips.cbor at {}: {e}",
                path.display()
            ))
        })?;
        if cursor.position() as usize != bytes.len() {
            return Err(CustodyError::Codec(format!(
                "corrupt webvh_tips.cbor at {}: {} trailing byte(s) after CBOR payload",
                path.display(),
                bytes.len().saturating_sub(cursor.position() as usize)
            )));
        }
        if file.version != WEBVH_TIPS_SCHEMA_VERSION {
            return Err(CustodyError::Codec(format!(
                "unsupported webvh_tips.cbor schema version {} at {} (expected {WEBVH_TIPS_SCHEMA_VERSION})",
                file.version,
                path.display()
            )));
        }

        let mut map = HashMap::with_capacity(file.tips.len());
        for tip in file.tips {
            validate_persisted_tip(&tip)?;
            if map.insert(tip.did.clone(), tip).is_some() {
                return Err(CustodyError::Codec(format!(
                    "duplicate DID entry in webvh_tips.cbor at {}",
                    path.display()
                )));
            }
        }

        Ok(Self {
            tips: Mutex::new(map),
        })
    }

    /// Reconcile tips persisted in `peers.cbor` with `webvh_tips.cbor` at daemon startup.
    ///
    /// Returns the set of peer DIDs whose `peers.cbor` entry is stale, mismatched, deactivated,
    /// or reflects an interrupted first verified upgrade of a `Manual` peer. Callers MUST
    /// quarantine those peers (do NOT restore stale keys into `peers_by_did` or `v2_peer_dir`)
    /// until a verified matching or extending `WebvhLogBundle` reconciles them.
    pub fn reconcile_with_persisted_peers(
        &self,
        peers: &[PersistedPeerBookEntry],
    ) -> Result<ReconcileOutcome, CustodyError> {
        let mut map = self.tips.lock();
        let mut outcome = ReconcileOutcome::default();
        let now = Utc::now().timestamp();

        for peer in peers {
            if let Some(existing) = map.get_mut(&peer.did) {
                if existing.deactivated {
                    existing.protected = true;
                    outcome.quarantined_peers.insert(peer.did.clone());
                    continue;
                }
                // P1 #3 (Round 3): An interrupted first verified upgrade (`peer_verified`) or
                // interrupted transport withdrawal (`transport_revoked`) of a `Manual` peer
                // quarantines the stale manual entry while preserving unrelated delegation
                // lookups.
                if peer.key_source == PeerKeySource::Manual {
                    if existing.peer_verified || existing.transport_revoked {
                        existing.protected = true;
                        outcome.quarantined_peers.insert(peer.did.clone());
                        continue;
                    }
                    // P1 #2 (Round 6): An interrupted manual signing-key removal committed the
                    // tip with `pending_signing_key_removal = true` before `peers.cbor` renamed.
                    // Suppress the stale signer on startup while keeping independent manual
                    // transport intact!
                    if existing.pending_signing_key_removal {
                        existing.protected = true;
                        if peer.mldsa65_pub_b64.is_some() {
                            outcome
                                .suppress_manual_signer_peers
                                .insert(peer.did.clone());
                        } else {
                            // `peers.cbor` already committed `mldsa65_pub = None` before crash.
                            existing.pending_signing_key_removal = false;
                        }
                    }
                }
            }

            match (peer.last_webvh_seq, peer.last_webvh_version_id.as_deref()) {
                (None, None) => {
                    // Unrelated manual peer without a pending upgrade or revocation tip.
                }
                (Some(seq), Some(vid)) => {
                    let candidate = PersistedWebvhTip {
                        did: peer.did.clone(),
                        last_seq: seq,
                        last_version_id: vid.to_string(),
                        updated_at_unix: now,
                        deactivated: false,
                        protected: false,
                        peer_verified: peer.key_source == PeerKeySource::VerifiedWebvhLog,
                        transport_revoked: false,
                        pending_signing_key_removal: false,
                    };
                    validate_persisted_tip(&candidate)?;
                    match map.get_mut(&peer.did) {
                        Some(existing) if existing.last_seq == seq => {
                            if existing.last_version_id != vid {
                                // Split / equivocation between peers.cbor and webvh_tips.cbor:
                                // fail closed on startup.
                                return Err(CustodyError::Codec(format!(
                                    "conflicting did:webvh tip for '{}' between peers.cbor ({vid}) and webvh_tips.cbor ({})",
                                    peer.did, existing.last_version_id
                                )));
                            }
                            if peer.key_source == PeerKeySource::VerifiedWebvhLog {
                                existing.peer_verified = true;
                            }
                        }
                        Some(existing) if existing.last_seq > seq => {
                            // Split-crash state: webvh_tips.cbor already advanced to a newer
                            // version while peers.cbor still carries older (possibly withdrawn)
                            // keys. Quarantine this peer and keep its tip protected!
                            existing.protected = true;
                            outcome.quarantined_peers.insert(peer.did.clone());
                        }
                        _ => {
                            // peers.cbor is strictly ahead of webvh_tips.cbor (or webvh_tips
                            // didn't exist yet): preserve the higher monotonic floor in memory.
                            map.insert(peer.did.clone(), candidate);
                        }
                    }
                }
                _ => {
                    return Err(CustodyError::Codec(format!(
                        "corrupted partial did:webvh pin in peers.cbor for '{}'",
                        peer.did
                    )));
                }
            }
        }
        Ok(outcome)
    }

    /// Look up the currently persisted `(last_seq, last_version_id)` for `did`.
    pub fn get(&self, did: &str) -> Option<(u64, String)> {
        self.tips
            .lock()
            .get(did)
            .map(|t| (t.last_seq, t.last_version_id.clone()))
    }

    /// Look up the full persisted tip record for `did`.
    pub fn get_record(&self, did: &str) -> Option<PersistedWebvhTip> {
        self.tips.lock().get(did).cloned()
    }

    /// Check `version_ids` against any stored tip for `did` WITHOUT mutating disk or RAM.
    pub fn check_only(&self, did: &str, version_ids: &[String]) -> Result<(u64, String), String> {
        let map = self.tips.lock();
        if let Some(existing) = map.get(did) {
            if existing.deactivated
                && (version_ids.len() as u64 != existing.last_seq
                    || version_ids.last().map(String::as_str)
                        != Some(existing.last_version_id.as_str()))
            {
                return Err(format!(
                    "did:webvh '{did}' was previously observed deactivated at {} and cannot be altered",
                    existing.last_version_id
                ));
            }
        }
        let existing = map
            .get(did)
            .map(|t| (Some(t.last_seq), Some(t.last_version_id.as_str())));
        let (seq, vid) = resolve_next_webvh_pin(did, existing, Some(version_ids))?;
        Ok((
            seq.expect("non-empty version_ids always yields seq"),
            vid.expect("non-empty version_ids always yields version_id"),
        ))
    }

    /// Atomically verify monotonic prefix continuity for `did` and durably persist any new,
    /// advanced, newly deactivated, protected, or pending-upgrade tip to
    /// `<state_dir>/webvh_tips.cbor` BEFORE updating in-memory state.
    pub fn check_and_persist(
        &self,
        state_dir: &Path,
        did: &str,
        version_ids: &[String],
        opts: TipUpdateOptions,
        protected_dids: &HashSet<String>,
    ) -> Result<(u64, String), WebvhTipError> {
        let mut map = self.tips.lock();
        if let Some(prev) = map.get(did) {
            if prev.deactivated && !opts.deactivated {
                return Err(WebvhTipError::PinViolation(format!(
                    "did:webvh '{did}' was previously observed deactivated at {} and cannot be reactivated",
                    prev.last_version_id
                )));
            }
        }

        let existing = map
            .get(did)
            .map(|t| (Some(t.last_seq), Some(t.last_version_id.as_str())));
        let (next_seq_opt, next_vid_opt) = resolve_next_webvh_pin(did, existing, Some(version_ids))
            .map_err(WebvhTipError::PinViolation)?;
        let next_seq = next_seq_opt.expect("non-empty version_ids always yields seq");
        let next_vid = next_vid_opt.expect("non-empty version_ids always yields version_id");

        let prev_tip = map.get(did);
        let next_deactivated = opts.deactivated || prev_tip.is_some_and(|t| t.deactivated);
        let next_peer_verified = opts.peer_verified || prev_tip.is_some_and(|t| t.peer_verified);
        let next_transport_revoked = if opts.clear_transport_revoked && !next_deactivated {
            false
        } else {
            opts.transport_revoked || prev_tip.is_some_and(|t| t.transport_revoked)
        };
        let next_pending_signing_removal = if opts.clear_pending_signing_key_removal {
            false
        } else {
            opts.pending_signing_key_removal
                || prev_tip.is_some_and(|t| t.pending_signing_key_removal)
        };
        let next_protected = next_deactivated
            || next_transport_revoked
            || next_pending_signing_removal
            || opts.protected
            || prev_tip.is_some_and(|t| t.protected);

        let unchanged = prev_tip.is_some_and(|t| {
            t.last_seq == next_seq
                && t.last_version_id == next_vid
                && t.deactivated == next_deactivated
                && t.protected == next_protected
                && t.peer_verified == next_peer_verified
                && t.transport_revoked == next_transport_revoked
                && t.pending_signing_key_removal == next_pending_signing_removal
        });
        if unchanged {
            return Ok((next_seq, next_vid));
        }

        // Stage the updated snapshot while still holding the mutex so concurrent callers cannot
        // reorder writes or observe an unpersisted tip.
        let mut staged = map.clone();
        if !staged.contains_key(did) && staged.len() >= MAX_PERSISTED_WEBVH_TIPS {
            // P1 #2: Evict ONLY ordinary unprotected unregistered sender records; NEVER evict
            // disabled, deactivated, quarantined, peer-verified, or active peer-book entries.
            let evict_key = staged
                .values()
                .filter(|t| !t.is_protected() && !protected_dids.contains(&t.did))
                .min_by_key(|t| (t.updated_at_unix, t.did.clone()))
                .map(|t| t.did.clone())
                .ok_or_else(|| {
                    WebvhTipError::PersistenceFailed(format!(
                        "webvh_tips.cbor at capacity ({MAX_PERSISTED_WEBVH_TIPS}) with all entries protected"
                    ))
                })?;
            staged.remove(&evict_key);
        }

        staged.insert(
            did.to_string(),
            PersistedWebvhTip {
                did: did.to_string(),
                last_seq: next_seq,
                last_version_id: next_vid.clone(),
                updated_at_unix: Utc::now().timestamp(),
                deactivated: next_deactivated,
                protected: next_protected,
                peer_verified: next_peer_verified,
                transport_revoked: next_transport_revoked,
                pending_signing_key_removal: next_pending_signing_removal,
            },
        );

        let mut tips_vec: Vec<PersistedWebvhTip> = staged.values().cloned().collect();
        tips_vec.sort_by(|a, b| a.did.cmp(&b.did));
        let file = PersistedWebvhTipFile {
            version: WEBVH_TIPS_SCHEMA_VERSION,
            tips: tips_vec,
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&file, &mut buf).map_err(|e| {
            WebvhTipError::PersistenceFailed(format!("encode webvh_tips.cbor: {e}"))
        })?;
        match atomic_write_bytes_checked(&state_dir.join("webvh_tips.cbor"), &buf, 0o600) {
            Ok(()) => {
                *map = staged;
                Ok((next_seq, next_vid))
            }
            Err(AtomicWriteError::BeforeRename(e)) => Err(WebvhTipError::PersistenceFailed(
                format!("persist webvh_tips.cbor: {e}"),
            )),
            Err(AtomicWriteError::AfterRenameSync(e)) => {
                // Disk already renamed to the new tip! Advance the monotonic in-memory floor so
                // stale v1 retries can NEVER be accepted, while returning PostRenameSyncFailed so
                // the caller freezes/quarantines affected persistence state.
                *map = staged;
                Err(WebvhTipError::PostRenameSyncFailed(format!(
                    "post-rename fsync failed for webvh_tips.cbor: {e}"
                )))
            }
        }
    }
}

fn validate_persisted_tip(tip: &PersistedWebvhTip) -> Result<(), CustodyError> {
    if !tip.did.starts_with("did:webvh:") {
        return Err(CustodyError::Codec(format!(
            "invalid non-did:webvh DID '{}' in persisted tip store",
            tip.did
        )));
    }
    if tip.last_seq == 0 {
        return Err(CustodyError::Codec(format!(
            "invalid sequence 0 for '{}' in persisted tip store",
            tip.did
        )));
    }
    let Some((num_str, hash)) = tip.last_version_id.split_once('-') else {
        return Err(CustodyError::Codec(format!(
            "malformed versionId '{}' for '{}' in persisted tip store",
            tip.last_version_id, tip.did
        )));
    };
    if hash.contains('-')
        || num_str.parse::<u64>().ok() != Some(tip.last_seq)
        || validate_sha256_multihash_b58(hash).is_err()
    {
        return Err(CustodyError::Codec(format!(
            "malformed versionId '{}' (expected seq {}) for '{}' in persisted tip store",
            tip.last_version_id, tip.last_seq, tip.did
        )));
    }
    Ok(())
}
