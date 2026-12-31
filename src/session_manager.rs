//! High-level bytes-in/bytes-out session manager over the core crypto engine.
//!
//! Provides `SessionManager` — a self-contained API for encrypting and decrypting
//! layr0 packets without a daemon, TUN device, or root privileges. Each peer
//! gets a `Session` with derived keys; the manager handles index allocation,
//! AEAD encrypt/decrypt, and replay checking. A manager admits at most 1,024
//! simultaneous peer sessions; remove unused peers before admitting more.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use x25519_dalek::PublicKey;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::auth::oversight::{check_oversight, OversightAction};
use crate::crypto::cookie::CookieManager;
use crate::crypto::session::{
    next_v2_handshake_counter_from, Session, SessionAction, SessionClock, SessionConfig,
    SystemClock,
};
use crate::crypto::{aead, kdf, mac};
use crate::error::{ProofNetError, Result};
use crate::identity::IdentityKeypair;
use crate::message::fragment::{
    AssemblyGeneration, FragmentAssembler, DEFAULT_MAX_IN_PROGRESS, MAX_FRAGMENTS,
    MAX_MESSAGE_BYTES,
};
use crate::protocol::wire::{
    HandshakeInitPQ, HandshakeRespPQ, TypeSixHeader, TypeTwoHeader, WireDecode, WireEncode,
    COOKIE_SIZE, TYPE_SIX_HEADER_SIZE, TYPE_SIX_MIN_SIZE, TYPE_TWO_HEADER_SIZE, TYPE_TWO_MIN_SIZE,
    WIRE_FEATURE_MESSAGE_CONTRACT, WIRE_VERSION_1, WIRE_VERSION_2,
};
use crate::routing::allowed_ips::PeerId;
use crate::routing::index_table::IndexTable;
use crate::types::{
    Counter, EncryptedPayload, OversightMode, PacketType, PeerWireVersionState, ReceiverIndex,
    SessionState, SignalByte, VersionPinKey,
};

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};

/// AEAD tag appended to every encrypted fragment payload.
const AEAD_TAG_SIZE: usize = 16;

/// Maps a `ReceiverIndex` back to the `PeerId` that owns the session.
struct SessionEntry {
    session: Arc<Session>,
    peer_id: PeerId,
    /// Stored as AtomicU8 so oversight mode can be changed at runtime
    /// without tearing down the session. See `update_oversight_mode`.
    oversight_mode: AtomicU8,
    /// Crypto-session generation (GHST-1176 B2). Assigned from a
    /// manager-wide monotonic counter at `add_peer` (so no two entries — even
    /// successive ones for the same `PeerId` — share a value) and bumped at
    /// `remove_peer` so a decrypt captured from a removed entry can never
    /// match "current" again.
    session_generation: AtomicU64,
    /// Oversight-policy generation (GHST-1176 B2). Bumped on every
    /// `update_oversight_mode`, inside the assembler critical section.
    policy_generation: AtomicU64,
    /// True when this entry is an unconfirmed wire v2 replacement candidate
    /// sitting alongside an already-live session for the same `peer_id`.
    /// Cleared under `lifecycle` when it becomes the peer's session: on the
    /// initiator's first AEAD packet, or when the session it replaces expires.
    is_candidate: AtomicBool,
    /// True once a handshake we started ourselves replaced this accepted session
    /// ([`SessionManager::reinitiate_v2_handshake`]). It still decrypts packets already on
    /// their way, but never becomes the peer's session again.
    superseded: AtomicBool,
    /// Set by [`SessionManager::drain_peer`]: this session only decrypts, until this instant.
    draining_until: parking_lot::Mutex<Option<Instant>>,
}

impl SessionEntry {
    fn new(
        session: Arc<Session>,
        peer_id: PeerId,
        oversight_mode: OversightMode,
        session_generation: u64,
    ) -> Self {
        Self::new_with_candidate(session, peer_id, oversight_mode, session_generation, false)
    }

    fn new_with_candidate(
        session: Arc<Session>,
        peer_id: PeerId,
        oversight_mode: OversightMode,
        session_generation: u64,
        is_candidate: bool,
    ) -> Self {
        Self {
            session,
            peer_id,
            oversight_mode: AtomicU8::new(oversight_mode.to_u8()),
            session_generation: AtomicU64::new(session_generation),
            policy_generation: AtomicU64::new(0),
            is_candidate: AtomicBool::new(is_candidate),
            superseded: AtomicBool::new(false),
            draining_until: parking_lot::Mutex::new(None),
        }
    }

    fn is_draining(&self) -> bool {
        self.draining_until.lock().is_some()
    }

    /// Snapshot both generation stamps. Callers on the reassembly path load
    /// this ONLY while holding the assembler lock (lock order: assembler →
    /// generation loads); the decrypt path loads it before the lock and
    /// carries it as the fragment's captured stamp.
    fn generation(&self) -> AssemblyGeneration {
        AssemblyGeneration {
            session: self.session_generation.load(Ordering::Acquire),
            policy: self.policy_generation.load(Ordering::Acquire),
        }
    }

    fn oversight_mode(&self) -> OversightMode {
        OversightMode::from_u8(self.oversight_mode.load(Ordering::Relaxed))
    }

    fn set_oversight_mode(&self, mode: OversightMode) {
        self.oversight_mode.store(mode.to_u8(), Ordering::Relaxed);
    }
}

/// Maps PeerId -> session for outbound lookups.
struct PeerSession {
    session: Arc<Session>,
    /// Wire `msg_id` allocator for multi-fragment outbound messages. u64 and
    /// monotonically increasing per session — wrap is practically impossible,
    /// so a fresh message can never collide with a stale partial assembly
    /// (GHST-1166 B1).
    next_msg_id: AtomicU64,
}

/// High-level bytes-in/bytes-out crypto manager.
///
/// Wraps `IndexTable<Session>` and peer-to-session mappings to provide
/// `process_inbound` (decrypt) and `prepare_outbound` (encrypt) over raw
/// byte buffers. No sockets, no TUN — just bytes.
pub struct SessionManager {
    /// receiver_index -> (Session, PeerId) for inbound lookup
    index_table: IndexTable<SessionEntry>,
    /// PeerId -> outbound session info
    peers: dashmap::DashMap<u32, PeerSession>,
    /// Our X25519 identity. A handshake takes one [`Self::static_identity`] snapshot, so a
    /// concurrent [`Self::set_static_identity`] can never mix two keys in one derivation.
    identity: parking_lot::RwLock<Arc<IdentityKeypair>>,
    /// Session timing configuration applied to newly created sessions.
    session_config: SessionConfig,
    /// Clock source for session deadlines and wire v2 handshake counters.
    clock: Arc<dyn SessionClock>,
    /// Per-manager strictly monotonic counter for wire v2 `0x07 HandshakeInitPQ`.
    v2_handshake_counter: AtomicU64,
    /// When true, wire v1 handshakes (`0x01` / legacy `session_setup`) fail closed (R5).
    require_pq: AtomicBool,
    /// See [`Self::set_message_contract`].
    message_contract: AtomicBool,
    /// Responder/initiator wire-version pinning table keyed by peer DID (R5).
    peer_version_pins: parking_lot::RwLock<HashMap<String, PeerWireVersionState>>,
    /// Fallback wire-version pinning table keyed by peer static X25519 public key.
    pubkey_version_pins: parking_lot::RwLock<HashMap<[u8; 32], PeerWireVersionState>>,
    /// Per-peer monotonic replay high-water mark for initial `0x07 HandshakeInitPQ`.
    last_v2_init_counter: parking_lot::RwLock<HashMap<[u8; 32], u64>>,
    /// Static keys of peers that sent an authentic initial `0x07`. Only these can be sent a
    /// session confirmation ([`Self::complete_v2_handshake_resp_confirming`]).
    v2_initiators: parking_lot::RwLock<HashSet<[u8; 32]>>,
    /// Per-peer rate-limit timestamp for `HandshakeCounterRegression` warnings
    /// (at most one `warn!` per 10 s per peer public key, P2-D).
    last_counter_regression_warn: parking_lot::RwLock<HashMap<[u8; 32], Instant>>,
    /// Diagnostic count of rate-limited `HandshakeCounterRegression` warnings emitted.
    counter_regression_warn_count: AtomicU64,
    /// Pending unconfirmed wire v2 replacement candidate receiver index per PeerId
    /// (held alongside an existing live session until the initiator confirms it
    /// or that session expires).
    pending_v2_candidates: parking_lot::RwLock<HashMap<u32, ReceiverIndex>>,
    /// Reassembles inbound multi-fragment Type 0x06 messages
    /// (fed by [`Self::process_inbound_assembled`]; byte- and count-capped).
    assembler: std::sync::Mutex<FragmentAssembler>,
    /// Source of unique `SessionEntry::session_generation` values (GHST-1176 B2).
    next_session_generation: AtomicU64,
    /// Per-message plaintext cap enforced on every encrypt/decrypt entry
    /// point, including single-fragment paths that bypass the assembler
    /// (GHST-1176 B1). Mirrors the assembler's cap; test-overridable via
    /// [`Self::set_max_message_bytes_for_test`].
    max_message_bytes: AtomicUsize,
    /// Serializes every public peer/session-lifecycle mutation — `add_peer`,
    /// `remove_peer`, `set_peer_receiver_index`, `complete_ephemeral_exchange`,
    /// `update_oversight_mode`, `tick`, `accept_peer_ephemeral` and
    /// `accept_peer_setup` (whose rebuild is snapshot mode → remove → add →
    /// upgrade → store index). Internal steps use private `*_locked` bodies so
    /// a transaction never re-enters the lock. Inbound paths take it only
    /// for their delivery/reassembly commit, after AEAD and replay validation.
    /// Outbound traffic and read-only accessors never take it. Without it a mode
    /// change landing mid-rebuild is overwritten by the stale snapshot (a
    /// Blocked peer silently re-admitted), and two overlapping rebuilds can
    /// replace each other's sessions (GHST-1393 pre-merge review).
    ///
    /// Lock order: this is OUTERMOST. It is taken before any `peers` /
    /// index-table access and before the assembler mutex; no path holding the
    /// assembler or a DashMap guard ever takes it. AEAD never runs under it;
    /// inbound commit takes lifecycle → index lookup → assembler,
    /// releasing the index-table lookup before acquiring the assembler.
    lifecycle: std::sync::Mutex<()>,
    #[cfg(test)]
    before_inbound_commit: InboundCommitHook,
    #[cfg(test)]
    after_inbound_validation: InboundCommitHook,
}

// Per-manager, one-shot test seams. Callbacks are taken out of their mutex
// before invocation; production builds contain neither hooks nor callbacks.
#[cfg(test)]
type InboundCommitHook = std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>;

#[cfg(test)]
fn run_inbound_commit_hook(hook: &InboundCommitHook) {
    let callback = hook.lock().expect("inbound hook mutex poisoned").take();
    if let Some(callback) = callback {
        callback();
    }
}

/// One decrypted Type 0x06 packet plus everything the reassembly path needs to
/// validate it inside the assembler critical section (GHST-1176 B2).
struct DecryptedTypeSix {
    peer_id: PeerId,
    payload: Vec<u8>,
    action: OversightAction,
    header: TypeSixHeader,
    /// The index-table entry the packet was decrypted with; re-read under the
    /// assembler lock for the "current" generation.
    entry: Arc<SessionEntry>,
    /// Generation stamps loaded from `entry` in the same read as the decrypt.
    generation: AssemblyGeneration,
    /// Authenticated packet arrived on `next_unconfirmed` rekey epoch.
    promote_rekey: bool,
    /// Authenticated packet arrived on an unconfirmed v2 responder session.
    confirm_responder: bool,
}

/// Which epoch key slot matched an inbound packet's `receiver_index`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum InboundEpochSlot {
    Current,
    Old,
    NextUnconfirmed,
}

/// Result of feeding one raw packet to [`SessionManager::process_inbound_assembled`].
///
/// `Complete` carries a full application message (single-fragment packets and
/// the final fragment of a multi-fragment message); `FragmentBuffered` means
/// the packet authenticated but completes no message: either it was buffered until the
/// rest arrives, or it is a session confirmation ([`is_session_confirmation`]).
#[derive(Debug)]
pub enum InboundOutcome {
    /// A complete decrypted message, ready for delivery (subject to the action).
    Complete(PeerId, Vec<u8>, OversightAction),
    /// The packet was valid and there is nothing to deliver.
    FragmentBuffered(PeerId),
}

/// Message id reserved for session confirmations. Real fragmented messages count up from 0.
const CONFIRMATION_MSG_ID: u64 = u64::MAX;

/// Whether `raw` has the shape of a session confirmation: an empty Type 0x06 fragment, 0 of 2,
/// with a reserved message id.
///
/// It lets a wire v2 responder send, which it may not do until it has an authenticated packet
/// from the initiator. The packet carries no message. `layr0` versions that do not know it
/// buffer it as the start of a message that never completes, which confirms the session all the
/// same and delivers nothing.
///
/// Send it only to a peer that has sent a `0x07` itself. Responder-only peers, such as
/// `examples/webhook-bot`, refuse every fragmented packet, and some block a peer that repeats
/// one. [`SessionManager::complete_v2_handshake_resp_confirming`] enforces this.
///
/// This reads the cleartext header only. The packet is authentic once
/// [`SessionManager::process_inbound_assembled`] accepts it.
pub fn is_session_confirmation(raw: &[u8]) -> bool {
    raw.first() == Some(&(PacketType::ApplicationMessage as u8))
        && raw.len() == TYPE_SIX_HEADER_SIZE + AEAD_TAG_SIZE
        && TypeSixHeader::decode_from(raw)
            .is_ok_and(|h| h.msg_id == CONFIRMATION_MSG_ID && h.fragment == 0 && h.total == 2)
}

/// Protocol role of a party in the `session_setup` exchange.
///
/// The MAC binds this so a value computed by the *initiator* (the peer that
/// sends the first `session_setup`) can never be reinterpreted as one computed
/// by the *responder*, and vice versa — even though both sides derive the
/// identical static-static DH secret (GHST-108 anti-reflection).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupRole {
    /// The party that sends the first `session_setup`.
    Initiator,
    /// The party that replies to a received `session_setup`.
    Responder,
}

impl SetupRole {
    /// Stable wire label mixed into the MAC. Changing these strings changes the
    /// MAC and is a protocol break — the known-answer test pins them.
    fn label(self) -> &'static [u8] {
        match self {
            SetupRole::Initiator => b"initiator",
            SetupRole::Responder => b"responder",
        }
    }
}

/// HKDF salt/label that domain-separates the `session_setup` MAC key from every
/// other key derived off the same static-static DH secret. Pinned by a
/// known-answer test (GHST-111) so the derivation cannot silently drift.
const SESSION_SETUP_MAC_HKDF_LABEL: &[u8] = b"proofnet-session-setup-mac-v1";

/// HKDF `info` for the `session_setup` MAC key expansion.
const SESSION_SETUP_MAC_HKDF_INFO: &[u8] = b"session-setup-mac";

/// Domain constant prefixed onto the MAC message body.
const SESSION_SETUP_MAC_DOMAIN: &[u8] = b"proofnet-session-setup-mac-v2";

/// Version byte of the `session_setup` payload (GHST-1393).
const SESSION_SETUP_PAYLOAD_VERSION: u8 = 1;

/// Length of a v1 `session_setup` payload: `version(1) ‖ ephemeral_pub(32)`.
const SESSION_SETUP_PAYLOAD_LEN: usize = 1 + 32;

/// Encode the v1 `session_setup` payload carrying our session's ephemeral
/// X25519 public key.
fn encode_setup_payload(ephemeral: &x25519_dalek::PublicKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(SESSION_SETUP_PAYLOAD_LEN);
    out.push(SESSION_SETUP_PAYLOAD_VERSION);
    out.extend_from_slice(ephemeral.as_bytes());
    out
}

/// Decode a v1 `session_setup` payload into the sender's ephemeral public key.
///
/// Anything but exactly `version=1 ‖ 32 bytes` is rejected — there is no
/// static-only fallback (GHST-1393): a setup without an ephemeral cannot
/// produce a session that carries traffic. A non-contributory (low-order)
/// ephemeral is rejected here too, so callers refuse it at verification time,
/// before committing any peer state (it would otherwise only fail later, at
/// the upgrade DH).
pub fn decode_setup_payload(payload: &[u8]) -> Result<x25519_dalek::PublicKey> {
    if payload.len() != SESSION_SETUP_PAYLOAD_LEN {
        return Err(ProofNetError::InvalidSetupPayload(format!(
            "expected {SESSION_SETUP_PAYLOAD_LEN} bytes, got {}",
            payload.len()
        )));
    }
    if payload[0] != SESSION_SETUP_PAYLOAD_VERSION {
        return Err(ProofNetError::InvalidSetupPayload(format!(
            "unsupported version {}",
            payload[0]
        )));
    }
    let mut eph = [0u8; 32];
    eph.copy_from_slice(&payload[1..]);
    let eph = x25519_dalek::PublicKey::from(eph);
    // A low-order point makes every DH with it all-zero regardless of the
    // scalar, so one probe DH detects it.
    if !x25519_dalek::StaticSecret::from([0x42u8; 32])
        .diffie_hellman(&eph)
        .was_contributory()
    {
        return Err(ProofNetError::InvalidSetupPayload(
            "non-contributory (low-order) ephemeral".into(),
        ));
    }
    Ok(eph)
}

/// Result of [`SessionManager::accept_peer_ephemeral`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EphemeralOutcome {
    /// The session was Initial and is now Upgraded with the peer's ephemeral.
    Completed,
    /// The session is already Upgraded with this exact ephemeral (duplicate
    /// or glare echo) — no state change.
    AlreadyCurrent,
    /// The peer restarted: an Initiator-role setup carried a new ephemeral
    /// for an Upgraded session, so the session was rebuilt (fresh local
    /// ephemeral and receiver index) and completed. The caller must reply
    /// with a fresh `session_setup` and re-learn the peer's receiver index.
    Rebuilt,
}

/// Whether a session may carry outbound application traffic: only after full
/// confirmation (`Upgraded` / `Rekeying`). `Initial`, `AwaitingConfirm`,
/// `ResponderUnconfirmed`, and `Expired` cannot emit outbound application data.
fn session_carries_traffic(session: &Session) -> bool {
    session_carries_traffic_state(session.state())
}

fn session_carries_traffic_state(state: crate::types::SessionState) -> bool {
    matches!(
        state,
        crate::types::SessionState::Upgraded | crate::types::SessionState::Rekeying
    )
}

/// Whether a session may decrypt inbound application traffic. Includes
/// `ResponderUnconfirmed` so the initiator's first AEAD-authenticated packet
/// confirms the wire v2 responder session and promotes it to `Upgraded`.
fn session_accepts_inbound(session: &Session) -> bool {
    matches!(
        session.state(),
        crate::types::SessionState::Upgraded
            | crate::types::SessionState::Rekeying
            | crate::types::SessionState::ResponderUnconfirmed
    )
}

/// Derive the 32-byte `session_setup` MAC key from the static-static DH secret
/// via labeled HKDF-SHA256 (GHST-111), mirroring `crypto::mac::compute_hint_key`.
///
/// ```text
/// mac_key = HKDF-SHA256(
///     salt: b"proofnet-session-setup-mac-v1",
///     ikm:  static_shared,
///     info: b"session-setup-mac",
///     len:  32
/// )
/// ```
///
/// Using the HKDF output (rather than `static_shared` directly) keeps the MAC
/// key cryptographically separated from the AEAD/session keys derived in
/// `crypto::kdf`.
fn derive_setup_mac_key(static_shared: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(SESSION_SETUP_MAC_HKDF_LABEL), static_shared);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(SESSION_SETUP_MAC_HKDF_INFO, key.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

/// Build the HMAC instance for a `session_setup` MAC, bound to role + the
/// ordered party identities + receiver index (GHST-108).
///
/// Byte layout of the HMAC message:
/// ```text
/// "proofnet-session-setup-mac-v2" ‖ ":" ‖ role_label ‖ ":"
///   ‖ initiator_static_pub[32] ‖ responder_static_pub[32]
///   ‖ receiver_index_le[4] ‖ producer_ephemeral_pub[32]
///   [‖ answered_initiator_ephemeral_pub[32]]   (Responder role only)
/// ```
///
/// The producer's ephemeral is bound so the relay cannot swap it (GHST-1393).
/// A Responder additionally binds the initiator ephemeral it is answering, so
/// an initiator only ever completes with a reply to its *current* session —
/// a stale reply from before a restart fails the MAC instead of producing
/// mismatched keys.
/// where `role_label` is `"initiator"`/`"responder"` for the party that
/// *produced* this MAC, and the two static X25519 public keys are always laid
/// out initiator-first. Because the identity ordering is keyed to the
/// producer's role, a MAC minted in one direction cannot verify in the other
/// even though `static_shared` is symmetric.
fn setup_mac_instance(
    static_shared: &[u8; 32],
    producer_role: SetupRole,
    producer_static_pub: &[u8; 32],
    counterparty_static_pub: &[u8; 32],
    receiver_index: u32,
    producer_ephemeral: &[u8; 32],
    answered_ephemeral: Option<&[u8; 32]>,
) -> Hmac<Sha256> {
    let (initiator_pub, responder_pub) = match producer_role {
        SetupRole::Initiator => (producer_static_pub, counterparty_static_pub),
        SetupRole::Responder => (counterparty_static_pub, producer_static_pub),
    };
    let mac_key = derive_setup_mac_key(static_shared);
    let mut mac =
        Hmac::<Sha256>::new_from_slice(mac_key.as_ref()).expect("HMAC can accept any key size");
    mac.update(SESSION_SETUP_MAC_DOMAIN);
    mac.update(b":");
    mac.update(producer_role.label());
    mac.update(b":");
    mac.update(initiator_pub);
    mac.update(responder_pub);
    mac.update(&receiver_index.to_le_bytes());
    mac.update(producer_ephemeral);
    if let Some(answered) = answered_ephemeral {
        mac.update(answered);
    }
    mac
}

/// Select the wire protocol version to speak with a peer advertising
/// `peer_wire_versions` (R5).
///
/// - If the peer advertises wire version `>= 2`, selects `2` (and the caller
///   MUST NOT fall back to `0x01`).
/// - Otherwise, fails closed with [`ProofNetError::DowngradeRejected`] when
///   `require_pq` is true, or selects `1` for backward compatibility.
pub fn select_wire_version(peer_wire_versions: &[u16], require_pq: bool) -> Result<u16> {
    if peer_wire_versions.iter().any(|&v| v >= WIRE_VERSION_2) {
        return Ok(WIRE_VERSION_2);
    }
    if require_pq {
        return Err(ProofNetError::DowngradeRejected(
            "peer does not advertise wire v2 and require_pq is enabled".into(),
        ));
    }
    Ok(WIRE_VERSION_1)
}

/// Packets of one message, each encrypted when the iterator reaches it.
/// See [`SessionManager::outbound_fragments`].
pub struct OutboundFragments<'a> {
    manager: &'a SessionManager,
    peer_id: PeerId,
    session: Arc<Session>,
    payload: &'a [u8],
    chunk_size: usize,
    msg_id: u64,
    next: u16,
    total: u16,
}

impl OutboundFragments<'_> {
    fn encrypt_next(&self) -> Result<EncryptedPayload> {
        let peer = self
            .manager
            .peers
            .get(&self.peer_id.0)
            .ok_or(ProofNetError::PeerNotFound(self.peer_id.0))?;
        if !Arc::ptr_eq(&peer.session, &self.session) {
            return Err(ProofNetError::SessionNotEstablished(self.peer_id.0));
        }
        let start = usize::from(self.next) * self.chunk_size;
        let end = (start + self.chunk_size).min(self.payload.len());
        SessionManager::encrypt_type_six(
            &peer.session,
            self.peer_id,
            self.msg_id,
            self.next,
            self.total,
            &self.payload[start..end],
        )
    }
}

impl Iterator for OutboundFragments<'_> {
    type Item = Result<EncryptedPayload>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next == self.total {
            return None;
        }
        let packet = self.encrypt_next();
        // A message missing one packet is useless, so an error is the last item.
        self.next = if packet.is_ok() {
            self.next + 1
        } else {
            self.total
        };
        Some(packet)
    }
}

impl SessionManager {
    /// Create a new session manager with the given X25519 identity.
    pub fn new(identity: IdentityKeypair) -> Self {
        Self::new_with_config(identity, SessionConfig::default(), false)
    }

    /// Create a new session manager with explicit `require_pq` policy.
    pub fn with_require_pq(identity: IdentityKeypair, require_pq: bool) -> Self {
        Self::new_with_config(identity, SessionConfig::default(), require_pq)
    }

    /// Create a new session manager with custom session timing config and
    /// `require_pq` policy.
    pub fn new_with_config(
        identity: IdentityKeypair,
        session_config: SessionConfig,
        require_pq: bool,
    ) -> Self {
        Self::new_with_clock(identity, session_config, require_pq, Arc::new(SystemClock))
    }

    /// Create a new session manager with an explicit [`SessionClock`] (for
    /// deterministic simulation and testing).
    pub fn new_with_clock(
        identity: IdentityKeypair,
        session_config: SessionConfig,
        require_pq: bool,
        clock: Arc<dyn SessionClock>,
    ) -> Self {
        Self {
            index_table: IndexTable::new(),
            peers: dashmap::DashMap::new(),
            identity: parking_lot::RwLock::new(Arc::new(identity)),
            session_config,
            clock,
            v2_handshake_counter: AtomicU64::new(0),
            require_pq: AtomicBool::new(require_pq),
            message_contract: AtomicBool::new(false),
            peer_version_pins: parking_lot::RwLock::new(HashMap::new()),
            pubkey_version_pins: parking_lot::RwLock::new(HashMap::new()),
            last_v2_init_counter: parking_lot::RwLock::new(HashMap::new()),
            v2_initiators: parking_lot::RwLock::new(HashSet::new()),
            last_counter_regression_warn: parking_lot::RwLock::new(HashMap::new()),
            counter_regression_warn_count: AtomicU64::new(0),
            pending_v2_candidates: parking_lot::RwLock::new(HashMap::new()),
            assembler: std::sync::Mutex::new(FragmentAssembler::new(DEFAULT_MAX_IN_PROGRESS)),
            next_session_generation: AtomicU64::new(1),
            max_message_bytes: AtomicUsize::new(MAX_MESSAGE_BYTES),
            lifecycle: std::sync::Mutex::new(()),
            #[cfg(test)]
            before_inbound_commit: std::sync::Mutex::new(None),
            #[cfg(test)]
            after_inbound_validation: std::sync::Mutex::new(None),
        }
    }

    fn static_identity(&self) -> Arc<IdentityKeypair> {
        Arc::clone(&self.identity.read())
    }

    /// Replace the static X25519 key used by every later handshake.
    ///
    /// Sessions that exist already keep the key they were made with and stay usable. End them
    /// with [`Self::drain_peer`] or [`Self::remove_peer`]. The old key is zeroized when the last
    /// handshake that is still using it finishes.
    pub fn set_static_identity(&self, identity: IdentityKeypair) {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        *self.identity.write() = Arc::new(identity);
    }

    /// Allocate the next strictly monotonic wire v2 handshake counter for this manager.
    fn next_v2_handshake_counter(&self) -> Result<Counter> {
        next_v2_handshake_counter_from(&self.v2_handshake_counter, self.clock.unix_micros())
    }

    /// Export this manager's highest emitted wire v2 handshake counter so an
    /// embedder can persist it across restarts and prevent clock-step-back
    /// lockout (P2-D).
    pub fn export_v2_handshake_counter(&self) -> u64 {
        self.v2_handshake_counter.load(Ordering::Acquire)
    }

    /// Import a persisted wire v2 handshake counter floor (monotonically
    /// advances the local counter so future `0x07` packets stay strictly above
    /// `floor` even if the wall clock stepped backward across restart, P2-D).
    pub fn import_v2_handshake_counter(&self, floor: u64) {
        self.v2_handshake_counter.fetch_max(floor, Ordering::AcqRel);
    }

    /// Inspect the current [`SessionState`] for a peer, if present.
    pub fn peer_session_state(&self, peer_id: PeerId) -> Option<SessionState> {
        self.peers.get(&peer_id.0).map(|p| p.session.state())
    }

    /// Returns `true` if `index` is currently routed in this manager's `index_table`.
    pub fn has_route(&self, index: ReceiverIndex) -> bool {
        self.index_table.lookup(index).is_some()
    }

    /// Returns `true` if the peer's wire v2 session recently completed a rekey
    /// as initiator and has not yet received traffic proving the responder
    /// promoted the new epoch.
    pub fn needs_rekey_confirmation(&self, peer_id: PeerId) -> bool {
        self.peers
            .get(&peer_id.0)
            .is_some_and(|p| p.session.needs_rekey_confirmation())
    }

    /// Number of rate-limited `HandshakeCounterRegression` warnings emitted by
    /// this manager (P2-D observability).
    pub fn counter_regression_warn_count(&self) -> u64 {
        self.counter_regression_warn_count.load(Ordering::Relaxed)
    }

    /// Configure whether wire v1 handshakes fail closed (`require_pq`).
    pub fn set_require_pq(&self, require_pq: bool) {
        self.require_pq.store(require_pq, Ordering::Release);
    }

    /// Whether wire v1 handshakes are unconditionally rejected.
    pub fn require_pq(&self) -> bool {
        self.require_pq.load(Ordering::Acquire)
    }

    /// Inspect the responder/peer wire-version pin state for a DID.
    pub fn peer_wire_state(&self, peer_did: &str) -> PeerWireVersionState {
        self.peer_version_pins
            .read()
            .get(peer_did)
            .copied()
            .unwrap_or(PeerWireVersionState::Unknown)
    }

    /// Inspect the wire-version pin state keyed by static X25519 public key.
    pub fn pubkey_wire_state(&self, peer_pub: &PublicKey) -> PeerWireVersionState {
        self.pubkey_version_pins
            .read()
            .get(peer_pub.as_bytes())
            .copied()
            .unwrap_or(PeerWireVersionState::Unknown)
    }

    /// Sticky transition to `V2Pinned` after a successful wire v2 handshake (R5).
    pub fn pin_peer_v2(&self, peer_did: Option<&str>, peer_pub: Option<&PublicKey>) {
        if let Some(did) = peer_did {
            self.peer_version_pins
                .write()
                .insert(did.to_string(), PeerWireVersionState::V2Pinned);
        }
        if let Some(pk) = peer_pub {
            self.pubkey_version_pins
                .write()
                .insert(*pk.as_bytes(), PeerWireVersionState::V2Pinned);
        }
    }

    /// Record a successful wire v1 handshake (`Unknown -> V1Only`; never weakens `V2Pinned`).
    pub fn record_v1_handshake(&self, peer_did: Option<&str>, peer_pub: &PublicKey) {
        if let Some(did) = peer_did {
            self.peer_version_pins
                .write()
                .entry(did.to_string())
                .or_insert(PeerWireVersionState::V1Only);
        }
        self.pubkey_version_pins
            .write()
            .entry(*peer_pub.as_bytes())
            .or_insert(PeerWireVersionState::V1Only);
    }

    /// Enforce R5 downgrade policy before admitting any wire v1 (`0x01` / legacy
    /// `session_setup`) handshake. Fails closed if `require_pq` is enabled or if
    /// the peer DID or static public key is already pinned to wire v2.
    pub fn check_v1_allowed(&self, peer_did: Option<&str>, peer_pub: &PublicKey) -> Result<()> {
        if self.require_pq() {
            return Err(ProofNetError::DowngradeRejected(
                "require_pq is enabled; wire v1 handshake rejected".into(),
            ));
        }
        if let Some(did) = peer_did {
            if self.peer_wire_state(did) == PeerWireVersionState::V2Pinned {
                return Err(ProofNetError::DowngradeRejected(format!(
                    "peer {did} is pinned to wire v2; wire v1 rejected"
                )));
            }
        }
        if self.pubkey_wire_state(peer_pub) == PeerWireVersionState::V2Pinned {
            return Err(ProofNetError::DowngradeRejected(
                "peer static key is pinned to wire v2; wire v1 rejected".into(),
            ));
        }
        Ok(())
    }

    /// Export all `V2Pinned` DID and static-public-key entries as typed
    /// `(VersionPinKey, min_wire)` pairs for persistence across restarts
    /// (KTD3, P1-A). Persisting both tables through one typed key makes
    /// unpersisted pubkey pins impossible.
    pub fn export_version_pins(&self) -> Vec<(VersionPinKey, u16)> {
        let mut pins: Vec<(VersionPinKey, u16)> = self
            .peer_version_pins
            .read()
            .iter()
            .filter(|(_, state)| **state == PeerWireVersionState::V2Pinned)
            .map(|(did, _)| (VersionPinKey::Did(did.clone()), WIRE_VERSION_2))
            .collect();
        pins.extend(
            self.pubkey_version_pins
                .read()
                .iter()
                .filter(|(_, state)| **state == PeerWireVersionState::V2Pinned)
                .map(|(pk, _)| (VersionPinKey::PublicKey(*pk), WIRE_VERSION_2)),
        );
        pins.sort();
        pins
    }

    /// Import persisted `(VersionPinKey, min_wire)` pins (any `min_wire >= 2`
    /// pins the corresponding DID or static public key to `V2Pinned`, P1-A).
    pub fn import_version_pins(&self, pins: impl IntoIterator<Item = (VersionPinKey, u16)>) {
        let mut did_table = self.peer_version_pins.write();
        let mut pk_table = self.pubkey_version_pins.write();
        for (key, min_wire) in pins {
            if min_wire >= WIRE_VERSION_2 {
                match key {
                    VersionPinKey::Did(did) => {
                        did_table.insert(did, PeerWireVersionState::V2Pinned);
                    }
                    VersionPinKey::PublicKey(pk) => {
                        pk_table.insert(pk, PeerWireVersionState::V2Pinned);
                    }
                }
            }
        }
    }

    /// Return the negotiated wire version (`1` or `2`) for an active peer session.
    pub fn session_wire_version(&self, peer_id: PeerId) -> Option<u16> {
        self.peers.get(&peer_id.0).map(|p| p.session.wire_version())
    }

    /// Whether to offer and accept the message contract in every handshake from now on. Off by
    /// default; only an embedder that decodes [`crate::message::contract::Frame`]s may turn it on.
    pub fn set_message_contract(&self, enabled: bool) {
        self.message_contract.store(enabled, Ordering::Release);
    }

    /// Whether the peer's current session negotiated [`crate::message::contract`].
    pub fn session_has_message_contract(&self, peer_id: PeerId) -> bool {
        self.peers
            .get(&peer_id.0)
            .is_some_and(|p| p.session.has_message_contract())
    }

    /// Lower the per-message cap on BOTH the single-fragment paths and the
    /// assembler so over-cap behaviour is testable without 16 MiB payloads.
    #[cfg(test)]
    fn set_max_message_bytes_for_test(&self, max: usize) {
        self.max_message_bytes.store(max, Ordering::Relaxed);
        self.assembler
            .lock()
            .expect("assembler mutex poisoned")
            .set_max_message_bytes(max);
    }

    /// Enforce the per-message cap on a plaintext (GHST-1176 B1). Applied at
    /// every encrypt entry point and to every decrypted payload, so the
    /// single-fragment paths that never reach the assembler are covered.
    fn check_message_cap(&self, len: usize) -> Result<()> {
        let max = self.max_message_bytes.load(Ordering::Relaxed);
        if len > max {
            return Err(ProofNetError::MessageTooLarge { size: len, max });
        }
        Ok(())
    }

    /// Override the inbound reassembly retained-bytes budget (constrained
    /// deployments and tests). See `FragmentAssembler::set_max_retained_bytes`.
    ///
    /// # Panics
    /// Panics if `max_retained_bytes` is zero.
    pub fn set_fragment_reassembly_budget(&self, max_retained_bytes: usize) {
        self.assembler
            .lock()
            .expect("assembler mutex poisoned")
            .set_max_retained_bytes(max_retained_bytes);
    }

    /// Number of committed peers in the outbound table.
    ///
    /// Observability hook for slot-accounting assertions (GHST-107): a
    /// rejected `session_setup` must not change this count.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Add a peer by their static X25519 public key and assign a `PeerId`.
    ///
    /// Derives initial session keys from a static-static DH, allocates a
    /// receiver index, and inserts the session into the index table.
    ///
    /// `oversight_mode` controls per-peer policy enforcement on inbound messages:
    /// Blocked→Drop, Gated→Queue, Monitored→Log, Autonomous→Allow.
    ///
    /// Serialized with the other peer-lifecycle mutations via `lifecycle`.
    pub fn add_peer(
        &self,
        peer_public_key: &PublicKey,
        peer_id: PeerId,
        oversight_mode: OversightMode,
    ) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        self.add_peer_locked_inner(peer_public_key, None, peer_id, oversight_mode)
    }

    /// Add a v1 peer while also enforcing any DID-level `V2Pinned` downgrade
    /// pin alongside the static-public-key pin (P1-A).
    pub fn add_peer_with_did(
        &self,
        peer_public_key: &PublicKey,
        peer_did: &str,
        peer_id: PeerId,
        oversight_mode: OversightMode,
    ) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        self.add_peer_locked_inner(peer_public_key, Some(peer_did), peer_id, oversight_mode)
    }

    /// [`Self::add_peer`] body; caller holds `lifecycle`.
    fn add_peer_locked(
        &self,
        peer_public_key: &PublicKey,
        peer_id: PeerId,
        oversight_mode: OversightMode,
    ) -> Result<()> {
        self.add_peer_locked_inner(peer_public_key, None, peer_id, oversight_mode)
    }

    fn add_peer_locked_inner(
        &self,
        peer_public_key: &PublicKey,
        peer_did: Option<&str>,
        peer_id: PeerId,
        oversight_mode: OversightMode,
    ) -> Result<()> {
        if self.peers.contains_key(&peer_id.0) {
            return Err(ProofNetError::Config(
                "peer already exists - remove before re-adding".into(),
            ));
        }

        // The lifecycle mutex serializes the capacity check with insertion,
        // removal and rebuild. Reject before KDF/index allocation or SDK maps.
        if self.peers.len() >= 1024 {
            return Err(ProofNetError::Config(
                "peer session capacity exhausted (1024)".into(),
            ));
        }

        // Enforce R5 downgrade resistance before allocating any v1 state.
        self.check_v1_allowed(peer_did, peer_public_key)?;

        let identity = self.static_identity();
        // Derive initial keys (rejects a non-contributory peer public key)
        let (initial_keys, _phase) =
            kdf::derive_initial_keys(identity.secret(), identity.public_key(), peer_public_key)?;

        // Allocate a receiver index
        let our_recv_idx = self.index_table.allocate()?;

        // Create the session
        let session = Arc::new(Session::new_initial_with_clock(
            identity.secret(),
            *identity.public_key(),
            *peer_public_key,
            initial_keys,
            our_recv_idx,
            &self.session_config,
            Arc::clone(&self.clock),
        )?);

        // Insert into index table (inbound: receiver_index -> session)
        let session_generation = self.next_session_generation.fetch_add(1, Ordering::AcqRel);
        let entry = Arc::new(SessionEntry::new(
            Arc::clone(&session),
            peer_id,
            oversight_mode,
            session_generation,
        ));
        self.index_table.insert(our_recv_idx, entry)?;

        // Insert into peers map (outbound: PeerId -> session)
        // For the initial state, `their_receiver_index` is unknown (ReceiverIndex::NONE).
        // The peer will learn our receiver index from our packets and we'll learn theirs
        // from their packets. For a standalone two-party scenario where both sides
        // add each other, we can derive their receiver index from the peer's perspective.
        self.peers.insert(
            peer_id.0,
            PeerSession {
                session,
                next_msg_id: AtomicU64::new(0),
            },
        );

        // W1 (GHST-1165 follow-up): the assembler is keyed by (PeerId, msg_id),
        // so a partial reassembly left over from a previous session under this
        // PeerId must never be completed by fragments encrypted under the new
        // session (a restarted peer's fresh msg_id counter collides with the
        // old partial and would splice two plaintexts). `remove_peer` flushes
        // too; flushing again here covers any re-add that skipped removal.
        // The new entry already carries a fresh session generation, so no
        // bump is needed here — a stale decrypt from any earlier entry can
        // never match it (GHST-1176 B2).
        self.flush_assembler_for(peer_id, None);

        Ok(())
    }

    /// Drop every partial reassembly for `peer_id`, optionally bumping one of
    /// the entry's generation counters first — BOTH inside the assembler
    /// critical section (GHST-1176 B2). Called at the session-replacement
    /// seams (`add_peer` / `remove_peer`) and on oversight mode flips
    /// (`update_oversight_mode`).
    ///
    /// Lock order (the only order in this file): assembler mutex → generation
    /// atomics. Writers take the assembler lock, bump the generation, flush,
    /// release. Readers (`process_inbound_assembled`) take the assembler lock,
    /// then load the entry's current generation and compare it with the stamp
    /// captured at decrypt. Because the bump and the flush happen under the
    /// same lock hold, no insert can land between them; because the load
    /// happens after the lock is acquired, an insert either sees the pre-bump
    /// generation AND runs before the flush (so the flush removes it) or sees
    /// the post-bump generation AND is rejected as stale. No path holds the
    /// assembler lock while acquiring the `peers` DashMap or the index table's
    /// write side (both are touched before the lock in every caller), so the
    /// order cannot invert into a deadlock.
    fn flush_assembler_for(&self, peer_id: PeerId, bump: Option<&AtomicU64>) {
        let mut assembler = self.assembler.lock().expect("assembler mutex poisoned");
        if let Some(counter) = bump {
            counter.fetch_add(1, Ordering::AcqRel);
        }
        assembler.flush_peer(peer_id);
    }

    /// Remove a peer, cleaning up both index-table and peer-map entries.
    ///
    /// Removes the inbound path (index table) first so that packets from the
    /// removed peer fail at decryption immediately, then removes the outbound
    /// path (peers map). The index-table entry enters a cooling period (handled
    /// by `IndexTable::remove`) before the receiver index is freed for reuse.
    ///
    /// Serialized with the other peer-lifecycle mutations via `lifecycle`.
    pub fn remove_peer(&self, peer_id: PeerId) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        self.remove_peer_locked(peer_id)
    }

    /// Stop sending to a peer under its current session, but keep decrypting what the peer
    /// sends under it for `window`.
    ///
    /// Use this when either side has replaced its static key: messages that are already on
    /// their way still arrive, and the next message out needs a new handshake. The same
    /// `peer_id` can start or accept that handshake at once. [`Self::tick`] ends the drain, and
    /// [`Self::remove_peer`] ends it early.
    ///
    /// Returns whether a session is now draining. A session that never carried traffic is
    /// removed instead.
    pub fn drain_peer(&self, peer_id: PeerId, window: Duration) -> bool {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        let carries_traffic = self
            .peers
            .get(&peer_id.0)
            .is_some_and(|peer| session_accepts_inbound(&peer.session));
        if !carries_traffic {
            // `PeerNotFound` only says that there was no session to end.
            let _ = self.remove_peer_locked(peer_id);
            return false;
        }
        let until = self.clock.monotonic_now() + window;
        for (_, entry) in self
            .index_table
            .iter()
            .filter(|(_, e)| e.peer_id == peer_id)
        {
            entry.superseded.store(true, Ordering::Release);
            entry.is_candidate.store(false, Ordering::Release);
            entry.draining_until.lock().get_or_insert(until);
        }
        self.pending_v2_candidates.write().remove(&peer_id.0);
        self.peers.remove(&peer_id.0);
        true
    }

    /// Remove a peer only if its current session has expired, returning whether
    /// it was removed.
    ///
    /// Use this to act on an expiry reported by [`Self::tick`]: a handshake
    /// accepted since that tick may already have replaced the expired session.
    pub fn remove_peer_if_expired(&self, peer_id: PeerId) -> Result<bool> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        if self.peer_session_state(peer_id) != Some(SessionState::Expired) {
            return Ok(false);
        }
        self.remove_peer_locked(peer_id)?;
        Ok(true)
    }

    /// [`Self::remove_peer`] body; caller holds `lifecycle`.
    fn remove_peer_locked(&self, peer_id: PeerId) -> Result<()> {
        self.remove_sessions_locked(peer_id, true)
    }

    fn remove_sessions_locked(&self, peer_id: PeerId, including_draining: bool) -> Result<()> {
        // Collect every index-table mapping belonging to this peer (active, old
        // retained, or pending rekey) so no stale entry can outlive removal.
        let matching: Vec<(ReceiverIndex, Arc<SessionEntry>)> = self
            .index_table
            .iter()
            .filter(|(_, entry)| {
                entry.peer_id == peer_id && (including_draining || !entry.is_draining())
            })
            .collect();
        let removed_entry = matching.first().map(|(_, e)| Arc::clone(e));
        for (recv_idx, _) in matching {
            self.index_table.remove(recv_idx);
        }
        self.pending_v2_candidates.write().remove(&peer_id.0);

        // Remove outbound path; fail if peer was never added. A draining session has none.
        if self.peers.remove(&peer_id.0).is_none() && removed_entry.is_none() {
            return Err(ProofNetError::PeerNotFound(peer_id.0));
        }

        // W1 (GHST-1165 follow-up): drop partial reassemblies so no fragment
        // of the removed session can complete against a replacement session.
        // GHST-1176 B2: bump the removed entry's session generation under the
        // same lock hold so a decrypt captured from it before removal is
        // rejected as stale if it tries to insert after this flush.
        self.flush_assembler_for(
            peer_id,
            removed_entry.as_ref().map(|e| &e.session_generation),
        );

        Ok(())
    }

    /// Set the receiver index that the peer assigned to us (learned from their packets).
    ///
    /// This must be called before `prepare_outbound` will produce valid packets
    /// that the peer can decrypt. In a two-party test scenario, call this with the
    /// receiver index that the other `SessionManager` allocated for this peer.
    ///
    /// GHST-1166 B4: `ReceiverIndex::NONE` (0) is the reserved "not yet
    /// learned" sentinel — storing it would clobber any learned index and
    /// leave a session that reports setup-complete but can never send, so it
    /// is rejected here centrally with [`ProofNetError::InvalidReceiverIndex`].
    /// An unknown `peer_id` returns [`ProofNetError::PeerNotFound`] instead of
    /// silently no-opping.
    pub fn set_peer_receiver_index(
        &self,
        peer_id: PeerId,
        their_recv_idx: ReceiverIndex,
    ) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        self.set_peer_receiver_index_locked(peer_id, their_recv_idx)
    }

    /// [`Self::set_peer_receiver_index`] body; caller holds `lifecycle`.
    fn set_peer_receiver_index_locked(
        &self,
        peer_id: PeerId,
        their_recv_idx: ReceiverIndex,
    ) -> Result<()> {
        if their_recv_idx == ReceiverIndex::NONE {
            return Err(ProofNetError::InvalidReceiverIndex(their_recv_idx.0));
        }
        let entry = self
            .peers
            .get(&peer_id.0)
            .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
        entry.session.set_their_receiver_index(their_recv_idx);
        Ok(())
    }

    /// The peer ephemeral our current session for `peer_id` completed with,
    /// if it has upgraded. Lets a responder confirm its session still answers
    /// the setup it is about to reply to (GHST-1393).
    pub fn their_ephemeral_for_peer(&self, peer_id: PeerId) -> Option<x25519_dalek::PublicKey> {
        self.peers
            .get(&peer_id.0)
            .and_then(|peer| peer.session.their_ephemeral_public())
    }

    /// Receiver index the peer assigned to us, if learned.
    ///
    /// Distinct from [`Self::receiver_index_for_peer`], which returns the
    /// locally allocated index set unconditionally at `add_peer`.
    pub fn their_receiver_index_for_peer(&self, peer_id: PeerId) -> Option<ReceiverIndex> {
        self.peers.get(&peer_id.0).map(|entry| {
            entry
                .session
                .their_receiver_index()
                .unwrap_or(ReceiverIndex::NONE)
        })
    }

    /// Return the current active receiver index allocated for a given peer.
    ///
    /// This is the index the peer should put in the `receiver_index` field of
    /// packets they send to us.
    pub fn receiver_index_for_peer(&self, peer_id: PeerId) -> Option<ReceiverIndex> {
        self.peers
            .get(&peer_id.0)
            .map(|peer| peer.session.our_receiver_index())
    }

    /// Return our current ephemeral public key and receiver index for a peer.
    pub fn initiate_ephemeral_exchange(
        &self,
        peer_id: PeerId,
    ) -> Option<(x25519_dalek::PublicKey, ReceiverIndex)> {
        let peer = self.peers.get(&peer_id.0)?;
        let our_ephemeral_public = peer.session.our_ephemeral_public()?;
        let our_receiver_index = self.receiver_index_for_peer(peer_id)?;
        Some((our_ephemeral_public, our_receiver_index))
    }

    /// Complete an authenticated ephemeral upgrade for the peer session.
    ///
    /// Serialized with the other peer-lifecycle mutations via `lifecycle`.
    pub fn complete_ephemeral_exchange(
        &self,
        peer_id: PeerId,
        their_ephemeral: x25519_dalek::PublicKey,
    ) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        self.complete_ephemeral_exchange_locked(peer_id, their_ephemeral)
    }

    /// [`Self::complete_ephemeral_exchange`] body; caller holds `lifecycle`.
    fn complete_ephemeral_exchange_locked(
        &self,
        peer_id: PeerId,
        their_ephemeral: x25519_dalek::PublicKey,
    ) -> Result<()> {
        let peer = self
            .peers
            .get(&peer_id.0)
            .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
        peer.session.upgrade_with_ephemeral(their_ephemeral)
    }

    /// Update a peer's oversight mode at runtime without tearing down the session.
    ///
    /// This is an atomic store — safe to call from any thread while the session
    /// is actively processing packets. The new mode takes effect on the next
    /// `process_inbound` call for this peer.
    ///
    /// The peer's in-flight fragment assemblies are flushed (GHST-1166 round-4):
    /// a partial message started under the old mode must never complete under —
    /// or around — the new one. Without the flush, fragments accepted before a
    /// flip to a stricter mode could still complete after it (a Blocked-window
    /// gap), and an Allow→Gated→Allow round-trip would look like no change to
    /// the assembler's creation-time action binding (equality, not epoch).
    pub fn update_oversight_mode(&self, peer_id: PeerId, mode: OversightMode) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        if !self.peers.contains_key(&peer_id.0) {
            return Err(ProofNetError::PeerNotFound(peer_id.0));
        }
        let mut seen = HashSet::new();
        let entries: Vec<Arc<SessionEntry>> = self
            .index_table
            .iter()
            .filter_map(|(_, entry)| {
                if entry.peer_id == peer_id && seen.insert(Arc::as_ptr(&entry) as usize) {
                    Some(entry)
                } else {
                    None
                }
            })
            .collect();
        if entries.is_empty() {
            return Err(ProofNetError::PeerNotFound(peer_id.0));
        }
        for entry in &entries {
            entry.set_oversight_mode(mode);
        }
        // Kill partial reassemblies started under the previous mode — same
        // flush the other session-boundary seams (`add_peer` / `remove_peer`)
        // perform — and bump every routed entry's policy generation inside the
        // same assembler lock hold so any decrypt (active, parked candidate, or
        // superseded) paused across this call — including A -> B -> A — is
        // rejected as stale (GHST-1176 B2).
        let mut assembler = self.assembler.lock().expect("assembler mutex poisoned");
        for entry in &entries {
            entry.policy_generation.fetch_add(1, Ordering::AcqRel);
        }
        assembler.flush_peer(peer_id);
        Ok(())
    }

    /// Read a peer's current oversight mode. Returns `None` for an unknown peer.
    ///
    /// Closes the write-only gap left by [`Self::update_oversight_mode`]
    /// (GHST-551): the per-peer mode can now be observed, not just set. Reads
    /// the same `AtomicU8` `update_oversight_mode` writes, so it always
    /// reflects the most recently stored value.
    pub fn get_oversight_mode(&self, peer_id: PeerId) -> Option<OversightMode> {
        let recv_idx = self.receiver_index_for_peer(peer_id)?;
        let entry = self.index_table.lookup(recv_idx)?;
        Some(entry.oversight_mode())
    }

    /// List every tracked peer's current oversight mode as `(PeerId, mode)`.
    ///
    /// Pairs with [`Self::get_oversight_mode`] so the full per-peer oversight
    /// state is observable, not just mutable (GHST-551). Iteration order is
    /// unspecified (it follows the index table).
    pub fn list_oversight_modes(&self) -> Vec<(PeerId, OversightMode)> {
        self.index_table
            .iter()
            .map(|(_, entry)| (entry.peer_id, entry.oversight_mode()))
            .collect()
    }

    /// Whether the peer session has moved beyond the initial static-static DH state.
    pub fn is_session_upgraded(&self, peer_id: PeerId) -> bool {
        self.peers
            .get(&peer_id.0)
            .map(|peer| session_carries_traffic(&peer.session))
            .unwrap_or(false)
    }

    /// Decrypt an inbound packet. Returns `(PeerId, decrypted_payload, OversightAction)`.
    ///
    /// Supports Type 0x02 (Data) and Type 0x06 (ApplicationMessage) packets.
    /// Performs receiver-index lookup, AEAD decryption, replay checking, and
    /// oversight policy evaluation. The caller must act on the `OversightAction`:
    /// Allow → deliver, Log → deliver + log, Queue → hold for human approval,
    /// Drop → discard silently.
    ///
    /// Concurrency: fast-path delivery commits under the lifecycle and assembler
    /// locks, in that order. The captured entry must still be installed at the
    /// receiver index and its session/policy generation must be unchanged.
    /// Removal, replacement, or a policy update completed before this commit
    /// rejects the in-flight plaintext; a transition after the commit applies
    /// to subsequent receives. The returned action belongs to the validated
    /// policy snapshot. AEAD and replay validation run outside these locks.
    pub fn process_inbound(&self, raw: &[u8]) -> Result<(PeerId, Vec<u8>, OversightAction)> {
        if raw.is_empty() {
            return Err(ProofNetError::PacketTooShort {
                expected: 1,
                actual: 0,
            });
        }

        let ptype = PacketType::try_from(raw[0])?;

        match ptype {
            PacketType::Data => self.process_type_two(raw),
            PacketType::ApplicationMessage => {
                // A fragment of a larger message is NOT a complete message —
                // delivering it here would hand the caller a silently
                // truncated payload. Reassembly lives in
                // `process_inbound_assembled`. Rejected from the cleartext
                // header, before AEAD or replay-window state is touched.
                if raw.len() >= TYPE_SIX_HEADER_SIZE {
                    let header = TypeSixHeader::decode_from(raw)?;
                    if header.total == 0 {
                        return Err(ProofNetError::FragmentReassembly(
                            "total fragment count cannot be zero".into(),
                        ));
                    }
                    if header.total > 1 {
                        return Err(ProofNetError::FragmentReassembly(format!(
                            "multi-fragment packet (fragment {}/{}) requires process_inbound_assembled",
                            header.fragment, header.total
                        )));
                    }
                }
                let d = self.decrypt_type_six(raw)?;
                self.commit_inbound(
                    &d.entry,
                    d.header.receiver_index,
                    d.generation,
                    d.payload,
                    d.action,
                    d.promote_rekey,
                    d.confirm_responder,
                )
            }
            _ => Err(ProofNetError::UnknownPacketType(raw[0])),
        }
    }

    /// Decrypt an inbound packet, reassembling multi-fragment Type 0x06
    /// messages before delivery.
    ///
    /// Same authentication/replay/oversight semantics as
    /// [`Self::process_inbound`], plus inbound reassembly: fragments produced
    /// by [`Self::prepare_outbound_fragmented`] are buffered (byte- and
    /// count-capped, see `message::fragment::FragmentAssembler`) and the
    /// complete message is returned once the final fragment arrives.
    /// Retransmitted (duplicate) fragments are rejected by the per-session
    /// replay window before reaching the assembler; reordered fragments
    /// within the replay window assemble normally.
    pub fn process_inbound_assembled(&self, raw: &[u8]) -> Result<InboundOutcome> {
        if raw.is_empty() {
            return Err(ProofNetError::PacketTooShort {
                expected: 1,
                actual: 0,
            });
        }

        match PacketType::try_from(raw[0])? {
            PacketType::Data => {
                let (peer_id, payload, action) = self.process_type_two(raw)?;
                Ok(InboundOutcome::Complete(peer_id, payload, action))
            }
            PacketType::ApplicationMessage => {
                let d = self.decrypt_type_six(raw)?;
                // Oversight Drop skipped AEAD entirely — nothing to assemble.
                // Single-fragment payloads were cap-checked in decrypt_type_six
                // (GHST-1176 B1) and bypass the assembler.
                if d.action == OversightAction::Drop || d.header.total == 1 {
                    let (peer_id, payload, action) = self.commit_inbound(
                        &d.entry,
                        d.header.receiver_index,
                        d.generation,
                        d.payload,
                        d.action,
                        d.promote_rekey,
                        d.confirm_responder,
                    )?;
                    return Ok(InboundOutcome::Complete(peer_id, payload, action));
                }
                if is_session_confirmation(raw) {
                    let (peer_id, _, _) = self.commit_inbound(
                        &d.entry,
                        d.header.receiver_index,
                        d.generation,
                        d.payload,
                        d.action,
                        d.promote_rekey,
                        d.confirm_responder,
                    )?;
                    return Ok(InboundOutcome::FragmentBuffered(peer_id));
                }
                // total == 0 is structurally invalid — reject it here exactly
                // as the assembler does, instead of silently delivering it as
                // a complete message (round-4 hardening).
                if d.header.total == 0 {
                    return Err(ProofNetError::FragmentReassembly(
                        "total fragment count cannot be zero".into(),
                    ));
                }
                let peer_id = d.peer_id;
                let assembled = self.insert_decrypted(d)?;
                match assembled {
                    // Deliver under the action bound when the assembly was
                    // created — a mid-assembly policy switch must not let the
                    // message complete under a laxer action (GHST-1166 B2).
                    Some((complete, bound_action)) => {
                        Ok(InboundOutcome::Complete(peer_id, complete, bound_action))
                    }
                    None => Ok(InboundOutcome::FragmentBuffered(peer_id)),
                }
            }
            _ => Err(ProofNetError::UnknownPacketType(raw[0])),
        }
    }

    /// Encrypt an outbound payload for a peer as a Type 0x02 (Data) packet.
    ///
    /// Returns [`ProofNetError::SessionNotEstablished`] until the session has
    /// completed its handshake (including `0x08` key confirmation for wire v2).
    pub fn prepare_outbound_data(
        &self,
        peer_id: PeerId,
        payload: &[u8],
    ) -> Result<EncryptedPayload> {
        self.check_message_cap(payload.len())?;
        let peer_session = self
            .peers
            .get(&peer_id.0)
            .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
        if peer_session.session.their_receiver_index().is_none()
            || !session_carries_traffic(&peer_session.session)
        {
            return Err(ProofNetError::SessionNotEstablished(peer_id.0));
        }
        let token = peer_session
            .session
            .allocate_send()
            .ok_or(ProofNetError::CounterExhausted)?;

        let header = TypeTwoHeader {
            signal: SignalByte::default(),
            reserved: 0,
            receiver_index: token.their_receiver_index,
            counter: token.counter,
        };

        let mut buf = BytesMut::with_capacity(TYPE_TWO_HEADER_SIZE + payload.len() + AEAD_TAG_SIZE);
        header.encode_into(&mut buf)?;
        let aad_bytes = buf[..TYPE_TWO_HEADER_SIZE].to_vec();

        let header_len = buf.len();
        buf.put_slice(payload);
        let mut payload_buf = buf.split_off(header_len);
        aead::encrypt_in_place(
            &token.keys.send,
            token.counter,
            &aad_bytes,
            &mut payload_buf,
        )?;
        buf.unsplit(payload_buf);
        Ok(EncryptedPayload(buf.to_vec()))
    }

    /// Encrypt an outbound payload for a peer. Returns an `EncryptedPayload`
    /// that can only be constructed here — preventing plaintext bypass.
    ///
    /// Produces a single Type 0x06 (ApplicationMessage) packet (fragment 0 of 1,
    /// msg_id 0). The payload must fit one packet at the transport's datagram
    /// budget; for larger payloads use
    /// [`Self::prepare_outbound_fragmented`], whose packets the receiver
    /// reassembles via [`Self::process_inbound_assembled`].
    pub fn prepare_outbound(&self, peer_id: PeerId, payload: &[u8]) -> Result<EncryptedPayload> {
        // Symmetric per-message cap on the single-fragment path too
        // (GHST-1176 B1) — the receiver rejects it, so never report success.
        self.check_message_cap(payload.len())?;
        let peer_session = self
            .peers
            .get(&peer_id.0)
            .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
        if peer_session.session.their_receiver_index().is_none() {
            if !session_carries_traffic(&peer_session.session) {
                return Err(ProofNetError::SessionNotEstablished(peer_id.0));
            }
            return Err(ProofNetError::PeerNotFound(peer_id.0));
        }
        Self::encrypt_type_six(&peer_session.session, peer_id, 0, 0, 1, payload)
    }

    /// Encrypt an outbound payload as one or more Type 0x06 packets, each at
    /// most `max_packet_bytes` on the wire.
    ///
    /// Payloads that fit a single packet produce one `total = 1` packet
    /// (identical framing to [`Self::prepare_outbound`]). Larger payloads are
    /// split per the Type 0x06 wire fragment framing — every fragment is a
    /// complete packet whose header carries `(msg_id, fragment, total)` as
    /// AAD and is AEAD-encrypted under its own counter (the same per-fragment
    /// scheme as `message::fragment::fragment_message`). The receiver
    /// reassembles via [`Self::process_inbound_assembled`].
    ///
    /// Errors with `PacketTooLarge` when `max_packet_bytes` cannot fit the
    /// header + AEAD tag + at least one payload byte, and `MessageTooLarge`
    /// when the payload exceeds [`MAX_MESSAGE_BYTES`] (the symmetric
    /// per-message cap the receiver's assembler also enforces, GHST-1166 B3)
    /// or would need more than `MAX_FRAGMENTS` fragments. The end-to-end
    /// contract is `min(MAX_MESSAGE_BYTES, MAX_FRAGMENTS × chunk)`, identical
    /// on both sides — so a send that succeeds fits the receiver's per-message
    /// cap. This is not an unconditional delivery guarantee: the receiver also
    /// enforces a 64 MiB *global* retained-bytes budget across all in-flight
    /// assemblies, so more than four concurrent max-size (16 MiB) assemblies
    /// can still be rejected under memory pressure.
    ///
    /// All packets are encrypted now, under the current keys. When sending them can outlast a
    /// rekey, use [`Self::outbound_fragments`].
    pub fn prepare_outbound_fragmented(
        &self,
        peer_id: PeerId,
        payload: &[u8],
        max_packet_bytes: usize,
    ) -> Result<Vec<EncryptedPayload>> {
        self.outbound_fragments(peer_id, payload, max_packet_bytes)?
            .collect()
    }

    /// [`Self::prepare_outbound_fragmented`], but each packet is encrypted when the iterator
    /// reaches it.
    ///
    /// A receiver keeps the previous keys only briefly after a rekey, so packets encrypted long
    /// before they are sent can become unreadable. Here each packet uses the keys current at that
    /// moment. The iterator ends with an error if the session is replaced or removed, because the
    /// receiver discards the fragments it already has. It holds no lock between packets.
    pub fn outbound_fragments<'a>(
        &'a self,
        peer_id: PeerId,
        payload: &'a [u8],
        max_packet_bytes: usize,
    ) -> Result<OutboundFragments<'a>> {
        // Symmetric per-message cap (GHST-1166 B3): reject before fragmenting
        // so an over-cap payload never reports send success it can't deliver.
        self.check_message_cap(payload.len())?;

        let chunk_size = max_packet_bytes
            .checked_sub(TYPE_SIX_HEADER_SIZE + AEAD_TAG_SIZE)
            .filter(|&n| n > 0)
            .ok_or(ProofNetError::PacketTooLarge {
                attempted: max_packet_bytes,
            })?;

        let total = payload.len().div_ceil(chunk_size).max(1);
        if total > MAX_FRAGMENTS as usize {
            return Err(ProofNetError::MessageTooLarge {
                size: payload.len(),
                max: MAX_FRAGMENTS as usize * chunk_size,
            });
        }

        let peer_session = self
            .peers
            .get(&peer_id.0)
            .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
        if peer_session.session.their_receiver_index().is_none() {
            if !session_carries_traffic(&peer_session.session) {
                return Err(ProofNetError::SessionNotEstablished(peer_id.0));
            }
            return Err(ProofNetError::PeerNotFound(peer_id.0));
        }

        // msg_id only disambiguates concurrent multi-fragment assemblies at
        // the receiver; single-fragment packets bypass the assembler, so keep
        // them at msg_id 0 like `prepare_outbound`.
        let msg_id = if total > 1 {
            peer_session.next_msg_id.fetch_add(1, Ordering::Relaxed)
        } else {
            0
        };

        Ok(OutboundFragments {
            manager: self,
            peer_id,
            session: Arc::clone(&peer_session.session),
            payload,
            chunk_size,
            msg_id,
            next: 0,
            total: total as u16,
        })
    }

    /// Build and AEAD-encrypt one Type 0x06 packet: header (as AAD) + payload
    /// ciphertext + tag. Counter, keys and receiver index come from the same
    /// `EpochState` instance via `allocate_send`.
    fn encrypt_type_six(
        session: &Session,
        peer_id: PeerId,
        msg_id: u64,
        fragment: u16,
        total: u16,
        payload: &[u8],
    ) -> Result<EncryptedPayload> {
        // No application data under static-only keys (GHST-1393). Checked
        // before allocating a counter so a refused send consumes nothing.
        if !session_carries_traffic(session) {
            return Err(ProofNetError::SessionNotEstablished(peer_id.0));
        }
        let token = session
            .allocate_send()
            .ok_or(ProofNetError::CounterExhausted)?;

        let header = TypeSixHeader {
            signal: SignalByte::default(),
            receiver_index: token.their_receiver_index,
            counter: token.counter,
            msg_id,
            fragment,
            total,
        };

        let mut buf = BytesMut::with_capacity(TYPE_SIX_HEADER_SIZE + payload.len() + AEAD_TAG_SIZE);
        header.encode_into(&mut buf)?;
        let aad_bytes = buf[..TYPE_SIX_HEADER_SIZE].to_vec();

        // Append payload, then encrypt in-place (appends 16-byte tag)
        let header_len = buf.len();
        buf.put_slice(payload);
        let mut payload_buf = buf.split_off(header_len);
        aead::encrypt_in_place(
            &token.keys.send,
            token.counter,
            &aad_bytes,
            &mut payload_buf,
        )?;

        buf.unsplit(payload_buf);
        Ok(EncryptedPayload(buf.to_vec()))
    }

    // --- Private helpers ---

    fn process_type_two(&self, raw: &[u8]) -> Result<(PeerId, Vec<u8>, OversightAction)> {
        if raw.len() < TYPE_TWO_MIN_SIZE {
            return Err(ProofNetError::PacketTooShort {
                expected: TYPE_TWO_MIN_SIZE,
                actual: raw.len(),
            });
        }

        let header = TypeTwoHeader::decode_from(raw)?;
        let entry = self
            .index_table
            .lookup(header.receiver_index)
            .ok_or(ProofNetError::PeerNotFound(header.receiver_index.0))?;
        if !session_accepts_inbound(&entry.session) {
            return Err(ProofNetError::SessionNotEstablished(entry.peer_id.0));
        }

        // Capture generation before the mode, as on the Type 0x06 path.
        // Blocked peers still skip AEAD entirely.
        let generation = entry.generation();
        let action = check_oversight(entry.oversight_mode());
        if action == OversightAction::Drop {
            return self.commit_inbound(
                &entry,
                header.receiver_index,
                generation,
                Vec::new(),
                action,
                false,
                false,
            );
        }

        let session = &entry.session;

        // Build AAD from header bytes
        let aad = &raw[..TYPE_TWO_HEADER_SIZE];

        // Decrypt payload (supporting unconfirmed v2 rekey slot + retained old epoch)
        let mut payload_buf = BytesMut::from(&raw[TYPE_TWO_HEADER_SIZE..]);
        let slot = if session.is_next_unconfirmed_index(header.receiver_index) {
            InboundEpochSlot::NextUnconfirmed
        } else if session.old_receiver_index() == Some(header.receiver_index) {
            InboundEpochSlot::Old
        } else {
            InboundEpochSlot::Current
        };
        let keys = match slot {
            InboundEpochSlot::NextUnconfirmed => session
                .next_unconfirmed_keys()
                .ok_or(ProofNetError::DecryptionFailed)?,
            InboundEpochSlot::Old => session.old_keys().ok_or(ProofNetError::DecryptionFailed)?,
            InboundEpochSlot::Current => session.keys(),
        };
        aead::decrypt_in_place(&keys.recv, header.counter, aad, &mut payload_buf)?;
        drop(keys);

        let replay_ok = match slot {
            InboundEpochSlot::NextUnconfirmed => {
                session.validate_next_unconfirmed_counter(header.counter)
            }
            InboundEpochSlot::Old => session.validate_counter(header.counter, true),
            InboundEpochSlot::Current => session.validate_counter(header.counter, false),
        };
        if !replay_ok {
            return Err(ProofNetError::ReplayDetected(header.counter.0));
        }

        if slot == InboundEpochSlot::Current {
            session.mark_current_epoch_confirmed();
        }
        let promote_rekey = slot == InboundEpochSlot::NextUnconfirmed;
        let confirm_responder = session.state() == SessionState::ResponderUnconfirmed;

        // Per-message cap on the Type 0x02 path (GHST-1176 B1) — the
        // assembler never sees these packets, so enforce it here.
        self.check_message_cap(payload_buf.len())?;

        self.commit_inbound(
            &entry,
            header.receiver_index,
            generation,
            payload_buf.to_vec(),
            action,
            promote_rekey,
            confirm_responder,
        )
    }

    /// Apply responder-side confirmation and unconfirmed-rekey promotion under
    /// the `lifecycle` lock after AEAD authentication + replay pass.
    fn apply_inbound_confirmations_locked(
        &self,
        entry: &Arc<SessionEntry>,
        promote_rekey: bool,
        confirm_responder: bool,
    ) {
        if promote_rekey {
            if let Some(promoted) = entry.session.promote_next_unconfirmed() {
                if let Some(displaced_old) = promoted.displaced_old_index {
                    self.index_table.remove(displaced_old);
                    debug_assert!(
                        self.index_table.lookup(displaced_old).is_none(),
                        "displaced old_receiver_index {displaced_old:?} must not remain routed"
                    );
                }
                if let Some(aborted_pending) = promoted.aborted_pending_index {
                    self.index_table.remove(aborted_pending);
                    debug_assert!(
                        self.index_table.lookup(aborted_pending).is_none(),
                        "aborted pending_receiver_index {aborted_pending:?} must not remain routed"
                    );
                }
            }
        }
        if confirm_responder && !entry.superseded.load(Ordering::Acquire) {
            entry.session.confirm_responder_from_initiator();
            if entry.is_candidate.swap(false, Ordering::AcqRel) {
                self.install_candidate_locked(entry);
            }
        }
    }

    /// Make a replacement candidate the peer's session, unrouting every index
    /// of the session it replaces; caller holds `lifecycle`.
    fn install_candidate_locked(&self, entry: &Arc<SessionEntry>) {
        let old_entries: Vec<(ReceiverIndex, Arc<SessionEntry>)> = self
            .index_table
            .iter()
            .filter(|(_, e)| {
                e.peer_id == entry.peer_id && !Arc::ptr_eq(e, entry) && !e.is_draining()
            })
            .collect();
        let old_entry = old_entries.first().map(|(_, e)| Arc::clone(e));
        for (old_idx, _) in old_entries {
            self.index_table.remove(old_idx);
        }
        self.pending_v2_candidates.write().remove(&entry.peer_id.0);
        self.peers.insert(
            entry.peer_id.0,
            PeerSession {
                session: Arc::clone(&entry.session),
                next_msg_id: AtomicU64::new(0),
            },
        );
        self.flush_assembler_for(
            entry.peer_id,
            old_entry.as_ref().map(|e| &e.session_generation),
        );
    }

    /// If the peer's session has expired while a live replacement candidate is
    /// pending, install the candidate in its place; caller holds `lifecycle` and
    /// has already unrouted expired candidates.
    ///
    /// The candidate stays `ResponderUnconfirmed`, exactly as if its `0x07` had
    /// arrived after the expiry: receive-only, and bounded by its own upgrade
    /// deadline. Returns `true` if the expired session was replaced.
    fn replace_expired_with_candidate_locked(&self, peer_id: PeerId) -> bool {
        if self.peer_session_state(peer_id) != Some(SessionState::Expired) {
            return false;
        }
        let candidate_idx = self.pending_v2_candidates.read().get(&peer_id.0).copied();
        let Some(entry) = candidate_idx.and_then(|idx| self.index_table.lookup(idx)) else {
            return false;
        };
        entry.is_candidate.store(false, Ordering::Release);
        self.install_candidate_locked(&entry);
        true
    }

    /// Linearization point for a complete fast-path receive, including Drop.
    ///
    /// No caller holds a DashMap/session/assembler guard here. Acquire the
    /// lifecycle lock first, check the installed Arc before taking the assembler,
    /// then validate generations and construct the delivery result under BOTH
    /// locks. A lifecycle writer cannot remove/replace the entry or update the
    /// policy between validation and this commit. The Arc identity check also
    /// rejects an old entry whose generation was captured AFTER its removal bump.
    /// Reassembly uses the same installed-entry guard before its existing
    /// generation validation under the assembler.
    #[allow(clippy::too_many_arguments)]
    fn commit_inbound(
        &self,
        entry: &Arc<SessionEntry>,
        receiver_index: ReceiverIndex,
        generation: AssemblyGeneration,
        payload: Vec<u8>,
        action: OversightAction,
        promote_rekey: bool,
        confirm_responder: bool,
    ) -> Result<(PeerId, Vec<u8>, OversightAction)> {
        #[cfg(test)]
        run_inbound_commit_hook(&self.before_inbound_commit);

        let _lifecycle = self.lock_current_inbound(entry, receiver_index)?;
        if entry.generation() != generation {
            return Err(ProofNetError::FragmentReassembly(
                "stale decrypt: session or policy changed before delivery".into(),
            ));
        }
        self.apply_inbound_confirmations_locked(entry, promote_rekey, confirm_responder);
        let _assembler = self.assembler.lock().expect("assembler mutex poisoned");
        if entry.generation() != generation {
            return Err(ProofNetError::FragmentReassembly(
                "stale decrypt: session or policy changed before delivery".into(),
            ));
        }

        #[cfg(test)]
        run_inbound_commit_hook(&self.after_inbound_validation);

        Ok((entry.peer_id, payload, action))
    }

    /// Keep lifecycle writers excluded from the installed-entry check through
    /// the caller's delivery/reassembly commit. Lookup returns an owned Arc,
    /// so no index-table guard is held when the caller takes the assembler.
    fn lock_current_inbound(
        &self,
        entry: &Arc<SessionEntry>,
        receiver_index: ReceiverIndex,
    ) -> Result<std::sync::MutexGuard<'_, ()>> {
        let lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        let installed = self.index_table.lookup(receiver_index);
        if !installed
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, entry))
        {
            return Err(ProofNetError::FragmentReassembly(
                "stale decrypt: session removed or replaced before delivery".into(),
            ));
        }
        Ok(lifecycle)
    }

    /// Decrypt one Type 0x06 packet, returning the decoded header alongside the
    /// payload so callers can route fragments (`total > 1`) to reassembly.
    ///
    /// The returned [`DecryptedTypeSix`] carries the index-table entry it
    /// decrypted with and that entry's generation stamps, loaded in the same
    /// read (GHST-1176 B2). Single-fragment payloads (`total == 1`) are
    /// cap-checked here because they bypass the assembler (GHST-1176 B1).
    fn decrypt_type_six(&self, raw: &[u8]) -> Result<DecryptedTypeSix> {
        if raw.len() < TYPE_SIX_MIN_SIZE {
            return Err(ProofNetError::PacketTooShort {
                expected: TYPE_SIX_MIN_SIZE,
                actual: raw.len(),
            });
        }

        let header = TypeSixHeader::decode_from(raw)?;
        let entry = self
            .index_table
            .lookup(header.receiver_index)
            .ok_or(ProofNetError::PeerNotFound(header.receiver_index.0))?;
        if !session_accepts_inbound(&entry.session) {
            return Err(ProofNetError::SessionNotEstablished(entry.peer_id.0));
        }

        // Check oversight BEFORE decryption — same as process_type_two.
        // Generation stamps captured from the SAME entry, in the same read
        // as the oversight-mode snapshot below (GHST-1176 B2).
        //
        // ORDER IS LOAD-BEARING: generation (Acquire) MUST be loaded BEFORE
        // the oversight mode. Writers store the new mode first, then bump the
        // generation with AcqRel under the assembler lock; so a reader that
        // sees the new generation also sees the new mode, and a reader that
        // sees the old mode carries the old generation and is rejected at
        // insert. Loading mode first (or relaxing the bump) reopens the race.
        let generation = entry.generation();
        let action = check_oversight(entry.oversight_mode());
        if action == OversightAction::Drop {
            return Ok(DecryptedTypeSix {
                peer_id: entry.peer_id,
                payload: Vec::new(),
                action,
                header,
                entry,
                generation,
                promote_rekey: false,
                confirm_responder: false,
            });
        }

        let session = &entry.session;

        // Build AAD from header bytes
        let aad = &raw[..TYPE_SIX_HEADER_SIZE];

        // Decrypt payload (ciphertext starts after header, includes 16-byte tag;
        // supports unconfirmed v2 rekey slot + retained previous epoch)
        let mut payload_buf = BytesMut::from(&raw[TYPE_SIX_HEADER_SIZE..]);
        let slot = if session.is_next_unconfirmed_index(header.receiver_index) {
            InboundEpochSlot::NextUnconfirmed
        } else if session.old_receiver_index() == Some(header.receiver_index) {
            InboundEpochSlot::Old
        } else {
            InboundEpochSlot::Current
        };
        let keys = match slot {
            InboundEpochSlot::NextUnconfirmed => session
                .next_unconfirmed_keys()
                .ok_or(ProofNetError::DecryptionFailed)?,
            InboundEpochSlot::Old => session.old_keys().ok_or(ProofNetError::DecryptionFailed)?,
            InboundEpochSlot::Current => session.keys(),
        };
        aead::decrypt_in_place(&keys.recv, header.counter, aad, &mut payload_buf)?;
        drop(keys);

        let replay_ok = match slot {
            InboundEpochSlot::NextUnconfirmed => {
                session.validate_next_unconfirmed_counter(header.counter)
            }
            InboundEpochSlot::Old => session.validate_counter(header.counter, true),
            InboundEpochSlot::Current => session.validate_counter(header.counter, false),
        };
        if !replay_ok {
            return Err(ProofNetError::ReplayDetected(header.counter.0));
        }

        if slot == InboundEpochSlot::Current {
            session.mark_current_epoch_confirmed();
        }
        let promote_rekey = slot == InboundEpochSlot::NextUnconfirmed;
        let confirm_responder = session.state() == SessionState::ResponderUnconfirmed;

        // Single-fragment messages never reach the assembler's cap check —
        // enforce it here so both `process_inbound` and the `total == 1`
        // fast path of `process_inbound_assembled` reject over-cap payloads
        // (GHST-1176 B1). Multi-fragment payloads are cap-checked cumulatively
        // by the assembler.
        if header.total <= 1 {
            self.check_message_cap(payload_buf.len())?;
        }

        Ok(DecryptedTypeSix {
            peer_id: entry.peer_id,
            payload: payload_buf.to_vec(),
            action,
            header,
            entry,
            generation,
            promote_rekey,
            confirm_responder,
        })
    }

    /// Feed a decrypted multi-fragment packet to the assembler with generation
    /// validation (GHST-1176 B2). Split from [`Self::process_inbound_assembled`]
    /// so tests can hold a decrypt result across a session/policy transition.
    ///
    /// Lock order: lifecycle → installed-entry lookup → assembler, then load
    /// the entry's current generation and compare. No AEAD or replay work is
    /// done under these guards; they span the complete reassembly commit.
    fn insert_decrypted(&self, d: DecryptedTypeSix) -> Result<Option<(Vec<u8>, OversightAction)>> {
        let _lifecycle = self.lock_current_inbound(&d.entry, d.header.receiver_index)?;
        if d.entry.generation() != d.generation {
            return Err(ProofNetError::FragmentReassembly(
                "stale decrypt: session or policy changed before delivery".into(),
            ));
        }
        self.apply_inbound_confirmations_locked(&d.entry, d.promote_rekey, d.confirm_responder);
        let mut assembler = self.assembler.lock().expect("assembler mutex poisoned");
        let current = d.entry.generation();
        assembler.insert_with_generation(
            d.peer_id,
            d.header.msg_id,
            d.header.fragment,
            d.header.total,
            d.action,
            d.payload,
            d.generation,
            current,
        )
    }

    // --- Session Setup MAC (Unit 6) ---

    /// Compute the `session_setup` MAC for a peer, bound to our protocol `role`,
    /// the ordered party identities, and the `receiver_index` (GHST-108).
    ///
    /// The key is a labeled HKDF of the static-static DH secret (GHST-111), so
    /// it proves the sender performed the DH — a compromised relay cannot forge
    /// it — while being asymmetric across direction and key-separated from the
    /// session keys.
    ///
    /// `role` is *our* role: pass [`SetupRole::Initiator`] when sending the
    /// first `session_setup`, [`SetupRole::Responder`] when replying.
    ///
    /// Returns `None` if the peer is unknown.
    ///
    /// The MAC binds our session's ephemeral public key (sent alongside it as
    /// [`Self::session_setup_payload`]). A [`SetupRole::Responder`] MAC also
    /// binds the initiator ephemeral our session completed with, so it returns
    /// `None` until the session has been upgraded (a responder replies only
    /// after [`Self::accept_peer_ephemeral`]).
    pub fn session_setup_mac(
        &self,
        peer_id: PeerId,
        role: SetupRole,
        receiver_index: u32,
    ) -> Option<Vec<u8>> {
        let peer = self.peers.get(&peer_id.0)?;
        let our_eph = peer.session.our_ephemeral_public()?;
        let answered = match role {
            SetupRole::Initiator => None,
            SetupRole::Responder => Some(peer.session.their_ephemeral_public()?),
        };
        let shared = Zeroizing::new(peer.session.static_shared_bytes());
        let my_pub = peer.session.our_static_public().to_bytes();
        let peer_pub = peer.session.peer_static_public().to_bytes();
        // We produced this MAC, so we are the producer and the peer the counterparty.
        Some(
            setup_mac_instance(
                &shared,
                role,
                &my_pub,
                &peer_pub,
                receiver_index,
                our_eph.as_bytes(),
                answered.as_ref().map(|k| k.as_bytes()),
            )
            .finalize()
            .into_bytes()
            .to_vec(),
        )
    }

    /// The v1 `session_setup` payload for a peer: our session's ephemeral
    /// public key (GHST-1393). Send it with the MAC from
    /// [`Self::session_setup_mac`].
    pub fn session_setup_payload(&self, peer_id: PeerId) -> Option<Vec<u8>> {
        let peer = self.peers.get(&peer_id.0)?;
        let our_eph = peer.session.our_ephemeral_public()?;
        Some(encode_setup_payload(&our_eph))
    }

    /// Complete (or, for a restarted peer, rebuild) the session with the
    /// ephemeral from a MAC-verified `session_setup` (GHST-1393).
    ///
    /// Call only after the setup MAC verified for `producer_role` with this
    /// `their_ephemeral`. Semantics:
    /// - session `Initial` → upgrade with `their_ephemeral` → [`EphemeralOutcome::Completed`].
    /// - live (upgraded) with this same ephemeral → [`EphemeralOutcome::AlreadyCurrent`].
    /// - upgraded with a *different* ephemeral, or expired (with any
    ///   ephemeral), and the setup is Initiator-role → the peer restarted or
    ///   the session lapsed: rebuild the session (fresh local
    ///   ephemeral + receiver index, same peer id / oversight mode), complete
    ///   it → [`EphemeralOutcome::Rebuilt`]. The peer's receiver index must be
    ///   re-learned and a fresh reply sent.
    /// - the same with a Responder-role setup → `StaleSessionSetup` error, no
    ///   state change: a reply never replaces a session (no reply ping-pong).
    ///
    /// Known limit (GHST-1406): recovery is initiator-driven. If only ONE side
    /// expires (reachable only via `tick`, which not every consumer drives) and
    /// rebuilds, the other side — still upgraded on the old peer ephemeral —
    /// treats the rebuilt side's reply as stale; traffic resumes only once
    /// that side re-initiates. The keypair/confirmation model in GHST-1406
    /// closes this.
    ///
    /// Atomic against every other peer-lifecycle mutation: `add_peer`,
    /// `remove_peer`, `update_oversight_mode` and other `accept_peer_ephemeral`
    /// calls all take the `lifecycle` mutex, so none can land between this
    /// call's mode snapshot and its re-add — a policy change is never
    /// overwritten by a stale snapshot, and two rebuilds never interleave.
    pub fn accept_peer_ephemeral(
        &self,
        peer_id: PeerId,
        producer_role: SetupRole,
        their_ephemeral: x25519_dalek::PublicKey,
    ) -> Result<EphemeralOutcome> {
        // Held for the whole snapshot → rebuild transaction: a concurrent
        // `update_oversight_mode` or second rebuild waits instead of
        // interleaving (see the `lifecycle` field for the lock order).
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        self.accept_peer_ephemeral_locked(peer_id, producer_role, their_ephemeral)
    }

    /// Process a relay `session_setup` in ONE lifecycle transaction: verify
    /// `mac` for `producer_role` against the peer's CURRENT session, then
    /// [`Self::accept_peer_ephemeral`] (complete / no-op / rebuild), then store
    /// the sender's receiver index. Verification sits inside the same lock
    /// hold as the upgrade, so a session replaced after a caller's own early
    /// check can never be upgraded with a reply that was bound to its
    /// predecessor, and two concurrent setups can never pair one setup's keys
    /// with the other's index. The reserved `NONE` index is rejected first.
    /// Relay consumers use this; the split calls remain for out-of-band
    /// (UDP-direct) exchanges.
    pub fn accept_peer_setup(
        &self,
        peer_id: PeerId,
        producer_role: SetupRole,
        their_ephemeral: x25519_dalek::PublicKey,
        their_receiver_index: ReceiverIndex,
        mac: &[u8],
    ) -> Result<EphemeralOutcome> {
        if their_receiver_index == ReceiverIndex::NONE {
            return Err(ProofNetError::InvalidReceiverIndex(their_receiver_index.0));
        }
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        let peer_pub = self
            .peers
            .get(&peer_id.0)
            .map(|p| *p.session.peer_static_public())
            .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
        self.check_v1_allowed(None, &peer_pub)?;
        if !self.verify_session_setup_mac(
            peer_id,
            producer_role,
            their_receiver_index.0,
            &their_ephemeral,
            mac,
        ) {
            return Err(ProofNetError::InvalidSetupMac(peer_id.0));
        }
        let outcome = self.accept_peer_ephemeral_locked(peer_id, producer_role, their_ephemeral)?;
        self.set_peer_receiver_index_locked(peer_id, their_receiver_index)?;
        Ok(outcome)
    }

    /// [`Self::accept_peer_ephemeral`] body; caller holds `lifecycle`.
    fn accept_peer_ephemeral_locked(
        &self,
        peer_id: PeerId,
        producer_role: SetupRole,
        their_ephemeral: x25519_dalek::PublicKey,
    ) -> Result<EphemeralOutcome> {
        // Fail closed: never rebuild a peer under a defaulted mode. Read
        // before taking the `peers` guard (it walks the index table).
        let mode = self
            .get_oversight_mode(peer_id)
            .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
        let (state, current_theirs, peer_pub) = {
            let peer = self
                .peers
                .get(&peer_id.0)
                .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
            (
                peer.session.state(),
                peer.session.their_ephemeral_public(),
                *peer.session.peer_static_public(),
            )
        };
        if state == crate::types::SessionState::Initial {
            self.complete_ephemeral_exchange_locked(peer_id, their_ephemeral)?;
            self.record_v1_handshake(None, &peer_pub);
            return Ok(EphemeralOutcome::Completed);
        }
        // Only a LIVE session can be "already current": an Expired one carries
        // no traffic, so reporting success for it would strand the peer.
        if session_carries_traffic_state(state)
            && current_theirs.map(|k| k.to_bytes()) == Some(their_ephemeral.to_bytes())
        {
            return Ok(EphemeralOutcome::AlreadyCurrent);
        }
        if producer_role != SetupRole::Initiator {
            return Err(ProofNetError::StaleSessionSetup);
        }
        self.remove_peer_locked(peer_id)?;
        self.add_peer_locked(&peer_pub, peer_id, mode)?;
        self.complete_ephemeral_exchange_locked(peer_id, their_ephemeral)?;
        Ok(EphemeralOutcome::Rebuilt)
    }

    /// Verify a `session_setup` MAC from a committed peer.
    ///
    /// `producer_role` is the role the *remote peer* claims to have held when
    /// producing the MAC: [`SetupRole::Initiator`] for an incoming first
    /// `session_setup`, [`SetupRole::Responder`] for a reply to ours.
    ///
    /// Returns `true` if the MAC is valid (proving the sender holds the DH
    /// shared secret and acted in the claimed role/direction).
    ///
    /// `their_ephemeral` is the ephemeral carried in the setup payload. A
    /// Responder-role MAC must also bind *our session's current* ephemeral,
    /// so a reply to an earlier session of ours never verifies.
    pub fn verify_session_setup_mac(
        &self,
        peer_id: PeerId,
        producer_role: SetupRole,
        receiver_index: u32,
        their_ephemeral: &x25519_dalek::PublicKey,
        mac_bytes: &[u8],
    ) -> bool {
        let Some(peer) = self.peers.get(&peer_id.0) else {
            return false;
        };
        let answered = match producer_role {
            SetupRole::Initiator => None,
            SetupRole::Responder => {
                let Some(ours) = peer.session.our_ephemeral_public() else {
                    return false;
                };
                Some(ours)
            }
        };
        let shared = Zeroizing::new(peer.session.static_shared_bytes());
        let my_pub = peer.session.our_static_public().to_bytes();
        let peer_pub = peer.session.peer_static_public().to_bytes();
        // The peer produced the MAC; we are the counterparty.
        setup_mac_instance(
            &shared,
            producer_role,
            &peer_pub,
            &my_pub,
            receiver_index,
            their_ephemeral.as_bytes(),
            answered.as_ref().map(|k| k.as_bytes()),
        )
        .verify_slice(mac_bytes)
        .is_ok()
    }

    /// Verify a session_setup MAC against a peer's static X25519 public key
    /// **without** inserting any durable peer/index state.
    ///
    /// This resolves the GHST-107 chicken-and-egg: the MAC is keyed by the
    /// static DH shared secret, which we can derive on the fly from the
    /// sender's public key (mirroring how `Session` computes `static_shared`
    /// in `new_initial`). That lets an unauthenticated `session_setup` be
    /// rejected *before* it consumes a peer slot. Only once the MAC verifies
    /// should the caller commit the peer via [`add_peer`](Self::add_peer).
    ///
    /// The derived shared secret is held in `Zeroizing` and wiped on drop.
    ///
    /// Only an Initiator-role MAC can verify here: a Responder MAC binds our
    /// session's ephemeral, and with no committed peer there is no session.
    pub fn verify_session_setup_mac_with_pubkey(
        &self,
        peer_public_key: &PublicKey,
        producer_role: SetupRole,
        receiver_index: u32,
        their_ephemeral: &x25519_dalek::PublicKey,
        mac_bytes: &[u8],
    ) -> bool {
        if producer_role != SetupRole::Initiator {
            return false;
        }
        let identity = self.static_identity();
        let Ok(shared_bytes) = kdf::compute_static_shared(identity.secret(), peer_public_key)
        else {
            return false;
        };
        let shared = Zeroizing::new(shared_bytes);
        let my_pub = identity.public_key().to_bytes();
        let peer_pub = peer_public_key.to_bytes();
        // The peer (pubkey) produced the MAC; we are the counterparty.
        setup_mac_instance(
            &shared,
            producer_role,
            &peer_pub,
            &my_pub,
            receiver_index,
            their_ephemeral.as_bytes(),
            None,
        )
        .verify_slice(mac_bytes)
        .is_ok()
    }

    // --- Wire v2 Hybrid X25519 + ML-KEM-768 Handshake & Rekey (U3, U4) ---

    /// Initiate a wire v2 hybrid X25519 + ML-KEM-768 handshake with a peer.
    ///
    /// Enforces the concurrent admission cap (`1,024`) before generating any
    /// ML-KEM-768 keypair. The session enters [`SessionState::AwaitingConfirm`]
    /// and refuses to emit application data until [`Self::complete_v2_handshake_resp`]
    /// verifies the responder's `0x08 HandshakeRespPQ` key-confirmation block.
    pub fn initiate_v2_handshake(
        &self,
        peer_public_key: &PublicKey,
        peer_id: PeerId,
        oversight_mode: OversightMode,
        offered_versions: u16,
        cookie: Option<[u8; COOKIE_SIZE]>,
    ) -> Result<Vec<u8>> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        if self.peers.contains_key(&peer_id.0) {
            return Err(ProofNetError::Config(
                "peer already exists - remove before re-adding".into(),
            ));
        }
        self.initiate_v2_handshake_locked(
            peer_public_key,
            peer_id,
            oversight_mode,
            offered_versions,
            cookie,
        )
    }

    /// Start (or retry) our own handshake with a peer whose `0x07` we answered
    /// but which has not sent a packet since, so that we can send without
    /// waiting for one.
    ///
    /// The accepted session stays receive-only next to the new one. If the peer
    /// uses it before the new handshake completes, it becomes the session after
    /// all and the new handshake is dropped. Otherwise it only decrypts what was
    /// already on its way.
    ///
    /// When the current session is already an unanswered `AwaitingConfirm`
    /// replacement with a live parked candidate in `pending_v2_candidates`,
    /// replaces only that pending `AwaitingConfirm` attempt under the same
    /// `lifecycle` hold while preserving the parked accepted session route,
    /// replay window, oversight policy, and original upgrade deadline.
    ///
    /// Errors unless the session is [`SessionState::ResponderUnconfirmed`], or
    /// [`SessionState::AwaitingConfirm`] with a live non-superseded parked
    /// candidate.
    pub fn reinitiate_v2_handshake(
        &self,
        peer_id: PeerId,
        offered_versions: u16,
    ) -> Result<Vec<u8>> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        let current = self
            .peers
            .get(&peer_id.0)
            .map(|peer| Arc::clone(&peer.session))
            .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
        let current_idx = current.our_receiver_index();
        let current_entry = self
            .index_table
            .lookup(current_idx)
            .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;

        match current.state() {
            SessionState::ResponderUnconfirmed => {
                let init = self.initiate_v2_handshake_locked(
                    current.peer_static_public(),
                    peer_id,
                    current_entry.oversight_mode(),
                    offered_versions,
                    None,
                )?;
                current_entry.is_candidate.store(true, Ordering::Release);
                self.pending_v2_candidates
                    .write()
                    .insert(peer_id.0, current_idx);
                Ok(init)
            }
            SessionState::AwaitingConfirm => {
                let candidate_entry = self
                    .pending_v2_candidates
                    .read()
                    .get(&peer_id.0)
                    .copied()
                    .and_then(|idx| self.index_table.lookup(idx))
                    .filter(|entry| {
                        entry.peer_id == peer_id && !entry.superseded.load(Ordering::Acquire)
                    });
                let Some(candidate) = candidate_entry else {
                    return Err(ProofNetError::InvalidStateTransition {
                        from: format!("{:?}", current.state()),
                        to: "AwaitingConfirm (re-initiate)".into(),
                    });
                };
                let init = self.initiate_v2_handshake_locked(
                    current.peer_static_public(),
                    peer_id,
                    candidate.oversight_mode(),
                    offered_versions,
                    None,
                )?;
                self.index_table.remove(current_idx);
                Ok(init)
            }
            other => Err(ProofNetError::InvalidStateTransition {
                from: format!("{other:?}"),
                to: "AwaitingConfirm (re-initiate)".into(),
            }),
        }
    }

    /// Whether a session we accepted is waiting to replace the peer's current one.
    pub fn has_replacement_candidate(&self, peer_id: PeerId) -> bool {
        self.pending_v2_candidates.read().contains_key(&peer_id.0)
    }

    /// Roll back a failed pending `AwaitingConfirm` handshake (either fresh or
    /// re-initiated) whose `0x07` could not be sent.
    ///
    /// Matches `failed_receiver_index` and [`SessionState::AwaitingConfirm`]
    /// under `lifecycle`. If the peer's active session no longer matches (for
    /// example because an in-flight packet promoted a parked candidate, a
    /// concurrent UDP `0x07` won glare and installed `ResponderUnconfirmed`, or
    /// another handshake replaced it), this is a no-op and returns `Ok(false)`.
    ///
    /// When it matches:
    /// - If a live, non-superseded parked candidate exists in
    ///   `pending_v2_candidates`, unroutes only `failed_receiver_index` and
    ///   restores the parked candidate as the peer's session without disturbing
    ///   its index-table slot, replay window, oversight policy, or original
    ///   upgrade deadline.
    /// - Otherwise, removes only `failed_receiver_index` and the peer's
    ///   outbound `AwaitingConfirm` entry.
    ///
    /// Returns `Ok(true)` when the matching failed attempt was cancelled.
    pub fn cancel_pending_v2_handshake(
        &self,
        peer_id: PeerId,
        failed_receiver_index: ReceiverIndex,
    ) -> Result<bool> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        let is_matching_failed = self.peers.get(&peer_id.0).is_some_and(|peer| {
            peer.session.our_receiver_index() == failed_receiver_index
                && peer.session.state() == SessionState::AwaitingConfirm
        });
        if !is_matching_failed {
            return Ok(false);
        }

        let candidate_entry = self
            .pending_v2_candidates
            .write()
            .remove(&peer_id.0)
            .and_then(|idx| self.index_table.lookup(idx))
            .filter(|entry| entry.peer_id == peer_id && !entry.superseded.load(Ordering::Acquire));

        // Unroute ONLY the failed AwaitingConfirm index; keep any parked
        // accepted session's index-table entry untouched.
        let failed_entry = self.index_table.lookup(failed_receiver_index);
        self.index_table.remove(failed_receiver_index);

        if let Some(candidate) = candidate_entry {
            candidate.is_candidate.store(false, Ordering::Release);
            self.peers.insert(
                peer_id.0,
                PeerSession {
                    session: Arc::clone(&candidate.session),
                    next_msg_id: AtomicU64::new(0),
                },
            );
        } else {
            self.peers.remove(&peer_id.0);
            self.flush_assembler_for(
                peer_id,
                failed_entry.as_ref().map(|e| &e.session_generation),
            );
        }
        Ok(true)
    }

    /// Create the initiator session and install it; caller holds `lifecycle`.
    fn initiate_v2_handshake_locked(
        &self,
        peer_public_key: &PublicKey,
        peer_id: PeerId,
        oversight_mode: OversightMode,
        offered_versions: u16,
        cookie: Option<[u8; COOKIE_SIZE]>,
    ) -> Result<Vec<u8>> {
        if !self.peers.contains_key(&peer_id.0) && self.peers.len() >= 1024 {
            return Err(ProofNetError::Config(
                "peer session capacity exhausted (1024)".into(),
            ));
        }

        let identity = self.static_identity();
        let counter = self.next_v2_handshake_counter()?;
        let our_recv_idx = self.index_table.allocate()?;
        let offered_versions = if self.message_contract.load(Ordering::Acquire) {
            offered_versions | WIRE_FEATURE_MESSAGE_CONTRACT
        } else {
            offered_versions
        };
        let (session, init_pkt) = Session::new_v2_initiator_with_clock(
            identity.secret(),
            *identity.public_key(),
            *peer_public_key,
            our_recv_idx,
            offered_versions,
            cookie,
            counter,
            &self.session_config,
            Arc::clone(&self.clock),
        )?;
        let session = Arc::new(session);

        let mut encoded = BytesMut::with_capacity(init_pkt.encoded_len());
        init_pkt.encode_into(&mut encoded)?;

        let session_generation = self.next_session_generation.fetch_add(1, Ordering::AcqRel);
        let entry = Arc::new(SessionEntry::new(
            Arc::clone(&session),
            peer_id,
            oversight_mode,
            session_generation,
        ));
        self.index_table.insert(our_recv_idx, entry)?;
        self.peers.insert(
            peer_id.0,
            PeerSession {
                session,
                next_msg_id: AtomicU64::new(0),
            },
        );
        self.flush_assembler_for(peer_id, None);
        Ok(encoded.to_vec())
    }

    /// Re-encode a pending `0x07 HandshakeInitPQ` with a 16-byte cookie echoed
    /// from a responder's `0x05 CookieChallenge`.
    pub fn retry_v2_handshake_with_cookie(
        &self,
        peer_id: PeerId,
        cookie: [u8; COOKIE_SIZE],
    ) -> Result<Vec<u8>> {
        let peer = self
            .peers
            .get(&peer_id.0)
            .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
        let init_pkt = peer.session.retry_v2_init_with_cookie(cookie)?;
        let mut encoded = BytesMut::with_capacity(init_pkt.encoded_len());
        init_pkt.encode_into(&mut encoded)?;
        Ok(encoded.to_vec())
    }

    /// Accept an inbound `0x07 HandshakeInitPQ` (either initial handshake or
    /// rekey on a live `receiver_index`) and return the encoded `0x08 HandshakeRespPQ`.
    ///
    /// Applies exact-length decoding, optional `0x05` cookie verification under
    /// load, concurrent-admission cap (`1,024`), and sender-hint MAC verification
    /// BEFORE performing any ML-KEM-768 encapsulation work (KTD2).
    pub fn accept_v2_handshake_init(
        &self,
        raw: &[u8],
        peer_public_key: &PublicKey,
        peer_id: PeerId,
        peer_did: Option<&str>,
        oversight_mode: OversightMode,
        cookie_check: Option<(&CookieManager, SocketAddr)>,
    ) -> Result<Vec<u8>> {
        let init = HandshakeInitPQ::decode_from(raw)?;

        // DoS cookie check BEFORE any ML-KEM or allocation work (KTD2).
        if let Some((cookies, src)) = cookie_check {
            if cookies.is_under_load() {
                match init.cookie {
                    Some(ref c) if cookies.verify_cookie(src, c) => {}
                    _ => return Err(ProofNetError::CookieChallengeRequired),
                }
            }
        }

        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");

        // Rekey path: 0x07 addressed to an existing live receiver_index.
        if init.receiver_index != ReceiverIndex::NONE {
            let entry = self
                .index_table
                .lookup(init.receiver_index)
                .ok_or(ProofNetError::PeerNotFound(init.receiver_index.0))?;
            // Such a session only decrypts what is on its way. The peer has to start a new one,
            // under the static key that is current now.
            if entry.is_draining() || entry.superseded.load(Ordering::Acquire) {
                return Err(ProofNetError::PeerNotFound(init.receiver_index.0));
            }
            let new_our_recv_idx = self.index_table.allocate()?;
            let res = entry.session.respond_v2_rekey(&init, new_our_recv_idx)?;

            // Clean up any superseded unconfirmed rekey index, glare-aborted
            // outgoing rekey index, or displaced old_receiver_index (when
            // Probe E1 promoted an unconfirmed rekey-1 epoch before rekey 2),
            // and register the new receive-only rekey slot.
            // The new rekey epoch stays receive-only until the initiator sends
            // its first AEAD-valid packet under `new_our_recv_idx`.
            if let Some(old_unconfirmed) = res.replaced_unconfirmed_index {
                self.index_table.remove(old_unconfirmed);
            }
            if let Some(aborted_pending) = res.aborted_pending_index {
                self.index_table.remove(aborted_pending);
            }
            if let Some(displaced_old) = res.displaced_old_index {
                self.index_table.remove(displaced_old);
                debug_assert!(
                    self.index_table.lookup(displaced_old).is_none(),
                    "displaced old_receiver_index {displaced_old:?} must not remain routed"
                );
            }
            self.index_table
                .insert(new_our_recv_idx, Arc::clone(&entry))?;
            self.pin_peer_v2(peer_did, Some(entry.session.peer_static_public()));

            let mut encoded = BytesMut::with_capacity(res.resp.encoded_len());
            res.resp.encode_into(&mut encoded)?;
            return Ok(encoded.to_vec());
        }

        // Initial handshake path: enforce concurrent-admission cap BEFORE ML-KEM.
        let existing_info = self.peers.get(&peer_id.0).map(|p| {
            (
                session_carries_traffic(&p.session),
                p.session.state() == SessionState::AwaitingConfirm
                    && p.session.peer_static_public() == peer_public_key,
            )
        });
        let existing_live = existing_info.map(|(live, _)| live);
        let existing_awaiting_same_peer = existing_info.is_some_and(|(_, awaiting)| awaiting);
        if existing_live.is_none() && self.peers.len() >= 1024 {
            return Err(ProofNetError::Config(
                "peer session capacity exhausted (1024)".into(),
            ));
        }

        let identity = self.static_identity();
        // Verify full-prefix v2 MAC BEFORE glare/replay checks, index allocation, or ML-KEM.
        let static_shared = Zeroizing::new(kdf::compute_static_shared(
            identity.secret(),
            peer_public_key,
        )?);
        let hint_key = Zeroizing::new(mac::compute_hint_key(&static_shared));
        if !init.verify_mac(&hint_key) {
            return Err(ProofNetError::InvalidSetupMac(init.sender_index.0));
        }
        self.v2_initiators
            .write()
            .insert(*peer_public_key.as_bytes());

        // P2-B: Deterministic simultaneous initial-handshake glare tiebreak.
        // While `AwaitingConfirm` for the same peer, the lower static public key
        // keeps initiator role and drops the peer's 0x07; the higher static public key yields.
        if existing_awaiting_same_peer {
            if identity.public_key().as_bytes() < peer_public_key.as_bytes() {
                tracing::warn!(
                    peer_id = peer_id.0,
                    "simultaneous initial v2 handshake glare: local lower static key wins initiator role; ignoring peer 0x07"
                );
                return Err(ProofNetError::HandshakeGlareIgnored);
            }
            tracing::warn!(
                peer_id = peer_id.0,
                "simultaneous initial v2 handshake glare: replacing AwaitingConfirm session for peer (higher static key yields)"
            );
        }

        // Strictly monotonic per-peer initial 0x07 replay check BEFORE ML-KEM (P2-D).
        const COUNTER_REGRESSION_WARN_INTERVAL: Duration = Duration::from_secs(10);
        const COUNTER_REGRESSION_WARN_MAX_PEERS: usize = 4_096;
        if init.counter.0 == 0 {
            return Err(ProofNetError::ReplayDetected(0));
        }
        if let Some(&last) = self
            .last_v2_init_counter
            .read()
            .get(peer_public_key.as_bytes())
        {
            if init.counter.0 <= last {
                if init.counter.0 < last {
                    // MAC-valid initial 0x07 with a strictly lower counter than
                    // the per-peer high-water mark (whether or not the responder
                    // still holds a live session): characteristic of an initiator
                    // restart after a wall-clock step-back (NTP / VM snapshot).
                    // Replay protection stays intact (packet rejected), while
                    // returning a distinct error and emitting a rate-limited
                    // `warn!` (at most once per 10 s per peer).
                    let now = self.clock.monotonic_now();
                    let should_warn = {
                        let mut warns = self.last_counter_regression_warn.write();
                        if warns.len() >= COUNTER_REGRESSION_WARN_MAX_PEERS {
                            warns.retain(|_, ts| {
                                now.saturating_duration_since(*ts)
                                    < COUNTER_REGRESSION_WARN_INTERVAL
                            });
                        }
                        let pk_bytes = *peer_public_key.as_bytes();
                        let allowed = warns.get(&pk_bytes).is_none_or(|&prev| {
                            now.saturating_duration_since(prev) >= COUNTER_REGRESSION_WARN_INTERVAL
                        });
                        if allowed {
                            warns.insert(pk_bytes, now);
                        }
                        allowed
                    };
                    if should_warn {
                        self.counter_regression_warn_count
                            .fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            peer_id = peer_id.0,
                            received_counter = init.counter.0,
                            high_water = last,
                            existing_live = existing_live == Some(true),
                            "MAC-valid v2 0x07 rejected due to counter regression (possible initiator clock step-back)"
                        );
                    }
                    return Err(ProofNetError::HandshakeCounterRegression {
                        received: init.counter.0,
                        high_water: last,
                    });
                }
                return Err(ProofNetError::ReplayDetected(init.counter.0));
            }
        }

        let our_recv_idx = self.index_table.allocate()?;
        let (session, resp) = Session::new_v2_responder_with_contract(
            identity.secret(),
            *identity.public_key(),
            *peer_public_key,
            our_recv_idx,
            &init,
            &self.session_config,
            Arc::clone(&self.clock),
            self.message_contract.load(Ordering::Acquire),
        )?;
        let session = Arc::new(session);

        // Advance per-peer replay high-water mark after full handshake derivation succeeds.
        self.last_v2_init_counter
            .write()
            .insert(*peer_public_key.as_bytes(), init.counter.0);

        let session_generation = self.next_session_generation.fetch_add(1, Ordering::AcqRel);
        if existing_live == Some(true) {
            // Non-destructive replacement: keep the live Upgraded session intact
            // and install the new ResponderUnconfirmed session as a receive-only
            // candidate until the initiator confirms with an AEAD-valid packet.
            if let Some(prev_candidate_idx) = self
                .pending_v2_candidates
                .write()
                .insert(peer_id.0, our_recv_idx)
            {
                self.index_table.remove(prev_candidate_idx);
            }
            let entry = Arc::new(SessionEntry::new_with_candidate(
                Arc::clone(&session),
                peer_id,
                oversight_mode,
                session_generation,
                true,
            ));
            self.index_table.insert(our_recv_idx, entry)?;
        } else {
            if existing_live.is_some() {
                self.remove_sessions_locked(peer_id, false)?;
            }
            let entry = Arc::new(SessionEntry::new(
                Arc::clone(&session),
                peer_id,
                oversight_mode,
                session_generation,
            ));
            self.index_table.insert(our_recv_idx, entry)?;
            self.peers.insert(
                peer_id.0,
                PeerSession {
                    session,
                    next_msg_id: AtomicU64::new(0),
                },
            );
            self.flush_assembler_for(peer_id, None);
        }

        // Sticky responder pin to wire v2 after successful v2 handshake (R5).
        self.pin_peer_v2(peer_did, Some(peer_public_key));

        let mut encoded = BytesMut::with_capacity(resp.encoded_len());
        resp.encode_into(&mut encoded)?;
        Ok(encoded.to_vec())
    }

    /// Complete an initiator-side wire v2 handshake or rekey upon receiving
    /// `0x08 HandshakeRespPQ`.
    ///
    /// Malformed or unauthenticated `0x08` packets are dropped without tearing
    /// down the pending `AwaitingConfirm` session so an unauthenticated
    /// observer cannot DoS an in-flight handshake; abandoned handshakes expire
    /// via `upgrade_deadline` in [`Self::tick`].
    ///
    /// The responder cannot send until it receives a packet from us. See
    /// [`Self::complete_v2_handshake_resp_confirming`].
    pub fn complete_v2_handshake_resp(&self, raw: &[u8], peer_did: Option<&str>) -> Result<PeerId> {
        self.complete_v2_handshake_resp_inner(raw, peer_did, false)
            .map(|(peer_id, _)| peer_id)
    }

    /// [`Self::complete_v2_handshake_resp`], also returning the packet that
    /// lets the responder send ([`is_session_confirmation`]).
    ///
    /// It is `None` unless this peer has sent us an authentic initial `0x07`. That
    /// is always so when both peers initiate at once, provided a transport delivers
    /// a peer's `0x07` before its `0x08`. A peer that has only ever answered may be
    /// one that refuses fragments, so it gets no confirmation and our first message
    /// confirms the session instead.
    ///
    /// It is also `None` after a rekey, where the responder can still send under
    /// the previous keys.
    pub fn complete_v2_handshake_resp_confirming(
        &self,
        raw: &[u8],
        peer_did: Option<&str>,
    ) -> Result<(PeerId, Option<EncryptedPayload>)> {
        self.complete_v2_handshake_resp_inner(raw, peer_did, true)
    }

    fn complete_v2_handshake_resp_inner(
        &self,
        raw: &[u8],
        peer_did: Option<&str>,
        confirm: bool,
    ) -> Result<(PeerId, Option<EncryptedPayload>)> {
        let resp = HandshakeRespPQ::decode_from(raw)?;
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");

        let entry = self
            .index_table
            .lookup(resp.receiver_index)
            .ok_or(ProofNetError::PeerNotFound(resp.receiver_index.0))?;
        let peer_id = entry.peer_id;
        let peer_pub = *entry.session.peer_static_public();

        let is_rekey = entry.session.state() == SessionState::Rekeying;
        let completed = entry.session.complete_v2_initiator(&resp)?;
        if let Some(displaced_old) = completed.displaced_old_index {
            self.index_table.remove(displaced_old);
            debug_assert!(
                self.index_table.lookup(displaced_old).is_none(),
                "displaced old_receiver_index {displaced_old:?} must not remain routed"
            );
        }

        self.pin_peer_v2(peer_did, Some(&peer_pub));
        if !is_rekey {
            // This session replaces one we had accepted, if any. The peer may have sent
            // messages under that one, so it stays routed until its deadline.
            let parked = self.pending_v2_candidates.write().remove(&peer_id.0);
            if let Some(parked) = parked.and_then(|idx| self.index_table.lookup(idx)) {
                parked.superseded.store(true, Ordering::Release);
            }
        }
        let peer_initiates = self.v2_initiators.read().contains(peer_pub.as_bytes());
        let confirmation = if confirm && !is_rekey && peer_initiates {
            Some(Self::encrypt_type_six(
                &entry.session,
                peer_id,
                CONFIRMATION_MSG_ID,
                0,
                2,
                &[],
            )?)
        } else {
            None
        };
        Ok((peer_id, confirmation))
    }

    /// Initiate a wire v2 rekey for an established peer, returning a fresh
    /// `0x07 HandshakeInitPQ` carrying a fresh ML-KEM-768 encapsulation key
    /// addressed to the peer's live `receiver_index`.
    pub fn initiate_v2_rekey(&self, peer_id: PeerId, offered_versions: u16) -> Result<Vec<u8>> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        let (session, their_live_idx, existing_entry) = {
            let peer = self
                .peers
                .get(&peer_id.0)
                .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
            let our_cur_idx = peer.session.our_receiver_index();
            let entry = self
                .index_table
                .lookup(our_cur_idx)
                .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
            let their_live_idx = peer
                .session
                .their_receiver_index()
                .unwrap_or(ReceiverIndex::NONE);
            (Arc::clone(&peer.session), their_live_idx, entry)
        };

        let counter = self.next_v2_handshake_counter()?;
        let pending_recv_idx = self.index_table.allocate()?;
        let init = session.initiate_v2_rekey_with_counter(
            pending_recv_idx,
            their_live_idx,
            offered_versions,
            None,
            counter,
        )?;

        // Register pending_recv_idx in index_table so the responder's 0x08
        // (and subsequent packets under the new epoch) route to this session.
        self.index_table.insert(pending_recv_idx, existing_entry)?;

        let mut encoded = BytesMut::with_capacity(init.encoded_len());
        init.encode_into(&mut encoded)?;
        Ok(encoded.to_vec())
    }

    /// Regenerate a fresh wire v2 rekey `0x07 HandshakeInitPQ` with a strictly
    /// higher monotonic counter and fresh ephemerals after a lost `0x08` /
    /// `SessionAction::RekeyDeadlineExpired` while retries remain (P2-C).
    pub fn retry_v2_rekey(&self, peer_id: PeerId) -> Result<Vec<u8>> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        let (session, their_live_idx, existing_entry) = {
            let peer = self
                .peers
                .get(&peer_id.0)
                .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
            let our_cur_idx = peer.session.our_receiver_index();
            let entry = self
                .index_table
                .lookup(our_cur_idx)
                .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
            let their_live_idx = peer
                .session
                .their_receiver_index()
                .unwrap_or(ReceiverIndex::NONE);
            (Arc::clone(&peer.session), their_live_idx, entry)
        };

        let counter = self.next_v2_handshake_counter()?;
        let new_pending_recv_idx = self.index_table.allocate()?;
        let (init, replaced_pending) =
            session.retry_v2_rekey(new_pending_recv_idx, their_live_idx, counter, None)?;

        if let Some(old_pending) = replaced_pending {
            self.index_table.remove(old_pending);
        }
        self.index_table
            .insert(new_pending_recv_idx, existing_entry)?;

        let mut encoded = BytesMut::with_capacity(init.encoded_len());
        init.encode_into(&mut encoded)?;
        Ok(encoded.to_vec())
    }

    // --- Session Lifecycle (Unit 7) ---

    /// Tick all sessions — check deadlines, handle expired/rekey/cleanup actions.
    ///
    /// Returns a list of (PeerId, SessionAction) for any sessions that need attention.
    /// Call this periodically (e.g., every poll cycle in the background poller).
    ///
    /// An expired session with a live replacement candidate pending is replaced
    /// by that candidate and not reported. Otherwise the caller removes the
    /// expired peer, with [`Self::remove_peer_if_expired`] if handshakes can be
    /// accepted concurrently.
    ///
    /// Serialized with the other peer-lifecycle mutations via `lifecycle`
    /// (deadline checks can move a session to `Expired`).
    pub fn tick(&self) -> Vec<(PeerId, SessionAction)> {
        self.tick_at(self.clock.monotonic_now())
    }

    /// Tick all sessions at an explicit monotonic instant `now`.
    pub fn tick_at(&self, now: Instant) -> Vec<(PeerId, SessionAction)> {
        let _lifecycle = self.lifecycle.lock().expect("lifecycle mutex poisoned");
        // Evict timed-out partial reassemblies so a peer that stops sending
        // mid-message cannot pin buffered fragments past the timeout.
        self.assembler
            .lock()
            .expect("assembler mutex poisoned")
            .cleanup();
        // The assembler guard above is released before taking cooling shards.
        // Keep retirement maintenance inside the existing lifecycle discipline.
        self.index_table.cleanup_cooling();
        let mut actions = Vec::new();
        let mut seen_sessions = HashSet::new();
        let mut stale_indices = Vec::new();
        let mut expired_candidates = Vec::new();
        for (recv_idx, entry) in self.index_table.iter() {
            // A draining session is never rekeyed. Its actions would name a `peer_id` that may
            // have a new session by now.
            if let Some(until) = *entry.draining_until.lock() {
                let ended = until <= now
                    || matches!(
                        entry.session.check_deadlines_at(now),
                        SessionAction::SessionExpired
                    );
                if ended {
                    stale_indices.push(recv_idx);
                }
                continue;
            }
            let session_ptr = Arc::as_ptr(&entry.session) as usize;
            if !seen_sessions.insert(session_ptr) {
                continue;
            }
            if entry.is_candidate.load(Ordering::Acquire) {
                let action = entry.session.check_deadlines_at(now);
                if matches!(
                    action,
                    SessionAction::UpgradeDeadlineExpired | SessionAction::SessionExpired
                ) {
                    stale_indices.push(recv_idx);
                    expired_candidates.push((entry.peer_id.0, recv_idx));
                }
                continue;
            }
            if let Some(stale_unconfirmed) = entry.session.expire_stale_unconfirmed_rekey_at(now) {
                stale_indices.push(stale_unconfirmed);
            }
            let action = entry.session.check_deadlines_at(now);
            if let SessionAction::CleanupOldKeys {
                old_receiver_index: Some(old_idx),
            } = action
            {
                stale_indices.push(old_idx);
            }
            if !matches!(action, SessionAction::None) {
                actions.push((entry.peer_id, action));
            }
        }
        for old_idx in stale_indices {
            self.index_table.remove(old_idx);
        }
        if !expired_candidates.is_empty() {
            let mut candidates = self.pending_v2_candidates.write();
            for (peer_id, idx) in expired_candidates {
                if candidates.get(&peer_id) == Some(&idx) {
                    candidates.remove(&peer_id);
                }
            }
        }
        // The peer is still being served when a candidate takes over, so its
        // old session's expiry must not reach a caller that would remove it.
        actions.retain(|(peer_id, _)| !self.replace_expired_with_candidate_locked(*peer_id));
        actions
    }
}

struct RegisteredV2Peer {
    peer_id: PeerId,
    public_key: PublicKey,
    did: Option<String>,
    hint_key: Zeroizing<[u8; 32]>,
}

/// Per-source-IP cooldown after a cookie-verified fallback-scan miss.
const FALLBACK_SCAN_COOLDOWN: Duration = Duration::from_secs(30);
/// Cap on tracked per-IP rate-limit entries to bound memory under distributed spray.
const FALLBACK_COOLDOWN_MAX_IPS: usize = 4_096;
/// Burst window for automatically engaging and auto-clearing `under_load` on
/// unknown `0x07` floods (time-windowed rate, never a permanent latch).
const AUTO_LOAD_BURST_WINDOW: Duration = Duration::from_secs(10);
/// Number of unmatched/unknown `0x07`s within [`AUTO_LOAD_BURST_WINDOW`] that
/// automatically enables `CookieManager::set_under_load(true)`.
const AUTO_LOAD_BURST_THRESHOLD: u32 = 32;

struct BurstState {
    window_start: Instant,
    misses: u32,
    /// Set only when `V2PeerDirectory` itself auto-engaged `under_load`, so
    /// the flag auto-clears once the burst window decays without ever clobbering
    /// a manual `CookieManager::set_under_load(true)` override.
    auto_engaged_until: Option<Instant>,
}

/// Cookie-first, source-address fast-path directory for inbound UDP wire v2
/// `0x07 HandshakeInitPQ` packets (P1-B).
///
/// DoS defenses:
/// - Under load: verifies the stateless `0x05` cookie FIRST (zero peer HMACs on
///   missing/invalid cookie), checks the O(1) `by_addr` fast path, and allows
///   cookie-verified fallback scans for NAT-roamed legitimate peers with a
///   per-IP cooldown (`fallback_scan_cooldown`) so return-routable attackers
///   cannot amplify O(N) scans across repeated packets (Probes E2 & F1).
/// - Not under load: checks the O(1) `by_addr` fast path first. Unauthenticated
///   (non-cookie-verified) fallback misses NEVER populate `fallback_scan_cooldown`
///   (preventing spoofed-IP lockout, Probe F2); instead they require a `0x05`
///   cookie challenge on subsequent uncached packets from that IP and feed a
///   time-windowed burst tracker that auto-engages and auto-clears `under_load`.
pub struct V2PeerDirectory {
    /// Lock order: OUTERMOST, taken before `by_addr` and before any
    /// `SessionManager` lock. [`Self::dispatch_inbound_init`] holds a read guard
    /// until the session is installed. `SessionManager` never calls back into
    /// the directory, so the order cannot invert.
    peers: parking_lot::RwLock<Vec<RegisteredV2Peer>>,
    by_addr: parking_lot::RwLock<HashMap<SocketAddr, Vec<usize>>>,
    /// Per-IP cooldown populated ONLY by cookie-verified fallback scan misses.
    fallback_scan_cooldown: parking_lot::RwLock<HashMap<IpAddr, Instant>>,
    /// Per-IP challenge-only map populated by non-cookie-verified fallback misses
    /// while not under load: forces a `0x05` cookie challenge (0 HMACs) on retry
    /// without ever locking out a legitimate peer that echoes the cookie.
    cookie_required_ips: parking_lot::RwLock<HashMap<IpAddr, Instant>>,
    unknown_burst: parking_lot::Mutex<BurstState>,
    clock: Arc<dyn SessionClock>,
    cookie_checks: AtomicU64,
    hmac_checks: AtomicU64,
    #[cfg(test)]
    before_accept: InboundCommitHook,
}

impl Default for V2PeerDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl V2PeerDirectory {
    pub fn new() -> Self {
        Self::new_with_clock(Arc::new(SystemClock))
    }

    /// Construct a `V2PeerDirectory` backed by an explicit [`SessionClock`]
    /// (for deterministic simulation and testing).
    pub fn new_with_clock(clock: Arc<dyn SessionClock>) -> Self {
        let now = clock.monotonic_now();
        Self {
            peers: parking_lot::RwLock::new(Vec::new()),
            by_addr: parking_lot::RwLock::new(HashMap::new()),
            fallback_scan_cooldown: parking_lot::RwLock::new(HashMap::new()),
            cookie_required_ips: parking_lot::RwLock::new(HashMap::new()),
            unknown_burst: parking_lot::Mutex::new(BurstState {
                window_start: now,
                misses: 0,
                auto_engaged_until: None,
            }),
            clock,
            cookie_checks: AtomicU64::new(0),
            hmac_checks: AtomicU64::new(0),
            #[cfg(test)]
            before_accept: std::sync::Mutex::new(None),
        }
    }

    /// Auto-clear `under_load` if it was auto-engaged by a prior burst and the
    /// burst window has decayed without further flood traffic (Probe F1).
    pub fn refresh_load_state(&self, cookies: &CookieManager) {
        let now = self.clock.monotonic_now();
        let mut burst = self.unknown_burst.lock();
        if let Some(until) = burst.auto_engaged_until {
            if now >= until {
                burst.auto_engaged_until = None;
                burst.window_start = now;
                burst.misses = 0;
                cookies.set_under_load(false);
                tracing::info!(
                    "auto-cleared v2 cookie under_load protection after burst window decayed"
                );
            }
        }
    }

    /// Engage time-windowed `auto_under_load` if not already manually enabled.
    fn engage_auto_under_load(burst: &mut BurstState, cookies: &CookieManager, now: Instant) {
        if !cookies.is_under_load() {
            cookies.set_under_load(true);
            burst.auto_engaged_until = Some(now + AUTO_LOAD_BURST_WINDOW);
            tracing::warn!(
                misses_in_window = burst.misses,
                "auto-engaged v2 cookie under_load protection after unknown 0x07 burst"
            );
        } else if burst.auto_engaged_until.is_some() {
            burst.auto_engaged_until = Some(now + AUTO_LOAD_BURST_WINDOW);
        }
    }

    /// Record an unmatched initial `0x07` and auto-engage time-windowed
    /// `under_load` if unknown `0x07`s reach [`AUTO_LOAD_BURST_THRESHOLD`]
    /// within [`AUTO_LOAD_BURST_WINDOW`].
    fn record_unknown_miss(&self, cookies: &CookieManager, now: Instant) {
        let mut burst = self.unknown_burst.lock();
        if now.saturating_duration_since(burst.window_start) >= AUTO_LOAD_BURST_WINDOW {
            burst.window_start = now;
            burst.misses = 1;
        } else {
            burst.misses = burst.misses.saturating_add(1);
        }
        if burst.misses >= AUTO_LOAD_BURST_THRESHOLD {
            Self::engage_auto_under_load(&mut burst, cookies, now);
        }
    }

    /// Register a peer allowed to initiate inbound UDP wire v2 handshakes.
    pub fn register_peer(
        &self,
        peer_id: PeerId,
        public_key: PublicKey,
        did: Option<String>,
        peer_addr: SocketAddr,
        hint_key: Zeroizing<[u8; 32]>,
    ) {
        let mut peers = self.peers.write();
        let idx = peers.len();
        peers.push(RegisteredV2Peer {
            peer_id,
            public_key,
            did,
            hint_key,
        });
        let mut by_addr = self.by_addr.write();
        by_addr.entry(peer_addr).or_default().push(idx);
    }

    /// Stop accepting initial wire v2 handshakes for `peer_id`.
    ///
    /// Returns `true` if a registration was removed. Call this before
    /// [`SessionManager::remove_peer`] when retiring a peer: a registration
    /// left behind lets the holder of that key open a new session under the
    /// retired id. This waits for any in-flight [`Self::dispatch_inbound_init`],
    /// so once it returns no further session can be installed for `peer_id`, and
    /// the `SessionManager::remove_peer` that follows removes any that was.
    pub fn remove_peer(&self, peer_id: PeerId) -> bool {
        let mut peers = self.peers.write();
        let mut by_addr = self.by_addr.write();
        let mut removed = false;
        while let Some(pos) = peers.iter().position(|p| p.peer_id == peer_id) {
            peers.remove(pos);
            by_addr.retain(|_, indices| {
                indices.retain(|&idx| idx != pos);
                for idx in indices.iter_mut().filter(|idx| **idx > pos) {
                    *idx -= 1;
                }
                !indices.is_empty()
            });
            removed = true;
        }
        removed
    }

    /// Number of registered v2 responder peers.
    pub fn len(&self) -> usize {
        self.peers.read().len()
    }

    /// Returns `true` if no v2 responder peers are registered.
    pub fn is_empty(&self) -> bool {
        self.peers.read().is_empty()
    }

    /// Total number of cookie gate / per-IP challenge checks performed.
    pub fn cookie_check_count(&self) -> u64 {
        self.cookie_checks.load(Ordering::Relaxed)
    }

    /// Total number of per-peer `HandshakeInitPQ::verify_mac` HMAC-SHA256
    /// computations performed during peer resolution.
    pub fn hmac_check_count(&self) -> u64 {
        self.hmac_checks.load(Ordering::Relaxed)
    }

    /// Dispatch an inbound wire v2 `0x07 HandshakeInitPQ` datagram from `src`,
    /// enforcing the cookie check under load BEFORE any per-peer HMAC scan,
    /// allowing cookie-verified fallback scans for NAT-roamed peers under a
    /// per-IP cooldown, and never letting unauthenticated packets poison a
    /// peer's fallback cooldown.
    pub fn dispatch_inbound_init(
        &self,
        sm: &SessionManager,
        cookies: &CookieManager,
        raw: &[u8],
        src: SocketAddr,
        oversight_mode: OversightMode,
    ) -> Result<Vec<u8>> {
        let init = HandshakeInitPQ::decode_from(raw)?;

        // Refresh time-windowed auto-under-load before evaluating load state
        // so burst protection decays automatically when traffic subsides.
        self.refresh_load_state(cookies);
        let now = self.clock.monotonic_now();

        // P1-B: Cookie check FIRST when under load — ZERO per-peer HMACs on
        // unauthenticated off-path spray.
        let under_load = cookies.is_under_load();
        let cookie_verified = if under_load {
            self.cookie_checks.fetch_add(1, Ordering::Relaxed);
            match init.cookie {
                Some(ref c) if cookies.verify_cookie(src, c) => true,
                _ => {
                    self.record_unknown_miss(cookies, now);
                    return Err(ProofNetError::CookieChallengeRequired);
                }
            }
        } else if let Some(ref c) = init.cookie {
            self.cookie_checks.fetch_add(1, Ordering::Relaxed);
            cookies.verify_cookie(src, c)
        } else {
            false
        };

        // Rekey on a live receiver_index routes in O(1) via SessionManager's
        // index_table without scanning registered initial-handshake peers.
        if init.receiver_index != ReceiverIndex::NONE {
            let dummy_pk = PublicKey::from([0u8; 32]);
            self.hmac_checks.fetch_add(1, Ordering::Relaxed);
            return sm.accept_v2_handshake_init(
                raw,
                &dummy_pk,
                PeerId(0),
                None,
                oversight_mode,
                Some((cookies, src)),
            );
        }

        // Initial 0x07: O(1) source-address fast path first.
        let mut checked_fast = Vec::new();
        let mut matched: Option<(PeerId, PublicKey, Option<String>)> = None;
        let mut require_cookie_challenge = false;
        // Held until the session is installed: releasing it after the match
        // would let `remove_peer` retire the peer first, and the session would
        // then be installed under a retired id.
        let list = self.peers.read();
        {
            if let Some(indices) = self.by_addr.read().get(&src) {
                for &idx in indices {
                    if let Some(p) = list.get(idx) {
                        checked_fast.push(idx);
                        self.hmac_checks.fetch_add(1, Ordering::Relaxed);
                        if init.verify_mac(&p.hint_key) {
                            matched = Some((p.peer_id, p.public_key, p.did.clone()));
                            break;
                        }
                    }
                }
            }

            // Fallback scan for NAT-roamed peers:
            // - Cookie-verified packets (both under load and not under load):
            //   allowed subject to per-IP `fallback_scan_cooldown` (1 miss per
            //   IP per 30 s). Roamed legitimate peers with a valid cookie always
            //   succeed (Probe F1); return-routable attackers spraying random
            //   0x07s are capped to 1 scan per 30 s (Probe E2).
            // - Non-cookie-verified packets (only reachable when `!under_load`):
            //   NEVER enter or consume `fallback_scan_cooldown` (Probe F2). If
            //   this IP already had a recent unauthenticated miss, require a
            //   `0x05` cookie challenge (0 HMACs) instead of locking it out.
            if matched.is_none() {
                let ip = src.ip();
                let fallback_allowed = if cookie_verified {
                    let mut cd = self.fallback_scan_cooldown.write();
                    if cd.len() >= FALLBACK_COOLDOWN_MAX_IPS {
                        cd.retain(|_, ts| {
                            now.saturating_duration_since(*ts) < FALLBACK_SCAN_COOLDOWN
                        });
                    }
                    if cd.len() >= FALLBACK_COOLDOWN_MAX_IPS {
                        false
                    } else {
                        cd.get(&ip).is_none_or(|&prev| {
                            now.saturating_duration_since(prev) >= FALLBACK_SCAN_COOLDOWN
                        })
                    }
                } else {
                    let mut req = self.cookie_required_ips.write();
                    if req.len() >= FALLBACK_COOLDOWN_MAX_IPS {
                        req.retain(|_, ts| {
                            now.saturating_duration_since(*ts) < FALLBACK_SCAN_COOLDOWN
                        });
                    }
                    let already_challenged = req.get(&ip).is_some_and(|&prev| {
                        now.saturating_duration_since(prev) < FALLBACK_SCAN_COOLDOWN
                    });
                    if already_challenged || req.len() >= FALLBACK_COOLDOWN_MAX_IPS {
                        require_cookie_challenge = true;
                        false
                    } else {
                        true
                    }
                };

                if fallback_allowed {
                    let mut roamed_idx = None;
                    for (idx, p) in list.iter().enumerate() {
                        if checked_fast.contains(&idx) {
                            continue;
                        }
                        self.hmac_checks.fetch_add(1, Ordering::Relaxed);
                        if init.verify_mac(&p.hint_key) {
                            matched = Some((p.peer_id, p.public_key, p.did.clone()));
                            roamed_idx = Some(idx);
                            break;
                        }
                    }
                    if let Some(idx) = roamed_idx {
                        let mut by_addr = self.by_addr.write();
                        let entry = by_addr.entry(src).or_default();
                        if !entry.contains(&idx) {
                            entry.push(idx);
                        }
                        self.cookie_required_ips.write().remove(&ip);
                    } else if cookie_verified {
                        // Only cookie-verified misses enter fallback_scan_cooldown.
                        self.fallback_scan_cooldown.write().insert(ip, now);
                    } else {
                        // Unauthenticated miss: require a 0x05 cookie on retry,
                        // NEVER poison fallback_scan_cooldown (Probe F2).
                        self.cookie_required_ips.write().insert(ip, now);
                    }
                }
            }
        }

        if let Some((peer_id, peer_pk, peer_did)) = matched {
            #[cfg(test)]
            run_inbound_commit_hook(&self.before_accept);
            sm.accept_v2_handshake_init(
                raw,
                &peer_pk,
                peer_id,
                peer_did.as_deref(),
                oversight_mode,
                Some((cookies, src)),
            )
        } else if require_cookie_challenge {
            self.cookie_checks.fetch_add(1, Ordering::Relaxed);
            self.record_unknown_miss(cookies, now);
            Err(ProofNetError::CookieChallengeRequired)
        } else {
            self.record_unknown_miss(cookies, now);
            Err(ProofNetError::InvalidSetupMac(init.sender_index.0))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityKeypair;
    use crate::protocol::wire::WIRE_VERSIONS_V1_V2;
    use crate::types::Counter;
    use std::collections::VecDeque;
    use x25519_dalek::StaticSecret;

    fn connect_managers(alice: &SessionManager, bob: &SessionManager) {
        let alice_recv_for_bob = alice.receiver_index_for_peer(PeerId(1)).unwrap();
        let bob_recv_for_alice = bob.receiver_index_for_peer(PeerId(0)).unwrap();
        alice
            .set_peer_receiver_index(PeerId(1), bob_recv_for_alice)
            .unwrap();
        bob.set_peer_receiver_index(PeerId(0), alice_recv_for_bob)
            .unwrap();
        upgrade_managers(alice, bob);
    }

    /// Exchange session ephemerals so both sides reach Upgraded — the only
    /// state that carries traffic (GHST-1393).
    fn upgrade_managers(alice: &SessionManager, bob: &SessionManager) {
        let (alice_eph, _) = alice.initiate_ephemeral_exchange(PeerId(1)).unwrap();
        let (bob_eph, _) = bob.initiate_ephemeral_exchange(PeerId(0)).unwrap();
        alice
            .complete_ephemeral_exchange(PeerId(1), bob_eph)
            .unwrap();
        bob.complete_ephemeral_exchange(PeerId(0), alice_eph)
            .unwrap();
    }

    /// Removing a directory entry blocks that key and leaves the address index
    /// of the remaining peers intact.
    #[test]
    fn v2_directory_remove_peer_rejects_removed_key_only() {
        let responder_id = IdentityKeypair::generate();
        let responder_pub = *responder_id.public_key();
        let responder_secret = StaticSecret::from(responder_id.secret().to_bytes());
        let responder = SessionManager::new(responder_id);
        let directory = V2PeerDirectory::new();
        let cookies = CookieManager::new();
        let addr = |n: u8| SocketAddr::from(([127, 0, 0, n], 9000));

        let initiators: Vec<SessionManager> = (1..=3u8)
            .map(|n| {
                let id = IdentityKeypair::generate();
                let public = *id.public_key();
                let shared = kdf::compute_static_shared(&responder_secret, &public).unwrap();
                directory.register_peer(
                    PeerId(n.into()),
                    public,
                    None,
                    addr(n),
                    Zeroizing::new(mac::compute_hint_key(&shared)),
                );
                SessionManager::new(id)
            })
            .collect();

        assert!(directory.remove_peer(PeerId(1)));
        assert!(!directory.remove_peer(PeerId(1)));
        assert_eq!(directory.len(), 2);

        let dispatch = |n: u8| {
            let init = initiators[usize::from(n) - 1]
                .initiate_v2_handshake(
                    &responder_pub,
                    PeerId(0),
                    OversightMode::Autonomous,
                    crate::protocol::wire::WIRE_VERSIONS_V1_V2,
                    None,
                )
                .unwrap();
            directory.dispatch_inbound_init(
                &responder,
                &cookies,
                &init,
                addr(n),
                OversightMode::Autonomous,
            )
        };
        for n in [2u8, 3] {
            let hmacs_before = directory.hmac_check_count();
            dispatch(n).unwrap();
            assert_eq!(
                directory.hmac_check_count() - hmacs_before,
                1,
                "remaining peer {n} must still resolve through its address"
            );
            assert!(responder
                .receiver_index_for_peer(PeerId(n.into()))
                .is_some());
        }
        assert!(dispatch(1).is_err());
        assert!(responder.receiver_index_for_peer(PeerId(1)).is_none());
    }

    /// `remove_peer` landing between the directory match and the session install
    /// must not leave a session behind under the retired id.
    #[test]
    fn v2_directory_remove_peer_waits_for_in_flight_dispatch() {
        let responder_id = IdentityKeypair::generate();
        let responder_pub = *responder_id.public_key();
        let initiator_id = IdentityKeypair::generate();
        let initiator_pub = *initiator_id.public_key();
        let shared = kdf::compute_static_shared(responder_id.secret(), &initiator_pub).unwrap();
        let responder = Arc::new(SessionManager::new(responder_id));
        let directory = Arc::new(V2PeerDirectory::new());
        let src = SocketAddr::from(([127, 0, 0, 1], 9000));
        let peer = PeerId(1);
        directory.register_peer(
            peer,
            initiator_pub,
            None,
            src,
            Zeroizing::new(mac::compute_hint_key(&shared)),
        );
        let init = SessionManager::new(initiator_id)
            .initiate_v2_handshake(
                &responder_pub,
                PeerId(0),
                OversightMode::Autonomous,
                crate::protocol::wire::WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap();

        let (removed_tx, removed_rx) = std::sync::mpsc::channel();
        let (sm, dir) = (Arc::clone(&responder), Arc::clone(&directory));
        let (blocked_tx, blocked_rx) = std::sync::mpsc::channel();
        *directory.before_accept.lock().unwrap() = Some(Box::new(move || {
            std::thread::spawn(move || {
                assert!(dir.remove_peer(peer));
                let _ = sm.remove_peer(peer);
                removed_tx.send(()).unwrap();
            });
            // Give the removal every chance to finish inside the gap.
            let finished = removed_rx.recv_timeout(Duration::from_millis(300)).is_ok();
            blocked_tx.send((!finished, removed_rx)).unwrap();
        }));

        let dispatch = || {
            directory.dispatch_inbound_init(
                &responder,
                &CookieManager::new(),
                &init,
                src,
                OversightMode::Autonomous,
            )
        };
        dispatch().unwrap();
        let (blocked, removed_rx) = blocked_rx.recv().unwrap();
        if blocked {
            removed_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        }

        assert_eq!(responder.peer_session_state(peer), None);
        assert_eq!(responder.index_table.iter().count(), 0);
        assert!(blocked, "removal must wait for the in-flight dispatch");
        assert!(dispatch().is_err());
    }

    struct ManualClock {
        start: Instant,
        offset: std::sync::Mutex<Duration>,
    }

    impl ManualClock {
        fn advance(&self, by: Duration) {
            *self.offset.lock().unwrap() += by;
        }
    }

    impl SessionClock for ManualClock {
        fn monotonic_now(&self) -> Instant {
            self.start + *self.offset.lock().unwrap()
        }

        fn unix_micros(&self) -> u64 {
            1 + self.offset.lock().unwrap().as_micros() as u64
        }
    }

    const INITIATOR: PeerId = PeerId(1);
    const RESPONDER: PeerId = PeerId(0);

    /// A responder on a manual clock and an initiator that can restart its
    /// session at will.
    struct V2Pair {
        clock: Arc<ManualClock>,
        initiator: SessionManager,
        responder: SessionManager,
    }

    impl V2Pair {
        /// Confirmed session, then a replacement `0x07` answered 5 s before it
        /// expires. Returns a packet sealed under the original session.
        fn with_pending_candidate() -> (Self, Vec<u8>) {
            let clock = Arc::new(ManualClock {
                start: Instant::now(),
                offset: std::sync::Mutex::new(Duration::ZERO),
            });
            let manager = || {
                SessionManager::new_with_clock(
                    IdentityKeypair::generate(),
                    SessionConfig::default(),
                    false,
                    clock.clone(),
                )
            };
            let pair = Self {
                initiator: manager(),
                responder: manager(),
                clock: clock.clone(),
            };
            pair.handshake();
            pair.deliver(&pair.seal(b"first")).unwrap();
            let old_packet = pair.seal(b"old session");
            clock.advance(SessionConfig::default().session_lifetime - Duration::from_secs(5));
            pair.initiator.remove_peer(RESPONDER).unwrap();
            pair.handshake();
            assert_eq!(pair.responder.index_table.iter().count(), 2);
            (pair, old_packet)
        }

        fn handshake(&self) {
            let init = self
                .initiator
                .initiate_v2_handshake(
                    self.responder.static_identity().public_key(),
                    RESPONDER,
                    OversightMode::Autonomous,
                    crate::protocol::wire::WIRE_VERSIONS_V1_V2,
                    None,
                )
                .unwrap();
            let resp = self
                .responder
                .accept_v2_handshake_init(
                    &init,
                    self.initiator.static_identity().public_key(),
                    INITIATOR,
                    None,
                    OversightMode::Autonomous,
                    None,
                )
                .unwrap();
            self.initiator
                .complete_v2_handshake_resp(&resp, None)
                .unwrap();
        }

        fn seal(&self, payload: &[u8]) -> Vec<u8> {
            self.initiator
                .prepare_outbound(RESPONDER, payload)
                .unwrap()
                .as_bytes()
                .to_vec()
        }

        fn deliver(&self, packet: &[u8]) -> Result<Vec<u8>> {
            self.responder.process_inbound(packet).map(|(_, p, _)| p)
        }
    }

    #[test]
    fn session_expiry_hands_over_to_pending_candidate() {
        let (pair, old_packet) = V2Pair::with_pending_candidate();
        let first_packet = pair.seal(b"new session");

        pair.clock.advance(Duration::from_secs(6));
        assert!(
            pair.responder.tick().is_empty(),
            "no expiry may be reported for a peer that is still served"
        );
        assert_eq!(
            pair.responder.peer_session_state(INITIATOR),
            Some(SessionState::ResponderUnconfirmed)
        );
        assert_eq!(pair.responder.index_table.iter().count(), 1);
        assert!(pair.responder.pending_v2_candidates.read().is_empty());
        assert!(pair.deliver(&old_packet).is_err());

        assert_eq!(pair.deliver(&first_packet).unwrap(), b"new session");
        assert!(pair.responder.is_session_upgraded(INITIATOR));
        let reply = pair.responder.prepare_outbound(INITIATOR, b"re").unwrap();
        let (_, payload, _) = pair.initiator.process_inbound(reply.as_bytes()).unwrap();
        assert_eq!(payload, b"re");
    }

    #[test]
    fn unconfirmed_candidate_expires_after_taking_over() {
        let (pair, _) = V2Pair::with_pending_candidate();
        pair.clock.advance(Duration::from_secs(6));
        assert!(pair.responder.tick().is_empty());

        // 11 s after its handshake: past the candidate's own upgrade deadline.
        pair.clock.advance(Duration::from_secs(5));
        assert_eq!(
            pair.responder.tick(),
            vec![(INITIATOR, SessionAction::UpgradeDeadlineExpired)]
        );
        assert!(pair.responder.remove_peer_if_expired(INITIATOR).unwrap());
        assert_eq!(pair.responder.peer_count(), 0);
        assert_eq!(pair.responder.index_table.iter().count(), 0);
    }

    /// Both deadlines passing before a single tick must not revive the candidate.
    #[test]
    fn candidate_past_its_own_deadline_does_not_take_over() {
        let (pair, _) = V2Pair::with_pending_candidate();
        pair.clock.advance(Duration::from_secs(11));
        assert_eq!(
            pair.responder.tick(),
            vec![(INITIATOR, SessionAction::SessionExpired)]
        );
        assert!(pair.responder.remove_peer_if_expired(INITIATOR).unwrap());
        assert_eq!(pair.responder.index_table.iter().count(), 0);
        assert!(pair.responder.pending_v2_candidates.read().is_empty());
    }

    /// A handshake accepted between `tick` and the caller's removal survives.
    #[test]
    fn remove_peer_if_expired_spares_a_replaced_session() {
        let (pair, _) = V2Pair::with_pending_candidate();
        pair.clock.advance(Duration::from_secs(11));
        assert_eq!(pair.responder.tick().len(), 1);
        pair.initiator.remove_peer(RESPONDER).unwrap();
        pair.handshake();

        assert!(!pair.responder.remove_peer_if_expired(INITIATOR).unwrap());
        assert_eq!(pair.deliver(&pair.seal(b"kept")).unwrap(), b"kept");
    }

    /// Two SessionManagers exchange messages through byte buffers.
    #[test]
    fn round_trip_two_managers() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();

        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();

        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);

        let alice_peer_id = PeerId(0);
        let bob_peer_id = PeerId(1);

        // Alice adds Bob, Bob adds Alice
        alice
            .add_peer(&bob_pub, bob_peer_id, OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, alice_peer_id, OversightMode::Autonomous)
            .unwrap();

        // Exchange receiver indices:
        // Alice's receiver_index_for_peer(bob_peer_id) is what Bob should use to reach Alice
        let alice_recv_for_bob = alice.receiver_index_for_peer(bob_peer_id).unwrap();
        let bob_recv_for_alice = bob.receiver_index_for_peer(alice_peer_id).unwrap();

        // Tell Alice that Bob's receiver index is bob_recv_for_alice
        alice
            .set_peer_receiver_index(bob_peer_id, bob_recv_for_alice)
            .unwrap();
        // Tell Bob that Alice's receiver index is alice_recv_for_bob
        bob.set_peer_receiver_index(alice_peer_id, alice_recv_for_bob)
            .unwrap();
        upgrade_managers(&alice, &bob);

        // Alice encrypts a message for Bob
        let plaintext = b"hello from alice";
        let packet = alice.prepare_outbound(bob_peer_id, plaintext).unwrap();

        // Bob decrypts it
        let (sender, decrypted, action) = bob.process_inbound(packet.as_bytes()).unwrap();
        assert_eq!(sender, alice_peer_id);
        assert_eq!(&decrypted, plaintext);
        assert_eq!(action, OversightAction::Allow);

        // Bob encrypts a reply for Alice
        let reply = b"hello from bob";
        let reply_packet = bob.prepare_outbound(alice_peer_id, reply).unwrap();

        // Alice decrypts it
        let (sender2, decrypted2, action2) =
            alice.process_inbound(reply_packet.as_bytes()).unwrap();
        assert_eq!(sender2, bob_peer_id);
        assert_eq!(&decrypted2, reply);
        assert_eq!(action2, OversightAction::Allow);
    }

    #[test]
    fn replay_detection() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();

        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();

        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);

        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();

        let alice_recv = alice.receiver_index_for_peer(PeerId(1)).unwrap();
        let bob_recv = bob.receiver_index_for_peer(PeerId(0)).unwrap();

        alice.set_peer_receiver_index(PeerId(1), bob_recv).unwrap();
        bob.set_peer_receiver_index(PeerId(0), alice_recv).unwrap();
        upgrade_managers(&alice, &bob);

        let packet = alice.prepare_outbound(PeerId(1), b"test").unwrap();

        // First decrypt succeeds
        bob.process_inbound(packet.as_bytes()).unwrap();

        // Replayed packet should fail
        let result = bob.process_inbound(packet.as_bytes());
        assert!(result.is_err());
    }

    #[test]
    fn add_peer_rejects_all_zero_public_key() {
        let local_id = IdentityKeypair::generate();
        let mgr = SessionManager::new(local_id);
        let zero = PublicKey::from([0u8; 32]);
        let err = mgr
            .add_peer(&zero, PeerId(0), OversightMode::Autonomous)
            .unwrap_err();
        assert!(
            matches!(err, ProofNetError::NonContributoryKey),
            "zero peer key must be NonContributoryKey, got {err:?}"
        );
    }

    #[test]
    fn add_peer_rejects_low_order_point_one() {
        let local_id = IdentityKeypair::generate();
        let mgr = SessionManager::new(local_id);
        let mut one = [0u8; 32];
        one[0] = 1;
        let err = mgr
            .add_peer(&PublicKey::from(one), PeerId(0), OversightMode::Autonomous)
            .unwrap_err();
        assert!(matches!(err, ProofNetError::NonContributoryKey));
    }

    #[test]
    fn verify_session_setup_mac_with_pubkey_rejects_zero_key() {
        // Falsifying scenario: anyone can forge a setup MAC under the
        // all-zero shared secret. Pre-fix, verify_session_setup_mac_with_pubkey
        // accepts that MAC for the identity public key.
        let local_id = IdentityKeypair::generate();
        let my_pub = local_id.public_key().to_bytes();
        let mgr = SessionManager::new(local_id);
        let zero = PublicKey::from([0u8; 32]);
        let idx = 7u32;
        let forged = setup_mac_instance(
            &[0u8; 32],
            SetupRole::Initiator,
            zero.as_bytes(),
            &my_pub,
            idx,
            zero.as_bytes(),
            None,
        )
        .finalize()
        .into_bytes();

        assert!(
            !mgr.verify_session_setup_mac_with_pubkey(
                &zero,
                SetupRole::Initiator,
                idx,
                &zero,
                &forged,
            ),
            "forged MAC under the zero shared secret must not verify"
        );
    }

    #[test]
    fn their_receiver_index_none_until_learned() {
        let local = IdentityKeypair::generate();
        let peer = IdentityKeypair::generate();
        let mgr = SessionManager::new(local);
        mgr.add_peer(peer.public_key(), PeerId(1), OversightMode::Autonomous)
            .unwrap();
        assert_eq!(
            mgr.their_receiver_index_for_peer(PeerId(1)),
            Some(ReceiverIndex::NONE)
        );
        assert!(mgr.receiver_index_for_peer(PeerId(1)).is_some());
        mgr.set_peer_receiver_index(PeerId(1), ReceiverIndex(42))
            .unwrap();
        assert_eq!(
            mgr.their_receiver_index_for_peer(PeerId(1)),
            Some(ReceiverIndex(42))
        );
    }

    /// GHST-1166 B4: the central setter refuses the reserved NONE sentinel
    /// (and unknown peers), while a valid index still round-trips.
    #[test]
    fn set_peer_receiver_index_rejects_none_sentinel() {
        let local = IdentityKeypair::generate();
        let peer = IdentityKeypair::generate();
        let mgr = SessionManager::new(local);
        mgr.add_peer(peer.public_key(), PeerId(1), OversightMode::Autonomous)
            .unwrap();

        let err = mgr
            .set_peer_receiver_index(PeerId(1), ReceiverIndex::NONE)
            .unwrap_err();
        assert!(matches!(err, ProofNetError::InvalidReceiverIndex(0)));
        assert_eq!(
            mgr.their_receiver_index_for_peer(PeerId(1)),
            Some(ReceiverIndex::NONE),
            "rejected sentinel must not alter state (still unlearned)"
        );

        // Unknown peer errors instead of silently no-opping.
        let err = mgr
            .set_peer_receiver_index(PeerId(99), ReceiverIndex(7))
            .unwrap_err();
        assert!(matches!(err, ProofNetError::PeerNotFound(99)));

        // Valid index still works.
        mgr.set_peer_receiver_index(PeerId(1), ReceiverIndex(42))
            .unwrap();
        assert_eq!(
            mgr.their_receiver_index_for_peer(PeerId(1)),
            Some(ReceiverIndex(42))
        );
    }

    #[test]
    fn add_peer_rejects_duplicate_peer_id() {
        let local_id = IdentityKeypair::generate();
        let peer_id = IdentityKeypair::generate();
        let mgr = SessionManager::new(local_id);

        mgr.add_peer(peer_id.public_key(), PeerId(7), OversightMode::Autonomous)
            .unwrap();

        let result = mgr.add_peer(peer_id.public_key(), PeerId(7), OversightMode::Autonomous);
        assert!(matches!(
            result,
            Err(ProofNetError::Config(msg)) if msg == "peer already exists - remove before re-adding"
        ));
    }

    #[test]
    fn forged_type_six_does_not_poison_replay_window() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();

        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();

        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);

        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        connect_managers(&alice, &bob);

        let valid_packet = alice.prepare_outbound(PeerId(1), b"auth first").unwrap();
        let mut forged_packet = valid_packet.as_bytes().to_vec();
        let last = forged_packet.len() - 1;
        forged_packet[last] ^= 0x01;

        let forged_result = bob.process_inbound(&forged_packet);
        assert!(matches!(
            forged_result,
            Err(ProofNetError::DecryptionFailed)
        ));

        let (sender, decrypted, _action) = bob.process_inbound(valid_packet.as_bytes()).unwrap();
        assert_eq!(sender, PeerId(0));
        assert_eq!(decrypted, b"auth first");
    }

    #[test]
    fn forged_type_two_does_not_poison_replay_window() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();

        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();

        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);

        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        connect_managers(&alice, &bob);

        let alice_peer = alice.peers.get(&PeerId(1).0).unwrap();
        let counter = alice_peer.session.next_counter().unwrap();
        let header = TypeTwoHeader {
            signal: SignalByte::default(),
            reserved: 0,
            receiver_index: alice_peer.session.their_receiver_index().unwrap(),
            counter,
        };

        let mut valid_packet = BytesMut::with_capacity(TYPE_TWO_HEADER_SIZE + 4 + 16);
        header.encode_into(&mut valid_packet).unwrap();
        let aad = valid_packet[..TYPE_TWO_HEADER_SIZE].to_vec();
        let header_len = valid_packet.len();
        valid_packet.put_slice(b"ping");
        let mut ciphertext = valid_packet.split_off(header_len);
        let keys = alice_peer.session.keys();
        aead::encrypt_in_place(&keys.send, counter, &aad, &mut ciphertext).unwrap();
        drop(keys);
        valid_packet.unsplit(ciphertext);
        drop(alice_peer);

        let mut forged_packet = valid_packet.to_vec();
        let last = forged_packet.len() - 1;
        forged_packet[last] ^= 0x01;

        let forged_result = bob.process_inbound(&forged_packet);
        assert!(matches!(
            forged_result,
            Err(ProofNetError::DecryptionFailed)
        ));

        let (sender, decrypted, _action) = bob.process_inbound(&valid_packet).unwrap();
        assert_eq!(sender, PeerId(0));
        assert_eq!(decrypted, b"ping");
    }

    #[test]
    fn unknown_receiver_index_fails() {
        let alice_id = IdentityKeypair::generate();
        let alice = SessionManager::new(alice_id);

        // Craft a minimal Type 0x06 packet with a bogus receiver index
        let mut fake = BytesMut::with_capacity(TYPE_SIX_MIN_SIZE);
        let header = TypeSixHeader {
            signal: SignalByte::default(),
            receiver_index: ReceiverIndex(0xDEAD),
            counter: Counter(0),
            msg_id: 0,
            fragment: 0,
            total: 1,
        };
        header.encode_into(&mut fake).unwrap();
        // Append 16 bytes of zeros for the AEAD tag
        fake.put_bytes(0, 16);

        let result = alice.process_inbound(&fake);
        assert!(matches!(result, Err(ProofNetError::PeerNotFound(_))));
    }

    #[test]
    fn prepare_outbound_no_peer_fails() {
        let id = IdentityKeypair::generate();
        let mgr = SessionManager::new(id);
        let result = mgr.prepare_outbound(PeerId(99), b"data");
        assert!(result.is_err());
    }

    #[test]
    fn multiple_messages_sequential() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();

        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();

        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);

        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();

        let alice_recv = alice.receiver_index_for_peer(PeerId(1)).unwrap();
        let bob_recv = bob.receiver_index_for_peer(PeerId(0)).unwrap();

        alice.set_peer_receiver_index(PeerId(1), bob_recv).unwrap();
        bob.set_peer_receiver_index(PeerId(0), alice_recv).unwrap();
        upgrade_managers(&alice, &bob);

        // Send 100 messages, each with a unique counter
        for i in 0..100u32 {
            let msg = format!("message {i}");
            let packet = alice.prepare_outbound(PeerId(1), msg.as_bytes()).unwrap();
            let (peer, decrypted, _action) = bob.process_inbound(packet.as_bytes()).unwrap();
            assert_eq!(peer, PeerId(0));
            assert_eq!(decrypted, msg.as_bytes());
        }
    }

    /// Two managers with each other committed as peers, sessions still Initial.
    fn initial_pair() -> (SessionManager, SessionManager, PublicKey, PublicKey) {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();
        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);
        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        (alice, bob, alice_pub, bob_pub)
    }

    /// The ephemeral a manager's session for `peer` advertises in its payload.
    fn payload_eph(mgr: &SessionManager, peer: PeerId) -> PublicKey {
        decode_setup_payload(&mgr.session_setup_payload(peer).unwrap()).unwrap()
    }

    /// Run the full relay handshake the way consumers do: `init` sends an
    /// Initiator setup, `resp` verifies + accepts and replies as Responder,
    /// `init` verifies + accepts the reply. Returns both outcomes.
    fn handshake(
        init: &SessionManager,
        init_peer: PeerId,
        resp: &SessionManager,
        resp_peer: PeerId,
    ) -> (EphemeralOutcome, EphemeralOutcome) {
        let i_idx = init.receiver_index_for_peer(init_peer).unwrap().0;
        let i_mac = init
            .session_setup_mac(init_peer, SetupRole::Initiator, i_idx)
            .unwrap();
        let i_eph = payload_eph(init, init_peer);
        assert!(resp.verify_session_setup_mac(
            resp_peer,
            SetupRole::Initiator,
            i_idx,
            &i_eph,
            &i_mac
        ));
        let r_out = resp
            .accept_peer_setup(
                resp_peer,
                SetupRole::Initiator,
                i_eph,
                ReceiverIndex(i_idx),
                &i_mac,
            )
            .unwrap();

        let r_idx = resp.receiver_index_for_peer(resp_peer).unwrap().0;
        let r_mac = resp
            .session_setup_mac(resp_peer, SetupRole::Responder, r_idx)
            .unwrap();
        let r_eph = payload_eph(resp, resp_peer);
        assert!(init.verify_session_setup_mac(
            init_peer,
            SetupRole::Responder,
            r_idx,
            &r_eph,
            &r_mac
        ));
        let i_out = init
            .accept_peer_setup(
                init_peer,
                SetupRole::Responder,
                r_eph,
                ReceiverIndex(r_idx),
                &r_mac,
            )
            .unwrap();
        (i_out, r_out)
    }

    fn assert_round_trip(a: &SessionManager, a_peer: PeerId, b: &SessionManager, b_peer: PeerId) {
        let pkt = a.prepare_outbound(a_peer, b"ping").unwrap();
        let (from, got, _) = b.process_inbound(pkt.as_bytes()).unwrap();
        assert_eq!((from, got.as_slice()), (b_peer, &b"ping"[..]));
        let pkt = b.prepare_outbound(b_peer, b"pong").unwrap();
        let (from, got, _) = a.process_inbound(pkt.as_bytes()).unwrap();
        assert_eq!((from, got.as_slice()), (a_peer, &b"pong"[..]));
    }

    #[test]
    fn setup_payload_roundtrip_and_strict_decode() {
        let eph = PublicKey::from([7u8; 32]);
        let bytes = encode_setup_payload(&eph);
        assert_eq!(bytes.len(), SESSION_SETUP_PAYLOAD_LEN);
        assert_eq!(decode_setup_payload(&bytes).unwrap().to_bytes(), [7u8; 32]);
        // No static-only fallback: empty / short / long / wrong version all fail.
        let low_order = |point: [u8; 32]| {
            let mut v = vec![SESSION_SETUP_PAYLOAD_VERSION];
            v.extend_from_slice(&point);
            v
        };
        let mut order8 = [0u8; 32];
        order8[0] = 1; // the identity-adjacent point u = 1 (order 4)
        for bad in [
            vec![],
            vec![1u8; 32],
            vec![1u8; 34],
            {
                let mut v = bytes.clone();
                v[0] = 2;
                v
            },
            low_order([0u8; 32]),
            low_order(order8),
        ] {
            assert!(matches!(
                decode_setup_payload(&bad),
                Err(ProofNetError::InvalidSetupPayload(_))
            ));
        }
    }

    #[test]
    fn session_setup_mac_roundtrip() {
        let (alice, bob, _, _) = initial_pair();
        let alice_recv = alice.receiver_index_for_peer(PeerId(1)).unwrap();
        let eph = payload_eph(&alice, PeerId(1));
        let mac = alice
            .session_setup_mac(PeerId(1), SetupRole::Initiator, alice_recv.0)
            .unwrap();

        assert!(bob.verify_session_setup_mac(
            PeerId(0),
            SetupRole::Initiator,
            alice_recv.0,
            &eph,
            &mac
        ));
        // Tampered receiver index fails.
        assert!(!bob.verify_session_setup_mac(
            PeerId(0),
            SetupRole::Initiator,
            alice_recv.0 + 1,
            &eph,
            &mac
        ));
        // A swapped ephemeral fails: the relay cannot substitute its own key.
        let other = payload_eph(&bob, PeerId(0));
        assert!(!bob.verify_session_setup_mac(
            PeerId(0),
            SetupRole::Initiator,
            alice_recv.0,
            &other,
            &mac
        ));
        // Wrong role fails.
        assert!(!bob.verify_session_setup_mac(
            PeerId(0),
            SetupRole::Responder,
            alice_recv.0,
            &eph,
            &mac
        ));
        // Wrong peer fails.
        assert!(!bob.verify_session_setup_mac(
            PeerId(99),
            SetupRole::Initiator,
            alice_recv.0,
            &eph,
            &mac
        ));
    }

    /// GHST-108 core property: a MAC produced in one direction must not verify
    /// when reflected back to the producer / reinterpreted in the opposite role.
    #[test]
    fn session_setup_mac_anti_reflection() {
        let (alice, bob, _, _) = initial_pair();
        let idx = 7u32;
        let eph = payload_eph(&alice, PeerId(1));
        let mac = alice
            .session_setup_mac(PeerId(1), SetupRole::Initiator, idx)
            .unwrap();
        assert!(bob.verify_session_setup_mac(PeerId(0), SetupRole::Initiator, idx, &eph, &mac));
        assert!(
            !alice.verify_session_setup_mac(PeerId(1), SetupRole::Initiator, idx, &eph, &mac),
            "reflected MAC verified as initiator"
        );
        assert!(
            !alice.verify_session_setup_mac(PeerId(1), SetupRole::Responder, idx, &eph, &mac),
            "reflected MAC verified as responder"
        );
    }

    /// A Responder MAC binds the initiator ephemeral it answers: a reply to an
    /// earlier session of the initiator (e.g. before a restart) never verifies,
    /// so the initiator cannot complete with keys the responder does not hold.
    #[test]
    fn responder_mac_binds_answered_initiator_ephemeral() {
        let (alice, bob, _, bob_pub) = initial_pair();
        // No responder MAC before the session is bound to an initiator eph.
        assert!(bob
            .session_setup_mac(PeerId(0), SetupRole::Responder, 9)
            .is_none());
        let alice_eph = payload_eph(&alice, PeerId(1));
        bob.accept_peer_ephemeral(PeerId(0), SetupRole::Initiator, alice_eph)
            .unwrap();
        let bob_eph = payload_eph(&bob, PeerId(0));
        let reply = bob
            .session_setup_mac(PeerId(0), SetupRole::Responder, 9)
            .unwrap();
        assert!(alice.verify_session_setup_mac(
            PeerId(1),
            SetupRole::Responder,
            9,
            &bob_eph,
            &reply
        ));

        // Alice starts a fresh session (new ephemeral): the old reply is stale.
        alice.remove_peer(PeerId(1)).unwrap();
        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        assert!(!alice.verify_session_setup_mac(
            PeerId(1),
            SetupRole::Responder,
            9,
            &bob_eph,
            &reply
        ));
    }

    #[test]
    fn verify_with_pubkey_accepts_only_initiator_role() {
        let (alice, bob, alice_pub, _) = initial_pair();
        let eph = payload_eph(&alice, PeerId(1));
        let mac = alice
            .session_setup_mac(PeerId(1), SetupRole::Initiator, 3)
            .unwrap();
        assert!(bob.verify_session_setup_mac_with_pubkey(
            &alice_pub,
            SetupRole::Initiator,
            3,
            &eph,
            &mac
        ));
        assert!(!bob.verify_session_setup_mac_with_pubkey(
            &alice_pub,
            SetupRole::Responder,
            3,
            &eph,
            &mac
        ));
    }

    /// GHST-111 key separation + GHST-1393 layout, pinned. The MAC key is the
    /// labeled-HKDF output of `static_shared`; the message now carries the
    /// producer ephemeral under the v2 domain.
    #[test]
    fn session_setup_mac_key_is_labeled_hkdf() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();
        let static_shared = kdf::compute_static_shared(alice_id.secret(), &bob_pub).unwrap();
        let alice = SessionManager::new(alice_id);
        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        let eph = payload_eph(&alice, PeerId(1));

        let idx = 5u32;
        let mac = alice
            .session_setup_mac(PeerId(1), SetupRole::Initiator, idx)
            .unwrap();

        let hk = Hkdf::<Sha256>::new(Some(b"proofnet-session-setup-mac-v1"), &static_shared);
        let mut mac_key = [0u8; 32];
        hk.expand(b"session-setup-mac", &mut mac_key).unwrap();
        assert_ne!(
            mac_key, static_shared,
            "MAC key must not equal static_shared"
        );

        let mut expected = Hmac::<Sha256>::new_from_slice(&mac_key).unwrap();
        expected.update(b"proofnet-session-setup-mac-v2");
        expected.update(b":");
        expected.update(b"initiator");
        expected.update(b":");
        expected.update(alice_pub.as_bytes()); // initiator = Alice
        expected.update(bob_pub.as_bytes()); // responder = Bob
        expected.update(&idx.to_le_bytes());
        expected.update(eph.as_bytes());
        assert_eq!(
            mac,
            expected.finalize().into_bytes().to_vec(),
            "MAC layout/derivation drifted"
        );
    }

    /// GHST-567/GHST-1393 golden byte vectors for the v2 `session_setup` MAC,
    /// computed INDEPENDENTLY of this crate (Python stdlib RFC 5869 HKDF-SHA256
    /// + HMAC-SHA256). Do not regenerate from Rust output. Reproduce:
    /// ```text
    /// mac_key = HKDF-SHA256(salt=b"proofnet-session-setup-mac-v1",
    ///                       ikm=[0x42;32], info=b"session-setup-mac", L=32)
    /// init = HMAC(mac_key, b"proofnet-session-setup-mac-v2:initiator:"
    ///             ‖ [0x01;32] ‖ [0x02;32] ‖ le32(0x01020304) ‖ [0x03;32])
    /// resp = HMAC(mac_key, b"proofnet-session-setup-mac-v2:responder:"
    ///             ‖ [0x01;32] ‖ [0x02;32] ‖ le32(0x01020304) ‖ [0x04;32] ‖ [0x03;32])
    /// ```
    #[test]
    fn session_setup_mac_golden_vector() {
        let static_shared = [0x42u8; 32];
        let initiator_pub = [0x01u8; 32];
        let responder_pub = [0x02u8; 32];
        let receiver_index = 0x0102_0304u32;
        let initiator_eph = [0x03u8; 32];
        let responder_eph = [0x04u8; 32];

        let init = setup_mac_instance(
            &static_shared,
            SetupRole::Initiator,
            &initiator_pub,
            &responder_pub,
            receiver_index,
            &initiator_eph,
            None,
        )
        .finalize()
        .into_bytes()
        .to_vec();
        assert_eq!(
            init,
            hex::decode("67627e50e48f9cbcf52d069fa794243ba9ac74c15822f0b45bfa3fedee9958ed")
                .unwrap(),
            "initiator setup MAC golden vector drifted — protocol break"
        );

        let resp = setup_mac_instance(
            &static_shared,
            SetupRole::Responder,
            &responder_pub,
            &initiator_pub,
            receiver_index,
            &responder_eph,
            Some(&initiator_eph),
        )
        .finalize()
        .into_bytes()
        .to_vec();
        assert_eq!(
            resp,
            hex::decode("bad8ba1f81e85f8f0bd139941e1d1ef45580b479beb2cd84920a2a9545af408a")
                .unwrap(),
            "responder setup MAC golden vector drifted — protocol break"
        );
    }

    #[test]
    fn two_managers_ephemeral_upgrade() {
        let (alice, bob, _, _) = initial_pair();
        let (a, b) = handshake(&alice, PeerId(1), &bob, PeerId(0));
        assert_eq!(
            (a, b),
            (EphemeralOutcome::Completed, EphemeralOutcome::Completed)
        );
        assert!(alice.is_session_upgraded(PeerId(1)));
        assert!(bob.is_session_upgraded(PeerId(0)));
        assert_round_trip(&alice, PeerId(1), &bob, PeerId(0));
    }

    /// Glare: both sides send Initiator setups before seeing the other's. Each
    /// completes with the other's ephemeral; the Responder replies that follow
    /// are recognised as current, and both derive the same keys.
    #[test]
    fn glare_initiator_setups_converge() {
        let (alice, bob, _, _) = initial_pair();
        let a_eph = payload_eph(&alice, PeerId(1));
        let b_eph = payload_eph(&bob, PeerId(0));
        assert_eq!(
            alice
                .accept_peer_ephemeral(PeerId(1), SetupRole::Initiator, b_eph)
                .unwrap(),
            EphemeralOutcome::Completed
        );
        assert_eq!(
            bob.accept_peer_ephemeral(PeerId(0), SetupRole::Initiator, a_eph)
                .unwrap(),
            EphemeralOutcome::Completed
        );
        // The crossing Responder replies carry the same ephemerals.
        assert_eq!(
            alice
                .accept_peer_ephemeral(PeerId(1), SetupRole::Responder, b_eph)
                .unwrap(),
            EphemeralOutcome::AlreadyCurrent
        );
        let a_idx = alice.receiver_index_for_peer(PeerId(1)).unwrap();
        let b_idx = bob.receiver_index_for_peer(PeerId(0)).unwrap();
        alice.set_peer_receiver_index(PeerId(1), b_idx).unwrap();
        bob.set_peer_receiver_index(PeerId(0), a_idx).unwrap();
        assert_round_trip(&alice, PeerId(1), &bob, PeerId(0));
    }

    /// Crossing v1 setups, with their MACs and receiver indices, converge in every delivery
    /// order. Each side sends one Initiator setup and answers the one it gets.
    #[test]
    fn crossed_v1_setups_converge_in_every_order() {
        type Setup = (SetupRole, PublicKey, ReceiverIndex, Vec<u8>);
        fn setup(from: &SessionManager, to: PeerId, role: SetupRole) -> Setup {
            let idx = from.receiver_index_for_peer(to).unwrap();
            let mac = from.session_setup_mac(to, role, idx.0).unwrap();
            (role, payload_eph(from, to), idx, mac)
        }

        // Bit n of `order` picks who receives on turn n, if both have something waiting.
        for order in 0..16u8 {
            let (alice, bob, _, _) = initial_pair();
            let mut to_alice = VecDeque::from([setup(&bob, PeerId(0), SetupRole::Initiator)]);
            let mut to_bob = VecDeque::from([setup(&alice, PeerId(1), SetupRole::Initiator)]);
            let mut turn = 0;
            while !(to_alice.is_empty() && to_bob.is_empty()) {
                let alice_receives =
                    to_bob.is_empty() || (!to_alice.is_empty() && order >> turn & 1 == 1);
                turn += 1;
                let (at, peer, inbox, replies) = if alice_receives {
                    (&alice, PeerId(1), &mut to_alice, &mut to_bob)
                } else {
                    (&bob, PeerId(0), &mut to_bob, &mut to_alice)
                };
                let (role, eph, idx, mac) = inbox.pop_front().unwrap();
                let outcome = at.accept_peer_setup(peer, role, eph, idx, &mac).unwrap();
                assert_ne!(outcome, EphemeralOutcome::Rebuilt, "order {order:04b}");
                if role == SetupRole::Initiator {
                    replies.push_back(setup(at, peer, SetupRole::Responder));
                }
            }
            assert_round_trip(&alice, PeerId(1), &bob, PeerId(0));
            assert_round_trip(&bob, PeerId(0), &alice, PeerId(1));
        }
    }

    /// Two managers that know each other as `PeerId(0)`, lower static key first.
    fn v2_pair() -> (SessionManager, SessionManager) {
        let (a, b) = (IdentityKeypair::generate(), IdentityKeypair::generate());
        let (low, high) = if a.public_key().as_bytes() < b.public_key().as_bytes() {
            (a, b)
        } else {
            (b, a)
        };
        (SessionManager::new(low), SessionManager::new(high))
    }

    fn v2_initiate(from: &SessionManager, to: &SessionManager) -> Vec<u8> {
        from.initiate_v2_handshake(
            to.static_identity().public_key(),
            PeerId(0),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap()
    }

    fn v2_accept(at: &SessionManager, from: &SessionManager, init: &[u8]) -> Result<Vec<u8>> {
        at.accept_v2_handshake_init(
            init,
            from.static_identity().public_key(),
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None,
        )
    }

    /// Completes at the initiator, returning the confirmation if there is one.
    fn v2_complete(at: &SessionManager, resp: &[u8]) -> Option<Vec<u8>> {
        let (_, packet) = at
            .complete_v2_handshake_resp_confirming(resp, None)
            .unwrap();
        packet.map(|p| p.as_bytes().to_vec())
    }

    #[test]
    fn message_contract_needs_both_sides() {
        for (initiator, responder) in [(true, true), (true, false), (false, true), (false, false)] {
            let (alice, bob) = v2_pair();
            if initiator {
                alice.set_message_contract(true);
            }
            if responder {
                bob.set_message_contract(true);
            }
            let init = v2_initiate(&alice, &bob);
            let resp = v2_accept(&bob, &alice, &init).unwrap();
            v2_complete(&alice, &resp);
            let both = initiator && responder;
            assert_eq!(alice.session_has_message_contract(PeerId(0)), both);
            assert_eq!(bob.session_has_message_contract(PeerId(0)), both);
            assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));
            assert_round_trip(&bob, PeerId(0), &alice, PeerId(0));
        }
    }

    /// The offer is authenticated: whoever strips it on the way breaks the handshake.
    #[test]
    fn stripped_message_contract_offer_is_refused() {
        let (alice, bob) = v2_pair();
        alice.set_message_contract(true);
        bob.set_message_contract(true);
        let init = v2_initiate(&alice, &bob);
        let mut parsed = HandshakeInitPQ::decode_from(&init).unwrap();
        assert_ne!(parsed.offered_versions & WIRE_FEATURE_MESSAGE_CONTRACT, 0);
        parsed.offered_versions &= !WIRE_FEATURE_MESSAGE_CONTRACT;
        let mut stripped = bytes::BytesMut::new();
        parsed.encode_into(&mut stripped).unwrap();
        assert!(v2_accept(&bob, &alice, &stripped).is_err());
        assert!(v2_accept(&bob, &alice, &init).is_ok());
    }

    /// Crossed handshakes up to the `0x08`: the initiator, the unconfirmed responder and the
    /// initiator's confirmation.
    fn v2_pair_with_confirmation() -> (SessionManager, SessionManager, Vec<u8>) {
        let (alice, bob) = v2_pair();
        let (from_alice, from_bob) = (v2_initiate(&alice, &bob), v2_initiate(&bob, &alice));
        assert!(matches!(
            v2_accept(&alice, &bob, &from_bob),
            Err(ProofNetError::HandshakeGlareIgnored)
        ));
        let resp = v2_accept(&bob, &alice, &from_alice).unwrap();
        let packet = v2_complete(&alice, &resp).unwrap();
        (alice, bob, packet)
    }

    /// Bob replaces his static key. What Alice sent before she knows still arrives, a new
    /// handshake under the new key takes over at once, and the old session ends with its window.
    #[test]
    fn drained_session_only_receives_until_its_window_ends() {
        const WINDOW: Duration = Duration::from_secs(60);
        let clock = Arc::new(ManualClock {
            start: Instant::now(),
            offset: std::sync::Mutex::new(Duration::ZERO),
        });
        let manager = || {
            SessionManager::new_with_clock(
                IdentityKeypair::generate(),
                SessionConfig::default(),
                false,
                clock.clone(),
            )
        };
        let (alice, bob) = (manager(), manager());
        let resp = v2_accept(&bob, &alice, &v2_initiate(&alice, &bob)).unwrap();
        v2_complete(&alice, &resp);
        assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));
        let in_flight = alice.prepare_outbound(PeerId(0), b"in flight").unwrap();
        let late = alice.prepare_outbound(PeerId(0), b"late").unwrap();

        let old_pub = *bob.static_identity().public_key();
        bob.set_static_identity(IdentityKeypair::generate());
        assert_ne!(*bob.static_identity().public_key(), old_pub);
        assert!(bob.drain_peer(PeerId(0), WINDOW));
        assert!(bob.prepare_outbound(PeerId(0), b"no").is_err());
        assert_eq!(bob.session_wire_version(PeerId(0)), None);

        alice.remove_peer(PeerId(0)).unwrap();
        let resp = v2_accept(&alice, &bob, &v2_initiate(&bob, &alice)).unwrap();
        v2_complete(&bob, &resp);
        assert_round_trip(&bob, PeerId(0), &alice, PeerId(0));
        let (_, got, _) = bob.process_inbound(in_flight.as_bytes()).unwrap();
        assert_eq!(got, b"in flight");
        // The old session did not become the current one again.
        assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));

        clock.advance(WINDOW);
        bob.tick();
        assert!(bob.process_inbound(late.as_bytes()).is_err());
        assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));
    }

    #[test]
    fn removing_a_peer_ends_its_drain() {
        let (alice, bob) = v2_pair();
        // There is nothing to drain before a session carried traffic.
        v2_initiate(&alice, &bob);
        assert!(!alice.drain_peer(PeerId(0), Duration::from_secs(60)));

        let resp = v2_accept(&bob, &alice, &v2_initiate(&alice, &bob)).unwrap();
        v2_complete(&alice, &resp);
        assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));
        let packet = alice.prepare_outbound(PeerId(0), b"late").unwrap();
        assert!(bob.drain_peer(PeerId(0), Duration::from_secs(60)));
        bob.remove_peer(PeerId(0)).unwrap();
        assert!(bob.process_inbound(packet.as_bytes()).is_err());
        assert_eq!(bob.index_table.iter().count(), 0);
    }

    #[test]
    fn a_draining_session_cannot_be_rekeyed() {
        let (alice, bob) = v2_pair();
        let resp = v2_accept(&bob, &alice, &v2_initiate(&alice, &bob)).unwrap();
        v2_complete(&alice, &resp);
        assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));
        let in_flight = alice.prepare_outbound(PeerId(0), b"in flight").unwrap();
        let rekey = alice
            .initiate_v2_rekey(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        assert!(bob.drain_peer(PeerId(0), Duration::from_secs(60)));
        let routes = bob.index_table.iter().count();
        assert!(matches!(
            v2_accept(&bob, &alice, &rekey),
            Err(ProofNetError::PeerNotFound(_))
        ));
        assert_eq!(bob.index_table.iter().count(), routes);
        let (_, got, _) = bob.process_inbound(in_flight.as_bytes()).unwrap();
        assert_eq!(got, b"in flight");

        alice.remove_peer(PeerId(0)).unwrap();
        let resp = v2_accept(&bob, &alice, &v2_initiate(&alice, &bob)).unwrap();
        v2_complete(&alice, &resp);
        assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));
    }

    /// Responder-only peers refuse fragments, so a peer that has never sent an authentic
    /// `0x07` is not sent a confirmation, however often we connect.
    #[test]
    fn peer_that_only_answers_is_never_sent_a_confirmation() {
        let (alice, bob) = v2_pair();
        for _ in 0..6 {
            let init = v2_initiate(&alice, &bob);
            let mut forged = v2_initiate(&v2_pair().0, &alice);
            assert!(v2_accept(&alice, &bob, &forged).is_err());
            forged[0] ^= 1;
            assert!(v2_accept(&alice, &bob, &forged).is_err());

            let resp = v2_accept(&bob, &alice, &init).unwrap();
            assert_eq!(v2_complete(&alice, &resp), None);
            assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));
            assert_round_trip(&bob, PeerId(0), &alice, PeerId(0));
            alice.remove_peer(PeerId(0)).unwrap();
        }
    }

    /// Bob answered Alice and then starts his own handshake to send. Alice's message under
    /// the accepted session arrives before, or after, that handshake completes.
    #[test]
    fn reinitiating_keeps_the_accepted_session_receivable() {
        for old_message_first in [true, false] {
            let (alice, bob) = v2_pair();
            let init = v2_initiate(&alice, &bob);
            let resp = v2_accept(&bob, &alice, &init).unwrap();
            assert_eq!(v2_complete(&alice, &resp), None);
            let in_flight = alice.prepare_outbound(PeerId(0), b"in flight").unwrap();

            let init = bob
                .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
                .unwrap();
            assert!(bob.has_replacement_candidate(PeerId(0)));
            assert!(bob.prepare_outbound(PeerId(0), b"early").is_err());
            let resp = v2_accept(&alice, &bob, &init).unwrap();

            let receive = || bob.process_inbound(in_flight.as_bytes()).unwrap().1;
            if old_message_first {
                assert_eq!(receive(), b"in flight");
                assert!(bob.complete_v2_handshake_resp(&resp, None).is_err());
            } else {
                let packet = v2_complete(&bob, &resp).expect("Alice has initiated");
                alice.process_inbound_assembled(&packet).unwrap();
                assert_eq!(receive(), b"in flight");
            }
            assert!(!bob.has_replacement_candidate(PeerId(0)));
            assert_round_trip(&bob, PeerId(0), &alice, PeerId(0));
            assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));
            assert!(matches!(
                bob.process_inbound(in_flight.as_bytes()),
                Err(ProofNetError::ReplayDetected(_))
            ));
        }
    }

    #[test]
    fn cancel_pending_handshake_restores_accepted_session() {
        let (alice, bob) = v2_pair();
        let init = v2_initiate(&alice, &bob);
        let resp = v2_accept(&bob, &alice, &init).unwrap();
        assert_eq!(v2_complete(&alice, &resp), None);
        let accepted_idx = bob.receiver_index_for_peer(PeerId(0)).unwrap();
        let in_flight = alice.prepare_outbound(PeerId(0), b"in flight").unwrap();

        let reinit_pkt = bob
            .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        let failed_idx = HandshakeInitPQ::decode_from(&reinit_pkt)
            .unwrap()
            .sender_index;
        assert_ne!(failed_idx, accepted_idx);
        assert_eq!(
            bob.peer_session_state(PeerId(0)),
            Some(SessionState::AwaitingConfirm)
        );
        assert!(bob.has_replacement_candidate(PeerId(0)));

        // Cancel the failed re-initiation: only `failed_idx` is removed and the
        // accepted `ResponderUnconfirmed` session is restored intact.
        assert!(bob
            .cancel_pending_v2_handshake(PeerId(0), failed_idx)
            .unwrap());
        assert_eq!(bob.receiver_index_for_peer(PeerId(0)), Some(accepted_idx));
        assert_eq!(
            bob.peer_session_state(PeerId(0)),
            Some(SessionState::ResponderUnconfirmed)
        );
        assert!(!bob.has_replacement_candidate(PeerId(0)));
        assert!(bob.index_table.lookup(failed_idx).is_none());
        assert!(bob.index_table.lookup(accepted_idx).is_some());

        // Calling cancel a second time is an idempotent no-op.
        assert!(!bob
            .cancel_pending_v2_handshake(PeerId(0), failed_idx)
            .unwrap());

        // Alice's queued message decrypts cleanly and confirms the session.
        assert_eq!(
            bob.process_inbound(in_flight.as_bytes()).unwrap().1,
            b"in flight"
        );
        assert_eq!(
            bob.peer_session_state(PeerId(0)),
            Some(SessionState::Upgraded)
        );
        assert!(matches!(
            bob.process_inbound(in_flight.as_bytes()),
            Err(ProofNetError::ReplayDetected(_))
        ));

        // Bidirectional traffic now succeeds over the confirmed session.
        assert_round_trip(&bob, PeerId(0), &alice, PeerId(0));
        assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));
    }

    #[test]
    fn cancel_pending_handshake_does_not_clobber_promoted_candidate() {
        let (alice, bob) = v2_pair();
        let init = v2_initiate(&alice, &bob);
        let resp = v2_accept(&bob, &alice, &init).unwrap();
        assert_eq!(v2_complete(&alice, &resp), None);
        let accepted_idx = bob.receiver_index_for_peer(PeerId(0)).unwrap();
        let in_flight = alice.prepare_outbound(PeerId(0), b"in flight").unwrap();

        let reinit_pkt = bob
            .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        let failed_idx = HandshakeInitPQ::decode_from(&reinit_pkt)
            .unwrap()
            .sender_index;

        // Race: Alice's in-flight message arrives and promotes the accepted
        // candidate BEFORE the failed POST rollback runs.
        assert_eq!(
            bob.process_inbound(in_flight.as_bytes()).unwrap().1,
            b"in flight"
        );
        assert_eq!(
            bob.peer_session_state(PeerId(0)),
            Some(SessionState::Upgraded)
        );
        assert_eq!(bob.receiver_index_for_peer(PeerId(0)), Some(accepted_idx));

        // Rollback must be a no-op and leave the promoted session untouched.
        assert!(!bob
            .cancel_pending_v2_handshake(PeerId(0), failed_idx)
            .unwrap());
        assert_eq!(
            bob.peer_session_state(PeerId(0)),
            Some(SessionState::Upgraded)
        );
        assert_eq!(bob.receiver_index_for_peer(PeerId(0)), Some(accepted_idx));
        assert_round_trip(&bob, PeerId(0), &alice, PeerId(0));
        assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));
    }

    #[test]
    fn cancel_pending_handshake_preserves_deadline_and_handles_expiry_and_replacement() {
        // 1. Restoring preserves the original upgrade deadline (does not reset it).
        let clock = Arc::new(ManualClock {
            start: Instant::now(),
            offset: std::sync::Mutex::new(Duration::ZERO),
        });
        let cfg = SessionConfig::default();
        let alice = SessionManager::new_with_clock(
            IdentityKeypair::generate(),
            cfg.clone(),
            false,
            clock.clone(),
        );
        let bob = SessionManager::new_with_clock(
            IdentityKeypair::generate(),
            cfg.clone(),
            false,
            clock.clone(),
        );
        let init = v2_initiate(&alice, &bob);
        let resp = v2_accept(&bob, &alice, &init).unwrap();
        assert_eq!(v2_complete(&alice, &resp), None);
        let accepted_idx = bob.receiver_index_for_peer(PeerId(0)).unwrap();

        clock.advance(cfg.upgrade_deadline - Duration::from_secs(5));
        let reinit_pkt = bob
            .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        let failed_idx = HandshakeInitPQ::decode_from(&reinit_pkt)
            .unwrap()
            .sender_index;
        assert!(bob
            .cancel_pending_v2_handshake(PeerId(0), failed_idx)
            .unwrap());
        assert_eq!(bob.receiver_index_for_peer(PeerId(0)), Some(accepted_idx));
        // Advancing past the original deadline expires the restored session.
        clock.advance(Duration::from_secs(6));
        let actions = bob.tick();
        assert!(actions
            .iter()
            .any(|(p, a)| *p == PeerId(0) && matches!(a, SessionAction::UpgradeDeadlineExpired)));
        bob.remove_peer(PeerId(0)).unwrap();

        // 2. If the parked candidate expires before cancel, cancel cleans up the
        //    failed AwaitingConfirm session and returns true.
        alice.remove_peer(PeerId(0)).unwrap();
        let init2 = v2_initiate(&alice, &bob);
        let resp2 = v2_accept(&bob, &alice, &init2).unwrap();
        assert_eq!(v2_complete(&alice, &resp2), None);
        clock.advance(cfg.upgrade_deadline - Duration::from_secs(5));
        let reinit_pkt2 = bob
            .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        let failed_idx2 = HandshakeInitPQ::decode_from(&reinit_pkt2)
            .unwrap()
            .sender_index;
        // Advance past candidate's deadline (but NOT failed_idx2's deadline).
        clock.advance(Duration::from_secs(6));
        let _ = bob.tick();
        assert!(!bob.has_replacement_candidate(PeerId(0)));
        assert_eq!(
            bob.peer_session_state(PeerId(0)),
            Some(SessionState::AwaitingConfirm)
        );
        assert!(bob
            .cancel_pending_v2_handshake(PeerId(0), failed_idx2)
            .unwrap());
        assert_eq!(bob.peer_session_state(PeerId(0)), None);
        assert!(bob.index_table.lookup(failed_idx2).is_none());

        // 3. Passing a stale failed_idx does not disturb a newer AwaitingConfirm session.
        let newer_pkt = bob
            .initiate_v2_handshake(
                alice.static_identity().public_key(),
                PeerId(0),
                OversightMode::Autonomous,
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap();
        let newer_idx = HandshakeInitPQ::decode_from(&newer_pkt)
            .unwrap()
            .sender_index;
        assert!(!bob
            .cancel_pending_v2_handshake(PeerId(0), failed_idx2)
            .unwrap());
        assert_eq!(bob.receiver_index_for_peer(PeerId(0)), Some(newer_idx));
        assert_eq!(
            bob.peer_session_state(PeerId(0)),
            Some(SessionState::AwaitingConfirm)
        );
    }

    #[test]
    fn oversight_mode_persists_across_cancellation_promotion_and_aba_flip() {
        use std::sync::mpsc::channel;

        // 1. Cancellation after update_oversight_mode preserves Blocked on the restored session.
        let (alice, bob) = v2_pair();
        let init = v2_initiate(&alice, &bob);
        let resp = v2_accept(&bob, &alice, &init).unwrap();
        assert_eq!(v2_complete(&alice, &resp), None);
        let in_flight = alice.prepare_outbound(PeerId(0), b"blocked").unwrap();

        let reinit_pkt = bob
            .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        let failed_idx = HandshakeInitPQ::decode_from(&reinit_pkt)
            .unwrap()
            .sender_index;

        bob.update_oversight_mode(PeerId(0), OversightMode::Blocked)
            .unwrap();
        assert_eq!(
            bob.get_oversight_mode(PeerId(0)),
            Some(OversightMode::Blocked)
        );

        assert!(bob
            .cancel_pending_v2_handshake(PeerId(0), failed_idx)
            .unwrap());
        assert_eq!(
            bob.get_oversight_mode(PeerId(0)),
            Some(OversightMode::Blocked)
        );
        let (_, payload, action) = bob.process_inbound(in_flight.as_bytes()).unwrap();
        assert_eq!(action, OversightAction::Drop);
        assert!(payload.is_empty());
        assert_eq!(
            bob.peer_session_state(PeerId(0)),
            Some(SessionState::ResponderUnconfirmed)
        );

        // 2. Promotion after update_oversight_mode sees the updated mode (Gated) on the candidate.
        let (alice, bob) = v2_pair();
        let init = v2_initiate(&alice, &bob);
        let resp = v2_accept(&bob, &alice, &init).unwrap();
        assert_eq!(v2_complete(&alice, &resp), None);
        let in_flight = alice.prepare_outbound(PeerId(0), b"gated").unwrap();
        let _ = bob
            .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        bob.update_oversight_mode(PeerId(0), OversightMode::Gated)
            .unwrap();
        let (_, payload, action) = bob.process_inbound(in_flight.as_bytes()).unwrap();
        assert_eq!(payload, b"gated");
        assert_eq!(action, OversightAction::Queue);
        assert_eq!(
            bob.get_oversight_mode(PeerId(0)),
            Some(OversightMode::Gated)
        );

        // 3. Concurrent A -> B -> A policy flip while a decrypt on the parked candidate
        //    is paused before commit invalidates the read and prevents promotion.
        let (alice, bob) = v2_pair();
        let init = v2_initiate(&alice, &bob);
        let resp = v2_accept(&bob, &alice, &init).unwrap();
        assert_eq!(v2_complete(&alice, &resp), None);
        let in_flight = alice.prepare_outbound(PeerId(0), b"paused").unwrap();
        let reinit_pkt = bob
            .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        let pending_idx = HandshakeInitPQ::decode_from(&reinit_pkt)
            .unwrap()
            .sender_index;

        let bob = Arc::new(bob);
        let (paused_tx, paused_rx) = channel();
        let (resume_tx, resume_rx) = channel();
        *bob.before_inbound_commit.lock().unwrap() = Some(Box::new(move || {
            paused_tx.send(()).unwrap();
            resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        }));
        let receiver = {
            let bob = Arc::clone(&bob);
            let raw = in_flight.as_bytes().to_vec();
            std::thread::spawn(move || bob.process_inbound(&raw))
        };
        paused_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        // Flip Autonomous -> Blocked -> Autonomous while the parked decrypt is paused.
        bob.update_oversight_mode(PeerId(0), OversightMode::Blocked)
            .unwrap();
        bob.update_oversight_mode(PeerId(0), OversightMode::Autonomous)
            .unwrap();
        resume_tx.send(()).unwrap();

        let err = receiver.join().unwrap().unwrap_err();
        assert!(
            matches!(err, ProofNetError::FragmentReassembly(_)),
            "expected stale decrypt rejection after A->B->A flip, got {err:?}"
        );
        // Stale decrypt must NOT have promoted the parked candidate.
        assert_eq!(bob.receiver_index_for_peer(PeerId(0)), Some(pending_idx));
        assert_eq!(
            bob.peer_session_state(PeerId(0)),
            Some(SessionState::AwaitingConfirm)
        );
        assert!(bob.has_replacement_candidate(PeerId(0)));
    }

    #[test]
    fn retrying_pending_replacement_preserves_parked_candidate_and_deadline() {
        let clock = Arc::new(ManualClock {
            start: Instant::now(),
            offset: std::sync::Mutex::new(Duration::ZERO),
        });
        let cfg = SessionConfig::default();
        let alice = SessionManager::new_with_clock(
            IdentityKeypair::generate(),
            cfg.clone(),
            false,
            clock.clone(),
        );
        let bob = SessionManager::new_with_clock(
            IdentityKeypair::generate(),
            cfg.clone(),
            false,
            clock.clone(),
        );

        let init = v2_initiate(&alice, &bob);
        let resp = v2_accept(&bob, &alice, &init).unwrap();
        assert_eq!(v2_complete(&alice, &resp), None);
        let accepted_idx = bob.receiver_index_for_peer(PeerId(0)).unwrap();

        // First re-initiation attempt succeeds on wire (unanswered).
        clock.advance(Duration::from_secs(3));
        let attempt1_pkt = bob
            .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        let attempt1_idx = HandshakeInitPQ::decode_from(&attempt1_pkt)
            .unwrap()
            .sender_index;
        assert!(bob.has_replacement_candidate(PeerId(0)));
        assert_eq!(bob.receiver_index_for_peer(PeerId(0)), Some(attempt1_idx));

        // Second re-initiation retry replaces ONLY attempt1, keeping accepted_idx parked.
        clock.advance(Duration::from_secs(3));
        let attempt2_pkt = bob
            .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        let attempt2_idx = HandshakeInitPQ::decode_from(&attempt2_pkt)
            .unwrap()
            .sender_index;
        assert_ne!(attempt2_idx, attempt1_idx);
        assert_ne!(attempt2_idx, accepted_idx);
        assert!(bob.index_table.lookup(attempt1_idx).is_none());
        assert!(bob.index_table.lookup(accepted_idx).is_some());
        assert!(bob.has_replacement_candidate(PeerId(0)));
        assert_eq!(bob.receiver_index_for_peer(PeerId(0)), Some(attempt2_idx));

        // Cancelling the second attempt restores accepted_idx with its ORIGINAL deadline
        // (6s already elapsed out of 10s upgrade_deadline, so +5s expires it).
        assert!(bob
            .cancel_pending_v2_handshake(PeerId(0), attempt2_idx)
            .unwrap());
        assert_eq!(bob.receiver_index_for_peer(PeerId(0)), Some(accepted_idx));
        assert_eq!(
            bob.peer_session_state(PeerId(0)),
            Some(SessionState::ResponderUnconfirmed)
        );
        clock.advance(cfg.upgrade_deadline - Duration::from_secs(5));
        let actions = bob.tick();
        assert!(actions
            .iter()
            .any(|(p, a)| *p == PeerId(0) && matches!(a, SessionAction::UpgradeDeadlineExpired)));
    }

    #[test]
    fn cancel_fresh_handshake_preserves_concurrent_glare_acceptance() {
        // Ensure Alice has the lower static key so Bob yields on glare.
        let (alice, bob) = loop {
            let (a, b) = v2_pair();
            if a.static_identity().public_key().as_bytes()
                < b.static_identity().public_key().as_bytes()
            {
                break (a, b);
            }
        };
        let bob_init = v2_initiate(&bob, &alice);
        let bob_failed_idx = HandshakeInitPQ::decode_from(&bob_init)
            .unwrap()
            .sender_index;

        // Concurrent UDP initiation from Alice wins glare and installs ResponderUnconfirmed.
        let alice_init = v2_initiate(&alice, &bob);
        let resp = v2_accept(&bob, &alice, &alice_init).unwrap();
        assert_eq!(v2_complete(&alice, &resp), None);
        let accepted_idx = bob.receiver_index_for_peer(PeerId(0)).unwrap();
        assert_ne!(accepted_idx, bob_failed_idx);
        assert_eq!(
            bob.peer_session_state(PeerId(0)),
            Some(SessionState::ResponderUnconfirmed)
        );

        // Bob's earlier relay POST fails and cancels `bob_failed_idx`: must be a no-op.
        assert!(!bob
            .cancel_pending_v2_handshake(PeerId(0), bob_failed_idx)
            .unwrap());
        assert_eq!(bob.receiver_index_for_peer(PeerId(0)), Some(accepted_idx));
        assert_eq!(
            bob.peer_session_state(PeerId(0)),
            Some(SessionState::ResponderUnconfirmed)
        );
        let msg = alice.prepare_outbound(PeerId(0), b"via udp").unwrap();
        assert_eq!(bob.process_inbound(msg.as_bytes()).unwrap().1, b"via udp");
        assert_round_trip(&bob, PeerId(0), &alice, PeerId(0));
    }

    #[test]
    fn superseded_route_keeps_upgrade_deadline_after_late_data() {
        let clock = Arc::new(ManualClock {
            start: Instant::now(),
            offset: std::sync::Mutex::new(Duration::ZERO),
        });
        let cfg = SessionConfig::default();
        let alice = SessionManager::new_with_clock(
            IdentityKeypair::generate(),
            cfg.clone(),
            false,
            clock.clone(),
        );
        let bob = SessionManager::new_with_clock(
            IdentityKeypair::generate(),
            cfg.clone(),
            false,
            clock.clone(),
        );

        // Alice initiates; Bob accepts (`old_idx`). Alice queues two messages under `old_idx`.
        let init = v2_initiate(&alice, &bob);
        let resp = v2_accept(&bob, &alice, &init).unwrap();
        assert_eq!(v2_complete(&alice, &resp), None);
        let old_idx = bob.receiver_index_for_peer(PeerId(0)).unwrap();
        let late1 = alice.prepare_outbound(PeerId(0), b"late 1").unwrap();
        let late2 = alice.prepare_outbound(PeerId(0), b"late 2").unwrap();

        // Bob re-initiates and completes a brand-new session (`new_idx`), superseding `old_idx`.
        let reinit = bob
            .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        let reinit_resp = v2_accept(&alice, &bob, &reinit).unwrap();
        let confirm = v2_complete(&bob, &reinit_resp).expect("Alice has initiated");
        alice.process_inbound_assembled(&confirm).unwrap();
        let new_idx = bob.receiver_index_for_peer(PeerId(0)).unwrap();
        assert_ne!(new_idx, old_idx);
        assert!(bob.index_table.lookup(old_idx).is_some());

        // Late old-session data decrypts cleanly without clearing `old_idx`'s upgrade deadline.
        clock.advance(Duration::from_secs(2));
        assert_eq!(bob.process_inbound(late1.as_bytes()).unwrap().1, b"late 1");
        assert_eq!(bob.process_inbound(late2.as_bytes()).unwrap().1, b"late 2");
        assert_eq!(bob.receiver_index_for_peer(PeerId(0)), Some(new_idx));

        // Past the original upgrade_deadline (well before session_lifetime), `tick()`
        // MUST retire the superseded `old_idx` while keeping `new_idx` live.
        clock.advance(cfg.upgrade_deadline);
        let _ = bob.tick();
        assert!(
            bob.index_table.lookup(old_idx).is_none(),
            "superseded route must retire at upgrade_deadline even after late data"
        );
        assert_eq!(bob.receiver_index_for_peer(PeerId(0)), Some(new_idx));
        assert_round_trip(&bob, PeerId(0), &alice, PeerId(0));
    }

    #[test]
    fn only_an_unconfirmed_accepted_session_can_be_reinitiated() {
        let (alice, bob, packet) = v2_pair_with_confirmation();
        assert!(alice
            .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
            .is_err());
        bob.process_inbound_assembled(&packet).unwrap();
        assert!(bob
            .reinitiate_v2_handshake(PeerId(0), WIRE_VERSIONS_V1_V2)
            .is_err());
        assert_round_trip(&bob, PeerId(0), &alice, PeerId(0));
    }

    #[test]
    fn confirmation_lets_the_responder_send_and_delivers_nothing() {
        let (alice, bob, packet) = v2_pair_with_confirmation();
        assert!(is_session_confirmation(&packet));
        assert!(bob.prepare_outbound(PeerId(0), b"early").is_err());

        assert!(matches!(
            bob.process_inbound_assembled(&packet).unwrap(),
            InboundOutcome::FragmentBuffered(PeerId(0))
        ));
        assert_eq!(bob.assembler.lock().unwrap().pending_count(), 0);
        assert_round_trip(&bob, PeerId(0), &alice, PeerId(0));
        assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));

        assert!(matches!(
            bob.process_inbound_assembled(&packet),
            Err(ProofNetError::ReplayDetected(_))
        ));
    }

    /// Only an authentic packet confirms: neither a changed header or tag, nor the packet of
    /// another session.
    #[test]
    fn forged_confirmation_leaves_the_responder_unable_to_send() {
        let (_, bob, packet) = v2_pair_with_confirmation();
        let (_, _, other_session) = v2_pair_with_confirmation();
        let mut forgeries: Vec<Vec<u8>> = (0..packet.len())
            .map(|i| {
                let mut forged = packet.clone();
                forged[i] ^= 1;
                forged
            })
            .collect();
        forgeries.push(other_session);
        for forged in forgeries {
            assert!(bob.process_inbound_assembled(&forged).is_err());
            assert_eq!(
                bob.peer_session_state(PeerId(0)),
                Some(SessionState::ResponderUnconfirmed)
            );
            assert!(bob.prepare_outbound(PeerId(0), b"no").is_err());
        }
        bob.process_inbound_assembled(&packet).unwrap();
        assert!(bob.is_session_upgraded(PeerId(0)));
    }

    /// Released `layr0` versions pass the packet to the fragment assembler. That confirms the session,
    /// delivers nothing, and does not disturb a real fragmented message.
    #[test]
    fn confirmation_is_silent_for_a_receiver_that_does_not_know_it() {
        let (alice, bob, packet) = v2_pair_with_confirmation();
        let decrypted = bob.decrypt_type_six(&packet).unwrap();
        assert!(bob.insert_decrypted(decrypted).unwrap().is_none());
        assert!(bob.is_session_upgraded(PeerId(0)));

        let message = vec![7u8; 3000];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(0), &message, 1400)
            .unwrap();
        let (last, rest) = packets.split_last().unwrap();
        for packet in rest {
            assert!(matches!(
                bob.process_inbound_assembled(packet.as_bytes()).unwrap(),
                InboundOutcome::FragmentBuffered(_)
            ));
        }
        match bob.process_inbound_assembled(last.as_bytes()).unwrap() {
            InboundOutcome::Complete(_, payload, _) => assert_eq!(payload, message),
            other => panic!("expected the whole message, got {other:?}"),
        }
    }

    #[test]
    fn rekey_needs_no_confirmation() {
        let (alice, bob, packet) = v2_pair_with_confirmation();
        bob.process_inbound_assembled(&packet).unwrap();
        let alice_pub = *alice.static_identity().public_key();
        let init = alice
            .initiate_v2_rekey(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        let resp = bob
            .accept_v2_handshake_init(
                &init,
                &alice_pub,
                PeerId(0),
                None,
                OversightMode::Autonomous,
                None,
            )
            .unwrap();
        let (_, confirmation) = alice
            .complete_v2_handshake_resp_confirming(&resp, None)
            .unwrap();
        assert!(confirmation.is_none());
        assert_round_trip(&bob, PeerId(0), &alice, PeerId(0));
        assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));
    }

    /// Sending a large message over a relay can outlast a rekey, and the receiver drops the old
    /// keys soon after one. Two rekeys drop them at once.
    #[test]
    fn a_fragmented_message_survives_rekeys_while_it_is_sent() {
        let (alice, bob, packet) = v2_pair_with_confirmation();
        bob.process_inbound_assembled(&packet).unwrap();
        let alice_pub = *alice.static_identity().public_key();
        let message = vec![7u8; 3000];
        let mut packets = alice.outbound_fragments(PeerId(0), &message, 1400).unwrap();

        let first = packets.next().unwrap().unwrap();
        assert!(matches!(
            bob.process_inbound_assembled(first.as_bytes()).unwrap(),
            InboundOutcome::FragmentBuffered(_)
        ));
        for _ in 0..2 {
            let init = alice
                .initiate_v2_rekey(PeerId(0), WIRE_VERSIONS_V1_V2)
                .unwrap();
            let resp = bob
                .accept_v2_handshake_init(
                    &init,
                    &alice_pub,
                    PeerId(0),
                    None,
                    OversightMode::Autonomous,
                    None,
                )
                .unwrap();
            alice.complete_v2_handshake_resp(&resp, None).unwrap();
            assert_round_trip(&alice, PeerId(0), &bob, PeerId(0));
        }

        let mut received = None;
        for packet in packets {
            if let InboundOutcome::Complete(_, payload, _) = bob
                .process_inbound_assembled(packet.unwrap().as_bytes())
                .unwrap()
            {
                received = Some(payload);
            }
        }
        assert_eq!(received, Some(message));
    }

    /// A sender that runs between the two halves of a rekey, when the session has its new keys but
    /// the manager has not finished, addresses the packet to those keys.
    #[test]
    fn a_fragment_sent_in_the_middle_of_a_rekey_is_readable() {
        let (alice, bob, packet) = v2_pair_with_confirmation();
        bob.process_inbound_assembled(&packet).unwrap();
        let session =
            |manager: &SessionManager| Arc::clone(&manager.peers.get(&0).unwrap().session);
        let message = vec![7u8; 3000];
        let deliver = |to: &SessionManager, packet: Option<Result<EncryptedPayload>>| {
            to.process_inbound_assembled(packet.unwrap().unwrap().as_bytes())
                .unwrap()
        };
        let mut from_alice = alice.outbound_fragments(PeerId(0), &message, 1400).unwrap();
        let mut from_bob = bob.outbound_fragments(PeerId(0), &message, 1400).unwrap();
        deliver(&bob, from_alice.next());
        deliver(&alice, from_bob.next());

        let init = alice
            .initiate_v2_rekey(PeerId(0), WIRE_VERSIONS_V1_V2)
            .unwrap();
        let resp = v2_accept(&bob, &alice, &init).unwrap();
        let resp = HandshakeRespPQ::decode_from(&resp[..]).unwrap();
        session(&alice).complete_v2_initiator(&resp).unwrap();
        // Bob reads Alice's packet, so what he sends next is under the new keys as well.
        let second = from_alice.next();
        session(&bob).promote_next_unconfirmed().unwrap();
        deliver(&bob, second);
        deliver(&alice, from_bob.next());

        for (to, mut rest) in [(&bob, from_alice), (&alice, from_bob)] {
            assert!(matches!(
                deliver(to, rest.next()),
                InboundOutcome::Complete(_, payload, _) if payload == message
            ));
        }
    }

    /// The receiver discards the fragments it has when the session is replaced, so the sender must
    /// hear that the message failed.
    #[test]
    fn a_replaced_session_ends_a_fragmented_send_with_an_error() {
        let (alice, bob) = fragment_pair();
        let payload = vec![1u8; TEST_CHUNK * 3];
        let mut packets = alice
            .outbound_fragments(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        packets.next().unwrap().unwrap();
        alice.remove_peer(PeerId(1)).unwrap();
        bob.remove_peer(PeerId(0)).unwrap();
        alice
            .add_peer(
                bob.static_identity().public_key(),
                PeerId(1),
                OversightMode::Autonomous,
            )
            .unwrap();
        bob.add_peer(
            alice.static_identity().public_key(),
            PeerId(0),
            OversightMode::Autonomous,
        )
        .unwrap();
        connect_managers(&alice, &bob);
        assert_round_trip(&alice, PeerId(1), &bob, PeerId(0));
        assert!(packets.next().unwrap().is_err());
        assert!(packets.next().is_none());
    }

    /// F4 regression: a restarted peer (same identity, fresh session) sends a
    /// new Initiator setup. The survivor rebuilds its session, so the restarted
    /// peer's counter-0 message is accepted instead of dropped as a replay.
    #[test]
    fn restarted_peer_initiator_setup_rebuilds_session() {
        let alice_id = IdentityKeypair::generate();
        let alice_secret = alice_id.private_key_base64();
        let (alice, bob, alice_pub, bob_pub) = {
            let bob_id = IdentityKeypair::generate();
            let alice_pub = *alice_id.public_key();
            let bob_pub = *bob_id.public_key();
            let alice = SessionManager::new(alice_id);
            let bob = SessionManager::new(bob_id);
            alice
                .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
                .unwrap();
            bob.add_peer(&alice_pub, PeerId(0), OversightMode::Monitored)
                .unwrap();
            (alice, bob, alice_pub, bob_pub)
        };
        handshake(&alice, PeerId(1), &bob, PeerId(0));
        assert_round_trip(&alice, PeerId(1), &bob, PeerId(0));
        drop(alice);

        // Alice restarts with the same long-term identity.
        let alice2 = SessionManager::new(IdentityKeypair::from_base64(&alice_secret).unwrap());
        assert_eq!(*alice2.static_identity().public_key(), alice_pub);
        alice2
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        let (a, b) = handshake(&alice2, PeerId(1), &bob, PeerId(0));
        assert_eq!(
            (a, b),
            (EphemeralOutcome::Completed, EphemeralOutcome::Rebuilt)
        );
        // The rebuild kept Bob's oversight mode for Alice.
        assert_eq!(
            bob.get_oversight_mode(PeerId(0)),
            Some(OversightMode::Monitored)
        );
        assert_round_trip(&alice2, PeerId(1), &bob, PeerId(0));
    }

    /// GHST-1393 pre-merge review F1: a Blocked update racing restart-rebuilds
    /// must never be lost. Every rebuild snapshots the peer's mode and re-adds
    /// the peer with it; without the lifecycle lock a rebuild that snapshotted
    /// Autonomous before the update would re-admit the peer as Autonomous.
    #[test]
    fn oversight_update_is_never_lost_to_a_concurrent_rebuild() {
        use std::sync::{Arc, Barrier};
        let (alice, bob, _, _) = initial_pair();
        handshake(&alice, PeerId(1), &bob, PeerId(0));
        let bob = Arc::new(bob);
        let barrier = Arc::new(Barrier::new(2));

        let rebuilder = {
            let bob = Arc::clone(&bob);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                for i in 0..300u32 {
                    // A "restarted" Alice: a fresh contributory ephemeral each time.
                    let mut seed = [7u8; 32];
                    seed[4..8].copy_from_slice(&i.to_le_bytes());
                    let eph = PublicKey::from(&StaticSecret::from(seed));
                    bob.accept_peer_ephemeral(PeerId(0), SetupRole::Initiator, eph)
                        .unwrap();
                }
            })
        };
        barrier.wait();
        std::thread::sleep(std::time::Duration::from_micros(200));
        bob.update_oversight_mode(PeerId(0), OversightMode::Blocked)
            .unwrap();
        rebuilder.join().unwrap();

        assert_eq!(
            bob.get_oversight_mode(PeerId(0)),
            Some(OversightMode::Blocked),
            "a concurrent rebuild overwrote the Blocked update with a stale snapshot"
        );
        assert_eq!(
            bob.peer_count(),
            1,
            "overlapping rebuilds must not leak or drop peers"
        );
    }

    /// GHST-1393 pre-merge review F1 (round 2): a peer REPLACED through the
    /// public API (remove + re-add as Blocked) while restart-rebuilds race it
    /// must end Blocked — a rebuild must never delete the replacement and
    /// restore its stale Autonomous snapshot.
    #[test]
    fn external_replacement_is_never_undone_by_a_concurrent_rebuild() {
        use std::sync::{Arc, Barrier};
        let (alice, bob, alice_pub, _) = initial_pair();
        handshake(&alice, PeerId(1), &bob, PeerId(0));
        let bob = Arc::new(bob);
        let barrier = Arc::new(Barrier::new(2));

        let rebuilder = {
            let bob = Arc::clone(&bob);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                for i in 0..300u32 {
                    let mut seed = [9u8; 32];
                    seed[4..8].copy_from_slice(&i.to_le_bytes());
                    let eph = PublicKey::from(&StaticSecret::from(seed));
                    // May legitimately fail while the peer is momentarily
                    // absent between the replacement's remove and add.
                    let _ = bob.accept_peer_ephemeral(PeerId(0), SetupRole::Initiator, eph);
                }
            })
        };
        barrier.wait();
        std::thread::sleep(std::time::Duration::from_micros(200));
        bob.remove_peer(PeerId(0)).unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Blocked)
            .unwrap();
        rebuilder.join().unwrap();

        assert_eq!(
            bob.get_oversight_mode(PeerId(0)),
            Some(OversightMode::Blocked),
            "a concurrent rebuild undid the Blocked replacement"
        );
        assert_eq!(bob.peer_count(), 1);
    }

    /// GHST-1393 pre-merge review r3: concurrent setups for one peer (e.g. the
    /// MCP WebSocket and webhook paths) must never pair one setup's keys with
    /// the other's receiver index. `accept_peer_setup` does both under one
    /// lifecycle hold, so the final (ephemeral, index) always match a setup.
    #[test]
    fn concurrent_setups_never_mix_keys_and_index() {
        use std::sync::{Arc, Barrier};
        let (alice, bob, alice_pub, bob_pub) = initial_pair();
        handshake(&alice, PeerId(1), &bob, PeerId(0));
        // Alice's Initiator MACs for synthetic "restarted Alice" ephemerals.
        let shared =
            kdf::compute_static_shared(alice.static_identity().secret(), &bob_pub).unwrap();
        let init_mac = move |idx: u32, eph: &PublicKey| {
            setup_mac_instance(
                &shared,
                SetupRole::Initiator,
                alice_pub.as_bytes(),
                bob_pub.as_bytes(),
                idx,
                eph.as_bytes(),
                None,
            )
            .finalize()
            .into_bytes()
            .to_vec()
        };
        let bob = Arc::new(bob);
        for round in 0..100u32 {
            let barrier = Arc::new(Barrier::new(2));
            let handles: Vec<_> = (0..2u32)
                .map(|t| {
                    let bob = Arc::clone(&bob);
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        let mut seed = [3u8; 32];
                        seed[4..8].copy_from_slice(&round.to_le_bytes());
                        seed[8] = t as u8 + 1;
                        let eph = PublicKey::from(&StaticSecret::from(seed));
                        let idx = ReceiverIndex(1000 + round * 2 + t);
                        let mac = init_mac(idx.0, &eph);
                        barrier.wait();
                        bob.accept_peer_setup(PeerId(0), SetupRole::Initiator, eph, idx, &mac)
                            .unwrap();
                        (eph.to_bytes(), idx)
                    })
                })
                .collect();
            let setups: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            let peer = bob.peers.get(&0).unwrap();
            let stored = (
                peer.session.their_ephemeral_public().unwrap().to_bytes(),
                peer.session.their_receiver_index().unwrap(),
            );
            assert!(
                setups.contains(&stored),
                "round {round}: stored keys and index come from different setups"
            );
        }
    }

    #[test]
    fn accept_peer_setup_rejects_none_index_without_state_change() {
        let (alice, bob, _, _) = initial_pair();
        let eph = payload_eph(&alice, PeerId(1));
        assert!(matches!(
            bob.accept_peer_setup(
                PeerId(0),
                SetupRole::Initiator,
                eph,
                ReceiverIndex::NONE,
                &[]
            ),
            Err(ProofNetError::InvalidReceiverIndex(0))
        ));
        assert!(!bob.is_session_upgraded(PeerId(0)));
    }

    /// GHST-1393 pre-merge review r4: verification is bound to the session
    /// actually upgraded. A reply verified against session E0 must not upgrade
    /// a replacement session E1 created after that check.
    #[test]
    fn accept_peer_setup_reverifies_against_the_current_session() {
        let (alice, bob, _, bob_pub) = initial_pair();
        // Bob answers Alice's current session (E0).
        let a_eph = payload_eph(&alice, PeerId(1));
        bob.accept_peer_ephemeral(PeerId(0), SetupRole::Initiator, a_eph)
            .unwrap();
        let b_idx = bob.receiver_index_for_peer(PeerId(0)).unwrap().0;
        let reply = bob
            .session_setup_mac(PeerId(0), SetupRole::Responder, b_idx)
            .unwrap();
        let b_eph = payload_eph(&bob, PeerId(0));
        // Alice's early check passes against E0 ...
        assert!(alice.verify_session_setup_mac(
            PeerId(1),
            SetupRole::Responder,
            b_idx,
            &b_eph,
            &reply
        ));
        // ... then her session is replaced (E1) before she accepts.
        alice.remove_peer(PeerId(1)).unwrap();
        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        assert!(matches!(
            alice.accept_peer_setup(
                PeerId(1),
                SetupRole::Responder,
                b_eph,
                ReceiverIndex(b_idx),
                &reply
            ),
            Err(ProofNetError::InvalidSetupMac(1))
        ));
        assert!(
            !alice.is_session_upgraded(PeerId(1)),
            "E1 must stay un-upgraded"
        );
    }

    /// GHST-1393 pre-merge review r7: a rebuild briefly publishes an Initial
    /// session before completing it. A concurrent public
    /// `complete_ephemeral_exchange` must not slip in, upgrade that session
    /// with another ephemeral and make the rebuild fail after it deleted the
    /// working session.
    #[test]
    fn completion_never_interleaves_with_a_rebuild() {
        use std::sync::{Arc, Barrier};
        let (alice, bob, _, _) = initial_pair();
        handshake(&alice, PeerId(1), &bob, PeerId(0));
        let bob = Arc::new(bob);
        let barrier = Arc::new(Barrier::new(2));
        let completer = {
            let bob = Arc::clone(&bob);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                for i in 0..2000u32 {
                    let mut seed = [5u8; 32];
                    seed[4..8].copy_from_slice(&i.to_le_bytes());
                    // Errors are expected (already upgraded); only the
                    // rebuilder's results are asserted.
                    let _ = bob.complete_ephemeral_exchange(
                        PeerId(0),
                        PublicKey::from(&StaticSecret::from(seed)),
                    );
                }
            })
        };
        barrier.wait();
        for i in 0..300u32 {
            let mut seed = [6u8; 32];
            seed[4..8].copy_from_slice(&i.to_le_bytes());
            let eph = PublicKey::from(&StaticSecret::from(seed));
            assert_eq!(
                bob.accept_peer_ephemeral(PeerId(0), SetupRole::Initiator, eph)
                    .unwrap(),
                EphemeralOutcome::Rebuilt,
                "rebuild {i} was interrupted by a concurrent completion"
            );
        }
        completer.join().unwrap();
    }

    /// GHST-1393 pre-merge review r8: an Expired session is never reported as
    /// `AlreadyCurrent` (setup "succeeds" while traffic fails). A retried
    /// Initiator setup rebuilds it LOCALLY; a Responder setup is stale.
    /// (End-to-end recovery after a one-sided expiry needs the peer to
    /// re-initiate — see the GHST-1406 note on `accept_peer_ephemeral`.)
    #[test]
    fn expired_session_with_same_ephemeral_is_rebuilt_not_already_current() {
        let (alice, bob, _, _) = initial_pair();
        handshake(&alice, PeerId(1), &bob, PeerId(0));
        let a_eph = payload_eph(&alice, PeerId(1));
        let expire = |mgr: &SessionManager, peer: u32| {
            mgr.peers
                .get(&peer)
                .unwrap()
                .session
                .force_state_for_test(crate::types::SessionState::Expired)
        };

        expire(&bob, 0);
        assert!(matches!(
            bob.accept_peer_ephemeral(PeerId(0), SetupRole::Responder, a_eph),
            Err(ProofNetError::StaleSessionSetup)
        ));
        assert_eq!(
            bob.accept_peer_ephemeral(PeerId(0), SetupRole::Initiator, a_eph)
                .unwrap(),
            EphemeralOutcome::Rebuilt
        );
        assert!(bob.is_session_upgraded(PeerId(0)));
    }

    /// A Responder-role setup never rebuilds an established session (a stale
    /// or replayed reply must not tear down live keys or start a ping-pong).
    #[test]
    fn responder_setup_never_rebuilds_session() {
        let (alice, bob, _, _) = initial_pair();
        handshake(&alice, PeerId(1), &bob, PeerId(0));
        let stray = PublicKey::from(&x25519_dalek::StaticSecret::random_from_rng(
            rand::rngs::OsRng,
        ));
        assert!(matches!(
            alice.accept_peer_ephemeral(PeerId(1), SetupRole::Responder, stray),
            Err(ProofNetError::StaleSessionSetup)
        ));
        assert_round_trip(&alice, PeerId(1), &bob, PeerId(0));
    }

    #[test]
    fn ephemeral_exchange_wrong_key_fails() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();

        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();

        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);

        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        let a_idx = alice.receiver_index_for_peer(PeerId(1)).unwrap();
        let b_idx = bob.receiver_index_for_peer(PeerId(0)).unwrap();
        alice.set_peer_receiver_index(PeerId(1), b_idx).unwrap();
        bob.set_peer_receiver_index(PeerId(0), a_idx).unwrap();

        let (alice_eph, _alice_recv) = alice.initiate_ephemeral_exchange(PeerId(1)).unwrap();
        let (_bob_eph, _bob_recv) = bob.initiate_ephemeral_exchange(PeerId(0)).unwrap();
        let wrong_eph = PublicKey::from(&StaticSecret::random_from_rng(rand::thread_rng()));

        // Completing the exchange with the wrong ephemeral key derives diverging
        // session keys, so packets no longer decrypt.
        alice
            .complete_ephemeral_exchange(PeerId(1), wrong_eph)
            .unwrap();
        bob.complete_ephemeral_exchange(PeerId(0), alice_eph)
            .unwrap();

        let packet = alice
            .prepare_outbound(PeerId(1), b"this should not decrypt")
            .unwrap();
        let result = bob.process_inbound(packet.as_bytes());
        assert!(matches!(result, Err(ProofNetError::DecryptionFailed)));
    }

    /// GHST-1393: no application traffic under static-only (phase-0) keys, in
    /// either direction, and a refused send consumes no counter.
    #[test]
    fn traffic_refused_until_upgraded() {
        let (alice, bob, _, _) = initial_pair();
        let a_idx = alice.receiver_index_for_peer(PeerId(1)).unwrap();
        let b_idx = bob.receiver_index_for_peer(PeerId(0)).unwrap();
        alice.set_peer_receiver_index(PeerId(1), b_idx).unwrap();
        bob.set_peer_receiver_index(PeerId(0), a_idx).unwrap();

        assert!(!alice.is_session_upgraded(PeerId(1)));
        assert!(matches!(
            alice.prepare_outbound(PeerId(1), b"nope"),
            Err(ProofNetError::SessionNotEstablished(_))
        ));
        assert!(matches!(
            alice.prepare_outbound_fragmented(PeerId(1), &[0u8; 300], TEST_MAX_PACKET),
            Err(ProofNetError::SessionNotEstablished(_))
        ));
        assert_eq!(alice.peers.get(&1).unwrap().session.current_counter(), 0);

        // Only Alice upgrades: her packet must be refused by Bob's Initial session.
        let b_eph = payload_eph(&bob, PeerId(0));
        alice
            .accept_peer_ephemeral(PeerId(1), SetupRole::Responder, b_eph)
            .unwrap();
        let pkt = alice.prepare_outbound(PeerId(1), b"early").unwrap();
        assert!(matches!(
            bob.process_inbound(pkt.as_bytes()),
            Err(ProofNetError::SessionNotEstablished(_))
        ));
        assert!(matches!(
            bob.process_inbound_assembled(pkt.as_bytes()),
            Err(ProofNetError::SessionNotEstablished(_))
        ));
    }

    /// Audit PoC regression (GHST-1393 F1/F2). Before the fix, two sessions
    /// between the same identities used identical static-derived keys, so the
    /// same plaintext at counter 0 produced identical ciphertext (keystream
    /// reuse across restarts). Now each session's keys depend on fresh
    /// ephemerals, and the static-only keys cannot decrypt the traffic.
    #[test]
    fn sessions_between_same_identities_never_share_keys() {
        let alice_secret = IdentityKeypair::generate().private_key_base64();
        let bob_secret = IdentityKeypair::generate().private_key_base64();
        let run = || {
            let alice = SessionManager::new(IdentityKeypair::from_base64(&alice_secret).unwrap());
            let bob = SessionManager::new(IdentityKeypair::from_base64(&bob_secret).unwrap());
            let alice_pub = *alice.static_identity().public_key();
            let bob_pub = *bob.static_identity().public_key();
            alice
                .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
                .unwrap();
            bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
                .unwrap();
            handshake(&alice, PeerId(1), &bob, PeerId(0));
            let pkt = alice
                .prepare_outbound(PeerId(1), b"same plaintext")
                .unwrap();
            (pkt.as_bytes()[TYPE_SIX_HEADER_SIZE..].to_vec(), pkt, bob)
        };
        let (ct1, pkt1, bob1) = run();
        let (ct2, _, _) = run();
        assert_ne!(ct1, ct2, "two sessions reused a keystream");
        assert_eq!(
            bob1.process_inbound(pkt1.as_bytes()).unwrap().1,
            b"same plaintext"
        );

        // The static-static (phase-0) keys — all an attacker holding both
        // long-term secrets can derive — do not decrypt the recorded packet.
        let bob_id = IdentityKeypair::from_base64(&bob_secret).unwrap();
        let alice_id = IdentityKeypair::from_base64(&alice_secret).unwrap();
        let (static_keys, _) =
            kdf::derive_initial_keys(bob_id.secret(), bob_id.public_key(), alice_id.public_key())
                .unwrap();
        let header = TypeSixHeader::decode_from(pkt1.as_bytes()).unwrap();
        let mut body = BytesMut::from(&pkt1.as_bytes()[TYPE_SIX_HEADER_SIZE..]);
        assert!(aead::decrypt_in_place(
            &static_keys.recv,
            header.counter,
            &pkt1.as_bytes()[..TYPE_SIX_HEADER_SIZE],
            &mut body
        )
        .is_err());
    }

    #[test]
    fn remove_peer_cleans_up_maps() {
        let local_id = IdentityKeypair::generate();
        let peer_key = IdentityKeypair::generate();
        let mgr = SessionManager::new(local_id);

        mgr.add_peer(peer_key.public_key(), PeerId(5), OversightMode::Autonomous)
            .unwrap();
        assert!(mgr.receiver_index_for_peer(PeerId(5)).is_some());

        mgr.remove_peer(PeerId(5)).unwrap();

        // After removal, lookups should return None
        assert!(mgr.receiver_index_for_peer(PeerId(5)).is_none());
        assert!(mgr.peers.get(&5).is_none());
    }

    #[test]
    fn remove_unknown_peer_returns_error() {
        let local_id = IdentityKeypair::generate();
        let mgr = SessionManager::new(local_id);

        let result = mgr.remove_peer(PeerId(99));
        assert!(matches!(result, Err(ProofNetError::PeerNotFound(99))));
    }

    #[test]
    fn add_remove_readd_peer_succeeds() {
        let local_id = IdentityKeypair::generate();
        let peer_key = IdentityKeypair::generate();
        let mgr = SessionManager::new(local_id);

        mgr.add_peer(peer_key.public_key(), PeerId(3), OversightMode::Autonomous)
            .unwrap();
        mgr.remove_peer(PeerId(3)).unwrap();

        // Re-adding the same PeerId should now succeed
        mgr.add_peer(peer_key.public_key(), PeerId(3), OversightMode::Autonomous)
            .unwrap();
        assert!(mgr.receiver_index_for_peer(PeerId(3)).is_some());
    }

    #[test]
    fn tick_expires_retired_indices_without_disturbing_active_sessions() {
        let manager = SessionManager::new(IdentityKeypair::generate());
        let peer = IdentityKeypair::generate();
        manager
            .add_peer(peer.public_key(), PeerId(0), OversightMode::Autonomous)
            .unwrap();
        let retired = manager.receiver_index_for_peer(PeerId(0)).unwrap();
        manager.remove_peer(PeerId(0)).unwrap();
        manager
            .add_peer(peer.public_key(), PeerId(1), OversightMode::Monitored)
            .unwrap();
        let active = manager.receiver_index_for_peer(PeerId(1)).unwrap();

        manager.tick();
        assert_eq!(manager.index_table.cooling_len_for_test(), 1);
        manager
            .index_table
            .age_cooling_for_test(std::time::Duration::from_secs(31));
        manager.tick();
        assert_eq!(manager.index_table.cooling_len_for_test(), 0);
        assert!(manager.index_table.lookup(retired).is_none());
        assert!(manager.index_table.lookup(active).is_some());
        assert_eq!(manager.peer_count(), 1);
    }

    #[test]
    fn repeated_authenticated_rebuilds_reclaim_expired_indices_without_tick() {
        let peer_identity = IdentityKeypair::generate();
        let peer_secret = peer_identity.private_key_base64();
        let survivor = SessionManager::new(IdentityKeypair::generate());
        survivor
            .add_peer(
                peer_identity.public_key(),
                PeerId(0),
                OversightMode::Monitored,
            )
            .unwrap();

        for rebuild in 0..32 {
            let restarted =
                SessionManager::new(IdentityKeypair::from_base64(&peer_secret).unwrap());
            restarted
                .add_peer(
                    survivor.static_identity().public_key(),
                    PeerId(1),
                    OversightMode::Autonomous,
                )
                .unwrap();
            let (_, outcome) = handshake(&restarted, PeerId(1), &survivor, PeerId(0));
            assert_eq!(
                outcome,
                if rebuild == 0 {
                    EphemeralOutcome::Completed
                } else {
                    EphemeralOutcome::Rebuilt
                }
            );
            assert_round_trip(&restarted, PeerId(1), &survivor, PeerId(0));
            assert_eq!(
                survivor.index_table.cooling_len_for_test(),
                if rebuild == 0 { 0 } else { 1 }
            );
            assert_eq!(survivor.peer_count(), 1);
            assert_eq!(
                survivor.get_oversight_mode(PeerId(0)),
                Some(OversightMode::Monitored)
            );
            survivor
                .index_table
                .age_cooling_for_test(std::time::Duration::from_secs(31));
        }

        // The final expired retirement is reclaimed by the next allocation.
        survivor
            .add_peer(
                peer_identity.public_key(),
                PeerId(2),
                OversightMode::Autonomous,
            )
            .unwrap();
        assert_eq!(survivor.index_table.cooling_len_for_test(), 0);
    }

    #[test]
    fn tick_returns_actions_for_sessions() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let bob_pub = *bob_id.public_key();
        let alice = SessionManager::new(alice_id);

        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();

        // Fresh session should return no actions
        let actions = alice.tick();
        assert!(
            actions.is_empty()
                || actions
                    .iter()
                    .all(|(_, a)| matches!(a, SessionAction::None))
        );
    }

    // ── Oversight integration tests ─────────────────────────────────────

    #[test]
    fn oversight_autonomous_allows() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();

        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);

        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        connect_managers(&alice, &bob);

        let packet = alice.prepare_outbound(PeerId(1), b"hello").unwrap();
        let (peer, decrypted, action) = bob.process_inbound(packet.as_bytes()).unwrap();
        assert_eq!(peer, PeerId(0));
        assert_eq!(decrypted, b"hello");
        assert_eq!(action, OversightAction::Allow);
    }

    #[test]
    fn oversight_monitored_logs() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();

        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);

        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Monitored)
            .unwrap();
        connect_managers(&alice, &bob);

        let packet = alice.prepare_outbound(PeerId(1), b"watched").unwrap();
        let (peer, decrypted, action) = bob.process_inbound(packet.as_bytes()).unwrap();
        assert_eq!(peer, PeerId(0));
        assert_eq!(decrypted, b"watched");
        assert_eq!(action, OversightAction::Log);
    }

    #[test]
    fn oversight_gated_queues() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();

        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);

        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Gated)
            .unwrap();
        connect_managers(&alice, &bob);

        let packet = alice
            .prepare_outbound(PeerId(1), b"needs approval")
            .unwrap();
        let (peer, decrypted, action) = bob.process_inbound(packet.as_bytes()).unwrap();
        assert_eq!(peer, PeerId(0));
        assert_eq!(decrypted, b"needs approval");
        assert_eq!(action, OversightAction::Queue);
    }

    #[test]
    fn oversight_blocked_drops() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();

        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);

        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Blocked)
            .unwrap();
        connect_managers(&alice, &bob);

        let packet = alice
            .prepare_outbound(PeerId(1), b"should be dropped")
            .unwrap();
        let (peer, decrypted, action) = bob.process_inbound(packet.as_bytes()).unwrap();
        assert_eq!(peer, PeerId(0));
        // Blocked skips AEAD entirely — returns empty payload, not decrypted content.
        // This prevents CPU exhaustion from adversarial traffic on blocked peers.
        assert!(
            decrypted.is_empty(),
            "Blocked peers must return empty payload (no AEAD)"
        );
        assert_eq!(action, OversightAction::Drop);
    }

    #[test]
    fn update_oversight_mode_at_runtime() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();

        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);

        // Start with Autonomous
        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        connect_managers(&alice, &bob);

        // First message: Allow
        let pkt1 = alice.prepare_outbound(PeerId(1), b"msg1").unwrap();
        let (_peer, decrypted, action) = bob.process_inbound(pkt1.as_bytes()).unwrap();
        assert_eq!(action, OversightAction::Allow);
        assert_eq!(decrypted, b"msg1");

        // Transition to Blocked at runtime — no session teardown
        bob.update_oversight_mode(PeerId(0), OversightMode::Blocked)
            .unwrap();

        // Second message: Drop (empty payload, no AEAD)
        let pkt2 = alice.prepare_outbound(PeerId(1), b"msg2").unwrap();
        let (_peer, decrypted, action) = bob.process_inbound(pkt2.as_bytes()).unwrap();
        assert_eq!(action, OversightAction::Drop);
        assert!(decrypted.is_empty());

        // Transition to Monitored
        bob.update_oversight_mode(PeerId(0), OversightMode::Monitored)
            .unwrap();

        // Third message: Log (decrypted payload returned)
        let pkt3 = alice.prepare_outbound(PeerId(1), b"msg3").unwrap();
        let (_peer, decrypted, action) = bob.process_inbound(pkt3.as_bytes()).unwrap();
        assert_eq!(action, OversightAction::Log);
        assert_eq!(decrypted, b"msg3");
    }

    #[test]
    fn update_oversight_mode_unknown_peer_fails() {
        let id = IdentityKeypair::generate();
        let mgr = SessionManager::new(id);
        let result = mgr.update_oversight_mode(PeerId(99), OversightMode::Blocked);
        assert!(matches!(result, Err(ProofNetError::PeerNotFound(99))));
    }

    #[test]
    fn get_oversight_mode_reflects_add_and_update() {
        let local = IdentityKeypair::generate();
        let peer = IdentityKeypair::generate();
        let peer_pub = *peer.public_key();
        let mgr = SessionManager::new(local);

        // Unknown peer reads as None.
        assert_eq!(mgr.get_oversight_mode(PeerId(0)), None);

        mgr.add_peer(&peer_pub, PeerId(0), OversightMode::Monitored)
            .unwrap();
        assert_eq!(
            mgr.get_oversight_mode(PeerId(0)),
            Some(OversightMode::Monitored)
        );

        // A runtime update is visible through the getter.
        mgr.update_oversight_mode(PeerId(0), OversightMode::Blocked)
            .unwrap();
        assert_eq!(
            mgr.get_oversight_mode(PeerId(0)),
            Some(OversightMode::Blocked)
        );
    }

    // ── Fragmentation round-trip tests (B3, GHST-1165) ─────────────────

    /// Two connected managers with Autonomous oversight, ready to send both ways.
    fn fragment_pair() -> (SessionManager, SessionManager) {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();
        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);
        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        connect_managers(&alice, &bob);
        (alice, bob)
    }

    /// max_packet 100 → 58 payload bytes per fragment (100 - 26 header - 16 tag).
    const TEST_MAX_PACKET: usize = 100;
    const TEST_CHUNK: usize = TEST_MAX_PACKET - TYPE_SIX_HEADER_SIZE - 16;

    fn assemble_all(bob: &SessionManager, packets: &[EncryptedPayload]) -> Vec<u8> {
        let mut complete = None;
        for pkt in packets {
            match bob.process_inbound_assembled(pkt.as_bytes()).unwrap() {
                InboundOutcome::Complete(peer, payload, action) => {
                    assert_eq!(peer, PeerId(0));
                    assert_eq!(action, OversightAction::Allow);
                    assert!(complete.is_none(), "message completed twice");
                    complete = Some(payload);
                }
                InboundOutcome::FragmentBuffered(peer) => assert_eq!(peer, PeerId(0)),
            }
        }
        complete.expect("message never completed")
    }

    /// Round-4 hardening (GHST-1166): an oversight mode flip must kill the
    /// peer's in-flight partial assemblies — a fragment arriving after the
    /// flip must NOT complete an assembly started under the old mode, even
    /// when the mode is flipped back (Allow→Gated→Allow is not a no-op).
    #[test]
    fn oversight_mode_flip_flushes_in_flight_assembly() {
        let (alice, bob) = fragment_pair();
        let payload = vec![0xC3u8; TEST_CHUNK * 3]; // 3 fragments
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets.len(), 3);

        // First two fragments buffer under the original mode.
        for pkt in &packets[..2] {
            assert!(matches!(
                bob.process_inbound_assembled(pkt.as_bytes()).unwrap(),
                InboundOutcome::FragmentBuffered(PeerId(0))
            ));
        }

        // Flip the mode away and back — equality with the creation-time mode
        // must not resurrect the flushed assembly.
        bob.update_oversight_mode(PeerId(0), OversightMode::Gated)
            .unwrap();
        bob.update_oversight_mode(PeerId(0), OversightMode::Autonomous)
            .unwrap();

        // The final fragment must NOT complete the pre-flip assembly; it
        // starts a fresh partial (fragment 2 of 3) instead.
        assert!(matches!(
            bob.process_inbound_assembled(packets[2].as_bytes())
                .unwrap(),
            InboundOutcome::FragmentBuffered(PeerId(0))
        ));
    }

    #[test]
    fn fragmented_roundtrip_just_under_boundary() {
        let (alice, bob) = fragment_pair();
        let payload = vec![0xA5u8; TEST_CHUNK - 1];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets.len(), 1, "just-under must be a single packet");
        assert_eq!(assemble_all(&bob, &packets), payload);
    }

    #[test]
    fn fragmented_roundtrip_exact_boundary() {
        let (alice, bob) = fragment_pair();
        let payload = vec![0x5Au8; TEST_CHUNK];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets.len(), 1, "exact boundary must be a single packet");
        assert_eq!(assemble_all(&bob, &packets), payload);

        // One byte over the boundary tips into two fragments.
        let payload = vec![0x5Bu8; TEST_CHUNK + 1];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets.len(), 2, "boundary + 1 must fragment");
        assert_eq!(assemble_all(&bob, &packets), payload);
    }

    #[test]
    fn fragmented_roundtrip_three_fragments() {
        let (alice, bob) = fragment_pair();
        let payload: Vec<u8> = (0..(TEST_CHUNK * 2 + 7)).map(|i| i as u8).collect();
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets.len(), 3);
        assert_eq!(assemble_all(&bob, &packets), payload);
    }

    #[test]
    fn fragmented_roundtrip_reordered_fragments() {
        let (alice, bob) = fragment_pair();
        let payload: Vec<u8> = (0..(TEST_CHUNK * 2 + 5)).map(|i| (i * 3) as u8).collect();
        let mut packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets.len(), 3);
        // Deliver 2, 0, 1 — out of order but within the replay window.
        packets.swap(0, 2);
        packets.swap(1, 2);
        assert_eq!(assemble_all(&bob, &packets), payload);
    }

    #[test]
    fn duplicate_fragment_rejected_as_replay_but_message_completes() {
        let (alice, bob) = fragment_pair();
        let payload = vec![0xC3u8; TEST_CHUNK * 2];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets.len(), 2);

        assert!(matches!(
            bob.process_inbound_assembled(packets[0].as_bytes())
                .unwrap(),
            InboundOutcome::FragmentBuffered(_)
        ));
        // Retransmission of the same encrypted fragment is a replay.
        assert!(matches!(
            bob.process_inbound_assembled(packets[0].as_bytes()),
            Err(ProofNetError::ReplayDetected(_))
        ));
        // The remaining fragment still completes the message.
        let InboundOutcome::Complete(_, complete, _) = bob
            .process_inbound_assembled(packets[1].as_bytes())
            .unwrap()
        else {
            panic!("final fragment must complete the message");
        };
        assert_eq!(complete, payload);
    }

    #[test]
    fn reassembly_over_budget_is_clean_error() {
        let (alice, bob) = fragment_pair();
        // Budget below one fragment's worth of buffered bytes: the first
        // buffered fragment already exceeds it.
        bob.set_fragment_reassembly_budget(TEST_CHUNK / 2);
        let payload = vec![0x11u8; TEST_CHUNK * 3];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert!(matches!(
            bob.process_inbound_assembled(packets[0].as_bytes()),
            Err(ProofNetError::FragmentBytesExceeded { .. })
        ));
    }

    #[test]
    fn oversized_outbound_is_message_too_large() {
        let (alice, _bob) = fragment_pair();
        let payload = vec![0u8; TEST_CHUNK * (MAX_FRAGMENTS as usize + 1)];
        assert!(matches!(
            alice.prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET),
            Err(ProofNetError::MessageTooLarge { .. })
        ));
    }

    /// GHST-1166 B3: the symmetric per-message cap rejects a payload just over
    /// `MAX_MESSAGE_BYTES` at send time — even at a large per-packet budget
    /// where the fragment-count bound alone would have admitted it.
    #[test]
    fn oversized_payload_rejected_by_message_cap() {
        let (alice, _bob) = fragment_pair();
        let payload = vec![0u8; MAX_MESSAGE_BYTES + 1];
        // 256 KiB packets: 1024 fragments would fit ~256 MiB, so only the
        // per-message cap can reject this.
        assert!(matches!(
            alice.prepare_outbound_fragmented(PeerId(1), &payload, 256 * 1024),
            Err(ProofNetError::MessageTooLarge {
                size,
                max: MAX_MESSAGE_BYTES,
            }) if size == MAX_MESSAGE_BYTES + 1
        ));
    }

    #[test]
    fn unfragmentable_packet_budget_is_packet_too_large() {
        let (alice, _bob) = fragment_pair();
        assert!(matches!(
            alice.prepare_outbound_fragmented(PeerId(1), b"x", TYPE_SIX_HEADER_SIZE + 16),
            Err(ProofNetError::PacketTooLarge { .. })
        ));
    }

    #[test]
    fn plain_process_inbound_rejects_fragment_packets() {
        let (alice, bob) = fragment_pair();
        let payload = vec![0x77u8; TEST_CHUNK * 2];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        // Rejected from the cleartext header, before replay state advances…
        assert!(matches!(
            bob.process_inbound(packets[0].as_bytes()),
            Err(ProofNetError::FragmentReassembly(_))
        ));
        // …so the same fragments still assemble afterwards.
        assert_eq!(assemble_all(&bob, &packets), payload);
    }

    #[test]
    fn process_inbound_assembled_handles_single_fragment_and_type_two_paths() {
        let (alice, bob) = fragment_pair();
        // prepare_outbound packets (total = 1) pass straight through.
        let pkt = alice.prepare_outbound(PeerId(1), b"single").unwrap();
        let InboundOutcome::Complete(peer, payload, action) =
            bob.process_inbound_assembled(pkt.as_bytes()).unwrap()
        else {
            panic!("single-fragment packet must complete immediately");
        };
        assert_eq!(
            (peer, payload, action),
            (PeerId(0), b"single".to_vec(), OversightAction::Allow)
        );
    }

    #[test]
    fn list_oversight_modes_lists_all_peers() {
        let local = IdentityKeypair::generate();
        let mgr = SessionManager::new(local);

        assert!(mgr.list_oversight_modes().is_empty());

        let a = IdentityKeypair::generate();
        let b = IdentityKeypair::generate();
        mgr.add_peer(a.public_key(), PeerId(0), OversightMode::Gated)
            .unwrap();
        mgr.add_peer(b.public_key(), PeerId(1), OversightMode::Blocked)
            .unwrap();

        let mut modes = mgr.list_oversight_modes();
        modes.sort_by_key(|(id, _)| id.0);
        assert_eq!(
            modes,
            vec![
                (PeerId(0), OversightMode::Gated),
                (PeerId(1), OversightMode::Blocked),
            ]
        );
    }

    // ── W1 (GHST-1165 follow-up): session replacement flushes partials ──

    /// Splice reproduction (fails before the flush existed): Bob buffers
    /// fragment 0/2 from Alice's first session, Alice "restarts" (Bob removes
    /// and re-adds the same PeerId with a fresh identity), and the restarted
    /// Alice's fresh msg_id counter emits fragment 1/2 under the SAME
    /// (PeerId, msg_id) key while the old partial is still <5s old. Pre-fix,
    /// the assembler completed a message spliced from two different
    /// plaintexts — each fragment individually authenticated. Post-fix, the
    /// replacement seams flush the old partial, so the new session's
    /// fragments only ever assemble with each other.
    #[test]
    fn session_replacement_does_not_splice_partial_assemblies() {
        let alice1_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let alice1_pub = *alice1_id.public_key();
        let bob_pub = *bob_id.public_key();
        let alice1 = SessionManager::new(alice1_id);
        let bob = SessionManager::new(bob_id);
        alice1
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice1_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        connect_managers(&alice1, &bob);

        // Alice-1's first fragmented message: msg_id 0, 2 fragments.
        let payload_a = vec![0xAAu8; TEST_CHUNK + 1];
        let packets_a = alice1
            .prepare_outbound_fragmented(PeerId(1), &payload_a, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets_a.len(), 2);
        assert!(matches!(
            bob.process_inbound_assembled(packets_a[0].as_bytes())
                .unwrap(),
            InboundOutcome::FragmentBuffered(PeerId(0))
        ));

        // Peer restarts: Bob replaces the session under the same PeerId.
        let alice2_id = IdentityKeypair::generate();
        let alice2_pub = *alice2_id.public_key();
        let alice2 = SessionManager::new(alice2_id);
        bob.remove_peer(PeerId(0)).unwrap();
        bob.add_peer(&alice2_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        alice2
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        let bob_recv = bob.receiver_index_for_peer(PeerId(0)).unwrap();
        alice2.set_peer_receiver_index(PeerId(1), bob_recv).unwrap();
        upgrade_managers(&alice2, &bob);

        // Alice-2's fresh msg_id counter also allocates msg_id 0, same total.
        let payload_b = vec![0xBBu8; TEST_CHUNK + 1];
        let packets_b = alice2
            .prepare_outbound_fragmented(PeerId(1), &payload_b, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets_b.len(), 2);

        // Fragment 1/2 of the NEW session lands on the colliding key while the
        // OLD partial would still be live. It must buffer, never complete.
        assert!(
            matches!(
                bob.process_inbound_assembled(packets_b[1].as_bytes())
                    .unwrap(),
                InboundOutcome::FragmentBuffered(PeerId(0))
            ),
            "new-session fragment must not complete against the stale partial (splice)"
        );

        // Completing with the new session's fragment 0 yields ONLY payload_b.
        let InboundOutcome::Complete(peer, complete, _) = bob
            .process_inbound_assembled(packets_b[0].as_bytes())
            .unwrap()
        else {
            panic!("new-session message should complete from its own fragments");
        };
        assert_eq!(peer, PeerId(0));
        assert_eq!(
            complete, payload_b,
            "delivered message must contain no bytes from the pre-restart session"
        );
    }

    /// Benign counterpart: in-flight reassembly within ONE session survives
    /// unrelated peer churn (a different peer being removed and re-added).
    #[test]
    fn in_flight_reassembly_survives_unrelated_peer_churn() {
        let (alice, bob) = fragment_pair();
        let carol1 = IdentityKeypair::generate();
        let carol1_pub = *carol1.public_key();
        bob.add_peer(&carol1_pub, PeerId(2), OversightMode::Autonomous)
            .unwrap();

        let payload = vec![0xC3u8; TEST_CHUNK + 1];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets.len(), 2);
        assert!(matches!(
            bob.process_inbound_assembled(packets[0].as_bytes())
                .unwrap(),
            InboundOutcome::FragmentBuffered(PeerId(0))
        ));

        // Unrelated churn: replace Carol's session mid-reassembly.
        bob.remove_peer(PeerId(2)).unwrap();
        let carol2 = IdentityKeypair::generate();
        bob.add_peer(carol2.public_key(), PeerId(2), OversightMode::Autonomous)
            .unwrap();

        let InboundOutcome::Complete(peer, complete, _) = bob
            .process_inbound_assembled(packets[1].as_bytes())
            .unwrap()
        else {
            panic!("Alice's in-flight message must still complete");
        };
        assert_eq!(peer, PeerId(0));
        assert_eq!(complete, payload);
    }

    // ── GHST-1166 B2: oversight-epoch binding across fragments ──

    /// A message started under Queue (Gated) must not complete as Allow after
    /// the peer's oversight mode is relaxed mid-assembly: the mode flip
    /// flushes the assembly (round-4), so the "completing" fragment merely
    /// starts a fresh partial and nothing is delivered (fail closed).
    #[test]
    fn oversight_mode_switch_mid_assembly_fails_closed() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();
        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);
        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Gated)
            .unwrap();
        connect_managers(&alice, &bob);

        let payload = vec![0x77u8; TEST_CHUNK + 1];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets.len(), 2);

        // Fragment 0 arrives under Queue.
        assert!(matches!(
            bob.process_inbound_assembled(packets[0].as_bytes())
                .unwrap(),
            InboundOutcome::FragmentBuffered(PeerId(0))
        ));

        // Policy relaxes mid-assembly.
        bob.update_oversight_mode(PeerId(0), OversightMode::Autonomous)
            .unwrap();

        // Fragment 1 arrives under Allow: the pre-flip assembly is gone, so
        // this only buffers a new partial — the message never completes.
        assert!(matches!(
            bob.process_inbound_assembled(packets[1].as_bytes())
                .unwrap(),
            InboundOutcome::FragmentBuffered(PeerId(0))
        ));
    }

    /// A message assembled entirely under Queue is delivered with the
    /// creation-time Queue action even though a completed assembly could have
    /// been observed after a mode change (the stored action wins).
    #[test]
    fn completed_fragmented_message_delivers_creation_time_action() {
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();
        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);
        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Gated)
            .unwrap();
        connect_managers(&alice, &bob);

        let payload = vec![0x42u8; TEST_CHUNK + 1];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets.len(), 2);

        assert!(matches!(
            bob.process_inbound_assembled(packets[0].as_bytes())
                .unwrap(),
            InboundOutcome::FragmentBuffered(PeerId(0))
        ));
        let InboundOutcome::Complete(peer, complete, action) = bob
            .process_inbound_assembled(packets[1].as_bytes())
            .unwrap()
        else {
            panic!("message should complete");
        };
        assert_eq!(peer, PeerId(0));
        assert_eq!(complete, payload);
        assert_eq!(
            action,
            OversightAction::Queue,
            "delivered action must be the one bound at assembly creation"
        );
    }

    // ── GHST-1176 B1: per-message cap on single-fragment paths ─────────

    /// A single-fragment `prepare_outbound` must reject `MAX_MESSAGE_BYTES + 1`
    /// exactly like `prepare_outbound_fragmented` does.
    #[test]
    fn prepare_outbound_single_fragment_rejects_over_cap() {
        let (alice, _bob) = fragment_pair();
        let payload = vec![0u8; MAX_MESSAGE_BYTES + 1];
        assert!(matches!(
            alice.prepare_outbound(PeerId(1), &payload),
            Err(ProofNetError::MessageTooLarge { size, max })
                if size == MAX_MESSAGE_BYTES + 1 && max == MAX_MESSAGE_BYTES
        ));
    }

    /// Inbound over-cap single-fragment (total == 1) packets are rejected on
    /// BOTH `process_inbound` and the `process_inbound_assembled` fast path,
    /// and the Type 0x02 path too. Uses a test-lowered cap on the receiver
    /// only, so the sender still emits the packet.
    #[test]
    fn inbound_single_fragment_over_cap_rejected_on_all_paths() {
        let (alice, bob) = fragment_pair();
        const CAP: usize = 64;
        bob.set_max_message_bytes_for_test(CAP);

        let ok = vec![1u8; CAP];
        let over = vec![2u8; CAP + 1];

        // At the cap: delivered on both Type 0x06 paths.
        let pkt = alice.prepare_outbound(PeerId(1), &ok).unwrap();
        assert_eq!(bob.process_inbound(pkt.as_bytes()).unwrap().1, ok);
        let pkt = alice.prepare_outbound(PeerId(1), &ok).unwrap();
        assert!(matches!(
            bob.process_inbound_assembled(pkt.as_bytes()).unwrap(),
            InboundOutcome::Complete(PeerId(0), p, OversightAction::Allow) if p == ok
        ));

        // Over the cap: rejected on process_inbound (Type 0x06, total == 1).
        let pkt = alice.prepare_outbound(PeerId(1), &over).unwrap();
        assert!(matches!(
            bob.process_inbound(pkt.as_bytes()),
            Err(ProofNetError::MessageTooLarge { size, max }) if size == CAP + 1 && max == CAP
        ));
        // Over the cap: rejected on the process_inbound_assembled total == 1
        // fast path (before it returns Complete).
        let pkt = alice.prepare_outbound(PeerId(1), &over).unwrap();
        assert!(matches!(
            bob.process_inbound_assembled(pkt.as_bytes()),
            Err(ProofNetError::MessageTooLarge { size, max }) if size == CAP + 1 && max == CAP
        ));
        // Same via prepare_outbound_fragmented with a budget large enough to
        // produce a single fragment.
        let pkts = alice
            .prepare_outbound_fragmented(PeerId(1), &over, 4096)
            .unwrap();
        assert_eq!(pkts.len(), 1);
        assert!(matches!(
            bob.process_inbound_assembled(pkts[0].as_bytes()),
            Err(ProofNetError::MessageTooLarge { .. })
        ));

        // Type 0x02 data path: craft a packet with the sender's session.
        let over_t2 = vec![3u8; CAP + 1];
        let raw = build_type_two(&alice, PeerId(1), &over_t2);
        assert!(matches!(
            bob.process_inbound(&raw),
            Err(ProofNetError::MessageTooLarge { size, max }) if size == CAP + 1 && max == CAP
        ));
        let raw = build_type_two(&alice, PeerId(1), &over_t2);
        assert!(matches!(
            bob.process_inbound_assembled(&raw),
            Err(ProofNetError::MessageTooLarge { .. })
        ));
    }

    /// Encrypt one Type 0x02 packet from `sender` to `peer` (test-only — the
    /// manager has no public Type 0x02 encrypt entry point).
    fn build_type_two(sender: &SessionManager, peer: PeerId, payload: &[u8]) -> Vec<u8> {
        let ps = sender.peers.get(&peer.0).unwrap();
        let token = ps.session.allocate_send().unwrap();
        let header = TypeTwoHeader {
            signal: SignalByte::default(),
            reserved: 0,
            receiver_index: token.their_receiver_index,
            counter: token.counter,
        };
        let mut buf = BytesMut::with_capacity(TYPE_TWO_HEADER_SIZE + payload.len() + 16);
        header.encode_into(&mut buf).unwrap();
        let aad = buf[..TYPE_TWO_HEADER_SIZE].to_vec();
        let mut body = BytesMut::from(payload);
        aead::encrypt_in_place(&token.keys.send, token.counter, &aad, &mut body).unwrap();
        buf.unsplit(body);
        buf.to_vec()
    }

    // ── GHST-1176 B2: generation-stamped fragment assembly ─────────────

    fn pending(bob: &SessionManager) -> usize {
        bob.assembler.lock().unwrap().pending_count()
    }

    /// (1) A fragment decrypted under policy generation N, then held across an
    /// `update_oversight_mode`, must be rejected as stale on insert — nothing
    /// buffered — even though the mode flipped back to the same value.
    #[test]
    fn stale_decrypt_rejected_after_policy_generation_bump() {
        let (alice, bob) = fragment_pair();
        let payload = vec![0xA1u8; TEST_CHUNK * 2];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(packets.len(), 2);

        // Decrypt fragment 0 but do NOT insert yet (the paused thread).
        let held = bob.decrypt_type_six(packets[0].as_bytes()).unwrap();
        let gen_before = held.generation;

        // Policy transition lands (and flips back — equality is not enough).
        bob.update_oversight_mode(PeerId(0), OversightMode::Gated)
            .unwrap();
        bob.update_oversight_mode(PeerId(0), OversightMode::Autonomous)
            .unwrap();
        assert_ne!(held.entry.generation(), gen_before);

        // The paused insert must be rejected, nothing buffered.
        assert!(matches!(
            bob.insert_decrypted(held),
            Err(ProofNetError::FragmentReassembly(_))
        ));
        assert_eq!(pending(&bob), 0);

        // Fragment 1 alone (fresh generation) just buffers; it must not
        // complete against the stale fragment 0.
        assert!(matches!(
            bob.process_inbound_assembled(packets[1].as_bytes())
                .unwrap(),
            InboundOutcome::FragmentBuffered(PeerId(0))
        ));
        assert_eq!(pending(&bob), 1);
    }

    /// (2) Same for the session generation: a decrypt held across
    /// `remove_peer` + `add_peer` (session replaced) is rejected on insert.
    #[test]
    fn stale_decrypt_rejected_after_session_generation_bump() {
        let (alice, bob) = fragment_pair();
        let alice_pub = *alice.static_identity().public_key();
        let payload = vec![0xB2u8; TEST_CHUNK * 2];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();

        let held = bob.decrypt_type_six(packets[0].as_bytes()).unwrap();
        let gen_before = held.generation;

        // Session replaced under the same PeerId.
        bob.remove_peer(PeerId(0)).unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        // The removed entry's generation was bumped inside the assembler lock.
        assert_ne!(held.entry.generation(), gen_before);

        assert!(matches!(
            bob.insert_decrypted(held),
            Err(ProofNetError::FragmentReassembly(_))
        ));
        assert_eq!(pending(&bob), 0);
    }

    /// (3) Completion re-validation: assembly buffered under generation N,
    /// generation bumped, final fragment arrives under N+1 — the assembly
    /// must NOT be delivered (discarded, bytes refunded), and a stale final
    /// fragment carrying N is likewise rejected.
    #[test]
    fn completion_rejected_when_generation_changed_since_first_fragment() {
        let (alice, bob) = fragment_pair();
        let payload = vec![0xC3u8; TEST_CHUNK * 2];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();

        // Fragment 0 buffers under generation N.
        assert!(matches!(
            bob.process_inbound_assembled(packets[0].as_bytes())
                .unwrap(),
            InboundOutcome::FragmentBuffered(PeerId(0))
        ));
        // Decrypt the final fragment under N, hold it.
        let held_final = bob.decrypt_type_six(packets[1].as_bytes()).unwrap();

        // Generation moves to N+1 (flush + bump inside the assembler lock).
        bob.update_oversight_mode(PeerId(0), OversightMode::Monitored)
            .unwrap();
        bob.update_oversight_mode(PeerId(0), OversightMode::Autonomous)
            .unwrap();

        // The held final fragment (stamped N) must not complete anything.
        assert!(matches!(
            bob.insert_decrypted(held_final),
            Err(ProofNetError::FragmentReassembly(_))
        ));
        assert_eq!(pending(&bob), 0);
        assert_eq!(bob.assembler.lock().unwrap().retained_bytes(), 0);

        // Direct assembler-level check of rule 3 / rule 2: an assembly created
        // under stamp N must not be completed by a fragment whose current
        // generation is N+1.
        let mut asm = FragmentAssembler::new(4);
        let n = AssemblyGeneration {
            session: 1,
            policy: 0,
        };
        let n1 = AssemblyGeneration {
            session: 1,
            policy: 1,
        };
        assert!(asm
            .insert_with_generation(PeerId(0), 7, 0, 2, OversightAction::Allow, vec![1], n, n)
            .unwrap()
            .is_none());
        assert!(matches!(
            asm.insert_with_generation(PeerId(0), 7, 1, 2, OversightAction::Allow, vec![2], n1, n1),
            Err(ProofNetError::FragmentReassembly(_))
        ));
        assert_eq!(asm.pending_count(), 0);
        assert_eq!(asm.retained_bytes(), 0);
    }

    #[derive(Clone, Copy, Debug)]
    enum FastPathTransition {
        Remove,
        Replace,
        Block,
        Gate,
        PolicyRoundTrip,
    }

    fn receive_fast_path(
        manager: &SessionManager,
        raw: &[u8],
        assembled: bool,
    ) -> Result<(PeerId, Vec<u8>, OversightAction)> {
        if !assembled {
            return manager.process_inbound(raw);
        }
        match manager.process_inbound_assembled(raw)? {
            InboundOutcome::Complete(peer, payload, action) => Ok((peer, payload, action)),
            InboundOutcome::FragmentBuffered(_) => panic!("fast-path packet was buffered"),
        }
    }

    fn fast_path_packet(sender: &SessionManager, type_two: bool) -> Vec<u8> {
        if type_two {
            build_type_two(sender, PeerId(1), b"lifecycle-bound plaintext")
        } else {
            sender
                .prepare_outbound(PeerId(1), b"lifecycle-bound plaintext")
                .unwrap()
                .as_bytes()
                .to_vec()
        }
    }

    /// Pause an actual public receive AFTER decrypt/replay validation, complete
    /// the transition on another thread, then let the receive try to commit.
    /// Channels establish the ordering; no timing/sleep race is involved.
    fn assert_stale_fast_paths(transition: FastPathTransition) {
        use std::sync::mpsc::channel;
        use std::time::Duration;

        for assembled in [false, true] {
            for type_two in [false, true] {
                let (alice, bob) = fragment_pair();
                let raw = fast_path_packet(&alice, type_two);
                let bob = Arc::new(bob);
                let (paused_tx, paused_rx) = channel();
                let (resume_tx, resume_rx) = channel();
                *bob.before_inbound_commit.lock().unwrap() = Some(Box::new(move || {
                    paused_tx.send(()).unwrap();
                    resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                }));
                let receiver = {
                    let bob = Arc::clone(&bob);
                    let raw = raw.clone();
                    std::thread::spawn(move || receive_fast_path(&bob, &raw, assembled))
                };
                paused_rx.recv_timeout(Duration::from_secs(5)).unwrap();

                match transition {
                    FastPathTransition::Remove => bob.remove_peer(PeerId(0)).unwrap(),
                    FastPathTransition::Replace => {
                        bob.remove_peer(PeerId(0)).unwrap();
                        bob.add_peer(
                            alice.static_identity().public_key(),
                            PeerId(0),
                            OversightMode::Autonomous,
                        )
                        .unwrap();
                    }
                    FastPathTransition::Block => bob
                        .update_oversight_mode(PeerId(0), OversightMode::Blocked)
                        .unwrap(),
                    FastPathTransition::Gate => bob
                        .update_oversight_mode(PeerId(0), OversightMode::Gated)
                        .unwrap(),
                    FastPathTransition::PolicyRoundTrip => {
                        bob.update_oversight_mode(PeerId(0), OversightMode::Gated)
                            .unwrap();
                        bob.update_oversight_mode(PeerId(0), OversightMode::Autonomous)
                            .unwrap();
                    }
                }
                resume_tx.send(()).unwrap();
                let result = receiver.join().unwrap();
                assert!(
                    matches!(&result, Err(ProofNetError::FragmentReassembly(message))
                        if message.contains("stale decrypt")),
                    "{transition:?}, assembled={assembled}, type_two={type_two}: {result:?}"
                );
                assert_eq!(pending(&bob), 0);

                if matches!(
                    transition,
                    FastPathTransition::Gate | FastPathTransition::PolicyRoundTrip
                ) {
                    // Decrypt already consumed this counter. Rejecting stale
                    // plaintext must not roll replay state back or admit it on retry.
                    assert!(matches!(
                        receive_fast_path(&bob, &raw, assembled),
                        Err(ProofNetError::ReplayDetected(_))
                    ));
                    let fresh = fast_path_packet(&alice, type_two);
                    let (_, payload, action) = receive_fast_path(&bob, &fresh, assembled).unwrap();
                    assert_eq!(payload, b"lifecycle-bound plaintext");
                    assert_eq!(
                        action,
                        if matches!(transition, FastPathTransition::Gate) {
                            OversightAction::Queue
                        } else {
                            OversightAction::Allow
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn fast_paths_reject_plaintext_after_peer_removal() {
        assert_stale_fast_paths(FastPathTransition::Remove);
    }

    #[test]
    fn fast_paths_reject_plaintext_after_session_replacement() {
        assert_stale_fast_paths(FastPathTransition::Replace);
    }

    #[test]
    fn fast_paths_reject_plaintext_after_blocked_policy_update() {
        assert_stale_fast_paths(FastPathTransition::Block);
    }

    #[test]
    fn fast_paths_reject_plaintext_after_gated_policy_update() {
        assert_stale_fast_paths(FastPathTransition::Gate);
    }

    #[test]
    fn fast_paths_reject_plaintext_after_policy_round_trip() {
        assert_stale_fast_paths(FastPathTransition::PolicyRoundTrip);
    }

    #[test]
    fn fast_path_validation_and_delivery_share_the_lifecycle_critical_section() {
        use std::sync::mpsc::channel;
        use std::time::Duration;

        for assembled in [false, true] {
            for type_two in [false, true] {
                let (alice, bob) = fragment_pair();
                let raw = fast_path_packet(&alice, type_two);
                let bob = Arc::new(bob);
                let (validated_tx, validated_rx) = channel();
                let (resume_tx, resume_rx) = channel();
                *bob.after_inbound_validation.lock().unwrap() = Some(Box::new(move || {
                    validated_tx.send(()).unwrap();
                    resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                }));
                let receiver = {
                    let bob = Arc::clone(&bob);
                    std::thread::spawn(move || receive_fast_path(&bob, &raw, assembled))
                };
                validated_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                // The check must not release either guard before the delivery
                // result is committed. Lifecycle writers use this same order.
                assert!(bob.lifecycle.try_lock().is_err());
                assert!(bob.assembler.try_lock().is_err());
                let writer = {
                    let bob = Arc::clone(&bob);
                    std::thread::spawn(move || {
                        bob.update_oversight_mode(PeerId(0), OversightMode::Blocked)
                            .unwrap();
                    })
                };
                resume_tx.send(()).unwrap();
                let (_, plaintext, action) = receiver.join().unwrap().unwrap();
                assert_eq!(plaintext, b"lifecycle-bound plaintext");
                assert_eq!(action, OversightAction::Allow);
                writer.join().unwrap();
                assert_eq!(
                    bob.get_oversight_mode(PeerId(0)),
                    Some(OversightMode::Blocked)
                );
            }
        }
    }

    #[test]
    fn removed_entry_cannot_recapture_its_post_removal_generation() {
        let (alice, bob) = fragment_pair();
        let fragments = alice
            .prepare_outbound_fragmented(PeerId(1), &[1; TEST_CHUNK * 2], TEST_MAX_PACKET)
            .unwrap();
        let mut held_fragment = bob.decrypt_type_six(fragments[0].as_bytes()).unwrap();
        let index = bob.receiver_index_for_peer(PeerId(0)).unwrap();
        let retained = bob.index_table.lookup(index).unwrap();
        bob.remove_peer(PeerId(0)).unwrap();
        // Models lookup before removal but generation snapshot after removal.
        // Comparing only the two generation stamps would incorrectly succeed.
        let post_removal = retained.generation();
        assert!(matches!(
            bob.commit_inbound(
                &retained,
                index,
                post_removal,
                vec![1],
                OversightAction::Allow,
                false,
                false
            ),
            Err(ProofNetError::FragmentReassembly(_))
        ));
        held_fragment.generation = held_fragment.entry.generation();
        assert!(matches!(
            bob.insert_decrypted(held_fragment),
            Err(ProofNetError::FragmentReassembly(_))
        ));
        assert_eq!(pending(&bob), 0);
    }

    /// Sanity: with no transitions, generation stamps are invisible — a
    /// two-fragment message still round-trips through the stamped path.
    #[test]
    fn generation_stamps_transparent_without_transitions() {
        let (alice, bob) = fragment_pair();
        let payload = vec![0xD4u8; TEST_CHUNK * 2 + 3];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, TEST_MAX_PACKET)
            .unwrap();
        assert_eq!(assemble_all(&bob, &packets), payload);
    }
    #[test]
    fn session_admission_capacity_is_atomic_and_removal_releases_a_slot() {
        let manager = Arc::new(SessionManager::new(IdentityKeypair::generate()));
        let remote = IdentityKeypair::generate();
        let key = *remote.public_key();
        for id in 0..1020 {
            manager
                .add_peer(&key, PeerId(id), OversightMode::Monitored)
                .unwrap();
        }
        let mut threads = Vec::new();
        for id in 1020..1032 {
            let manager = Arc::clone(&manager);
            threads.push(std::thread::spawn(move || {
                manager
                    .add_peer(&key, PeerId(id), OversightMode::Autonomous)
                    .is_ok()
            }));
        }
        assert_eq!(
            threads
                .into_iter()
                .map(|t| usize::from(t.join().unwrap()))
                .sum::<usize>(),
            4
        );
        assert_eq!(manager.peer_count(), 1024);
        assert!(manager
            .add_peer(&key, PeerId(2000), OversightMode::Autonomous)
            .is_err());
        assert!(manager.receiver_index_for_peer(PeerId(2000)).is_none());
        manager.remove_peer(PeerId(1)).unwrap();
        manager
            .add_peer(&key, PeerId(2000), OversightMode::Autonomous)
            .unwrap();
        assert_eq!(manager.peer_count(), 1024);
        assert_eq!(
            manager.get_oversight_mode(PeerId(0)),
            Some(OversightMode::Monitored)
        );
    }
}
