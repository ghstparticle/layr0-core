//! `layr0 agent` custody daemon (U13 / R17 / R18 / KTD8).
//!
//! Single process holding all private keys AND running `SessionManager`:
//! - Acquires exclusive `flock` on `<state_dir>/lock`.
//! - Persists responder wire-version pins + monotonic v2 handshake counter in
//!   `<state_dir>/peers.cbor` via atomic temp+fsync+rename.
//! - Runs periodic `SessionManager::tick()` + v2 ML-KEM rekey timers.
//! - Serves TWO strictly separated Unix domain sockets bound safely under `umask`:
//!   1. `<state_dir>/agent.sock` ([`SocketChannel::Agent`]): serves `Status` (with
//!      `pending_approvals` stripped!), `Connect`, `EnsurePeer`, `Send`, `Recv`, `RecvFrom`,
//!      `WaitInbox`, `SignHttpRequest`, `IssueDelegation`, and `SignCard`. **Rejects** `Approve`, `WebvhUpdate`
//!      and the relay webhook ops with `operator_channel_required`!
//!   2. `<state_dir>/operator.sock` ([`SocketChannel::Operator`], mode `0600`):
//!      authorized exclusively for `operator_uids` (disjoint from `allowed_uids`),
//!      serving `Status` (with full `pending_approvals`), `Approve`, `WebvhUpdate`, and the webhook ops.

pub mod approval_nonce;
pub mod audit;
mod inbox;
pub mod ops;
pub mod owner_auth;
pub mod policy;
pub mod relay_http;
pub mod sealed_replay;
pub mod socket;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::prelude::*;
use bytes::BytesMut;
use chrono::Utc;
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::{UdpSocket, UnixListener, UnixStream};
use tokio::sync::{Notify, RwLock};
use zeroize::Zeroizing;

use layr0_core::crypto::cookie::CookieManager;
use layr0_core::crypto::kdf;
use layr0_core::crypto::mac;
use layr0_core::crypto::pq::{validate_encapsulation_key, ML_KEM_768_EK_LEN};
use layr0_core::crypto::sealed::{
    SealedEnvelopeV1, SealedRecipient, DEFAULT_SEALED_TTL_SECS, MAX_SEALED_ENVELOPE_BYTES,
    SEALED_PQ_V1_RELAY_TYPE,
};
use layr0_core::crypto::session::SessionAction;
use layr0_core::error::ProofNetError;
use layr0_core::identity::fingerprint::Fingerprint;
use layr0_core::identity::MlDsa65PublicKey;
use layr0_core::protocol::wire::{
    CookieChallengePacket, HandshakeInitPQ, TypeSixHeader, WireDecode, WireEncode,
    WIRE_VERSIONS_V1_V2, WIRE_VERSION_2,
};
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{
    is_session_confirmation, select_wire_version, InboundOutcome, SessionManager, V2PeerDirectory,
};
use layr0_core::types::{OversightMode, PacketType, SessionState, VersionPinKey};
use layr0_sdk::agent_card::AgentCard;
use layr0_sdk::delegation_v1::{
    compute_action_digest_v1, parse_approval_v1_json_value, parse_delegation_v1_json_value,
    verify_delegation_chain, verify_owner_approval, DelegationParentsV1,
    VerifyDelegationChainV1Input, VerifyOwnerApprovalV1Input, WebvhKeyResolverV1,
    MAX_PARENT_CANDIDATES_V1,
};
use layr0_sdk::delegation_v2::{parse_proof_multihash, DelegationV2Payload, PolicyPredicate};
use layr0_sdk::httpsig::{HEADER_LAYR0_DID, HEADER_LAYR0_SESSION, HTTPSIG_MAX_REQUEST_TTL_SECS};
use layr0_sdk::jcs::parse_json_no_duplicate_keys;
use layr0_sdk::standalone::RELAY_FRAGMENT_BUDGET;
use layr0_sdk::webvh::{verify_did_log, ParsedWebvhDid, VerifiedDidLog};

use crate::agent::approval_nonce::{ApprovalNonceError, ApprovalNonceStore};
use crate::agent::audit::AuditLog;
use crate::agent::ops::{AgentOp, AgentResponse, DaemonInboxMessage, WebvhUpdateAction};
use crate::agent::owner_auth::{
    approval_summary_json, bind_inbound_approval_context, delegation_summary_json,
    encode_authorized_message_v1, has_local_owner_delegation, load_local_did_logs,
    load_local_owner_delegation, merge_verified_did_logs_with_live, parse_delegation_bundle_json,
    parse_strict_approval_json, prefilter_approval_for_resolution,
    prefilter_delegation_chain_for_resolution, try_decode_authorized_message_v1,
};
use crate::agent::policy::{ApprovalId, ApprovalRegistry, PolicyConfig, PolicyDecision};
use crate::agent::relay_http::{
    BatchAckResult, DaemonRelayClient, RelayClientError, WebhookRequest, MAX_RELAY_ACK_BATCH,
    MAX_RELAY_POLL_BATCH,
};
use crate::agent::sealed_replay::{SealedReplayCache, SealedReplayError};
use crate::agent::socket::{
    extract_peer_credentials, read_cbor_frame, write_cbor_frame, PeerCredentials,
};
use crate::custody::{atomic_write_bytes, CustodyError, CustodyIdentity, StateDirLock};
use crate::verify::is_globally_routable_ip;
use crate::verify_delegation_v1::MAX_ACTION_PAYLOAD_BYTES;

/// Default RFC 9421 signature lifetime for `SignHttpRequest` (5 minutes).
const DEFAULT_HTTP_SIG_TTL_SECS: u64 = HTTPSIG_MAX_REQUEST_TTL_SECS;
/// Maximum queued decrypted inbound messages retained in memory by the daemon.
const MAX_INBOUND_QUEUE: usize = 4096;
/// Maximum tracked unknown-sender `session_setup` message IDs before dropping excess immediately.
const MAX_UNREGISTERED_SETUP_STRIKES: usize = 2048;
/// Number of poll cycles before an unregistered sender's `session_setup` is dropped & ACKed.
const UNREGISTERED_SETUP_DROP_THRESHOLD: u8 = 2;
/// Maximum pages traversed per relay poll pass when paginating with `after_id` (P1).
const MAX_RELAY_POLL_PAGES: usize = 20;
/// Maximum relay ACK HTTP requests issued in a single poll pass (P2-3).
const MAX_ACKS_PER_POLL: usize = 32;
/// Maximum deferred relay ACK IDs retained in memory for retry after rate limits/caps.
const MAX_DEFERRED_ACKS: usize = 2048;
/// Maximum concurrent in-progress fragmented relay messages tracked for deferred ACK (P2-2).
const MAX_PENDING_FRAGMENT_ASSEMBLIES: usize = 256;
/// Maximum constituent fragment envelope IDs tracked for a single fragmented message.
const MAX_FRAGMENT_IDS_PER_MSG: usize = 1024;
/// Retention TTL for uncompleted fragment envelope tracking (safely > 5s FragmentAssembler timeout).
const PENDING_FRAGMENT_TTL: Duration = Duration::from_secs(30);
/// Short backoff before a single retry on HTTP 429 Too Many Requests.
const RATE_LIMIT_RETRY_BACKOFF: Duration = Duration::from_millis(100);
/// Maximum cached resolved sender `did:webvh` ML-DSA-65 public keys in daemon RAM.
const MAX_SENDER_KEY_CACHE_ENTRIES: usize = 256;
/// Positive TTL for cached resolved sender `did:webvh` ML-DSA-65 public keys (5 minutes).
const SENDER_KEY_CACHE_TTL: Duration = Duration::from_secs(300);
/// Negative backoff TTL for failed/unreachable sender `did:webvh` resolutions (30 seconds).
const SENDER_KEY_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(30);
/// Hard response cap when fetching a sender's `did.jsonl` (`256 KiB`).
const MAX_SENDER_DID_LOG_BYTES: usize = 262_144;
/// Tight per-fetch HTTP timeout for outbound `did.jsonl` verification fetches (P1-2).
const SENDER_DID_FETCH_TIMEOUT: Duration = Duration::from_secs(3);
/// Tight per-fetch DNS lookup timeout for outbound `did.jsonl` resolution (P1-2).
const SENDER_DID_DNS_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum uncached remote `did:webvh` HTTP fetches performed in a single relay poll pass (P1-2).
const MAX_SENDER_DID_FETCHES_PER_POLL: usize = 2;
/// Maximum tracked transiently-unresolvable `sealed_pq_v1` envelope IDs before dropping excess.
const MAX_SEALED_TRANSIENT_STRIKES: usize = 2048;
/// Number of transient resolution failures before a `sealed_pq_v1` envelope is dropped & ACKed.
const SEALED_TRANSIENT_DROP_THRESHOLD: u8 = 3;
/// Minimum cooldown before re-initiating a Wire v2 `0x07` handshake for an unconfirmed peer (P2-2).
const HANDSHAKE_REINIT_COOLDOWN: Duration = Duration::from_secs(2);

const CROCKFORD_BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Generate a canonical 26-character Crockford Base32 ULID (`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`).
pub fn generate_ulid() -> String {
    let ts_ms = (Utc::now().timestamp_millis().max(0) as u64) & ((1u64 << 48) - 1);
    let mut rand_bytes = [0u8; 10];
    rand::rngs::OsRng.fill_bytes(&mut rand_bytes);

    let mut out = [0u8; 26];
    // 48-bit timestamp -> 10 Crockford Base32 chars (top 3 bits in char 0 => 0..=7).
    out[0] = CROCKFORD_BASE32[((ts_ms >> 45) & 0x07) as usize];
    for (idx, slot) in out[1..10].iter_mut().enumerate() {
        let shift = 45 - (idx + 1) * 5;
        *slot = CROCKFORD_BASE32[((ts_ms >> shift) & 0x1f) as usize];
    }

    // 80-bit randomness -> 16 Crockford Base32 chars.
    let mut rand_u128: u128 = 0;
    for b in rand_bytes {
        rand_u128 = (rand_u128 << 8) | u128::from(b);
    }
    for (idx, slot) in out[10..26].iter_mut().enumerate() {
        let shift = 75 - idx * 5;
        *slot = CROCKFORD_BASE32[((rand_u128 >> shift) & 0x1f) as usize];
    }

    String::from_utf8(out.to_vec()).expect("Crockford Base32 is ASCII")
}

/// Validate that a string is a canonical 26-character Crockford Base32 ULID.
pub fn is_valid_ulid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 26 {
        return false;
    }
    if !(b'0'..=b'7').contains(&bytes[0]) {
        return false;
    }
    bytes[1..].iter().all(|b| CROCKFORD_BASE32.contains(b))
}

/// Global mutex serializing temporary `umask` changes during Unix socket binds (P2 #5).
#[cfg(unix)]
static UMASK_BIND_LOCK: Mutex<()> = Mutex::new(());

/// Which socket channel an RPC arrived on (P0 #1 / P1 #2 privilege separation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketChannel {
    /// Agent/harness socket (`agent.sock`): no `Approve`, no `WebvhUpdate`, no approval IDs.
    Agent,
    /// Operator-only socket (`operator.sock`, mode `0600`): also serves the ops in
    /// [`AgentOp::requires_operator_channel`].
    Operator,
}

/// Persisted peer version pins, monotonic v2 handshake counter, and registered
/// peer public keys (`<state_dir>/peers.cbor`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PersistedPeerState {
    pub version: u8,
    pub pins: Vec<PersistedPinEntry>,
    pub v2_handshake_counter: u64,
    /// Registered peer public keys persisted across restarts so `sealed-pq-v1`
    /// verification and offline delivery work seamlessly after daemon restarts.
    #[serde(default)]
    pub peers: Vec<PersistedPeerBookEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedPinEntry {
    pub kind: String,
    pub key: String,
    pub min_wire: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedPeerBookEntry {
    pub did: String,
    pub x25519_pub_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlkem768_pub_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_pub_b64: Option<String>,
    #[serde(default)]
    pub wire_version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
}

/// Estimate distinct peers pinned to wire v2 (`min_wire >= 2`).
///
/// `SessionManager::export_version_pins()` exports BOTH `VersionPinKey::Did` and
/// `VersionPinKey::PublicKey` entries for every DID-identified peer so both tables
/// persist across restarts (without storing the DID<->pubkey join in `peers.cbor`).
/// `max(did_pins, pubkey_pins)` is a lower-bound estimate of distinct v2-pinned peers:
/// it eliminates the 2x double-count for peers pinned in both tables while remaining
/// conservative if independent DID-only and pubkey-only pins coexist.
fn count_pinned_v2_peers(pins: &[(VersionPinKey, u16)]) -> usize {
    let mut did_count = 0usize;
    let mut pubkey_count = 0usize;
    for (key, min_wire) in pins {
        if *min_wire < 2 {
            continue;
        }
        match key {
            VersionPinKey::Did(_) => did_count += 1,
            VersionPinKey::PublicKey(_) => pubkey_count += 1,
        }
    }
    did_count.max(pubkey_count)
}

impl PersistedPeerState {
    pub fn from_session_manager(sm: &SessionManager) -> Self {
        Self::from_session_manager_and_peers(sm, Vec::new())
    }

    fn from_session_manager_and_peers(
        sm: &SessionManager,
        peers: Vec<PersistedPeerBookEntry>,
    ) -> Self {
        let pins = sm
            .export_version_pins()
            .into_iter()
            .map(|(k, min_wire)| match k {
                VersionPinKey::Did(did) => PersistedPinEntry {
                    kind: "did".to_string(),
                    key: did,
                    min_wire,
                },
                VersionPinKey::PublicKey(pk) => PersistedPinEntry {
                    kind: "pubkey".to_string(),
                    key: BASE64_STANDARD.encode(pk),
                    min_wire,
                },
            })
            .collect();
        Self {
            version: 1,
            pins,
            v2_handshake_counter: sm.export_v2_handshake_counter(),
            peers,
        }
    }

    pub fn import_into(&self, sm: &SessionManager) {
        let mut parsed = Vec::with_capacity(self.pins.len());
        for entry in &self.pins {
            match entry.kind.as_str() {
                "did" => parsed.push((VersionPinKey::Did(entry.key.clone()), entry.min_wire)),
                "pubkey" => {
                    if let Ok(bytes) = BASE64_STANDARD.decode(&entry.key) {
                        if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                            parsed.push((VersionPinKey::PublicKey(arr), entry.min_wire));
                        }
                    }
                }
                _ => {}
            }
        }
        sm.import_version_pins(parsed);
        if self.v2_handshake_counter > 0 {
            sm.import_v2_handshake_counter(self.v2_handshake_counter);
        }
    }
}

/// Generate a fresh random 256-bit hex out-of-band operator secret for same-UID
/// interactive TTY sessions (never written to disk, never exposed via `Status`).
pub fn generate_operator_secret() -> Zeroizing<String> {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    Zeroizing::new(hex::encode(raw))
}

/// Configuration for starting [`AgentDaemon`].
#[derive(Clone, Debug)]
pub struct AgentDaemonConfig {
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
    pub operator_socket_path: PathBuf,
    pub listen_addr: String,
    pub require_pq: bool,
    pub accept_weak_custody: bool,
    pub allowed_uids: Vec<u32>,
    pub allowed_gids: Vec<u32>,
    pub tick_interval: Duration,
    /// Optional programmatic out-of-band 256-bit secret enabling `Approve` / `WebvhUpdate`
    /// on `operator.sock` in same-UID mode (for internal testing or explicit out-of-band
    /// embedding only — NEVER auto-minted or printed by the CLI). When `None` in same-UID
    /// mode, operator ops are refused (`operator_isolation_required`) and out-of-policy
    /// delegations are denied outright (`policy_denied`) without parking.
    pub operator_secret: Option<Zeroizing<String>>,
    /// Optional operator-configured Layr0 HTTP v2 relay URL (`--relay-url` / `LAYR0_RELAY_URL`).
    pub relay_url: Option<String>,
    /// Allow plaintext `http://` relay URLs strictly on loopback (`127.0.0.1` / `[::1]`)
    /// for local development and tests ONLY (OFF by default).
    pub allow_insecure_local_relay: bool,
    /// Interval between background relay polls while connected to a relay.
    pub relay_poll_interval: Duration,
    /// Additional trusted human-owner root `did:webvh` DIDs merged into `policy.trusted_owner_roots`
    /// on startup (default empty = fail-closed when verifying delegations/approvals).
    pub trusted_owner_roots: Vec<String>,
}

impl AgentDaemonConfig {
    pub fn for_state_dir(state_dir: PathBuf) -> Self {
        let socket_path = state_dir.join("agent.sock");
        let operator_socket_path = state_dir.join("operator.sock");
        Self {
            state_dir,
            socket_path,
            operator_socket_path,
            listen_addr: "127.0.0.1:0".to_string(),
            require_pq: false,
            accept_weak_custody: false,
            allowed_uids: Vec::new(),
            allowed_gids: Vec::new(),
            tick_interval: Duration::from_secs(1),
            operator_secret: None,
            relay_url: None,
            allow_insecure_local_relay: false,
            relay_poll_interval: Duration::from_millis(500),
            trusted_owner_roots: Vec::new(),
        }
    }
}

struct PeerBookEntry {
    peer_id: PeerId,
    did: String,
    x25519_pub: x25519_dalek::PublicKey,
    mlkem768_pub: Option<[u8; ML_KEM_768_EK_LEN]>,
    mldsa65_pub: Option<MlDsa65PublicKey>,
    addr: Option<SocketAddr>,
    wire_version: u16,
    awaiting_confirm: bool,
    last_handshake_init_at: Option<Instant>,
    /// Our latest `0x07`, kept to repeat it once if the peer's own `0x07` crosses it.
    repeatable_init: Option<Vec<u8>>,
    /// The peer's `0x07` we answered last. The peer may repeat it once, which is no attack.
    answered_init: Option<Vec<u8>>,
}

#[derive(Clone)]
enum SenderKeyCacheEntry {
    Verified(Vec<MlDsa65PublicKey>),
    Negative,
}

enum SenderKeyResolution {
    Keys(Vec<MlDsa65PublicKey>),
    UntrustedOrInvalid(&'static str),
    TransientUnavailable,
    DeferredBudget,
}

struct StagedSealedEnvelope {
    relay_id: String,
    sender_did: String,
    msg_id: [u8; 16],
    exp: u64,
    msg: DaemonInboxMessage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckOutcome {
    Acked,
    AlreadyGone,
    RateLimited,
    TransientError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BatchAckOutcome {
    Acked,
    Unsupported,
    RateLimited,
    TransientError,
}

#[derive(Default)]
struct DeferredAckQueue {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl DeferredAckQueue {
    fn push_back(&mut self, id: String) {
        if self.set.contains(&id) {
            return;
        }
        while self.order.len() >= MAX_DEFERRED_ACKS {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.set.insert(id.clone());
        self.order.push_back(id);
    }

    fn pop_front(&mut self) -> Option<String> {
        let id = self.order.pop_front()?;
        self.set.remove(&id);
        Some(id)
    }

    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }
}

struct PendingFragmentEntry {
    envelope_ids: Vec<String>,
    first_seen: Instant,
}

#[derive(Default)]
struct PendingFragmentTracker {
    by_msg: HashMap<(String, u64), PendingFragmentEntry>,
    tracked_ids: HashSet<String>,
}

impl PendingFragmentTracker {
    fn contains_envelope(&self, id: &str) -> bool {
        self.tracked_ids.contains(id)
    }

    /// Record a buffered fragment envelope ID for `(peer_did, msg_id)` without ACKing it yet.
    /// Returns any evicted orphan envelope IDs if the bounded map was at capacity.
    fn record(&mut self, peer_did: String, msg_id: u64, env_id: String) -> Vec<String> {
        if self.tracked_ids.contains(&env_id) {
            return Vec::new();
        }
        let mut evicted = Vec::new();
        let key = (peer_did, msg_id);
        if !self.by_msg.contains_key(&key) && self.by_msg.len() >= MAX_PENDING_FRAGMENT_ASSEMBLIES {
            if let Some(oldest_key) = self
                .by_msg
                .iter()
                .min_by_key(|(_, v)| v.first_seen)
                .map(|(k, _)| k.clone())
            {
                if let Some(removed) = self.by_msg.remove(&oldest_key) {
                    for id in removed.envelope_ids {
                        self.tracked_ids.remove(&id);
                        evicted.push(id);
                    }
                }
            }
        }
        let entry = self
            .by_msg
            .entry(key)
            .or_insert_with(|| PendingFragmentEntry {
                envelope_ids: Vec::new(),
                first_seen: Instant::now(),
            });
        if entry.envelope_ids.len() < MAX_FRAGMENT_IDS_PER_MSG {
            self.tracked_ids.insert(env_id.clone());
            entry.envelope_ids.push(env_id);
        }
        evicted
    }

    /// Drain all constituent fragment envelope IDs when `(peer_did, msg_id)` finishes reassembly.
    fn take_completed(&mut self, peer_did: &str, msg_id: u64) -> Vec<String> {
        let key = (peer_did.to_string(), msg_id);
        let Some(removed) = self.by_msg.remove(&key) else {
            return Vec::new();
        };
        for id in &removed.envelope_ids {
            self.tracked_ids.remove(id);
        }
        removed.envelope_ids
    }

    /// Expire uncompleted fragment entries older than [`PENDING_FRAGMENT_TTL`], returning
    /// their orphan envelope IDs so they can be ACKed and cleared from the relay.
    fn prune_expired(&mut self) -> Vec<String> {
        let now = Instant::now();
        let expired_keys: Vec<(String, u64)> = self
            .by_msg
            .iter()
            .filter(|(_, v)| now.saturating_duration_since(v.first_seen) >= PENDING_FRAGMENT_TTL)
            .map(|(k, _)| k.clone())
            .collect();
        let mut orphan_ids = Vec::new();
        for key in expired_keys {
            if let Some(removed) = self.by_msg.remove(&key) {
                for id in removed.envelope_ids {
                    self.tracked_ids.remove(&id);
                    orphan_ids.push(id);
                }
            }
        }
        orphan_ids
    }

    /// Remove all tracked fragments for a peer (e.g. session reset/expiry).
    fn clear_peer(&mut self, peer_did: &str) {
        let keys: Vec<(String, u64)> = self
            .by_msg
            .keys()
            .filter(|(d, _)| d == peer_did)
            .cloned()
            .collect();
        for key in keys {
            if let Some(removed) = self.by_msg.remove(&key) {
                for id in removed.envelope_ids {
                    self.tracked_ids.remove(&id);
                }
            }
        }
    }
}

/// Running custody daemon state (shared across socket handlers and background tasks).
pub struct AgentDaemon {
    lock: StateDirLock,
    identity: RwLock<CustodyIdentity>,
    session_manager: SessionManager,
    v2_peer_dir: V2PeerDirectory,
    cookies: CookieManager,
    udp: Arc<UdpSocket>,
    listen_addr: SocketAddr,
    policy: PolicyConfig,
    approvals: ApprovalRegistry,
    audit: AuditLog,
    daemon_uid: u32,
    accept_weak_custody: bool,
    operator_secret: Option<Zeroizing<String>>,
    operator_relay_url: Option<String>,
    allow_insecure_local_relay: bool,
    relay_client: parking_lot::RwLock<Option<DaemonRelayClient>>,
    relay_poll_lock: tokio::sync::Mutex<()>,
    relay_poll_interval: Duration,
    relay_poll_notify: Notify,
    unregistered_setup_strikes: Mutex<HashMap<String, u8>>,
    sealed_transient_strikes: Mutex<HashMap<String, u8>>,
    deferred_acks: Mutex<DeferredAckQueue>,
    pending_fragment_envelopes: Mutex<PendingFragmentTracker>,
    sealed_replay: Mutex<SealedReplayCache>,
    approval_nonces: Mutex<ApprovalNonceStore>,
    sender_key_cache: Mutex<HashMap<String, (SenderKeyCacheEntry, Instant)>>,
    /// Daemon-owned canonical ULID session IDs keyed by OS-authenticated peer UID.
    /// Sticky per UID for the daemon's lifetime so untrusted clients cannot reconnect
    /// or spawn subprocesses to reset `layr0-session` and wash off server-side taint.
    client_sessions: Mutex<HashMap<u32, String>>,
    peers_by_did: Mutex<HashMap<String, PeerBookEntry>>,
    did_by_peer_id: Mutex<HashMap<u32, String>>,
    next_peer_id: AtomicU32,
    inbound_queue: Mutex<VecDeque<DaemonInboxMessage>>,
    inbox_tracker: Mutex<inbox::InboxTracker>,
    inbox_notify: Notify,
    handshake_notify: Notify,
    socket_path: PathBuf,
    operator_socket_path: PathBuf,
    tick_interval: Duration,
    x25519_secret_bytes: Zeroizing<[u8; 32]>,
}

impl AgentDaemon {
    /// Initialize the daemon under exclusive `<state_dir>/lock`, validate policy
    /// disjointness, load keys & persisted `peers.cbor`, and bind its UDP transport.
    pub async fn start(config: AgentDaemonConfig) -> Result<Arc<Self>, CustodyError> {
        let lock = StateDirLock::acquire(&config.state_dir)?;
        let mut policy =
            PolicyConfig::load_or_default(&config.state_dir).map_err(CustodyError::Codec)?;
        for uid in &config.allowed_uids {
            if !policy.allowed_uids.contains(uid) {
                policy.allowed_uids.push(*uid);
            }
        }
        for gid in &config.allowed_gids {
            if !policy.allowed_gids.contains(gid) {
                policy.allowed_gids.push(*gid);
            }
        }
        for root in &config.trusted_owner_roots {
            let trimmed = root.trim();
            if !trimmed.is_empty() && !policy.trusted_owner_roots.iter().any(|r| r == trimmed) {
                policy.trusted_owner_roots.push(trimmed.to_string());
            }
        }

        #[cfg(unix)]
        let daemon_uid = unsafe { libc::geteuid() };
        #[cfg(not(unix))]
        let daemon_uid = 0;

        // P0 #1: Enforce disjoint operator_uids vs allowed_uids when dedicated-UID allowlist is active.
        policy
            .validate_disjoint_uids(daemon_uid)
            .map_err(CustodyError::Codec)?;

        let operator_secret = if policy.has_isolated_operator(daemon_uid) {
            None
        } else {
            config.operator_secret
        };

        let identity =
            CustodyIdentity::load(&lock, config.accept_weak_custody, &policy.allowed_uids)?;
        // P1-3: Refuse daemon startup if policy.trusted_owner_roots contains this agent's own DID
        // (self-delegation / self-approval is strictly forbidden).
        if policy
            .trusted_owner_roots
            .iter()
            .any(|root| root == identity.did())
        {
            return Err(CustodyError::Codec(format!(
                "SELF_DELEGATION_FORBIDDEN: policy.trusted_owner_roots must not contain this agent's own DID '{}'",
                identity.did()
            )));
        }
        let x25519_for_sm = identity.clone_x25519_for_session_manager()?;
        let x25519_secret_bytes = Zeroizing::new(
            BASE64_STANDARD
                .decode(x25519_for_sm.private_key_base64())
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
                .unwrap_or([0u8; 32]),
        );

        let session_manager = SessionManager::with_require_pq(x25519_for_sm, config.require_pq);
        let restored_peers = load_persisted_peers(&config.state_dir, &session_manager);

        let now_unix = Utc::now().timestamp().max(0) as u64;
        let sealed_replay = SealedReplayCache::load_or_new(&config.state_dir, now_unix)?;
        let approval_nonces = ApprovalNonceStore::load_or_new(&config.state_dir, now_unix)?;

        let udp = UdpSocket::bind(&config.listen_addr)
            .await
            .map_err(|e| CustodyError::Io(format!("bind UDP {}: {e}", config.listen_addr)))?;
        let listen_addr = udp
            .local_addr()
            .map_err(|e| CustodyError::Io(format!("UDP local_addr: {e}")))?;

        let audit = AuditLog::open(&config.state_dir)
            .map_err(|e| CustodyError::Io(format!("open audit.jsonl: {e}")))?;

        let v2_peer_dir = V2PeerDirectory::new();
        let mut peers_by_did = HashMap::new();
        let mut did_by_peer_id = HashMap::new();
        let next_peer_id = AtomicU32::new(1);
        let our_secret = x25519_dalek::StaticSecret::from(*x25519_secret_bytes);

        for entry in restored_peers {
            // P1-4: Enforce current `policy.allowed_peers` when restoring persisted peers
            // from `peers.cbor` so revoking a peer + restarting blocks both UDP and relay paths.
            if !matches!(policy.evaluate_peer(&entry.did), PolicyDecision::Allowed) {
                let safe_did = sanitize_audit_token(&entry.did, 160);
                tracing::warn!(
                    peer_did = %safe_did,
                    "skipping persisted peer from peers.cbor denied by policy.allowed_peers"
                );
                let _ = audit.record(
                    0,
                    daemon_uid,
                    "startup_peer_restore",
                    "denied_policy",
                    Some(&format!("peer={safe_did}")),
                );
                continue;
            }
            let Ok(x_bytes) = BASE64_STANDARD.decode(entry.x25519_pub_b64.trim()) else {
                continue;
            };
            let Ok(x_arr) = <[u8; 32]>::try_from(x_bytes.as_slice()) else {
                continue;
            };
            let peer_pub = x25519_dalek::PublicKey::from(x_arr);
            let mlkem768_pub = entry
                .mlkem768_pub_b64
                .as_deref()
                .and_then(|b64| BASE64_STANDARD.decode(b64.trim()).ok())
                .and_then(|raw| validate_encapsulation_key(&raw).ok());
            let mldsa65_pub = entry
                .mldsa65_pub_b64
                .as_deref()
                .and_then(|b64| BASE64_STANDARD.decode(b64.trim()).ok())
                .and_then(|raw| MlDsa65PublicKey::from_bytes(&raw).ok());
            let parsed_addr = entry
                .addr
                .as_deref()
                .and_then(|s| s.parse::<SocketAddr>().ok());
            let peer_id = PeerId(next_peer_id.fetch_add(1, Ordering::Relaxed));

            if let Ok(static_shared) = kdf::compute_static_shared(&our_secret, &peer_pub) {
                let hint_key = Zeroizing::new(mac::compute_hint_key(&static_shared));
                let reg_addr = parsed_addr.unwrap_or(listen_addr);
                v2_peer_dir.register_peer(
                    peer_id,
                    peer_pub,
                    Some(entry.did.clone()),
                    reg_addr,
                    hint_key,
                );
            }

            did_by_peer_id.insert(peer_id.0, entry.did.clone());
            peers_by_did.insert(
                entry.did.clone(),
                PeerBookEntry {
                    peer_id,
                    did: entry.did,
                    x25519_pub: peer_pub,
                    mlkem768_pub,
                    mldsa65_pub,
                    addr: parsed_addr,
                    wire_version: if entry.wire_version == 0 {
                        WIRE_VERSION_2
                    } else {
                        entry.wire_version
                    },
                    awaiting_confirm: false,
                    last_handshake_init_at: None,
                    repeatable_init: None,
                    answered_init: None,
                },
            );
        }

        let (operator_relay_url, initial_relay_client) = match config.relay_url {
            Some(ref raw_url) => {
                let (client, _status) =
                    DaemonRelayClient::connect(raw_url, config.allow_insecure_local_relay)
                        .await
                        .map_err(|e| {
                            CustodyError::Io(format!("connect --relay-url '{raw_url}': {e}"))
                        })?;
                let normalized = client.base_url().to_string();
                (Some(normalized), Some(client))
            }
            None => (None, None),
        };

        Ok(Arc::new(Self {
            lock,
            identity: RwLock::new(identity),
            session_manager,
            v2_peer_dir,
            cookies: CookieManager::new(),
            udp: Arc::new(udp),
            listen_addr,
            policy,
            approvals: ApprovalRegistry::new(),
            audit,
            daemon_uid,
            accept_weak_custody: config.accept_weak_custody,
            operator_secret,
            operator_relay_url,
            allow_insecure_local_relay: config.allow_insecure_local_relay,
            relay_client: parking_lot::RwLock::new(initial_relay_client),
            relay_poll_lock: tokio::sync::Mutex::new(()),
            relay_poll_interval: config.relay_poll_interval,
            relay_poll_notify: Notify::new(),
            unregistered_setup_strikes: Mutex::new(HashMap::new()),
            sealed_transient_strikes: Mutex::new(HashMap::new()),
            deferred_acks: Mutex::new(DeferredAckQueue::default()),
            pending_fragment_envelopes: Mutex::new(PendingFragmentTracker::default()),
            sealed_replay: Mutex::new(sealed_replay),
            approval_nonces: Mutex::new(approval_nonces),
            sender_key_cache: Mutex::new(HashMap::new()),
            client_sessions: Mutex::new(HashMap::new()),
            peers_by_did: Mutex::new(peers_by_did),
            did_by_peer_id: Mutex::new(did_by_peer_id),
            next_peer_id,
            inbound_queue: Mutex::new(VecDeque::new()),
            inbox_tracker: Mutex::new(inbox::InboxTracker::default()),
            inbox_notify: Notify::new(),
            handshake_notify: Notify::new(),
            socket_path: config.socket_path,
            operator_socket_path: config.operator_socket_path,
            tick_interval: config.tick_interval,
            x25519_secret_bytes,
        }))
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn operator_socket_path(&self) -> &Path {
        &self.operator_socket_path
    }

    pub fn state_dir(&self) -> &Path {
        self.lock.state_dir()
    }

    pub fn session_manager(&self) -> &SessionManager {
        &self.session_manager
    }

    pub fn persist_peers(&self) -> Result<(), CustodyError> {
        let peers = {
            let map = self.peers_by_did.lock();
            map.values()
                .map(|e| PersistedPeerBookEntry {
                    did: e.did.clone(),
                    x25519_pub_b64: BASE64_STANDARD.encode(e.x25519_pub.as_bytes()),
                    mlkem768_pub_b64: e.mlkem768_pub.map(|k| BASE64_STANDARD.encode(k)),
                    mldsa65_pub_b64: e
                        .mldsa65_pub
                        .as_ref()
                        .map(|k| BASE64_STANDARD.encode(k.as_bytes())),
                    wire_version: e.wire_version,
                    addr: e.addr.map(|a| a.to_string()),
                })
                .collect()
        };
        let persisted =
            PersistedPeerState::from_session_manager_and_peers(&self.session_manager, peers);
        let mut buf = Vec::new();
        ciborium::into_writer(&persisted, &mut buf)
            .map_err(|e| CustodyError::Codec(format!("encode peers.cbor: {e}")))?;
        atomic_write_bytes(&self.lock.state_dir().join("peers.cbor"), &buf, 0o600)
    }

    /// Return the daemon-owned canonical 26-char Crockford Base32 ULID session ID
    /// assigned to OS-authenticated `peer_uid` (sticky across reconnects and subprocesses
    /// so untrusted clients can never forge or reset `layr0-session` to wash off taint).
    pub fn session_id_for_uid(&self, peer_uid: u32) -> String {
        let mut sessions = self.client_sessions.lock();
        sessions
            .entry(peer_uid)
            .or_insert_with(generate_ulid)
            .clone()
    }

    /// Returns `true` when dedicated-UID operator isolation is active (`allowed_uids`
    /// non-empty and strictly disjoint from effective `operator_uids`).
    pub fn has_isolated_operator(&self) -> bool {
        self.policy.has_isolated_operator(self.daemon_uid)
    }

    /// Ephemeral out-of-band operator secret (present ONLY in same-UID interactive
    /// TTY mode or when explicitly configured; never persisted or returned by `Status`).
    pub fn operator_secret(&self) -> Option<&str> {
        self.operator_secret.as_deref().map(String::as_str)
    }

    fn operator_channel_can_act(&self) -> bool {
        self.has_isolated_operator() || self.operator_secret.is_some()
    }

    fn verify_operator_isolation(
        &self,
        presented_secret: Option<&str>,
    ) -> Result<(), &'static str> {
        if self.has_isolated_operator() {
            return Ok(());
        }
        let Some(expected) = self.operator_secret.as_deref() else {
            return Err(
                "same-UID daemon lacks dedicated-UID operator isolation; \
                 configure disjoint allowed_uids/operator_uids for socket-based Approve/WebvhUpdate",
            );
        };
        let Some(presented) = presented_secret else {
            return Err(
                "same-UID operator channel requires out-of-band operator_secret on Approve/WebvhUpdate",
            );
        };
        let eq = presented.len() == expected.len()
            && bool::from(presented.as_bytes().ct_eq(expected.as_bytes()));
        if eq {
            Ok(())
        } else {
            Err("invalid out-of-band operator_secret")
        }
    }

    /// Spawn UDP receiver, periodic `tick()` / rekey timer, `agent.sock` listener,
    /// and separate operator-only `operator.sock` listener (mode `0600`).
    pub async fn spawn_serving(self: &Arc<Self>) -> Result<DaemonHandle, CustodyError> {
        let agent_mode = if self.policy.allowed_gids.is_empty() {
            0o600
        } else {
            0o660
        };
        let agent_listener =
            bind_unix_socket_safely(&self.socket_path, agent_mode, &self.policy.allowed_gids)?;
        let operator_listener = bind_unix_socket_safely(&self.operator_socket_path, 0o600, &[])?;

        let (shutdown_tx, mut agent_shutdown) = tokio::sync::watch::channel(false);

        // 1. UDP packet receiver (wire v2 handshakes, cookie challenges, rekeys, encrypted data)
        let udp_daemon = Arc::clone(self);
        let mut udp_shutdown = shutdown_tx.subscribe();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                tokio::select! {
                    _ = udp_shutdown.changed() => break,
                    res = udp_daemon.udp.recv_from(&mut buf) => {
                        match res {
                            Ok((n, src)) => {
                                udp_daemon.handle_udp_packet(&buf[..n], src).await;
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "daemon UDP recv error");
                            }
                        }
                    }
                }
            }
        });

        // 2. Periodic SessionManager::tick() & v2 rekey timer task
        let tick_daemon = Arc::clone(self);
        let mut tick_shutdown = shutdown_tx.subscribe();
        let tick_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick_daemon.tick_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = tick_shutdown.changed() => break,
                    _ = interval.tick() => {
                        tick_daemon.run_session_tick().await;
                    }
                }
            }
        });

        // 3. Agent socket RPC accept loop (`SocketChannel::Agent`)
        let agent_daemon = Arc::clone(self);
        let agent_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = agent_shutdown.changed() => break,
                    res = agent_listener.accept() => {
                        match res {
                            Ok((stream, _addr)) => {
                                let d = Arc::clone(&agent_daemon);
                                tokio::spawn(async move {
                                    d.handle_unix_connection(SocketChannel::Agent, stream).await;
                                });
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "agent.sock accept error");
                            }
                        }
                    }
                }
            }
        });

        // 4. Operator-only socket RPC accept loop (`SocketChannel::Operator`, mode 0600)
        let op_daemon = Arc::clone(self);
        let mut op_shutdown = shutdown_tx.subscribe();
        let op_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = op_shutdown.changed() => break,
                    res = operator_listener.accept() => {
                        match res {
                            Ok((stream, _addr)) => {
                                let d = Arc::clone(&op_daemon);
                                tokio::spawn(async move {
                                    d.handle_unix_connection(SocketChannel::Operator, stream).await;
                                });
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "operator.sock accept error");
                            }
                        }
                    }
                }
            }
        });

        // 5. Background HTTP v2 relay poller: completes `session_setup` handshakes/rekeys
        //    and eagerly decrypts `type: "message"` envelopes into `inbound_queue` while
        //    ephemeral Wire v2 receiver indices are active (respecting `MAX_INBOUND_QUEUE`
        //    backpressure without ACKing when full, matching direct UDP semantics).
        let relay_daemon = Arc::clone(self);
        let mut relay_shutdown = shutdown_tx.subscribe();
        let relay_task = tokio::spawn(async move {
            let mut last_active = false;
            loop {
                let sleep_dur = if relay_daemon.has_pending_relay_peers() || last_active {
                    relay_daemon.relay_poll_interval
                } else {
                    relay_daemon.relay_poll_interval.saturating_mul(4)
                };
                tokio::select! {
                    _ = relay_shutdown.changed() => break,
                    _ = relay_daemon.relay_poll_notify.notified() => {}
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
                if relay_daemon.current_relay_client().is_some()
                    && !relay_daemon.peers_by_did.lock().is_empty()
                {
                    // P1-3: Eagerly decrypt ephemeral Wire v2 `type=message` envelopes in the
                    // background, but NEVER drain/decrypt/ACK `type=sealed_pq_v1` here — sealed
                    // envelopes use persisted custody keys and remain durable on the relay across
                    // daemon restarts until explicitly consumed by `AgentOp::Recv`!
                    match relay_daemon.poll_relay_inbox(true, None, None).await {
                        Ok(handled) => {
                            last_active = handled > 0;
                        }
                        Err(e) => {
                            last_active = false;
                            tracing::debug!(error = %e, "background relay poll failed");
                        }
                    }
                } else {
                    last_active = false;
                }
            }
        });

        Ok(DaemonHandle {
            daemon: Arc::clone(self),
            shutdown_tx,
            tasks: vec![udp_task, tick_task, agent_task, op_task, relay_task],
        })
    }

    fn current_relay_client(&self) -> Option<DaemonRelayClient> {
        self.relay_client.read().clone()
    }

    pub fn current_relay_url(&self) -> Option<String> {
        self.relay_client
            .read()
            .as_ref()
            .map(|c| c.base_url().to_string())
    }

    fn has_pending_relay_peers(&self) -> bool {
        let map = self.peers_by_did.lock();
        map.values()
            .any(|e| e.addr.is_none() && !self.session_manager.is_session_upgraded(e.peer_id))
    }

    fn peer_did_for_id(&self, peer_id: PeerId) -> Option<String> {
        self.did_by_peer_id.lock().get(&peer_id.0).cloned()
    }

    /// Retire a peer id: stop admitting its handshakes, drop its crypto session,
    /// then forget its DID. If the session cannot be dropped the DID mapping is
    /// kept and the error returned, so a live session never outlives its DID.
    fn retire_peer(&self, peer_id: PeerId) -> Result<(), ProofNetError> {
        self.v2_peer_dir.remove_peer(peer_id);
        match self.session_manager.remove_peer(peer_id) {
            // `PeerNotFound`: no session was ever established, or it already expired.
            Ok(()) | Err(ProofNetError::PeerNotFound(_)) => {}
            Err(e) => return Err(e),
        }
        self.did_by_peer_id.lock().remove(&peer_id.0);
        Ok(())
    }

    /// Resolve the DID that owns an authenticated session and apply the
    /// per-peer policy. A session with no known DID, or whose DID is denied,
    /// is retired and `None` is returned: the caller must drop the packet.
    fn authorize_session_peer(&self, peer_id: PeerId, src: SocketAddr) -> Option<String> {
        let reason = match self.peer_did_for_id(peer_id) {
            Some(did) if matches!(self.policy.evaluate_peer(&did), PolicyDecision::Allowed) => {
                return Some(did);
            }
            Some(_) => "peer denied by policy",
            None => "no known DID for session",
        };
        tracing::warn!(peer_id = peer_id.0, %src, reason, "dropped inbound UDP packet");
        if let Err(e) = self.retire_peer(peer_id) {
            tracing::warn!(peer_id = peer_id.0, error = %e, "failed to retire session");
        }
        None
    }

    /// Start a wire v2 handshake, only if `peer_id` is still the id registered
    /// for `peer_did`. The peer book stays locked throughout, so a concurrent
    /// `Connect` cannot retire the id and then have a session created under it.
    fn initiate_peer_handshake(
        &self,
        peer_did: &str,
        peer_pub: &x25519_dalek::PublicKey,
        peer_id: PeerId,
    ) -> Result<Vec<u8>, ProofNetError> {
        let mut book = self.peers_by_did.lock();
        let entry = book
            .get_mut(peer_did)
            .filter(|e| e.peer_id == peer_id)
            .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
        let init_pkt = self.session_manager.initiate_v2_handshake(
            peer_pub,
            peer_id,
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )?;
        Self::note_handshake_init(entry, &init_pkt);
        Ok(init_pkt)
    }

    /// Start a handshake so that we can send to a peer whose own handshake we answered. The
    /// session we accepted stays able to receive.
    fn reinitiate_peer_handshake(
        &self,
        peer_did: &str,
        peer_id: PeerId,
    ) -> Result<Vec<u8>, ProofNetError> {
        let mut book = self.peers_by_did.lock();
        let entry = book
            .get_mut(peer_did)
            .filter(|e| e.peer_id == peer_id)
            .ok_or(ProofNetError::PeerNotFound(peer_id.0))?;
        let init_pkt = self
            .session_manager
            .reinitiate_v2_handshake(peer_id, WIRE_VERSIONS_V1_V2)?;
        Self::note_handshake_init(entry, &init_pkt);
        Ok(init_pkt)
    }

    fn note_handshake_init(entry: &mut PeerBookEntry, init_pkt: &[u8]) {
        entry.awaiting_confirm = true;
        entry.last_handshake_init_at = Some(Instant::now());
        entry.repeatable_init = Some(init_pkt.to_vec());
    }

    async fn run_session_tick(&self) {
        let actions = self.session_manager.tick();
        for (peer_id, action) in actions {
            match action {
                SessionAction::ForceRekey => {
                    if let Ok(rekey_pkt) = self
                        .session_manager
                        .initiate_v2_rekey(peer_id, WIRE_VERSIONS_V1_V2)
                    {
                        if let Some(addr) = self.peer_addr_for_id(peer_id) {
                            let _ = self.udp.send_to(&rekey_pkt, addr).await;
                        } else if let (Some(relay), Some(peer_did)) =
                            (self.current_relay_client(), self.peer_did_for_id(peer_id))
                        {
                            let recv_idx = self
                                .session_manager
                                .receiver_index_for_peer(peer_id)
                                .map(|r| r.0);
                            let _ = relay
                                .send_session_setup(
                                    &self.identity,
                                    &peer_did,
                                    recv_idx,
                                    None,
                                    &rekey_pkt,
                                )
                                .await;
                        }
                        let _ = self.persist_peers();
                    }
                }
                SessionAction::RekeyDeadlineExpired { retries_remaining }
                    if retries_remaining > 0 =>
                {
                    if let Ok(retry_pkt) = self.session_manager.retry_v2_rekey(peer_id) {
                        if let Some(addr) = self.peer_addr_for_id(peer_id) {
                            let _ = self.udp.send_to(&retry_pkt, addr).await;
                        } else if let (Some(relay), Some(peer_did)) =
                            (self.current_relay_client(), self.peer_did_for_id(peer_id))
                        {
                            let recv_idx = self
                                .session_manager
                                .receiver_index_for_peer(peer_id)
                                .map(|r| r.0);
                            let _ = relay
                                .send_session_setup(
                                    &self.identity,
                                    &peer_did,
                                    recv_idx,
                                    None,
                                    &retry_pkt,
                                )
                                .await;
                        }
                    }
                }
                SessionAction::UpgradeDeadlineExpired | SessionAction::SessionExpired => {
                    // A handshake accepted since `tick()` may have replaced the
                    // expired session; that one must stay.
                    if let Ok(true) = self.session_manager.remove_peer_if_expired(peer_id) {
                        if let Some(peer_did) = self.peer_did_for_id(peer_id) {
                            self.pending_fragment_envelopes.lock().clear_peer(&peer_did);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn peer_addr_for_id(&self, peer_id: PeerId) -> Option<SocketAddr> {
        let did = self.did_by_peer_id.lock().get(&peer_id.0).cloned()?;
        self.peers_by_did.lock().get(&did).and_then(|e| e.addr)
    }

    async fn handle_udp_packet(&self, raw: &[u8], src: SocketAddr) {
        if raw.is_empty() {
            return;
        }
        match PacketType::try_from(raw[0]) {
            Ok(PacketType::HandshakeInitPQ) => {
                match self.v2_peer_dir.dispatch_inbound_init(
                    &self.session_manager,
                    &self.cookies,
                    raw,
                    src,
                    OversightMode::Autonomous,
                ) {
                    Ok(resp_bytes) => {
                        let _ = self.udp.send_to(&resp_bytes, src).await;
                        let _ = self.persist_peers();
                        self.handshake_notify.notify_waiters();
                    }
                    Err(ProofNetError::CookieChallengeRequired) => {
                        let cookie = self.cookies.generate_cookie(src);
                        let challenge = CookieChallengePacket { nonce: 0, cookie };
                        let mut out = BytesMut::new();
                        if challenge.encode_into(&mut out).is_ok() {
                            let _ = self.udp.send_to(&out, src).await;
                        }
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, %src, "rejected inbound 0x07 HandshakeInitPQ");
                    }
                }
            }
            Ok(PacketType::HandshakeRespPQ) => {
                // The receiver index identifies the peer, not the source address:
                // a peer may have roamed, or share its address with another.
                match self
                    .session_manager
                    .complete_v2_handshake_resp_confirming(raw, None)
                {
                    Ok((peer_id, confirmation)) => {
                        let Some(did) = self.authorize_session_peer(peer_id, src) else {
                            return;
                        };
                        if let Some(packet) = confirmation {
                            let _ = self.udp.send_to(packet.as_bytes(), src).await;
                        }
                        self.session_manager.pin_peer_v2(Some(&did), None);
                        if let Some(entry) = self
                            .peers_by_did
                            .lock()
                            .get_mut(&did)
                            .filter(|e| e.peer_id == peer_id)
                        {
                            entry.wire_version = WIRE_VERSION_2;
                            entry.awaiting_confirm = false;
                            entry.last_handshake_init_at = None;
                        }
                        let _ = self.persist_peers();
                        self.handshake_notify.notify_waiters();
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, %src, "rejected inbound 0x08 HandshakeRespPQ");
                    }
                }
            }
            Ok(PacketType::Data) | Ok(PacketType::ApplicationMessage) => {
                match self.session_manager.process_inbound_assembled(raw) {
                    Ok(InboundOutcome::Complete(peer_id, payload, _action)) => {
                        let Some(from_did) = self.authorize_session_peer(peer_id, src) else {
                            return;
                        };
                        let wire_version = self
                            .session_manager
                            .session_wire_version(peer_id)
                            .unwrap_or(WIRE_VERSION_2);
                        let msg = DaemonInboxMessage {
                            from_did: from_did.clone(),
                            payload,
                            received_at: Utc::now().to_rfc3339(),
                            wire_version,
                            sealed: false,
                            owner_auth_json: None,
                        };
                        let mut q = self.inbound_queue.lock();
                        while q.len() >= MAX_INBOUND_QUEUE {
                            q.pop_front();
                        }
                        q.push_back(msg);
                        drop(q);
                        self.note_wire_arrival(&from_did);
                    }
                    Ok(InboundOutcome::FragmentBuffered(peer_id)) => {
                        let did = self.authorize_session_peer(peer_id, src);
                        if let Some(did) = did.filter(|_| is_session_confirmation(raw)) {
                            self.note_session_confirmed(&did);
                        }
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, %src, "dropped inbound encrypted packet");
                    }
                }
            }
            _ => {
                tracing::debug!(
                    first_byte = raw[0],
                    %src,
                    "ignoring unsupported UDP packet type"
                );
            }
        }
    }

    async fn handle_unix_connection(
        self: Arc<Self>,
        channel: SocketChannel,
        mut stream: UnixStream,
    ) {
        let creds = match extract_peer_credentials(&stream) {
            Ok(c) => c,
            Err(e) => {
                let _ = self.audit.record(
                    -1,
                    u32::MAX,
                    "connect_socket",
                    "denied_no_peercred",
                    Some(&e.to_string()),
                );
                return;
            }
        };

        let raw_req = match read_cbor_frame(&mut stream).await {
            Ok(bytes) => bytes,
            Err(e) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "malformed_frame",
                    "denied",
                    Some(&e.to_string()),
                );
                let resp = AgentResponse::Error {
                    code: "bad_frame".to_string(),
                    message: format!("invalid socket frame: {e}"),
                };
                let _ = send_response(&mut stream, &resp).await;
                return;
            }
        };

        let authorized = match channel {
            SocketChannel::Agent => {
                self.policy
                    .authorize_peer(self.daemon_uid, creds.uid, creds.gid)
            }
            SocketChannel::Operator => self.policy.authorize_operator(self.daemon_uid, creds.uid),
        };
        if !authorized {
            let decision = match channel {
                SocketChannel::Agent => "denied_unauthorized_peer",
                SocketChannel::Operator => "denied_unauthorized_operator",
            };
            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                "socket_auth",
                decision,
                Some(&format!(
                    "channel={channel:?} uid={} gid={} not authorized",
                    creds.uid, creds.gid
                )),
            );
            let resp = AgentResponse::Error {
                code: "unauthorized".to_string(),
                message: format!(
                    "peer uid={} gid={} is not authorized on {:?} socket",
                    creds.uid, creds.gid, channel
                ),
            };
            let _ = send_response(&mut stream, &resp).await;
            return;
        }

        let op: AgentOp = match ciborium::from_reader(raw_req.as_slice()) {
            Ok(op) => op,
            Err(e) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "invalid_op",
                    "denied",
                    Some(&e.to_string()),
                );
                let resp = AgentResponse::Error {
                    code: "invalid_op".to_string(),
                    message: format!("unknown or malformed AgentOp: {e}"),
                };
                let _ = send_response(&mut stream, &resp).await;
                return;
            }
        };

        let resp = self.handle_op_on_channel(channel, creds, op).await;
        let _ = send_response(&mut stream, &resp).await;
    }

    /// Execute one typed [`AgentOp`] on `SocketChannel::Agent` (backwards-compatible helper).
    pub async fn handle_op_with_creds(&self, creds: PeerCredentials, op: AgentOp) -> AgentResponse {
        self.handle_op_on_channel(SocketChannel::Agent, creds, op)
            .await
    }

    /// Execute one typed [`AgentOp`] on `channel` (`Agent` vs `Operator`), enforcing
    /// channel privilege separation, peer auth, policy checks, approval parking, and audit logs.
    pub async fn handle_op_on_channel(
        &self,
        channel: SocketChannel,
        creds: PeerCredentials,
        op: AgentOp,
    ) -> AgentResponse {
        let op_name = op.op_name();

        let authorized = match channel {
            SocketChannel::Agent => {
                self.policy
                    .authorize_peer(self.daemon_uid, creds.uid, creds.gid)
            }
            SocketChannel::Operator => self.policy.authorize_operator(self.daemon_uid, creds.uid),
        };
        if !authorized {
            let decision = match channel {
                SocketChannel::Agent => "denied_unauthorized_peer",
                SocketChannel::Operator => "denied_unauthorized_operator",
            };
            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                op_name,
                decision,
                Some(&format!("uid={} gid={} rejected", creds.uid, creds.gid)),
            );
            return AgentResponse::Error {
                code: "unauthorized".to_string(),
                message: format!("unauthorized peer uid={}", creds.uid),
            };
        }

        // P0 #1 & P1 #2: Operator-only ops are NEVER served on `agent.sock`!
        if channel == SocketChannel::Agent && op.requires_operator_channel() {
            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                op_name,
                "denied_operator_channel_required",
                Some("operator-only op rejected on agent.sock"),
            );
            return AgentResponse::Error {
                code: "operator_channel_required".to_string(),
                message: format!(
                    "operation '{op_name}' is restricted to the operator socket (operator.sock)"
                ),
            };
        }

        match op {
            AgentOp::Status => {
                let id = self.identity.read().await;
                let pins = self.session_manager.export_version_pins();
                // P0 #1: NEVER expose pending approval IDs on `agent.sock`, and do not
                // expose actionable approvals in headless same-UID mode!
                let pending_approvals = match channel {
                    SocketChannel::Agent => Vec::new(),
                    SocketChannel::Operator if self.operator_channel_can_act() => {
                        self.approvals.list_pending()
                    }
                    SocketChannel::Operator => Vec::new(),
                };
                let session_id = self.session_id_for_uid(creds.uid);
                let resp = AgentResponse::Status {
                    did: id.did().to_string(),
                    kid: id.key_id().to_base58(),
                    legacy_did: id.legacy_did(),
                    mldsa65_pub_b64: BASE64_STANDARD.encode(id.mldsa65_public_key().as_bytes()),
                    x25519_pub_b64: BASE64_STANDARD.encode(id.x25519_public_bytes()),
                    mlkem768_pub_b64: BASE64_STANDARD.encode(id.mlkem768_public_bytes()),
                    legacy_ed25519_pub_b64: id
                        .legacy_ed25519_public_bytes()
                        .map(|b| BASE64_STANDARD.encode(b)),
                    custody_level: id.custody_level(),
                    wire_versions: AgentCard::DEFAULT_WIRE_VERSIONS.to_vec(),
                    require_pq: self.session_manager.require_pq(),
                    listen_addr: self.listen_addr.to_string(),
                    peer_count: self.peers_by_did.lock().len(),
                    pinned_v2_peers: count_pinned_v2_peers(&pins),
                    pending_approvals,
                    protocol_version: crate::agent::ops::SOCKET_PROTOCOL_VERSION,
                    session_id,
                    allowed_mailboxes: self.policy.allowed_mailboxes.clone(),
                    multimail_service_did: self.policy.multimail_service_did.clone(),
                    relay_url: self.current_relay_url(),
                    trusted_owner_roots: self.policy.trusted_owner_roots.clone(),
                    has_owner_delegation: has_local_owner_delegation(self.state_dir()),
                };
                let _ = self
                    .audit
                    .record(creds.pid, creds.uid, op_name, "allowed", None);
                resp
            }

            AgentOp::ConnectRelay { relay_url } => self.op_connect_relay(creds, relay_url).await,

            AgentOp::Connect {
                peer_did,
                peer_x25519_pub_b64,
                peer_wire_versions,
                peer_addr,
                peer_mlkem768_pub_b64,
                peer_mldsa65_pub_b64,
            } => {
                self.op_connect(
                    creds,
                    peer_did,
                    peer_x25519_pub_b64,
                    peer_wire_versions,
                    peer_addr,
                    peer_mlkem768_pub_b64,
                    peer_mldsa65_pub_b64,
                )
                .await
            }

            AgentOp::Send {
                peer_did,
                payload,
                sealed,
            } => self.op_send(creds, peer_did, payload, sealed).await,

            AgentOp::Recv { max_messages } => self.op_recv(creds, None, max_messages).await,

            AgentOp::RecvFrom {
                from_did,
                max_messages,
            } => self.op_recv(creds, Some(&from_did), max_messages).await,

            AgentOp::EnsurePeer {
                peer_did,
                peer_x25519_pub_b64,
                peer_mlkem768_pub_b64,
                peer_mldsa65_pub_b64,
            } => {
                self.op_ensure_peer(
                    creds,
                    peer_did,
                    peer_x25519_pub_b64,
                    peer_mlkem768_pub_b64,
                    peer_mldsa65_pub_b64,
                )
                .await
            }

            AgentOp::WaitInbox {
                from_did,
                after_seq,
                timeout_ms,
            } => {
                self.op_wait_inbox(
                    creds,
                    from_did,
                    after_seq,
                    Duration::from_millis(timeout_ms),
                )
                .await
            }

            AgentOp::SignHttpRequest {
                method,
                target_uri,
                body,
                ttl_secs,
                signature_agent_url,
            } => {
                match self.policy.evaluate_http_sign(&target_uri) {
                    PolicyDecision::Allowed => {}
                    PolicyDecision::Denied(reason)
                    | PolicyDecision::PendingApproval { reason, .. } => {
                        let code = if reason.starts_with("host_not_allowed") {
                            "host_not_allowed"
                        } else {
                            "policy_denied"
                        };
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            op_name,
                            "denied_policy",
                            Some(&reason),
                        );
                        return AgentResponse::Error {
                            code: code.to_string(),
                            message: reason,
                        };
                    }
                }

                let created = Utc::now().timestamp().max(0) as u64;
                let ttl = ttl_secs
                    .unwrap_or(DEFAULT_HTTP_SIG_TTL_SECS)
                    .clamp(1, HTTPSIG_MAX_REQUEST_TTL_SECS);
                let nonce = uuid::Uuid::new_v4().simple().to_string();
                let session_id = self.session_id_for_uid(creds.uid);
                let id = self.identity.read().await;
                let did = id.did().to_string();
                let extra_headers = [
                    (HEADER_LAYR0_DID, did.as_str()),
                    (HEADER_LAYR0_SESSION, session_id.as_str()),
                ];
                match id.sign_http_request_with_extra_headers(
                    &method,
                    &target_uri,
                    &body,
                    created,
                    ttl,
                    &nonce,
                    signature_agent_url.as_deref(),
                    &extra_headers,
                ) {
                    Ok(headers) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            op_name,
                            "allowed",
                            Some(&format!("{method} {target_uri} session={session_id}")),
                        );
                        AgentResponse::SignedHttpRequest {
                            did,
                            session_id,
                            content_digest: headers.content_digest,
                            date: headers.date,
                            signature_input: headers.signature_input,
                            signature: headers.signature,
                            signature_agent: headers.signature_agent,
                        }
                    }
                    Err(e) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            op_name,
                            "error",
                            Some(&e.to_string()),
                        );
                        AgentResponse::Error {
                            code: "sign_failed".to_string(),
                            message: e.to_string(),
                        }
                    }
                }
            }

            AgentOp::IssueDelegation {
                aud,
                sub,
                cmd,
                pol,
                ttl_secs,
                prf,
                meta,
                dual_sign,
            } => {
                self.op_issue_delegation(creds, aud, sub, cmd, pol, ttl_secs, prf, meta, dual_sign)
                    .await
            }

            AgentOp::IssueEmailDelegation {
                mailbox,
                ttl_secs,
                service_did,
            } => {
                self.op_issue_email_delegation(creds, mailbox, ttl_secs, service_did)
                    .await
            }

            AgentOp::SignCard {
                name,
                description,
                capabilities,
                oversight_mode,
                supported_message_types,
                groups,
                wake_mode,
            } => {
                let id = self.identity.read().await;
                let fp = if let Some(ed_pub) = id.legacy_ed25519_public_bytes() {
                    ed25519_dalek::VerifyingKey::from_bytes(&ed_pub)
                        .map(|vk| Fingerprint::from_verifying_key(&vk).to_string())
                        .unwrap_or_else(|_| format!("pn:{}", &id.key_id().to_base58()[..9]))
                } else {
                    let k = id.key_id().to_base58();
                    format!("pn:{}", &k[..k.len().min(9)])
                };
                let mut card = AgentCard {
                    version: "2.0".to_string(),
                    identity: id.did().to_string(),
                    fingerprint: fp,
                    name,
                    description,
                    capabilities,
                    oversight_mode: oversight_mode.unwrap_or_else(|| "autonomous".to_string()),
                    supported_message_types: if supported_message_types.is_empty() {
                        vec!["invoke".to_string(), "message".to_string()]
                    } else {
                        supported_message_types
                    },
                    groups,
                    wire_versions: AgentCard::DEFAULT_WIRE_VERSIONS.to_vec(),
                    wake_mode,
                    signature: None,
                    signatures: Vec::new(),
                };
                match id.sign_card(&mut card) {
                    Ok(()) => match serde_json::to_string(&card) {
                        Ok(card_json) => {
                            let _ = self
                                .audit
                                .record(creds.pid, creds.uid, op_name, "allowed", None);
                            AgentResponse::CardSigned { card_json }
                        }
                        Err(e) => AgentResponse::Error {
                            code: "serialize_error".to_string(),
                            message: e.to_string(),
                        },
                    },
                    Err(e) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            op_name,
                            "error",
                            Some(&e.to_string()),
                        );
                        AgentResponse::Error {
                            code: "sign_card_failed".to_string(),
                            message: e.to_string(),
                        }
                    }
                }
            }

            AgentOp::SetWebhook { url, secret } => {
                self.op_webhook(creds, op_name, WebhookRequest::Set { url, secret })
                    .await
            }
            AgentOp::ClearWebhook => self.op_webhook(creds, op_name, WebhookRequest::Clear).await,
            AgentOp::WebhookStatus => {
                self.op_webhook(creds, op_name, WebhookRequest::Status)
                    .await
            }

            AgentOp::WebvhUpdate {
                action,
                operator_secret,
            } => {
                // Only reachable on `SocketChannel::Operator` (enforced above).
                // Round-2 P0: Enforce daemon-side operator isolation (disjoint UID or out-of-band secret).
                if let Err(msg) = self.verify_operator_isolation(operator_secret.as_deref()) {
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        op_name,
                        "denied_operator_isolation_required",
                        Some(msg),
                    );
                    return AgentResponse::Error {
                        code: "operator_isolation_required".to_string(),
                        message: msg.to_string(),
                    };
                }
                let mut id = self.identity.write().await;
                let res = match action {
                    WebvhUpdateAction::RotateMldsa65 => id.rotate_mldsa65(
                        &self.lock,
                        self.accept_weak_custody,
                        &self.policy.allowed_uids,
                    ),
                    WebvhUpdateAction::BindLegacyAlias => {
                        id.bind_legacy_alias(&self.lock, self.accept_weak_custody)
                    }
                };
                match res {
                    Ok((version_id, did_jsonl)) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            op_name,
                            "allowed",
                            Some(&format!("version_id={version_id}")),
                        );
                        AgentResponse::WebvhUpdated {
                            did: id.did().to_string(),
                            version_id,
                            kid: id.key_id().to_base58(),
                            did_jsonl,
                        }
                    }
                    Err(e) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            op_name,
                            "error",
                            Some(&e.to_string()),
                        );
                        AgentResponse::Error {
                            code: "webvh_update_failed".to_string(),
                            message: e.to_string(),
                        }
                    }
                }
            }

            AgentOp::Approve {
                approval_id,
                allow,
                operator_secret,
            } => {
                // Only reachable on `SocketChannel::Operator` with `authorize_operator` (enforced above).
                // Round-2 P0: Enforce daemon-side operator isolation (disjoint UID or out-of-band secret).
                if let Err(msg) = self.verify_operator_isolation(operator_secret.as_deref()) {
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        op_name,
                        "denied_operator_isolation_required",
                        Some(msg),
                    );
                    return AgentResponse::Error {
                        code: "operator_isolation_required".to_string(),
                        message: msg.to_string(),
                    };
                }
                let id = ApprovalId(approval_id.clone());
                match self.approvals.resolve(&id, allow) {
                    Ok(()) => {
                        let decision = if allow {
                            "approved"
                        } else {
                            "denied_by_operator"
                        };
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            op_name,
                            decision,
                            Some(&approval_id),
                        );
                        AgentResponse::Approved { approval_id, allow }
                    }
                    Err(e) => {
                        let _ = self
                            .audit
                            .record(creds.pid, creds.uid, op_name, "error", Some(&e));
                        AgentResponse::Error {
                            code: "approval_not_found".to_string(),
                            message: e,
                        }
                    }
                }
            }

            AgentOp::SendAuthorized {
                peer_did,
                payload,
                sealed,
                owner_delegation_json,
                owner_approval_json,
                attach_owner_delegation,
                action_kind,
                action_payload_json,
                action_resource,
                action_amount_minor,
                action_currency,
            } => {
                self.op_send_authorized(
                    creds,
                    peer_did,
                    payload,
                    sealed,
                    owner_delegation_json,
                    owner_approval_json,
                    attach_owner_delegation,
                    action_kind,
                    action_payload_json,
                    action_resource,
                    action_amount_minor,
                    action_currency,
                )
                .await
            }

            AgentOp::GetOwnerDelegation => self.op_get_owner_delegation(creds),

            AgentOp::VerifyDelegationV1 {
                leaf_json,
                parents_json,
                did_logs,
                expected_subject,
                expected_owner_did,
                clock_skew_secs,
            } => {
                self.op_verify_delegation_v1(
                    creds,
                    leaf_json,
                    parents_json,
                    did_logs,
                    expected_subject,
                    expected_owner_did,
                    clock_skew_secs,
                )
                .await
            }

            AgentOp::VerifyApprovalV1 {
                approval_json,
                leaf_json,
                parents_json,
                did_logs,
                action_kind,
                action_digest,
                action_payload_json,
                expected_agent_did,
                expected_owner_did,
                action_resource,
                action_amount_minor,
                action_currency,
                clock_skew_secs,
            } => {
                self.op_verify_approval_v1(
                    creds,
                    approval_json,
                    leaf_json,
                    parents_json,
                    did_logs,
                    action_kind,
                    action_digest,
                    action_payload_json,
                    expected_agent_did,
                    expected_owner_did,
                    action_resource,
                    action_amount_minor,
                    action_currency,
                    clock_skew_secs,
                )
                .await
            }
        }
    }

    async fn op_connect_relay(&self, creds: PeerCredentials, relay_url: String) -> AgentResponse {
        match self
            .policy
            .evaluate_relay_url(&relay_url, self.operator_relay_url.as_deref())
        {
            PolicyDecision::Allowed => {}
            PolicyDecision::Denied(reason) | PolicyDecision::PendingApproval { reason, .. } => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "connect_relay",
                    "denied_policy",
                    Some(&reason),
                );
                return AgentResponse::Error {
                    code: "policy_denied".to_string(),
                    message: reason,
                };
            }
        }

        match DaemonRelayClient::connect(&relay_url, self.allow_insecure_local_relay).await {
            Ok((client, status)) => {
                let normalized = client.base_url().to_string();
                *self.relay_client.write() = Some(client);
                self.relay_poll_notify.notify_one();
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "connect_relay",
                    "allowed",
                    Some(&format!("relay_url={normalized} status={status}")),
                );
                AgentResponse::RelayConnected {
                    relay_url: normalized,
                    status,
                }
            }
            Err(e) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "connect_relay",
                    "denied_relay_connect",
                    Some(&e.to_string()),
                );
                AgentResponse::Error {
                    code: e.daemon_error_code().to_string(),
                    message: e.to_string(),
                }
            }
        }
    }

    /// Send one webhook request to the connected relay, signed inside custody.
    async fn op_webhook(
        &self,
        creds: PeerCredentials,
        op_name: &str,
        request: WebhookRequest,
    ) -> AgentResponse {
        let fail = |code: &str, message: String| {
            let _ = self
                .audit
                .record(creds.pid, creds.uid, op_name, "error", Some(&message));
            AgentResponse::Error {
                code: code.to_string(),
                message,
            }
        };
        let Some(relay) = self.current_relay_client() else {
            return fail("relay_not_connected", "no relay is connected".to_string());
        };
        match relay.webhook(&self.identity, &request).await {
            Ok(state) => {
                let detail = format!("relay={} {}", relay.base_url(), request.audit_detail());
                let _ = self
                    .audit
                    .record(creds.pid, creds.uid, op_name, "allowed", Some(&detail));
                AgentResponse::Webhook {
                    relay_url: relay.base_url().to_string(),
                    registered: state.registered,
                    url: state.url,
                    consecutive_failures: state.consecutive_failures,
                    disabled_until: state.disabled_until,
                }
            }
            Err(e) => fail(e.daemon_error_code(), e.to_string()),
        }
    }

    /// Drain queued messages, all of them or only those sent by `from_did`.
    async fn op_recv(
        &self,
        creds: PeerCredentials,
        from_did: Option<&str>,
        max_messages: Option<usize>,
    ) -> AgentResponse {
        let op_name = if from_did.is_some() {
            "recv_from"
        } else {
            "recv"
        };
        let wanted = |m: &DaemonInboxMessage| from_did.is_none_or(|did| did == m.from_did);
        let limit = max_messages.unwrap_or(100).min(1000);
        if self.current_relay_client().is_some() {
            let polled = self.poll_relay_inbox(true, Some(limit), from_did).await;
            self.invalidate_sealed_peek();
            if let Err(e) = polled {
                if !self.inbound_queue.lock().iter().any(wanted) {
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        op_name,
                        "error",
                        Some(&e.to_string()),
                    );
                    return AgentResponse::Error {
                        code: "relay_recv_failed".to_string(),
                        message: e.to_string(),
                    };
                }
                tracing::warn!(error = %e, "relay poll failed; draining already-buffered messages");
            }
        }

        let raw_messages = {
            let mut q = self.inbound_queue.lock();
            let mut drained = Vec::new();
            let mut kept = VecDeque::with_capacity(q.len());
            for m in q.drain(..) {
                if drained.len() < limit && wanted(&m) {
                    drained.push(m);
                } else {
                    kept.push_back(m);
                }
            }
            *q = kept;
            drained
        };

        let mut messages = Vec::with_capacity(raw_messages.len());
        for msg in raw_messages {
            messages.push(self.verify_inbound_owner_auth(msg).await);
        }

        let _ = self.audit.record(
            creds.pid,
            creds.uid,
            op_name,
            "allowed",
            Some(&format!("count={}", messages.len())),
        );
        AgentResponse::Received { messages }
    }

    #[allow(clippy::too_many_arguments)]
    async fn op_connect(
        &self,
        creds: PeerCredentials,
        peer_did: String,
        peer_x25519_pub_b64: String,
        peer_wire_versions: Vec<u16>,
        peer_addr: Option<String>,
        peer_mlkem768_pub_b64: Option<String>,
        peer_mldsa65_pub_b64: Option<String>,
    ) -> AgentResponse {
        match self.policy.evaluate_peer(&peer_did) {
            PolicyDecision::Allowed => {}
            PolicyDecision::Denied(reason) | PolicyDecision::PendingApproval { reason, .. } => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "connect",
                    "denied_policy",
                    Some(&reason),
                );
                return AgentResponse::Error {
                    code: "policy_denied".to_string(),
                    message: reason,
                };
            }
        }

        let versions = if peer_wire_versions.is_empty() {
            AgentCard::DEFAULT_WIRE_VERSIONS.to_vec()
        } else {
            peer_wire_versions
        };
        let selected = match select_wire_version(&versions, self.session_manager.require_pq()) {
            Ok(v) => v,
            Err(e) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "connect",
                    "denied_wire_policy",
                    Some(&e.to_string()),
                );
                return AgentResponse::Error {
                    code: "wire_version_rejected".to_string(),
                    message: e.to_string(),
                };
            }
        };

        let pk_bytes = match BASE64_STANDARD.decode(peer_x25519_pub_b64.trim()) {
            Ok(b) if b.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                arr
            }
            _ => {
                return AgentResponse::Error {
                    code: "invalid_pubkey".to_string(),
                    message: "peer_x25519_pub_b64 must decode to 32 bytes".to_string(),
                };
            }
        };
        let peer_pub = x25519_dalek::PublicKey::from(pk_bytes);
        let peer_mlkem768_pub = match peer_mlkem768_pub_b64 {
            Some(ref b64) => match BASE64_STANDARD
                .decode(b64.trim())
                .ok()
                .and_then(|raw| validate_encapsulation_key(&raw).ok())
            {
                Some(ek) => Some(ek),
                None => {
                    return AgentResponse::Error {
                        code: "invalid_pubkey".to_string(),
                        message: "peer_mlkem768_pub_b64 must decode to a valid 1,184-byte ML-KEM-768 encapsulation key".to_string(),
                    };
                }
            },
            None => None,
        };
        let peer_mldsa65_pub = match peer_mldsa65_pub_b64 {
            Some(ref b64) => match BASE64_STANDARD
                .decode(b64.trim())
                .ok()
                .and_then(|raw| MlDsa65PublicKey::from_bytes(&raw).ok())
            {
                Some(pk) => Some(pk),
                None => {
                    return AgentResponse::Error {
                        code: "invalid_pubkey".to_string(),
                        message:
                            "peer_mldsa65_pub_b64 must decode to a 1,952-byte ML-DSA-65 public key"
                                .to_string(),
                    };
                }
            },
            None => None,
        };
        let parsed_addr = match peer_addr {
            Some(ref s) => match s.parse::<SocketAddr>() {
                Ok(a) => Some(a),
                Err(e) => {
                    return AgentResponse::Error {
                        code: "invalid_addr".to_string(),
                        message: format!("invalid peer_addr '{s}': {e}"),
                    };
                }
            },
            None => None,
        };

        let our_secret = x25519_dalek::StaticSecret::from(*self.x25519_secret_bytes);
        let hint_key = kdf::compute_static_shared(&our_secret, &peer_pub)
            .ok()
            .map(|shared| Zeroizing::new(mac::compute_hint_key(&shared)));

        // Replace any previous registration in one critical section so concurrent
        // `Connect`s for the same DID cannot leave a second live peer id behind.
        let replaced = {
            let mut book = self.peers_by_did.lock();
            let (old_id, prev_mlkem768, prev_mldsa65) = match book.get(&peer_did) {
                Some(prev) if prev.x25519_pub == peer_pub => (
                    Some(prev.peer_id),
                    prev.mlkem768_pub,
                    prev.mldsa65_pub.clone(),
                ),
                Some(prev) => (Some(prev.peer_id), None, None),
                None => (None, None, None),
            };
            match old_id.map_or(Ok(()), |id| self.retire_peer(id)) {
                Ok(()) => {
                    let peer_id = PeerId(self.next_peer_id.fetch_add(1, Ordering::Relaxed));
                    book.insert(
                        peer_did.clone(),
                        PeerBookEntry {
                            peer_id,
                            did: peer_did.clone(),
                            x25519_pub: peer_pub,
                            mlkem768_pub: peer_mlkem768_pub.or(prev_mlkem768),
                            mldsa65_pub: peer_mldsa65_pub.or(prev_mldsa65),
                            addr: parsed_addr,
                            wire_version: selected,
                            awaiting_confirm: false,
                            last_handshake_init_at: None,
                            repeatable_init: None,
                            answered_init: None,
                        },
                    );
                    // Map the DID before admitting handshakes: a session must
                    // never exist without one.
                    self.did_by_peer_id
                        .lock()
                        .insert(peer_id.0, peer_did.clone());
                    if let Some(hint_key) = hint_key {
                        self.v2_peer_dir.register_peer(
                            peer_id,
                            peer_pub,
                            Some(peer_did.clone()),
                            parsed_addr.unwrap_or(self.listen_addr),
                            hint_key,
                        );
                    }
                    Ok((peer_id, old_id.is_some()))
                }
                Err(e) => Err(e),
            }
        };
        let peer_id = match replaced {
            Ok((peer_id, had_previous)) => {
                if had_previous {
                    self.pending_fragment_envelopes.lock().clear_peer(&peer_did);
                }
                peer_id
            }
            Err(e) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "connect",
                    "error",
                    Some(&e.to_string()),
                );
                return AgentResponse::Error {
                    code: "session_retire_failed".to_string(),
                    message: format!("could not retire the previous session: {e}"),
                };
            }
        };
        let _ = self.persist_peers();

        let mut session_ready = false;
        if selected >= WIRE_VERSION_2 {
            if let Some(addr) = parsed_addr {
                match self.initiate_peer_handshake(&peer_did, &peer_pub, peer_id) {
                    Ok(init_pkt) => {
                        let _ = self.udp.send_to(&init_pkt, addr).await;
                    }
                    // The peer's own 0x07 arrived after registration and already
                    // opened a session under this id: wait for that one instead.
                    Err(_) if self.session_manager.session_wire_version(peer_id).is_some() => {}
                    Err(e) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            "connect",
                            "error",
                            Some(&e.to_string()),
                        );
                        return AgentResponse::Error {
                            code: "handshake_init_failed".to_string(),
                            message: e.to_string(),
                        };
                    }
                }
                let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                while tokio::time::Instant::now() < deadline {
                    if self.session_manager.is_session_upgraded(peer_id) {
                        session_ready = true;
                        break;
                    }
                    let _ = tokio::time::timeout(
                        Duration::from_millis(100),
                        self.handshake_notify.notified(),
                    )
                    .await;
                }
                if session_ready {
                    if let Some(entry) = self.peers_by_did.lock().get_mut(&peer_did) {
                        entry.awaiting_confirm = false;
                        entry.last_handshake_init_at = None;
                    }
                }
                let _ = self.persist_peers();
            } else if let Some(relay) = self.current_relay_client() {
                // First drain any pending `session_setup` from this peer so we avoid
                // unnecessary simultaneous-open glare when the peer already initiated.
                let _ = self.poll_relay_inbox(false, None, None).await;
                // Held until our 0x07 is posted, so that it reaches the relay before any 0x08
                // we send. The peer confirms a crossed session only if it has seen our 0x07.
                let poll_guard = self.relay_poll_lock.lock().await;
                if self.session_manager.session_wire_version(peer_id).is_none() {
                    match self.initiate_peer_handshake(&peer_did, &peer_pub, peer_id) {
                        Ok(init_pkt) => {
                            let recv_idx = self
                                .session_manager
                                .receiver_index_for_peer(peer_id)
                                .map(|r| r.0);
                            if let Err(e) = relay
                                .send_session_setup(
                                    &self.identity,
                                    &peer_did,
                                    recv_idx,
                                    None,
                                    &init_pkt,
                                )
                                .await
                            {
                                let _ = self.session_manager.remove_peer(peer_id);
                                if let Some(entry) = self.peers_by_did.lock().get_mut(&peer_did) {
                                    entry.awaiting_confirm = false;
                                    entry.last_handshake_init_at = None;
                                }
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    "connect",
                                    "error",
                                    Some(&e.to_string()),
                                );
                                return AgentResponse::Error {
                                    code: "relay_send_failed".to_string(),
                                    message: format!("relay session_setup failed: {e}"),
                                };
                            }
                            drop(poll_guard);
                            self.relay_poll_notify.notify_one();
                            session_ready = self
                                .wait_for_relay_handshake(peer_id, Duration::from_secs(3))
                                .await;
                            if session_ready {
                                if let Some(entry) = self.peers_by_did.lock().get_mut(&peer_did) {
                                    entry.awaiting_confirm = false;
                                    entry.last_handshake_init_at = None;
                                }
                            }
                            let _ = self.persist_peers();
                        }
                        // The background poller answered the peer's own 0x07 since the
                        // check above. `Send` waits for that session to be confirmed.
                        Err(_) if self.session_manager.session_wire_version(peer_id).is_some() => {
                            self.relay_poll_notify.notify_one();
                            let _ = self.persist_peers();
                        }
                        Err(e) => {
                            let _ = self.audit.record(
                                creds.pid,
                                creds.uid,
                                "connect",
                                "error",
                                Some(&e.to_string()),
                            );
                            return AgentResponse::Error {
                                code: "handshake_init_failed".to_string(),
                                message: e.to_string(),
                            };
                        }
                    }
                } else {
                    self.relay_poll_notify.notify_one();
                    session_ready = self.session_manager.is_session_upgraded(peer_id);
                    if session_ready {
                        if let Some(entry) = self.peers_by_did.lock().get_mut(&peer_did) {
                            entry.awaiting_confirm = false;
                            entry.last_handshake_init_at = None;
                        }
                    }
                    let _ = self.persist_peers();
                }
            }
        }

        let _ = self.audit.record(
            creds.pid,
            creds.uid,
            "connect",
            "allowed",
            Some(&format!(
                "peer={peer_did} wire={selected} ready={session_ready}"
            )),
        );
        AgentResponse::Connected {
            peer_did,
            peer_id: peer_id.0,
            wire_version: selected,
            session_ready,
        }
    }

    /// Poll the relay until the session with `peer_id` can send, or until `timeout`.
    async fn wait_for_relay_handshake(&self, peer_id: PeerId, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            // The packet that confirms a session we accepted is a `message` envelope.
            let awaiting = self.awaits_confirmation(peer_id);
            let _ = self.poll_relay_inbox(awaiting, None, None).await;
            {
                // A `0x08` is handled under this lock, so once it is free our confirmation
                // has been posted and the peer can send too.
                let _poll_guard = self.relay_poll_lock.lock().await;
                if self.session_manager.is_session_upgraded(peer_id)
                    && !self.awaits_confirmation(peer_id)
                {
                    return true;
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let wait = remaining.min(Duration::from_millis(150));
            let _ = tokio::time::timeout(wait, self.handshake_notify.notified()).await;
        }
    }

    /// We answered a `0x07` from the peer and nothing has arrived under that session yet. It
    /// is either the only session, which may not send, or due to replace the current one.
    fn awaits_confirmation(&self, peer_id: PeerId) -> bool {
        self.session_manager.has_replacement_candidate(peer_id)
            || self.has_only_accepted_session(peer_id)
    }

    fn has_only_accepted_session(&self, peer_id: PeerId) -> bool {
        self.session_manager.peer_session_state(peer_id) == Some(SessionState::ResponderUnconfirmed)
    }

    async fn op_send(
        &self,
        creds: PeerCredentials,
        peer_did: String,
        payload: Vec<u8>,
        sealed: Option<bool>,
    ) -> AgentResponse {
        match self.policy.evaluate_peer(&peer_did) {
            PolicyDecision::Allowed => {}
            PolicyDecision::Denied(reason) | PolicyDecision::PendingApproval { reason, .. } => {
                let _ =
                    self.audit
                        .record(creds.pid, creds.uid, "send", "denied_policy", Some(&reason));
                return AgentResponse::Error {
                    code: "policy_denied".to_string(),
                    message: reason,
                };
            }
        }

        let (peer_id, peer_pub, peer_mlkem768_pub, addr, wire_version, awaiting_confirm) = {
            let map = self.peers_by_did.lock();
            match map.get(&peer_did) {
                Some(entry) => (
                    entry.peer_id,
                    entry.x25519_pub,
                    entry.mlkem768_pub,
                    entry.addr,
                    entry.wire_version,
                    entry.awaiting_confirm,
                ),
                None => {
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        "send",
                        "denied_unknown_peer",
                        Some(&peer_did),
                    );
                    return AgentResponse::Error {
                        code: "unknown_peer".to_string(),
                        message: format!("unknown peer '{peer_did}'; call Connect first"),
                    };
                }
            }
        };

        // Explicit `sealed-pq-v1` asynchronous offline mode over HTTP v2 relay.
        if sealed == Some(true) {
            let Some(relay) = self.current_relay_client() else {
                return AgentResponse::Error {
                    code: "no_endpoint".to_string(),
                    message: "sealed_pq_v1 send requires a connected HTTP v2 relay".to_string(),
                };
            };
            let Some(mlkem768_pk) = peer_mlkem768_pub else {
                return AgentResponse::Error {
                    code: "missing_peer_mlkem768_key".to_string(),
                    message: "peer has no pinned ML-KEM-768 public key; supply peer_mlkem768_pub_b64 on Connect".to_string(),
                };
            };
            return self
                .send_sealed_pq_v1_over_relay(
                    creds,
                    &relay,
                    peer_did,
                    peer_pub.to_bytes(),
                    mlkem768_pk,
                    &payload,
                    wire_version,
                )
                .await;
        }

        if let Some(addr) = addr {
            let packets = match self.session_manager.prepare_outbound_fragmented(
                peer_id,
                &payload,
                RELAY_FRAGMENT_BUDGET,
            ) {
                Ok(pkts) => pkts,
                Err(e) => {
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        "send",
                        "error",
                        Some(&e.to_string()),
                    );
                    return AgentResponse::Error {
                        code: "encrypt_failed".to_string(),
                        message: format!("session not ready or encryption failed: {e}"),
                    };
                }
            };

            for pkt in &packets {
                if let Err(e) = self.udp.send_to(pkt.as_bytes(), addr).await {
                    return AgentResponse::Error {
                        code: "udp_send_failed".to_string(),
                        message: format!("UDP send failed: {e}"),
                    };
                }
            }

            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                "send",
                "allowed",
                Some(&format!(
                    "peer={peer_did} transport=udp bytes={} pkts={}",
                    payload.len(),
                    packets.len()
                )),
            );
            return AgentResponse::Sent {
                peer_did,
                bytes_sent: payload.len(),
                packets_sent: packets.len(),
                wire_version,
                sealed: false,
            };
        }

        // Relay transport path (peer_addr == None).
        let Some(relay) = self.current_relay_client() else {
            return AgentResponse::Error {
                code: "no_endpoint".to_string(),
                message: format!(
                    "peer '{peer_did}' has no UDP endpoint configured and no relay is connected"
                ),
            };
        };

        // Ensure Wire v2 session is upgraded before encrypting outbound data (online peers
        // ALWAYS retain ephemeral Wire v2 forward secrecy as the primary transport).
        if !self.session_manager.is_session_upgraded(peer_id) || self.awaits_confirmation(peer_id) {
            let _ = self.poll_relay_inbox(false, None, None).await;
            if self.awaits_confirmation(peer_id) {
                // A peer that has seen a 0x07 from us confirms as soon as it reads our 0x08.
                // One that has not waits for its own first message, so only look for that.
                let peer_confirms = self
                    .peers_by_did
                    .lock()
                    .get(&peer_did)
                    .is_some_and(|e| e.repeatable_init.is_some())
                    || !self.has_only_accepted_session(peer_id);
                let timeout = if peer_confirms {
                    HANDSHAKE_REINIT_COOLDOWN
                } else {
                    Duration::ZERO
                };
                self.wait_for_relay_handshake(peer_id, timeout).await;
            }
            if !self.session_manager.is_session_upgraded(peer_id) {
                let (still_awaiting, last_init_at) = self
                    .peers_by_did
                    .lock()
                    .get(&peer_did)
                    .map(|e| (e.awaiting_confirm, e.last_handshake_init_at))
                    .unwrap_or((awaiting_confirm, None));
                // P2-2: Rate-limited re-initiation of `0x07 HandshakeInitPQ` when a peer is stuck
                // in `awaiting_confirm` (e.g. previous handshake expired while peer was offline),
                // so as soon as the peer comes back online the session upgrades back to forward-
                // secret Wire v2 instead of staying permanently downgraded to `sealed_pq_v1`.
                let should_reinitiate = !still_awaiting
                    || last_init_at.is_none_or(|t| t.elapsed() >= HANDSHAKE_REINIT_COOLDOWN);
                // Held until our 0x07 is posted, as in `op_connect`.
                let poll_guard = self.relay_poll_lock.lock().await;
                if should_reinitiate && !self.session_manager.is_session_upgraded(peer_id) {
                    let init = if self.has_only_accepted_session(peer_id) {
                        self.reinitiate_peer_handshake(&peer_did, peer_id)
                    } else {
                        let _ = self.session_manager.remove_peer(peer_id);
                        self.initiate_peer_handshake(&peer_did, &peer_pub, peer_id)
                    };
                    match init {
                        Ok(init_pkt) => {
                            let recv_idx = self
                                .session_manager
                                .receiver_index_for_peer(peer_id)
                                .map(|r| r.0);
                            if let Err(e) = relay
                                .send_session_setup(
                                    &self.identity,
                                    &peer_did,
                                    recv_idx,
                                    None,
                                    &init_pkt,
                                )
                                .await
                            {
                                let _ = self.session_manager.remove_peer(peer_id);
                                if let Some(entry) = self.peers_by_did.lock().get_mut(&peer_did) {
                                    entry.awaiting_confirm = false;
                                    entry.last_handshake_init_at = None;
                                }
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    "send",
                                    "error",
                                    Some(&e.to_string()),
                                );
                                return AgentResponse::Error {
                                    code: "relay_send_failed".to_string(),
                                    message: format!("relay session_setup failed: {e}"),
                                };
                            }
                            self.relay_poll_notify.notify_one();
                        }
                        Err(e) => {
                            let _ = self.audit.record(
                                creds.pid,
                                creds.uid,
                                "send",
                                "error",
                                Some(&e.to_string()),
                            );
                            return AgentResponse::Error {
                                code: "handshake_init_failed".to_string(),
                                message: e.to_string(),
                            };
                        }
                    }
                }
                drop(poll_guard);
                let wait_timeout = if should_reinitiate {
                    Duration::from_secs(3)
                } else {
                    Duration::from_millis(500)
                };
                if self.wait_for_relay_handshake(peer_id, wait_timeout).await {
                    if let Some(entry) = self.peers_by_did.lock().get_mut(&peer_did) {
                        entry.awaiting_confirm = false;
                        entry.last_handshake_init_at = None;
                    }
                }
                let _ = self.persist_peers();
            }
        }

        // Automatic offline fallback (P2-2): ONLY fall back to non-FS `sealed_pq_v1` when
        // caller did NOT explicitly require strict FS (`sealed == None`) AND policy allows
        // fallback (`policy.allow_sealed_fallback == true`) AND peer has a pinned ML-KEM-768 key.
        if !self.session_manager.is_session_upgraded(peer_id) {
            let fallback_allowed = sealed.is_none() && self.policy.allow_sealed_fallback;
            if fallback_allowed {
                if let Some(mlkem768_pk) = peer_mlkem768_pub {
                    return self
                        .send_sealed_pq_v1_over_relay(
                            creds,
                            &relay,
                            peer_did,
                            peer_pub.to_bytes(),
                            mlkem768_pk,
                            &payload,
                            wire_version,
                        )
                        .await;
                }
            } else {
                let reason = if sealed == Some(false) {
                    "forward-secret Wire v2 session not ready and sealed_pq_v1 fallback explicitly disabled"
                } else {
                    "forward-secret Wire v2 session not ready and policy.allow_sealed_fallback is false"
                };
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "send",
                    "denied_sealed_fallback",
                    Some(reason),
                );
                return AgentResponse::Error {
                    code: "encrypt_failed".to_string(),
                    message: reason.to_string(),
                };
            }
        }

        let packets = match self.session_manager.prepare_outbound_fragmented(
            peer_id,
            &payload,
            RELAY_FRAGMENT_BUDGET,
        ) {
            Ok(pkts) => pkts,
            Err(e) => {
                let _ =
                    self.audit
                        .record(creds.pid, creds.uid, "send", "error", Some(&e.to_string()));
                return AgentResponse::Error {
                    code: "encrypt_failed".to_string(),
                    message: format!("session not ready or encryption failed: {e}"),
                };
            }
        };

        for pkt in &packets {
            if let Err(e) = relay
                .send_encrypted_message(&self.identity, &peer_did, pkt)
                .await
            {
                let _ =
                    self.audit
                        .record(creds.pid, creds.uid, "send", "error", Some(&e.to_string()));
                return AgentResponse::Error {
                    code: "relay_send_failed".to_string(),
                    message: format!("relay send failed: {e}"),
                };
            }
        }

        let _ = self.audit.record(
            creds.pid,
            creds.uid,
            "send",
            "allowed",
            Some(&format!(
                "peer={peer_did} transport=relay bytes={} pkts={}",
                payload.len(),
                packets.len()
            )),
        );
        AgentResponse::Sent {
            peer_did,
            bytes_sent: payload.len(),
            packets_sent: packets.len(),
            wire_version,
            sealed: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_sealed_pq_v1_over_relay(
        &self,
        creds: PeerCredentials,
        relay: &DaemonRelayClient,
        peer_did: String,
        peer_x25519_pk: [u8; 32],
        peer_mlkem768_pk: [u8; ML_KEM_768_EK_LEN],
        payload: &[u8],
        wire_version: u16,
    ) -> AgentResponse {
        let now = Utc::now().timestamp().max(0) as u64;
        let recipient = SealedRecipient {
            did: &peer_did,
            x25519_pk: &peer_x25519_pk,
            mlkem768_pk: &peer_mlkem768_pk,
        };
        let envelope = {
            let id = self.identity.read().await;
            match id.seal_pq_v1_envelope(recipient, payload, now, DEFAULT_SEALED_TTL_SECS) {
                Ok(env) => env,
                Err(e) => {
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        "send",
                        "error",
                        Some("sealed_pq_v1 encryption failed"),
                    );
                    return AgentResponse::Error {
                        code: "encrypt_failed".to_string(),
                        message: format!("sealed_pq_v1 seal failed: {e}"),
                    };
                }
            }
        };

        if let Err(e) = relay
            .send_sealed_envelope(&self.identity, &peer_did, &envelope)
            .await
        {
            let _ = self
                .audit
                .record(creds.pid, creds.uid, "send", "error", Some(&e.to_string()));
            return AgentResponse::Error {
                code: "relay_send_failed".to_string(),
                message: format!("relay sealed_pq_v1 send failed: {e}"),
            };
        }

        let _ = self.audit.record(
            creds.pid,
            creds.uid,
            "send",
            "allowed",
            Some(&format!(
                "peer={peer_did} transport=relay_sealed_pq_v1 bytes={} pkts=1",
                payload.len()
            )),
        );
        AgentResponse::Sent {
            peer_did,
            bytes_sent: payload.len(),
            packets_sent: 1,
            wire_version,
            sealed: true,
        }
    }

    /// Poll the connected HTTP v2 relay inbox under `relay_poll_lock`.
    ///
    /// - Eliminates head-of-line handshake starvation (P1): always queries `?type=session_setup`
    ///   with `?after_id=` pagination (up to `MAX_RELAY_POLL_PAGES`), gracefully skipping any
    ///   `message` rows if a non-`layr0-relay` server ignores `type=`.
    /// - When `process_data_messages == true` (called from both the background relay poller and
    ///   `AgentOp::Recv`), eagerly decrypts `type: "message"` Wire v2 envelopes into
    ///   `inbound_queue` while receiver indices are active (respecting `MAX_INBOUND_QUEUE`
    ///   backpressure without ACKing when full), deferring ACKs for `FragmentBuffered` envelopes
    ///   until full reassembly succeeds and the complete plaintext is enqueued (P2-2).
    /// - Uses `POST /v2/messages/ack-batch` (up to 100 IDs per request) with automatic fallback
    ///   to bounded single ACKs (`MAX_ACKS_PER_POLL`) on HTTP 404/405 and graceful HTTP `429`
    ///   retry/deferral so junk floods never exhaust the recipient's read quota or drop
    ///   already-queued messages (P2 / P2-3).
    /// - `sealed_from` limits step 3b to one sender; other senders' sealed envelopes stay
    ///   un-ACKed on the relay.
    /// - Poisoned / malformed / forged / replayed envelopes are audited and ACKed so a
    ///   malicious sender can never crash the daemon, emit forged data to MCP, or permanently
    ///   wedge subsequent legitimate messages.
    async fn poll_relay_inbox(
        &self,
        process_wire_messages: bool,
        sealed_recv_limit: Option<usize>,
        sealed_from: Option<&str>,
    ) -> Result<usize, RelayClientError> {
        let _poll_guard = self.relay_poll_lock.lock().await;
        let Some(relay) = self.current_relay_client() else {
            return Ok(0);
        };

        let mut acks_used = 0usize;
        let mut did_fetches_used = 0usize;
        let mut rate_limited = false;
        let mut handled = 0usize;

        // 1. Prune expired partial fragment entries and drain deferred ACKs within budget.
        let expired_orphans = self.pending_fragment_envelopes.lock().prune_expired();
        if !expired_orphans.is_empty() {
            let mut deferred = self.deferred_acks.lock();
            for id in expired_orphans {
                deferred.push_back(id);
            }
        }
        self.drain_deferred_acks(&relay, &mut acks_used, &mut rate_limited)
            .await;

        // 2. Always poll `type=session_setup` pages first so Wire v2 handshakes & rekeys
        //    are NEVER starved behind 100+ unread or junk `message` / `sealed_pq_v1` envelopes.
        if !rate_limited {
            handled += self
                .poll_relay_pages(
                    &relay,
                    Some("session_setup"),
                    false,
                    0,
                    None,
                    &mut acks_used,
                    &mut did_fetches_used,
                    &mut rate_limited,
                )
                .await?;
        }

        // 3a. When `process_wire_messages` is enabled (background poller & `AgentOp::Recv`) and
        //     `inbound_queue` has spare capacity, eagerly paginate and decrypt ephemeral Wire v2
        //     `type=message` envelopes while receiver indices are active.
        if process_wire_messages
            && !rate_limited
            && acks_used < MAX_ACKS_PER_POLL
            && self.inbound_queue.lock().len() < MAX_INBOUND_QUEUE
        {
            handled += self
                .poll_relay_pages(
                    &relay,
                    Some("message"),
                    true,
                    0,
                    None,
                    &mut acks_used,
                    &mut did_fetches_used,
                    &mut rate_limited,
                )
                .await?;
        }

        // 3b. P1-3: ONLY poll/decrypt/record-replay/ACK `type=sealed_pq_v1` inside `AgentOp::Recv`
        //     (NEVER in background polls!), bounded by the caller's exact `Recv` limit minus any
        //     messages already queued in `inbound_queue`. Because `sealed_pq_v1` uses persisted
        //     custody keys, unconsumed envelopes remain safely durable on the relay across restarts!
        if let Some(recv_limit) = sealed_recv_limit {
            let (q_len, q_wanted) = {
                let q = self.inbound_queue.lock();
                let wanted = q
                    .iter()
                    .filter(|m| sealed_from.is_none_or(|did| did == m.from_did))
                    .count();
                (q.len(), wanted)
            };
            let sealed_budget = recv_limit
                .saturating_sub(q_wanted)
                .min(MAX_INBOUND_QUEUE.saturating_sub(q_len));
            if sealed_budget > 0 && !rate_limited && acks_used < MAX_ACKS_PER_POLL {
                handled += self
                    .poll_relay_pages(
                        &relay,
                        Some(SEALED_PQ_V1_RELAY_TYPE),
                        false,
                        sealed_budget,
                        sealed_from,
                        &mut acks_used,
                        &mut did_fetches_used,
                        &mut rate_limited,
                    )
                    .await?;
            }
        }

        Ok(handled)
    }

    async fn drain_deferred_acks(
        &self,
        relay: &DaemonRelayClient,
        acks_used: &mut usize,
        rate_limited: &mut bool,
    ) {
        while !*rate_limited && *acks_used < MAX_ACKS_PER_POLL {
            let chunk_limit = if relay.supports_batch_ack() {
                MAX_RELAY_ACK_BATCH
            } else {
                MAX_ACKS_PER_POLL.saturating_sub(*acks_used)
            };
            if chunk_limit == 0 {
                break;
            }
            let mut batch = Vec::new();
            {
                let mut deferred = self.deferred_acks.lock();
                while batch.len() < chunk_limit {
                    let Some(id) = deferred.pop_front() else {
                        break;
                    };
                    batch.push(id);
                }
            }
            if batch.is_empty() {
                break;
            }
            if !self
                .flush_acks(relay, &mut batch, acks_used, rate_limited)
                .await
            {
                break;
            }
        }
    }

    fn push_pending_ack(pending: &mut Vec<String>, msg_id: String) {
        if !pending.iter().any(|existing| existing == &msg_id) {
            pending.push(msg_id);
        }
    }

    /// Flush queued ACK IDs using `POST /v2/messages/ack-batch` (up to 100 IDs per request)
    /// when supported, automatically falling back to bounded single-envelope ACKs on HTTP
    /// 404/405 and deferring any rate-limited or transient failures into `deferred_acks`.
    /// Returns `true` if every ID in `pending` was acknowledged.
    async fn flush_acks(
        &self,
        relay: &DaemonRelayClient,
        pending: &mut Vec<String>,
        acks_used: &mut usize,
        rate_limited: &mut bool,
    ) -> bool {
        if pending.is_empty() {
            return true;
        }
        let ids = std::mem::take(pending);
        let mut idx = 0usize;

        while idx < ids.len()
            && relay.supports_batch_ack()
            && !*rate_limited
            && *acks_used < MAX_ACKS_PER_POLL
        {
            let end = (idx + MAX_RELAY_ACK_BATCH).min(ids.len());
            let chunk = &ids[idx..end];
            match self.ack_batch_with_429_retry(relay, chunk).await {
                BatchAckOutcome::Acked => {
                    *acks_used += 1;
                    idx = end;
                }
                BatchAckOutcome::Unsupported => {
                    // Remote relay does not expose `/v2/messages/ack-batch` (404/405);
                    // `DaemonRelayClient` has already flipped `supports_batch_ack = false`.
                    break;
                }
                BatchAckOutcome::RateLimited => {
                    *rate_limited = true;
                    break;
                }
                BatchAckOutcome::TransientError => {
                    break;
                }
            }
        }

        if idx < ids.len() && !relay.supports_batch_ack() {
            while idx < ids.len() && !*rate_limited && *acks_used < MAX_ACKS_PER_POLL {
                match self.ack_once_with_429_retry(relay, &ids[idx]).await {
                    AckOutcome::Acked => {
                        *acks_used += 1;
                        idx += 1;
                    }
                    AckOutcome::AlreadyGone => {
                        idx += 1;
                    }
                    AckOutcome::RateLimited => {
                        *rate_limited = true;
                        break;
                    }
                    AckOutcome::TransientError => {
                        break;
                    }
                }
            }
        }

        if idx < ids.len() {
            let mut deferred = self.deferred_acks.lock();
            for id in ids.into_iter().skip(idx) {
                deferred.push_back(id);
            }
            false
        } else {
            true
        }
    }

    async fn ack_batch_with_429_retry(
        &self,
        relay: &DaemonRelayClient,
        ids: &[String],
    ) -> BatchAckOutcome {
        match relay.ack_batch(&self.identity, ids).await {
            Ok(BatchAckResult::Acked(_)) => BatchAckOutcome::Acked,
            Ok(BatchAckResult::Unsupported) => BatchAckOutcome::Unsupported,
            Err(e) if e.is_rate_limited() => {
                tokio::time::sleep(RATE_LIMIT_RETRY_BACKOFF).await;
                match relay.ack_batch(&self.identity, ids).await {
                    Ok(BatchAckResult::Acked(_)) => BatchAckOutcome::Acked,
                    Ok(BatchAckResult::Unsupported) => BatchAckOutcome::Unsupported,
                    Err(e2) if e2.is_rate_limited() => {
                        tracing::warn!(
                            count = ids.len(),
                            "relay batch ACK rate-limited (HTTP 429); deferring ACKs for next poll"
                        );
                        BatchAckOutcome::RateLimited
                    }
                    Err(e2) => {
                        tracing::warn!(
                            error = %e2,
                            count = ids.len(),
                            "relay batch ACK retry failed; deferring ACKs"
                        );
                        BatchAckOutcome::TransientError
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    count = ids.len(),
                    "relay batch ACK failed; deferring ACKs"
                );
                BatchAckOutcome::TransientError
            }
        }
    }

    async fn ack_once_with_429_retry(&self, relay: &DaemonRelayClient, msg_id: &str) -> AckOutcome {
        match relay.ack(&self.identity, msg_id).await {
            Ok(()) => AckOutcome::Acked,
            Err(RelayClientError::HttpStatus { status: 404 }) => AckOutcome::AlreadyGone,
            Err(e) if e.is_rate_limited() => {
                tokio::time::sleep(RATE_LIMIT_RETRY_BACKOFF).await;
                match relay.ack(&self.identity, msg_id).await {
                    Ok(()) => AckOutcome::Acked,
                    Err(RelayClientError::HttpStatus { status: 404 }) => AckOutcome::AlreadyGone,
                    Err(e2) if e2.is_rate_limited() => {
                        tracing::warn!(
                            msg_id = %msg_id,
                            "relay ACK rate-limited (HTTP 429); deferring ACK for next poll"
                        );
                        AckOutcome::RateLimited
                    }
                    Err(e2) => {
                        tracing::warn!(
                            error = %e2,
                            msg_id = %msg_id,
                            "relay ACK retry failed; deferring ACK"
                        );
                        AckOutcome::TransientError
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    msg_id = %msg_id,
                    "relay ACK failed; deferring ACK"
                );
                AckOutcome::TransientError
            }
        }
    }

    async fn poll_page_with_429_retry(
        &self,
        relay: &DaemonRelayClient,
        after_id: Option<&str>,
        msg_type: Option<&str>,
    ) -> Result<Option<crate::agent::relay_http::RelayMessagesPage>, RelayClientError> {
        match relay
            .poll_messages_page(&self.identity, MAX_RELAY_POLL_BATCH, after_id, msg_type)
            .await
        {
            Ok(page) => Ok(Some(page)),
            Err(e) if e.is_rate_limited() => {
                tokio::time::sleep(RATE_LIMIT_RETRY_BACKOFF).await;
                match relay
                    .poll_messages_page(&self.identity, MAX_RELAY_POLL_BATCH, after_id, msg_type)
                    .await
                {
                    Ok(page) => Ok(Some(page)),
                    Err(e2) if e2.is_rate_limited() => {
                        tracing::warn!(
                            "relay poll rate-limited (HTTP 429); returning already-processed messages"
                        );
                        Ok(None)
                    }
                    Err(e2) => Err(e2),
                }
            }
            Err(e) => Err(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn poll_relay_pages(
        &self,
        relay: &DaemonRelayClient,
        msg_type_filter: Option<&str>,
        process_wire_messages: bool,
        mut sealed_budget: usize,
        sealed_from: Option<&str>,
        acks_used: &mut usize,
        did_fetches_used: &mut usize,
        rate_limited: &mut bool,
    ) -> Result<usize, RelayClientError> {
        let mut handled = 0usize;
        let mut after_id: Option<String> = None;
        let processing_data = process_wire_messages || sealed_budget > 0;

        for _page_idx in 0..MAX_RELAY_POLL_PAGES {
            if *rate_limited || (processing_data && *acks_used >= MAX_ACKS_PER_POLL) {
                break;
            }
            if !process_wire_messages
                && msg_type_filter == Some(SEALED_PQ_V1_RELAY_TYPE)
                && sealed_budget == 0
            {
                break;
            }
            let Some(page) = self
                .poll_page_with_429_retry(relay, after_id.as_deref(), msg_type_filter)
                .await?
            else {
                *rate_limited = true;
                break;
            };
            if page.messages.is_empty() {
                break;
            }

            let last_id = page.messages.last().map(|m| m.id.clone());
            let mut stop_paging = false;
            let mut page_acks: Vec<String> = Vec::new();
            let mut staged_sealed: Vec<StagedSealedEnvelope> = Vec::new();

            for env in page.messages {
                if self.deferred_acks.lock().contains(&env.id) {
                    continue;
                }
                match env.msg_type.as_str() {
                    "session_setup" => {
                        if self
                            .process_relay_session_setup(relay, &env, &mut page_acks)
                            .await
                        {
                            handled += 1;
                        }
                    }

                    "message" => {
                        if !process_wire_messages {
                            // Relay ignored `type=`; skip without ACKing and let
                            // `after_id` advance past unread data messages.
                            continue;
                        }
                        if *rate_limited
                            || (!relay.supports_batch_ack()
                                && *acks_used + page_acks.len() >= MAX_ACKS_PER_POLL)
                            || *acks_used >= MAX_ACKS_PER_POLL
                        {
                            stop_paging = true;
                            break;
                        }
                        if self.inbound_queue.lock().len() >= MAX_INBOUND_QUEUE {
                            tracing::warn!(
                                max_queue = MAX_INBOUND_QUEUE,
                                "inbound_queue full; pausing relay message drain without ACKing"
                            );
                            stop_paging = true;
                            break;
                        }
                        if self
                            .pending_fragment_envelopes
                            .lock()
                            .contains_envelope(&env.id)
                        {
                            // Valid fragment already buffered in SessionManager; keep un-ACKed
                            // on the relay until final fragment completes reassembly (P2-2).
                            continue;
                        }
                        if self.process_relay_data_message(&env, &mut page_acks) {
                            handled += 1;
                        }
                    }

                    SEALED_PQ_V1_RELAY_TYPE => {
                        if sealed_budget == 0 {
                            // Background poll, handshake poll, or caller's `Recv` limit already
                            // satisfied: leave unconsumed `sealed_pq_v1` envelopes durable on
                            // the relay without decrypting, recording replay, or ACKing (P1-3).
                            if msg_type_filter == Some(SEALED_PQ_V1_RELAY_TYPE) {
                                stop_paging = true;
                                break;
                            }
                            continue;
                        }
                        if sealed_from.is_some_and(|did| did != env.from) {
                            // Another sender's envelope stays on the relay for a later `Recv`.
                            continue;
                        }
                        if *rate_limited
                            || (!relay.supports_batch_ack()
                                && *acks_used + page_acks.len() + staged_sealed.len()
                                    >= MAX_ACKS_PER_POLL)
                            || *acks_used >= MAX_ACKS_PER_POLL
                        {
                            stop_paging = true;
                            break;
                        }
                        if staged_sealed.len() >= sealed_budget {
                            stop_paging = true;
                            break;
                        }
                        if self.inbound_queue.lock().len() + staged_sealed.len()
                            >= MAX_INBOUND_QUEUE
                        {
                            tracing::warn!(
                                max_queue = MAX_INBOUND_QUEUE,
                                "inbound_queue full; pausing relay sealed_pq_v1 drain without ACKing"
                            );
                            stop_paging = true;
                            break;
                        }
                        self.process_relay_sealed_envelope(
                            &env,
                            &mut page_acks,
                            &mut staged_sealed,
                            did_fetches_used,
                        )
                        .await;
                    }

                    _other => {
                        if processing_data {
                            if *rate_limited
                                || (!relay.supports_batch_ack()
                                    && *acks_used + page_acks.len() + staged_sealed.len()
                                        >= MAX_ACKS_PER_POLL)
                                || *acks_used >= MAX_ACKS_PER_POLL
                            {
                                stop_paging = true;
                                break;
                            }
                            self.record_relay_poison(
                                &env.id,
                                &env.from,
                                "unknown relay message type",
                            );
                            Self::push_pending_ack(&mut page_acks, env.id.clone());
                        }
                    }
                }

                if page_acks.len() + staged_sealed.len() >= MAX_RELAY_ACK_BATCH {
                    let committed = self.commit_staged_sealed_batch(
                        &mut staged_sealed,
                        &mut page_acks,
                        &mut handled,
                        &mut stop_paging,
                    );
                    sealed_budget = sealed_budget.saturating_sub(committed);
                    self.flush_acks(relay, &mut page_acks, acks_used, rate_limited)
                        .await;
                    if stop_paging {
                        break;
                    }
                }
            }

            if !staged_sealed.is_empty() {
                let committed = self.commit_staged_sealed_batch(
                    &mut staged_sealed,
                    &mut page_acks,
                    &mut handled,
                    &mut stop_paging,
                );
                sealed_budget = sealed_budget.saturating_sub(committed);
            }

            if !page_acks.is_empty() {
                self.flush_acks(relay, &mut page_acks, acks_used, rate_limited)
                    .await;
            }

            if stop_paging || !page.has_more {
                break;
            }
            match last_id {
                Some(ref next) if after_id.as_deref() != Some(next.as_str()) => {
                    after_id = last_id;
                }
                _ => break,
            }
        }

        Ok(handled)
    }

    /// Synchronously commit staged decrypted `sealed_pq_v1` envelopes under `inbound_queue` +
    /// `sealed_replay` locks (zero `.await` while locked) so `inbound_queue` capacity cannot
    /// race across `.await` points (P2-3) and `sealed_replay.cbor` is written atomically ONCE
    /// per batch instead of once per envelope (P3-4).
    fn commit_staged_sealed_batch(
        &self,
        staged: &mut Vec<StagedSealedEnvelope>,
        page_acks: &mut Vec<String>,
        handled: &mut usize,
        stop_paging: &mut bool,
    ) -> usize {
        if staged.is_empty() {
            return 0;
        }
        let mut candidates = std::mem::take(staged);
        let now = Utc::now().timestamp().max(0) as u64;

        let mut q = self.inbound_queue.lock();
        let avail = MAX_INBOUND_QUEUE.saturating_sub(q.len());
        if avail == 0 {
            tracing::warn!(
                max_queue = MAX_INBOUND_QUEUE,
                "inbound_queue filled before sealed_pq_v1 batch commit; leaving envelopes un-recorded and un-acked"
            );
            *stop_paging = true;
            return 0;
        }
        if candidates.len() > avail {
            candidates.truncate(avail);
            *stop_paging = true;
        }

        let batch_keys: Vec<(String, [u8; 16], u64)> = candidates
            .iter()
            .map(|c| (c.sender_did.clone(), c.msg_id, c.exp))
            .collect();

        let mut replay = self.sealed_replay.lock();
        match replay.record_batch_and_persist(&batch_keys, now) {
            Ok(()) => {
                let count = candidates.len();
                for item in candidates {
                    q.push_back(item.msg);
                    Self::push_pending_ack(page_acks, item.relay_id);
                }
                *handled += count;
                count
            }
            Err(SealedReplayError::ReplayDetected) => {
                // Rare concurrent duplicate inside batch: fall back per-item so non-replayed
                // messages still commit while the duplicate is audited and ACKed.
                let mut count = 0usize;
                for item in candidates {
                    if q.len() >= MAX_INBOUND_QUEUE {
                        *stop_paging = true;
                        break;
                    }
                    match replay.record_and_persist(&item.sender_did, item.msg_id, item.exp, now) {
                        Ok(()) => {
                            q.push_back(item.msg);
                            Self::push_pending_ack(page_acks, item.relay_id);
                            *handled += 1;
                            count += 1;
                        }
                        Err(SealedReplayError::ReplayDetected) => {
                            self.record_relay_sealed_replay(
                                &item.relay_id,
                                &item.sender_did,
                                &item.msg_id,
                            );
                            Self::push_pending_ack(page_acks, item.relay_id);
                        }
                        Err(SealedReplayError::CapacityExceeded { .. }) => {
                            self.record_relay_poison(
                                &item.relay_id,
                                &item.sender_did,
                                "sealed_pq_v1 replay cache at capacity",
                            );
                            *stop_paging = true;
                            break;
                        }
                        Err(SealedReplayError::Persistence(_)) => {
                            tracing::error!(
                                msg_id = %sanitize_audit_token(&item.relay_id, 64),
                                "failed to persist sealed_replay.cbor; leaving envelope un-acked for retry"
                            );
                            *stop_paging = true;
                            break;
                        }
                    }
                }
                count
            }
            Err(SealedReplayError::CapacityExceeded { .. }) => {
                if let Some(first) = candidates.first() {
                    self.record_relay_poison(
                        &first.relay_id,
                        &first.sender_did,
                        "sealed_pq_v1 replay cache at capacity",
                    );
                }
                *stop_paging = true;
                0
            }
            Err(SealedReplayError::Persistence(_)) => {
                tracing::error!(
                    count = candidates.len(),
                    "failed to persist sealed_replay.cbor batch; leaving envelopes un-acked for retry"
                );
                *stop_paging = true;
                0
            }
        }
    }

    async fn process_relay_session_setup(
        &self,
        relay: &DaemonRelayClient,
        env: &crate::agent::relay_http::RelayInboxEnvelope,
        pending_acks: &mut Vec<String>,
    ) -> bool {
        let raw = match BASE64_STANDARD.decode(env.payload.trim()) {
            Ok(b) if !b.is_empty() => b,
            _ => {
                self.record_relay_poison(&env.id, &env.from, "invalid base64 session_setup");
                Self::push_pending_ack(pending_acks, env.id.clone());
                return false;
            }
        };

        if !matches!(
            self.policy.evaluate_peer(&env.from),
            PolicyDecision::Allowed
        ) {
            self.record_relay_poison(&env.id, &env.from, "sender denied by allowed_peers");
            Self::push_pending_ack(pending_acks, env.id.clone());
            return false;
        }

        match PacketType::try_from(raw[0]) {
            Ok(PacketType::HandshakeInitPQ) => {
                if let Err(e) = HandshakeInitPQ::decode_from(&raw) {
                    self.record_relay_poison(
                        &env.id,
                        &env.from,
                        &format!("malformed 0x07 HandshakeInitPQ: {e}"),
                    );
                    Self::push_pending_ack(pending_acks, env.id.clone());
                    return false;
                }

                let peer_info = self
                    .peers_by_did
                    .lock()
                    .get(&env.from)
                    .map(|e| (e.peer_id, e.x25519_pub));
                let Some((peer_id, peer_pub)) = peer_info else {
                    // Unregistered sender: allow 1 poll grace window in case both
                    // daemons are connecting concurrently, then drop & ACK so a
                    // stranger cannot wedge the inbox.
                    let should_drop = {
                        let mut strikes = self.unregistered_setup_strikes.lock();
                        if !strikes.contains_key(&env.id)
                            && strikes.len() >= MAX_UNREGISTERED_SETUP_STRIKES
                        {
                            // Strike table at capacity: NEVER clear tracked strikes (a large
                            // flood would reset strikes to 0 every poll). Drop & ACK excess
                            // unregistered 0x07 envelopes immediately.
                            true
                        } else {
                            let count = strikes.entry(env.id.clone()).or_insert(0);
                            *count = count.saturating_add(1);
                            if *count >= UNREGISTERED_SETUP_DROP_THRESHOLD {
                                strikes.remove(&env.id);
                                true
                            } else {
                                false
                            }
                        }
                    };
                    if should_drop {
                        self.record_relay_poison(
                            &env.id,
                            &env.from,
                            "unregistered sender 0x07 dropped",
                        );
                        Self::push_pending_ack(pending_acks, env.id.clone());
                    }
                    return false;
                };

                self.unregistered_setup_strikes.lock().remove(&env.id);

                // Delegate glare tie-breaking directly to `SessionManager::accept_v2_handshake_init`
                // (lower static X25519 pubkey wins initiator).
                match self.session_manager.accept_v2_handshake_init(
                    &raw,
                    &peer_pub,
                    peer_id,
                    Some(&env.from),
                    OversightMode::Autonomous,
                    None,
                ) {
                    Ok(resp_pkt) => {
                        if let Some(entry) = self.peers_by_did.lock().get_mut(&env.from) {
                            entry.answered_init = Some(raw.clone());
                            entry.awaiting_confirm = false;
                            entry.last_handshake_init_at = None;
                            entry.wire_version = WIRE_VERSION_2;
                        }
                        let recv_idx = self
                            .session_manager
                            .receiver_index_for_peer(peer_id)
                            .map(|r| r.0);
                        match relay
                            .send_session_setup(
                                &self.identity,
                                &env.from,
                                recv_idx,
                                None,
                                &resp_pkt,
                            )
                            .await
                        {
                            Ok(_) => {
                                let _ = self.persist_peers();
                                self.handshake_notify.notify_waiters();
                                Self::push_pending_ack(pending_acks, env.id.clone());
                                true
                            }
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    from = %env.from,
                                    "failed to send 0x08 HandshakeRespPQ over relay; leaving 0x07 un-acked"
                                );
                                false
                            }
                        }
                    }
                    Err(ProofNetError::HandshakeGlareIgnored) => {
                        // Local lower static X25519 key won simultaneous-open glare;
                        // keep our `AwaitingConfirm` session and ACK the peer's 0x07.
                        Self::push_pending_ack(pending_acks, env.id.clone());
                        // The peer drops a 0x07 from a sender it has not added yet, and ours
                        // may have arrived then. Its own 0x07 shows it has added us now, so
                        // repeat ours once. A peer that did answer the first copy drops
                        // this one.
                        let init = self
                            .peers_by_did
                            .lock()
                            .get_mut(&env.from)
                            .and_then(|entry| entry.repeatable_init.take());
                        if let Some(init) = init {
                            let recv_idx = self
                                .session_manager
                                .receiver_index_for_peer(peer_id)
                                .map(|r| r.0);
                            if let Err(e) = relay
                                .send_session_setup(
                                    &self.identity,
                                    &env.from,
                                    recv_idx,
                                    None,
                                    &init,
                                )
                                .await
                            {
                                tracing::warn!(error = %e, to = %env.from, "failed to repeat 0x07 over relay");
                            }
                        }
                        false
                    }
                    Err(e) => {
                        let is_expected_repeat = matches!(e, ProofNetError::ReplayDetected(_))
                            && self
                                .peers_by_did
                                .lock()
                                .get_mut(&env.from)
                                .and_then(|entry| entry.answered_init.take_if(|init| *init == raw))
                                .is_some();
                        if !is_expected_repeat {
                            self.record_relay_poison(
                                &env.id,
                                &env.from,
                                &format!("rejected 0x07 HandshakeInitPQ: {e}"),
                            );
                        }
                        Self::push_pending_ack(pending_acks, env.id.clone());
                        false
                    }
                }
            }
            Ok(PacketType::HandshakeRespPQ) => {
                let registered = self.peers_by_did.lock().contains_key(&env.from);
                if !registered {
                    self.record_relay_poison(
                        &env.id,
                        &env.from,
                        "0x08 HandshakeRespPQ from unregistered peer",
                    );
                    Self::push_pending_ack(pending_acks, env.id.clone());
                    return false;
                }
                match self
                    .session_manager
                    .complete_v2_handshake_resp_confirming(&raw, Some(&env.from))
                {
                    Ok((peer_id, confirmation)) => {
                        let bound_did = self.peer_did_for_id(peer_id);
                        if bound_did.as_deref() != Some(env.from.as_str()) {
                            self.record_relay_poison(
                                &env.id,
                                &env.from,
                                "0x08 HandshakeRespPQ peer DID mismatch",
                            );
                            Self::push_pending_ack(pending_acks, env.id.clone());
                            return false;
                        }
                        if let Some(entry) = self.peers_by_did.lock().get_mut(&env.from) {
                            entry.peer_id = peer_id;
                            entry.wire_version = WIRE_VERSION_2;
                            entry.awaiting_confirm = false;
                            entry.last_handshake_init_at = None;
                        }
                        if let Some(packet) = confirmation {
                            // If this fails, our first message confirms the session instead.
                            if let Err(e) = relay
                                .send_encrypted_message(&self.identity, &env.from, &packet)
                                .await
                            {
                                tracing::warn!(error = %e, to = %env.from, "failed to confirm session over relay");
                            }
                        }
                        let _ = self.persist_peers();
                        self.handshake_notify.notify_waiters();
                        Self::push_pending_ack(pending_acks, env.id.clone());
                        true
                    }
                    Err(e) => {
                        self.record_relay_poison(
                            &env.id,
                            &env.from,
                            &format!("rejected 0x08 HandshakeRespPQ: {e}"),
                        );
                        Self::push_pending_ack(pending_acks, env.id.clone());
                        false
                    }
                }
            }
            _ => {
                self.record_relay_poison(
                    &env.id,
                    &env.from,
                    "unsupported packet type in session_setup",
                );
                Self::push_pending_ack(pending_acks, env.id.clone());
                false
            }
        }
    }

    fn process_relay_data_message(
        &self,
        env: &crate::agent::relay_http::RelayInboxEnvelope,
        pending_acks: &mut Vec<String>,
    ) -> bool {
        if !matches!(
            self.policy.evaluate_peer(&env.from),
            PolicyDecision::Allowed
        ) {
            self.record_relay_poison(&env.id, &env.from, "sender denied by allowed_peers");
            Self::push_pending_ack(pending_acks, env.id.clone());
            return false;
        }
        let raw = match BASE64_STANDARD.decode(env.payload.trim()) {
            Ok(b) if !b.is_empty() => b,
            _ => {
                self.record_relay_poison(&env.id, &env.from, "invalid base64 message");
                Self::push_pending_ack(pending_acks, env.id.clone());
                return false;
            }
        };
        let ptype = match PacketType::try_from(raw[0]) {
            Ok(p @ (PacketType::Data | PacketType::ApplicationMessage)) => p,
            _ => {
                self.record_relay_poison(
                    &env.id,
                    &env.from,
                    "unexpected packet type in relay message envelope",
                );
                Self::push_pending_ack(pending_acks, env.id.clone());
                return false;
            }
        };

        let type6_msg_id = if ptype == PacketType::ApplicationMessage {
            TypeSixHeader::decode_from(&raw).ok().map(|h| h.msg_id)
        } else {
            None
        };

        match self.session_manager.process_inbound_assembled(&raw) {
            Ok(InboundOutcome::Complete(peer_id, payload, _action)) => {
                let from_did = self.peer_did_for_id(peer_id);
                if from_did.as_deref() != Some(env.from.as_str()) {
                    self.record_relay_poison(
                        &env.id,
                        &env.from,
                        "decrypted session peer DID does not match relay sender DID",
                    );
                    Self::push_pending_ack(pending_acks, env.id.clone());
                    return false;
                }
                let wire_version = self
                    .session_manager
                    .session_wire_version(peer_id)
                    .unwrap_or(WIRE_VERSION_2);
                let msg = DaemonInboxMessage {
                    from_did: env.from.clone(),
                    payload,
                    received_at: Utc::now().to_rfc3339(),
                    wire_version,
                    sealed: false,
                    owner_auth_json: None,
                };
                self.inbound_queue.lock().push_back(msg);
                self.note_wire_arrival(&env.from);

                // P2-2: ACK all deferred fragment envelopes for this message AND this final
                // envelope ONLY AFTER the complete reassembled message is enqueued!
                let mut ids_to_ack = if let Some(msg_id) = type6_msg_id {
                    self.pending_fragment_envelopes
                        .lock()
                        .take_completed(&env.from, msg_id)
                } else {
                    Vec::new()
                };
                ids_to_ack.push(env.id.clone());
                for id in ids_to_ack {
                    Self::push_pending_ack(pending_acks, id);
                }
                true
            }
            Ok(InboundOutcome::FragmentBuffered(peer_id)) => {
                let from_did = self.peer_did_for_id(peer_id);
                if from_did.as_deref() != Some(env.from.as_str()) {
                    self.record_relay_poison(
                        &env.id,
                        &env.from,
                        "buffered fragment session peer DID does not match relay sender DID",
                    );
                    Self::push_pending_ack(pending_acks, env.id.clone());
                    return false;
                }
                if is_session_confirmation(&raw) {
                    self.note_session_confirmed(&env.from);
                    Self::push_pending_ack(pending_acks, env.id.clone());
                    return true;
                }
                // P2-2: Defer ACK until full reassembly succeeds and the complete plaintext is
                // enqueued in `inbound_queue` so transient poll errors or incomplete reassembly
                // do not discard in-flight fragments prematurely (Wire v2 sessions themselves
                // remain ephemeral in-memory).
                if let Some(msg_id) = type6_msg_id {
                    let evicted = self.pending_fragment_envelopes.lock().record(
                        env.from.clone(),
                        msg_id,
                        env.id.clone(),
                    );
                    for orphan_id in evicted {
                        Self::push_pending_ack(pending_acks, orphan_id);
                    }
                }
                true
            }
            Err(e) => {
                self.record_relay_poison(
                    &env.id,
                    &env.from,
                    &format!("decrypt failed (tampered/forged/unknown session): {e}"),
                );
                Self::push_pending_ack(pending_acks, env.id.clone());
                false
            }
        }
    }

    async fn process_relay_sealed_envelope(
        &self,
        env: &crate::agent::relay_http::RelayInboxEnvelope,
        pending_acks: &mut Vec<String>,
        staged_sealed: &mut Vec<StagedSealedEnvelope>,
        did_fetches_used: &mut usize,
    ) -> bool {
        // 1. Enforce allowed_peers policy before touching payload or network.
        if !matches!(
            self.policy.evaluate_peer(&env.from),
            PolicyDecision::Allowed
        ) {
            self.record_relay_poison(&env.id, &env.from, "sender denied by allowed_peers");
            Self::push_pending_ack(pending_acks, env.id.clone());
            return false;
        }

        // 2. Bounded base64 + CBOR decode (never reflect untrusted relay/sender bytes).
        let trimmed = env.payload.trim();
        let max_b64_len = MAX_SEALED_ENVELOPE_BYTES.div_ceil(3) * 4;
        if trimmed.is_empty() || trimmed.len() > max_b64_len {
            self.record_relay_poison(&env.id, &env.from, "sealed_pq_v1 payload out of bounds");
            Self::push_pending_ack(pending_acks, env.id.clone());
            return false;
        }
        let raw = match BASE64_STANDARD.decode(trimmed) {
            Ok(b) if !b.is_empty() => b,
            _ => {
                self.record_relay_poison(&env.id, &env.from, "invalid base64 sealed_pq_v1");
                Self::push_pending_ack(pending_acks, env.id.clone());
                return false;
            }
        };
        let sealed = match SealedEnvelopeV1::from_cbor(&raw) {
            Ok(s) => s,
            Err(_) => {
                self.record_relay_poison(&env.id, &env.from, "malformed sealed_pq_v1 envelope");
                Self::push_pending_ack(pending_acks, env.id.clone());
                return false;
            }
        };

        // 3. Enforce outer relay `from` == inner `sender_did` and inner `recipient_did` == self.
        if sealed.sender_did != env.from {
            self.record_relay_poison(
                &env.id,
                &env.from,
                "sealed_pq_v1 inner sender_did does not match relay sender",
            );
            Self::push_pending_ack(pending_acks, env.id.clone());
            return false;
        }
        let self_did = self.identity.read().await.did().to_string();
        if sealed.recipient_did != self_did {
            self.record_relay_poison(
                &env.id,
                &env.from,
                "sealed_pq_v1 recipient_did does not match local identity",
            );
            Self::push_pending_ack(pending_acks, env.id.clone());
            return false;
        }

        // 4. Obtain sender's trusted ML-DSA-65 public key(s): pinned peer key first,
        //    falling back to bounded, negative-cached, SSRF-safe `did:webvh` log verification
        //    for unpinned allowed peers (P1-2).
        let pinned_key = self
            .peers_by_did
            .lock()
            .get(&env.from)
            .and_then(|e| e.mldsa65_pub.clone());
        let candidate_keys = match pinned_key {
            Some(pk) => {
                self.sealed_transient_strikes.lock().remove(&env.id);
                vec![pk]
            }
            None => match self
                .resolve_sender_mldsa65_keys(&env.from, did_fetches_used)
                .await
            {
                SenderKeyResolution::Keys(keys) => {
                    self.sealed_transient_strikes.lock().remove(&env.id);
                    keys
                }
                SenderKeyResolution::UntrustedOrInvalid(reason) => {
                    self.sealed_transient_strikes.lock().remove(&env.id);
                    self.record_relay_poison(&env.id, &env.from, reason);
                    Self::push_pending_ack(pending_acks, env.id.clone());
                    return false;
                }
                SenderKeyResolution::DeferredBudget => {
                    // Per-poll remote DID fetch budget exhausted; leave un-acked without
                    // burning strikes so other peers and handshakes are never starved (P1-2).
                    return false;
                }
                SenderKeyResolution::TransientUnavailable => {
                    let should_drop = {
                        let mut strikes = self.sealed_transient_strikes.lock();
                        if !strikes.contains_key(&env.id)
                            && strikes.len() >= MAX_SEALED_TRANSIENT_STRIKES
                        {
                            // Strike table at capacity: NEVER clear tracked strikes.
                            true
                        } else {
                            let count = strikes.entry(env.id.clone()).or_insert(0);
                            *count = count.saturating_add(1);
                            if *count >= SEALED_TRANSIENT_DROP_THRESHOLD {
                                strikes.remove(&env.id);
                                true
                            } else {
                                false
                            }
                        }
                    };
                    if should_drop {
                        self.record_relay_poison(
                            &env.id,
                            &env.from,
                            "sealed_pq_v1 sender did:webvh persistently unavailable",
                        );
                        Self::push_pending_ack(pending_acks, env.id.clone());
                    } else {
                        tracing::warn!(
                            msg_id = %sanitize_audit_token(&env.id, 64),
                            "transient did:webvh resolution failure for sealed_pq_v1 sender; leaving un-acked"
                        );
                    }
                    return false;
                }
            },
        };

        // 5. Verify header, clock skew/TTL, and ML-DSA-65 signature BEFORE touching replay cache
        //    or performing ML-KEM-768 decapsulation / AEAD decryption.
        let now = Utc::now().timestamp().max(0) as u64;
        let mut verified = false;
        let mut last_reason = "sealed_pq_v1 signature verification failed";
        for pk in &candidate_keys {
            match sealed.verify_header_and_signature(&self_did, Some(&env.from), pk, now) {
                Ok(()) => {
                    verified = true;
                    break;
                }
                Err(ProofNetError::SealedEnvelopeExpired { .. }) => {
                    last_reason = "sealed_pq_v1 envelope expired";
                    break;
                }
                Err(ProofNetError::SealedEnvelopeNotYetValid { .. }) => {
                    last_reason = "sealed_pq_v1 envelope issued in the future";
                    break;
                }
                Err(ProofNetError::SealedEnvelopeInvalid(_)) => {
                    last_reason = "sealed_pq_v1 header validation failed";
                    break;
                }
                Err(_) => {
                    last_reason = "sealed_pq_v1 signature verification failed";
                }
            }
        }
        if !verified {
            self.record_relay_poison(&env.id, &env.from, last_reason);
            Self::push_pending_ack(pending_acks, env.id.clone());
            return false;
        }

        // 6. Check persistent cross-restart replay cache AND intra-page staged duplicates
        //    BEFORE KEM/AEAD decryption.
        let is_replay = self
            .sealed_replay
            .lock()
            .contains(&sealed.sender_did, &sealed.msg_id, now)
            || staged_sealed
                .iter()
                .any(|s| s.sender_did == sealed.sender_did && s.msg_id == sealed.msg_id);
        if is_replay {
            self.record_relay_sealed_replay(&env.id, &env.from, &sealed.msg_id);
            Self::push_pending_ack(pending_acks, env.id.clone());
            return false;
        }

        // 7. Decrypt using persisted custody X25519 + ML-KEM-768 private keys.
        let plaintext = {
            let id = self.identity.read().await;
            match id.decrypt_verified_sealed_pq_v1(&sealed) {
                Ok(pt) => pt,
                Err(_) => {
                    self.record_relay_poison(
                        &env.id,
                        &env.from,
                        "sealed_pq_v1 hybrid PQ decryption failed",
                    );
                    Self::push_pending_ack(pending_acks, env.id.clone());
                    return false;
                }
            }
        };

        // 8. Stage decrypted envelope for synchronous, TOCTOU-free batch commit into
        //    `sealed_replay.cbor` + `inbound_queue` BEFORE ACKing (P2-3 + P3-4).
        let sender_did = sealed.sender_did;
        staged_sealed.push(StagedSealedEnvelope {
            relay_id: env.id.clone(),
            sender_did: sender_did.clone(),
            msg_id: sealed.msg_id,
            exp: sealed.exp,
            msg: DaemonInboxMessage {
                from_did: sender_did,
                payload: plaintext,
                received_at: Utc::now().to_rfc3339(),
                wire_version: WIRE_VERSION_2,
                sealed: true,
                owner_auth_json: None,
            },
        });
        true
    }

    fn insert_sender_key_cache(&self, sender_did: &str, entry: SenderKeyCacheEntry) {
        let mut cache = self.sender_key_cache.lock();
        if cache.len() >= MAX_SENDER_KEY_CACHE_ENTRIES {
            cache.retain(|_, (val, ts)| match val {
                SenderKeyCacheEntry::Verified(_) => ts.elapsed() < SENDER_KEY_CACHE_TTL,
                SenderKeyCacheEntry::Negative => ts.elapsed() < SENDER_KEY_NEGATIVE_CACHE_TTL,
            });
            if cache.len() >= MAX_SENDER_KEY_CACHE_ENTRIES {
                if let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    cache.remove(&oldest);
                }
            }
        }
        cache.insert(sender_did.to_string(), (entry, Instant::now()));
    }

    async fn resolve_sender_mldsa65_keys(
        &self,
        sender_did: &str,
        did_fetches_used: &mut usize,
    ) -> SenderKeyResolution {
        // 1. Check bounded positive & negative TTL cache first (P1-2).
        {
            let mut cache = self.sender_key_cache.lock();
            if let Some((entry, cached_at)) = cache.get(sender_did) {
                match entry {
                    SenderKeyCacheEntry::Verified(keys)
                        if cached_at.elapsed() < SENDER_KEY_CACHE_TTL =>
                    {
                        return SenderKeyResolution::Keys(keys.clone());
                    }
                    SenderKeyCacheEntry::Negative
                        if cached_at.elapsed() < SENDER_KEY_NEGATIVE_CACHE_TTL =>
                    {
                        return SenderKeyResolution::TransientUnavailable;
                    }
                    _ => {}
                }
            }
            cache.remove(sender_did);
        }

        // 2. Strictly validate `did:webvh` syntax, URL components, and static SSRF rules
        //    BEFORE spending remote fetch budget (P2-3).
        let validated = match validate_sender_webvh_url(sender_did, self.allow_insecure_local_relay)
        {
            Ok(v) => v,
            Err(reason) => return SenderKeyResolution::UntrustedOrInvalid(reason),
        };

        // 3. Enforce per-poll remote DID fetch budget so attacker-flooded uncached domains
        //    can never monopolize `relay_poll_lock` (P1-2).
        if *did_fetches_used >= MAX_SENDER_DID_FETCHES_PER_POLL {
            return SenderKeyResolution::DeferredBudget;
        }
        *did_fetches_used += 1;

        let pinned_addrs = if validated.needs_dns_pin {
            let resolved = match tokio::time::timeout(
                SENDER_DID_DNS_TIMEOUT,
                tokio::net::lookup_host((validated.host.as_str(), validated.port)),
            )
            .await
            {
                Ok(Ok(iter)) => iter.collect::<Vec<SocketAddr>>(),
                _ => {
                    self.insert_sender_key_cache(sender_did, SenderKeyCacheEntry::Negative);
                    return SenderKeyResolution::TransientUnavailable;
                }
            };
            if resolved.is_empty() {
                self.insert_sender_key_cache(sender_did, SenderKeyCacheEntry::Negative);
                return SenderKeyResolution::TransientUnavailable;
            }
            if resolved.iter().any(|a| !is_globally_routable_ip(a.ip())) {
                return SenderKeyResolution::UntrustedOrInvalid(
                    "sealed_pq_v1 sender did:webvh resolved to non-public address",
                );
            }
            Some(resolved)
        } else {
            None
        };

        layr0_sdk::install_pq_tls_provider();
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(SENDER_DID_FETCH_TIMEOUT)
            .timeout(SENDER_DID_FETCH_TIMEOUT);
        if validated.is_https {
            builder = builder.min_tls_version(reqwest::tls::Version::TLS_1_3);
        }
        if let Some(ref addrs) = pinned_addrs {
            builder = builder.resolve_to_addrs(&validated.host, addrs);
        }
        let Ok(client) = builder.build() else {
            self.insert_sender_key_cache(sender_did, SenderKeyCacheEntry::Negative);
            return SenderKeyResolution::TransientUnavailable;
        };

        let mut resp = match client
            .get(&validated.fetch_url)
            .header("Accept", "application/jsonl+json, text/plain")
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => {
                self.insert_sender_key_cache(sender_did, SenderKeyCacheEntry::Negative);
                return SenderKeyResolution::TransientUnavailable;
            }
        };
        let status = resp.status();
        if status.is_redirection() {
            return SenderKeyResolution::UntrustedOrInvalid(
                "sealed_pq_v1 sender did:webvh returned forbidden redirect",
            );
        }
        if status.is_client_error() {
            return SenderKeyResolution::UntrustedOrInvalid(
                "sealed_pq_v1 sender did:webvh not found or rejected",
            );
        }
        if !status.is_success() {
            self.insert_sender_key_cache(sender_did, SenderKeyCacheEntry::Negative);
            return SenderKeyResolution::TransientUnavailable;
        }
        if resp
            .content_length()
            .is_some_and(|len| len > MAX_SENDER_DID_LOG_BYTES as u64)
        {
            return SenderKeyResolution::UntrustedOrInvalid(
                "sealed_pq_v1 sender did.jsonl exceeds size cap",
            );
        }
        let mut raw = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if chunk.len() > MAX_SENDER_DID_LOG_BYTES.saturating_sub(raw.len()) {
                        return SenderKeyResolution::UntrustedOrInvalid(
                            "sealed_pq_v1 sender did.jsonl exceeds size cap",
                        );
                    }
                    raw.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => {
                    self.insert_sender_key_cache(sender_did, SenderKeyCacheEntry::Negative);
                    return SenderKeyResolution::TransientUnavailable;
                }
            }
        }
        let Ok(jsonl) = String::from_utf8(raw) else {
            return SenderKeyResolution::UntrustedOrInvalid(
                "sealed_pq_v1 sender did.jsonl is not valid UTF-8",
            );
        };

        let now_ts = Utc::now().timestamp();
        let Ok(verified) = verify_did_log(sender_did, &jsonl, None, now_ts) else {
            return SenderKeyResolution::UntrustedOrInvalid(
                "sealed_pq_v1 sender did.jsonl verification failed",
            );
        };
        if verified.is_deactivated() {
            return SenderKeyResolution::UntrustedOrInvalid(
                "sealed_pq_v1 sender did:webvh is deactivated",
            );
        }
        let keys = verified.current_mldsa65_keys();
        if keys.is_empty() {
            return SenderKeyResolution::UntrustedOrInvalid(
                "sealed_pq_v1 sender did:webvh has no active ML-DSA-65 keys",
            );
        }

        self.insert_sender_key_cache(sender_did, SenderKeyCacheEntry::Verified(keys.clone()));
        SenderKeyResolution::Keys(keys)
    }

    fn record_relay_sealed_replay(&self, relay_id: &str, from_did: &str, msg_id: &[u8; 16]) {
        let safe_id = sanitize_audit_token(relay_id, 64);
        let safe_from = sanitize_audit_token(from_did, 160);
        let msg_hex = hex::encode(msg_id);
        tracing::warn!(
            relay_id = %safe_id,
            from = %safe_from,
            sealed_msg_id = %msg_hex,
            "dropping and ACKing replayed sealed_pq_v1 envelope"
        );
        let _ = self.audit.record(
            0,
            self.daemon_uid,
            "relay_recv",
            "relay_sealed_replay_dropped",
            Some(&format!(
                "id={safe_id} from={safe_from} sealed_msg_id={msg_hex}"
            )),
        );
    }

    fn record_relay_poison(&self, msg_id: &str, from_did: &str, reason: &str) {
        let safe_id = sanitize_audit_token(msg_id, 64);
        let safe_from = sanitize_audit_token(from_did, 160);
        let safe_reason = sanitize_audit_token(reason, 200);
        tracing::warn!(
            msg_id = %safe_id,
            from = %safe_from,
            reason = %safe_reason,
            "dropping and ACKing poisoned/unauthenticated relay envelope"
        );
        let _ = self.audit.record(
            0,
            self.daemon_uid,
            "relay_recv",
            "relay_poison_dropped",
            Some(&format!(
                "id={safe_id} from={safe_from} reason={safe_reason}"
            )),
        );
    }

    #[allow(clippy::too_many_arguments)]
    async fn op_issue_delegation(
        &self,
        creds: PeerCredentials,
        aud: String,
        sub: String,
        cmd: String,
        pol: Vec<Vec<String>>,
        ttl_secs: u64,
        prf: Vec<String>,
        meta: Option<BTreeMap<String, String>>,
        dual_sign: bool,
    ) -> AgentResponse {
        let decision = self.policy.evaluate_delegation(&aud, &cmd, &pol, ttl_secs);
        match decision {
            PolicyDecision::Allowed => {}
            PolicyDecision::Denied(reason) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "issue_delegation",
                    "denied_policy",
                    Some(&reason),
                );
                return AgentResponse::Error {
                    code: "policy_denied".to_string(),
                    message: reason,
                };
            }
            PolicyDecision::PendingApproval { id, reason } => {
                // Round-2 P0: In headless same-UID mode (no isolated operator UID and no
                // out-of-band operator secret), NEVER park out-of-policy delegations; deny
                // outright so a same-UID agent can never self-approve over `operator.sock`!
                if !self.operator_channel_can_act() {
                    let msg = format!(
                        "{reason}; out-of-policy approval parking disabled in headless same-UID mode"
                    );
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        "issue_delegation",
                        "denied_policy",
                        Some(&msg),
                    );
                    return AgentResponse::Error {
                        code: "policy_denied".to_string(),
                        message: msg,
                    };
                }
                let summary = format!("issue_delegation aud={aud} cmd={cmd} ttl={ttl_secs}s");
                let rx = self.approvals.register(id.clone(), summary);
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "issue_delegation",
                    "pending_approval",
                    Some(&format!("approval_id={id} reason={reason}")),
                );
                let timeout = Duration::from_secs(self.policy.approval_timeout_secs.max(1));
                match tokio::time::timeout(timeout, rx).await {
                    Ok(Ok(true)) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            "issue_delegation",
                            "approved_and_issuing",
                            Some(id.as_str()),
                        );
                    }
                    Ok(Ok(false)) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            "issue_delegation",
                            "denied_by_operator",
                            Some(id.as_str()),
                        );
                        return AgentResponse::Error {
                            code: "approval_denied".to_string(),
                            message: format!("operator denied delegation approval {id}"),
                        };
                    }
                    Ok(Err(_)) | Err(_) => {
                        self.approvals.cancel(&id);
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            "issue_delegation",
                            "denied_approval_timeout",
                            Some(id.as_str()),
                        );
                        return AgentResponse::Error {
                            code: "approval_timeout".to_string(),
                            message: format!(
                                "out-of-policy delegation ({reason}) timed out awaiting operator approval"
                            ),
                        };
                    }
                }
            }
        }

        let mut prf_hashes: Vec<Vec<u8>> = Vec::with_capacity(prf.len());
        for p in &prf {
            match BASE64_URL_SAFE_NO_PAD
                .decode(p)
                .ok()
                .and_then(|b| parse_proof_multihash(&b).ok())
            {
                Some(h) => prf_hashes.push(h.to_vec()),
                None => {
                    return AgentResponse::Error {
                        code: "invalid_prf".to_string(),
                        message: format!("invalid prf multihash '{p}'"),
                    };
                }
            }
        }

        let now = Utc::now().timestamp().max(0) as u64;
        let id = self.identity.read().await;
        let payload = DelegationV2Payload {
            iss: id.did().to_string(),
            aud,
            sub,
            cmd,
            pol,
            nonce: uuid::Uuid::new_v4().as_bytes().to_vec(),
            nbf: Some(now),
            exp: now.saturating_add(ttl_secs),
            prf: prf_hashes,
            meta,
        };

        match id.issue_delegation(&payload, dual_sign) {
            Ok(cose_bytes) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "issue_delegation",
                    "allowed",
                    Some(&format!("cmd={} dual={dual_sign}", payload.cmd)),
                );
                AgentResponse::DelegationIssued {
                    cose_bytes,
                    dual_signed: dual_sign,
                }
            }
            Err(e) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "issue_delegation",
                    "error",
                    Some(&e.to_string()),
                );
                AgentResponse::Error {
                    code: "delegation_failed".to_string(),
                    message: e.to_string(),
                }
            }
        }
    }

    async fn op_issue_email_delegation(
        &self,
        creds: PeerCredentials,
        mailbox: String,
        ttl_secs: u64,
        service_did: Option<String>,
    ) -> AgentResponse {
        let (decision, resolved) =
            self.policy
                .evaluate_email_delegation(&mailbox, ttl_secs, service_did.as_deref());
        match decision {
            PolicyDecision::Allowed => {}
            PolicyDecision::Denied(reason) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "issue_email_delegation",
                    "denied_policy",
                    Some(&reason),
                );
                return AgentResponse::Error {
                    code: "policy_denied".to_string(),
                    message: reason,
                };
            }
            PolicyDecision::PendingApproval { id, reason } => {
                // Fail closed in same-UID mode: NEVER park unbound mailbox requests unless
                // dedicated-UID operator isolation (`has_isolated_operator()`) is active!
                if !self.has_isolated_operator() {
                    let msg = format!(
                        "{reason}; unbound mailbox approval parking disabled without dedicated-UID operator isolation"
                    );
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        "issue_email_delegation",
                        "denied_policy",
                        Some(&msg),
                    );
                    return AgentResponse::Error {
                        code: "policy_denied".to_string(),
                        message: msg,
                    };
                }
                let summary = format!("issue_email_delegation mailbox={mailbox} ttl={ttl_secs}s");
                let rx = self.approvals.register(id.clone(), summary);
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "issue_email_delegation",
                    "pending_approval",
                    Some(&format!("approval_id={id} reason={reason}")),
                );
                let timeout = Duration::from_secs(self.policy.approval_timeout_secs.max(1));
                match tokio::time::timeout(timeout, rx).await {
                    Ok(Ok(true)) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            "issue_email_delegation",
                            "approved_and_issuing",
                            Some(id.as_str()),
                        );
                    }
                    Ok(Ok(false)) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            "issue_email_delegation",
                            "denied_by_operator",
                            Some(id.as_str()),
                        );
                        return AgentResponse::Error {
                            code: "approval_denied".to_string(),
                            message: format!("operator denied email delegation approval {id}"),
                        };
                    }
                    Ok(Err(_)) | Err(_) => {
                        self.approvals.cancel(&id);
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            "issue_email_delegation",
                            "denied_approval_timeout",
                            Some(id.as_str()),
                        );
                        return AgentResponse::Error {
                            code: "approval_timeout".to_string(),
                            message: format!(
                                "unbound mailbox delegation ({reason}) timed out awaiting operator approval"
                            ),
                        };
                    }
                }
            }
        }

        let Some((normalized_mailbox, resolved_aud)) = resolved else {
            return AgentResponse::Error {
                code: "policy_denied".to_string(),
                message: "email delegation parameters failed policy resolution".to_string(),
            };
        };

        let now = Utc::now().timestamp().max(0) as u64;
        let id = self.identity.read().await;
        let did = id.did().to_string();
        let payload = DelegationV2Payload {
            iss: did.clone(),
            aud: resolved_aud.clone(),
            sub: did,
            cmd: "/email/send".to_string(),
            pol: vec![PolicyPredicate::FromEquals(normalized_mailbox.clone()).to_raw()],
            nonce: uuid::Uuid::new_v4().as_bytes().to_vec(),
            nbf: Some(now),
            exp: now.saturating_add(ttl_secs),
            prf: Vec::new(),
            meta: None,
        };

        // Pure ML-DSA-65 `COSE_Sign1 -49` ONLY (`dual_sign: false`, matching MultiMail v2 R-I5).
        match id.issue_delegation(&payload, false) {
            Ok(cose_bytes) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "issue_email_delegation",
                    "allowed",
                    Some(&format!(
                        "mailbox={normalized_mailbox} aud={resolved_aud} ttl={ttl_secs}s"
                    )),
                );
                AgentResponse::DelegationIssued {
                    cose_bytes,
                    dual_signed: false,
                }
            }
            Err(e) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "issue_email_delegation",
                    "error",
                    Some(&e.to_string()),
                );
                AgentResponse::Error {
                    code: "delegation_failed".to_string(),
                    message: e.to_string(),
                }
            }
        }
    }

    /// Compute the effective trusted owner root set from daemon policy (`trusted_owner_roots`).
    /// Always fails closed (`UNTRUSTED_ROOT`) when `policy.trusted_owner_roots` is empty or
    /// when `expected_owner_did` is outside the operator-configured trusted roots.
    fn effective_trusted_owner_roots(
        &self,
        expected_owner_did: Option<&str>,
    ) -> Result<HashSet<String>, (String, String)> {
        if self.policy.trusted_owner_roots.is_empty() {
            return Err((
                "UNTRUSTED_ROOT".to_string(),
                "no trusted_owner_roots configured in daemon policy (fail-closed)".to_string(),
            ));
        }
        let configured: HashSet<String> = self.policy.trusted_owner_roots.iter().cloned().collect();
        if let Some(expected) = expected_owner_did {
            if !configured.contains(expected) {
                return Err((
                    "UNTRUSTED_ROOT".to_string(),
                    format!(
                        "expected_owner_did '{}' is not in daemon policy trusted_owner_roots",
                        sanitize_audit_token(expected, 160)
                    ),
                ));
            }
            let mut narrowed = HashSet::with_capacity(1);
            narrowed.insert(expected.to_string());
            return Ok(narrowed);
        }
        Ok(configured)
    }

    /// Fetch and cryptographically verify a `did:webvh` `did.jsonl` log over SSRF-safe HTTPS
    /// (or explicit loopback HTTP when `allow_insecure_local_relay == true`).
    ///
    /// Returns `Ok(VerifiedDidLog)` for BOTH active and deactivated logs so callers using
    /// `WebvhKeyResolverV1` always observe deactivated DIDs fail-closed with zero stale cache.
    async fn fetch_verified_did_log(&self, did: &str) -> Result<VerifiedDidLog, &'static str> {
        let validated = validate_sender_webvh_url(did, self.allow_insecure_local_relay)?;

        let pinned_addrs = if validated.needs_dns_pin {
            let resolved = tokio::time::timeout(
                SENDER_DID_DNS_TIMEOUT,
                tokio::net::lookup_host((validated.host.as_str(), validated.port)),
            )
            .await
            .map_err(|_| "did:webvh DNS lookup timed out")?
            .map_err(|_| "did:webvh DNS lookup failed")?
            .collect::<Vec<SocketAddr>>();
            if resolved.is_empty() {
                return Err("did:webvh DNS returned no addresses");
            }
            if resolved.iter().any(|a| !is_globally_routable_ip(a.ip())) {
                return Err("did:webvh resolved to non-public address");
            }
            Some(resolved)
        } else {
            None
        };

        layr0_sdk::install_pq_tls_provider();
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(SENDER_DID_FETCH_TIMEOUT)
            .timeout(SENDER_DID_FETCH_TIMEOUT);
        if validated.is_https {
            builder = builder.min_tls_version(reqwest::tls::Version::TLS_1_3);
        }
        if let Some(ref addrs) = pinned_addrs {
            builder = builder.resolve_to_addrs(&validated.host, addrs);
        }
        let client = builder
            .build()
            .map_err(|_| "failed to construct did:webvh HTTP client")?;

        let mut resp = client
            .get(&validated.fetch_url)
            .header("Accept", "application/jsonl+json, text/plain")
            .send()
            .await
            .map_err(|_| "did:webvh HTTP fetch failed")?;
        let status = resp.status();
        if status.is_redirection() {
            return Err("did:webvh returned forbidden redirect");
        }
        if !status.is_success() {
            return Err("did:webvh HTTP fetch returned non-success status");
        }
        if resp
            .content_length()
            .is_some_and(|len| len > MAX_SENDER_DID_LOG_BYTES as u64)
        {
            return Err("did.jsonl exceeds size cap");
        }
        let mut raw = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|_| "did.jsonl body read failed")?
        {
            if chunk.len() > MAX_SENDER_DID_LOG_BYTES.saturating_sub(raw.len()) {
                return Err("did.jsonl exceeds size cap");
            }
            raw.extend_from_slice(&chunk);
        }
        let jsonl = String::from_utf8(raw).map_err(|_| "did.jsonl is not valid UTF-8")?;
        let now_ts = Utc::now().timestamp();
        verify_did_log(did, &jsonl, None, now_ts).map_err(|_| "did.jsonl verification failed")
    }

    /// Resolve verified `did:webvh` logs for `needed_dids` (pre-filtered `<= 4` path issuers)
    /// by combining operator-provisioned `<state_dir>/did_logs/*.jsonl`, fresh live SSRF-safe
    /// fetches, and (only when `policy.allow_inline_did_logs == true`) inline fallback (P1-1).
    ///
    /// Security invariants:
    /// - Caller-supplied inline `did_logs` NEVER suppress live `fetch_verified_did_log`.
    /// - Deactivated logs ALWAYS win across all sources and are never overridden by cached keys.
    /// - Live-fetched logs ALWAYS override stale inline snapshots (catching deactivation and rotation).
    async fn resolve_did_logs_for_dids(
        &self,
        needed_dids: &[String],
        inline_raw: &[String],
        wall_now: i64,
    ) -> Result<Vec<VerifiedDidLog>, (String, String)> {
        if !inline_raw.is_empty() && !self.policy.allow_inline_did_logs {
            return Err((
                "INLINE_DID_LOGS_DISABLED".to_string(),
                "caller-supplied inline did_logs are disabled by daemon policy (set allow_inline_did_logs=true only for explicit offline testing)"
                    .to_string(),
            ));
        }

        let local_logs = load_local_did_logs(self.state_dir(), wall_now)
            .map_err(|e| ("INVALID_DID_LOG".to_string(), e))?;
        let local_dids: HashSet<String> = local_logs.iter().map(|l| l.did().to_string()).collect();

        // Always fetch live for every DID on the verified chain path not pinned in
        // operator-owned `<state_dir>/did_logs/` — NEVER allow inline_raw to suppress live fetch!
        let mut live_logs = Vec::new();
        let mut fetches = 0usize;
        for did in needed_dids {
            if local_dids.contains(did) {
                continue;
            }
            if fetches >= layr0_sdk::delegation_v1::MAX_DELEGATION_DEPTH_V1 {
                break;
            }
            fetches += 1;
            if let Ok(log) = self.fetch_verified_did_log(did).await {
                live_logs.push(log);
            }
        }

        merge_verified_did_logs_with_live(
            local_logs,
            live_logs,
            inline_raw,
            self.policy.allow_inline_did_logs,
            wall_now,
        )
    }

    fn op_get_owner_delegation(&self, creds: PeerCredentials) -> AgentResponse {
        match load_local_owner_delegation(self.state_dir()) {
            Ok(opt_bundle) => {
                let bundle_json =
                    opt_bundle.and_then(|b| serde_json::to_string(&b.to_json_value()).ok());
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "get_owner_delegation",
                    "allowed",
                    Some(if bundle_json.is_some() {
                        "present=true"
                    } else {
                        "present=false"
                    }),
                );
                AgentResponse::OwnerDelegation {
                    bundle_json,
                    trusted_owner_roots: self.policy.trusted_owner_roots.clone(),
                }
            }
            Err((code, message)) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "get_owner_delegation",
                    "error",
                    Some(&sanitize_audit_token(&message, 200)),
                );
                AgentResponse::Error { code, message }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn op_send_authorized(
        &self,
        creds: PeerCredentials,
        peer_did: String,
        payload: Vec<u8>,
        sealed: Option<bool>,
        owner_delegation_json: Option<String>,
        owner_approval_json: Option<String>,
        attach_owner_delegation: bool,
        action_kind: Option<String>,
        action_payload_json: Option<String>,
        action_resource: Option<String>,
        action_amount_minor: Option<u64>,
        action_currency: Option<String>,
    ) -> AgentResponse {
        let bundle = match owner_delegation_json {
            Some(ref raw) => match parse_delegation_bundle_json(raw) {
                Ok(b) => Some(b),
                Err((code, message)) => {
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        "send_authorized",
                        "denied_invalid_delegation",
                        Some(&sanitize_audit_token(&message, 200)),
                    );
                    return AgentResponse::Error { code, message };
                }
            },
            None if attach_owner_delegation => {
                match load_local_owner_delegation(self.state_dir()) {
                    Ok(Some(b)) => Some(b),
                    Ok(None) => {
                        let msg = "attach_owner_delegation requested, but no <state_dir>/owner_delegation.json is configured"
                        .to_string();
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            "send_authorized",
                            "denied_missing_owner_delegation",
                            Some(&msg),
                        );
                        return AgentResponse::Error {
                            code: "missing_owner_delegation".to_string(),
                            message: msg,
                        };
                    }
                    Err((code, message)) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            "send_authorized",
                            "denied_invalid_delegation",
                            Some(&sanitize_audit_token(&message, 200)),
                        );
                        return AgentResponse::Error { code, message };
                    }
                }
            }
            None => None,
        };

        let approval = match owner_approval_json {
            Some(ref raw) => match parse_strict_approval_json(raw) {
                Ok(a) => Some(a),
                Err((code, message)) => {
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        "send_authorized",
                        "denied_invalid_approval",
                        Some(&sanitize_audit_token(&message, 200)),
                    );
                    return AgentResponse::Error { code, message };
                }
            },
            None => None,
        };

        // P2-3: `SendAuthorized` MUST ALWAYS carry a validated owner delegation bundle;
        // never fall back to an unauthorized plain send (which would falsely report
        // `owner_authorized: true` on orphan `action_*` or `owner_approval` fields).
        let Some(bundle) = bundle else {
            let msg = if approval.is_some() {
                "owner_approval requires owner_delegation (or attach_owner_delegation=true)"
            } else {
                "SendAuthorized / action_* parameters require owner_delegation (or attach_owner_delegation=true)"
            };
            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                "send_authorized",
                "denied_missing_owner_delegation",
                Some(msg),
            );
            return AgentResponse::Error {
                code: "missing_owner_delegation".to_string(),
                message: msg.to_string(),
            };
        };

        let wrapped = match encode_authorized_message_v1(
            &payload,
            &bundle,
            approval.as_ref(),
            action_kind.as_deref(),
            action_payload_json.as_deref(),
            action_resource.as_deref(),
            action_amount_minor,
            action_currency.as_deref(),
        ) {
            Ok(bytes) => bytes,
            Err((code, message)) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "send_authorized",
                    "denied_envelope",
                    Some(&sanitize_audit_token(&message, 200)),
                );
                return AgentResponse::Error { code, message };
            }
        };

        self.op_send(creds, peer_did, wrapped, sealed).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn op_verify_delegation_v1(
        &self,
        creds: PeerCredentials,
        leaf_json: String,
        parents_json: Vec<String>,
        did_logs: Vec<String>,
        expected_subject: Option<String>,
        expected_owner_did: Option<String>,
        clock_skew_secs: Option<u64>,
    ) -> AgentResponse {
        let trusted_roots = match self.effective_trusted_owner_roots(expected_owner_did.as_deref())
        {
            Ok(r) => r,
            Err((code, message)) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "verify_delegation_v1",
                    "denied",
                    Some(&format!("{code}: {}", sanitize_audit_token(&message, 160))),
                );
                return AgentResponse::Error { code, message };
            }
        };

        if parents_json.len() > MAX_PARENT_CANDIDATES_V1 {
            let message = format!(
                "parents array length ({}) exceeds maximum {MAX_PARENT_CANDIDATES_V1}",
                parents_json.len()
            );
            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                "verify_delegation_v1",
                "denied",
                Some(&message),
            );
            return AgentResponse::Error {
                code: "TOO_MANY_PARENT_PROOFS".to_string(),
                message,
            };
        }

        let leaf = match parse_delegation_v1_json_value(&leaf_json) {
            Ok(v) => v,
            Err(e) => {
                let code = e.code.as_str().to_string();
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "verify_delegation_v1",
                    "denied",
                    Some(&format!(
                        "{code}: {}",
                        sanitize_audit_token(&e.message, 160)
                    )),
                );
                return AgentResponse::Error {
                    code,
                    message: e.message,
                };
            }
        };

        let mut parents = Vec::with_capacity(parents_json.len());
        for raw_p in &parents_json {
            match parse_delegation_v1_json_value(raw_p) {
                Ok(v) => parents.push(v),
                Err(e) => {
                    let code = e.code.as_str().to_string();
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        "verify_delegation_v1",
                        "denied",
                        Some(&format!(
                            "{code}: {}",
                            sanitize_audit_token(&e.message, 160)
                        )),
                    );
                    return AgentResponse::Error {
                        code,
                        message: e.message,
                    };
                }
            }
        }

        // P1-3 + P2-4: Pre-validate schema, expected_subject, prf chain linkage (<= 4 hops),
        // window/scope attenuation, SELF_DELEGATION_FORBIDDEN, and trusted_roots membership
        // BEFORE performing ANY remote did:webvh HTTP fetch!
        let wall_ts = Utc::now().timestamp();
        let now = wall_ts.max(0) as u64;
        let prefiltered = match prefilter_delegation_chain_for_resolution(
            &leaf,
            &parents,
            &trusted_roots,
            expected_subject.as_deref(),
            now,
            clock_skew_secs,
        ) {
            Ok(p) => p,
            Err((code, message)) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "verify_delegation_v1",
                    "denied",
                    Some(&format!("{code}: {}", sanitize_audit_token(&message, 160))),
                );
                return AgentResponse::Error { code, message };
            }
        };

        let logs = match self
            .resolve_did_logs_for_dids(&prefiltered.path_issuer_dids, &did_logs, wall_ts)
            .await
        {
            Ok(l) => l,
            Err((code, message)) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "verify_delegation_v1",
                    "denied",
                    Some(&format!("{code}: {}", sanitize_audit_token(&message, 160))),
                );
                return AgentResponse::Error { code, message };
            }
        };

        let resolver = WebvhKeyResolverV1::new(&logs);
        let chain = match verify_delegation_chain(&VerifyDelegationChainV1Input {
            leaf: &leaf,
            parents: if parents.is_empty() {
                DelegationParentsV1::None
            } else {
                DelegationParentsV1::List(&parents)
            },
            resolve_issuer_key: &resolver,
            trusted_roots: &trusted_roots,
            now_unix_secs: now,
            clock_skew_secs,
            expected_subject: expected_subject.as_deref(),
        }) {
            Ok(c) => c,
            Err(e) => {
                let code = e.code.as_str().to_string();
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "verify_delegation_v1",
                    "denied",
                    Some(&format!(
                        "{code}: {}",
                        sanitize_audit_token(&e.message, 160)
                    )),
                );
                return AgentResponse::Error {
                    code,
                    message: e.message,
                };
            }
        };

        let summary = delegation_summary_json(&chain, now);
        let result_json = match serde_json::to_string(&summary) {
            Ok(s) => s,
            Err(e) => {
                return AgentResponse::Error {
                    code: "serialize_error".to_string(),
                    message: e.to_string(),
                };
            }
        };
        let _ = self.audit.record(
            creds.pid,
            creds.uid,
            "verify_delegation_v1",
            "allowed",
            Some(&format!(
                "owner={} subject={} depth={}",
                sanitize_audit_token(chain.root_owner_did(), 120),
                sanitize_audit_token(chain.subject_did(), 120),
                chain.depth()
            )),
        );
        AgentResponse::DelegationVerified { result_json }
    }

    #[allow(clippy::too_many_arguments)]
    async fn op_verify_approval_v1(
        &self,
        creds: PeerCredentials,
        approval_json: String,
        leaf_json: String,
        parents_json: Vec<String>,
        did_logs: Vec<String>,
        action_kind: String,
        action_digest: Option<String>,
        action_payload_json: Option<String>,
        expected_agent_did: Option<String>,
        expected_owner_did: Option<String>,
        action_resource: Option<String>,
        action_amount_minor: Option<u64>,
        action_currency: Option<String>,
        clock_skew_secs: Option<u64>,
    ) -> AgentResponse {
        let trusted_roots = match self.effective_trusted_owner_roots(expected_owner_did.as_deref())
        {
            Ok(r) => r,
            Err((code, message)) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "verify_approval_v1",
                    "denied",
                    Some(&format!("{code}: {}", sanitize_audit_token(&message, 160))),
                );
                return AgentResponse::Error { code, message };
            }
        };

        let expected_digest = match (action_digest, action_payload_json) {
            (Some(d), None) => d,
            (None, Some(raw_payload)) => {
                if raw_payload.len() as u64 > MAX_ACTION_PAYLOAD_BYTES {
                    return AgentResponse::Error {
                        code: "RECORD_TOO_LARGE".to_string(),
                        message: format!(
                            "action_payload exceeds maximum {MAX_ACTION_PAYLOAD_BYTES} bytes"
                        ),
                    };
                }
                let parsed = match parse_json_no_duplicate_keys(&raw_payload) {
                    Ok(v) => v,
                    Err(e) => {
                        return AgentResponse::Error {
                            code: "INVALID_JSON".to_string(),
                            message: format!("invalid action_payload JSON: {e}"),
                        };
                    }
                };
                match compute_action_digest_v1(&parsed) {
                    Ok(d) => d,
                    Err(e) => {
                        return AgentResponse::Error {
                            code: "INVALID_DIGEST".to_string(),
                            message: format!("action_payload JCS digest failed: {e}"),
                        };
                    }
                }
            }
            _ => {
                return AgentResponse::Error {
                    code: "INVALID_DIGEST".to_string(),
                    message: "supply exactly one of action_digest or action_payload".to_string(),
                };
            }
        };

        if parents_json.len() > MAX_PARENT_CANDIDATES_V1 {
            return AgentResponse::Error {
                code: "TOO_MANY_PARENT_PROOFS".to_string(),
                message: format!(
                    "parents array length ({}) exceeds maximum {MAX_PARENT_CANDIDATES_V1}",
                    parents_json.len()
                ),
            };
        }

        let approval = match parse_approval_v1_json_value(&approval_json) {
            Ok(v) => v,
            Err(e) => {
                let code = e.code.as_str().to_string();
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "verify_approval_v1",
                    "denied",
                    Some(&format!(
                        "{code}: {}",
                        sanitize_audit_token(&e.message, 160)
                    )),
                );
                return AgentResponse::Error {
                    code,
                    message: e.message,
                };
            }
        };

        let leaf = match parse_delegation_v1_json_value(&leaf_json) {
            Ok(v) => v,
            Err(e) => {
                let code = e.code.as_str().to_string();
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "verify_approval_v1",
                    "denied",
                    Some(&format!(
                        "{code}: {}",
                        sanitize_audit_token(&e.message, 160)
                    )),
                );
                return AgentResponse::Error {
                    code,
                    message: e.message,
                };
            }
        };

        let mut parents = Vec::with_capacity(parents_json.len());
        for raw_p in &parents_json {
            match parse_delegation_v1_json_value(raw_p) {
                Ok(v) => parents.push(v),
                Err(e) => {
                    let code = e.code.as_str().to_string();
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        "verify_approval_v1",
                        "denied",
                        Some(&format!(
                            "{code}: {}",
                            sanitize_audit_token(&e.message, 160)
                        )),
                    );
                    return AgentResponse::Error {
                        code,
                        message: e.message,
                    };
                }
            }
        }

        // P1-3 + P2-4: Pre-validate delegation chain AND approval bindings/self-delegation/
        // trusted-root membership BEFORE triggering ANY remote did:webvh HTTP fetch!
        let wall_ts = Utc::now().timestamp();
        let now = wall_ts.max(0) as u64;
        let prefiltered = match prefilter_delegation_chain_for_resolution(
            &leaf,
            &parents,
            &trusted_roots,
            expected_agent_did.as_deref(),
            now,
            clock_skew_secs,
        ) {
            Ok(p) => p,
            Err((code, message)) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "verify_approval_v1",
                    "denied",
                    Some(&format!("{code}: {}", sanitize_audit_token(&message, 160))),
                );
                return AgentResponse::Error { code, message };
            }
        };
        if let Err((code, message)) = prefilter_approval_for_resolution(
            &approval,
            &prefiltered,
            &action_kind,
            &expected_digest,
            expected_agent_did.as_deref(),
            now,
            clock_skew_secs,
        ) {
            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                "verify_approval_v1",
                "denied",
                Some(&format!("{code}: {}", sanitize_audit_token(&message, 160))),
            );
            return AgentResponse::Error { code, message };
        }

        let logs = match self
            .resolve_did_logs_for_dids(&prefiltered.path_issuer_dids, &did_logs, wall_ts)
            .await
        {
            Ok(l) => l,
            Err((code, message)) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "verify_approval_v1",
                    "denied",
                    Some(&format!("{code}: {}", sanitize_audit_token(&message, 160))),
                );
                return AgentResponse::Error { code, message };
            }
        };

        let resolver = WebvhKeyResolverV1::new(&logs);
        let chain = match verify_delegation_chain(&VerifyDelegationChainV1Input {
            leaf: &leaf,
            parents: if parents.is_empty() {
                DelegationParentsV1::None
            } else {
                DelegationParentsV1::List(&parents)
            },
            resolve_issuer_key: &resolver,
            trusted_roots: &trusted_roots,
            now_unix_secs: now,
            clock_skew_secs,
            expected_subject: expected_agent_did.as_deref(),
        }) {
            Ok(c) => c,
            Err(e) => {
                let code = e.code.as_str().to_string();
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "verify_approval_v1",
                    "denied",
                    Some(&format!(
                        "{code}: {}",
                        sanitize_audit_token(&e.message, 160)
                    )),
                );
                return AgentResponse::Error {
                    code,
                    message: e.message,
                };
            }
        };

        // Verify ALL bindings, scope authority, time window, AND pure ML-DSA-65 owner signature
        // BEFORE consulting or mutating `self.approval_nonces` so forged approvals can NEVER
        // consume, poison, or probe the single-use nonce store!
        let empty_nonces = HashSet::new();
        let verified = match verify_owner_approval(&VerifyOwnerApprovalV1Input {
            approval: &approval,
            verified_delegation: &chain,
            resolve_owner_key: &resolver,
            expected_action_kind: &action_kind,
            expected_action_digest: &expected_digest,
            expected_agent_did: expected_agent_did.as_deref(),
            action_resource: action_resource.as_deref(),
            action_amount_minor,
            action_currency: action_currency.as_deref(),
            now_unix_secs: now,
            clock_skew_secs,
            used_nonces: &empty_nonces,
        }) {
            Ok(v) => v,
            Err(e) => {
                let code = e.code.as_str().to_string();
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "verify_approval_v1",
                    "denied",
                    Some(&format!(
                        "{code}: {}",
                        sanitize_audit_token(&e.message, 160)
                    )),
                );
                return AgentResponse::Error {
                    code,
                    message: e.message,
                };
            }
        };

        // Atomically check-and-consume `approval.nonce` + persist `<state_dir>/approval_nonces.cbor`
        // under mutex ONLY AFTER cryptographic verification succeeded!
        let nonce_res = self.approval_nonces.lock().consume_and_persist(
            verified.owner_did(),
            verified.nonce(),
            verified.approval().payload.expires_at,
            now,
        );
        if let Err(err) = nonce_res {
            let (code, message) = match err {
                ApprovalNonceError::ReplayedNonce => (
                    "REPLAYED_NONCE".to_string(),
                    format!(
                        "approval nonce '{}' has already been consumed",
                        verified.nonce()
                    ),
                ),
                ApprovalNonceError::CapacityExceeded { max } => (
                    "CAPACITY_EXCEEDED".to_string(),
                    format!("approval nonce store at capacity ({max} unexpired entries)"),
                ),
                ApprovalNonceError::Persistence(msg) => (
                    "NONCE_PERSISTENCE_FAILED".to_string(),
                    format!("failed to persist approval nonce store: {msg}"),
                ),
            };
            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                "verify_approval_v1",
                "denied_nonce",
                Some(&format!("{code}: {}", sanitize_audit_token(&message, 160))),
            );
            return AgentResponse::Error { code, message };
        }

        let summary = approval_summary_json(
            &verified,
            &chain,
            now,
            action_resource.as_deref(),
            action_amount_minor,
            action_currency.as_deref(),
        );
        let result_json = match serde_json::to_string(&summary) {
            Ok(s) => s,
            Err(e) => {
                return AgentResponse::Error {
                    code: "serialize_error".to_string(),
                    message: e.to_string(),
                };
            }
        };
        let _ = self.audit.record(
            creds.pid,
            creds.uid,
            "verify_approval_v1",
            "allowed",
            Some(&format!(
                "owner={} agent={} action={} nonce={}",
                sanitize_audit_token(verified.owner_did(), 120),
                sanitize_audit_token(verified.agent_did(), 120),
                sanitize_audit_token(verified.action_kind(), 64),
                sanitize_audit_token(verified.nonce(), 64)
            )),
        );
        AgentResponse::ApprovalVerified { result_json }
    }

    /// Automatically inspect an inbound decrypted peer message for a
    /// `layr0-authorized-message-v1` envelope. Ordinary messages without the envelope
    /// pass through 100% untouched. Authorized envelopes are unwrapped and verified
    /// against `policy.trusted_owner_roots`, `expected_subject == msg.from_did`, and
    /// `WebvhKeyResolverV1` (consuming any valid approval nonce atomically).
    async fn verify_inbound_owner_auth(&self, mut msg: DaemonInboxMessage) -> DaemonInboxMessage {
        let decoded = match try_decode_authorized_message_v1(&msg.payload) {
            Ok(None) => return msg,
            Ok(Some(d)) => d,
            Err((code, reason)) => {
                let err_val = serde_json::json!({
                    "valid": false,
                    "error_code": code,
                    "error": sanitize_audit_token(&reason, 256),
                });
                msg.owner_auth_json = serde_json::to_string(&err_val).ok();
                return msg;
            }
        };

        msg.payload = decoded.inner_payload.clone();

        let trusted_roots = match self.effective_trusted_owner_roots(None) {
            Ok(r) => r,
            Err((code, reason)) => {
                let err_val = serde_json::json!({
                    "valid": false,
                    "error_code": code,
                    "error": sanitize_audit_token(&reason, 256),
                });
                msg.owner_auth_json = serde_json::to_string(&err_val).ok();
                return msg;
            }
        };

        // P1-3 + P2-4: Pre-validate delegation chain (schema, expected_subject == msg.from_did,
        // prf chain <= 4 hops, window/scope attenuation, SELF_DELEGATION_FORBIDDEN, and
        // trusted_roots membership) BEFORE any remote did:webvh HTTP fetch!
        let wall_ts = Utc::now().timestamp();
        let now = wall_ts.max(0) as u64;
        let prefiltered = match prefilter_delegation_chain_for_resolution(
            &decoded.owner_delegation.leaf,
            &decoded.owner_delegation.parents,
            &trusted_roots,
            Some(msg.from_did.as_str()),
            now,
            None,
        ) {
            Ok(p) => p,
            Err((code, reason)) => {
                let err_val = serde_json::json!({
                    "valid": false,
                    "error_code": code,
                    "error": sanitize_audit_token(&reason, 256),
                });
                msg.owner_auth_json = serde_json::to_string(&err_val).ok();
                return msg;
            }
        };

        // P0-1: When owner_approval is present, bind expected_action_digest, action_resource,
        // action_amount_minor, and action_currency STRICTLY to `decoded.inner_payload` and
        // `local_did` BEFORE performing any remote fetch or nonce mutation!
        let local_did = self.identity.read().await.did().to_string();
        let bound_approval_ctx = if let Some(ref appr) = decoded.owner_approval {
            let ctx = match bind_inbound_approval_context(&decoded, &local_did) {
                Ok(c) => c,
                Err((code, reason)) => {
                    let err_val = serde_json::json!({
                        "valid": false,
                        "error_code": code,
                        "error": sanitize_audit_token(&reason, 256),
                    });
                    msg.owner_auth_json = serde_json::to_string(&err_val).ok();
                    return msg;
                }
            };
            if let Err((code, reason)) = prefilter_approval_for_resolution(
                appr,
                &prefiltered,
                &ctx.action_kind,
                &ctx.expected_action_digest,
                Some(msg.from_did.as_str()),
                now,
                None,
            ) {
                let err_val = serde_json::json!({
                    "valid": false,
                    "error_code": code,
                    "error": sanitize_audit_token(&reason, 256),
                });
                msg.owner_auth_json = serde_json::to_string(&err_val).ok();
                return msg;
            }
            Some(ctx)
        } else {
            None
        };

        let logs = match self
            .resolve_did_logs_for_dids(&prefiltered.path_issuer_dids, &[], wall_ts)
            .await
        {
            Ok(l) => l,
            Err((code, reason)) => {
                let err_val = serde_json::json!({
                    "valid": false,
                    "error_code": code,
                    "error": sanitize_audit_token(&reason, 256),
                });
                msg.owner_auth_json = serde_json::to_string(&err_val).ok();
                return msg;
            }
        };

        let resolver = WebvhKeyResolverV1::new(&logs);
        let chain = match verify_delegation_chain(&VerifyDelegationChainV1Input {
            leaf: &decoded.owner_delegation.leaf,
            parents: if decoded.owner_delegation.parents.is_empty() {
                DelegationParentsV1::None
            } else {
                DelegationParentsV1::List(&decoded.owner_delegation.parents)
            },
            resolve_issuer_key: &resolver,
            trusted_roots: &trusted_roots,
            now_unix_secs: now,
            clock_skew_secs: None,
            expected_subject: Some(msg.from_did.as_str()),
        }) {
            Ok(c) => c,
            Err(e) => {
                let err_val = serde_json::json!({
                    "valid": false,
                    "error_code": e.code.as_str(),
                    "error": sanitize_audit_token(&e.message, 256),
                });
                msg.owner_auth_json = serde_json::to_string(&err_val).ok();
                return msg;
            }
        };

        let (Some(ref appr), Some(bound_ctx)) = (&decoded.owner_approval, bound_approval_ctx)
        else {
            let summary = delegation_summary_json(&chain, now);
            msg.owner_auth_json = serde_json::to_string(&summary).ok();
            return msg;
        };

        let empty_nonces = HashSet::new();
        let verified = match verify_owner_approval(&VerifyOwnerApprovalV1Input {
            approval: appr,
            verified_delegation: &chain,
            resolve_owner_key: &resolver,
            expected_action_kind: &bound_ctx.action_kind,
            expected_action_digest: &bound_ctx.expected_action_digest,
            expected_agent_did: Some(msg.from_did.as_str()),
            action_resource: bound_ctx.bound_resource.as_deref(),
            action_amount_minor: bound_ctx.bound_amount_minor,
            action_currency: bound_ctx.bound_currency.as_deref(),
            now_unix_secs: now,
            clock_skew_secs: None,
            used_nonces: &empty_nonces,
        }) {
            Ok(v) => v,
            Err(e) => {
                let err_val = serde_json::json!({
                    "valid": false,
                    "error_code": e.code.as_str(),
                    "error": sanitize_audit_token(&e.message, 256),
                    "delegation": delegation_summary_json(&chain, now),
                });
                msg.owner_auth_json = serde_json::to_string(&err_val).ok();
                return msg;
            }
        };

        if let Err(err) = self.approval_nonces.lock().consume_and_persist(
            verified.owner_did(),
            verified.nonce(),
            verified.approval().payload.expires_at,
            now,
        ) {
            let code = match err {
                ApprovalNonceError::ReplayedNonce => "REPLAYED_NONCE",
                ApprovalNonceError::CapacityExceeded { .. } => "CAPACITY_EXCEEDED",
                ApprovalNonceError::Persistence(_) => "NONCE_PERSISTENCE_FAILED",
            };
            let err_val = serde_json::json!({
                "valid": false,
                "error_code": code,
                "error": sanitize_audit_token(&err.to_string(), 256),
                "delegation": delegation_summary_json(&chain, now),
            });
            msg.owner_auth_json = serde_json::to_string(&err_val).ok();
            return msg;
        }

        let summary = approval_summary_json(
            &verified,
            &chain,
            now,
            bound_ctx.bound_resource.as_deref(),
            bound_ctx.bound_amount_minor,
            bound_ctx.bound_currency.as_deref(),
        );
        msg.owner_auth_json = serde_json::to_string(&summary).ok();
        msg
    }
}

/// Bind a Unix domain socket safely (P2 #5 / Round-2 P2-1):
/// 1. If the parent directory does NOT exist, create it (`0750` for cross-UID `0660` sockets,
///    `0700` for private `0600` sockets). If it ALREADY exists, NEVER mutate (`chmod`) its
///    permissions — instead validate owner (`geteuid()` or `root`) and reject unsafe world/group
///    write bits (allowing root-owned sticky dirs like `/tmp` and `allowed_gids`).
/// 2. If `path` already exists, inspect `symlink_metadata`: refuse to unlink
///    unless it is genuinely a Unix domain socket (never unlink regular files or symlinks!).
/// 3. Bind under a process-wide mutex-guarded `umask` (`0o077` for `0600`, `0o007` for `0660`)
///    so the socket inode is NEVER momentarily world-readable between `bind` and `chmod`,
///    without stripping owner execute (`0o100`) from concurrent directory creations.
fn bind_unix_socket_safely(
    path: &Path,
    mode: u32,
    allowed_gids: &[u32],
) -> Result<UnixListener, CustodyError> {
    if let Some(parent) = path.parent() {
        ensure_or_validate_socket_parent_dir(parent, mode, allowed_gids)?;
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if !meta.file_type().is_socket() {
                    return Err(CustodyError::Io(format!(
                        "refusing to unlink non-socket path {}",
                        path.display()
                    )));
                }
            }
            #[cfg(not(unix))]
            let _ = meta;
            fs::remove_file(path).map_err(|e| {
                CustodyError::Io(format!("remove stale socket {}: {e}", path.display()))
            })?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CustodyError::Io(format!(
                "lstat socket path {}: {e}",
                path.display()
            )));
        }
    }

    #[cfg(unix)]
    let listener = {
        use std::os::unix::fs::PermissionsExt;
        struct UmaskGuard(libc::mode_t);
        impl Drop for UmaskGuard {
            fn drop(&mut self) {
                unsafe {
                    libc::umask(self.0);
                }
            }
        }

        let _lock = UMASK_BIND_LOCK.lock();
        // Mask group/other bits (`0o077` for `0600`, `0o007` for `0660`) without stripping
        // owner execute (`0o100`), so concurrent `mkdir`/`TempDir` calls on other threads
        // never create unsearchable `0600` directories while still guaranteeing zero group/other
        // exposure between `bind()` and `set_permissions()`.
        let bind_umask: libc::mode_t = if mode == 0o660 { 0o007 } else { 0o077 };
        let prev = unsafe { libc::umask(bind_umask) };
        let _guard = UmaskGuard(prev);
        let listener = UnixListener::bind(path)
            .map_err(|e| CustodyError::Io(format!("bind Unix socket {}: {e}", path.display())))?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| CustodyError::Io(format!("chmod socket {}: {e}", path.display())))?;
        listener
    };

    #[cfg(not(unix))]
    let listener = {
        let _ = mode;
        UnixListener::bind(path)
            .map_err(|e| CustodyError::Io(format!("bind Unix socket {}: {e}", path.display())))?
    };

    Ok(listener)
}

/// Ensure a socket's parent directory exists with safe permissions WITHOUT mutating
/// permissions on pre-existing directories (e.g. `/run/layr0` `0750` or `/tmp` `1777`).
fn ensure_or_validate_socket_parent_dir(
    parent: &Path,
    socket_mode: u32,
    allowed_gids: &[u32],
) -> Result<(), CustodyError> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|e| {
            CustodyError::Io(format!("create socket dir {}: {e}", parent.display()))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = if socket_mode == 0o660 { 0o750 } else { 0o700 };
            fs::set_permissions(parent, fs::Permissions::from_mode(dir_mode)).map_err(|e| {
                CustodyError::Io(format!("chmod new socket dir {}: {e}", parent.display()))
            })?;
        }
        #[cfg(not(unix))]
        let _ = (socket_mode, allowed_gids);
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(parent)
            .map_err(|e| CustodyError::Io(format!("stat socket dir {}: {e}", parent.display())))?;
        if !meta.is_dir() {
            return Err(CustodyError::Io(format!(
                "socket parent {} is not a directory",
                parent.display()
            )));
        }
        let my_uid = unsafe { libc::geteuid() };
        let owner = meta.uid();
        let group = meta.gid();
        let dir_mode = meta.mode() & 0o7777;
        let sticky = (dir_mode & 0o1000) != 0;

        if owner != my_uid && owner != 0 {
            return Err(CustodyError::InsecurePermissions {
                path: parent.display().to_string(),
                mode: dir_mode,
            });
        }
        if (dir_mode & 0o002) != 0 && !(sticky && owner == 0) {
            return Err(CustodyError::InsecurePermissions {
                path: parent.display().to_string(),
                mode: dir_mode,
            });
        }
        if (dir_mode & 0o020) != 0 && !(sticky && owner == 0) && !allowed_gids.contains(&group) {
            return Err(CustodyError::InsecurePermissions {
                path: parent.display().to_string(),
                mode: dir_mode,
            });
        }
        let _ = socket_mode;
    }
    #[cfg(not(unix))]
    let _ = (socket_mode, allowed_gids);
    Ok(())
}

/// Handle to a running [`AgentDaemon`] background server; cleans up on shutdown.
pub struct DaemonHandle {
    pub daemon: Arc<AgentDaemon>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl DaemonHandle {
    pub fn socket_path(&self) -> &Path {
        self.daemon.socket_path()
    }

    pub fn operator_socket_path(&self) -> &Path {
        self.daemon.operator_socket_path()
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.daemon.listen_addr()
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            task.abort();
            let _ = task.await;
        }
        let _ = fs::remove_file(self.daemon.socket_path());
        let _ = fs::remove_file(self.daemon.operator_socket_path());
    }
}

async fn send_response(stream: &mut UnixStream, resp: &AgentResponse) -> std::io::Result<()> {
    let mut out = Vec::new();
    ciborium::into_writer(resp, &mut out)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_cbor_frame(stream, &out).await
}

fn sanitize_audit_token(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(max_chars.min(input.len()));
    for ch in input.chars() {
        if out.len() >= max_chars {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn load_persisted_peers(state_dir: &Path, sm: &SessionManager) -> Vec<PersistedPeerBookEntry> {
    let path = state_dir.join("peers.cbor");
    if !path.exists() {
        return Vec::new();
    }
    match fs::read(&path)
        .ok()
        .and_then(|bytes| ciborium::from_reader::<PersistedPeerState, _>(bytes.as_slice()).ok())
    {
        Some(persisted) => {
            persisted.import_into(sm);
            tracing::info!(
                pins = persisted.pins.len(),
                peers = persisted.peers.len(),
                v2_counter = persisted.v2_handshake_counter,
                "restored persisted wire-v2 pins, peers, and handshake counter from peers.cbor"
            );
            persisted.peers
        }
        None => {
            tracing::warn!(
                path = %path.display(),
                "failed to decode peers.cbor; continuing with empty pin table"
            );
            Vec::new()
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ValidatedSenderWebvhUrl {
    fetch_url: String,
    host: String,
    port: u16,
    is_https: bool,
    needs_dns_pin: bool,
}

/// Strictly validate a `did:webvh` sender identifier and its derived `did.jsonl` URL (P2-3):
/// rejects control chars, whitespace, userinfo (`@`), queries (`?`), fragments (`#`),
/// backslashes (`\`), path traversal (`..` / `%2e` / `%2f` / `%5c`), and non-public hosts/IPs.
fn validate_sender_webvh_url(
    sender_did: &str,
    allow_insecure_local_relay: bool,
) -> Result<ValidatedSenderWebvhUrl, &'static str> {
    if sender_did.is_empty()
        || sender_did
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '?' | '#' | '\\'))
    {
        return Err("sealed_pq_v1 sender DID contains forbidden URL characters");
    }

    let parsed = ParsedWebvhDid::parse(sender_did)
        .map_err(|_| "sealed_pq_v1 sender DID is not a valid did:webvh")?;

    let host_lower = parsed.host_encoded.to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower.contains('@')
        || host_lower.contains('?')
        || host_lower.contains('#')
        || host_lower.contains('/')
        || host_lower.contains('\\')
        || host_lower.contains("..")
        || host_lower.contains("%40")
        || host_lower.contains("%3f")
        || host_lower.contains("%23")
        || host_lower.contains("%2f")
        || host_lower.contains("%5c")
    {
        return Err("sealed_pq_v1 sender did:webvh host contains forbidden characters");
    }

    for seg in &parsed.path_segments {
        let seg_lower = seg.to_ascii_lowercase();
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.contains('/')
            || seg.contains('\\')
            || seg.contains('@')
            || seg.contains('?')
            || seg.contains('#')
            || seg_lower.contains("..")
            || seg_lower.contains("%2e")
            || seg_lower.contains("%2f")
            || seg_lower.contains("%5c")
        {
            return Err("sealed_pq_v1 sender did:webvh path segment is invalid");
        }
    }

    let https_url = parsed.to_https_log_url();
    let url = reqwest::Url::parse(&https_url)
        .map_err(|_| "sealed_pq_v1 sender did:webvh URL is invalid")?;

    if url.scheme() != "https" {
        return Err("sealed_pq_v1 sender did:webvh URL must use https");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("sealed_pq_v1 sender did:webvh URL must not contain userinfo");
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("sealed_pq_v1 sender did:webvh URL must not contain query or fragment");
    }
    let path = url.path();
    if !path.ends_with("/did.jsonl") || path.contains("..") || path.contains('\\') {
        return Err("sealed_pq_v1 sender did:webvh URL path is invalid");
    }

    let host = url
        .host_str()
        .map(str::to_ascii_lowercase)
        .filter(|h| !h.is_empty())
        .ok_or("sealed_pq_v1 sender did:webvh missing host")?;
    let port = url.port_or_known_default().unwrap_or(443);

    let ip_literal = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .ok();

    if let Some(ip) = ip_literal {
        if ip.is_loopback() {
            if !allow_insecure_local_relay {
                return Err("sealed_pq_v1 sender did:webvh loopback blocked by SSRF policy");
            }
            let http_url = https_url.replacen("https://", "http://", 1);
            Ok(ValidatedSenderWebvhUrl {
                fetch_url: http_url,
                host,
                port,
                is_https: false,
                needs_dns_pin: false,
            })
        } else if is_globally_routable_ip(ip) {
            Ok(ValidatedSenderWebvhUrl {
                fetch_url: https_url,
                host,
                port,
                is_https: true,
                needs_dns_pin: false,
            })
        } else {
            Err("sealed_pq_v1 sender did:webvh IP blocked by SSRF policy")
        }
    } else {
        let lower = host.trim_end_matches('.');
        if lower.is_empty()
            || !lower.contains('.')
            || matches!(
                lower,
                "localhost" | "ip6-localhost" | "ip6-loopback" | "metadata.google.internal"
            )
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal")
            || lower.ends_with(".home.arpa")
            || lower.ends_with(".localdomain")
        {
            return Err("sealed_pq_v1 sender did:webvh hostname blocked by SSRF policy");
        }
        Ok(ValidatedSenderWebvhUrl {
            fetch_url: https_url,
            host,
            port,
            is_https: true,
            needs_dns_pin: true,
        })
    }
}

#[cfg(test)]
mod relay_handshake_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2_3_validate_sender_webvh_url_rejects_injection_and_ssrf() {
        let valid_scid = layr0_sdk::webvh::sha256_multihash_b58(b"p2-3-test-scid");

        // Valid public domain DID passes.
        let ok = validate_sender_webvh_url(
            &format!("did:webvh:{valid_scid}:agents.example.com:alice"),
            false,
        )
        .expect("public did:webvh should validate");
        assert_eq!(ok.fetch_url, "https://agents.example.com/alice/did.jsonl");
        assert_eq!(ok.host, "agents.example.com");
        assert!(ok.is_https);
        assert!(ok.needs_dns_pin);

        // Embedded userinfo `@`, query `?`, fragment `#`, backslash, control chars, whitespace,
        // and path traversal (`..`, `%2e%2e`, `%2f`) MUST all fail closed.
        let bad_dids = [
            format!("did:webvh:{valid_scid}:user@agents.example.com:alice"),
            format!("did:webvh:{valid_scid}:user%40agents.example.com:alice"),
            format!("did:webvh:{valid_scid}:agents.example.com:alice?foo=bar"),
            format!("did:webvh:{valid_scid}:agents.example.com:alice#frag"),
            format!("did:webvh:{valid_scid}:agents.example.com:..:secret"),
            format!("did:webvh:{valid_scid}:agents.example.com:%2e%2e:secret"),
            format!("did:webvh:{valid_scid}:agents.example.com:a%2fb"),
            format!("did:webvh:{valid_scid}:agents.example.com:a\\b"),
            format!("did:webvh:{valid_scid}:agents.example.com:alice\n"),
            format!("did:webvh:{valid_scid}:agents.example.com:alice bob"),
            format!("did:webvh:{valid_scid}:127.0.0.1:alice"),
            format!("did:webvh:{valid_scid}:169.254.169.254:latest"),
            format!("did:webvh:{valid_scid}:metadata.google.internal:alice"),
            format!("did:webvh:{valid_scid}:printer.local:alice"),
        ];
        for did in &bad_dids {
            assert!(
                validate_sender_webvh_url(did, false).is_err(),
                "malicious/SSRF sender DID must be rejected: {did}"
            );
        }

        // Loopback is allowed ONLY when allow_insecure_local_relay == true.
        let local = validate_sender_webvh_url(
            &format!("did:webvh:{valid_scid}:127.0.0.1%3A9999:alice"),
            true,
        )
        .expect("loopback allowed in explicit local-relay mode");
        assert!(!local.is_https);
        assert_eq!(local.port, 9999);
        assert_eq!(local.fetch_url, "http://127.0.0.1:9999/alice/did.jsonl");
    }

    const ALICE: &str = "did:webvh:QmAlice:example.test:agents:alice";
    const BOB: &str = "did:webvh:QmBob:example.test:agents:bob";
    const DENIED: &str = "did:webvh:QmMallory:example.test:agents:mallory";

    async fn test_daemon() -> (tempfile::TempDir, Arc<AgentDaemon>) {
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        CustodyIdentity::create_and_persist(
            &lock,
            &crate::custody::InitIdentityOptions {
                host: "example.test".to_string(),
                path_segments: vec!["agents".to_string(), "daemon".to_string()],
                with_legacy_ed25519: true,
                accept_weak_custody: true,
                force: true,
                allowed_client_uids: Vec::new(),
            },
        )
        .unwrap();
        drop(lock);
        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{ALICE}\", \"{BOB}\"]\n"),
        )
        .unwrap();
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        (dir, daemon)
    }

    /// Remote end of a UDP session, driven by hand against `handle_udp_packet`.
    struct RemotePeer {
        sm: SessionManager,
        public: x25519_dalek::PublicKey,
        socket: UdpSocket,
        daemon_id: PeerId,
    }

    impl RemotePeer {
        async fn new() -> Self {
            let identity = layr0_core::identity::IdentityKeypair::generate();
            Self {
                public: *identity.public_key(),
                sm: SessionManager::new(identity),
                socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                daemon_id: PeerId(0),
            }
        }

        fn addr(&self) -> SocketAddr {
            self.socket.local_addr().unwrap()
        }

        fn init(&self, daemon: &AgentDaemon) -> Vec<u8> {
            let _ = self.sm.remove_peer(self.daemon_id);
            let secret = x25519_dalek::StaticSecret::from(*daemon.x25519_secret_bytes);
            self.sm
                .initiate_v2_handshake(
                    &x25519_dalek::PublicKey::from(&secret),
                    self.daemon_id,
                    OversightMode::Autonomous,
                    WIRE_VERSIONS_V1_V2,
                    None,
                )
                .unwrap()
        }

        /// Full handshake through the daemon's UDP handler.
        async fn handshake(&self, daemon: &AgentDaemon) {
            daemon
                .handle_udp_packet(&self.init(daemon), self.addr())
                .await;
            let mut buf = vec![0u8; 65_536];
            let n = tokio::time::timeout(Duration::from_secs(5), self.socket.recv(&mut buf))
                .await
                .expect("daemon must answer the handshake")
                .unwrap();
            self.sm.complete_v2_handshake_resp(&buf[..n], None).unwrap();
        }

        /// Handshake admitted directly under `peer_id`, bypassing `Connect`.
        fn handshake_as(&self, daemon: &AgentDaemon, peer_id: PeerId) {
            let resp = daemon
                .session_manager
                .accept_v2_handshake_init(
                    &self.init(daemon),
                    &self.public,
                    peer_id,
                    None,
                    OversightMode::Autonomous,
                    None,
                )
                .unwrap();
            self.sm.complete_v2_handshake_resp(&resp, None).unwrap();
        }

        fn encrypt(&self, payload: &[u8]) -> Vec<Vec<u8>> {
            self.sm
                .prepare_outbound_fragmented(self.daemon_id, payload, RELAY_FRAGMENT_BUDGET)
                .unwrap()
                .iter()
                .map(|p| p.as_bytes().to_vec())
                .collect()
        }

        async fn send(&self, daemon: &AgentDaemon, payload: &[u8]) {
            for packet in self.encrypt(payload) {
                daemon.handle_udp_packet(&packet, self.addr()).await;
            }
        }
    }

    async fn register(daemon: &AgentDaemon, did: &str, public: &x25519_dalek::PublicKey) -> PeerId {
        match connect(daemon, did, public, None).await {
            AgentResponse::Connected { peer_id, .. } => PeerId(peer_id),
            other => panic!("expected Connected, got {other:?}"),
        }
    }

    async fn connect(
        daemon: &AgentDaemon,
        did: &str,
        public: &x25519_dalek::PublicKey,
        peer_addr: Option<SocketAddr>,
    ) -> AgentResponse {
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };
        let op = AgentOp::Connect {
            peer_did: did.to_string(),
            peer_x25519_pub_b64: BASE64_STANDARD.encode(public.as_bytes()),
            peer_wire_versions: vec![2, 1],
            peer_addr: peer_addr.map(|a| a.to_string()),
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
        };
        daemon.handle_op_with_creds(creds, op).await
    }

    fn drain(daemon: &AgentDaemon) -> Vec<(String, Vec<u8>)> {
        daemon
            .inbound_queue
            .lock()
            .drain(..)
            .map(|m| (m.from_did, m.payload))
            .collect()
    }

    fn has_session(daemon: &AgentDaemon, peer_id: PeerId) -> bool {
        daemon.session_manager.peer_session_state(peer_id).is_some()
    }

    #[tokio::test]
    async fn udp_data_without_did_mapping_is_dropped_and_session_retired() {
        let (_dir, daemon) = test_daemon().await;
        let peer_id = PeerId(77);
        let fragmented = vec![0x5a; 200_000];
        for payload in [b"hello".as_slice(), fragmented.as_slice()] {
            let remote = RemotePeer::new().await;
            remote.handshake_as(&daemon, peer_id);
            assert!(has_session(&daemon, peer_id));

            remote.send(&daemon, payload).await;

            assert!(drain(&daemon).is_empty());
            assert!(!has_session(&daemon, peer_id));
        }
    }

    #[tokio::test]
    async fn udp_data_from_policy_denied_did_is_dropped_and_session_retired() {
        let (_dir, daemon) = test_daemon().await;
        let peer_id = PeerId(77);
        daemon
            .did_by_peer_id
            .lock()
            .insert(peer_id.0, DENIED.to_string());
        let remote = RemotePeer::new().await;
        remote.handshake_as(&daemon, peer_id);

        remote.send(&daemon, b"hello").await;

        assert!(drain(&daemon).is_empty());
        assert!(!has_session(&daemon, peer_id));
    }

    #[tokio::test]
    async fn udp_data_from_mapped_allowed_did_is_delivered() {
        let (_dir, daemon) = test_daemon().await;
        let remote = RemotePeer::new().await;
        let peer_id = register(&daemon, ALICE, &remote.public).await;
        remote.handshake(&daemon).await;

        remote.send(&daemon, b"hello").await;

        assert_eq!(drain(&daemon), vec![(ALICE.to_string(), b"hello".to_vec())]);
        assert!(has_session(&daemon, peer_id));
    }

    #[tokio::test]
    async fn reconnect_with_new_key_retires_old_session_and_key() {
        let (_dir, daemon) = test_daemon().await;
        let old = RemotePeer::new().await;
        let old_id = register(&daemon, ALICE, &old.public).await;
        old.handshake(&daemon).await;
        let in_flight = old.encrypt(b"sent before the key changed");

        let new = RemotePeer::new().await;
        let new_id = register(&daemon, ALICE, &new.public).await;
        assert_ne!(old_id, new_id);
        assert!(!has_session(&daemon, old_id));
        assert_eq!(daemon.peer_did_for_id(old_id), None);
        for packet in in_flight {
            daemon.handle_udp_packet(&packet, old.addr()).await;
        }
        assert!(drain(&daemon).is_empty());

        new.handshake(&daemon).await;
        new.send(&daemon, b"from the new key").await;
        assert_eq!(
            drain(&daemon),
            vec![(ALICE.to_string(), b"from the new key".to_vec())]
        );

        // The replaced key can no longer open a session as this peer.
        daemon
            .handle_udp_packet(&old.init(&daemon), old.addr())
            .await;
        assert!(!has_session(&daemon, old_id));
        assert_eq!(daemon.session_manager.peer_count(), 1);
    }

    #[tokio::test]
    async fn reconnect_with_same_key_binds_handshake_to_current_id() {
        let (_dir, daemon) = test_daemon().await;
        let remote = RemotePeer::new().await;
        let old_id = register(&daemon, ALICE, &remote.public).await;
        remote.handshake(&daemon).await;

        let new_id = register(&daemon, ALICE, &remote.public).await;
        remote.handshake(&daemon).await;

        assert!(!has_session(&daemon, old_id));
        assert!(has_session(&daemon, new_id));
        remote.send(&daemon, b"hello again").await;
        assert_eq!(
            drain(&daemon),
            vec![(ALICE.to_string(), b"hello again".to_vec())]
        );
    }

    #[tokio::test]
    async fn handshake_is_refused_for_a_replaced_peer_id() {
        let (_dir, daemon) = test_daemon().await;
        let remote = RemotePeer::new().await;
        let old_id = register(&daemon, ALICE, &remote.public).await;
        let new_id = register(&daemon, ALICE, &remote.public).await;

        assert!(daemon
            .initiate_peer_handshake(ALICE, &remote.public, old_id)
            .is_err());
        assert!(!has_session(&daemon, old_id));
        daemon
            .initiate_peer_handshake(ALICE, &remote.public, new_id)
            .unwrap();
        assert!(has_session(&daemon, new_id));
    }

    #[tokio::test]
    async fn handshake_response_is_attributed_by_session_not_source_address() {
        let (_dir, daemon) = test_daemon().await;
        let alice = RemotePeer::new().await;
        let bob = RemotePeer::new().await;
        let alice_id = register(&daemon, ALICE, &alice.public).await;
        let bob_id = register(&daemon, BOB, &bob.public).await;
        // Both peers sit behind one address.
        for entry in daemon.peers_by_did.lock().values_mut() {
            entry.addr = Some(bob.addr());
        }

        let respond = |remote: &RemotePeer, init: &[u8]| {
            let secret = x25519_dalek::StaticSecret::from(*daemon.x25519_secret_bytes);
            remote
                .sm
                .accept_v2_handshake_init(
                    init,
                    &x25519_dalek::PublicKey::from(&secret),
                    remote.daemon_id,
                    None,
                    OversightMode::Autonomous,
                    None,
                )
                .unwrap()
        };
        for (did, id, remote) in [(ALICE, alice_id, &alice), (BOB, bob_id, &bob)] {
            let init = daemon
                .initiate_peer_handshake(did, &remote.public, id)
                .unwrap();
            daemon
                .handle_udp_packet(&respond(remote, &init), bob.addr())
                .await;
            let book = daemon.peers_by_did.lock();
            assert_eq!(book[ALICE].peer_id, alice_id);
            assert_eq!(book[BOB].peer_id, bob_id);
            assert!(!book[did].awaiting_confirm);
        }

        // With no DID mapping the completed session is retired, not kept.
        let orphan = RemotePeer::new().await;
        let orphan_id = PeerId(77);
        let init = daemon
            .session_manager
            .initiate_v2_handshake(
                &orphan.public,
                orphan_id,
                OversightMode::Autonomous,
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap();
        daemon
            .handle_udp_packet(&respond(&orphan, &init), orphan.addr())
            .await;
        assert!(!has_session(&daemon, orphan_id));
    }

    struct ManualClock {
        start: Instant,
        offset: Mutex<Duration>,
    }

    impl layr0_core::crypto::session::SessionClock for ManualClock {
        fn monotonic_now(&self) -> Instant {
            self.start + *self.offset.lock()
        }

        fn unix_micros(&self) -> u64 {
            1
        }
    }

    #[tokio::test]
    async fn session_tick_keeps_replacement_pending_at_expiry() {
        let (_dir, mut daemon) = test_daemon().await;
        let clock = Arc::new(ManualClock {
            start: Instant::now(),
            offset: Mutex::new(Duration::ZERO),
        });
        let inner = Arc::get_mut(&mut daemon).unwrap();
        inner.session_manager = SessionManager::new_with_clock(
            layr0_core::identity::IdentityKeypair::from_base64(
                &BASE64_STANDARD.encode(*inner.x25519_secret_bytes),
            )
            .unwrap(),
            layr0_core::crypto::session::SessionConfig::default(),
            false,
            clock.clone(),
        );
        let remote = RemotePeer::new().await;
        let peer_id = register(&daemon, ALICE, &remote.public).await;
        remote.handshake(&daemon).await;
        remote.send(&daemon, b"first").await;
        let old_session = remote.encrypt(b"old session");
        assert_eq!(drain(&daemon).len(), 1);

        *clock.offset.lock() += Duration::from_secs(175);
        remote.handshake(&daemon).await;
        *clock.offset.lock() += Duration::from_secs(6);
        daemon.run_session_tick().await;

        for packet in old_session {
            daemon.handle_udp_packet(&packet, remote.addr()).await;
        }
        assert!(drain(&daemon).is_empty());
        remote.send(&daemon, b"new session").await;
        assert_eq!(
            drain(&daemon),
            vec![(ALICE.to_string(), b"new session".to_vec())]
        );

        // A replacement that is never confirmed is still removed.
        *clock.offset.lock() += Duration::from_secs(170);
        remote.handshake(&daemon).await;
        *clock.offset.lock() += Duration::from_secs(6);
        daemon.run_session_tick().await;
        assert!(has_session(&daemon, peer_id));
        *clock.offset.lock() += Duration::from_secs(5);
        daemon.run_session_tick().await;
        assert!(!has_session(&daemon, peer_id));
    }

    #[tokio::test]
    async fn udp_connect_adopts_session_opened_by_inbound_handshake() {
        let (_dir, daemon) = test_daemon().await;
        let remote = RemotePeer::new().await;
        // The peer's 0x07 wins the race: its session already exists under the
        // id `Connect` is about to use, still waiting for the first packet.
        let peer_id = PeerId(daemon.next_peer_id.load(Ordering::Relaxed));
        remote.handshake_as(&daemon, peer_id);

        let confirm = async {
            while daemon.peer_did_for_id(peer_id).is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            remote.send(&daemon, b"hello").await;
        };
        let (response, ()) = tokio::join!(
            connect(&daemon, ALICE, &remote.public, Some(remote.addr())),
            confirm
        );

        match response {
            AgentResponse::Connected {
                peer_id: id,
                session_ready,
                ..
            } => {
                assert_eq!(PeerId(id), peer_id);
                assert!(session_ready);
            }
            other => panic!("expected Connected, got {other:?}"),
        }
        assert_eq!(drain(&daemon), vec![(ALICE.to_string(), b"hello".to_vec())]);
        assert!(
            remote.socket.try_recv(&mut [0u8; 2048]).is_err(),
            "no second handshake may be sent"
        );
    }
}
