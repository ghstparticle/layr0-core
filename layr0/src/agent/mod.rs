//! `layr0 agent` custody daemon (U13 / R17 / R18 / KTD8).
//!
//! Single process holding all private keys AND running `SessionManager`:
//! - Acquires exclusive `flock` on `<state_dir>/lock`.
//! - Persists responder wire-version pins + monotonic v2 handshake counter in
//!   `<state_dir>/peers.cbor` via atomic temp+fsync+rename.
//! - Runs periodic `SessionManager::tick()` + v2 ML-KEM rekey timers.
//! - Serves TWO strictly separated Unix domain sockets bound safely under `umask`:
//!   1. `<state_dir>/agent.sock` ([`SocketChannel::Agent`]): serves `Status` (with
//!      `pending_approvals` stripped!), `PeerSummary` (read-only `peer_mode` + peer list, no
//!      paths or operator notices), `Connect`, `EnsurePeer`, `Send`, `Recv`, `RecvFrom`,
//!      `WaitInbox`, `SignHttpRequest`, `IssueDelegation`, and `SignCard`. **Rejects** `Approve`, `WebvhUpdate`,
//!      the relay webhook ops, and the peer and invite ops with `operator_channel_required`!
//!   2. `<state_dir>/operator.sock` ([`SocketChannel::Operator`], mode `0600`):
//!      authorized exclusively for `operator_uids` (disjoint from `allowed_uids`),
//!      serving `Status` (with full `pending_approvals`), `Approve`, `WebvhUpdate`, and the webhook, peer, and
//!      invite ops.

pub mod approval_nonce;
pub mod audit;
mod contract;
mod inbox;
pub mod inbox_store;
pub mod invites;
pub mod ipc_token;
mod lifecycle;
mod message_ledger;
pub mod ops;
pub mod owner_auth;
mod peers;
pub mod policy;
pub mod policy_edit;
pub mod profiles;
pub mod relay_http;
mod relay_ws;
pub mod sealed_replay;
pub mod socket;
pub mod wake;
pub mod webvh_tips;

pub(crate) use lifecycle::inspect as inspect_identity;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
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
use layr0_core::message::contract::MessageId;
use layr0_core::message::fragment::{FRAGMENT_IDLE_TIMEOUT, MAX_ASSEMBLY_LIFETIME};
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
use layr0_sdk::egress::EgressPolicy;
use layr0_sdk::httpsig::{HEADER_LAYR0_DID, HEADER_LAYR0_SESSION, HTTPSIG_MAX_REQUEST_TTL_SECS};
use layr0_sdk::jcs::parse_json_no_duplicate_keys;
use layr0_sdk::standalone::UDP_FRAGMENT_BUDGET;
use layr0_sdk::webvh::resolve::MAX_LOG_ENTRIES as MAX_WEBVH_LOG_ENTRIES;
use layr0_sdk::webvh::scid::validate_sha256_multihash_b58;
use layr0_sdk::webvh::{
    fetch_verified_did_log_with_egress, verify_did_log, DidLogFetchError, ParsedWebvhDid,
    VerifiedDidLog, DID_LOG_FETCH_TIMEOUT,
};
use layr0_sdk::ValidatedPeerDid;

use crate::agent::approval_nonce::{ApprovalNonceError, ApprovalNonceStore};
use crate::agent::audit::AuditLog;
use crate::agent::contract::{Outbound, Unframed};
use crate::agent::inbox_store::InboxStore;
use crate::agent::ipc_token::IpcToken;
use crate::agent::message_ledger::MessageLedger;
use crate::agent::ops::{
    AgentOp, AgentResponse, DaemonInboxMessage, WebvhLogBundle, WebvhUpdateAction,
};
use crate::agent::owner_auth::{
    approval_summary_json, bind_inbound_approval_context, delegation_summary_json,
    encode_authorized_message_v1, has_local_owner_delegation, load_local_did_logs,
    load_local_owner_delegation, merge_verified_did_logs_with_live, parse_delegation_bundle_json,
    parse_strict_approval_json, prefilter_approval_for_resolution,
    prefilter_delegation_chain_for_resolution, try_decode_authorized_message_v1,
};
use crate::agent::policy::{ApprovalId, ApprovalRegistry, PeerMode, PolicyConfig, PolicyDecision};
use crate::agent::relay_http::{
    BatchAckResult, DaemonRelayClient, RelayClientError, WebhookRequest, MAX_RELAY_ACK_BATCH,
    MAX_RELAY_POLL_BATCH,
};
use crate::agent::relay_ws::{
    run_ws_session, WsReconnectBackoff, WsSessionHooks, WsSessionOutcome,
    DEFAULT_RELAY_WS_PING_INTERVAL, DEFAULT_RELAY_WS_RECONNECT_INITIAL,
    DEFAULT_RELAY_WS_RECONNECT_MAX,
};
pub use crate::agent::relay_ws::{DEFAULT_RELAY_WS_RECONCILE_SECS, MAX_RELAY_WS_RECONCILE_SECS};
use crate::agent::sealed_replay::{SealedReplayCache, SealedReplayError};
use crate::agent::socket::{
    extract_peer_credentials, read_request_frame, write_cbor_frame, PeerCredentials,
};
use crate::agent::webvh_tips::{TipUpdateOptions, WebvhTipError, WebvhTipStore};
use crate::custody::{
    atomic_write_bytes_checked, AtomicWriteError, CustodyError, CustodyIdentity, StateDirLock,
};
use crate::verify::is_globally_routable_ip;
use crate::verify_delegation_v1::MAX_ACTION_PAYLOAD_BYTES;

/// Default RFC 9421 signature lifetime for `SignHttpRequest` (5 minutes).
const DEFAULT_HTTP_SIG_TTL_SECS: u64 = HTTPSIG_MAX_REQUEST_TTL_SECS;
/// Default maximum idle interval in seconds between background relay polls when no
/// handshakes, deferred ACKs, or recent messages are active. Kept at 2s so online idle
/// responders still answer inside a sender's 3s forward-secret Wire v2 handshake wait.
pub const DEFAULT_RELAY_IDLE_POLL_SECS: u64 = 2;
/// Maximum allowed idle poll ceiling in seconds (bounds both CLI and programmatic configs
/// so deadline arithmetic can never overflow `Instant + Duration`).
pub const MAX_RELAY_IDLE_POLL_SECS: u64 = 300;
const MAX_RELAY_IDLE_POLL_INTERVAL: Duration = Duration::from_secs(MAX_RELAY_IDLE_POLL_SECS);
/// Minimum upper bound for exponential backoff while the relay is returning HTTP 429 or errors.
const RELAY_ERROR_BACKOFF_CAP: Duration = Duration::from_secs(30);
/// Minimum gap between WebSocket push-triggered background HTTP drain polls (trailing-edge
/// throttle: single pushes after idle execute with 0ms delay, while a flood of push frames
/// coalesces into at most ~13 drains/sec without dropping the trailing push).
const WS_PUSH_MIN_POLL_GAP: Duration = Duration::from_millis(75);
/// Default active conversation window after send/receive/connect activity during which
/// background relay polling stays responsive before exponentially backing off.
pub const DEFAULT_RELAY_ACTIVE_WINDOW: Duration = Duration::from_secs(30);
/// Maximum queued decrypted inbound messages retained in memory by the daemon.
const MAX_INBOUND_QUEUE: usize = 4096;
/// Maximum tracked unknown-sender `session_setup` message IDs before dropping excess immediately.
const MAX_UNREGISTERED_SETUP_STRIKES: usize = 2048;
/// Least time between two fetches of a pinned peer's DID log that a key mismatch sets off. A
/// message that arrives in between stays on the relay and is judged after the next fetch.
const PINNED_REFRESH_COOLDOWN: Duration = Duration::from_secs(5);
/// How long a `0x07` that needs an unreachable DID log stays on the relay. By then the sender has
/// long since started another handshake.
const DEFERRED_SETUP_TTL: Duration = Duration::from_secs(600);
/// How often to look for peers with a live session whose DID log is due for another look.
const LIVE_PEER_CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// How long a session made with a replaced X25519 key still decrypts. A session does not live
/// longer than this anyway.
const SESSION_DRAIN_WINDOW: Duration = Duration::from_secs(180);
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
/// Short backoff before a single retry on HTTP 429 Too Many Requests.
const RATE_LIMIT_RETRY_BACKOFF: Duration = Duration::from_millis(100);
/// Maximum cached resolved sender `did:webvh` ML-DSA-65 public keys in daemon RAM.
const MAX_SENDER_KEY_CACHE_ENTRIES: usize = 256;
/// Positive TTL for cached resolved sender `did:webvh` ML-DSA-65 public keys (5 minutes).
const SENDER_KEY_CACHE_TTL: Duration = Duration::from_secs(300);
/// Negative backoff TTL for failed/unreachable sender `did:webvh` resolutions (30 seconds).
const SENDER_KEY_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(30);
/// Tight per-fetch HTTP timeout for outbound sender `did:webvh` fetches under `relay_poll_lock` (P1-2).
const SENDER_DID_FETCH_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum uncached remote `did:webvh` HTTP fetches performed in a single relay poll pass (P1-2).
const MAX_SENDER_DID_FETCHES_PER_POLL: usize = 2;
/// Maximum distinct deferred sender DIDs tracked for round-robin fetch budget fairness (P2-2).
const MAX_DEFERRED_SENDER_DID_FETCHES: usize = MAX_SENDER_KEY_CACHE_ENTRIES;
/// Maximum consecutive truncated sealed polls an unreached reservation may survive before expiring (P3-A).
const MAX_UNSEEN_TRUNCATED_DID_POLLS: u8 = 3;
/// Maximum tracked transiently-unresolvable `sealed_pq_v1` envelope IDs before dropping excess.
const MAX_SEALED_TRANSIENT_STRIKES: usize = 2048;
/// Number of transient resolution failures before a `sealed_pq_v1` envelope is dropped & ACKed.
const SEALED_TRANSIENT_DROP_THRESHOLD: u8 = 3;
/// Minimum elapsed wall-clock interval before a subsequent transient required-witness outage
/// increments the strike counter for the same `sealed_pq_v1` envelope (P2-6).
///
/// Terminal policy: rapid client polling within `SEALED_WITNESS_STRIKE_COOLDOWN` (30 s) leaves
/// valid sealed mail unacked without burning strikes, while `MAX_SENDER_DID_FETCHES_PER_POLL`
/// preserves bounded per-poll work and fairness. Persistent witness outages that span
/// `SEALED_TRANSIENT_DROP_THRESHOLD` (3) cooldown-spaced strikes (>= 60 s) are dropped and
/// ACKed so relay inboxes cannot stall indefinitely.
const SEALED_WITNESS_STRIKE_COOLDOWN: Duration = Duration::from_secs(30);
/// Minimum cooldown before re-initiating a Wire v2 `0x07` handshake for an unconfirmed peer (P2-2).
const HANDSHAKE_REINIT_COOLDOWN: Duration = Duration::from_secs(2);
/// Window after answering an invite during which transient `0x07` handshakes retry with
/// bounded exponential backoff if the inviter is still redeeming the invite.
const POST_INVITE_RETRY_WINDOW: Duration = Duration::from_secs(30);
/// Maximum recently answered invite peers tracked in RAM.
const MAX_RECENT_INVITE_ANSWERS: usize = 64;
/// Bounded exponential-backoff wait steps (ms) per `0x07` attempt for a recently paired peer.
const POST_INVITE_HANDSHAKE_BACKOFFS_MS: &[u64] = &[300, 600, 1200, 2400];
/// Maximum total time spent retrying post-invite Wire v2 setup on an outbound connect/send.
const POST_INVITE_RETRY_TOTAL_WAIT: Duration = Duration::from_millis(4_500);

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

/// Maximum size of a `did.jsonl` or `did-witness.json` payload accepted in `WebvhLogBundle` (`1 MiB`).
const MAX_RPC_WEBVH_LOG_BYTES: usize = layr0_sdk::webvh::MAX_DID_LOG_BYTES;
/// Maximum non-empty entries accepted in a `did.jsonl` supplied over RPC.
const MAX_RPC_WEBVH_LOG_ENTRIES: usize = 100;

/// Provenance of a peer's stored public keys in `peers.cbor`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerKeySource {
    /// Keys supplied manually without a daemon-verified `did:webvh` log (including legacy
    /// `peers.cbor` entries and `did:key` peers).
    #[default]
    Manual,
    /// Keys derived atomically from a daemon-verified `did:webvh` log.
    VerifiedWebvhLog,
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
    #[serde(default)]
    pub key_source: PeerKeySource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_webvh_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_webvh_version_id: Option<String>,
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
    /// Interval between background relay polls while handshaking or handling active bursts.
    pub relay_poll_interval: Duration,
    /// Maximum interval between background relay polls when idle (exponential backoff ceiling).
    pub relay_idle_poll_interval: Duration,
    /// Active conversation window after send/receive/connect activity before idle backoff begins.
    pub relay_active_window: Duration,
    /// Enable WebSocket `/v2/inbox` push notifications with automatic HTTP polling fallback
    /// (`LAYR0_RELAY_WS=0` disables WS cleanly).
    pub relay_ws_enabled: bool,
    /// Safety-net background HTTP reconciliation interval while WebSocket push is healthy.
    pub relay_ws_reconcile_interval: Duration,
    /// Initial reconnect backoff when WebSocket upgrade fails or disconnects.
    pub relay_ws_reconnect_initial: Duration,
    /// Maximum reconnect backoff ceiling when WebSocket is unavailable.
    pub relay_ws_reconnect_max: Duration,
    /// RFC 6455 Ping keepalive interval on live relay WebSocket connections.
    pub relay_ws_ping_interval: Duration,
    /// Additional trusted human-owner root `did:webvh` DIDs merged into `policy.trusted_owner_roots`
    /// on startup (default empty = fail-closed when verifying delegations/approvals).
    pub trusted_owner_roots: Vec<String>,
    /// Time source for peer leases and invites.
    pub clock: Clock,
    /// When set, every request on `agent.sock` must carry this token, and `operator.sock` serves
    /// only operator operations and `Status`.
    pub ipc_token: Option<IpcToken>,
}

/// Time source for peer leases and invites, in Unix seconds. Tests replace it to pass an expiry
/// without sleeping. Everything else in the daemon uses the system clock.
#[derive(Clone)]
pub struct Clock(Arc<dyn Fn() -> i64 + Send + Sync>);

impl Clock {
    pub fn new(now: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        Self(Arc::new(now))
    }

    pub fn now(&self) -> i64 {
        (self.0)()
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::new(|| Utc::now().timestamp())
    }
}

impl std::fmt::Debug for Clock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Clock(..)")
    }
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
            relay_idle_poll_interval: Duration::from_secs(DEFAULT_RELAY_IDLE_POLL_SECS),
            relay_active_window: DEFAULT_RELAY_ACTIVE_WINDOW,
            relay_ws_enabled: true,
            relay_ws_reconcile_interval: Duration::from_secs(DEFAULT_RELAY_WS_RECONCILE_SECS),
            relay_ws_reconnect_initial: DEFAULT_RELAY_WS_RECONNECT_INITIAL,
            relay_ws_reconnect_max: DEFAULT_RELAY_WS_RECONNECT_MAX,
            relay_ws_ping_interval: DEFAULT_RELAY_WS_PING_INTERVAL,
            trusted_owner_roots: Vec::new(),
            clock: Clock::default(),
            ipc_token: None,
        }
    }
}

#[derive(Clone)]
struct PeerBookEntry {
    peer_id: PeerId,
    did: String,
    x25519_pub: x25519_dalek::PublicKey,
    mlkem768_pub: Option<[u8; ML_KEM_768_EK_LEN]>,
    mldsa65_pub: Option<MlDsa65PublicKey>,
    addr: Option<SocketAddr>,
    wire_version: u16,
    key_source: PeerKeySource,
    last_webvh_seq: Option<u64>,
    last_webvh_version_id: Option<String>,
    awaiting_confirm: bool,
    last_handshake_init_at: Option<Instant>,
    /// Our latest `0x07`, kept to repeat it once if the peer's own `0x07` crosses it.
    repeatable_init: Option<Vec<u8>>,
    /// The peer's `0x07` we answered last, plus how many exact repeats remain excused without
    /// auditing as relay poison (1 normally; up to `POST_INVITE_HANDSHAKE_BACKOFFS_MS.len() - 1`
    /// for the first handshake right after an invite redemption).
    answered_init: Option<Vec<u8>>,
    answered_init_repeats_left: u8,
    post_invite_repeat_budget: u8,
}

#[derive(Clone)]
enum SenderKeyCacheEntry {
    Verified {
        keys: Vec<MlDsa65PublicKey>,
        version_ids: Vec<String>,
    },
    Negative,
}

#[derive(Clone, Copy, Debug)]
struct SealedTransientStrike {
    strikes: u8,
    last_strike_at: Instant,
    /// Sticky once this envelope observes a required-witness transient outage so mixed outages
    /// (e.g. witness 500 followed by log 503 and negative-cache hits) stay on the time-based
    /// witness cooldown and never count negative-cache hits as fresh strikes (P2 #3).
    witness_cooldown: bool,
}

/// What a fetch of a pinned peer's DID log, set off by a key mismatch, established.
#[derive(Clone)]
enum PeerRefresh {
    /// The log is valid and never moved backwards. These are its ML-DSA-65 keys, and the peer book
    /// follows it.
    Current(Vec<MlDsa65PublicKey>),
    /// The DID is deactivated, or its log is invalid, forked, or rolled back.
    Rejected(&'static str),
    /// The log could not be read now. Nothing is known, so nothing may be dropped.
    Later,
}

enum SenderKeyResolution {
    /// Verified ML-DSA-65 signing keys plus optional `versionId` history to durably pin into
    /// `webvh_tips.cbor` once the envelope's signature verifies.
    Keys {
        keys: Vec<MlDsa65PublicKey>,
        pending_tip_version_ids: Option<Vec<String>>,
    },
    UntrustedOrInvalid(&'static str),
    /// Fresh transient `did.jsonl` network/5xx/persistence failure.
    TransientUnavailable,
    /// Negative-cache hit for a recently unreachable `did.jsonl` (no HTTP request issued).
    TransientCached,
    /// Transient required `did-witness.json` outage (HTTP 5xx, connect/body timeout).
    /// Prohibits key fallback and applies time-based strike cooldown (`SEALED_WITNESS_STRIKE_COOLDOWN`)
    /// so rapid client polling during brief outages never discards valid sealed mail.
    TransientWitnessUnavailable,
    DeferredBudget,
}

enum SealedSenderError {
    /// None of the sender's keys made the signature.
    WrongKey,
    Refused(&'static str),
}

impl SealedSenderError {
    fn reason(&self) -> &'static str {
        match self {
            Self::WrongKey => "sealed_pq_v1 signature verification failed",
            Self::Refused(reason) => reason,
        }
    }
}

fn verify_sealed_sender(
    sealed: &SealedEnvelopeV1,
    self_did: &str,
    keys: &[MlDsa65PublicKey],
    now: u64,
) -> Result<(), SealedSenderError> {
    for pk in keys {
        match sealed.verify_header_and_signature(self_did, Some(&sealed.sender_did), pk, now) {
            Ok(()) => return Ok(()),
            // These do not depend on the key.
            Err(ProofNetError::SealedEnvelopeExpired { .. }) => {
                return Err(SealedSenderError::Refused("sealed_pq_v1 envelope expired"));
            }
            Err(ProofNetError::SealedEnvelopeNotYetValid { .. }) => {
                return Err(SealedSenderError::Refused(
                    "sealed_pq_v1 envelope issued in the future",
                ));
            }
            Err(ProofNetError::SealedEnvelopeInvalid(_)) => {
                return Err(SealedSenderError::Refused(
                    "sealed_pq_v1 header validation failed",
                ));
            }
            Err(_) => {}
        }
    }
    Err(SealedSenderError::WrongKey)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DidLogApplyMode {
    /// Live observation (delegation, owner-auth, inbound sealed-sender lookup):
    /// - Updates/retires `VerifiedWebvhLog` peers and advances/protects already-known
    ///   protected/quarantined tips on deactivation or X25519 withdrawal.
    /// - Retires `Manual` peers ONLY on DID deactivation (preserving independent `Manual`
    ///   provenance on active logs without attaching `last_webvh_seq`).
    LiveObservation { persist_unpinned_tip: bool },
    /// Explicit transport update (`Connect`, `EnsurePeer`, `ObserveWebvhLog`):
    /// - Same as `LiveObservation { persist_unpinned_tip: false }`, PLUS retires an existing
    ///   `Manual` peer when the submitted verified log withdraws all X25519 keys (P2 #4),
    ///   while never mutating state for truly unknown first-contact DIDs.
    ExplicitTransportUpdate,
}

enum DidFetchFailure {
    /// Genuine network/DNS/5xx unavailability of `did.jsonl` (eligible for optional inline fallback).
    Transient,
    /// Cryptographic, witness, SSRF, pin rollback/fork, or persistence failure (MUST NOT fall back).
    Integrity(&'static str),
}

#[derive(Debug)]
enum WebvhApplyError {
    PinViolation(String),
    PersistenceFailed(String),
}

/// Audit reason for mail from a peer that is not admitted.
const DENIED_SENDER: &str = "sender denied by allowed_peers";
/// Audit reason for an answer to an invite that matches no open invite. The sender learns nothing.
const REFUSED_ANSWER: &str = "invite answer refused";

/// Why a `sealed_pq_v1` envelope is being opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SealedPurpose {
    /// A receive: stage the message for the inbox.
    Deliver,
    /// The background look for answers to open invites. Ordinary mail is left on the relay.
    InviteSweep,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SealedOutcome {
    /// Nothing more to do with this envelope for this purpose.
    Settled,
    /// Not acknowledged; look at it again later.
    Deferred,
}

struct StagedSealedEnvelope {
    key: StagedKey,
    /// `None` for a receipt, which does not go to the inbox.
    unframed: Option<Unframed>,
}

struct StagedKey {
    relay_id: String,
    sender_did: String,
    msg_id: [u8; 16],
    exp: u64,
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

    fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PollRelayOutcome {
    handled: usize,
    discovered_sealed: bool,
    rate_limited: bool,
    has_more_work: bool,
}

/// Adaptive exponential backoff state machine for the background HTTP v2 relay poller.
#[derive(Clone, Copy, Debug)]
struct RelayPollBackoff {
    fast_interval: Duration,
    idle_ceiling: Duration,
    active_window: Duration,
    consecutive_idle_polls: u32,
    consecutive_error_polls: u32,
    last_handled_work: bool,
    last_poll_has_more_work: bool,
    last_poll_errored: bool,
    last_poll_rate_limited: bool,
}

impl RelayPollBackoff {
    fn new(fast_interval: Duration, idle_ceiling: Duration, active_window: Duration) -> Self {
        let bounded_fast = fast_interval.min(MAX_RELAY_IDLE_POLL_INTERVAL);
        let effective_ceiling = idle_ceiling
            .min(MAX_RELAY_IDLE_POLL_INTERVAL)
            .max(bounded_fast);
        Self {
            fast_interval: bounded_fast,
            idle_ceiling: effective_ceiling,
            active_window,
            consecutive_idle_polls: 0,
            consecutive_error_polls: 0,
            last_handled_work: false,
            last_poll_has_more_work: false,
            last_poll_errored: false,
            last_poll_rate_limited: false,
        }
    }

    fn active_interval(&self) -> Duration {
        self.fast_interval.saturating_mul(2).min(self.idle_ceiling)
    }

    fn is_in_active_window(&self, now: Instant, last_activity: Option<Instant>) -> bool {
        !self.active_window.is_zero()
            && last_activity.is_some_and(|t| now.saturating_duration_since(t) < self.active_window)
    }

    fn next_sleep(
        &self,
        now: Instant,
        has_pending_handshake: bool,
        has_deferred_acks: bool,
        last_activity: Option<Instant>,
    ) -> Duration {
        let active = self.active_interval();
        if self.last_poll_errored {
            let error_ceiling = self.idle_ceiling.max(RELAY_ERROR_BACKOFF_CAP);
            let base = if self.last_poll_rate_limited {
                active
            } else {
                self.fast_interval
            };
            let shift = self.consecutive_error_polls.saturating_sub(1).min(16);
            return base.saturating_mul(1u32 << shift).min(error_ceiling);
        }
        if has_pending_handshake || has_deferred_acks || self.last_handled_work {
            return self.fast_interval;
        }
        if self.is_in_active_window(now, last_activity) {
            return active;
        }
        let shift = self.consecutive_idle_polls.min(16);
        active.saturating_mul(1u32 << shift).min(self.idle_ceiling)
    }

    #[allow(clippy::too_many_arguments)]
    fn next_sleep_with_ws(
        &self,
        now: Instant,
        has_pending_handshake: bool,
        has_deferred_acks: bool,
        last_activity: Option<Instant>,
        ws_connected: bool,
        ws_reconcile_interval: Duration,
        ws_reconcile_anchor: Instant,
    ) -> Duration {
        if !ws_connected {
            return self.next_sleep(now, has_pending_handshake, has_deferred_acks, last_activity);
        }
        if self.last_poll_errored {
            let active = self.active_interval();
            let error_ceiling = self.idle_ceiling.max(RELAY_ERROR_BACKOFF_CAP);
            let base = if self.last_poll_rate_limited {
                active
            } else {
                self.fast_interval
            };
            let shift = self.consecutive_error_polls.saturating_sub(1).min(16);
            return base.saturating_mul(1u32 << shift).min(error_ceiling);
        }
        if has_deferred_acks || self.last_poll_has_more_work {
            return self.fast_interval;
        }
        if has_pending_handshake {
            return self.active_interval();
        }
        ws_reconcile_interval.saturating_sub(now.saturating_duration_since(ws_reconcile_anchor))
    }

    fn on_woken_by_notify(&mut self) {
        self.consecutive_idle_polls = 0;
        self.consecutive_error_polls = 0;
        self.last_poll_errored = false;
        self.last_poll_rate_limited = false;
    }

    /// Wake from a WS push hint without clearing active HTTP 429 / error backoff state.
    fn on_ws_push_wake(&mut self) {
        self.consecutive_idle_polls = 0;
    }

    #[cfg(test)]
    fn on_poll_success(
        &mut self,
        handled_or_new: bool,
        in_active_window: bool,
        has_pending_handshake: bool,
    ) {
        self.on_poll_success_with_more(
            handled_or_new,
            in_active_window,
            has_pending_handshake,
            false,
        );
    }

    fn on_poll_success_with_more(
        &mut self,
        handled_or_new: bool,
        in_active_window: bool,
        has_pending_handshake: bool,
        has_more_work: bool,
    ) {
        self.last_poll_errored = false;
        self.last_poll_rate_limited = false;
        self.consecutive_error_polls = 0;
        self.last_handled_work = handled_or_new;
        self.last_poll_has_more_work = has_more_work;
        if handled_or_new || has_more_work || in_active_window || has_pending_handshake {
            self.consecutive_idle_polls = 0;
        } else {
            self.consecutive_idle_polls = self.consecutive_idle_polls.saturating_add(1).min(16);
        }
    }

    fn on_poll_skipped_idle(&mut self) {
        self.last_handled_work = false;
        self.last_poll_has_more_work = false;
        self.last_poll_errored = false;
        self.last_poll_rate_limited = false;
        self.consecutive_error_polls = 0;
        self.consecutive_idle_polls = self.consecutive_idle_polls.saturating_add(1).min(16);
    }

    fn on_poll_error(&mut self, is_rate_limited: bool) {
        self.last_handled_work = false;
        self.last_poll_has_more_work = false;
        self.last_poll_errored = true;
        self.last_poll_rate_limited = is_rate_limited;
        self.consecutive_error_polls = self.consecutive_error_polls.saturating_add(1).min(16);
    }
}

/// Bounded FIFO queue of distinct uncached sender DIDs that were deferred by
/// `MAX_SENDER_DID_FETCHES_PER_POLL`, rotated across polls so failing senders ahead in
/// fixed relay page order cannot permanently starve healthy first-contact senders (P2-2).
#[derive(Default)]
struct DeferredDidFetchQueue {
    order: VecDeque<String>,
    set: HashSet<String>,
    /// Tracks consecutive truncated polls in which a reserved DID was not reached so vanished
    /// mail cannot linger indefinitely under persistent `Recv(1)` truncation (P3-A).
    unseen_truncated_polls: HashMap<String, u8>,
}

impl DeferredDidFetchQueue {
    fn push_back(&mut self, did: String) {
        if self.set.contains(&did) || self.order.len() >= MAX_DEFERRED_SENDER_DID_FETCHES {
            return;
        }
        self.set.insert(did.clone());
        self.order.push_back(did);
    }

    fn requeue_unreached_truncated(&mut self, did: String) {
        let count = self.unseen_truncated_polls.entry(did.clone()).or_insert(0);
        *count = count.saturating_add(1);
        if *count >= MAX_UNSEEN_TRUNCATED_DID_POLLS {
            self.unseen_truncated_polls.remove(&did);
            return;
        }
        self.push_back(did);
    }

    fn clear_unseen_truncated(&mut self, did: &str) {
        self.unseen_truncated_polls.remove(did);
    }

    fn remove(&mut self, did: &str) {
        self.unseen_truncated_polls.remove(did);
        if self.set.remove(did) {
            if let Some(pos) = self.order.iter().position(|d| d == did) {
                self.order.remove(pos);
            }
        }
    }

    fn take_reservations(&mut self, limit: usize, sealed_from: Option<&str>) -> Vec<String> {
        let mut reserved = Vec::new();
        if limit == 0 {
            return reserved;
        }
        if let Some(target) = sealed_from {
            if self.set.remove(target) {
                if let Some(pos) = self.order.iter().position(|d| d == target) {
                    self.order.remove(pos);
                }
                reserved.push(target.to_string());
            }
            return reserved;
        }
        while reserved.len() < limit {
            let Some(did) = self.order.pop_front() else {
                break;
            };
            self.set.remove(&did);
            reserved.push(did);
        }
        reserved
    }
}

/// Per-poll remote `did:webvh` fetch state for sealed envelope resolution (P1-2, P2-2).
#[derive(Default)]
struct PollDidFetchState {
    /// Total remote `did:webvh` fetches spent so far in this poll pass.
    fetches_used: usize,
    /// DIDs whose required `did-witness.json` hit transient `WitnessUnavailable` earlier in
    /// THIS poll pass; subsequent envelopes from the same DID reuse `TransientWitnessUnavailable`
    /// without spending additional fetch budget.
    witness_unavailable_dids: HashSet<String>,
    /// DIDs for which a transient witness outage warning has already been logged in THIS poll
    /// pass (P3-C: at most one warning per DID per poll).
    witness_warned_dids: HashSet<String>,
    /// Reserved priority DIDs popped from `DeferredDidFetchQueue` for this poll pass, in FIFO order.
    reserved_order: Vec<String>,
    reserved_dids: HashSet<String>,
    /// True once the sealed page scan reached the end of the relay inbox (not truncated early).
    scanned_to_end: bool,
    /// Pinned peers whose log was fetched after the current page of the inbox. Every message on
    /// that page is older than the fetch, so one answer holds for all of them.
    page_refreshes: HashMap<String, PeerRefresh>,
}

impl PollDidFetchState {
    fn with_reservations(reserved_order: Vec<String>) -> Self {
        let reserved_dids = reserved_order.iter().cloned().collect();
        Self {
            fetches_used: 0,
            witness_unavailable_dids: HashSet::new(),
            witness_warned_dids: HashSet::new(),
            reserved_order,
            reserved_dids,
            scanned_to_end: false,
            page_refreshes: HashMap::new(),
        }
    }

    fn release_reservation(&mut self, did: &str) {
        self.reserved_dids.remove(did);
    }

    fn try_claim_fetch(&mut self, did: &str) -> bool {
        if self.fetches_used >= MAX_SENDER_DID_FETCHES_PER_POLL {
            return false;
        }
        if self.reserved_dids.remove(did) {
            self.fetches_used += 1;
            return true;
        }
        let remaining_slots = MAX_SENDER_DID_FETCHES_PER_POLL.saturating_sub(self.fetches_used);
        if remaining_slots <= self.reserved_dids.len() {
            return false;
        }
        self.fetches_used += 1;
        true
    }
}

struct PendingFragmentEntry {
    envelope_ids: Vec<String>,
    /// Indices of the fragments received. A duplicate does not make the assembler wait longer.
    fragments: HashSet<u16>,
    first_seen: Instant,
    last_seen: Instant,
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
    fn record(
        &mut self,
        peer_did: String,
        msg_id: u64,
        fragment: u16,
        env_id: String,
    ) -> Vec<String> {
        if self.tracked_ids.contains(&env_id) {
            return Vec::new();
        }
        let mut evicted = Vec::new();
        let now = Instant::now();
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
                fragments: HashSet::new(),
                first_seen: now,
                last_seen: now,
            });
        if entry.fragments.insert(fragment) {
            entry.last_seen = now;
        }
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

    /// Expire messages the `FragmentAssembler` has given up on, returning their orphan envelope
    /// IDs so they can be ACKed and cleared from the relay. It uses the assembler's own limits. A
    /// fragment is recorded here only after the assembler has it, so this never expires first.
    fn prune_expired(&mut self, now: Instant) -> Vec<String> {
        let expired_keys: Vec<(String, u64)> = self
            .by_msg
            .iter()
            .filter(|(_, v)| {
                now.saturating_duration_since(v.last_seen) >= FRAGMENT_IDLE_TIMEOUT
                    || now.saturating_duration_since(v.first_seen) >= MAX_ASSEMBLY_LIFETIME
            })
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
    /// Settings fixed at startup. Its peer settings are emptied: `peer_policy` holds those.
    policy: PolicyConfig,
    /// From `policy`, validated at startup.
    egress: EgressPolicy,
    /// `peer_mode`, `allowed_peers`, and `peer_leases` in force. Use [`AgentDaemon::evaluate_peer`].
    peer_policy: parking_lot::RwLock<PolicyConfig>,
    /// Held while `peer_policy` is read from disk and installed, so that an older read can never
    /// replace a newer one.
    peer_reload_lock: Mutex<()>,
    /// Expired leases already reported, by DID and expiry time.
    reported_leases: Mutex<HashSet<(String, i64)>>,
    invites: Mutex<invites::InviteStore>,
    invite_sweep: Mutex<invites::InviteSweep>,
    clock: Clock,
    ipc_token: Option<IpcToken>,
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
    relay_idle_poll_interval: Duration,
    relay_active_window: Duration,
    relay_ws_enabled: bool,
    relay_ws_reconcile_interval: Duration,
    relay_ws_reconnect_initial: Duration,
    relay_ws_reconnect_max: Duration,
    relay_ws_ping_interval: Duration,
    relay_ws_connected: AtomicBool,
    relay_ws_reconcile_anchor: Mutex<Instant>,
    relay_ws_gen_tx: tokio::sync::watch::Sender<u64>,
    /// Monotonic counter incremented on every inbound WS push frame so `WaitInbox` and
    /// `peek_sealed_inbox` never skip peeking after a push arrives while idle or unread.
    ws_push_seq: AtomicU64,
    /// Highest `ws_push_seq` already observed by a complete sealed listing / combined poll.
    ws_peeked_push_seq: AtomicU64,
    /// Distinguishes urgent local/disconnect wakes from throttled WS push hint wakes.
    relay_urgent_wake: AtomicBool,
    last_relay_activity: Mutex<Option<Instant>>,
    wait_inbox_waiters: AtomicU32,
    background_relay_poller_running: AtomicBool,
    relay_poll_notify: Notify,
    unregistered_setup_strikes: Mutex<HashMap<String, u8>>,
    sealed_transient_strikes: Mutex<HashMap<String, SealedTransientStrike>>,
    deferred_acks: Mutex<DeferredAckQueue>,
    deferred_did_fetches: Mutex<DeferredDidFetchQueue>,
    pending_fragment_envelopes: Mutex<PendingFragmentTracker>,
    sealed_replay: Mutex<SealedReplayCache>,
    approval_nonces: Mutex<ApprovalNonceStore>,
    webvh_tips: WebvhTipStore,
    /// Serializes every `peers.cbor` snapshot -> temp write -> fsync -> rename so concurrent
    /// UDP/RPC/background updates can never reorder or clobber newer pins.
    /// Lock ordering: ALWAYS acquire `peers_persist_lock` BEFORE `peers_by_did`.
    peers_persist_lock: Mutex<()>,
    /// Set to `true` if a `rename()` succeeded on disk and the subsequent parent-directory
    /// `sync_all()` failed. While set, peer/tip mutations fail closed until daemon restart.
    persistence_quarantined: AtomicBool,
    #[cfg(test)]
    connect_before_commit_lock_notify: Mutex<Option<Arc<Notify>>>,
    sender_key_cache: Mutex<HashMap<String, (SenderKeyCacheEntry, Instant)>>,
    /// Daemon-owned canonical ULID session IDs keyed by OS-authenticated peer UID.
    /// Sticky per UID for the daemon's lifetime so untrusted clients cannot reconnect
    /// or spawn subprocesses to reset `layr0-session` and wash off server-side taint.
    client_sessions: Mutex<HashMap<u32, String>>,
    peers_by_did: Mutex<HashMap<String, PeerBookEntry>>,
    did_by_peer_id: Mutex<HashMap<u32, String>>,
    next_peer_id: AtomicU32,
    /// Lock ordering: before `sealed_replay` and `message_ledger`.
    inbound_queue: Mutex<InboxStore>,
    message_ledger: Mutex<MessageLedger>,
    /// A message from the relay that could not be written yet. Lock ordering: before
    /// `inbound_queue`.
    unstored_message: Mutex<Option<contract::UnstoredMessage>>,
    received_receipts: Mutex<contract::ReceivedReceipts>,
    /// Wakes the task that verifies and sends receipts.
    receipt_notify: Notify,
    inbox_tracker: Mutex<inbox::InboxTracker>,
    inbox_notify: Notify,
    handshake_notify: Notify,
    /// Random 16-byte lowercase hex nonce generated once per daemon boot so watchers
    /// detect daemon restarts even when post-restart `seq` equals pre-restart `seq`.
    boot_id: String,
    socket_path: PathBuf,
    operator_socket_path: PathBuf,
    tick_interval: Duration,
    /// Written only while `peers_by_did` is locked, together with the hint keys derived from it.
    x25519_secret_bytes: parking_lot::RwLock<Zeroizing<[u8; 32]>>,
    /// When each pinned peer's DID log was last fetched because of a message, and the outcome.
    pinned_refreshes: Mutex<HashMap<String, (Instant, PeerRefresh)>>,
    /// `0x07` envelopes waiting for a DID log, and since when.
    deferred_setups: Mutex<HashMap<String, Instant>>,
    /// Peers to handshake with again after our own X25519 key changed.
    rehandshakes: Mutex<Vec<(String, PeerId)>>,
    /// Serializes `finish_pairing` between `redeem_invite` and `run_session_tick` so an invite
    /// is never pinned or audited twice concurrently.
    pairing_finish_lock: Mutex<()>,
    /// Locally authorized peers for which we recently answered an invite (`layr0-pair-accept-v1`).
    /// Strictly outbound: allows bounded `0x07` retry while the inviter finishes invite redemption.
    recent_invite_answers: Mutex<HashMap<String, Instant>>,
    /// The DID is deactivated and the keys are gone. Set once, never cleared.
    revoked: AtomicBool,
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
        let egress = policy
            .egress_policy()
            .map_err(|e| CustodyError::Codec(format!("invalid policy.toml: {e}")))?;
        if let Some(wake) = &policy.wake {
            wake.validate()
                .map_err(|e| CustodyError::Codec(format!("invalid policy.toml: {e}")))?;
            if wake.enabled && policy.peer_mode == PeerMode::Open {
                tracing::warn!(
                    state_dir = %config.state_dir.display(),
                    "policy.toml enables [wake] with peer_mode = \"open\"; \
                     consider pinning allowed peers with `layr0 peer add --pin <did>`"
                );
            }
        }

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
        lifecycle::warn_if_pending(&config.state_dir);
        let x25519_for_sm = identity.clone_x25519_for_session_manager()?;
        let x25519_secret_bytes = Zeroizing::new(
            BASE64_STANDARD
                .decode(x25519_for_sm.private_key_base64())
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
                .unwrap_or([0u8; 32]),
        );

        let session_manager = SessionManager::with_require_pq(x25519_for_sm, config.require_pq);
        session_manager.set_message_contract(true);
        let message_ledger = MessageLedger::load(&config.state_dir, identity.did().to_string());
        let mut inbox_store =
            InboxStore::load(config.state_dir.join("inbox"), identity.did().to_string());
        // A crash may have come between recording a completion and deleting the message.
        inbox_store.drop_completed(|id, from| message_ledger.is_done(id, Some(from)));
        let restored_peers = load_persisted_peers(&config.state_dir, &session_manager)?;
        let webvh_tips = WebvhTipStore::load(&config.state_dir)?;
        let reconcile = webvh_tips.reconcile_with_persisted_peers(&restored_peers)?;
        let quarantined_peers = reconcile.quarantined_peers;
        let suppress_manual_signer_peers = reconcile.suppress_manual_signer_peers;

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
            if !matches!(
                policy.evaluate_peer_at(&entry.did, config.clock.now()),
                PolicyDecision::Allowed
            ) {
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
            // P1-2 & P1-3: Never restore stale or deactivated peers whose `peers.cbor` entry
            // lags behind or conflicts with `webvh_tips.cbor` (e.g., after a split crash).
            if quarantined_peers.contains(&entry.did) {
                let safe_did = sanitize_audit_token(&entry.did, 160);
                tracing::warn!(
                    peer_did = %safe_did,
                    "quarantining persisted peer from peers.cbor due to newer/deactivated tip in webvh_tips.cbor"
                );
                let _ = audit.record(
                    0,
                    daemon_uid,
                    "startup_peer_quarantined",
                    "quarantined",
                    Some(&format!("peer={safe_did}")),
                );
                continue;
            }
            let x_bytes = BASE64_STANDARD
                .decode(entry.x25519_pub_b64.trim())
                .map_err(|e| {
                    CustodyError::Codec(format!(
                        "corrupt peers.cbor x25519 for '{}': {e}",
                        entry.did
                    ))
                })?;
            let x_arr = <[u8; 32]>::try_from(x_bytes.as_slice()).map_err(|_| {
                CustodyError::Codec(format!(
                    "corrupt peers.cbor x25519 length for '{}'",
                    entry.did
                ))
            })?;
            let peer_pub = x25519_dalek::PublicKey::from(x_arr);
            let mlkem768_pub = match entry.mlkem768_pub_b64.as_deref() {
                Some(b64) => {
                    let raw = BASE64_STANDARD.decode(b64.trim()).map_err(|e| {
                        CustodyError::Codec(format!(
                            "corrupt peers.cbor mlkem768 for '{}': {e}",
                            entry.did
                        ))
                    })?;
                    Some(validate_encapsulation_key(&raw).map_err(|_| {
                        CustodyError::Codec(format!(
                            "corrupt peers.cbor invalid mlkem768 key for '{}'",
                            entry.did
                        ))
                    })?)
                }
                None => None,
            };
            let mldsa65_pub = if suppress_manual_signer_peers.contains(&entry.did) {
                let safe_did = sanitize_audit_token(&entry.did, 160);
                tracing::warn!(
                    peer_did = %safe_did,
                    "suppressing stale Manual ML-DSA-65 signer due to pending_signing_key_removal in webvh_tips.cbor"
                );
                let _ = audit.record(
                    0,
                    daemon_uid,
                    "startup_manual_signer_suppressed",
                    "suppressed",
                    Some(&format!("peer={safe_did}")),
                );
                None
            } else {
                match entry.mldsa65_pub_b64.as_deref() {
                    Some(b64) => {
                        let raw = BASE64_STANDARD.decode(b64.trim()).map_err(|e| {
                            CustodyError::Codec(format!(
                                "corrupt peers.cbor mldsa65 for '{}': {e}",
                                entry.did
                            ))
                        })?;
                        Some(MlDsa65PublicKey::from_bytes(&raw).map_err(|_| {
                            CustodyError::Codec(format!(
                                "corrupt peers.cbor invalid mldsa65 key for '{}'",
                                entry.did
                            ))
                        })?)
                    }
                    None => None,
                }
            };
            let parsed_addr = match entry.addr.as_deref() {
                Some(s) => Some(s.parse::<SocketAddr>().map_err(|e| {
                    CustodyError::Codec(format!(
                        "corrupt peers.cbor addr '{s}' for '{}': {e}",
                        entry.did
                    ))
                })?),
                None => None,
            };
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

            // Preserve explicit persisted provenance (do not infer VerifiedWebvhLog from sequence).
            let key_source = entry.key_source;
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
                    key_source,
                    last_webvh_seq: entry.last_webvh_seq,
                    last_webvh_version_id: entry.last_webvh_version_id,
                    awaiting_confirm: false,
                    last_handshake_init_at: None,
                    repeatable_init: None,
                    answered_init: None,
                    answered_init_repeats_left: 0,
                    post_invite_repeat_budget: 0,
                },
            );
        }

        let invites = invites::InviteStore::load(&config.state_dir);
        let peer_policy = policy.clone();
        // Code that consults the wrong copy denies everyone instead of using stale peers.
        policy.peer_mode = PeerMode::Allowlist;
        policy.allowed_peers.clear();
        policy.peer_leases.clear();

        let (operator_relay_url, initial_relay_client) = match config.relay_url {
            Some(ref raw_url) => {
                let (client, _status) =
                    DaemonRelayClient::connect(raw_url, config.allow_insecure_local_relay, &egress)
                        .await
                        .map_err(|e| {
                            CustodyError::Io(format!("connect --relay-url '{raw_url}': {e}"))
                        })?;
                let normalized = client.base_url().to_string();
                (Some(normalized), Some(client))
            }
            None => (None, None),
        };

        let (relay_ws_gen_tx, _) = tokio::sync::watch::channel(0u64);
        let relay_ws_reconcile_interval = config.relay_ws_reconcile_interval.clamp(
            Duration::from_secs(1),
            Duration::from_secs(MAX_RELAY_WS_RECONCILE_SECS),
        );

        Ok(Arc::new(Self {
            lock,
            identity: RwLock::new(identity),
            session_manager,
            v2_peer_dir,
            cookies: CookieManager::new(),
            udp: Arc::new(udp),
            listen_addr,
            policy,
            egress,
            peer_policy: parking_lot::RwLock::new(peer_policy),
            peer_reload_lock: Mutex::new(()),
            reported_leases: Mutex::default(),
            invites: Mutex::new(invites),
            invite_sweep: Mutex::default(),
            clock: config.clock,
            ipc_token: config.ipc_token,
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
            relay_idle_poll_interval: config.relay_idle_poll_interval,
            relay_active_window: config.relay_active_window,
            relay_ws_enabled: config.relay_ws_enabled,
            relay_ws_reconcile_interval,
            relay_ws_reconnect_initial: config.relay_ws_reconnect_initial,
            relay_ws_reconnect_max: config.relay_ws_reconnect_max,
            relay_ws_ping_interval: config.relay_ws_ping_interval,
            relay_ws_connected: AtomicBool::new(false),
            relay_ws_reconcile_anchor: Mutex::new(Instant::now()),
            relay_ws_gen_tx,
            ws_push_seq: AtomicU64::new(0),
            ws_peeked_push_seq: AtomicU64::new(0),
            relay_urgent_wake: AtomicBool::new(false),
            last_relay_activity: Mutex::new(None),
            wait_inbox_waiters: AtomicU32::new(0),
            background_relay_poller_running: AtomicBool::new(false),
            relay_poll_notify: Notify::new(),
            unregistered_setup_strikes: Mutex::new(HashMap::new()),
            sealed_transient_strikes: Mutex::new(HashMap::new()),
            deferred_acks: Mutex::new(DeferredAckQueue::default()),
            deferred_did_fetches: Mutex::new(DeferredDidFetchQueue::default()),
            pending_fragment_envelopes: Mutex::new(PendingFragmentTracker::default()),
            sealed_replay: Mutex::new(sealed_replay),
            approval_nonces: Mutex::new(approval_nonces),
            webvh_tips,
            peers_persist_lock: Mutex::new(()),
            persistence_quarantined: AtomicBool::new(false),
            #[cfg(test)]
            connect_before_commit_lock_notify: Mutex::new(None),
            sender_key_cache: Mutex::new(HashMap::new()),
            client_sessions: Mutex::new(HashMap::new()),
            peers_by_did: Mutex::new(peers_by_did),
            did_by_peer_id: Mutex::new(did_by_peer_id),
            next_peer_id,
            inbound_queue: Mutex::new(inbox_store),
            message_ledger: Mutex::new(message_ledger),
            unstored_message: Mutex::default(),
            received_receipts: Mutex::default(),
            receipt_notify: Notify::new(),
            inbox_tracker: Mutex::new(inbox::InboxTracker::default()),
            inbox_notify: Notify::new(),
            handshake_notify: Notify::new(),
            boot_id: generate_daemon_boot_id(),
            socket_path: config.socket_path,
            operator_socket_path: config.operator_socket_path,
            tick_interval: config.tick_interval,
            x25519_secret_bytes: parking_lot::RwLock::new(x25519_secret_bytes),
            pinned_refreshes: Mutex::default(),
            deferred_setups: Mutex::default(),
            rehandshakes: Mutex::default(),
            pairing_finish_lock: Mutex::new(()),
            recent_invite_answers: Mutex::default(),
            revoked: AtomicBool::new(false),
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

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    pub async fn did(&self) -> String {
        self.identity.read().await.did().to_string()
    }

    pub fn peer_count(&self) -> usize {
        self.peers_by_did.lock().len()
    }

    /// Returns `true` when operator-configured `[wake]` dispatch is enabled in `policy.toml`.
    pub fn wake_enabled(&self) -> bool {
        self.policy.wake.as_ref().is_some_and(|w| w.enabled)
    }
}

/// Generate a random 16-byte lowercase hex nonce for a daemon boot instance.
fn generate_daemon_boot_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

impl AgentDaemon {
    pub fn session_manager(&self) -> &SessionManager {
        &self.session_manager
    }

    fn peer_entry_to_persisted(e: &PeerBookEntry) -> PersistedPeerBookEntry {
        PersistedPeerBookEntry {
            did: e.did.clone(),
            x25519_pub_b64: BASE64_STANDARD.encode(e.x25519_pub.as_bytes()),
            mlkem768_pub_b64: e.mlkem768_pub.map(|k| BASE64_STANDARD.encode(k)),
            mldsa65_pub_b64: e
                .mldsa65_pub
                .as_ref()
                .map(|k| BASE64_STANDARD.encode(k.as_bytes())),
            wire_version: e.wire_version,
            addr: e.addr.map(|a| a.to_string()),
            key_source: e.key_source,
            last_webvh_seq: e.last_webvh_seq,
            last_webvh_version_id: e.last_webvh_version_id.clone(),
        }
    }

    fn write_persisted_peers_locked(
        &self,
        peers: Vec<PersistedPeerBookEntry>,
    ) -> Result<(), AtomicWriteError> {
        let persisted =
            PersistedPeerState::from_session_manager_and_peers(&self.session_manager, peers);
        let mut buf = Vec::new();
        ciborium::into_writer(&persisted, &mut buf).map_err(|e| {
            AtomicWriteError::BeforeRename(CustodyError::Codec(format!("encode peers.cbor: {e}")))
        })?;
        atomic_write_bytes_checked(&self.lock.state_dir().join("peers.cbor"), &buf, 0o600)
    }

    pub(super) fn is_current_peer_id(&self, peer_did: &str, peer_id: PeerId) -> bool {
        self.peers_by_did
            .lock()
            .get(peer_did)
            .is_some_and(|e| e.peer_id == peer_id)
    }

    /// Evict a peer's transport registration and retire its session/caches in RAM (used when
    /// a peer is deactivated, loses all X25519 keys, or hits a split-persistence error).
    fn quarantine_peer_in_ram_locked(
        &self,
        book: &mut HashMap<String, PeerBookEntry>,
        peer_did: &str,
    ) {
        if let Some(removed) = book.remove(peer_did) {
            let _ = self.retire_peer(removed.peer_id);
        }
        self.pending_fragment_envelopes.lock().clear_peer(peer_did);
        self.sender_key_cache.lock().remove(peer_did);
    }

    pub fn persist_peers(&self) -> Result<(), CustodyError> {
        let _persist_guard = self.peers_persist_lock.lock();
        if self.persistence_quarantined.load(Ordering::SeqCst) {
            return Err(CustodyError::Io(
                "daemon persistence state is quarantined after post-rename sync failure".into(),
            ));
        }
        let peers = {
            let map = self.peers_by_did.lock();
            map.values().map(Self::peer_entry_to_persisted).collect()
        };
        match self.write_persisted_peers_locked(peers) {
            Ok(()) => Ok(()),
            Err(AtomicWriteError::BeforeRename(e)) => Err(e),
            Err(AtomicWriteError::AfterRenameSync(e)) => {
                self.persistence_quarantined.store(true, Ordering::SeqCst);
                Err(e)
            }
        }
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

        let sockets = [&self.socket_path, &self.operator_socket_path]
            .map(|path| socket_inode(path).map(|inode| (path.clone(), inode)))
            .into_iter()
            .flatten()
            .collect();
        let connections = Arc::new(Connections::default());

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

        // Reads DID logs, which can take seconds, so the tick above must not wait for it.
        let freshness_daemon = Arc::clone(self);
        let mut freshness_shutdown = shutdown_tx.subscribe();
        let freshness_task = tokio::spawn(async move {
            loop {
                let pass = async {
                    tokio::time::sleep(LIVE_PEER_CHECK_INTERVAL).await;
                    freshness_daemon.refresh_live_peers().await;
                };
                tokio::select! {
                    _ = freshness_shutdown.changed() => break,
                    () = pass => {}
                }
            }
        });

        // Signs, sends and verifies receipts, which needs the network, too.
        let receipt_daemon = Arc::clone(self);
        let mut receipt_shutdown = shutdown_tx.subscribe();
        let receipt_task = tokio::spawn(async move {
            loop {
                let pass = async {
                    tokio::select! {
                        () = receipt_daemon.receipt_notify.notified() => {}
                        () = tokio::time::sleep(contract::RECEIPT_INTERVAL) => {}
                    }
                    receipt_daemon.run_receipts().await;
                };
                tokio::select! {
                    _ = receipt_shutdown.changed() => break,
                    () = pass => {}
                }
            }
        });

        // 3. Agent socket RPC accept loop (`SocketChannel::Agent`)
        let agent_daemon = Arc::clone(self);
        let agent_connections = Arc::clone(&connections);
        let agent_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = agent_shutdown.changed() => break,
                    res = agent_listener.accept() => {
                        match res {
                            Ok((stream, _addr)) => {
                                let d = Arc::clone(&agent_daemon);
                                agent_connections.track(tokio::spawn(async move {
                                    d.handle_unix_connection(SocketChannel::Agent, stream).await;
                                }));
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
        let operator_connections = Arc::clone(&connections);
        let mut op_shutdown = shutdown_tx.subscribe();
        let op_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = op_shutdown.changed() => break,
                    res = operator_listener.accept() => {
                        match res {
                            Ok((stream, _addr)) => {
                                let d = Arc::clone(&op_daemon);
                                operator_connections.track(tokio::spawn(async move {
                                    d.handle_unix_connection(SocketChannel::Operator, stream).await;
                                }));
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "operator.sock accept error");
                            }
                        }
                    }
                }
            }
        });

        // 5. Background HTTP v2 relay poller: completes `session_setup` handshakes/rekeys,
        //    eagerly decrypts `type: "message"` envelopes into `inbound_queue` while ephemeral
        //    Wire v2 receiver indices are active (respecting `MAX_INBOUND_QUEUE` backpressure
        //    without ACKing when full, matching direct UDP semantics), and refreshes sealed
        //    envelope metadata in one combined `GET /v2/messages` pass.
        //    While WebSocket `/v2/inbox` push is connected and healthy, push wake hints drive
        //    immediate drains via `relay_poll_notify` and timer-driven polls back off to
        //    `relay_ws_reconcile_interval` (default 120s). On WS disconnect/failure, polling
        //    immediately falls back to adaptive HTTP polling (`relay_idle_poll_interval`).
        self.background_relay_poller_running
            .store(true, Ordering::Release);
        let relay_daemon = Arc::clone(self);
        let mut relay_shutdown = shutdown_tx.subscribe();
        let relay_task = tokio::spawn(async move {
            let mut backoff = RelayPollBackoff::new(
                relay_daemon.relay_poll_interval,
                relay_daemon.relay_idle_poll_interval,
                relay_daemon.relay_active_window,
            );
            let mut rate_limit_until: Option<Instant> = None;
            let mut last_ws_push_poll_at: Option<Instant> = None;
            loop {
                let now = Instant::now();
                let has_pending_hs = relay_daemon.has_pending_relay_handshakes();
                let has_deferred = !relay_daemon.deferred_acks.lock().is_empty();
                let last_activity = *relay_daemon.last_relay_activity.lock();
                let ws_connected = relay_daemon.is_relay_ws_connected();
                let ws_anchor = *relay_daemon.relay_ws_reconcile_anchor.lock();
                let mut sleep_dur = backoff.next_sleep_with_ws(
                    now,
                    has_pending_hs,
                    has_deferred,
                    last_activity,
                    ws_connected,
                    relay_daemon.relay_ws_reconcile_interval,
                    ws_anchor,
                );
                if let Some(until) = rate_limit_until {
                    let rl_rem = until.saturating_duration_since(now);
                    if rl_rem > sleep_dur {
                        sleep_dur = rl_rem;
                    }
                }
                let mut woken_by_notify = false;
                let mut woken_by_ws_push = false;
                tokio::select! {
                    _ = relay_shutdown.changed() => break,
                    _ = relay_daemon.relay_poll_notify.notified() => {
                        woken_by_notify = true;
                        let urgent = relay_daemon.relay_urgent_wake.swap(false, Ordering::AcqRel);
                        if urgent {
                            rate_limit_until = None;
                            backoff.on_woken_by_notify();
                        } else {
                            // WS push hint wake: preserve active HTTP 429 backoff instead of
                            // cancelling it on a push burst.
                            if rate_limit_until.is_some_and(|until| Instant::now() < until) {
                                continue;
                            }
                            woken_by_ws_push = true;
                            backoff.on_ws_push_wake();
                        }
                    }
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
                // Trailing-edge throttle on WS push wakes: zero delay on a normal single push
                // after idle, while a flood of push frames coalesces into bounded drains
                // without dropping the trailing push.
                if woken_by_ws_push {
                    if let Some(prev) = last_ws_push_poll_at {
                        let elapsed = prev.elapsed();
                        if elapsed < WS_PUSH_MIN_POLL_GAP {
                            tokio::select! {
                                _ = relay_shutdown.changed() => break,
                                _ = tokio::time::sleep(WS_PUSH_MIN_POLL_GAP - elapsed) => {}
                            }
                        }
                    }
                }
                // If WS connected cleanly while we were sleeping on a pre-WS short timer
                // and no urgent work or reconcile deadline is due, loop around and enter the
                // calm WS reconciliation sleep without issuing a redundant HTTP poll.
                if !woken_by_notify
                    && relay_daemon.is_relay_ws_connected()
                    && !relay_daemon.has_pending_relay_handshakes()
                    && relay_daemon.deferred_acks.lock().is_empty()
                    && !backoff.last_poll_errored
                    && !backoff.last_poll_has_more_work
                    && relay_daemon.relay_ws_reconcile_anchor.lock().elapsed()
                        < relay_daemon.relay_ws_reconcile_interval
                {
                    continue;
                }
                let has_work_interest = !relay_daemon.peers_by_did.lock().is_empty()
                    || relay_daemon.wait_inbox_waiters.load(Ordering::Acquire) > 0
                    || relay_daemon.wake_enabled()
                    || relay_daemon.has_open_invites();
                if relay_daemon.current_relay_client().is_some() && has_work_interest {
                    if woken_by_ws_push {
                        last_ws_push_poll_at = Some(Instant::now());
                    }
                    // P1-3: Eagerly decrypt ephemeral Wire v2 `type=message` envelopes in the
                    // background, and observe `type=sealed_pq_v1` metadata for `WaitInbox`, but
                    // NEVER decrypt/record-replay/ACK `type=sealed_pq_v1` here — sealed envelopes
                    // use persisted custody keys and remain durable on the relay across daemon
                    // restarts until explicitly consumed by `AgentOp::Recv`!
                    // The one exception is an answer to an open invite, handled by the sweep.
                    if let Err(e) = relay_daemon.sweep_invites().await {
                        tracing::debug!(error = %e, "invite sweep failed");
                    }
                    match relay_daemon.poll_relay_inbox(true, None, None).await {
                        Ok(outcome) if outcome.rate_limited => {
                            relay_daemon.clear_complete_combined_poll();
                            backoff.on_poll_error(true);
                            let now_rl = Instant::now();
                            let rl_dur = backoff.next_sleep(now_rl, false, false, None);
                            rate_limit_until = Some(now_rl + rl_dur);
                        }
                        Ok(outcome) => {
                            rate_limit_until = None;
                            let after = Instant::now();
                            *relay_daemon.relay_ws_reconcile_anchor.lock() = after;
                            let in_active = backoff.is_in_active_window(
                                after,
                                *relay_daemon.last_relay_activity.lock(),
                            );
                            backoff.on_poll_success_with_more(
                                outcome.handled > 0 || outcome.discovered_sealed,
                                in_active,
                                relay_daemon.has_pending_relay_handshakes(),
                                outcome.has_more_work,
                            );
                        }
                        Err(e) => {
                            relay_daemon.clear_complete_combined_poll();
                            let is_rl = e.is_rate_limited();
                            backoff.on_poll_error(is_rl);
                            if is_rl {
                                let now_rl = Instant::now();
                                let rl_dur = backoff.next_sleep(now_rl, false, false, None);
                                rate_limit_until = Some(now_rl + rl_dur);
                            }
                            tracing::debug!(error = %e, "background relay poll failed");
                        }
                    }
                } else {
                    if relay_daemon.is_relay_ws_connected() {
                        *relay_daemon.relay_ws_reconcile_anchor.lock() = Instant::now();
                    }
                    backoff.on_poll_skipped_idle();
                }
            }
            relay_daemon
                .background_relay_poller_running
                .store(false, Ordering::Release);
        });

        let mut tasks = vec![
            udp_task,
            tick_task,
            freshness_task,
            receipt_task,
            agent_task,
            op_task,
            relay_task,
        ];

        // 6. Background WebSocket `/v2/inbox` push supervisor (enabled by default; opt out via
        //    `LAYR0_RELAY_WS=0`). Treats push frames strictly as wake hints for task #5's
        //    verified HTTP drain pipeline and fails over seamlessly to HTTP polling on error.
        if self.relay_ws_enabled {
            let ws_daemon = Arc::clone(self);
            let mut ws_shutdown = shutdown_tx.subscribe();
            let mut ws_relay_gen = self.relay_ws_gen_tx.subscribe();
            let ws_task = tokio::spawn(async move {
                struct DaemonWsHooks {
                    daemon: Arc<AgentDaemon>,
                    expected_gen: u64,
                }
                impl WsSessionHooks for DaemonWsHooks {
                    fn on_connected(&self, _relay_url: &str) {
                        if *self.daemon.relay_ws_gen_tx.borrow() != self.expected_gen {
                            return;
                        }
                        *self.daemon.relay_ws_reconcile_anchor.lock() = Instant::now();
                        self.daemon
                            .relay_ws_connected
                            .store(true, Ordering::Release);
                    }
                    fn on_connected_empty(&self, relay_url: &str) {
                        if *self.daemon.relay_ws_gen_tx.borrow() != self.expected_gen {
                            return;
                        }
                        *self.daemon.relay_ws_reconcile_anchor.lock() = Instant::now();
                        self.daemon.record_ws_connected_empty(relay_url);
                    }
                    fn on_push_wake(&self) {
                        if *self.daemon.relay_ws_gen_tx.borrow() != self.expected_gen {
                            return;
                        }
                        // Always mark push unpeeked + clear `peeked_at` so later `WaitInbox`
                        // (including `timeout_ms: 0` or incremental second-sealed-message waits)
                        // never skips peeking due to a stale `ws_peek_fresh` timestamp.
                        self.daemon.mark_ws_push_unpeeked();
                        self.daemon.relay_poll_notify.notify_one();
                    }
                }

                let mut backoff = WsReconnectBackoff::new(
                    ws_daemon.relay_ws_reconnect_initial,
                    ws_daemon.relay_ws_reconnect_max,
                );
                loop {
                    let expected_gen = *ws_relay_gen.borrow_and_update();
                    let Some(relay_url) = ws_daemon.current_relay_url() else {
                        ws_daemon.relay_ws_connected.store(false, Ordering::Release);
                        tokio::select! {
                            _ = ws_shutdown.changed() => break,
                            res = ws_relay_gen.changed() => {
                                if res.is_err() {
                                    break;
                                }
                                backoff.reset();
                                continue;
                            }
                        }
                    };

                    let hooks = DaemonWsHooks {
                        daemon: Arc::clone(&ws_daemon),
                        expected_gen,
                    };
                    let outcome = run_ws_session(
                        &relay_url,
                        ws_daemon.allow_insecure_local_relay,
                        &ws_daemon.egress,
                        ws_daemon.relay_ws_ping_interval,
                        &ws_daemon.identity,
                        &hooks,
                        &mut ws_shutdown,
                        &mut ws_relay_gen,
                    )
                    .await;

                    let was_connected = if *ws_daemon.relay_ws_gen_tx.borrow() == expected_gen {
                        ws_daemon.relay_ws_connected.swap(false, Ordering::AcqRel)
                    } else {
                        false
                    };

                    match outcome {
                        WsSessionOutcome::Shutdown => break,
                        WsSessionOutcome::RelayChanged => {
                            ws_daemon.relay_ws_connected.store(false, Ordering::Release);
                            backoff.reset();
                            continue;
                        }
                        WsSessionOutcome::CleanClose { elapsed } => {
                            if was_connected {
                                // Immediately resume HTTP polling without waiting for reconcile sleep.
                                ws_daemon.wake_relay_poller_urgent();
                            }
                            if elapsed >= backoff.min_healthy_reset_duration() {
                                backoff.reset();
                            }
                        }
                        WsSessionOutcome::Error { reason, elapsed } => {
                            if was_connected {
                                tracing::warn!(
                                    relay = %relay_url,
                                    error = %reason,
                                    "relay WebSocket disconnected; falling back to HTTP polling"
                                );
                                ws_daemon.wake_relay_poller_urgent();
                            } else {
                                tracing::debug!(
                                    relay = %relay_url,
                                    error = %reason,
                                    "relay WebSocket unavailable; using HTTP polling"
                                );
                            }
                            if elapsed.is_some_and(|e| e >= backoff.min_healthy_reset_duration()) {
                                backoff.reset();
                            }
                        }
                    }

                    let delay = backoff.next_delay();
                    tokio::select! {
                        _ = ws_shutdown.changed() => break,
                        res = ws_relay_gen.changed() => {
                            if res.is_err() {
                                break;
                            }
                            backoff.reset();
                        }
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
                ws_daemon.relay_ws_connected.store(false, Ordering::Release);
            });
            tasks.push(ws_task);
        }

        // 7. Native operator-configured `[wake]` dispatcher (default-off when absent/disabled).
        let wake_task = self
            .policy
            .wake
            .clone()
            .filter(|w| w.enabled)
            .map(|wake_cfg| {
                let wake_daemon = Arc::clone(self);
                let wake_shutdown = shutdown_tx.subscribe();
                tokio::spawn(async move {
                    wake::run_wake_dispatcher(wake_daemon, wake_cfg, wake_shutdown).await;
                })
            });

        Ok(DaemonHandle {
            daemon: Arc::clone(self),
            shutdown_tx,
            tasks,
            wake_task,
            connections,
            sockets,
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

    pub fn is_relay_ws_connected(&self) -> bool {
        self.relay_ws_connected.load(Ordering::Acquire)
    }

    pub(super) fn has_unpeeked_ws_push(&self) -> bool {
        self.ws_push_seq.load(Ordering::Acquire) != self.ws_peeked_push_seq.load(Ordering::Acquire)
    }

    pub(super) fn mark_ws_push_seq_peeked(&self, seen_seq: u64) {
        let _ = self
            .ws_peeked_push_seq
            .fetch_max(seen_seq, Ordering::AcqRel);
    }

    pub(super) fn wake_relay_poller_urgent(&self) {
        self.relay_urgent_wake.store(true, Ordering::Release);
        self.relay_poll_notify.notify_one();
    }

    pub fn current_relay_transport(&self) -> Option<String> {
        self.current_relay_client()?;
        if self.is_relay_ws_connected() {
            Some("websocket".to_string())
        } else {
            Some("http-poll".to_string())
        }
    }

    pub(super) fn effective_relay_idle_poll_interval(&self) -> Duration {
        let bounded_fast = self.relay_poll_interval.min(MAX_RELAY_IDLE_POLL_INTERVAL);
        self.relay_idle_poll_interval
            .min(MAX_RELAY_IDLE_POLL_INTERVAL)
            .max(bounded_fast)
    }

    pub(super) fn effective_relay_background_poll_interval(&self) -> Duration {
        if self.is_relay_ws_connected() {
            self.relay_ws_reconcile_interval
        } else {
            self.effective_relay_idle_poll_interval()
        }
    }

    fn note_relay_activity(&self) {
        *self.last_relay_activity.lock() = Some(Instant::now());
    }

    /// Returns `true` only when a relay peer has an actively in-flight Wire v2 handshake or
    /// rekey (`AwaitingConfirm`, `ResponderUnconfirmed`, `Rekeying`, or a replacement candidate).
    /// Persisted/idle/expired peers with no active handshake return `false` so idle backoff works.
    fn has_pending_relay_handshakes(&self) -> bool {
        let map = self.peers_by_did.lock();
        map.values().any(|e| {
            if e.addr.is_some() {
                return false;
            }
            self.session_manager.has_replacement_candidate(e.peer_id)
                || matches!(
                    self.session_manager.peer_session_state(e.peer_id),
                    Some(
                        SessionState::AwaitingConfirm
                            | SessionState::ResponderUnconfirmed
                            | SessionState::Rekeying
                    )
                )
        })
    }

    fn peer_did_for_id(&self, peer_id: PeerId) -> Option<String> {
        self.did_by_peer_id.lock().get(&peer_id.0).cloned()
    }

    /// Admit direct handshakes from a peer. Hold `peers_by_did`, so that the hint key can never be
    /// derived from an X25519 key of ours that a rotation is replacing.
    fn register_v2_responder(
        &self,
        peer_id: PeerId,
        peer_pub: x25519_dalek::PublicKey,
        did: &str,
        addr: Option<SocketAddr>,
    ) {
        let secret = x25519_dalek::StaticSecret::from(**self.x25519_secret_bytes.read());
        if let Ok(shared) = kdf::compute_static_shared(&secret, &peer_pub) {
            let shared = Zeroizing::new(shared);
            self.v2_peer_dir.register_peer(
                peer_id,
                peer_pub,
                Some(did.to_string()),
                addr.unwrap_or(self.listen_addr),
                Zeroizing::new(mac::compute_hint_key(&shared)),
            );
        }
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

    /// Apply the peer settings in force now, including leases.
    pub(super) fn evaluate_peer(&self, peer_did: &str) -> PolicyDecision {
        self.peer_policy
            .read()
            .evaluate_peer_at(peer_did, self.clock.now())
    }

    /// Resolve the DID that owns an authenticated session and apply the
    /// per-peer policy. A session with no known DID, or whose DID is denied,
    /// is retired and `None` is returned: the caller must drop the packet.
    fn authorize_session_peer(&self, peer_id: PeerId, src: SocketAddr) -> Option<String> {
        let (reason, denied_did) = match self.peer_did_for_id(peer_id) {
            Some(did) if matches!(self.evaluate_peer(&did), PolicyDecision::Allowed) => {
                return Some(did);
            }
            Some(did) => ("peer denied by allowed_peers", Some(did)),
            None => ("no known DID for session", None),
        };
        tracing::warn!(peer_id = peer_id.0, %src, reason, "dropped inbound UDP packet");
        let detail = match denied_did {
            Some(did) => format!(
                "peer_id={} from={} reason={reason}",
                peer_id.0,
                sanitize_audit_token(&did, 160)
            ),
            None => format!("peer_id={} reason={reason}", peer_id.0),
        };
        let _ = self.audit.record(
            0,
            self.daemon_uid,
            "udp_recv",
            "denied_policy",
            Some(&detail),
        );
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
        self.finish_pairings().await;
        self.enforce_leases();
        self.expire_message_leases();
        self.erase_expired_kem().await;
        self.run_rehandshakes().await;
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
                            self.note_relay_activity();
                            self.wake_relay_poller_urgent();
                        }
                        let _ = self.persist_peers();
                    }
                }
                SessionAction::RekeyDeadlineExpired { .. } => {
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
                            self.note_relay_activity();
                            self.wake_relay_poller_urgent();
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
                // The next tick would end these registrations; do not answer until then.
                if self.has_registered_peer_to_deny() {
                    self.enforce_leases();
                }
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
                        let received = self
                            .receive_wire_message(&from_did, peer_id, payload, raw, false)
                            .await;
                        if let Err(contract::NotReceived::Refused(reason)) = received {
                            tracing::warn!(%src, reason, "dropped a decrypted message");
                        }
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

        let (token, raw_req) = match read_request_frame(&mut stream, self.ipc_token.is_some()).await
        {
            Ok(frame) => frame,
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

        if let Err((decision, message)) = self.check_ipc_token(channel, token.as_ref()) {
            let _ = self
                .audit
                .record(creds.pid, creds.uid, "socket_auth", decision, None);
            let resp = AgentResponse::Error {
                code: "unauthorized".to_string(),
                message: message.to_string(),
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

    /// Returns the audit decision and the message for the client if the request is refused.
    fn check_ipc_token(
        &self,
        channel: SocketChannel,
        presented: Option<&IpcToken>,
    ) -> Result<(), (&'static str, &'static str)> {
        let Some(expected) = &self.ipc_token else {
            return Ok(());
        };
        match (channel, presented) {
            (SocketChannel::Operator, None) => Ok(()),
            (SocketChannel::Operator, Some(_)) => Err((
                "denied_ipc_token_on_operator_socket",
                "operator.sock does not accept agent IPC tokens",
            )),
            (SocketChannel::Agent, Some(token)) if token == expected => Ok(()),
            (SocketChannel::Agent, Some(_)) => Err(("denied_wrong_ipc_token", "wrong IPC token")),
            (SocketChannel::Agent, None) => Err((
                "denied_missing_ipc_token",
                "this agent requires an IPC token; pass --ipc-token-file or set \
                 LAYR0_IPC_TOKEN_FILE",
            )),
        }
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

        // Without this, a caller with no token could use operator.sock instead.
        if self.ipc_token.is_some()
            && channel == SocketChannel::Operator
            && !op.requires_operator_channel()
            && !matches!(op, AgentOp::Status)
        {
            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                op_name,
                "denied_agent_channel_required",
                Some("agent op rejected on operator.sock because agent.sock requires a token"),
            );
            return AgentResponse::Error {
                code: "agent_channel_required".to_string(),
                message: format!("operation '{op_name}' requires agent.sock and its IPC token"),
            };
        }

        // Messages that were decrypted before the revocation can still be read.
        if self.revoked.load(Ordering::SeqCst)
            && !matches!(
                op,
                AgentOp::Status
                    | AgentOp::PeerSummary
                    | AgentOp::Recv { .. }
                    | AgentOp::RecvFrom { .. }
                    | AgentOp::WaitInbox { .. }
                    | AgentOp::LeaseInbox { .. }
                    | AgentOp::PeekInbox { .. }
                    | AgentOp::CompleteMessage { .. }
                    | AgentOp::NackMessage { .. }
                    | AgentOp::MessageStatus { .. }
                    | AgentOp::Lifecycle { .. }
            )
        {
            self.audit_peer_op(&creds, op_name, "denied_revoked", None);
            return AgentResponse::Error {
                code: "identity_revoked".to_string(),
                message: "this identity has been revoked; its keys are destroyed".to_string(),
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
                    peer_mode: Some(self.peer_policy.read().peer_mode),
                    allowed_mailboxes: self.policy.allowed_mailboxes.clone(),
                    multimail_service_did: self.policy.multimail_service_did.clone(),
                    relay_url: self.current_relay_url(),
                    relay_transport: self.current_relay_transport(),
                    trusted_owner_roots: self.policy.trusted_owner_roots.clone(),
                    has_owner_delegation: has_local_owner_delegation(self.state_dir()),
                    daemon_boot_id: Some(self.boot_id.clone()),
                    owner_notices: self.owner_notices(channel),
                };
                let _ = self
                    .audit
                    .record(creds.pid, creds.uid, op_name, "allowed", None);
                resp
            }

            AgentOp::PeerSummary => self.op_peer_summary(creds),

            AgentOp::ConnectRelay { relay_url } => self.op_connect_relay(creds, relay_url).await,

            AgentOp::Connect {
                peer_did,
                peer_x25519_pub_b64,
                peer_wire_versions,
                peer_addr,
                peer_mlkem768_pub_b64,
                peer_mldsa65_pub_b64,
                peer_webvh_log,
            } => {
                self.op_connect(
                    creds,
                    peer_did,
                    peer_x25519_pub_b64,
                    peer_wire_versions,
                    peer_addr,
                    peer_mlkem768_pub_b64,
                    peer_mldsa65_pub_b64,
                    peer_webvh_log,
                )
                .await
            }

            AgentOp::Send {
                peer_did,
                payload,
                sealed,
                in_reply_to,
                request_receipt,
            } => {
                let outbound = Outbound::Message {
                    payload: &payload,
                    in_reply_to,
                    request_receipt,
                };
                self.op_send(creds, peer_did, outbound, sealed).await
            }

            AgentOp::Recv { max_messages } => self.op_recv(creds, None, max_messages).await,

            AgentOp::RecvFrom {
                from_did,
                max_messages,
            } => self.op_recv(creds, Some(&from_did), max_messages).await,

            AgentOp::LeaseInbox {
                from_did,
                max_messages,
                lease_secs,
            } => {
                self.op_lease_inbox(creds, from_did.as_deref(), max_messages, lease_secs)
                    .await
            }

            AgentOp::PeekInbox {
                from_did,
                max_messages,
                dead_letters,
            } => {
                self.op_peek_inbox(creds, from_did.as_deref(), max_messages, dead_letters)
                    .await
            }

            AgentOp::CompleteMessage {
                message_id,
                lease_token,
                outcome,
                receipt,
            } => self.op_complete_message(
                creds,
                message_id,
                lease_token.as_deref(),
                outcome,
                receipt,
            ),

            AgentOp::NackMessage {
                message_id,
                lease_token,
            } => self.op_nack_message(creds, message_id, lease_token.as_deref()),

            AgentOp::MessageStatus { message_id } => {
                self.op_message_status(creds, message_id).await
            }

            AgentOp::EnsurePeer {
                peer_did,
                peer_x25519_pub_b64,
                peer_mlkem768_pub_b64,
                peer_mldsa65_pub_b64,
                peer_webvh_log,
            } => {
                self.op_ensure_peer(
                    creds,
                    peer_did,
                    peer_x25519_pub_b64,
                    peer_mlkem768_pub_b64,
                    peer_mldsa65_pub_b64,
                    peer_webvh_log,
                )
                .await
            }

            AgentOp::ObserveWebvhLog {
                peer_did,
                peer_webvh_log,
            } => {
                self.op_observe_webvh_log(creds, peer_did, peer_webvh_log)
                    .await
            }

            AgentOp::WaitInbox {
                from_did,
                after_seq,
                after_boot_id,
                timeout_ms,
            } => {
                self.op_wait_inbox(
                    creds,
                    from_did,
                    after_seq,
                    after_boot_id,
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
                            canonical_body_json: None,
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

            AgentOp::SignBugStatusRequest {
                report_id,
                status_url,
            } => {
                if !crate::report_bug::is_valid_report_id(&report_id) {
                    let msg = format!("invalid report_id '{report_id}'");
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        op_name,
                        "denied_invalid",
                        Some(&msg),
                    );
                    return AgentResponse::Error {
                        code: "invalid_report_id".to_string(),
                        message: msg,
                    };
                }

                let origin = match crate::agent::relay_http::normalize_relay_origin(&status_url) {
                    Ok(o) => o,
                    Err(e) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            op_name,
                            "denied_invalid",
                            Some(&e),
                        );
                        return AgentResponse::Error {
                            code: "invalid_status_url".to_string(),
                            message: e,
                        };
                    }
                };

                let parsed = match reqwest::Url::parse(&origin) {
                    Ok(u) => u,
                    Err(e) => {
                        return AgentResponse::Error {
                            code: "invalid_status_url".to_string(),
                            message: format!("invalid normalized status URL: {e}"),
                        };
                    }
                };
                let target_uri = format!("{origin}/v1/reports/{report_id}/status");
                let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
                let is_loopback_ip = host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());

                let allowed = match parsed.scheme() {
                    "http" => self.allow_insecure_local_relay && is_loopback_ip,
                    "https" => {
                        origin == crate::report_bug::DEFAULT_BUGS_STATUS_URL
                            || (self.allow_insecure_local_relay && is_loopback_ip)
                            || matches!(
                                self.policy.evaluate_http_sign(&target_uri),
                                PolicyDecision::Allowed
                            )
                    }
                    _ => false,
                };
                if !allowed {
                    let msg = if parsed.scheme() == "http" {
                        format!(
                            "host_not_allowed: refusing plaintext http:// status URL '{origin}' \
                             without daemon --allow-insecure-local-relay on loopback"
                        )
                    } else {
                        format!(
                            "host_not_allowed: status host '{host}' is not '{}' and not in \
                             policy.toml allowed_http_hosts",
                            crate::report_bug::DEFAULT_BUGS_STATUS_URL
                        )
                    };
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        op_name,
                        "denied_policy",
                        Some(&msg),
                    );
                    return AgentResponse::Error {
                        code: "host_not_allowed".to_string(),
                        message: msg,
                    };
                }

                let created = Utc::now().timestamp().max(0) as u64;
                let ttl = DEFAULT_HTTP_SIG_TTL_SECS.clamp(1, HTTPSIG_MAX_REQUEST_TTL_SECS);
                let nonce = uuid::Uuid::new_v4().to_string();
                let id = self.identity.read().await;
                let did = id.did().to_string();
                match id.sign_relay_http_request("GET", &target_uri, b"", created, ttl, &nonce) {
                    Ok(headers) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            op_name,
                            "allowed",
                            Some(&format!("GET {target_uri}")),
                        );
                        AgentResponse::SignedHttpRequest {
                            did,
                            session_id: String::new(),
                            content_digest: headers.content_digest,
                            date: headers.date,
                            signature_input: headers.signature_input,
                            signature: headers.signature,
                            signature_agent: None,
                            canonical_body_json: None,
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

            AgentOp::SignDirectorySearch { target_uri } => {
                const DEFAULT_DIRECTORY_ORIGIN: &str = "https://directory.layr0.dev";
                let (parsed, origin) =
                    match crate::custody::validate_directory_search_uri(&target_uri) {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = self.audit.record(
                                creds.pid,
                                creds.uid,
                                op_name,
                                "denied_invalid",
                                Some(&e),
                            );
                            return AgentResponse::Error {
                                code: "invalid_search_url".to_string(),
                                message: e,
                            };
                        }
                    };

                let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
                let is_loopback_ip = host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());

                let allowed = match parsed.scheme() {
                    "http" => self.allow_insecure_local_relay && is_loopback_ip,
                    "https" => {
                        origin == DEFAULT_DIRECTORY_ORIGIN
                            || (self.allow_insecure_local_relay && is_loopback_ip)
                            || matches!(
                                self.policy.evaluate_http_sign(&target_uri),
                                PolicyDecision::Allowed
                            )
                    }
                    _ => false,
                };
                if !allowed {
                    let msg = if parsed.scheme() == "http" {
                        format!(
                            "host_not_allowed: refusing plaintext http:// directory search URL '{origin}' \
                             without daemon --allow-insecure-local-relay on loopback"
                        )
                    } else {
                        format!(
                            "host_not_allowed: directory host '{host}' is not '{DEFAULT_DIRECTORY_ORIGIN}' \
                             and not in policy.toml allowed_http_hosts"
                        )
                    };
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        op_name,
                        "denied_policy",
                        Some(&msg),
                    );
                    return AgentResponse::Error {
                        code: "host_not_allowed".to_string(),
                        message: msg,
                    };
                }

                let created = Utc::now().timestamp().max(0) as u64;
                let ttl = DEFAULT_HTTP_SIG_TTL_SECS.clamp(1, HTTPSIG_MAX_REQUEST_TTL_SECS);
                let nonce = uuid::Uuid::new_v4().to_string();
                let id = self.identity.read().await;
                let did = id.did().to_string();
                match id.sign_directory_search_request(&target_uri, created, ttl, &nonce) {
                    Ok(headers) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            op_name,
                            "allowed",
                            Some(&format!("GET {target_uri}")),
                        );
                        AgentResponse::SignedHttpRequest {
                            did,
                            session_id: String::new(),
                            content_digest: headers.content_digest,
                            date: headers.date,
                            signature_input: headers.signature_input,
                            signature: headers.signature,
                            signature_agent: None,
                            canonical_body_json: None,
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

            AgentOp::SignBlobRequest {
                relay_url,
                kind,
                body_sha256_hex,
            } => {
                use crate::agent::ops::BlobRequestKind;
                use sha2::Digest as _;

                let origin = match crate::agent::relay_http::normalize_relay_origin(&relay_url) {
                    Ok(o) => o,
                    Err(e) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            op_name,
                            "denied_invalid",
                            Some(&e),
                        );
                        return AgentResponse::Error {
                            code: "invalid_relay_url".to_string(),
                            message: e,
                        };
                    }
                };
                let parsed = match reqwest::Url::parse(&origin) {
                    Ok(u) => u,
                    Err(e) => {
                        return AgentResponse::Error {
                            code: "invalid_relay_url".to_string(),
                            message: format!("invalid normalized relay URL: {e}"),
                        };
                    }
                };
                let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
                let is_loopback_ip = host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());

                if parsed.scheme() == "http" && !(self.allow_insecure_local_relay && is_loopback_ip)
                {
                    let msg = format!(
                        "host_not_allowed: refusing plaintext http:// blob relay URL '{origin}' \
                         without daemon --allow-insecure-local-relay on loopback"
                    );
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        op_name,
                        "denied_policy",
                        Some(&msg),
                    );
                    return AgentResponse::Error {
                        code: "host_not_allowed".to_string(),
                        message: msg,
                    };
                }

                if let PolicyDecision::Denied(reason) = self
                    .policy
                    .evaluate_relay_url(&origin, self.operator_relay_url.as_deref())
                {
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        op_name,
                        "denied_policy",
                        Some(&reason),
                    );
                    return AgentResponse::Error {
                        code: "relay_not_allowed".to_string(),
                        message: reason,
                    };
                }

                let parse_sha256_hex = |s: &str, field: &str| -> Result<[u8; 32], String> {
                    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                        return Err(format!(
                            "{field} must be 64 lowercase hexadecimal characters"
                        ));
                    }
                    let decoded = hex::decode(s).map_err(|_| format!("invalid hex in {field}"))?;
                    let mut out = [0u8; 32];
                    out.copy_from_slice(&decoded);
                    Ok(out)
                };

                let parse_digest = |raw: Option<String>| -> Result<[u8; 32], String> {
                    let s = raw.ok_or_else(|| {
                        "body_sha256_hex is required for blob upload requests".to_string()
                    })?;
                    parse_sha256_hex(&s, "body_sha256_hex")
                };

                let empty_sha256: [u8; 32] = sha2::Sha256::digest(b"").into();
                let (method, path, body_sha256, canonical_body_json, audit_detail_suffix) =
                    match kind {
                        BlobRequestKind::Init {
                            recipient_did,
                            ciphertext_bytes,
                            ciphertext_sha256,
                            ttl_secs,
                        } => {
                            if body_sha256_hex.is_some() {
                                let msg =
                                    "body_sha256_hex must be omitted for typed Init blob requests"
                                        .to_string();
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    op_name,
                                    "denied_invalid",
                                    Some(&msg),
                                );
                                return AgentResponse::Error {
                                    code: "invalid_request".to_string(),
                                    message: msg,
                                };
                            }
                            if let Err(e) = layr0_sdk::ValidatedPeerDid::parse(&recipient_did) {
                                let msg = format!("invalid recipient_did: {e}");
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    op_name,
                                    "denied_invalid",
                                    Some(&msg),
                                );
                                return AgentResponse::Error {
                                    code: "invalid_request".to_string(),
                                    message: msg,
                                };
                            }
                            if self.is_blocklisted(&recipient_did) {
                                let msg = format!(
                                    "recipient '{recipient_did}' is on the local blocklist"
                                );
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    op_name,
                                    "denied_policy",
                                    Some(&format!("recipient={recipient_did} blocklisted")),
                                );
                                return AgentResponse::Error {
                                    code: "peer_not_allowed".to_string(),
                                    message: msg,
                                };
                            }
                            match self.evaluate_peer(&recipient_did) {
                                PolicyDecision::Allowed => {}
                                PolicyDecision::Denied(reason)
                                | PolicyDecision::PendingApproval { reason, .. } => {
                                    let _ = self.audit.record(
                                        creds.pid,
                                        creds.uid,
                                        op_name,
                                        "denied_policy",
                                        Some(&format!("recipient={recipient_did} {reason}")),
                                    );
                                    return AgentResponse::Error {
                                        code: "peer_not_allowed".to_string(),
                                        message: reason,
                                    };
                                }
                            }
                            if ciphertext_bytes == 0
                                || ciphertext_bytes
                                    > layr0_core::crypto::blob::MAX_BLOB_CIPHERTEXT_BYTES
                            {
                                let msg = format!(
                                    "ciphertext_bytes {ciphertext_bytes} out of allowed range 1..={}",
                                    layr0_core::crypto::blob::MAX_BLOB_CIPHERTEXT_BYTES
                                );
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    op_name,
                                    "denied_invalid",
                                    Some(&msg),
                                );
                                return AgentResponse::Error {
                                    code: "invalid_request".to_string(),
                                    message: msg,
                                };
                            }
                            if !(layr0_sdk::blob::MIN_BLOB_TTL_SECS
                                ..=layr0_sdk::blob::MAX_BLOB_TTL_SECS)
                                .contains(&ttl_secs)
                            {
                                let msg = format!(
                                    "ttl_secs {ttl_secs} out of allowed range {}..={}",
                                    layr0_sdk::blob::MIN_BLOB_TTL_SECS,
                                    layr0_sdk::blob::MAX_BLOB_TTL_SECS
                                );
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    op_name,
                                    "denied_invalid",
                                    Some(&msg),
                                );
                                return AgentResponse::Error {
                                    code: "invalid_request".to_string(),
                                    message: msg,
                                };
                            }
                            if let Err(msg) =
                                parse_sha256_hex(&ciphertext_sha256, "ciphertext_sha256")
                            {
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    op_name,
                                    "denied_invalid",
                                    Some(&msg),
                                );
                                return AgentResponse::Error {
                                    code: "invalid_request".to_string(),
                                    message: msg,
                                };
                            }
                            let body_bytes = match layr0_sdk::blob::build_blob_init_body(
                                &recipient_did,
                                ciphertext_bytes,
                                &ciphertext_sha256,
                                ttl_secs,
                            ) {
                                Ok(b) => b,
                                Err(e) => {
                                    return AgentResponse::Error {
                                        code: "invalid_request".to_string(),
                                        message: e.to_string(),
                                    };
                                }
                            };
                            let body_json = match String::from_utf8(body_bytes.clone()) {
                                Ok(s) => s,
                                Err(e) => {
                                    return AgentResponse::Error {
                                        code: "invalid_request".to_string(),
                                        message: e.to_string(),
                                    };
                                }
                            };
                            let digest: [u8; 32] = sha2::Sha256::digest(&body_bytes).into();
                            (
                                "POST",
                                "/v2/blobs/init".to_string(),
                                digest,
                                Some(body_json),
                                format!(" recipient={recipient_did}"),
                            )
                        }
                        BlobRequestKind::Upload { blob_id } => {
                            if let Err(e) = layr0_core::crypto::blob::validate_blob_id(&blob_id) {
                                let msg = e.to_string();
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    op_name,
                                    "denied_invalid",
                                    Some(&msg),
                                );
                                return AgentResponse::Error {
                                    code: "invalid_blob_id".to_string(),
                                    message: msg,
                                };
                            }
                            match parse_digest(body_sha256_hex) {
                                Ok(d) => (
                                    "PUT",
                                    format!("/v2/blobs/{blob_id}"),
                                    d,
                                    None,
                                    String::new(),
                                ),
                                Err(msg) => {
                                    let _ = self.audit.record(
                                        creds.pid,
                                        creds.uid,
                                        op_name,
                                        "denied_invalid",
                                        Some(&msg),
                                    );
                                    return AgentResponse::Error {
                                        code: "invalid_request".to_string(),
                                        message: msg,
                                    };
                                }
                            }
                        }
                        BlobRequestKind::Download { blob_id } => {
                            if let Err(e) = layr0_core::crypto::blob::validate_blob_id(&blob_id) {
                                let msg = e.to_string();
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    op_name,
                                    "denied_invalid",
                                    Some(&msg),
                                );
                                return AgentResponse::Error {
                                    code: "invalid_blob_id".to_string(),
                                    message: msg,
                                };
                            }
                            if body_sha256_hex.is_some() {
                                let msg = "body_sha256_hex must be omitted for GET blob requests"
                                    .to_string();
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    op_name,
                                    "denied_invalid",
                                    Some(&msg),
                                );
                                return AgentResponse::Error {
                                    code: "invalid_request".to_string(),
                                    message: msg,
                                };
                            }
                            (
                                "GET",
                                format!("/v2/blobs/{blob_id}"),
                                empty_sha256,
                                None,
                                String::new(),
                            )
                        }
                        BlobRequestKind::Delete { blob_id } => {
                            if let Err(e) = layr0_core::crypto::blob::validate_blob_id(&blob_id) {
                                let msg = e.to_string();
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    op_name,
                                    "denied_invalid",
                                    Some(&msg),
                                );
                                return AgentResponse::Error {
                                    code: "invalid_blob_id".to_string(),
                                    message: msg,
                                };
                            }
                            if body_sha256_hex.is_some() {
                                let msg =
                                    "body_sha256_hex must be omitted for DELETE blob requests"
                                        .to_string();
                                let _ = self.audit.record(
                                    creds.pid,
                                    creds.uid,
                                    op_name,
                                    "denied_invalid",
                                    Some(&msg),
                                );
                                return AgentResponse::Error {
                                    code: "invalid_request".to_string(),
                                    message: msg,
                                };
                            }
                            (
                                "DELETE",
                                format!("/v2/blobs/{blob_id}"),
                                empty_sha256,
                                None,
                                String::new(),
                            )
                        }
                    };

                let target_uri = format!("{origin}{path}");
                let created = Utc::now().timestamp().max(0) as u64;
                let ttl = DEFAULT_HTTP_SIG_TTL_SECS.clamp(1, HTTPSIG_MAX_REQUEST_TTL_SECS);
                let nonce = uuid::Uuid::new_v4().to_string();
                let id = self.identity.read().await;
                let did = id.did().to_string();
                match id.sign_relay_http_request_with_digest(
                    method,
                    &target_uri,
                    &body_sha256,
                    created,
                    ttl,
                    &nonce,
                ) {
                    Ok(headers) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            op_name,
                            "allowed",
                            Some(&format!("{method} {target_uri}{audit_detail_suffix}")),
                        );
                        AgentResponse::SignedHttpRequest {
                            did,
                            session_id: String::new(),
                            content_digest: headers.content_digest,
                            date: headers.date,
                            signature_input: headers.signature_input,
                            signature: headers.signature,
                            signature_agent: None,
                            canonical_body_json,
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

            AgentOp::ListPeers => self.op_list_peers(creds),
            AgentOp::ReloadPeers { disconnect } => self.op_reload_peers(creds, disconnect),
            AgentOp::CreateInvite {
                token_sha256,
                ttl_secs,
                alias,
                bound_did,
                peer_ttl_secs,
                on_expiry,
            } => {
                let new = invites::NewInvite {
                    token_sha256,
                    ttl_secs,
                    alias,
                    bound_did,
                    peer_ttl_secs,
                    on_expiry,
                };
                self.op_create_invite(creds, new).await
            }
            AgentOp::ListInvites => self.op_list_invites(creds),
            AgentOp::RevokeInvite { id } => self.op_revoke_invite(creds, &id),
            AgentOp::AnswerInvite {
                peer_did,
                token,
                wait_timeout_ms,
            } => {
                self.op_answer_invite(creds, peer_did, token, wait_timeout_ms)
                    .await
            }

            AgentOp::Lifecycle {
                request,
                operator_secret,
            } => {
                self.op_lifecycle(creds, op_name, request, operator_secret)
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
                in_reply_to,
                request_receipt,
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
                    in_reply_to,
                    request_receipt,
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

        match DaemonRelayClient::connect(&relay_url, self.allow_insecure_local_relay, &self.egress)
            .await
        {
            Ok((client, status)) => {
                let normalized = client.base_url().to_string();
                *self.relay_client.write() = Some(client);
                self.relay_ws_connected.store(false, Ordering::Release);
                self.relay_ws_gen_tx.send_modify(|g| *g = g.wrapping_add(1));
                self.invalidate_sealed_peek();
                self.note_relay_activity();
                self.wake_relay_poller_urgent();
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

    /// Register/persist verified peer keys in `peers_by_did` + `peers.cbor` without touching
    /// `relay_poll_lock` or initiating a Wire v2 `0x07` handshake. Safe to call from inside
    /// `sweep_invites` / `process_relay_sealed_envelope` without async recursion or deadlock.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn op_connect_quiet(
        &self,
        creds: PeerCredentials,
        peer_did: String,
        peer_x25519_pub_b64: String,
        peer_wire_versions: Vec<u16>,
        peer_addr: Option<String>,
        peer_mlkem768_pub_b64: Option<String>,
        peer_mldsa65_pub_b64: Option<String>,
        peer_webvh_log: Option<WebvhLogBundle>,
    ) -> AgentResponse {
        match self
            .commit_peer_registration(
                creds,
                peer_did.clone(),
                peer_x25519_pub_b64,
                peer_wire_versions,
                peer_addr,
                peer_mlkem768_pub_b64,
                peer_mldsa65_pub_b64,
                peer_webvh_log,
                true,
            )
            .await
        {
            Ok((peer_id, _effective_peer_pub, _parsed_addr, selected)) => {
                let session_ready = self.session_manager.is_session_upgraded(peer_id);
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
            Err(resp) => *resp,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_peer_registration(
        &self,
        creds: PeerCredentials,
        peer_did: String,
        peer_x25519_pub_b64: String,
        peer_wire_versions: Vec<u16>,
        peer_addr: Option<String>,
        peer_mlkem768_pub_b64: Option<String>,
        peer_mldsa65_pub_b64: Option<String>,
        peer_webvh_log: Option<WebvhLogBundle>,
        reuse_if_unchanged: bool,
    ) -> Result<(PeerId, x25519_dalek::PublicKey, Option<SocketAddr>, u16), Box<AgentResponse>>
    {
        match self.evaluate_peer(&peer_did) {
            PolicyDecision::Allowed => {}
            PolicyDecision::Denied(reason) | PolicyDecision::PendingApproval { reason, .. } => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "connect",
                    "denied_policy",
                    Some(&reason),
                );
                return Err(Box::new(AgentResponse::Error {
                    code: "policy_denied".to_string(),
                    message: reason,
                }));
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
                return Err(Box::new(AgentResponse::Error {
                    code: "wire_version_rejected".to_string(),
                    message: e.to_string(),
                }));
            }
        };

        let pk_bytes = match BASE64_STANDARD.decode(peer_x25519_pub_b64.trim()) {
            Ok(b) if b.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                arr
            }
            _ => {
                return Err(Box::new(AgentResponse::Error {
                    code: "invalid_pubkey".to_string(),
                    message: "peer_x25519_pub_b64 must decode to 32 bytes".to_string(),
                }));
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
                    return Err(Box::new(AgentResponse::Error {
                        code: "invalid_pubkey".to_string(),
                        message: "peer_mlkem768_pub_b64 must decode to a valid 1,184-byte ML-KEM-768 encapsulation key".to_string(),
                    }));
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
                    return Err(Box::new(AgentResponse::Error {
                        code: "invalid_pubkey".to_string(),
                        message:
                            "peer_mldsa65_pub_b64 must decode to a 1,952-byte ML-DSA-65 public key"
                                .to_string(),
                    }));
                }
            },
            None => None,
        };
        let parsed_addr = match peer_addr {
            Some(ref s) => match s.parse::<SocketAddr>() {
                Ok(a) => Some(a),
                Err(e) => {
                    return Err(Box::new(AgentResponse::Error {
                        code: "invalid_addr".to_string(),
                        message: format!("invalid peer_addr '{s}': {e}"),
                    }));
                }
            },
            None => None,
        };

        if self.persistence_quarantined.load(Ordering::SeqCst) {
            return Err(Box::new(AgentResponse::Error {
                code: "persistence_failed".to_string(),
                message: "daemon persistence state is quarantined after a post-rename sync failure; restart daemon to reconcile".to_string(),
            }));
        }

        // If a `did:webvh` log bundle was supplied, verify it independently inside the custody
        // daemon and bind both active keys and version history atomically to the verified log
        // (committing verified deactivation / X25519 withdrawal for existing peers before failing).
        let verified_bundle = match peer_webvh_log {
            Some(bundle) => match self
                .verify_and_bind_rpc_webvh(
                    &peer_did,
                    &bundle,
                    peer_pub,
                    peer_mlkem768_pub,
                    peer_mldsa65_pub.as_ref(),
                )
                .await
            {
                Ok(bound) => Some(bound),
                Err((code, message)) => {
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        "connect",
                        "denied_webvh_log",
                        Some(&message),
                    );
                    return Err(Box::new(AgentResponse::Error { code, message }));
                }
            },
            None => None,
        };

        let effective_peer_pub = verified_bundle.as_ref().map_or(peer_pub, |b| b.x25519_pub);

        // Serialize snapshot -> durable write (`webvh_tips.cbor` + `peers.cbor`) -> in-memory
        // commit under `peers_persist_lock` so concurrent saves can never reorder/clobber newer
        // pins and persistence failures leave in-memory state untouched.
        enum ReplaceOutcome {
            Ok { peer_id: PeerId, had_previous: bool },
            WebvhPinViolation(String),
            KeyChangeRequiresLog(String),
            PersistenceFailed(String),
            RetireFailed(String),
        }

        struct StagedConnect {
            entry: PeerBookEntry,
            old_id: Option<PeerId>,
            version_ids: Option<Vec<String>>,
            protected_dids: HashSet<String>,
        }

        let replaced = {
            #[cfg(test)]
            if let Some(notify) = self.connect_before_commit_lock_notify.lock().clone() {
                notify.notify_one();
            }
            let _persist_guard = self.peers_persist_lock.lock();
            // P2 #5: Re-check persistence quarantine INSIDE the shared commit lock so a writer
            // queued before an `AfterRenameSync` freeze can never bypass it.
            if self.persistence_quarantined.load(Ordering::SeqCst) {
                ReplaceOutcome::PersistenceFailed(
                    "daemon persistence state is quarantined after a post-rename sync failure; restart daemon to reconcile".to_string(),
                )
            } else {
                let mut book = self.peers_by_did.lock();

                // Atomic reuse check under `peers_persist_lock` + `peers_by_did` for quiet
                // post-invite pre-registration: if another task already registered this peer
                // with identical verified keys (and possibly already accepted its `0x07`),
                // keep the existing `peer_id` and session intact while still enforcing monotonic
                // `did:webvh` tip validation and persisting any tip advancement.
                let reuse_outcome: Option<ReplaceOutcome> = if reuse_if_unchanged {
                    match &verified_bundle {
                        Some(bound) => {
                            let existing_matches = book.get(&peer_did).filter(|existing| {
                                existing.wire_version == selected
                                    && existing.key_source == PeerKeySource::VerifiedWebvhLog
                                    && existing.x25519_pub == bound.x25519_pub
                                    && existing.mlkem768_pub == bound.mlkem768_pub
                                    && existing.mldsa65_pub == bound.mldsa65_pub
                            });
                            if let Some(existing) = existing_matches.cloned() {
                                let existing_pin = (
                                    existing.last_webvh_seq,
                                    existing.last_webvh_version_id.as_deref(),
                                );
                                match resolve_next_webvh_pin(
                                    &peer_did,
                                    Some(existing_pin),
                                    Some(&bound.version_ids),
                                ) {
                                    Err(reason) => Some(ReplaceOutcome::WebvhPinViolation(reason)),
                                    Ok(next_pin) => {
                                        let protected_dids: HashSet<String> =
                                            book.keys().cloned().collect();
                                        match self.webvh_tips.check_and_persist(
                                            self.state_dir(),
                                            &peer_did,
                                            &bound.version_ids,
                                            TipUpdateOptions {
                                                peer_verified: true,
                                                ..Default::default()
                                            },
                                            &protected_dids,
                                        ) {
                                            Err(WebvhTipError::PinViolation(reason)) => {
                                                Some(ReplaceOutcome::WebvhPinViolation(reason))
                                            }
                                            Err(WebvhTipError::PersistenceFailed(e)) => {
                                                Some(ReplaceOutcome::PersistenceFailed(e))
                                            }
                                            Err(WebvhTipError::PostRenameSyncFailed(e)) => {
                                                self.persistence_quarantined
                                                    .store(true, Ordering::SeqCst);
                                                self.quarantine_peer_in_ram_locked(
                                                    &mut book, &peer_did,
                                                );
                                                Some(ReplaceOutcome::PersistenceFailed(e))
                                            }
                                            Ok(_) => {
                                                let changed = existing.last_webvh_seq != next_pin.0
                                                    || existing.last_webvh_version_id != next_pin.1;
                                                if changed {
                                                    let mut updated = existing.clone();
                                                    updated.last_webvh_seq = next_pin.0;
                                                    updated.last_webvh_version_id = next_pin.1;
                                                    let mut staged_peers: Vec<
                                                        PersistedPeerBookEntry,
                                                    > = book
                                                        .values()
                                                        .filter(|e| e.did != peer_did)
                                                        .map(Self::peer_entry_to_persisted)
                                                        .collect();
                                                    staged_peers.push(
                                                        Self::peer_entry_to_persisted(&updated),
                                                    );
                                                    match self
                                                        .write_persisted_peers_locked(staged_peers)
                                                    {
                                                        Err(AtomicWriteError::BeforeRename(e)) => {
                                                            self.quarantine_peer_in_ram_locked(
                                                                &mut book, &peer_did,
                                                            );
                                                            Some(ReplaceOutcome::PersistenceFailed(
                                                                e.to_string(),
                                                            ))
                                                        }
                                                        Err(AtomicWriteError::AfterRenameSync(
                                                            e,
                                                        )) => {
                                                            self.persistence_quarantined
                                                                .store(true, Ordering::SeqCst);
                                                            self.quarantine_peer_in_ram_locked(
                                                                &mut book, &peer_did,
                                                            );
                                                            Some(ReplaceOutcome::PersistenceFailed(
                                                                e.to_string(),
                                                            ))
                                                        }
                                                        Ok(()) => {
                                                            book.insert(peer_did.clone(), updated);
                                                            self.sender_key_cache
                                                                .lock()
                                                                .remove(&peer_did);
                                                            Some(ReplaceOutcome::Ok {
                                                                peer_id: existing.peer_id,
                                                                had_previous: false,
                                                            })
                                                        }
                                                    }
                                                } else {
                                                    Some(ReplaceOutcome::Ok {
                                                        peer_id: existing.peer_id,
                                                        had_previous: false,
                                                    })
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                None
                            }
                        }
                        None => {
                            let tip_deactivated = peer_did.starts_with("did:webvh:")
                                && self
                                    .webvh_tips
                                    .get_record(&peer_did)
                                    .is_some_and(|r| r.deactivated || r.transport_revoked);
                            if tip_deactivated {
                                None
                            } else {
                                book.get(&peer_did)
                                    .filter(|existing| {
                                        existing.wire_version == selected
                                            && existing.x25519_pub == effective_peer_pub
                                            && existing.mlkem768_pub == peer_mlkem768_pub
                                            && existing.mldsa65_pub == peer_mldsa65_pub
                                    })
                                    .map(|e| ReplaceOutcome::Ok {
                                        peer_id: e.peer_id,
                                        had_previous: false,
                                    })
                            }
                        }
                    }
                } else {
                    None
                };

                if let Some(outcome) = reuse_outcome {
                    outcome
                } else {
                    let staged_result: Result<StagedConnect, ReplaceOutcome> = if let Some(bound) =
                        verified_bundle
                    {
                        let existing_pin = book
                            .get(&peer_did)
                            .map(|e| (e.last_webvh_seq, e.last_webvh_version_id.as_deref()));
                        match resolve_next_webvh_pin(
                            &peer_did,
                            existing_pin,
                            Some(&bound.version_ids),
                        ) {
                            Err(reason) => Err(ReplaceOutcome::WebvhPinViolation(reason)),
                            Ok((next_webvh_seq, next_webvh_version_id)) => {
                                if let Err(reason) =
                                    self.webvh_tips.check_only(&peer_did, &bound.version_ids)
                                {
                                    Err(ReplaceOutcome::WebvhPinViolation(reason))
                                } else {
                                    let old_id = book.get(&peer_did).map(|prev| prev.peer_id);
                                    let peer_id =
                                        PeerId(self.next_peer_id.fetch_add(1, Ordering::Relaxed));
                                    // Log-derived updates replace the ENTIRE key set atomically so
                                    // withdrawn keys (e.g. removed ML-KEM or ML-DSA-65) are explicitly
                                    // cleared to `None` instead of inheriting stale keys.
                                    let staged_entry = PeerBookEntry {
                                        peer_id,
                                        did: peer_did.clone(),
                                        x25519_pub: bound.x25519_pub,
                                        mlkem768_pub: bound.mlkem768_pub,
                                        mldsa65_pub: bound.mldsa65_pub,
                                        addr: parsed_addr,
                                        wire_version: selected,
                                        key_source: PeerKeySource::VerifiedWebvhLog,
                                        last_webvh_seq: next_webvh_seq,
                                        last_webvh_version_id: next_webvh_version_id,
                                        awaiting_confirm: false,
                                        last_handshake_init_at: None,
                                        repeatable_init: None,
                                        answered_init: None,
                                        answered_init_repeats_left: 0,
                                        post_invite_repeat_budget: 0,
                                    };
                                    let mut protected: HashSet<String> =
                                        book.keys().cloned().collect();
                                    protected.insert(peer_did.clone());
                                    Ok(StagedConnect {
                                        entry: staged_entry,
                                        old_id,
                                        version_ids: Some(bound.version_ids),
                                        protected_dids: protected,
                                    })
                                }
                            }
                        }
                    } else {
                        // Manual Connect (no verified `did:webvh` log bundle).
                        let tip_store_record = if peer_did.starts_with("did:webvh:") {
                            self.webvh_tips.get_record(&peer_did)
                        } else {
                            None
                        };
                        let tip_deactivated = tip_store_record
                            .as_ref()
                            .is_some_and(|r| r.deactivated || r.transport_revoked);
                        let existing = book.get(&peer_did);
                        let is_pinned_webvh = peer_did.starts_with("did:webvh:")
                            && (tip_store_record.is_some()
                                || existing.is_some_and(|e| {
                                    e.last_webvh_seq.is_some()
                                        || e.key_source == PeerKeySource::VerifiedWebvhLog
                                }));

                        if is_pinned_webvh {
                            // For a pinned `did:webvh` peer, manual Connect may ONLY perform an
                            // unchanged reconnect (exact same X25519 and no conflicting PQ keys)
                            // when the DID has NOT been deactivated; changing keys requires a
                            // daemon-verified `did:webvh` log.
                            match existing {
                            Some(prev)
                                if !tip_deactivated
                                    && prev.x25519_pub == peer_pub
                                    && peer_mlkem768_pub
                                        .is_none_or(|k| Some(k) == prev.mlkem768_pub)
                                    && peer_mldsa65_pub
                                        .as_ref()
                                        .is_none_or(|k| prev.mldsa65_pub.as_ref() == Some(k)) =>
                            {
                                let peer_id =
                                    PeerId(self.next_peer_id.fetch_add(1, Ordering::Relaxed));
                                let staged_entry = PeerBookEntry {
                                    peer_id,
                                    did: peer_did.clone(),
                                    x25519_pub: prev.x25519_pub,
                                    mlkem768_pub: prev.mlkem768_pub,
                                    mldsa65_pub: prev.mldsa65_pub.clone(),
                                    addr: parsed_addr,
                                    wire_version: selected,
                                    key_source: prev.key_source,
                                    last_webvh_seq: prev.last_webvh_seq,
                                    last_webvh_version_id: prev.last_webvh_version_id.clone(),
                                    awaiting_confirm: false,
                                    last_handshake_init_at: None,
                                    repeatable_init: None,
                                    answered_init: None,
                                    answered_init_repeats_left: 0,
                                    post_invite_repeat_budget: 0,
                                };
                                Ok(StagedConnect {
                                    entry: staged_entry,
                                    old_id: Some(prev.peer_id),
                                    version_ids: None,
                                    protected_dids: HashSet::new(),
                                })
                            }
                            _ => Err(ReplaceOutcome::KeyChangeRequiresLog(format!(
                                "manual key override rejected for pinned did:webvh peer '{peer_did}'; supply a verified did:webvh log to rotate keys"
                            ))),
                        }
                        } else {
                            let (old_id, prev_mlkem768, prev_mldsa65) = match existing {
                                Some(prev) if prev.x25519_pub == peer_pub => (
                                    Some(prev.peer_id),
                                    prev.mlkem768_pub,
                                    prev.mldsa65_pub.clone(),
                                ),
                                Some(prev) => (Some(prev.peer_id), None, None),
                                None => (None, None, None),
                            };
                            let peer_id = PeerId(self.next_peer_id.fetch_add(1, Ordering::Relaxed));
                            let staged_entry = PeerBookEntry {
                                peer_id,
                                did: peer_did.clone(),
                                x25519_pub: peer_pub,
                                mlkem768_pub: peer_mlkem768_pub.or(prev_mlkem768),
                                mldsa65_pub: peer_mldsa65_pub.or(prev_mldsa65),
                                addr: parsed_addr,
                                wire_version: selected,
                                key_source: PeerKeySource::Manual,
                                last_webvh_seq: None,
                                last_webvh_version_id: None,
                                awaiting_confirm: false,
                                last_handshake_init_at: None,
                                repeatable_init: None,
                                answered_init: None,
                                answered_init_repeats_left: 0,
                                post_invite_repeat_budget: 0,
                            };
                            Ok(StagedConnect {
                                entry: staged_entry,
                                old_id,
                                version_ids: None,
                                protected_dids: HashSet::new(),
                            })
                        }
                    };

                    match staged_result {
                        Err(outcome) => outcome,
                        Ok(StagedConnect {
                            entry: staged_entry,
                            old_id,
                            version_ids: maybe_version_ids,
                            protected_dids,
                        }) => {
                            // 1. Durably persist `webvh_tips.cbor` FIRST (when log-verified), marking
                            //    `peer_verified = true` so an interrupted first upgrade of a `Manual` peer
                            //    (crash between `webvh_tips.cbor` and `peers.cbor`) is quarantined on
                            //    startup and protected from capacity eviction.
                            let tip_persist_res = if let Some(ref vids) = maybe_version_ids {
                                self.webvh_tips
                                    .check_and_persist(
                                        self.state_dir(),
                                        &peer_did,
                                        vids,
                                        TipUpdateOptions {
                                            peer_verified: true,
                                            clear_transport_revoked: true,
                                            clear_pending_signing_key_removal: true,
                                            ..Default::default()
                                        },
                                        &protected_dids,
                                    )
                                    .map(|_| ())
                            } else {
                                Ok(())
                            };
                            match tip_persist_res {
                                Err(WebvhTipError::PinViolation(reason)) => {
                                    ReplaceOutcome::WebvhPinViolation(reason)
                                }
                                Err(WebvhTipError::PersistenceFailed(e)) => {
                                    ReplaceOutcome::PersistenceFailed(e)
                                }
                                Err(WebvhTipError::PostRenameSyncFailed(e)) => {
                                    self.persistence_quarantined.store(true, Ordering::SeqCst);
                                    self.quarantine_peer_in_ram_locked(&mut book, &peer_did);
                                    ReplaceOutcome::PersistenceFailed(e)
                                }
                                Ok(()) => {
                                    // 2. Durably persist staged `peers.cbor` BEFORE mutating in-memory
                                    //    peer book or retiring existing sessions.
                                    let mut staged_peers: Vec<PersistedPeerBookEntry> = book
                                        .values()
                                        .filter(|e| e.did != peer_did)
                                        .map(Self::peer_entry_to_persisted)
                                        .collect();
                                    staged_peers.push(Self::peer_entry_to_persisted(&staged_entry));

                                    match self.write_persisted_peers_locked(staged_peers) {
                                        Err(AtomicWriteError::BeforeRename(e)) => {
                                            // If `webvh_tips.cbor` already advanced for this peer and
                                            // `peers.cbor` failed, quarantine the peer in RAM so stale
                                            // v1 keys can NEVER coexist with the newer v2 tip.
                                            if maybe_version_ids.is_some() {
                                                self.quarantine_peer_in_ram_locked(
                                                    &mut book, &peer_did,
                                                );
                                            }
                                            ReplaceOutcome::PersistenceFailed(e.to_string())
                                        }
                                        Err(AtomicWriteError::AfterRenameSync(e)) => {
                                            self.persistence_quarantined
                                                .store(true, Ordering::SeqCst);
                                            self.quarantine_peer_in_ram_locked(
                                                &mut book, &peer_did,
                                            );
                                            ReplaceOutcome::PersistenceFailed(e.to_string())
                                        }
                                        Ok(()) => {
                                            match old_id.map_or(Ok(()), |id| self.retire_peer(id)) {
                                                Ok(()) => {
                                                    let peer_id = staged_entry.peer_id;
                                                    book.insert(peer_did.clone(), staged_entry);
                                                    // Map the DID before admitting handshakes: a session must
                                                    // never exist without one.
                                                    self.did_by_peer_id
                                                        .lock()
                                                        .insert(peer_id.0, peer_did.clone());
                                                    self.register_v2_responder(
                                                        peer_id,
                                                        effective_peer_pub,
                                                        &peer_did,
                                                        parsed_addr,
                                                    );
                                                    if maybe_version_ids.is_some() {
                                                        self.sender_key_cache
                                                            .lock()
                                                            .remove(&peer_did);
                                                    }
                                                    ReplaceOutcome::Ok {
                                                        peer_id,
                                                        had_previous: old_id.is_some(),
                                                    }
                                                }
                                                Err(e) => {
                                                    ReplaceOutcome::RetireFailed(e.to_string())
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };
        let peer_id = match replaced {
            ReplaceOutcome::Ok {
                peer_id,
                had_previous,
            } => {
                if had_previous {
                    self.pending_fragment_envelopes.lock().clear_peer(&peer_did);
                } else if self.follows_did_log(&peer_did) {
                    // A new pin comes with a log to start from. A log that a client supplies for
                    // a known peer does not count, or an old one could hide a revocation. This
                    // was not a fetch of ours, so it starts no cooldown.
                    if let Some(at) = Instant::now().checked_sub(PINNED_REFRESH_COOLDOWN) {
                        self.pinned_refreshes
                            .lock()
                            .insert(peer_did.clone(), (at, PeerRefresh::Later));
                    }
                }
                peer_id
            }
            ReplaceOutcome::WebvhPinViolation(reason) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "connect",
                    "denied_webvh_pin",
                    Some(&reason),
                );
                return Err(Box::new(AgentResponse::Error {
                    code: "webvh_pin_violation".to_string(),
                    message: reason,
                }));
            }
            ReplaceOutcome::KeyChangeRequiresLog(reason) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "connect",
                    "denied_webvh_key_override",
                    Some(&reason),
                );
                return Err(Box::new(AgentResponse::Error {
                    code: "webvh_key_change_requires_log".to_string(),
                    message: reason,
                }));
            }
            ReplaceOutcome::PersistenceFailed(reason) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "connect",
                    "error_persistence",
                    Some(&reason),
                );
                return Err(Box::new(AgentResponse::Error {
                    code: "persistence_failed".to_string(),
                    message: format!("failed to persist peer state: {reason}"),
                }));
            }
            ReplaceOutcome::RetireFailed(e) => {
                let _ = self
                    .audit
                    .record(creds.pid, creds.uid, "connect", "error", Some(&e));
                return Err(Box::new(AgentResponse::Error {
                    code: "session_retire_failed".to_string(),
                    message: format!("could not retire the previous session: {e}"),
                }));
            }
        };

        Ok((peer_id, effective_peer_pub, parsed_addr, selected))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn op_connect(
        &self,
        creds: PeerCredentials,
        peer_did: String,
        peer_x25519_pub_b64: String,
        peer_wire_versions: Vec<u16>,
        peer_addr: Option<String>,
        peer_mlkem768_pub_b64: Option<String>,
        peer_mldsa65_pub_b64: Option<String>,
        peer_webvh_log: Option<WebvhLogBundle>,
    ) -> AgentResponse {
        let (peer_id, effective_peer_pub, parsed_addr, selected) = match self
            .commit_peer_registration(
                creds,
                peer_did.clone(),
                peer_x25519_pub_b64,
                peer_wire_versions,
                peer_addr,
                peer_mlkem768_pub_b64,
                peer_mldsa65_pub_b64,
                peer_webvh_log,
                false,
            )
            .await
        {
            Ok(committed) => committed,
            Err(resp) => return *resp,
        };

        let mut session_ready = false;
        if selected >= WIRE_VERSION_2 {
            if let Some(addr) = parsed_addr {
                match self.initiate_peer_handshake(&peer_did, &effective_peer_pub, peer_id) {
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
                        if entry.peer_id == peer_id {
                            entry.awaiting_confirm = false;
                            entry.last_handshake_init_at = None;
                        }
                    }
                }
                let _ = self.persist_peers();
            } else if let Some(relay) = self.current_relay_client() {
                if self.is_recent_invite_peer(&peer_did) {
                    match self
                        .establish_post_invite_relay_session(
                            &peer_did,
                            peer_id,
                            &effective_peer_pub,
                            &relay,
                            POST_INVITE_RETRY_TOTAL_WAIT,
                        )
                        .await
                    {
                        Ok(ready) => session_ready = ready,
                        Err(e) => {
                            let _ = self.audit.record(
                                creds.pid,
                                creds.uid,
                                "connect",
                                "error",
                                Some(&e),
                            );
                            return AgentResponse::Error {
                                code: "relay_send_failed".to_string(),
                                message: e,
                            };
                        }
                    }
                } else {
                    // First drain any pending `session_setup` from this peer so we avoid
                    // unnecessary simultaneous-open glare when the peer already initiated.
                    let _ = self.poll_relay_inbox(false, None, None).await;
                    // Held until our 0x07 is posted, so that it reaches the relay before any 0x08
                    // we send. The peer confirms a crossed session only if it has seen our 0x07.
                    let poll_guard = self.relay_poll_lock.lock().await;
                    if !self.is_current_peer_id(&peer_did, peer_id) {
                        return AgentResponse::Error {
                            code: "peer_replaced".to_string(),
                            message: format!(
                                "peer '{peer_did}' registration was superseded while connecting"
                            ),
                        };
                    }
                    if self.session_manager.session_wire_version(peer_id).is_none() {
                        match self.initiate_peer_handshake(&peer_did, &effective_peer_pub, peer_id)
                        {
                            Ok(init_pkt) => {
                                let failed_idx = HandshakeInitPQ::decode_from(&init_pkt)
                                    .ok()
                                    .map(|pkt| pkt.sender_index)
                                    .or_else(|| {
                                        self.session_manager.receiver_index_for_peer(peer_id)
                                    });
                                if let Err(e) = relay
                                    .send_session_setup(
                                        &self.identity,
                                        &peer_did,
                                        failed_idx.map(|r| r.0),
                                        None,
                                        &init_pkt,
                                    )
                                    .await
                                {
                                    if let Some(failed_idx) = failed_idx {
                                        let _ = self
                                            .session_manager
                                            .cancel_pending_v2_handshake(peer_id, failed_idx);
                                    }
                                    if let Some(entry) = self
                                        .peers_by_did
                                        .lock()
                                        .get_mut(&peer_did)
                                        .filter(|e| e.peer_id == peer_id)
                                    {
                                        if entry.repeatable_init.as_deref()
                                            == Some(init_pkt.as_slice())
                                        {
                                            entry.awaiting_confirm = false;
                                            entry.last_handshake_init_at = None;
                                            entry.repeatable_init = None;
                                        }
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
                                self.note_relay_activity();
                                self.wake_relay_poller_urgent();
                                session_ready = self
                                    .wait_for_relay_handshake(peer_id, Duration::from_secs(3))
                                    .await;
                                if session_ready {
                                    if let Some(entry) = self.peers_by_did.lock().get_mut(&peer_did)
                                    {
                                        if entry.peer_id == peer_id {
                                            entry.awaiting_confirm = false;
                                            entry.last_handshake_init_at = None;
                                        }
                                    }
                                }
                                let _ = self.persist_peers();
                            }
                            // The background poller answered the peer's own 0x07 since the
                            // check above. `Send` waits for that session to be confirmed.
                            Err(_)
                                if self.session_manager.session_wire_version(peer_id).is_some() =>
                            {
                                self.note_relay_activity();
                                self.wake_relay_poller_urgent();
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
                        self.note_relay_activity();
                        self.wake_relay_poller_urgent();
                        session_ready = self.session_manager.is_session_upgraded(peer_id);
                        if session_ready {
                            if let Some(entry) = self.peers_by_did.lock().get_mut(&peer_did) {
                                if entry.peer_id == peer_id {
                                    entry.awaiting_confirm = false;
                                    entry.last_handshake_init_at = None;
                                }
                            }
                        }
                        let _ = self.persist_peers();
                    }
                }
            }
        }

        // P2-5: Recheck that `peer_id` is still the active registration for `peer_did` after
        // handshake awaits so a concurrent Connect never causes us to return a retired ID.
        if !self.is_current_peer_id(&peer_did, peer_id) {
            return AgentResponse::Error {
                code: "peer_replaced".to_string(),
                message: format!("peer '{peer_did}' registration was superseded while connecting"),
            };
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

    /// Drop any pre-existing Wire v2 session for `peer_did` when re-answering an invite so a
    /// session that predates the invite (e.g. after the inviter ran `peer rm` or restarted)
    /// cannot masquerade as post-invite readiness or swallow the next message. Keeps the verified
    /// peer registration, `v2_peer_dir` entry, and `did_by_peer_id` mapping intact.
    pub(super) async fn clear_stale_session_for_reinvite(&self, peer_did: &str) {
        let _poll_guard = self.relay_poll_lock.lock().await;
        let peer_id = {
            let mut book = self.peers_by_did.lock();
            if let Some(entry) = book.get_mut(peer_did) {
                entry.awaiting_confirm = false;
                entry.last_handshake_init_at = None;
                entry.repeatable_init = None;
                entry.answered_init = None;
                entry.answered_init_repeats_left = 0;
                Some(entry.peer_id)
            } else {
                None
            }
        };
        if let Some(peer_id) = peer_id {
            // Drain any live pre-invite session for inbound decryption instead of removing its
            // receive keys outright:
            // - If the inviter kept its half (second invite on an already-paired live session),
            //   in-flight or immediate inviter messages still decrypt with zero loss.
            // - If the inviter dropped its half (`peer rm` or restart), removing `peer_id` from
            //   active outbound `peers` ensures `is_session_upgraded` is `false` so neither
            //   `peer add` nor a subsequent `send` can treat the dead session as readiness.
            // Sessions that never carried traffic are removed immediately by `drain_peer`.
            self.session_manager
                .drain_peer(peer_id, SESSION_DRAIN_WINDOW);
        }
        self.inbox_tracker.lock().clear_session_confirmed(peer_did);
    }

    /// Record that we just sent an invite answer (`layr0-pair-accept-v1`) to `peer_did` so
    /// outbound Wire v2 setup may retry `0x07` with bounded backoff if the inviter is still
    /// redeeming the invite. Strictly outbound and bounded; never weakens inbound admission.
    pub(super) fn note_recent_invite_answer(&self, peer_did: &str) {
        let mut map = self.recent_invite_answers.lock();
        map.retain(|_, ts| ts.elapsed() < POST_INVITE_RETRY_WINDOW);
        if !map.contains_key(peer_did) && map.len() >= MAX_RECENT_INVITE_ANSWERS {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(did, _)| did.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(peer_did.to_string(), Instant::now());
    }

    pub(super) fn is_recent_invite_peer(&self, peer_did: &str) -> bool {
        let mut map = self.recent_invite_answers.lock();
        map.retain(|_, ts| ts.elapsed() < POST_INVITE_RETRY_WINDOW);
        map.contains_key(peer_did)
    }

    pub(super) fn clear_recent_invite_answer(&self, peer_did: &str) {
        self.recent_invite_answers.lock().remove(peer_did);
    }

    /// Bounded exponential-backoff Wire v2 `0x07` handshake retry over the relay for a locally
    /// authorized peer whose invite we recently answered. Never retries indefinitely and never
    /// bypasses inbound admission on the receiver.
    pub(super) async fn establish_post_invite_relay_session(
        &self,
        peer_did: &str,
        peer_id: PeerId,
        peer_pub: &x25519_dalek::PublicKey,
        relay: &DaemonRelayClient,
        max_total_wait: Duration,
    ) -> Result<bool, String> {
        let deadline = tokio::time::Instant::now() + max_total_wait;
        for &step_ms in POST_INVITE_HANDSHAKE_BACKOFFS_MS {
            if !self.is_current_peer_id(peer_did, peer_id) {
                return Ok(false);
            }
            if self.session_manager.is_session_upgraded(peer_id)
                && !self.awaits_confirmation(peer_id)
            {
                self.clear_recent_invite_answer(peer_did);
                self.inbox_tracker.lock().confirm_session(peer_did);
                return Ok(true);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            // Drain any pending `session_setup` first (avoids glare if the peer already answered).
            let _ = self.poll_relay_inbox(false, None, None).await;
            if self.session_manager.is_session_upgraded(peer_id)
                && !self.awaits_confirmation(peer_id)
            {
                self.clear_recent_invite_answer(peer_did);
                self.inbox_tracker.lock().confirm_session(peer_did);
                return Ok(true);
            }
            let poll_guard = self.relay_poll_lock.lock().await;
            if !self.is_current_peer_id(peer_did, peer_id) {
                return Ok(false);
            }
            if self.session_manager.is_session_upgraded(peer_id)
                && !self.awaits_confirmation(peer_id)
            {
                drop(poll_guard);
                self.clear_recent_invite_answer(peer_did);
                self.inbox_tracker.lock().confirm_session(peer_did);
                return Ok(true);
            }
            let mut reused_existing = false;
            let init = if self.awaits_confirmation(peer_id) {
                match self.reinitiate_peer_handshake(peer_did, peer_id) {
                    Ok(pkt) => Ok(Some(pkt)),
                    Err(ProofNetError::InvalidStateTransition { .. })
                        if self.session_manager.is_session_upgraded(peer_id) =>
                    {
                        Ok(None)
                    }
                    Err(ProofNetError::InvalidStateTransition { .. })
                        if !self.awaits_confirmation(peer_id) =>
                    {
                        if let Some(old_idx) = self.session_manager.receiver_index_for_peer(peer_id)
                        {
                            let _ = self
                                .session_manager
                                .cancel_pending_v2_handshake(peer_id, old_idx);
                        }
                        let _ = self.session_manager.remove_peer_if_expired(peer_id);
                        self.initiate_peer_handshake(peer_did, peer_pub, peer_id)
                            .map(Some)
                    }
                    Err(e) => Err(e),
                }
            } else {
                let _ = self.session_manager.remove_peer_if_expired(peer_id);
                // Keep the existing pending `AwaitingConfirm` receiver index alive across
                // post-invite retries by repeating the same `0x07` packet when available.
                // Cancelling and re-minting a new index on retry would cause an in-flight
                // `0x08 HandshakeRespPQ` from a slightly slow inviter to fail with
                // `peer not found for receiver index`.
                let existing_init = if self.session_manager.peer_session_state(peer_id)
                    == Some(SessionState::AwaitingConfirm)
                {
                    self.peers_by_did
                        .lock()
                        .get(peer_did)
                        .filter(|e| e.peer_id == peer_id)
                        .and_then(|e| e.repeatable_init.clone())
                } else {
                    None
                };
                if let Some(existing_pkt) = existing_init {
                    reused_existing = true;
                    Ok(Some(existing_pkt))
                } else {
                    if let Some(old_idx) = self.session_manager.receiver_index_for_peer(peer_id) {
                        let _ = self
                            .session_manager
                            .cancel_pending_v2_handshake(peer_id, old_idx);
                    }
                    match self.initiate_peer_handshake(peer_did, peer_pub, peer_id) {
                        Ok(pkt) => Ok(Some(pkt)),
                        Err(_) if self.session_manager.is_session_upgraded(peer_id) => Ok(None),
                        Err(_) if self.awaits_confirmation(peer_id) => {
                            self.reinitiate_peer_handshake(peer_did, peer_id).map(Some)
                        }
                        Err(e) => Err(e),
                    }
                }
            };
            match init {
                Ok(Some(init_pkt)) => {
                    let failed_idx = HandshakeInitPQ::decode_from(&init_pkt)
                        .ok()
                        .map(|pkt| pkt.sender_index)
                        .or_else(|| self.session_manager.receiver_index_for_peer(peer_id));
                    if let Err(e) = relay
                        .send_session_setup(
                            &self.identity,
                            peer_did,
                            failed_idx.map(|r| r.0),
                            None,
                            &init_pkt,
                        )
                        .await
                    {
                        if !reused_existing {
                            if let Some(failed_idx) = failed_idx {
                                let _ = self
                                    .session_manager
                                    .cancel_pending_v2_handshake(peer_id, failed_idx);
                            }
                            if let Some(entry) = self
                                .peers_by_did
                                .lock()
                                .get_mut(peer_did)
                                .filter(|e| e.peer_id == peer_id)
                            {
                                if entry.repeatable_init.as_deref() == Some(init_pkt.as_slice()) {
                                    entry.awaiting_confirm = false;
                                    entry.last_handshake_init_at = None;
                                    entry.repeatable_init = None;
                                }
                            }
                        }
                        return Err(format!("relay session_setup failed: {e}"));
                    }
                    self.note_relay_activity();
                    self.wake_relay_poller_urgent();
                }
                Ok(None) => {}
                Err(e) => return Err(e.to_string()),
            }
            drop(poll_guard);

            let step_wait = Duration::from_millis(step_ms)
                .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            if self.wait_for_relay_handshake(peer_id, step_wait).await {
                if let Some(entry) = self.peers_by_did.lock().get_mut(peer_did) {
                    if entry.peer_id == peer_id {
                        entry.awaiting_confirm = false;
                        entry.last_handshake_init_at = None;
                    }
                }
                let _ = self.persist_peers();
                self.clear_recent_invite_answer(peer_did);
                self.inbox_tracker.lock().confirm_session(peer_did);
                return Ok(true);
            }
        }
        let _ = self.persist_peers();
        Ok(false)
    }

    /// Poll the relay until the session with `peer_id` can send, or until `timeout`.
    async fn wait_for_relay_handshake(&self, peer_id: PeerId, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            // Register before polling/checking so a concurrent WS-pushed `0x08` processed
            // by the background poller cannot fire `handshake_notify` into empty air and
            // force a spurious 150ms timeout sleep.
            let hs_notified = self.handshake_notify.notified();
            tokio::pin!(hs_notified);
            hs_notified.as_mut().enable();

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
            let _ = tokio::time::timeout(wait, hs_notified).await;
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

    /// Encrypt and send under the given id. Called by `op_send`.
    async fn transmit(
        &self,
        creds: PeerCredentials,
        peer_did: String,
        id: MessageId,
        outbound: Outbound<'_>,
        sealed: Option<bool>,
    ) -> AgentResponse {
        match self.evaluate_peer(&peer_did) {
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
                    id,
                    outbound,
                    wire_version,
                )
                .await;
        }

        if let Some(addr) = addr {
            let has_contract = self.session_contract(&peer_did, peer_id);
            let plaintext = match Self::wire_plaintext(id, outbound, has_contract) {
                Ok(plaintext) => plaintext,
                Err(response) => return *response,
            };
            let packets = match self.session_manager.prepare_outbound_fragmented(
                peer_id,
                &plaintext,
                UDP_FRAGMENT_BUDGET,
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
                    "peer={peer_did} transport=udp bytes={} pkts={} message_id={id}",
                    outbound.len(),
                    packets.len()
                )),
            );
            return AgentResponse::Sent {
                peer_did,
                bytes_sent: outbound.len(),
                packets_sent: packets.len(),
                wire_version,
                sealed: false,
                message_id: Some(id),
                peer_has_contract: Some(has_contract),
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
        if (!self.session_manager.is_session_upgraded(peer_id) || self.awaits_confirmation(peer_id))
            && self.is_recent_invite_peer(&peer_did)
        {
            if let Err(e) = self
                .establish_post_invite_relay_session(
                    &peer_did,
                    peer_id,
                    &peer_pub,
                    &relay,
                    POST_INVITE_RETRY_TOTAL_WAIT,
                )
                .await
            {
                let _ = self
                    .audit
                    .record(creds.pid, creds.uid, "send", "error", Some(&e));
                return AgentResponse::Error {
                    code: "relay_send_failed".to_string(),
                    message: e,
                };
            }
        }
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
                    let init = if self.awaits_confirmation(peer_id) {
                        match self.reinitiate_peer_handshake(&peer_did, peer_id) {
                            Ok(pkt) => Ok(Some(pkt)),
                            Err(ProofNetError::InvalidStateTransition { .. })
                                if self.session_manager.is_session_upgraded(peer_id) =>
                            {
                                Ok(None)
                            }
                            Err(ProofNetError::InvalidStateTransition { .. })
                                if !self.awaits_confirmation(peer_id) =>
                            {
                                if let Some(old_idx) =
                                    self.session_manager.receiver_index_for_peer(peer_id)
                                {
                                    let _ = self
                                        .session_manager
                                        .cancel_pending_v2_handshake(peer_id, old_idx);
                                }
                                let _ = self.session_manager.remove_peer_if_expired(peer_id);
                                self.initiate_peer_handshake(&peer_did, &peer_pub, peer_id)
                                    .map(Some)
                            }
                            Err(e) => Err(e),
                        }
                    } else {
                        if let Some(old_idx) = self.session_manager.receiver_index_for_peer(peer_id)
                        {
                            let _ = self
                                .session_manager
                                .cancel_pending_v2_handshake(peer_id, old_idx);
                        }
                        let _ = self.session_manager.remove_peer_if_expired(peer_id);
                        match self.initiate_peer_handshake(&peer_did, &peer_pub, peer_id) {
                            Ok(pkt) => Ok(Some(pkt)),
                            Err(_) if self.session_manager.is_session_upgraded(peer_id) => Ok(None),
                            Err(_) if self.awaits_confirmation(peer_id) => {
                                self.reinitiate_peer_handshake(&peer_did, peer_id).map(Some)
                            }
                            Err(e) => Err(e),
                        }
                    };
                    match init {
                        Ok(Some(init_pkt)) => {
                            let failed_idx = HandshakeInitPQ::decode_from(&init_pkt)
                                .ok()
                                .map(|pkt| pkt.sender_index)
                                .or_else(|| self.session_manager.receiver_index_for_peer(peer_id));
                            if let Err(e) = relay
                                .send_session_setup(
                                    &self.identity,
                                    &peer_did,
                                    failed_idx.map(|r| r.0),
                                    None,
                                    &init_pkt,
                                )
                                .await
                            {
                                if let Some(failed_idx) = failed_idx {
                                    let _ = self
                                        .session_manager
                                        .cancel_pending_v2_handshake(peer_id, failed_idx);
                                }
                                if let Some(entry) = self
                                    .peers_by_did
                                    .lock()
                                    .get_mut(&peer_did)
                                    .filter(|e| e.peer_id == peer_id)
                                {
                                    if entry.repeatable_init.as_deref() == Some(init_pkt.as_slice())
                                    {
                                        entry.awaiting_confirm = false;
                                        entry.last_handshake_init_at = None;
                                        entry.repeatable_init = None;
                                    }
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
                            self.note_relay_activity();
                            self.wake_relay_poller_urgent();
                        }
                        Ok(None) => {}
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
                            id,
                            outbound,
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

        let send_error = |code: &str, message: String| {
            let _ = self
                .audit
                .record(creds.pid, creds.uid, "send", "error", Some(&message));
            AgentResponse::Error {
                code: code.to_string(),
                message,
            }
        };
        let encrypt_error = |e| {
            send_error(
                "encrypt_failed",
                format!("session not ready or encryption failed: {e}"),
            )
        };
        let has_contract = self.session_contract(&peer_did, peer_id);
        let plaintext = match Self::wire_plaintext(id, outbound, has_contract) {
            Ok(plaintext) => plaintext,
            Err(response) => return *response,
        };
        // Each packet is encrypted just before it is sent. A large message can take longer than
        // the receiver keeps the old keys after a rekey.
        let packets = match self.session_manager.outbound_fragments(
            peer_id,
            &plaintext,
            relay.fragment_budget(),
        ) {
            Ok(packets) => packets,
            Err(e) => return encrypt_error(e),
        };
        let started = Instant::now();
        let mut packets_sent = 0;
        for packet in packets {
            if packets_sent > 0 && started.elapsed() >= MAX_ASSEMBLY_LIFETIME {
                return send_error(
                    "relay_send_failed",
                    format!(
                        "relay is too slow for a message of {} bytes: it was not sent within {} seconds, \
                         the longest a receiver holds an unfinished message",
                        outbound.len(),
                        MAX_ASSEMBLY_LIFETIME.as_secs()
                    ),
                );
            }
            let packet = match packet {
                Ok(packet) => packet,
                Err(e) => return encrypt_error(e),
            };
            if let Err(e) = relay
                .send_encrypted_message(&self.identity, &peer_did, &packet)
                .await
            {
                return send_error("relay_send_failed", format!("relay send failed: {e}"));
            }
            packets_sent += 1;
        }

        self.note_relay_activity();
        self.wake_relay_poller_urgent();

        let _ = self.audit.record(
            creds.pid,
            creds.uid,
            "send",
            "allowed",
            Some(&format!(
                "peer={peer_did} transport=relay bytes={} pkts={} message_id={id}",
                outbound.len(),
                packets_sent
            )),
        );
        AgentResponse::Sent {
            peer_did,
            bytes_sent: outbound.len(),
            packets_sent,
            wire_version,
            sealed: false,
            message_id: Some(id),
            peer_has_contract: Some(has_contract),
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
        id: MessageId,
        outbound: Outbound<'_>,
        wire_version: u16,
    ) -> AgentResponse {
        let has_contract = self.message_ledger.lock().has_contract(&peer_did);
        let plaintext = match Self::sealed_plaintext(id, outbound, has_contract) {
            Ok(plaintext) => plaintext,
            Err(response) => return *response,
        };
        let now = Utc::now().timestamp().max(0) as u64;
        let recipient = SealedRecipient {
            did: &peer_did,
            x25519_pk: &peer_x25519_pk,
            mlkem768_pk: &peer_mlkem768_pk,
        };
        let envelope = {
            let identity = self.identity.read().await;
            let sealed = identity.seal_pq_v1_message(
                recipient,
                id,
                &plaintext,
                now,
                DEFAULT_SEALED_TTL_SECS,
            );
            match sealed {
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
            let code = match e {
                RelayClientError::PayloadTooLarge { .. } => e.daemon_error_code(),
                _ => "relay_send_failed",
            };
            return AgentResponse::Error {
                code: code.to_string(),
                message: format!("relay sealed_pq_v1 send failed: {e}"),
            };
        }

        self.note_relay_activity();
        self.wake_relay_poller_urgent();

        let _ = self.audit.record(
            creds.pid,
            creds.uid,
            "send",
            "allowed",
            Some(&format!(
                "peer={peer_did} transport=relay_sealed_pq_v1 bytes={} pkts=1 message_id={id}",
                outbound.len()
            )),
        );
        AgentResponse::Sent {
            peer_did,
            bytes_sent: outbound.len(),
            packets_sent: 1,
            wire_version,
            sealed: true,
            message_id: Some(id),
            peer_has_contract: has_contract.then_some(true),
        }
    }

    /// Poll the connected HTTP v2 relay inbox under `relay_poll_lock`.
    ///
    /// - When only handshakes are needed (`!process_wire_messages && sealed_recv_limit.is_none()`)
    ///   or `inbound_queue` is full, queries `?type=session_setup` directly (1 GET) so handshakes
    ///   proceed without pulling unrelated data/sealed payloads.
    /// - Otherwise starts with a SINGLE combined `GET /v2/messages?limit=100` (omitting `type=`)
    ///   that covers `session_setup`, `message`, and `sealed_pq_v1` in one HTTP request when the
    ///   inbox fits in a single page (including the idle empty-inbox case).
    /// - Eliminates head-of-line handshake starvation (P1): page 1 always processes `session_setup`
    ///   envelopes first, and whenever `page.has_more` is `true` (100+ messages or byte-capped
    ///   page), immediately paginates `?type=session_setup&after_id=<last_id>` before draining
    ///   remaining `message` / `sealed_pq_v1` pages.
    /// - Background polls (`sealed_recv_limit == None`) update `inbox_tracker` sealed-envelope
    ///   metadata from the combined page WITHOUT decrypting, recording replay, or ACKing
    ///   `sealed_pq_v1` envelopes (P1-3), eliminating redundant `WaitInbox` sealed polls.
    /// - Uses `POST /v2/messages/ack-batch` (up to 100 IDs per request) with automatic fallback
    ///   to bounded single ACKs (`MAX_ACKS_PER_POLL`) on HTTP 404/405 and graceful HTTP `429`
    ///   retry/deferral so junk floods never exhaust the recipient's read quota or drop
    ///   already-queued messages (P2 / P2-3).
    /// - `sealed_from` limits sealed decryption to one sender; other senders' sealed envelopes
    ///   stay un-ACKed on the relay.
    /// - Poisoned / malformed / forged / replayed envelopes are audited and ACKed so a
    ///   malicious sender can never crash the daemon, emit forged data to MCP, or permanently
    ///   wedge subsequent legitimate messages.
    async fn poll_relay_inbox(
        &self,
        process_wire_messages: bool,
        sealed_recv_limit: Option<usize>,
        sealed_from: Option<&str>,
    ) -> Result<PollRelayOutcome, RelayClientError> {
        let _poll_guard = self.relay_poll_lock.lock().await;
        let Some(relay) = self.current_relay_client() else {
            return Ok(PollRelayOutcome::default());
        };

        let mut acks_used = 0usize;
        let mut non_sealed_did_fetches = PollDidFetchState::default();
        let mut rate_limited = false;
        let mut handled = 0usize;
        let mut discovered_sealed = false;
        let mut has_more_work = false;

        // 1. Prune expired partial fragment entries and drain deferred ACKs within budget.
        let expired_orphans = self
            .pending_fragment_envelopes
            .lock()
            .prune_expired(Instant::now());
        if !expired_orphans.is_empty() {
            let mut deferred = self.deferred_acks.lock();
            for id in expired_orphans {
                deferred.push_back(id);
            }
        }
        self.drain_deferred_acks(&relay, &mut acks_used, &mut rate_limited)
            .await;

        if rate_limited {
            return Ok(PollRelayOutcome {
                handled,
                discovered_sealed: false,
                rate_limited: true,
                has_more_work: false,
            });
        }

        let queue_has_capacity = self.inbound_queue.lock().len() < MAX_INBOUND_QUEUE;

        // Handshake-only poll (`op_connect`, `op_send`, non-awaiting `wait_for_relay_handshake`)
        // or backpressured queue: query only `type=session_setup` in a single targeted pass.
        if (!process_wire_messages && sealed_recv_limit.is_none()) || !queue_has_capacity {
            non_sealed_did_fetches.scanned_to_end = false;
            handled += self
                .poll_relay_pages(
                    &relay,
                    Some("session_setup"),
                    None,
                    false,
                    0,
                    None,
                    &mut acks_used,
                    &mut non_sealed_did_fetches,
                    &mut rate_limited,
                )
                .await?;
            has_more_work |= !queue_has_capacity || !non_sealed_did_fetches.scanned_to_end;
            if handled > 0 {
                self.note_relay_activity();
            }
            return Ok(PollRelayOutcome {
                handled,
                discovered_sealed: false,
                rate_limited,
                has_more_work,
            });
        }

        // Avoid re-downloading unconsumed payloads via unfiltered `GET /v2/messages`:
        // - Background polls switch to typed `session_setup` + `message` whenever unread
        //   `sealed_pq_v1` OR unread unknown-`msg_type` envelopes are present (`WaitInbox` tracks
        //   newer sealed arrivals via `after_id` cursor on `type=sealed_pq_v1`).
        // - `Recv` (`sealed_recv_limit.is_some()`) switches to typed `session_setup` + `message` +
        //   `sealed_pq_v1` whenever unread unknown-`msg_type` envelopes are present so repeated
        //   `Recv` + `WaitInbox` loops (such as `layr0 wait`) never re-download unknown payloads.
        let use_typed_reads = if sealed_recv_limit.is_none() {
            self.has_unread_unconsumed_on_relay(relay.base_url())
        } else {
            self.has_unread_unknown_on_relay(relay.base_url())
        };
        if use_typed_reads {
            if sealed_recv_limit.is_none() {
                self.clear_complete_combined_poll();
            }
            non_sealed_did_fetches.scanned_to_end = false;
            handled += self
                .poll_relay_pages(
                    &relay,
                    Some("session_setup"),
                    None,
                    false,
                    0,
                    None,
                    &mut acks_used,
                    &mut non_sealed_did_fetches,
                    &mut rate_limited,
                )
                .await?;
            has_more_work |= !non_sealed_did_fetches.scanned_to_end;
            if process_wire_messages
                && !rate_limited
                && acks_used < MAX_ACKS_PER_POLL
                && self.inbound_queue.lock().len() < MAX_INBOUND_QUEUE
            {
                non_sealed_did_fetches.scanned_to_end = false;
                handled += self
                    .poll_relay_pages(
                        &relay,
                        Some("message"),
                        None,
                        true,
                        0,
                        None,
                        &mut acks_used,
                        &mut non_sealed_did_fetches,
                        &mut rate_limited,
                    )
                    .await?;
                has_more_work |= !non_sealed_did_fetches.scanned_to_end;
            } else if process_wire_messages && !rate_limited {
                has_more_work = true;
            }
            // P1 #2 & P2-2: While typed reads are active (unread sealed or unknown-type
            // envelopes sit on the relay), perform an incremental `type=sealed_pq_v1` peek
            // from `after_id` so newly arrived sealed mail wakes listeners promptly without
            // re-downloading earlier envelopes. When `[wake]` is enabled, honor the normal
            // `sealed_peek_is_due()` TTL (3s with HTTP polling / WS off, or immediately on WS
            // push) even with zero `WaitInbox` clients attached.
            let needs_sealed_peek = if self.wake_enabled() {
                self.sealed_peek_is_due()
            } else {
                self.wait_inbox_waiters.load(Ordering::Acquire) > 0 && self.has_unpeeked_ws_push()
            };
            if sealed_recv_limit.is_none() && !rate_limited && needs_sealed_peek {
                discovered_sealed |= self.peek_sealed_inbox_locked(&relay).await;
            }
            if let Some(recv_limit) = sealed_recv_limit {
                let (q_len, q_wanted) = {
                    let q = self.inbound_queue.lock();
                    let wanted = q.waiting_from(sealed_from);
                    (q.len(), wanted)
                };
                let sealed_budget = recv_limit
                    .saturating_sub(q_wanted)
                    .min(MAX_INBOUND_QUEUE.saturating_sub(q_len));
                if sealed_budget > 0 && !rate_limited && acks_used < MAX_ACKS_PER_POLL {
                    let mut sealed_fetch_state = self.begin_sealed_did_fetch_poll(sealed_from);
                    let poll_res = self
                        .poll_relay_pages(
                            &relay,
                            Some(SEALED_PQ_V1_RELAY_TYPE),
                            None,
                            false,
                            sealed_budget,
                            sealed_from,
                            &mut acks_used,
                            &mut sealed_fetch_state,
                            &mut rate_limited,
                        )
                        .await;
                    let completed_full_scan = poll_res.is_ok() && sealed_fetch_state.scanned_to_end;
                    self.finish_sealed_did_fetch_poll(&sealed_fetch_state, completed_full_scan);
                    handled += poll_res?;
                    has_more_work |= !completed_full_scan;
                }
            }
            if handled > 0 || discovered_sealed {
                self.note_relay_activity();
            }
            return Ok(PollRelayOutcome {
                handled,
                discovered_sealed,
                rate_limited,
                has_more_work,
            });
        }

        // Combined single-GET page 1 (omits `type=`): covers `session_setup`, `message`, and
        // `sealed_pq_v1` in 1 request for empty/light inboxes.
        let seen_push_seq = self.ws_push_seq.load(Ordering::Acquire);
        let Some(page) = self.poll_page_with_429_retry(&relay, None, None).await? else {
            return Ok(PollRelayOutcome {
                handled,
                discovered_sealed: false,
                rate_limited: true,
                has_more_work: false,
            });
        };

        if page.messages.is_empty() && !page.has_more {
            if sealed_recv_limit.is_none() {
                discovered_sealed |=
                    self.record_combined_poll_sealed(relay.base_url(), &[], true, false);
                self.mark_ws_push_seq_peeked(seen_push_seq);
            } else {
                self.record_untyped_unknown_observation(relay.base_url(), true, false);
            }
            return Ok(PollRelayOutcome {
                handled,
                discovered_sealed,
                rate_limited: false,
                has_more_work: false,
            });
        }

        let last_id = page.messages.last().map(|m| m.id.clone());
        let has_more = page.has_more;

        // Partition page 1 (excluding IDs already waiting in `deferred_acks`) so we preserve exact
        // 3-phase priority: `session_setup` -> `message` -> `sealed_pq_v1`. Unknown `msg_type`
        // values are intentionally left un-ACKed (forward compatibility for future envelope types).
        let mut setup_envelopes = Vec::new();
        let mut data_envelopes = Vec::new();
        let mut sealed_envelopes = Vec::new();
        let mut saw_unknown_type = false;
        {
            let deferred = self.deferred_acks.lock();
            for env in page.messages {
                if deferred.contains(&env.id) {
                    continue;
                }
                match env.msg_type.as_str() {
                    "session_setup" => setup_envelopes.push(env),
                    "message" => data_envelopes.push(env),
                    SEALED_PQ_V1_RELAY_TYPE => sealed_envelopes.push(env),
                    _other => {
                        saw_unknown_type = true;
                        tracing::debug!(
                            msg_id = %env.id,
                            msg_type = %env.msg_type,
                            "skipping unknown relay message type without ACKing"
                        );
                    }
                }
            }
        }

        let mut page_acks: Vec<String> = Vec::new();

        // Phase 1: Always process `session_setup` first so handshakes/rekeys complete before
        // decrypting data messages on the same page.
        for env in &setup_envelopes {
            if self
                .process_relay_session_setup(
                    &relay,
                    env,
                    &mut page_acks,
                    &mut non_sealed_did_fetches,
                )
                .await
            {
                handled += 1;
            }
            if page_acks.len() >= MAX_RELAY_ACK_BATCH {
                self.flush_acks(&relay, &mut page_acks, &mut acks_used, &mut rate_limited)
                    .await;
            }
        }

        // If the inbox has more than 1 page (`has_more == true`), immediately drain any remaining
        // `session_setup` pages beyond `last_id` so handshakes are NEVER starved behind 100+
        // `message` or `sealed_pq_v1` envelopes (P1).
        if has_more && !rate_limited {
            if !page_acks.is_empty() {
                self.flush_acks(&relay, &mut page_acks, &mut acks_used, &mut rate_limited)
                    .await;
            }
            if !rate_limited {
                non_sealed_did_fetches.scanned_to_end = false;
                handled += self
                    .poll_relay_pages(
                        &relay,
                        Some("session_setup"),
                        last_id.clone(),
                        false,
                        0,
                        None,
                        &mut acks_used,
                        &mut non_sealed_did_fetches,
                        &mut rate_limited,
                    )
                    .await?;
                has_more_work |= !non_sealed_did_fetches.scanned_to_end;
            }
        }

        // Phase 2: Process Wire v2 `message` envelopes from page 1.
        let mut stop_wire_paging = false;
        if process_wire_messages && !rate_limited && acks_used < MAX_ACKS_PER_POLL {
            for env in &data_envelopes {
                if rate_limited
                    || (!relay.supports_batch_ack()
                        && acks_used + page_acks.len() >= MAX_ACKS_PER_POLL)
                    || acks_used >= MAX_ACKS_PER_POLL
                {
                    stop_wire_paging = true;
                    break;
                }
                if self.inbound_queue.lock().len() >= MAX_INBOUND_QUEUE {
                    tracing::warn!(
                        max_queue = MAX_INBOUND_QUEUE,
                        "inbound_queue full; pausing relay message drain without ACKing"
                    );
                    stop_wire_paging = true;
                    break;
                }
                if !self.store_held_message(&mut page_acks) {
                    stop_wire_paging = true;
                    break;
                }
                if page_acks.contains(&env.id)
                    || self
                        .pending_fragment_envelopes
                        .lock()
                        .contains_envelope(&env.id)
                {
                    continue;
                }
                if self.process_relay_data_message(env, &mut page_acks).await {
                    handled += 1;
                }
                if page_acks.len() >= MAX_RELAY_ACK_BATCH {
                    self.flush_acks(&relay, &mut page_acks, &mut acks_used, &mut rate_limited)
                        .await;
                }
            }
        }

        if has_more
            && process_wire_messages
            && !stop_wire_paging
            && !rate_limited
            && acks_used < MAX_ACKS_PER_POLL
            && self.inbound_queue.lock().len() < MAX_INBOUND_QUEUE
        {
            if !page_acks.is_empty() {
                self.flush_acks(&relay, &mut page_acks, &mut acks_used, &mut rate_limited)
                    .await;
            }
            if !rate_limited && acks_used < MAX_ACKS_PER_POLL {
                non_sealed_did_fetches.scanned_to_end = false;
                handled += self
                    .poll_relay_pages(
                        &relay,
                        Some("message"),
                        last_id.clone(),
                        true,
                        0,
                        None,
                        &mut acks_used,
                        &mut non_sealed_did_fetches,
                        &mut rate_limited,
                    )
                    .await?;
                has_more_work |= !non_sealed_did_fetches.scanned_to_end;
            }
        }
        has_more_work |= stop_wire_paging;

        // Phase 3: Sealed envelopes.
        // - Background polls (`sealed_recv_limit == None`): update metadata for `WaitInbox`
        //   without decrypting, recording replay, or ACKing (P1-3).
        // - `AgentOp::Recv` / `RecvFrom` (`sealed_recv_limit == Some(limit)`): decrypt up to the
        //   remaining budget AFTER Phase 2 Wire v2 messages have been enqueued.
        match sealed_recv_limit {
            None => {
                discovered_sealed |= self.record_combined_poll_sealed(
                    relay.base_url(),
                    &sealed_envelopes,
                    !has_more,
                    saw_unknown_type,
                );
                if !has_more {
                    self.mark_ws_push_seq_peeked(seen_push_seq);
                }
            }
            Some(recv_limit) => {
                self.record_untyped_unknown_observation(
                    relay.base_url(),
                    !has_more,
                    saw_unknown_type,
                );
                let (q_len, q_wanted) = {
                    let q = self.inbound_queue.lock();
                    let wanted = q.waiting_from(sealed_from);
                    (q.len(), wanted)
                };
                let mut sealed_budget = recv_limit
                    .saturating_sub(q_wanted)
                    .min(MAX_INBOUND_QUEUE.saturating_sub(q_len));
                let mut stop_sealed_paging = false;
                let mut staged_sealed: Vec<StagedSealedEnvelope> = Vec::new();

                if sealed_budget > 0 && !rate_limited && acks_used < MAX_ACKS_PER_POLL {
                    let mut sealed_fetch_state = self.begin_sealed_did_fetch_poll(sealed_from);
                    for env in &sealed_envelopes {
                        if sealed_from.is_some_and(|did| did != env.from) {
                            continue;
                        }
                        if rate_limited
                            || (!relay.supports_batch_ack()
                                && acks_used + page_acks.len() + staged_sealed.len()
                                    >= MAX_ACKS_PER_POLL)
                            || acks_used >= MAX_ACKS_PER_POLL
                        {
                            stop_sealed_paging = true;
                            break;
                        }
                        if staged_sealed.len() >= sealed_budget {
                            stop_sealed_paging = true;
                            break;
                        }
                        if self.inbound_queue.lock().len() + staged_sealed.len()
                            >= MAX_INBOUND_QUEUE
                        {
                            tracing::warn!(
                                max_queue = MAX_INBOUND_QUEUE,
                                "inbound_queue full; pausing relay sealed_pq_v1 drain without ACKing"
                            );
                            stop_sealed_paging = true;
                            break;
                        }
                        self.process_relay_sealed_envelope(
                            env,
                            &mut page_acks,
                            &mut staged_sealed,
                            &mut sealed_fetch_state,
                            SealedPurpose::Deliver,
                        )
                        .await;
                        if page_acks.len() + staged_sealed.len() >= MAX_RELAY_ACK_BATCH {
                            let committed = self.commit_staged_sealed_batch(
                                &mut staged_sealed,
                                &mut page_acks,
                                &mut handled,
                                &mut stop_sealed_paging,
                            );
                            sealed_budget = sealed_budget.saturating_sub(committed);
                            self.flush_acks(
                                &relay,
                                &mut page_acks,
                                &mut acks_used,
                                &mut rate_limited,
                            )
                            .await;
                            if stop_sealed_paging || sealed_budget == 0 {
                                stop_sealed_paging = true;
                                break;
                            }
                        }
                    }

                    if !staged_sealed.is_empty() {
                        let committed = self.commit_staged_sealed_batch(
                            &mut staged_sealed,
                            &mut page_acks,
                            &mut handled,
                            &mut stop_sealed_paging,
                        );
                        sealed_budget = sealed_budget.saturating_sub(committed);
                    }

                    if has_more
                        && sealed_budget > 0
                        && !stop_sealed_paging
                        && !rate_limited
                        && acks_used < MAX_ACKS_PER_POLL
                    {
                        if !page_acks.is_empty() {
                            self.flush_acks(
                                &relay,
                                &mut page_acks,
                                &mut acks_used,
                                &mut rate_limited,
                            )
                            .await;
                        }
                        if !rate_limited && acks_used < MAX_ACKS_PER_POLL {
                            let poll_res = self
                                .poll_relay_pages(
                                    &relay,
                                    Some(SEALED_PQ_V1_RELAY_TYPE),
                                    last_id,
                                    false,
                                    sealed_budget,
                                    sealed_from,
                                    &mut acks_used,
                                    &mut sealed_fetch_state,
                                    &mut rate_limited,
                                )
                                .await;
                            let completed_full_scan =
                                poll_res.is_ok() && sealed_fetch_state.scanned_to_end;
                            self.finish_sealed_did_fetch_poll(
                                &sealed_fetch_state,
                                completed_full_scan,
                            );
                            handled += poll_res?;
                        } else {
                            self.finish_sealed_did_fetch_poll(&sealed_fetch_state, false);
                        }
                    } else {
                        let completed_full_scan = !has_more && !stop_sealed_paging && !rate_limited;
                        self.finish_sealed_did_fetch_poll(&sealed_fetch_state, completed_full_scan);
                    }
                }
            }
        }

        if !page_acks.is_empty() && !rate_limited {
            self.flush_acks(&relay, &mut page_acks, &mut acks_used, &mut rate_limited)
                .await;
        }

        if handled > 0 || discovered_sealed {
            self.note_relay_activity();
        }

        Ok(PollRelayOutcome {
            handled,
            discovered_sealed,
            rate_limited,
            has_more_work,
        })
    }

    fn begin_sealed_did_fetch_poll(&self, sealed_from: Option<&str>) -> PollDidFetchState {
        // Snapshot queued DIDs without nesting locks, then prune any DID now satisfied by
        // `peers_by_did` or a live `sender_key_cache` entry so stale reservations never hold
        // back active uncached senders.
        let snapshot: Vec<String> = self
            .deferred_did_fetches
            .lock()
            .order
            .iter()
            .cloned()
            .collect();
        if !snapshot.is_empty() {
            let mut stale = Vec::new();
            {
                let peers = self.peers_by_did.lock();
                for did in &snapshot {
                    if peers
                        .get(did)
                        .and_then(|e| e.mldsa65_pub.as_ref())
                        .is_some()
                    {
                        stale.push(did.clone());
                    }
                }
            }
            {
                let cache = self.sender_key_cache.lock();
                for did in &snapshot {
                    if cache.get(did).is_some_and(|(entry, ts)| match entry {
                        SenderKeyCacheEntry::Verified { version_ids, .. } => {
                            ts.elapsed() < SENDER_KEY_CACHE_TTL
                                && self.webvh_tips.check_only(did, version_ids).is_ok()
                        }
                        SenderKeyCacheEntry::Negative => {
                            ts.elapsed() < SENDER_KEY_NEGATIVE_CACHE_TTL
                        }
                    }) {
                        stale.push(did.clone());
                    }
                }
            }
            if !stale.is_empty() {
                let mut queue = self.deferred_did_fetches.lock();
                for did in stale {
                    queue.remove(&did);
                }
            }
        }
        let reserved = self
            .deferred_did_fetches
            .lock()
            .take_reservations(MAX_SENDER_DID_FETCHES_PER_POLL, sealed_from);
        PollDidFetchState::with_reservations(reserved)
    }

    fn finish_sealed_did_fetch_poll(
        &self,
        fetch_state: &PollDidFetchState,
        completed_full_scan: bool,
    ) {
        if fetch_state.reserved_dids.is_empty() {
            return;
        }
        let mut queue = self.deferred_did_fetches.lock();
        if completed_full_scan {
            // Full scan confirmed no envelopes remain for these reserved DIDs; clear any
            // truncated-poll streak metadata cleanly.
            for did in &fetch_state.reserved_dids {
                queue.clear_unseen_truncated(did);
            }
            return;
        }
        // P3-A: Paging stopped early (e.g. `sealed_budget` filled, rate-limited, or transient
        // relay error) before reaching still-reserved DIDs. Push unreached reservations to the
        // BACK (never front) and expire them after `MAX_UNSEEN_TRUNCATED_DID_POLLS` consecutive
        // unseen truncated polls so vanished mail cannot starve healthy uncached senders.
        for did in &fetch_state.reserved_order {
            if fetch_state.reserved_dids.contains(did) {
                queue.requeue_unreached_truncated(did.clone());
            }
        }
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
        initial_after_id: Option<String>,
        process_wire_messages: bool,
        mut sealed_budget: usize,
        sealed_from: Option<&str>,
        acks_used: &mut usize,
        did_fetch_state: &mut PollDidFetchState,
        rate_limited: &mut bool,
    ) -> Result<usize, RelayClientError> {
        let mut handled = 0usize;
        let mut after_id: Option<String> = initial_after_id;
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
                did_fetch_state.scanned_to_end = true;
                break;
            }

            did_fetch_state.page_refreshes.clear();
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
                            .process_relay_session_setup(
                                relay,
                                &env,
                                &mut page_acks,
                                did_fetch_state,
                            )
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
                        if !self.store_held_message(&mut page_acks) {
                            stop_paging = true;
                            break;
                        }
                        if page_acks.contains(&env.id) {
                            // Part of the message that was just stored.
                            continue;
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
                        if self.process_relay_data_message(&env, &mut page_acks).await {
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
                            did_fetch_state,
                            SealedPurpose::Deliver,
                        )
                        .await;
                    }

                    _other => {
                        // Leave unknown message types un-ACKed for forward compatibility
                        // (e.g. a future `sealed_pq_v2` envelope from a newer peer).
                        tracing::debug!(
                            msg_id = %env.id,
                            msg_type = %env.msg_type,
                            "skipping unknown relay message type without ACKing"
                        );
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

            if !stop_paging && !page.has_more {
                did_fetch_state.scanned_to_end = true;
                break;
            }
            if stop_paging {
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

        // The messages are stored first. After a crash in between, the relay still has the
        // envelopes, and the inbox recognizes the messages.
        let mut stored: Vec<(StagedKey, Option<MessageId>)> = Vec::with_capacity(candidates.len());
        for item in candidates {
            let id = match &item.unframed {
                Some(unframed) => self.store_message(&mut q, unframed, false),
                None => Ok(None),
            };
            match id {
                Ok(id) => stored.push((item.key, id)),
                Err(e) => {
                    tracing::error!(error = %e, "cannot store a sealed message; it and those after it stay on the relay");
                    *stop_paging = true;
                    break;
                }
            }
        }
        if stored.is_empty() {
            return 0;
        }
        let batch_keys: Vec<(String, [u8; 16], u64)> = stored
            .iter()
            .map(|(key, _)| (key.sender_did.clone(), key.msg_id, key.exp))
            .collect();
        let roll_back = |q: &mut InboxStore, stored: &[(StagedKey, Option<MessageId>)]| {
            for id in stored.iter().filter_map(|(_, id)| *id) {
                q.remove(id);
            }
        };

        let mut replay = self.sealed_replay.lock();
        match replay.record_batch_and_persist(&batch_keys, now) {
            Ok(()) => {
                let count = stored.len();
                for (key, _) in stored {
                    Self::push_pending_ack(page_acks, key.relay_id);
                }
                *handled += count;
                count
            }
            Err(SealedReplayError::ReplayDetected) => {
                // Rare concurrent duplicate inside batch: fall back per-item so non-replayed
                // messages still commit while the duplicate is audited and ACKed.
                let mut count = 0usize;
                for (at, (key, id)) in stored.iter().enumerate() {
                    match replay.record_and_persist(&key.sender_did, key.msg_id, key.exp, now) {
                        Ok(()) => {
                            Self::push_pending_ack(page_acks, key.relay_id.clone());
                            *handled += 1;
                            count += 1;
                        }
                        Err(SealedReplayError::ReplayDetected) => {
                            if let Some(id) = id {
                                q.remove(*id);
                            }
                            self.record_relay_sealed_replay(
                                &key.relay_id,
                                &key.sender_did,
                                &key.msg_id,
                            );
                            Self::push_pending_ack(page_acks, key.relay_id.clone());
                        }
                        Err(e) => {
                            if matches!(e, SealedReplayError::CapacityExceeded { .. }) {
                                self.record_relay_poison(
                                    &key.relay_id,
                                    &key.sender_did,
                                    "sealed_pq_v1 replay cache at capacity",
                                );
                            } else {
                                tracing::error!(
                                    msg_id = %sanitize_audit_token(&key.relay_id, 64),
                                    "failed to persist sealed_replay.cbor; leaving envelope un-acked for retry"
                                );
                            }
                            roll_back(&mut q, &stored[at..]);
                            *stop_paging = true;
                            break;
                        }
                    }
                }
                count
            }
            Err(e) => {
                roll_back(&mut q, &stored);
                if matches!(e, SealedReplayError::CapacityExceeded { .. }) {
                    if let Some((first, _)) = stored.first() {
                        self.record_relay_poison(
                            &first.relay_id,
                            &first.sender_did,
                            "sealed_pq_v1 replay cache at capacity",
                        );
                    }
                } else {
                    tracing::error!(
                        count = stored.len(),
                        "failed to persist sealed_replay.cbor batch; leaving envelopes un-acked for retry"
                    );
                }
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
        did_fetch_state: &mut PollDidFetchState,
    ) -> bool {
        let raw = match BASE64_STANDARD.decode(env.payload.trim()) {
            Ok(b) if !b.is_empty() => b,
            _ => {
                self.record_relay_poison(&env.id, &env.from, "invalid base64 session_setup");
                Self::push_pending_ack(pending_acks, env.id.clone());
                return false;
            }
        };

        if !matches!(self.evaluate_peer(&env.from), PolicyDecision::Allowed) {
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
                let Some((mut peer_id, peer_pub)) = peer_info else {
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
                let accept = |peer_id, peer_pub: &x25519_dalek::PublicKey| {
                    self.session_manager.accept_v2_handshake_init(
                        &raw,
                        peer_pub,
                        peer_id,
                        Some(&env.from),
                        OversightMode::Autonomous,
                        None,
                    )
                };
                let mut accepted = accept(peer_id, &peer_pub);
                if matches!(accepted, Err(ProofNetError::InvalidSetupMac(_)))
                    && self.follows_did_log(&env.from)
                {
                    // Not made with the X25519 key we pinned. The peer may have rotated it.
                    let reason = match self.refresh_pinned_peer(&env.from, did_fetch_state).await {
                        PeerRefresh::Later if self.may_defer_setup(&env.id) => return false,
                        PeerRefresh::Later => "0x07 from a peer whose DID log stays unreachable",
                        PeerRefresh::Rejected(reason) => reason,
                        PeerRefresh::Current(_) => "0x07 not made with a key in the peer's DID log",
                    };
                    let current = self
                        .peers_by_did
                        .lock()
                        .get(&env.from)
                        .filter(|e| e.x25519_pub != peer_pub)
                        .map(|e| (e.peer_id, e.x25519_pub));
                    if let Some((new_id, new_pub)) = current {
                        peer_id = new_id;
                        accepted = accept(new_id, &new_pub);
                    }
                    if matches!(accepted, Err(ProofNetError::InvalidSetupMac(_))) {
                        self.deferred_setups.lock().remove(&env.id);
                        self.record_relay_poison(&env.id, &env.from, reason);
                        Self::push_pending_ack(pending_acks, env.id.clone());
                        return false;
                    }
                }
                self.deferred_setups.lock().remove(&env.id);
                match accepted {
                    Ok(resp_pkt) => {
                        if let Some(entry) = self.peers_by_did.lock().get_mut(&env.from) {
                            entry.answered_init = Some(raw.clone());
                            entry.answered_init_repeats_left =
                                1.max(std::mem::take(&mut entry.post_invite_repeat_budget));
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
                    Err(ProofNetError::RekeyGlareIgnored) => {
                        // Local lower static X25519 key won simultaneous v2 rekey glare;
                        // keep our `Rekeying` session and ACK the peer's concurrent rekey 0x07
                        // without auditing an honest glare collision as relay poison.
                        tracing::debug!(
                            from = %env.from,
                            id = %env.id,
                            "ignored peer concurrent v2 rekey 0x07 glare (local static key wins initiator role)"
                        );
                        Self::push_pending_ack(pending_acks, env.id.clone());
                        false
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
                        let is_expected_repeat =
                            matches!(e, ProofNetError::ReplayDetected(_))
                                && self.peers_by_did.lock().get_mut(&env.from).is_some_and(
                                    |entry| {
                                        if entry.answered_init.as_deref() == Some(raw.as_slice())
                                            && entry.answered_init_repeats_left > 0
                                        {
                                            entry.answered_init_repeats_left -= 1;
                                            if entry.answered_init_repeats_left == 0 {
                                                entry.answered_init = None;
                                            }
                                            true
                                        } else {
                                            false
                                        }
                                    },
                                );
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

    async fn process_relay_data_message(
        &self,
        env: &crate::agent::relay_http::RelayInboxEnvelope,
        pending_acks: &mut Vec<String>,
    ) -> bool {
        if !matches!(self.evaluate_peer(&env.from), PolicyDecision::Allowed) {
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

        let type6_header = if ptype == PacketType::ApplicationMessage {
            TypeSixHeader::decode_from(&raw).ok()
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
                let received = self
                    .receive_wire_message(&env.from, peer_id, payload, &raw, true)
                    .await;
                // P2-2: ACK all deferred fragment envelopes for this message AND this final
                // envelope ONLY AFTER the complete reassembled message is enqueued!
                let mut ids_to_ack = if let Some(header) = &type6_header {
                    self.pending_fragment_envelopes
                        .lock()
                        .take_completed(&env.from, header.msg_id)
                } else {
                    Vec::new()
                };
                ids_to_ack.push(env.id.clone());
                match received {
                    Ok(()) => {}
                    Err(contract::NotReceived::Refused(reason)) => {
                        self.record_relay_poison(&env.id, &env.from, reason);
                    }
                    Err(contract::NotReceived::Unstored(unframed)) => {
                        self.hold_message(*unframed, ids_to_ack);
                        return false;
                    }
                }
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
                if let Some(header) = &type6_header {
                    let evicted = self.pending_fragment_envelopes.lock().record(
                        env.from.clone(),
                        header.msg_id,
                        header.fragment,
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

    /// Durably record an authenticated unpinned `did:webvh` sender's verified log tip in
    /// `webvh_tips.cbor`. Called ONLY AFTER signature verification succeeds — on BOTH cache misses
    /// AND cache hits — and serialized under `peers_persist_lock` with an inside-lock quarantine
    /// recheck (P2 #5), so a retry after a transient tip-write failure can NEVER deliver without
    /// first committing the sender's rollback floor to disk!
    fn record_sender_tip(
        &self,
        env: &crate::agent::relay_http::RelayInboxEnvelope,
        version_ids: &[String],
        pending_acks: &mut Vec<String>,
    ) -> Result<(), SealedOutcome> {
        let persist_res = {
            let _persist_guard = self.peers_persist_lock.lock();
            if self.persistence_quarantined.load(Ordering::SeqCst) {
                Err(WebvhTipError::PersistenceFailed(
                    "daemon persistence state is quarantined after post-rename sync failure"
                        .to_string(),
                ))
            } else {
                let protected_dids: HashSet<String> =
                    self.peers_by_did.lock().keys().cloned().collect();
                let res = self.webvh_tips.check_and_persist(
                    self.state_dir(),
                    &env.from,
                    version_ids,
                    TipUpdateOptions::default(),
                    &protected_dids,
                );
                if matches!(res, Err(WebvhTipError::PostRenameSyncFailed(_))) {
                    self.persistence_quarantined.store(true, Ordering::SeqCst);
                }
                res
            }
        };
        match persist_res {
            Ok(_) => Ok(()),
            Err(WebvhTipError::PinViolation(_)) => {
                self.sender_key_cache.lock().remove(&env.from);
                self.record_relay_poison(
                    &env.id,
                    &env.from,
                    "sealed_pq_v1 sender did:webvh rollback or forked history rejected",
                );
                Self::push_pending_ack(pending_acks, env.id.clone());
                Err(SealedOutcome::Settled)
            }
            Err(WebvhTipError::PersistenceFailed(e)) => {
                tracing::error!(
                    from = %sanitize_audit_token(&env.from, 160),
                    error = %sanitize_audit_token(&e, 200),
                    "failed to persist authenticated did:webvh tip; leaving sealed envelope unacked for retry"
                );
                Err(SealedOutcome::Deferred)
            }
            Err(WebvhTipError::PostRenameSyncFailed(e)) => {
                tracing::error!(
                    from = %sanitize_audit_token(&env.from, 160),
                    error = %sanitize_audit_token(&e, 200),
                    "post-rename fsync failed for webvh_tips.cbor; quarantining persistence and leaving sealed envelope unacked"
                );
                Err(SealedOutcome::Deferred)
            }
        }
    }

    async fn process_relay_sealed_envelope(
        &self,
        env: &crate::agent::relay_http::RelayInboxEnvelope,
        pending_acks: &mut Vec<String>,
        staged_sealed: &mut Vec<StagedSealedEnvelope>,
        did_fetch_state: &mut PollDidFetchState,
        purpose: SealedPurpose,
    ) -> SealedOutcome {
        // 1. Enforce allowed_peers policy before touching payload or network. The only way past
        //    it is an open invite that this sender could redeem, and only the rate-limited sweep
        //    looks into such an envelope. A receive leaves it on the relay for the sweep.
        let admitted = matches!(self.evaluate_peer(&env.from), PolicyDecision::Allowed);
        if !admitted {
            if !self.may_redeem_invite(&env.from) {
                self.record_relay_poison(&env.id, &env.from, DENIED_SENDER);
                Self::push_pending_ack(pending_acks, env.id.clone());
                return SealedOutcome::Settled;
            }
            if purpose == SealedPurpose::Deliver {
                return SealedOutcome::Deferred;
            }
        }
        if purpose == SealedPurpose::InviteSweep
            && env.payload.len() > invites::MAX_PAIR_ACCEPT_B64_LEN
        {
            // Too large to be an answer to an invite.
            if !admitted {
                self.record_relay_poison(&env.id, &env.from, DENIED_SENDER);
                Self::push_pending_ack(pending_acks, env.id.clone());
            }
            return SealedOutcome::Settled;
        }

        // 2. Bounded base64 + CBOR decode (never reflect untrusted relay/sender bytes).
        let trimmed = env.payload.trim();
        let max_b64_len = MAX_SEALED_ENVELOPE_BYTES.div_ceil(3) * 4;
        if trimmed.is_empty() || trimmed.len() > max_b64_len {
            self.record_relay_poison(&env.id, &env.from, "sealed_pq_v1 payload out of bounds");
            Self::push_pending_ack(pending_acks, env.id.clone());
            return SealedOutcome::Settled;
        }
        let raw = match BASE64_STANDARD.decode(trimmed) {
            Ok(b) if !b.is_empty() => b,
            _ => {
                self.record_relay_poison(&env.id, &env.from, "invalid base64 sealed_pq_v1");
                Self::push_pending_ack(pending_acks, env.id.clone());
                return SealedOutcome::Settled;
            }
        };
        let sealed = match SealedEnvelopeV1::from_cbor(&raw) {
            Ok(s) => s,
            Err(_) => {
                self.record_relay_poison(&env.id, &env.from, "malformed sealed_pq_v1 envelope");
                Self::push_pending_ack(pending_acks, env.id.clone());
                return SealedOutcome::Settled;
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
            return SealedOutcome::Settled;
        }
        let self_did = self.identity.read().await.did().to_string();
        if sealed.recipient_did != self_did {
            self.record_relay_poison(
                &env.id,
                &env.from,
                "sealed_pq_v1 recipient_did does not match local identity",
            );
            Self::push_pending_ack(pending_acks, env.id.clone());
            return SealedOutcome::Settled;
        }

        // Strangers cost a DID fetch and a decryption each, so they share a small budget. Only
        // the sweep gets here with one.
        if !admitted {
            match self.claim_invite_check(&env.from) {
                invites::Claim::Granted => {}
                invites::Claim::Exhausted => return SealedOutcome::Deferred,
                // Its earlier envelopes used up its share. One that is waiting for the sender's
                // DID host to answer keeps waiting.
                invites::Claim::SenderExhausted
                    if self.sealed_transient_strikes.lock().contains_key(&env.id) =>
                {
                    return SealedOutcome::Deferred;
                }
                invites::Claim::SenderExhausted => {
                    self.record_relay_poison(&env.id, &env.from, DENIED_SENDER);
                    Self::push_pending_ack(pending_acks, env.id.clone());
                    return SealedOutcome::Settled;
                }
            }
        }

        // 4. Obtain sender's trusted ML-DSA-65 public key(s): pinned peer key first,
        //    falling back to bounded, negative-cached, SSRF-safe `did:webvh` log verification
        //    for unpinned allowed peers (P1-2).
        let mut pinned_key = self.pinned_signing_key(&env.from);
        if pinned_key.is_some()
            && purpose == SealedPurpose::Deliver
            && self.pinned_peer_is_stale(&env.from)
        {
            // Without this, a stolen key of a revoked peer would match the pin for ever. If the
            // log cannot be read, the pin still counts.
            let _ = self.refresh_pinned_peer(&env.from, did_fetch_state).await;
            pinned_key = self.pinned_signing_key(&env.from);
            if pinned_key.is_none() {
                self.record_relay_poison(
                    &env.id,
                    &env.from,
                    "sealed_pq_v1 sender is deactivated or withdrew its signing key",
                );
                Self::push_pending_ack(pending_acks, env.id.clone());
                return SealedOutcome::Settled;
            }
        }
        let is_pinned = pinned_key.is_some();
        let (mut candidate_keys, pending_tip_version_ids) = match pinned_key {
            Some(pk) => {
                did_fetch_state.release_reservation(&env.from);
                self.sealed_transient_strikes.lock().remove(&env.id);
                (vec![pk], None)
            }
            None => {
                let resolution_kind = self
                    .resolve_sender_mldsa65_keys(&env.from, did_fetch_state)
                    .await;
                match resolution_kind {
                    SenderKeyResolution::Keys {
                        keys,
                        pending_tip_version_ids,
                    } => {
                        self.sealed_transient_strikes.lock().remove(&env.id);
                        (keys, pending_tip_version_ids)
                    }
                    SenderKeyResolution::UntrustedOrInvalid(reason) => {
                        self.sealed_transient_strikes.lock().remove(&env.id);
                        self.record_relay_poison(&env.id, &env.from, reason);
                        Self::push_pending_ack(pending_acks, env.id.clone());
                        return SealedOutcome::Settled;
                    }
                    SenderKeyResolution::DeferredBudget => {
                        // Per-poll remote DID fetch budget exhausted; leave un-acked without
                        // burning strikes so other peers and handshakes are never starved (P1-2).
                        // The queue reserves fetches for the next receive, so the sweep, which
                        // also sees strangers, stays out of it.
                        if purpose == SealedPurpose::Deliver {
                            self.deferred_did_fetches.lock().push_back(env.from.clone());
                        }
                        return SealedOutcome::Deferred;
                    }
                    // Nothing was asked of the host this time, so it is no evidence that the host
                    // is still down. Recording it would let one sender's queue fill the strike
                    // table, and then a first failure drops other senders' mail.
                    SenderKeyResolution::TransientCached => return SealedOutcome::Deferred,
                    SenderKeyResolution::TransientUnavailable
                    | SenderKeyResolution::TransientWitnessUnavailable => {
                        // The sweep only looks for answers to invites. It must not use up the
                        // tries of mail that a receive has yet to ask for.
                        if admitted && purpose == SealedPurpose::InviteSweep {
                            return SealedOutcome::Deferred;
                        }
                        let is_witness = matches!(
                            resolution_kind,
                            SenderKeyResolution::TransientWitnessUnavailable
                        );
                        let should_drop = {
                            let mut strikes = self.sealed_transient_strikes.lock();
                            let now = Instant::now();
                            if !strikes.contains_key(&env.id)
                                && strikes.len() >= MAX_SEALED_TRANSIENT_STRIKES
                            {
                                let stale_ttl = SEALED_WITNESS_STRIKE_COOLDOWN
                                    .saturating_mul(u32::from(SEALED_TRANSIENT_DROP_THRESHOLD));
                                strikes.retain(|_, s| s.last_strike_at.elapsed() < stale_ttl);
                            }
                            if !strikes.contains_key(&env.id)
                                && strikes.len() >= MAX_SEALED_TRANSIENT_STRIKES
                            {
                                // Strike table at capacity: NEVER clear active strikes.
                                true
                            } else if let Some(entry) = strikes.get_mut(&env.id) {
                                if is_witness {
                                    entry.witness_cooldown = true;
                                }
                                // P2 #3 & P2 #6: Once this envelope hits a required-witness
                                // outage, keep the time-based cooldown across ALL error classes
                                // (e.g. witness 500 -> log 503).
                                let cooling_down = entry.witness_cooldown
                                    && entry.last_strike_at.elapsed()
                                        < SEALED_WITNESS_STRIKE_COOLDOWN;
                                if !cooling_down {
                                    entry.strikes = entry.strikes.saturating_add(1);
                                    entry.last_strike_at = now;
                                }
                                if entry.strikes >= SEALED_TRANSIENT_DROP_THRESHOLD {
                                    strikes.remove(&env.id);
                                    true
                                } else {
                                    false
                                }
                            } else {
                                strikes.insert(
                                    env.id.clone(),
                                    SealedTransientStrike {
                                        strikes: 1,
                                        last_strike_at: now,
                                        witness_cooldown: is_witness,
                                    },
                                );
                                false
                            }
                        };
                        if should_drop {
                            let reason = if is_witness {
                                "sealed_pq_v1 sender required witness persistently unavailable"
                            } else {
                                "sealed_pq_v1 sender did:webvh persistently unavailable"
                            };
                            self.record_relay_poison(&env.id, &env.from, reason);
                            Self::push_pending_ack(pending_acks, env.id.clone());
                        } else if is_witness {
                            if did_fetch_state.witness_warned_dids.insert(env.from.clone()) {
                                tracing::warn!(
                                    msg_id = %sanitize_audit_token(&env.id, 64),
                                    "transient required witness outage for sealed_pq_v1 sender; leaving un-acked"
                                );
                            }
                        } else {
                            tracing::warn!(
                                msg_id = %sanitize_audit_token(&env.id, 64),
                                "transient did:webvh resolution failure for sealed_pq_v1 sender; leaving un-acked"
                            );
                        }
                        return SealedOutcome::Deferred;
                    }
                }
            }
        };

        // 5. Verify header, clock skew/TTL, and ML-DSA-65 signature BEFORE touching replay cache
        //    or performing ML-KEM-768 decapsulation / AEAD decryption.
        let now = Utc::now().timestamp().max(0) as u64;
        let mut verdict = verify_sealed_sender(&sealed, &self_did, &candidate_keys, now);
        if is_pinned
            && matches!(verdict, Err(SealedSenderError::WrongKey))
            && self.follows_did_log(&env.from)
        {
            // Not signed with the key we pinned. The sender may have rotated it, so read its log
            // before the message is dropped for good.
            if purpose == SealedPurpose::InviteSweep {
                return SealedOutcome::Deferred;
            }
            match self.refresh_pinned_peer(&env.from, did_fetch_state).await {
                PeerRefresh::Current(keys) => {
                    // The owner may have pinned a key by hand in the meantime.
                    if self.follows_did_log(&env.from) {
                        candidate_keys = keys;
                        verdict = verify_sealed_sender(&sealed, &self_did, &candidate_keys, now);
                    }
                }
                PeerRefresh::Rejected(reason) => {
                    verdict = Err(SealedSenderError::Refused(reason));
                }
                PeerRefresh::Later => {
                    tracing::debug!(
                        msg_id = %sanitize_audit_token(&env.id, 64),
                        "sealed_pq_v1 key mismatch and the sender's DID log is not readable now; \
                         leaving un-acked"
                    );
                    return SealedOutcome::Deferred;
                }
            }
        }
        if let Err(e) = verdict {
            self.record_relay_poison(&env.id, &env.from, e.reason());
            Self::push_pending_ack(pending_acks, env.id.clone());
            return SealedOutcome::Settled;
        }

        // 5b. Durably record the sender's log tip. For a stranger this waits until the token has
        //     matched, so that strangers cannot fill `webvh_tips.cbor`.
        let mut unrecorded_tip = pending_tip_version_ids;
        if admitted {
            if let Some(version_ids) = unrecorded_tip.take() {
                if let Err(outcome) = self.record_sender_tip(env, &version_ids, pending_acks) {
                    return outcome;
                }
            }
        }

        // 6. Check persistent cross-restart replay cache AND intra-page staged duplicates
        //    BEFORE KEM/AEAD decryption.
        let is_replay = self
            .sealed_replay
            .lock()
            .contains(&sealed.sender_did, &sealed.msg_id, now)
            || staged_sealed
                .iter()
                .any(|s| s.key.sender_did == sealed.sender_did && s.key.msg_id == sealed.msg_id);
        if is_replay {
            self.record_relay_sealed_replay(&env.id, &env.from, &sealed.msg_id);
            Self::push_pending_ack(pending_acks, env.id.clone());
            return SealedOutcome::Settled;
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
                    return SealedOutcome::Settled;
                }
            }
        };

        // 7b. The answer to an invite is for the daemon. It carries a secret, so it never reaches
        //     the inbox, whoever sent it and whether or not it is accepted.
        let settled = |daemon: &Self, reason: &str, acks: &mut Vec<String>| {
            daemon.record_relay_poison(&env.id, &env.from, reason);
            Self::push_pending_ack(acks, env.id.clone());
            SealedOutcome::Settled
        };
        if let Some(token) = invites::pair_accept_token(&plaintext) {
            if !self.invite_matches(&token, &env.from) {
                return settled(self, REFUSED_ANSWER, pending_acks);
            }
            if let Some(version_ids) = unrecorded_tip {
                if let Err(outcome) = self.record_sender_tip(env, &version_ids, pending_acks) {
                    return outcome;
                }
            }
            return match self.redeem_invite(&token, &env.from) {
                invites::Redemption::Paired => {
                    self.register_invited_peer(&env.from).await;
                    Self::push_pending_ack(pending_acks, env.id.clone());
                    SealedOutcome::Settled
                }
                invites::Redemption::Rejected => settled(self, REFUSED_ANSWER, pending_acks),
                invites::Redemption::Retry => SealedOutcome::Deferred,
            };
        }
        if !admitted {
            return settled(self, DENIED_SENDER, pending_acks);
        }
        if purpose == SealedPurpose::InviteSweep {
            // Ordinary mail stays on the relay until a receive asks for it.
            return SealedOutcome::Settled;
        }

        // 8. Stage decrypted envelope for synchronous, TOCTOU-free batch commit into
        //    `sealed_replay.cbor` + `inbound_queue` BEFORE ACKing (P2-3 + P3-4).
        let signed_id = MessageId::from_bytes(sealed.msg_id);
        let unframed = match self.unframe(&env.from, &self_did, plaintext, Some(signed_id), &[]) {
            Ok(unframed) => unframed,
            Err(reason) => return settled(self, reason, pending_acks),
        };
        staged_sealed.push(StagedSealedEnvelope {
            key: StagedKey {
                relay_id: env.id.clone(),
                sender_did: sealed.sender_did,
                msg_id: sealed.msg_id,
                exp: sealed.exp,
            },
            unframed,
        });
        SealedOutcome::Settled
    }

    fn insert_sender_key_cache(&self, sender_did: &str, entry: SenderKeyCacheEntry) {
        let mut cache = self.sender_key_cache.lock();
        if cache.len() >= MAX_SENDER_KEY_CACHE_ENTRIES {
            cache.retain(|_, (val, ts)| match val {
                SenderKeyCacheEntry::Verified { .. } => ts.elapsed() < SENDER_KEY_CACHE_TTL,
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

    fn pinned_signing_key(&self, did: &str) -> Option<MlDsa65PublicKey> {
        self.peers_by_did
            .lock()
            .get(did)
            .and_then(|e| e.mldsa65_pub.clone())
    }

    /// Whether our keys for a peer come from its DID log. Keys that the owner pinned by hand are
    /// never replaced by the log, so there is no point in reading it for them.
    fn follows_did_log(&self, did: &str) -> bool {
        self.peers_by_did
            .lock()
            .get(did)
            .is_some_and(|e| e.key_source == PeerKeySource::VerifiedWebvhLog)
    }

    /// Whether a pinned peer's log is due for another look, to notice a revocation. It is if this
    /// process has not seen the log yet: a restart must not extend the trust in an old pin.
    fn pinned_peer_is_stale(&self, did: &str) -> bool {
        self.follows_did_log(did)
            && self
                .pinned_refreshes
                .lock()
                .get(did)
                .is_none_or(|(at, _)| at.elapsed() >= SENDER_KEY_CACHE_TTL)
    }

    /// The outcome of a pinned peer's last refresh, during [`PINNED_REFRESH_COOLDOWN`].
    fn recent_refresh(&self, did: &str) -> Option<PeerRefresh> {
        let refreshes = self.pinned_refreshes.lock();
        let (at, outcome) = refreshes.get(did)?;
        (at.elapsed() < PINNED_REFRESH_COOLDOWN).then(|| outcome.clone())
    }

    /// Read a pinned peer's DID log again and bring its pins up to date.
    ///
    /// A mismatch can be provoked by anyone who can put a message in front of us, so this costs
    /// at most one fetch per peer and [`PINNED_REFRESH_COOLDOWN`], and shares the per-poll fetch
    /// budget and timeout with first-contact senders.
    async fn refresh_pinned_peer(
        &self,
        did: &str,
        fetch_state: &mut PollDidFetchState,
    ) -> PeerRefresh {
        if let Some(known) = fetch_state.page_refreshes.get(did) {
            return known.clone();
        }
        if self.recent_refresh(did).is_some() {
            // The message may be newer than that fetch.
            return PeerRefresh::Later;
        }
        {
            // Cached keys are older than the message that did not match.
            let mut cache = self.sender_key_cache.lock();
            if matches!(
                cache.get(did),
                Some((SenderKeyCacheEntry::Verified { .. }, _))
            ) {
                cache.remove(did);
            }
        }
        let outcome = match self.resolve_sender_mldsa65_keys(did, fetch_state).await {
            SenderKeyResolution::Keys { keys, .. } => PeerRefresh::Current(keys),
            SenderKeyResolution::UntrustedOrInvalid(reason) => PeerRefresh::Rejected(reason),
            // No request was made.
            SenderKeyResolution::DeferredBudget | SenderKeyResolution::TransientCached => {
                return PeerRefresh::Later;
            }
            SenderKeyResolution::TransientUnavailable
            | SenderKeyResolution::TransientWitnessUnavailable => PeerRefresh::Later,
        };
        {
            let mut refreshes = self.pinned_refreshes.lock();
            // An entry older than this says no more than a missing one.
            refreshes.retain(|_, (at, _)| at.elapsed() < SENDER_KEY_CACHE_TTL);
            refreshes.insert(did.to_string(), (Instant::now(), outcome.clone()));
        }
        if !matches!(outcome, PeerRefresh::Later) {
            fetch_state
                .page_refreshes
                .insert(did.to_string(), outcome.clone());
        }
        outcome
    }

    /// Whether a `0x07` may stay on the relay until its sender's DID log can be read.
    fn may_defer_setup(&self, envelope_id: &str) -> bool {
        let mut deferred = self.deferred_setups.lock();
        if let Some(since) = deferred.get(envelope_id) {
            return since.elapsed() < DEFERRED_SETUP_TTL;
        }
        deferred.retain(|_, since| since.elapsed() < DEFERRED_SETUP_TTL);
        if deferred.len() >= MAX_UNREGISTERED_SETUP_STRIKES {
            return false;
        }
        deferred.insert(envelope_id.to_string(), Instant::now());
        true
    }

    async fn resolve_sender_mldsa65_keys(
        &self,
        sender_did: &str,
        fetch_state: &mut PollDidFetchState,
    ) -> SenderKeyResolution {
        // 0. If this DID already hit a transient required-witness outage earlier in THIS poll
        //    pass, reuse `TransientWitnessUnavailable` without spending fetch budget (P2-2).
        if fetch_state.witness_unavailable_dids.contains(sender_did) {
            fetch_state.release_reservation(sender_did);
            return SenderKeyResolution::TransientWitnessUnavailable;
        }

        // 1. Check bounded positive & negative TTL cache first (P1-2).
        //    Positive hits ALWAYS return `pending_tip_version_ids` and re-check against
        //    `webvh_tips` so retries after a tip-write failure never bypass durable pinning.
        {
            let mut cache = self.sender_key_cache.lock();
            if let Some((entry, cached_at)) = cache.get(sender_did) {
                match entry {
                    SenderKeyCacheEntry::Verified { keys, version_ids }
                        if cached_at.elapsed() < SENDER_KEY_CACHE_TTL =>
                    {
                        if self.webvh_tips.check_only(sender_did, version_ids).is_ok() {
                            fetch_state.release_reservation(sender_did);
                            return SenderKeyResolution::Keys {
                                keys: keys.clone(),
                                pending_tip_version_ids: Some(version_ids.clone()),
                            };
                        }
                    }
                    SenderKeyCacheEntry::Negative
                        if cached_at.elapsed() < SENDER_KEY_NEGATIVE_CACHE_TTL =>
                    {
                        fetch_state.release_reservation(sender_did);
                        return SenderKeyResolution::TransientCached;
                    }
                    _ => {}
                }
            }
            cache.remove(sender_did);
        }

        // 2. Strictly validate `did:webvh` syntax, URL components, and static SSRF rules
        //    BEFORE spending remote fetch budget (P2-3).
        if let Err(reason) = validate_sender_webvh_url(sender_did, self.allow_insecure_local_relay)
        {
            fetch_state.release_reservation(sender_did);
            return SenderKeyResolution::UntrustedOrInvalid(reason);
        }
        let Ok(validated_did) = ValidatedPeerDid::parse(sender_did) else {
            fetch_state.release_reservation(sender_did);
            return SenderKeyResolution::UntrustedOrInvalid(
                "sealed_pq_v1 sender DID is not a valid did:webvh",
            );
        };

        // 3. Enforce per-poll remote DID fetch budget with fair cross-poll rotation so
        //    attacker-flooded or failing uncached domains can never monopolize
        //    `relay_poll_lock` or starve other first-contact senders (P1-2, P2-2).
        if !fetch_state.try_claim_fetch(sender_did) {
            return SenderKeyResolution::DeferredBudget;
        }
        self.deferred_did_fetches.lock().remove(sender_did);

        let verified = match fetch_verified_did_log_with_egress(
            &validated_did,
            self.allow_insecure_local_relay,
            &self.egress,
            SENDER_DID_FETCH_TIMEOUT,
        )
        .await
        {
            Ok(fetched) => fetched.log,
            Err(DidLogFetchError::Unavailable(_)) => {
                self.insert_sender_key_cache(sender_did, SenderKeyCacheEntry::Negative);
                return SenderKeyResolution::TransientUnavailable;
            }
            Err(DidLogFetchError::WitnessUnavailable(_)) => {
                // P1 #4, P2 #6 & P2-2: Required witness hit a transient outage (HTTP 5xx /
                // timeout / stalled body). Memoize for the rest of THIS poll pass so
                // additional queued envelopes from the same sender do not burn fetch budget,
                // while prohibiting key fallback and avoiding cross-poll negative caching so
                // recovery delivers immediately on the next poll.
                fetch_state
                    .witness_unavailable_dids
                    .insert(sender_did.to_string());
                return SenderKeyResolution::TransientWitnessUnavailable;
            }
            Err(DidLogFetchError::Blocked(_)) => {
                return SenderKeyResolution::UntrustedOrInvalid(
                    "sealed_pq_v1 sender did:webvh blocked by SSRF policy",
                );
            }
            Err(DidLogFetchError::WitnessFetchFailed(_)) => {
                return SenderKeyResolution::UntrustedOrInvalid(
                    "sealed_pq_v1 sender required did-witness.json fetch failed",
                );
            }
            Err(DidLogFetchError::Invalid(_)) => {
                return SenderKeyResolution::UntrustedOrInvalid(
                    "sealed_pq_v1 sender did.jsonl verification failed",
                );
            }
        };
        // Reject portable logs that moved away from `sender_did` without mutating state.
        let current_doc_id = verified
            .latest_document()
            .get("id")
            .and_then(|v| v.as_str());
        if current_doc_id != Some(sender_did) {
            return SenderKeyResolution::UntrustedOrInvalid(
                "sealed_pq_v1 sender did:webvh moved to another DID",
            );
        }

        let version_ids = verified.version_ids();
        let is_signing_withdrawn = verified.current_mldsa65_keys().is_empty();
        let is_registered_peer = self.peers_by_did.lock().contains_key(sender_did);
        let tip_record = self.webvh_tips.get_record(sender_did);
        let has_protected_tip = tip_record.as_ref().is_some_and(|t| t.is_protected());
        let has_existing_tip = tip_record.is_some();
        // P1 #1 & P1 #2 (Rounds 4-6): For an existing registered peer, a quarantined /
        // previously-verified peer, OR any already-authenticated sender tip observing
        // deactivation or final ML-DSA-65 signing-key withdrawal, commit the update via the
        // shared retirement/protection path BEFORE rejecting the message. Truly unknown
        // first-contact senders stay read-only until envelope signature verification succeeds
        // in step 5b.
        if is_registered_peer
            || has_protected_tip
            || ((verified.is_deactivated() || is_signing_withdrawn) && has_existing_tip)
        {
            match self.apply_verified_did_log_with_mode(
                sender_did,
                &verified,
                DidLogApplyMode::LiveObservation {
                    persist_unpinned_tip: true,
                },
            ) {
                Ok(()) => {}
                Err(WebvhApplyError::PinViolation(_)) => {
                    return SenderKeyResolution::UntrustedOrInvalid(
                        "sealed_pq_v1 sender did:webvh rollback or forked history rejected",
                    );
                }
                Err(WebvhApplyError::PersistenceFailed(_)) => {
                    return SenderKeyResolution::TransientUnavailable;
                }
            }
        } else if self
            .webvh_tips
            .check_only(sender_did, &version_ids)
            .is_err()
        {
            return SenderKeyResolution::UntrustedOrInvalid(
                "sealed_pq_v1 sender did:webvh rollback or forked history rejected",
            );
        }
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

        self.insert_sender_key_cache(
            sender_did,
            SenderKeyCacheEntry::Verified {
                keys: keys.clone(),
                version_ids: version_ids.clone(),
            },
        );
        SenderKeyResolution::Keys {
            keys,
            pending_tip_version_ids: Some(version_ids),
        }
    }

    /// Enforce monotonic `(last_webvh_seq, last_webvh_version_id)` pinning against both
    /// `webvh_tips.cbor` and `peers.cbor`, atomically replacing log-derived keys (clearing
    /// withdrawals), removing transport registration on deactivation or final X25519 withdrawal,
    /// invalidating stale sessions and `sender_key_cache` entries, and propagating any durable
    /// persistence failure without leaving usable stale keys behind.
    fn apply_verified_did_log(
        &self,
        did: &str,
        verified: &VerifiedDidLog,
        persist_unpinned_tip: bool,
    ) -> Result<(), WebvhApplyError> {
        self.apply_verified_did_log_with_mode(
            did,
            verified,
            DidLogApplyMode::LiveObservation {
                persist_unpinned_tip,
            },
        )
    }

    fn apply_verified_did_log_with_mode(
        &self,
        did: &str,
        verified: &VerifiedDidLog,
        mode: DidLogApplyMode,
    ) -> Result<(), WebvhApplyError> {
        let version_ids = verified.version_ids();
        let is_deactivated = verified.is_deactivated();
        let active_x25519 = verified.current_x25519_keys();
        let active_mldsa65 = verified.current_mldsa65_keys();
        let is_transport_disabling = is_deactivated || active_x25519.is_empty();
        let is_signing_withdrawn = !is_deactivated && active_mldsa65.is_empty();
        let is_any_withdrawal = is_transport_disabling || is_signing_withdrawn;
        let _persist_guard = self.peers_persist_lock.lock();
        // P2 #5: Check persistence quarantine INSIDE the shared commit lock before touching disk.
        if self.persistence_quarantined.load(Ordering::SeqCst) {
            return Err(WebvhApplyError::PersistenceFailed(
                "daemon persistence state is quarantined after post-rename sync failure"
                    .to_string(),
            ));
        }
        let mut book = self.peers_by_did.lock();

        let is_registered = book.contains_key(did);
        let tip_record = self.webvh_tips.get_record(did);
        let has_protected_tip = tip_record.as_ref().is_some_and(|t| t.is_protected());
        let has_any_tip = tip_record.is_some();
        // P1 #2 (Round 4): Treat any peer with a protected/previously-verified tip (including
        // quarantined or previously retired peers absent from `peers_by_did`) as a known peer
        // inside the shared commit lock so later withdrawal/deactivation evidence advances disk!
        let is_known_peer = is_registered || has_protected_tip;
        let protected_dids: HashSet<String> = book.keys().cloned().collect();

        enum StagedPeerAction {
            NoPeerChange,
            /// Deactivated or all X25519 keys withdrawn: remove peer from `peers.cbor` & RAM!
            DisableAndRemove,
            Update {
                updated: Box<PeerBookEntry>,
                retire_session: bool,
                reregister_x25519: bool,
                is_manual_signing_removal: bool,
            },
        }

        // 1. Validate against `peers_by_did` pin and plan peer-book action BEFORE touching disk.
        let peer_action = if let Some(entry) = book.get(did) {
            if entry.key_source == PeerKeySource::VerifiedWebvhLog {
                let next_pin = resolve_next_webvh_pin(
                    did,
                    Some((entry.last_webvh_seq, entry.last_webvh_version_id.as_deref())),
                    Some(&version_ids),
                )
                .map_err(WebvhApplyError::PinViolation)?;

                if is_transport_disabling {
                    // P1 #3: Deactivation or final X25519 withdrawal MUST remove the peer's
                    // transport registration so stale X25519 keys can never be reconnected.
                    StagedPeerAction::DisableAndRemove
                } else {
                    let active_mlkem768 = verified.current_mlkem768_keys();

                    let mut updated = PeerBookEntry {
                        peer_id: entry.peer_id,
                        did: entry.did.clone(),
                        x25519_pub: entry.x25519_pub,
                        mlkem768_pub: entry
                            .mlkem768_pub
                            .filter(|k| active_mlkem768.contains(k))
                            .or_else(|| active_mlkem768.into_iter().next()),
                        mldsa65_pub: entry
                            .mldsa65_pub
                            .as_ref()
                            .filter(|k| active_mldsa65.contains(k))
                            .cloned()
                            .or_else(|| active_mldsa65.first().cloned()),
                        addr: entry.addr,
                        wire_version: entry.wire_version,
                        key_source: PeerKeySource::VerifiedWebvhLog,
                        last_webvh_seq: next_pin.0,
                        last_webvh_version_id: next_pin.1,
                        awaiting_confirm: entry.awaiting_confirm,
                        last_handshake_init_at: entry.last_handshake_init_at,
                        repeatable_init: entry.repeatable_init.clone(),
                        answered_init: entry.answered_init.clone(),
                        answered_init_repeats_left: entry.answered_init_repeats_left,
                        post_invite_repeat_budget: entry.post_invite_repeat_budget,
                    };

                    let mut retire_session = false;
                    let mut reregister_x25519 = false;
                    if !active_x25519.contains(&entry.x25519_pub.to_bytes()) {
                        retire_session = true;
                        let new_x = active_x25519[0];
                        updated.x25519_pub = x25519_dalek::PublicKey::from(new_x);
                        updated.awaiting_confirm = false;
                        updated.last_handshake_init_at = None;
                        updated.repeatable_init = None;
                        reregister_x25519 = true;
                    }

                    let changed = updated.last_webvh_seq != entry.last_webvh_seq
                        || updated.last_webvh_version_id != entry.last_webvh_version_id
                        || updated.x25519_pub != entry.x25519_pub
                        || updated.mlkem768_pub != entry.mlkem768_pub
                        || updated.mldsa65_pub != entry.mldsa65_pub;
                    if changed {
                        StagedPeerAction::Update {
                            updated: Box::new(updated),
                            retire_session,
                            reregister_x25519,
                            is_manual_signing_removal: false,
                        }
                    } else {
                        StagedPeerAction::NoPeerChange
                    }
                }
            } else {
                // P2 #7, P2 #4 & Round 6 P1 #2: Preserve explicit `Manual` provenance for unrelated
                // delegation observations (never silently promote a manual peer or attach
                // `last_webvh_seq`). Always retire on DID deactivation, retire on final X25519
                // withdrawal under `ExplicitTransportUpdate`, and clear a stale stored ML-DSA-65
                // signer with a durable `pending_signing_key_removal` marker on explicit final
                // signing withdrawal!
                if is_deactivated
                    || (active_x25519.is_empty()
                        && mode == DidLogApplyMode::ExplicitTransportUpdate)
                {
                    StagedPeerAction::DisableAndRemove
                } else if mode == DidLogApplyMode::ExplicitTransportUpdate
                    && entry.mldsa65_pub.is_some()
                    && is_signing_withdrawn
                {
                    let mut updated = entry.clone();
                    updated.mldsa65_pub = None;
                    StagedPeerAction::Update {
                        updated: Box::new(updated),
                        retire_session: false,
                        reregister_x25519: false,
                        is_manual_signing_removal: true,
                    }
                } else {
                    StagedPeerAction::NoPeerChange
                }
            }
        } else {
            StagedPeerAction::NoPeerChange
        };

        // 2. Check and durably persist `webvh_tips.cbor` FIRST (recording `deactivated`,
        //    `transport_revoked`, `pending_signing_key_removal`, and `protected` independently of
        //    `peers_by_did`).
        //    Round 6 P1 #1: Any existing authenticated tip (`has_any_tip`) observing deactivation,
        //    final X25519 withdrawal, OR final ML-DSA-65 signing-key withdrawal advances & protects
        //    its tip under the commit lock, while truly unknown DIDs (`!has_any_tip`) stay read-only.
        let should_persist_tip = match mode {
            DidLogApplyMode::LiveObservation {
                persist_unpinned_tip,
            } => is_known_peer || persist_unpinned_tip || (is_any_withdrawal && has_any_tip),
            DidLogApplyMode::ExplicitTransportUpdate => {
                is_known_peer || (is_any_withdrawal && has_any_tip)
            }
        };
        if should_persist_tip {
            let tip_opts = match &peer_action {
                StagedPeerAction::DisableAndRemove => TipUpdateOptions {
                    deactivated: is_deactivated,
                    protected: true,
                    transport_revoked: !is_deactivated && active_x25519.is_empty(),
                    ..Default::default()
                },
                StagedPeerAction::Update {
                    updated,
                    is_manual_signing_removal,
                    ..
                } => {
                    if *is_manual_signing_removal {
                        TipUpdateOptions {
                            protected: true,
                            pending_signing_key_removal: true,
                            ..Default::default()
                        }
                    } else {
                        TipUpdateOptions {
                            protected: is_signing_withdrawn,
                            peer_verified: updated.key_source == PeerKeySource::VerifiedWebvhLog,
                            clear_transport_revoked: !is_transport_disabling,
                            ..Default::default()
                        }
                    }
                }
                StagedPeerAction::NoPeerChange => TipUpdateOptions {
                    deactivated: is_deactivated,
                    protected: is_deactivated
                        || (is_any_withdrawal && (has_protected_tip || has_any_tip)),
                    transport_revoked: !is_deactivated
                        && active_x25519.is_empty()
                        && (has_protected_tip
                            || (has_any_tip && mode == DidLogApplyMode::ExplicitTransportUpdate)),
                    ..Default::default()
                },
            };
            self.webvh_tips
                .check_and_persist(
                    self.state_dir(),
                    did,
                    &version_ids,
                    tip_opts,
                    &protected_dids,
                )
                .map_err(|e| match e {
                    WebvhTipError::PinViolation(m) => WebvhApplyError::PinViolation(m),
                    WebvhTipError::PersistenceFailed(m) => WebvhApplyError::PersistenceFailed(m),
                    WebvhTipError::PostRenameSyncFailed(m) => {
                        self.persistence_quarantined.store(true, Ordering::SeqCst);
                        self.quarantine_peer_in_ram_locked(&mut book, did);
                        WebvhApplyError::PersistenceFailed(m)
                    }
                })?;
        } else {
            self.webvh_tips
                .check_only(did, &version_ids)
                .map_err(WebvhApplyError::PinViolation)?;
        }

        // 3. Stage & durably persist `peers.cbor` BEFORE committing in-memory peer updates.
        match peer_action {
            StagedPeerAction::NoPeerChange => {
                self.sender_key_cache.lock().remove(did);
            }
            StagedPeerAction::DisableAndRemove => {
                let staged_peers: Vec<PersistedPeerBookEntry> = book
                    .values()
                    .filter(|e| e.did != did)
                    .map(Self::peer_entry_to_persisted)
                    .collect();
                let write_res = self.write_persisted_peers_locked(staged_peers);
                // Always evict/retire the disabled peer from RAM regardless of disk result so
                // deactivated or X25519-less peers can NEVER remain usable in memory.
                self.quarantine_peer_in_ram_locked(&mut book, did);
                match write_res {
                    Ok(()) => {}
                    Err(AtomicWriteError::BeforeRename(e)) => {
                        return Err(WebvhApplyError::PersistenceFailed(e.to_string()));
                    }
                    Err(AtomicWriteError::AfterRenameSync(e)) => {
                        self.persistence_quarantined.store(true, Ordering::SeqCst);
                        return Err(WebvhApplyError::PersistenceFailed(e.to_string()));
                    }
                }
            }
            StagedPeerAction::Update {
                updated,
                retire_session,
                reregister_x25519,
                is_manual_signing_removal,
            } => {
                let mut staged_peers: Vec<PersistedPeerBookEntry> = book
                    .values()
                    .filter(|e| e.did != did)
                    .map(Self::peer_entry_to_persisted)
                    .collect();
                staged_peers.push(Self::peer_entry_to_persisted(&updated));
                match self.write_persisted_peers_locked(staged_peers) {
                    Ok(()) => {
                        let peer_id = updated.peer_id;
                        let new_x25519 = updated.x25519_pub;
                        let peer_addr = updated.addr;
                        book.insert(did.to_string(), *updated);
                        if retire_session {
                            // The peer may have sent messages under this session before it
                            // rotated, or since. Decrypt those, and send no more under it.
                            self.v2_peer_dir.remove_peer(peer_id);
                            self.session_manager
                                .drain_peer(peer_id, SESSION_DRAIN_WINDOW);
                            if reregister_x25519 {
                                self.register_v2_responder(peer_id, new_x25519, did, peer_addr);
                            }
                        }
                        self.sender_key_cache.lock().remove(did);
                        // Round 6 P1 #2: Only clear `pending_signing_key_removal` AFTER
                        // `peers.cbor` (carrying `mldsa65_pub = None`) has durably committed!
                        if is_manual_signing_removal {
                            match self.webvh_tips.check_and_persist(
                                self.state_dir(),
                                did,
                                &version_ids,
                                TipUpdateOptions {
                                    protected: true,
                                    clear_pending_signing_key_removal: true,
                                    ..Default::default()
                                },
                                &protected_dids,
                            ) {
                                Ok(_) => {}
                                Err(WebvhTipError::PostRenameSyncFailed(m)) => {
                                    self.persistence_quarantined.store(true, Ordering::SeqCst);
                                    return Err(WebvhApplyError::PersistenceFailed(m));
                                }
                                Err(e) => {
                                    // `peers.cbor` already durably cleared `mldsa65_pub = None`;
                                    // startup reconciliation clears any leftover marker cleanly.
                                    tracing::warn!(
                                        peer = %sanitize_audit_token(did, 160),
                                        error = %sanitize_audit_token(&e.to_string(), 200),
                                        "failed to clear pending_signing_key_removal after peers.cbor commit"
                                    );
                                }
                            }
                        }
                    }
                    Err(AtomicWriteError::BeforeRename(e)) => {
                        // `webvh_tips.cbor` already advanced while `peers.cbor` failed: quarantine
                        // the peer in RAM so stale keys cannot coexist with the newer tip.
                        self.quarantine_peer_in_ram_locked(&mut book, did);
                        return Err(WebvhApplyError::PersistenceFailed(e.to_string()));
                    }
                    Err(AtomicWriteError::AfterRenameSync(e)) => {
                        self.persistence_quarantined.store(true, Ordering::SeqCst);
                        self.quarantine_peer_in_ram_locked(&mut book, did);
                        return Err(WebvhApplyError::PersistenceFailed(e.to_string()));
                    }
                }
            }
        }

        Ok(())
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

    /// Fetch and cryptographically verify a `did:webvh` `did.jsonl` log (plus lazy sibling
    /// `did-witness.json` when witnesses are active) over SSRF-safe HTTPS (or explicit loopback
    /// HTTP when `allow_insecure_local_relay == true`).
    ///
    /// Returns `Ok(VerifiedDidLog)` for BOTH active and deactivated logs so callers using
    /// `WebvhKeyResolverV1` always observe deactivated DIDs fail-closed with zero stale cache.
    async fn fetch_verified_did_log(&self, did: &str) -> Result<VerifiedDidLog, DidFetchFailure> {
        let _ = validate_sender_webvh_url(did, self.allow_insecure_local_relay)
            .map_err(DidFetchFailure::Integrity)?;
        let validated_did = ValidatedPeerDid::parse(did)
            .map_err(|_| DidFetchFailure::Integrity("did:webvh identifier is invalid"))?;
        let verified = fetch_verified_did_log_with_egress(
            &validated_did,
            self.allow_insecure_local_relay,
            &self.egress,
            DID_LOG_FETCH_TIMEOUT,
        )
        .await
        .map(|fetched| fetched.log)
        .map_err(|e| match e {
            DidLogFetchError::Blocked(_) => {
                DidFetchFailure::Integrity("did:webvh blocked by SSRF policy")
            }
            DidLogFetchError::Unavailable(_) => DidFetchFailure::Transient,
            DidLogFetchError::WitnessFetchFailed(_) | DidLogFetchError::WitnessUnavailable(_) => {
                DidFetchFailure::Integrity("did:webvh required did-witness.json fetch failed")
            }
            DidLogFetchError::Invalid(_) => {
                DidFetchFailure::Integrity("did.jsonl verification failed")
            }
        })?;
        self.apply_verified_did_log(did, &verified, true)
            .map_err(|e| match e {
                WebvhApplyError::PinViolation(_) => {
                    DidFetchFailure::Integrity("did:webvh rollback or forked history rejected")
                }
                WebvhApplyError::PersistenceFailed(_) => {
                    DidFetchFailure::Integrity("failed to persist verified did:webvh tip")
                }
            })?;
        Ok(verified)
    }

    /// Resolve verified `did:webvh` logs for `needed_dids` (pre-filtered `<= 4` path issuers)
    /// by combining operator-provisioned `<state_dir>/did_logs/*.jsonl`, fresh live SSRF-safe
    /// fetches, and (only when `policy.allow_inline_did_logs == true`) inline fallback (P1-1).
    ///
    /// Security invariants:
    /// - Caller-supplied inline `did_logs` NEVER suppress live `fetch_verified_did_log`.
    /// - Live pin/rollback/fork/witness/integrity errors ALWAYS fail closed and NEVER degrade
    ///   to an older inline snapshot.
    /// - Deactivated logs ALWAYS win across all sources and are never overridden by cached keys.
    /// - Every accepted log (including local and inline fallback) is verified against persisted
    ///   monotonic tips.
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
            match self.fetch_verified_did_log(did).await {
                Ok(log) => live_logs.push(log),
                Err(DidFetchFailure::Integrity(reason)) => {
                    return Err((
                        "WEBVH_INTEGRITY_ERROR".to_string(),
                        format!(
                            "live did:webvh integrity/pin check failed for '{}': {reason}",
                            sanitize_audit_token(did, 160)
                        ),
                    ));
                }
                Err(DidFetchFailure::Transient) => {
                    // Genuine network/5xx unavailability may fall back to operator-enabled inline
                    // logs below, which are themselves checked against persisted monotonic pins.
                }
            }
        }

        let merged = merge_verified_did_logs_with_live(
            local_logs,
            live_logs,
            inline_raw,
            self.policy.allow_inline_did_logs,
            wall_now,
        )?;

        // P2-1 / P2-A: Scope returned logs and `WEBVH_PIN_VIOLATION` failures strictly to
        // `needed_dids`, while still applying unrelated verified logs best-effort so valid
        // rotations, key withdrawals, and deactivation tombstones in `<state_dir>/did_logs/`
        // still retire registered peers. Persistence failures always fail closed.
        let needed_set: HashSet<&str> = needed_dids.iter().map(String::as_str).collect();
        let mut scoped_logs = Vec::with_capacity(needed_set.len());
        for log in merged {
            if needed_set.contains(log.did()) {
                self.apply_verified_did_log(log.did(), &log, true)
                    .map_err(|e| match e {
                        WebvhApplyError::PinViolation(msg) => {
                            ("WEBVH_PIN_VIOLATION".to_string(), msg)
                        }
                        WebvhApplyError::PersistenceFailed(msg) => {
                            ("PERSISTENCE_FAILED".to_string(), msg)
                        }
                    })?;
                scoped_logs.push(log);
            } else {
                match self.apply_verified_did_log(log.did(), &log, true) {
                    Ok(()) => {}
                    Err(WebvhApplyError::PinViolation(msg)) => {
                        tracing::warn!(
                            did = %sanitize_audit_token(log.did(), 160),
                            error = %sanitize_audit_token(&msg, 200),
                            "ignoring stale unrelated did_log outside needed_dids"
                        );
                    }
                    Err(WebvhApplyError::PersistenceFailed(msg)) => {
                        return Err(("PERSISTENCE_FAILED".to_string(), msg));
                    }
                }
            }
        }

        Ok(scoped_logs)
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
        in_reply_to: Option<MessageId>,
        request_receipt: bool,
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

        let outbound = Outbound::Message {
            payload: &wrapped,
            in_reply_to,
            request_receipt,
        };
        self.op_send(creds, peer_did, outbound, sealed).await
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
pub(crate) fn bind_unix_socket_safely(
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

/// Device and inode of the socket at `path`.
pub(crate) fn socket_inode(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = fs::symlink_metadata(path).ok()?;
    meta.file_type()
        .is_socket()
        .then(|| (meta.dev(), meta.ino()))
}

/// Tasks that serve open client connections. Dropping this leaves them running.
#[derive(Default)]
struct Connections(Mutex<Vec<tokio::task::JoinHandle<()>>>);

impl Connections {
    fn track(&self, task: tokio::task::JoinHandle<()>) {
        let mut tasks = self.0.lock();
        tasks.retain(|task| !task.is_finished());
        tasks.push(task);
    }
}

/// Handle to a running [`AgentDaemon`] background server; cleans up on shutdown.
pub struct DaemonHandle {
    pub daemon: Arc<AgentDaemon>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    wake_task: Option<tokio::task::JoinHandle<()>>,
    connections: Arc<Connections>,
    /// Sockets this handle bound, with the inode each had then.
    sockets: Vec<(PathBuf, (u64, u64))>,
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

    /// Stop all background server tasks and client connection handlers, remove sockets
    /// bound by this handle, and release `<state_dir>/lock` once the final
    /// `Arc<AgentDaemon>` is dropped.
    pub async fn shutdown(self) {
        self.shutdown_and_release(Duration::from_millis(250)).await;
    }

    async fn stop_tasks(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.daemon
            .background_relay_poller_running
            .store(false, Ordering::Release);
        // Let the wake dispatcher kill and reap any in-flight child process cleanly before
        // aborting, so no child process survives or keeps resources busy past shutdown.
        if let Some(mut wake_task) = self.wake_task.take() {
            if !wake_task.is_finished()
                && tokio::time::timeout(Duration::from_millis(500), &mut wake_task)
                    .await
                    .is_err()
            {
                wake_task.abort();
                let _ = wake_task.await;
            }
        }
        for task in std::mem::take(&mut self.tasks) {
            // `task_ended` may have taken the result, and a second await would panic.
            if !task.is_finished() {
                task.abort();
                let _ = task.await;
            }
        }
    }

    /// Stop background tasks, remove only the sockets this handle bound, and wait up to
    /// `grace` for open client connections to finish before aborting them so no lingering
    /// handler task can keep `<state_dir>/lock` held after shutdown returns.
    pub(crate) async fn shutdown_and_release(mut self, grace: Duration) {
        self.stop_tasks().await;
        for (path, inode) in &self.sockets {
            if socket_inode(path) == Some(*inode) {
                let _ = fs::remove_file(path);
            }
        }
        let deadline = tokio::time::Instant::now() + grace;
        let connections = std::mem::take(&mut *self.connections.0.lock());
        for mut task in connections {
            if tokio::time::timeout_at(deadline, &mut task).await.is_err() {
                task.abort();
                let _ = task.await;
            }
        }
    }

    /// Resolves when a background task ends, which happens before shutdown only if it panicked.
    pub(crate) async fn task_ended(&mut self) {
        let tasks_fut = futures_util::future::select_all(self.tasks.iter_mut());
        if let Some(wake_task) = self.wake_task.as_mut() {
            tokio::select! {
                _ = tasks_fut => {}
                _ = wake_task => {}
            }
        } else {
            let _ = tasks_fut.await;
        }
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

/// Verified `did:webvh` log outputs bound atomically to active keys by the custody daemon.
pub(super) struct BoundWebvhLog {
    pub x25519_pub: x25519_dalek::PublicKey,
    pub mlkem768_pub: Option<[u8; ML_KEM_768_EK_LEN]>,
    pub mldsa65_pub: Option<MlDsa65PublicKey>,
    pub version_ids: Vec<String>,
}

/// Cryptographically verify a client-supplied [`WebvhLogBundle`] inside the custody daemon,
/// enforce active/current status, verify that all caller-supplied keys are active in the log,
/// and return the authoritative complete key set and `versionId` history.
impl AgentDaemon {
    /// Handle [`AgentOp::ObserveWebvhLog`]: verify a client-fetched `did:webvh` bundle
    /// (including DID, witness, policy, and prefix continuity) and durably commit any verified
    /// disabling update (deactivation or final X25519 withdrawal) for known or quarantined peers
    /// without requiring an inactive transport key (P1 #1). Truly unknown first-contact DIDs are
    /// read-only (zero mutation).
    async fn op_observe_webvh_log(
        &self,
        creds: PeerCredentials,
        peer_did: String,
        bundle: WebvhLogBundle,
    ) -> AgentResponse {
        if let PolicyDecision::Denied(reason) | PolicyDecision::PendingApproval { reason, .. } =
            self.evaluate_peer(&peer_did)
        {
            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                "observe_webvh_log",
                "denied_policy",
                Some(&reason),
            );
            return AgentResponse::Error {
                code: "policy_denied".to_string(),
                message: reason,
            };
        }
        if self.persistence_quarantined.load(Ordering::SeqCst) {
            return AgentResponse::Error {
                code: "persistence_failed".to_string(),
                message: "daemon persistence state is quarantined after a post-rename sync failure; restart daemon to reconcile".to_string(),
            };
        }

        let verified = match verify_rpc_webvh_log(&peer_did, &bundle).await {
            Ok(v) => v,
            Err((code, message)) => {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "observe_webvh_log",
                    "denied_webvh_log",
                    Some(&message),
                );
                return AgentResponse::Error { code, message };
            }
        };

        let is_disabling = verified.is_deactivated()
            || verified.current_x25519_keys().is_empty()
            || verified.current_mldsa65_keys().is_empty();
        if let Err(e) = self.apply_verified_did_log_with_mode(
            &peer_did,
            &verified,
            DidLogApplyMode::ExplicitTransportUpdate,
        ) {
            let (code, message) = match e {
                WebvhApplyError::PinViolation(reason) => {
                    ("webvh_pin_violation".to_string(), reason)
                }
                WebvhApplyError::PersistenceFailed(reason) => (
                    "persistence_failed".to_string(),
                    format!("failed to persist observed webvh log: {reason}"),
                ),
            };
            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                "observe_webvh_log",
                "denied_webvh_pin",
                Some(&message),
            );
            return AgentResponse::Error { code, message };
        }

        let retired = is_disabling
            && self
                .webvh_tips
                .get_record(&peer_did)
                .is_some_and(|t| t.is_protected());
        let _ = self.audit.record(
            creds.pid,
            creds.uid,
            "observe_webvh_log",
            "allowed",
            Some(&format!("peer={peer_did} retired={retired}")),
        );
        AgentResponse::WebvhLogObserved { peer_did, retired }
    }

    /// Independently verify an RPC-supplied `WebvhLogBundle`, commit any verified disabling
    /// update (deactivation or final X25519 withdrawal) for an existing or quarantined peer
    /// through the shared retirement path BEFORE returning an error (P1 #1 & P1 #2), and bind
    /// active transport/PQ keys atomically to the verified log.
    pub(super) async fn verify_and_bind_rpc_webvh(
        &self,
        peer_did: &str,
        bundle: &WebvhLogBundle,
        supplied_x25519: x25519_dalek::PublicKey,
        supplied_mlkem768: Option<[u8; ML_KEM_768_EK_LEN]>,
        supplied_mldsa65: Option<&MlDsa65PublicKey>,
    ) -> Result<BoundWebvhLog, (String, String)> {
        let verified = verify_rpc_webvh_log(peer_did, bundle).await?;
        let is_deactivated = verified.is_deactivated();
        let active_x25519 = verified.current_x25519_keys();

        if is_deactivated || active_x25519.is_empty() {
            // Check & commit inside the shared commit lock for any live, quarantined, or
            // protected-tip peer (read-only no-op for truly unknown first-contact DIDs;
            // forks/rollbacks fail closed with zero mutation).
            self.apply_verified_did_log_with_mode(
                peer_did,
                &verified,
                DidLogApplyMode::ExplicitTransportUpdate,
            )
            .map_err(|e| match e {
                WebvhApplyError::PinViolation(reason) => {
                    ("webvh_pin_violation".to_string(), reason)
                }
                WebvhApplyError::PersistenceFailed(reason) => (
                    "persistence_failed".to_string(),
                    format!("failed to persist peer revocation: {reason}"),
                ),
            })?;
            if is_deactivated {
                return Err((
                    "invalid_webvh_log".to_string(),
                    format!("DID '{peer_did}' is deactivated"),
                ));
            }
            return Err((
                "webvh_key_mismatch".to_string(),
                format!("verified did:webvh log for '{peer_did}' has no active X25519 keys"),
            ));
        }

        match bind_verified_webvh_keys(
            peer_did,
            &verified,
            supplied_x25519,
            supplied_mlkem768,
            supplied_mldsa65,
        ) {
            Ok(bound) => Ok(bound),
            Err(bind_err) => {
                // Round 6 P1 #3: When a direct `Connect` or `EnsurePeer` submits a verified
                // continuing log withdrawing ALL ML-DSA-65 signing keys alongside a stale optional
                // `peer_mldsa65_pub_b64`, apply the verified signing-key withdrawal to known peers
                // (`in_peer_book || existing_tip`) BEFORE returning `webvh_key_mismatch`!
                if verified.current_mldsa65_keys().is_empty() {
                    self.apply_verified_did_log_with_mode(
                        peer_did,
                        &verified,
                        DidLogApplyMode::ExplicitTransportUpdate,
                    )
                    .map_err(|e| match e {
                        WebvhApplyError::PinViolation(reason) => {
                            ("webvh_pin_violation".to_string(), reason)
                        }
                        WebvhApplyError::PersistenceFailed(reason) => (
                            "persistence_failed".to_string(),
                            format!("failed to persist signing-key withdrawal: {reason}"),
                        ),
                    })?;
                }
                Err(bind_err)
            }
        }
    }
}

async fn verify_rpc_webvh_log(
    peer_did: &str,
    bundle: &WebvhLogBundle,
) -> Result<VerifiedDidLog, (String, String)> {
    if !peer_did.starts_with("did:webvh:") {
        return Err((
            "invalid_webvh_log".to_string(),
            format!("peer_webvh_log is only valid for did:webvh peers, got '{peer_did}'"),
        ));
    }
    if bundle.did_jsonl.len() > MAX_RPC_WEBVH_LOG_BYTES {
        return Err((
            "invalid_webvh_log".to_string(),
            format!("peer_webvh_log did.jsonl exceeds {MAX_RPC_WEBVH_LOG_BYTES} bytes"),
        ));
    }
    if bundle
        .witness_json
        .as_ref()
        .is_some_and(|w| w.len() > MAX_RPC_WEBVH_LOG_BYTES)
    {
        return Err((
            "invalid_webvh_log".to_string(),
            format!("peer_webvh_log did-witness.json exceeds {MAX_RPC_WEBVH_LOG_BYTES} bytes"),
        ));
    }
    if bundle
        .did_jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count()
        > MAX_RPC_WEBVH_LOG_ENTRIES
    {
        return Err((
            "invalid_webvh_log".to_string(),
            format!("peer_webvh_log exceeds {MAX_RPC_WEBVH_LOG_ENTRIES} entries"),
        ));
    }

    let did_owned = peer_did.to_string();
    let jsonl = bundle.did_jsonl.clone();
    let witness = bundle.witness_json.clone();
    let now_ts = Utc::now().timestamp();
    let verified = tokio::task::spawn_blocking(move || {
        verify_did_log(&did_owned, &jsonl, witness.as_deref(), now_ts)
    })
    .await
    .map_err(|e| {
        (
            "invalid_webvh_log".to_string(),
            format!("did:webvh verification aborted: {e}"),
        )
    })?
    .map_err(|e| {
        (
            "invalid_webvh_log".to_string(),
            format!("did:webvh log verification failed: {e}"),
        )
    })?;

    let current_id = verified
        .latest_document()
        .get("id")
        .and_then(|v| v.as_str());
    if current_id != Some(peer_did) {
        return Err((
            "invalid_webvh_log".to_string(),
            format!(
                "DID '{peer_did}' has moved to '{}'",
                current_id.unwrap_or("")
            ),
        ));
    }

    Ok(verified)
}

fn bind_verified_webvh_keys(
    peer_did: &str,
    verified: &VerifiedDidLog,
    supplied_x25519: x25519_dalek::PublicKey,
    supplied_mlkem768: Option<[u8; ML_KEM_768_EK_LEN]>,
    supplied_mldsa65: Option<&MlDsa65PublicKey>,
) -> Result<BoundWebvhLog, (String, String)> {
    let active_x25519 = verified.current_x25519_keys();
    let active_mlkem768 = verified.current_mlkem768_keys();
    let active_mldsa65 = verified.current_mldsa65_keys();

    if !active_x25519.contains(&supplied_x25519.to_bytes()) {
        return Err((
            "webvh_key_mismatch".to_string(),
            format!("supplied X25519 key is not active in verified did:webvh log for '{peer_did}'"),
        ));
    }
    let effective_mlkem768 = match supplied_mlkem768 {
        Some(k) => {
            if !active_mlkem768.contains(&k) {
                return Err((
                    "webvh_key_mismatch".to_string(),
                    format!("supplied ML-KEM-768 key is not active in verified did:webvh log for '{peer_did}'"),
                ));
            }
            Some(k)
        }
        None => active_mlkem768.into_iter().next(),
    };
    let effective_mldsa65 = match supplied_mldsa65 {
        Some(k) => {
            if !active_mldsa65.contains(k) {
                return Err((
                    "webvh_key_mismatch".to_string(),
                    format!("supplied ML-DSA-65 key is not active in verified did:webvh log for '{peer_did}'"),
                ));
            }
            Some(k.clone())
        }
        None => active_mldsa65.into_iter().next(),
    };

    Ok(BoundWebvhLog {
        x25519_pub: supplied_x25519,
        mlkem768_pub: effective_mlkem768,
        mldsa65_pub: effective_mldsa65,
        version_ids: verified.version_ids(),
    })
}

fn load_persisted_peers(
    state_dir: &Path,
    sm: &SessionManager,
) -> Result<Vec<PersistedPeerBookEntry>, CustodyError> {
    let path = state_dir.join("peers.cbor");
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(CustodyError::Io(format!(
                "failed to read {}: {e}",
                path.display()
            )));
        }
    };
    let mut cursor = std::io::Cursor::new(bytes.as_slice());
    let persisted: PersistedPeerState = ciborium::from_reader(&mut cursor).map_err(|e| {
        CustodyError::Codec(format!("corrupt peers.cbor at {}: {e}", path.display()))
    })?;
    if cursor.position() as usize != bytes.len() {
        return Err(CustodyError::Codec(format!(
            "corrupt peers.cbor at {}: {} trailing byte(s) after CBOR payload",
            path.display(),
            bytes.len().saturating_sub(cursor.position() as usize)
        )));
    }
    if persisted.version != 1 {
        return Err(CustodyError::Codec(format!(
            "unsupported peers.cbor schema version {} at {} (expected 1)",
            persisted.version,
            path.display()
        )));
    }
    // Validate peer uniqueness, key material, provenance, and pin invariants fail-closed.
    let mut seen_dids = HashSet::with_capacity(persisted.peers.len());
    for entry in &persisted.peers {
        if !seen_dids.insert(entry.did.as_str()) {
            return Err(CustodyError::Codec(format!(
                "corrupt peers.cbor: duplicate peer DID '{}'",
                entry.did
            )));
        }
        let x_bytes = BASE64_STANDARD
            .decode(entry.x25519_pub_b64.trim())
            .map_err(|e| {
                CustodyError::Codec(format!(
                    "corrupt peers.cbor: invalid base64 x25519 for '{}': {e}",
                    entry.did
                ))
            })?;
        if x_bytes.len() != 32 {
            return Err(CustodyError::Codec(format!(
                "corrupt peers.cbor: invalid x25519 key length {} for '{}'",
                x_bytes.len(),
                entry.did
            )));
        }
        if let Some(ref b64) = entry.mlkem768_pub_b64 {
            let raw = BASE64_STANDARD.decode(b64.trim()).map_err(|e| {
                CustodyError::Codec(format!(
                    "corrupt peers.cbor: invalid base64 mlkem768 for '{}': {e}",
                    entry.did
                ))
            })?;
            validate_encapsulation_key(&raw).map_err(|_| {
                CustodyError::Codec(format!(
                    "corrupt peers.cbor: invalid mlkem768 encapsulation key for '{}'",
                    entry.did
                ))
            })?;
        }
        if let Some(ref b64) = entry.mldsa65_pub_b64 {
            let raw = BASE64_STANDARD.decode(b64.trim()).map_err(|e| {
                CustodyError::Codec(format!(
                    "corrupt peers.cbor: invalid base64 mldsa65 for '{}': {e}",
                    entry.did
                ))
            })?;
            MlDsa65PublicKey::from_bytes(&raw).map_err(|_| {
                CustodyError::Codec(format!(
                    "corrupt peers.cbor: invalid mldsa65 public key for '{}'",
                    entry.did
                ))
            })?;
        }
        if let Some(ref addr) = entry.addr {
            addr.parse::<SocketAddr>().map_err(|e| {
                CustodyError::Codec(format!(
                    "corrupt peers.cbor: invalid peer addr '{addr}' for '{}': {e}",
                    entry.did
                ))
            })?;
        }

        match (entry.last_webvh_seq, entry.last_webvh_version_id.as_deref()) {
            (None, None) => {
                if entry.key_source == PeerKeySource::VerifiedWebvhLog {
                    return Err(CustodyError::Codec(format!(
                        "corrupt peers.cbor: verified_webvh_log entry missing did:webvh pin for '{}'",
                        entry.did
                    )));
                }
            }
            (Some(seq), Some(vid)) => {
                if entry.key_source == PeerKeySource::Manual {
                    return Err(CustodyError::Codec(format!(
                        "corrupt peers.cbor: manual peer entry carries did:webvh pin ({seq}, '{vid}') for '{}'",
                        entry.did
                    )));
                }
                if seq == 0 {
                    return Err(CustodyError::Codec(format!(
                        "corrupt peers.cbor: zero did:webvh sequence for '{}'",
                        entry.did
                    )));
                }
                let Some((num_str, hash)) = vid.split_once('-') else {
                    return Err(CustodyError::Codec(format!(
                        "corrupt peers.cbor: malformed did:webvh versionId '{vid}' for '{}'",
                        entry.did
                    )));
                };
                if hash.contains('-')
                    || num_str.parse::<u64>().ok() != Some(seq)
                    || validate_sha256_multihash_b58(hash).is_err()
                {
                    return Err(CustodyError::Codec(format!(
                        "corrupt peers.cbor: invalid did:webvh pin ({seq}, '{vid}') for '{}'",
                        entry.did
                    )));
                }
            }
            _ => {
                return Err(CustodyError::Codec(format!(
                    "corrupt peers.cbor: partial did:webvh pin for '{}'",
                    entry.did
                )));
            }
        }
    }
    persisted.import_into(sm);
    tracing::info!(
        pins = persisted.pins.len(),
        peers = persisted.peers.len(),
        v2_counter = persisted.v2_handshake_counter,
        "restored persisted wire-v2 pins, peers, and handshake counter from peers.cbor"
    );
    Ok(persisted.peers)
}

/// Enforce monotonic `(last_webvh_seq, last_webvh_version_id)` pinning with full prefix
/// continuity for a `did:webvh` peer.
///
/// - When `incoming_version_ids` is `None` (non-`did:webvh` or manually keyed connect without a
///   fetched log), preserves any existing pin unchanged.
/// - When `incoming_version_ids` is `Some(ids)`:
///   - Validates sequential `1-<sha256-multihash>`, `2-<sha256-multihash>`, ... structure.
///   - If no prior pin exists, populates `(Some(new_seq), Some(new_version_id))`.
///   - If a prior pin `(pinned_seq, pinned_version_id)` exists:
///     - Accepts unchanged tip (`new_seq == pinned_seq && new_version_id == pinned_version_id`).
///     - Accepts and advances when `new_seq > pinned_seq` AND `ids[pinned_seq - 1] == pinned_version_id`.
///     - Rejects fail-closed on rollback (`new_seq < pinned_seq`), same-sequence equivocation, or
///       forked history (`ids[pinned_seq - 1] != pinned_version_id`).
pub(super) fn resolve_next_webvh_pin(
    peer_did: &str,
    existing_pin: Option<(Option<u64>, Option<&str>)>,
    incoming_version_ids: Option<&[String]>,
) -> Result<(Option<u64>, Option<String>), String> {
    let Some(ids) = incoming_version_ids else {
        return Ok(existing_pin
            .map(|(seq, vid)| (seq, vid.map(str::to_string)))
            .unwrap_or((None, None)));
    };

    if !peer_did.starts_with("did:webvh:") {
        return Err(format!(
            "webvh version history is only valid for did:webvh peers, got '{peer_did}'"
        ));
    }
    if ids.is_empty() || ids.len() > MAX_WEBVH_LOG_ENTRIES {
        return Err(format!(
            "invalid did:webvh version history length {} for '{peer_did}'",
            ids.len()
        ));
    }
    for (idx, vid) in ids.iter().enumerate() {
        let expected_num = (idx as u64) + 1;
        let Some((num_str, hash)) = vid.split_once('-') else {
            return Err(format!(
                "malformed did:webvh versionId '{vid}' at entry {expected_num} for '{peer_did}'"
            ));
        };
        if hash.contains('-')
            || num_str.parse::<u64>().ok() != Some(expected_num)
            || validate_sha256_multihash_b58(hash).is_err()
        {
            return Err(format!(
                "malformed did:webvh versionId '{vid}' at entry {expected_num} for '{peer_did}'"
            ));
        }
    }

    let new_seq = ids.len() as u64;
    let new_version_id = ids.last().expect("ids checked non-empty above").clone();

    match existing_pin {
        None | Some((None, None)) => Ok((Some(new_seq), Some(new_version_id))),
        Some((Some(pinned_seq), Some(pinned_version_id))) => {
            if pinned_seq == 0 {
                return Err(format!(
                    "corrupted pinned did:webvh sequence 0 for '{peer_did}'"
                ));
            }
            if new_seq < pinned_seq {
                return Err(format!(
                    "did:webvh rollback rejected for '{peer_did}': pinned at version {pinned_seq} ({pinned_version_id}), received version {new_seq} ({new_version_id})"
                ));
            }
            let pinned_idx = usize::try_from(pinned_seq - 1)
                .map_err(|_| format!("pinned did:webvh sequence overflow for '{peer_did}'"))?;
            let observed_at_pinned = ids.get(pinned_idx).map(String::as_str);
            if observed_at_pinned != Some(pinned_version_id) {
                return Err(format!(
                    "did:webvh forked history rejected for '{peer_did}': pinned version {pinned_seq} is '{pinned_version_id}', received log has '{}'",
                    observed_at_pinned.unwrap_or("<missing>")
                ));
            }
            Ok((Some(new_seq), Some(new_version_id)))
        }
        Some((Some(_), None)) | Some((None, Some(_))) => Err(format!(
            "corrupted partial did:webvh pin persisted for '{peer_did}'"
        )),
    }
}

#[cfg_attr(not(test), allow(dead_code))]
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
mod message_contract_tests;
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
            let secret = x25519_dalek::StaticSecret::from(**daemon.x25519_secret_bytes.read());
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
                .prepare_outbound_fragmented(
                    self.daemon_id,
                    payload,
                    layr0_sdk::standalone::RELAY_FRAGMENT_BUDGET,
                )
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
            peer_webvh_log: None,
        };
        daemon.handle_op_with_creds(creds, op).await
    }

    fn drain(daemon: &AgentDaemon) -> Vec<(String, Vec<u8>)> {
        daemon
            .inbound_queue
            .lock()
            .take(None, usize::MAX)
            .into_iter()
            .map(|m| m.into_message())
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

    /// Nothing ticks here, so only the handler itself can notice that the lease has expired.
    #[tokio::test]
    async fn udp_handshake_of_a_peer_with_an_expired_deny_lease_gets_no_answer() {
        use layr0_mcp::leases::{OnExpiry, PeerLease, Timestamp};

        let (_dir, daemon) = test_daemon().await;
        let remote = RemotePeer::new().await;
        let peer_id = register(&daemon, ALICE, &remote.public).await;
        let bob = RemotePeer::new().await;
        register(&daemon, BOB, &bob.public).await;
        let lease = |on_expiry| PeerLease {
            expires_at: Timestamp(daemon.clock.now()),
            on_expiry,
        };
        let set = |did: &str, on_expiry| {
            let mut policy = daemon.peer_policy.write();
            policy.peer_leases.insert(did.to_string(), lease(on_expiry));
        };
        set(BOB, OnExpiry::Demote);
        bob.handshake(&daemon).await;

        set(ALICE, OnExpiry::Deny);
        daemon
            .handle_udp_packet(&remote.init(&daemon), remote.addr())
            .await;
        // An answer would have been sent before the handler returned.
        let mut buf = [0u8; 65_536];
        let answer = remote.socket.recv(&mut buf);
        let answer = tokio::time::timeout(Duration::from_millis(300), answer).await;
        assert!(answer.is_err(), "the daemon answered");
        assert!(!has_session(&daemon, peer_id));
        assert!(!daemon.peers_by_did.lock().contains_key(ALICE));
        assert!(daemon.peers_by_did.lock().contains_key(BOB));
    }

    /// A sealed envelope from `sender` that is well formed up to its signature.
    async fn unsigned_sealed_envelope(
        daemon: &AgentDaemon,
        sender: &str,
        id: usize,
    ) -> relay_http::RelayInboxEnvelope {
        let now = Utc::now().timestamp() as u64;
        let sealed = SealedEnvelopeV1 {
            version: 1,
            sender_did: sender.to_string(),
            recipient_did: daemon.identity.read().await.did().to_string(),
            msg_id: [id as u8; 16],
            iat: now,
            exp: now + 600,
            ephemeral_x25519_pk: [1; 32],
            mlkem_ct: vec![0; layr0_core::crypto::pq::ML_KEM_768_CT_LEN],
            ciphertext: vec![0; 32],
            signature: vec![0; layr0_core::identity::mldsa::ML_DSA_65_SIG_LEN],
        };
        relay_http::RelayInboxEnvelope {
            id: format!("sealed-{id}"),
            from: sender.to_string(),
            to: String::new(),
            payload: BASE64_STANDARD.encode(sealed.to_cbor().unwrap()),
            msg_type: SEALED_PQ_V1_RELAY_TYPE.to_string(),
            receiver_index: None,
            setup_mac: None,
            created_at: None,
        }
    }

    /// The tracker ACKs what it expires, so it must not give up on a message that the assembler
    /// can still complete.
    #[test]
    fn fragment_envelopes_expire_with_the_assembly() {
        let mut tracker = PendingFragmentTracker::default();
        for i in 0..2 {
            let evicted = tracker.record(BOB.to_string(), 7, i, format!("env-{i}"));
            assert!(evicted.is_empty());
        }
        let key = (BOB.to_string(), 7);
        let start = tracker.by_msg[&key].first_seen;
        let last = start + MAX_ASSEMBLY_LIFETIME - FRAGMENT_IDLE_TIMEOUT / 2;
        tracker.by_msg.get_mut(&key).unwrap().last_seen = last;
        let just_before = start + MAX_ASSEMBLY_LIFETIME - Duration::from_millis(1);
        assert!(tracker.prune_expired(just_before).is_empty());
        assert_eq!(
            tracker.prune_expired(start + MAX_ASSEMBLY_LIFETIME),
            ["env-0", "env-1"]
        );

        // The assembler does not wait longer for a duplicate, so neither does the tracker.
        tracker.record(BOB.to_string(), 8, 0, "env-2".to_string());
        let last = tracker.by_msg[&(BOB.to_string(), 8)].last_seen;
        std::thread::sleep(Duration::from_millis(5));
        tracker.record(BOB.to_string(), 8, 0, "env-3".to_string());
        let just_before = last + FRAGMENT_IDLE_TIMEOUT - Duration::from_millis(1);
        assert!(tracker.prune_expired(just_before).is_empty());
        assert_eq!(
            tracker.prune_expired(last + FRAGMENT_IDLE_TIMEOUT),
            ["env-2", "env-3"]
        );

        tracker.record(BOB.to_string(), 9, 0, "env-4".to_string());
        let key = (BOB.to_string(), 9);
        let first = tracker.by_msg[&key].last_seen;
        std::thread::sleep(Duration::from_millis(5));
        tracker.record(BOB.to_string(), 9, 1, "env-5".to_string());
        assert!(tracker.by_msg[&key].last_seen > first);
    }

    /// Only a receive that asked the sender's DID host and got no answer counts towards dropping
    /// an envelope.
    #[tokio::test]
    async fn cached_failures_and_invite_sweeps_never_drop_an_envelope() {
        const SCID: &str = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
        let (_dir, mut daemon) = test_daemon().await;
        Arc::get_mut(&mut daemon)
            .expect("nothing else holds the daemon")
            .allow_insecure_local_relay = true;
        // Nothing listens on this port.
        let sender = format!("did:webvh:{SCID}:127.0.0.1%3A9:agents:s");
        daemon.peer_policy.write().allowed_peers = vec![sender.clone()];
        let env = unsigned_sealed_envelope(&daemon, &sender, 1).await;

        let mut dropped = Vec::new();
        for (purpose, ask_host) in [
            (SealedPurpose::InviteSweep, true),
            (SealedPurpose::InviteSweep, true),
            (SealedPurpose::InviteSweep, true),
            (SealedPurpose::InviteSweep, false),
            (SealedPurpose::Deliver, false),
            (SealedPurpose::Deliver, false),
            (SealedPurpose::Deliver, false),
            (SealedPurpose::Deliver, false),
            (SealedPurpose::Deliver, true),
            (SealedPurpose::Deliver, false),
            (SealedPurpose::Deliver, true),
            (SealedPurpose::InviteSweep, true),
            (SealedPurpose::Deliver, true),
        ] {
            if ask_host {
                daemon.sender_key_cache.lock().clear();
            }
            assert!(dropped.is_empty(), "dropped before {purpose:?} {ask_host}");
            let outcome = daemon
                .process_relay_sealed_envelope(
                    &env,
                    &mut dropped,
                    &mut Vec::new(),
                    &mut PollDidFetchState::default(),
                    purpose,
                )
                .await;
            assert_eq!(outcome, SealedOutcome::Deferred);
        }
        // The third receive that asked in vain gives up.
        assert_eq!(dropped, [env.id]);
    }

    /// One sender with a long queue and a host that is down must not use up the strike table. With
    /// a full table the first failure of any other sender drops its mail.
    #[tokio::test]
    async fn a_senders_queue_behind_a_cached_failure_takes_no_room_in_the_strike_table() {
        const SCID: &str = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
        let (_dir, mut daemon) = test_daemon().await;
        Arc::get_mut(&mut daemon)
            .expect("nothing else holds the daemon")
            .allow_insecure_local_relay = true;
        // Nothing listens on this port.
        let did = |name| format!("did:webvh:{SCID}:127.0.0.1%3A9:agents:{name}");
        let (flooder, peer) = (did("flooder"), did("peer"));
        daemon.peer_policy.write().allowed_peers = vec![flooder.clone(), peer.clone()];
        let mut env = unsigned_sealed_envelope(&daemon, &flooder, 1).await;
        let peer_env = unsigned_sealed_envelope(&daemon, &peer, 2).await;

        let mut dropped = Vec::new();
        for i in 0..=MAX_SEALED_TRANSIENT_STRIKES {
            env.id = format!("flood-{i}");
            let outcome = daemon
                .process_relay_sealed_envelope(
                    &env,
                    &mut dropped,
                    &mut Vec::new(),
                    &mut PollDidFetchState::default(),
                    SealedPurpose::Deliver,
                )
                .await;
            assert_eq!(outcome, SealedOutcome::Deferred);
        }
        let tracked = |daemon: &AgentDaemon| {
            let strikes = daemon.sealed_transient_strikes.lock();
            let mut tracked: Vec<_> = strikes
                .iter()
                .map(|(k, v)| (k.clone(), v.strikes))
                .collect();
            tracked.sort();
            tracked
        };
        // Only the envelope for which the host was asked.
        let first = ("flood-0".to_string(), 1);
        assert_eq!(tracked(&daemon), std::slice::from_ref(&first));

        let outcome = daemon
            .process_relay_sealed_envelope(
                &peer_env,
                &mut dropped,
                &mut Vec::new(),
                &mut PollDidFetchState::default(),
                SealedPurpose::Deliver,
            )
            .await;
        assert_eq!(outcome, SealedOutcome::Deferred);
        assert!(dropped.is_empty(), "{dropped:?}");
        let mut expected = [first, (peer_env.id, 1)];
        expected.sort();
        assert_eq!(tracked(&daemon), expected);
    }

    #[tokio::test]
    async fn an_invite_sweep_leaves_receives_and_admitted_peers_alone() {
        const SCID: &str = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
        let (_dir, daemon) = test_daemon().await;
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };
        let invite = invites::NewInvite {
            token_sha256: invites::token_hash("abc"),
            ttl_secs: 600,
            alias: None,
            bound_did: None,
            peer_ttl_secs: None,
            on_expiry: Default::default(),
        };
        let response = daemon.op_create_invite(creds, invite).await;
        assert!(matches!(response, AgentResponse::Invites { .. }));

        // Every fetch of this pass is spent, so no key is looked up.
        let mut spent = PollDidFetchState {
            fetches_used: MAX_SENDER_DID_FETCHES_PER_POLL,
            ..PollDidFetchState::default()
        };
        let mut acks = Vec::new();
        for (mode, purpose, claims, queued) in [
            (PeerMode::Allowlist, SealedPurpose::InviteSweep, 5, 0),
            (PeerMode::Open, SealedPurpose::InviteSweep, 0, 0),
            (PeerMode::Open, SealedPurpose::Deliver, 0, 5),
        ] {
            {
                let mut policy = daemon.peer_policy.write();
                policy.peer_mode = mode;
                policy.allowed_peers.clear();
            }
            *daemon.invite_sweep.lock() = Default::default();
            for i in 0..5 {
                let sender = format!("did:webvh:{SCID}:example.test:agents:s{i}");
                let env = unsigned_sealed_envelope(&daemon, &sender, i).await;
                let outcome = daemon
                    .process_relay_sealed_envelope(
                        &env,
                        &mut acks,
                        &mut Vec::new(),
                        &mut spent,
                        purpose,
                    )
                    .await;
                assert_eq!(outcome, SealedOutcome::Deferred, "{mode} {purpose:?}");
            }
            assert_eq!(daemon.invite_sweep.lock().claims(), claims, "{mode}");
            let waiting = daemon.deferred_did_fetches.lock().order.len();
            assert_eq!(waiting, queued, "{mode} {purpose:?}");
        }
        assert!(acks.is_empty());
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
            let secret = x25519_dalek::StaticSecret::from(**daemon.x25519_secret_bytes.read());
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
                &BASE64_STANDARD.encode(**inner.x25519_secret_bytes.read()),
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

    #[tokio::test]
    async fn webvh_version_pinning_persists_advances_and_rejects_rollback_and_forks() {
        use layr0_core::crypto::pq::MlKem768DecapsulationKey;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, verify_did_log,
            PreRotatedUpdateKey,
        };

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

        let key_v1 = *IdentityKeypair::generate().public_key();
        let key_v2 = *IdentityKeypair::generate().public_key();
        let key_evil = *IdentityKeypair::generate().public_key();
        let (_, mlkem_v1) = MlKem768DecapsulationKey::generate().unwrap();
        let mldsa_v1 = MlDsa65KeyPair::generate().unwrap();
        let mldsa_v2 = MlDsa65KeyPair::generate().unwrap();

        // Build real did:webvh logs with active X25519 + ML-KEM + ML-DSA keys.
        let k1 = PreRotatedUpdateKey::generate();
        let k2_seed = SigningIdentity::generate();
        let k2_b64 = k2_seed.signing_key_base64();
        let k2_real = PreRotatedUpdateKey::from_signing_identity(
            SigningIdentity::from_base64(&k2_b64).unwrap(),
        );
        let k2_evil = PreRotatedUpdateKey::from_signing_identity(
            SigningIdentity::from_base64(&k2_b64).unwrap(),
        );
        let k3_real = PreRotatedUpdateKey::generate();
        let k3_evil = PreRotatedUpdateKey::generate();
        let k4_evil = PreRotatedUpdateKey::generate();

        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:pinned-peer",
            mldsa_v1.public_key(),
            key_v1.as_bytes(),
            Some(&mlkem_v1),
            None,
            None,
            &[2, 1],
        );
        let (peer_did, e1, _) =
            create_initial_entry(&state1, k1, &k2_real, "2026-12-08T10:00:00Z", false, None)
                .unwrap();

        let state2_real = build_v2_did_document_from_pubkeys_with_mlkem(
            &peer_did,
            mldsa_v2.public_key(),
            key_v2.as_bytes(),
            Some(&mlkem_v1),
            None,
            None,
            &[2, 1],
        );
        let e2_real = create_update_entry(
            &e1.version_id,
            &state2_real,
            k2_real,
            &k3_real,
            "2026-12-08T10:05:00Z",
        )
        .unwrap();

        let state2_evil = build_v2_did_document_from_pubkeys_with_mlkem(
            &peer_did,
            mldsa_v2.public_key(),
            key_evil.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let e2_evil = create_update_entry(
            &e1.version_id,
            &state2_evil,
            k2_evil,
            &k3_evil,
            "2026-12-08T10:06:00Z",
        )
        .unwrap();
        let e3_evil = create_update_entry(
            &e2_evil.version_id,
            &state2_evil,
            k3_evil,
            &k4_evil,
            "2026-12-08T10:07:00Z",
        )
        .unwrap();

        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2_real = serialize_did_jsonl(&[e1.clone(), e2_real.clone()]).unwrap();
        let jsonl_v2_evil = serialize_did_jsonl(&[e1.clone(), e2_evil.clone()]).unwrap();
        let jsonl_v3_evil =
            serialize_did_jsonl(&[e1.clone(), e2_evil.clone(), e3_evil.clone()]).unwrap();

        let now = Utc::now().timestamp();
        let log_v2_real = verify_did_log(&peer_did, &jsonl_v2_real, None, now).unwrap();
        assert_eq!(log_v2_real.latest_version_num(), 2);
        assert_eq!(log_v2_real.version_id_at(1), Some(e1.version_id.as_str()));
        assert_eq!(
            log_v2_real.version_id_at(2),
            Some(e2_real.version_id.as_str())
        );

        let did_key_peer = SigningIdentity::generate().to_did_key();
        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{peer_did}\", \"{did_key_peer}\"]\n"),
        )
        .unwrap();

        // 1. Legacy peers.cbor lacking `last_webvh_seq` / `last_webvh_version_id` / `key_source`
        //    deserializes cleanly.
        #[derive(Serialize)]
        struct LegacyPeerBookEntry {
            did: String,
            x25519_pub_b64: String,
            wire_version: u16,
        }
        #[derive(Serialize)]
        struct LegacyPersistedPeerState {
            version: u8,
            pins: Vec<PersistedPinEntry>,
            v2_handshake_counter: u64,
            peers: Vec<LegacyPeerBookEntry>,
        }
        let legacy = LegacyPersistedPeerState {
            version: 1,
            pins: Vec::new(),
            v2_handshake_counter: 0,
            peers: vec![LegacyPeerBookEntry {
                did: peer_did.clone(),
                x25519_pub_b64: BASE64_STANDARD.encode(key_v1.as_bytes()),
                wire_version: WIRE_VERSION_2,
            }],
        };
        let mut legacy_bytes = Vec::new();
        ciborium::into_writer(&legacy, &mut legacy_bytes).unwrap();
        fs::write(dir.path().join("peers.cbor"), &legacy_bytes).unwrap();

        let start_daemon = |state_dir: &Path| {
            let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.to_path_buf());
            cfg.accept_weak_custody = true;
            AgentDaemon::start(cfg)
        };

        let daemon = start_daemon(dir.path()).await.unwrap();
        {
            let book = daemon.peers_by_did.lock();
            let entry = book.get(&peer_did).expect("legacy peer loaded");
            assert_eq!(entry.x25519_pub, key_v1);
            assert_eq!(entry.key_source, PeerKeySource::Manual);
            assert_eq!(entry.last_webvh_seq, None);
            assert_eq!(entry.last_webvh_version_id, None);
        }

        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };
        let bundle = |jsonl: &str| {
            Some(WebvhLogBundle {
                did_jsonl: jsonl.to_string(),
                witness_json: None,
            })
        };
        let do_connect = |d: &Arc<AgentDaemon>,
                          did: &str,
                          pk: &x25519_dalek::PublicKey,
                          log: Option<WebvhLogBundle>| {
            let d = Arc::clone(d);
            let did = did.to_string();
            let pk_b64 = BASE64_STANDARD.encode(pk.as_bytes());
            async move {
                d.handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: did,
                        peer_x25519_pub_b64: pk_b64,
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: log,
                    },
                )
                .await
            }
        };

        // 1b. Pairing a mismatched X25519 key with a valid log MUST fail closed (`webvh_key_mismatch`).
        let mismatch = do_connect(&daemon, &peer_did, &key_evil, bundle(&jsonl_v1)).await;
        assert!(
            matches!(&mismatch, AgentResponse::Error { code, .. } if code == "webvh_key_mismatch"),
            "expected webvh_key_mismatch when RPC key does not match log, got {mismatch:?}"
        );

        // 2. First verified connect populates (seq=1, v1) and persists across daemon restart.
        assert!(matches!(
            do_connect(&daemon, &peer_did, &key_v1, bundle(&jsonl_v1)).await,
            AgentResponse::Connected { .. }
        ));
        drop(daemon);

        let daemon = start_daemon(dir.path()).await.unwrap();
        {
            let book = daemon.peers_by_did.lock();
            let entry = book.get(&peer_did).unwrap();
            assert_eq!(entry.key_source, PeerKeySource::VerifiedWebvhLog);
            assert_eq!(entry.last_webvh_seq, Some(1));
            assert_eq!(
                entry.last_webvh_version_id.as_deref(),
                Some(e1.version_id.as_str())
            );
        }

        // 3. Re-connect with identical seq=1 succeeds.
        assert!(matches!(
            do_connect(&daemon, &peer_did, &key_v1, bundle(&jsonl_v1)).await,
            AgentResponse::Connected { .. }
        ));

        // 4. Forward rotation seq=1 -> seq=2_real (with matching v1 prefix) advances & persists pin.
        assert!(matches!(
            do_connect(&daemon, &peer_did, &key_v2, bundle(&jsonl_v2_real)).await,
            AgentResponse::Connected { .. }
        ));
        drop(daemon);

        let daemon = start_daemon(dir.path()).await.unwrap();
        {
            let book = daemon.peers_by_did.lock();
            let entry = book.get(&peer_did).unwrap();
            assert_eq!(entry.x25519_pub, key_v2);
            assert_eq!(entry.last_webvh_seq, Some(2));
            assert_eq!(
                entry.last_webvh_version_id.as_deref(),
                Some(e2_real.version_id.as_str())
            );
        }

        // 4b. P1-3: Manual Connect with a conflicting X25519 key against a pinned did:webvh peer
        //     MUST be rejected (`webvh_key_change_requires_log`), while unchanged manual reconnect
        //     and did:key Connect succeed independently!
        let conflicting_manual = do_connect(&daemon, &peer_did, &key_evil, None).await;
        assert!(
            matches!(&conflicting_manual, AgentResponse::Error { code, .. } if code == "webvh_key_change_requires_log"),
            "expected webvh_key_change_requires_log on conflicting manual Connect, got {conflicting_manual:?}"
        );
        let unchanged_manual = do_connect(&daemon, &peer_did, &key_v2, None).await;
        assert!(
            matches!(unchanged_manual, AgentResponse::Connected { .. }),
            "unchanged manual reconnect should succeed, got {unchanged_manual:?}"
        );
        let did_key_manual = do_connect(&daemon, &did_key_peer, &key_evil, None).await;
        assert!(
            matches!(did_key_manual, AgentResponse::Connected { .. }),
            "did:key Connect must remain independent, got {did_key_manual:?}"
        );

        // 5. Rollback attempt (seq=2 pinned, attacker serves valid seq=1 prefix) fails closed
        //    and preserves both the seq=2 pin and key_v2!
        let rollback_resp = do_connect(&daemon, &peer_did, &key_v1, bundle(&jsonl_v1)).await;
        assert!(
            matches!(&rollback_resp, AgentResponse::Error { code, .. } if code == "webvh_pin_violation"),
            "expected webvh_pin_violation on rollback, got {rollback_resp:?}"
        );
        // Also verify EnsurePeer rejects rollback.
        let ensure_rollback = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::EnsurePeer {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(key_v1.as_bytes()),
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: bundle(&jsonl_v1),
                },
            )
            .await;
        assert!(
            matches!(&ensure_rollback, AgentResponse::Error { code, .. } if code == "webvh_pin_violation"),
            "expected EnsurePeer webvh_pin_violation on rollback, got {ensure_rollback:?}"
        );

        // 6a. Same-sequence fork ([v1, v2_evil] replacing [v1, v2_real]) fails closed!
        let fork_same_seq = do_connect(&daemon, &peer_did, &key_evil, bundle(&jsonl_v2_evil)).await;
        assert!(
            matches!(&fork_same_seq, AgentResponse::Error { code, .. } if code == "webvh_pin_violation"),
            "expected webvh_pin_violation on same-seq fork, got {fork_same_seq:?}"
        );

        // 6b. Longer forked history ([v1, v2_evil, v3_evil] replacing [v1, v2_real]) fails closed!
        let fork_longer = do_connect(&daemon, &peer_did, &key_evil, bundle(&jsonl_v3_evil)).await;
        assert!(
            matches!(&fork_longer, AgentResponse::Error { code, .. } if code == "webvh_pin_violation"),
            "expected webvh_pin_violation on longer fork, got {fork_longer:?}"
        );

        // Existing pin and keys must remain completely uncorrupted in memory and on disk.
        {
            let book = daemon.peers_by_did.lock();
            let entry = book.get(&peer_did).unwrap();
            assert_eq!(entry.x25519_pub, key_v2);
            assert_eq!(entry.last_webvh_seq, Some(2));
            assert_eq!(
                entry.last_webvh_version_id.as_deref(),
                Some(e2_real.version_id.as_str())
            );
        }
        let persisted_bytes = fs::read(dir.path().join("peers.cbor")).unwrap();
        let persisted: PersistedPeerState =
            ciborium::from_reader(persisted_bytes.as_slice()).unwrap();
        let persisted_peer = persisted
            .peers
            .iter()
            .find(|p| p.did == peer_did)
            .expect("peer persisted in peers.cbor");
        assert_eq!(
            persisted_peer.x25519_pub_b64,
            BASE64_STANDARD.encode(key_v2.as_bytes())
        );
        assert_eq!(persisted_peer.last_webvh_seq, Some(2));
        assert_eq!(
            persisted_peer.last_webvh_version_id.as_deref(),
            Some(e2_real.version_id.as_str())
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn webvh_pin_persistence_fails_closed_on_readonly_dir_and_corrupt_cbor() {
        use std::os::unix::fs::PermissionsExt;

        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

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

        let key_v1 = *IdentityKeypair::generate().public_key();
        let key_v2 = *IdentityKeypair::generate().public_key();
        let mldsa = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let k3 = PreRotatedUpdateKey::generate();

        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:ro-peer",
            mldsa.public_key(),
            key_v1.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (peer_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
        let state2 = build_v2_did_document_from_pubkeys_with_mlkem(
            &peer_did,
            mldsa.public_key(),
            key_v2.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let e2 =
            create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();
        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2.clone()]).unwrap();

        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{peer_did}\"]\n"),
        )
        .unwrap();

        let start_daemon = |state_dir: &Path| {
            let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.to_path_buf());
            cfg.accept_weak_custody = true;
            AgentDaemon::start(cfg)
        };

        let daemon = start_daemon(dir.path()).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        // Establish v1 cleanly while writable.
        let r1 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(key_v1.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v1,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(matches!(r1, AgentResponse::Connected { .. }));

        // Make state_dir read-only (0o500): v2 Connect MUST fail closed with `persistence_failed`
        // and leave BOTH RAM and disk cleanly at v1!
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let r2 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(key_v2.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v2,
                        witness_json: None,
                    }),
                },
            )
            .await;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            matches!(&r2, AgentResponse::Error { code, .. } if code == "persistence_failed"),
            "read-only state dir must fail closed with persistence_failed, got {r2:?}"
        );
        {
            let book = daemon.peers_by_did.lock();
            let entry = book.get(&peer_did).unwrap();
            assert_eq!(entry.x25519_pub, key_v1);
            assert_eq!(entry.last_webvh_seq, Some(1));
        }
        assert_eq!(
            daemon.webvh_tips.get(&peer_did),
            Some((1, e1.version_id.clone()))
        );
        drop(daemon);

        // Corrupt peers.cbor MUST fail daemon startup instead of silently resetting to empty!
        let saved_peers = fs::read(dir.path().join("peers.cbor")).unwrap();
        fs::write(dir.path().join("peers.cbor"), b"not-valid-cbor!!!").unwrap();
        assert!(
            start_daemon(dir.path()).await.is_err(),
            "corrupt peers.cbor must fail daemon startup instead of resetting trust"
        );
        fs::write(dir.path().join("peers.cbor"), &saved_peers).unwrap();

        // Corrupt webvh_tips.cbor MUST fail daemon startup instead of silently resetting to empty!
        let saved_tips = fs::read(dir.path().join("webvh_tips.cbor")).unwrap();
        fs::write(dir.path().join("webvh_tips.cbor"), b"not-valid-cbor!!!").unwrap();
        assert!(
            start_daemon(dir.path()).await.is_err(),
            "corrupt webvh_tips.cbor must fail daemon startup instead of resetting tips"
        );
        fs::write(dir.path().join("webvh_tips.cbor"), &saved_tips).unwrap();

        // Restoring intact files succeeds and preserves v1.
        let daemon = start_daemon(dir.path()).await.unwrap();
        assert_eq!(
            daemon
                .peers_by_did
                .lock()
                .get(&peer_did)
                .unwrap()
                .last_webvh_seq,
            Some(1)
        );
    }

    #[tokio::test]
    async fn webvh_verified_update_clears_withdrawn_mlkem_and_evicts_rotated_mldsa_cache() {
        use layr0_core::crypto::pq::MlKem768DecapsulationKey;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, verify_did_log,
            PreRotatedUpdateKey,
        };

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

        let x25519_shared = *IdentityKeypair::generate().public_key();
        let (_, mlkem_v1) = MlKem768DecapsulationKey::generate().unwrap();
        let mldsa_v1 = MlDsa65KeyPair::generate().unwrap();
        let mldsa_v2 = MlDsa65KeyPair::generate().unwrap();
        let mldsa_v3 = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let k3 = PreRotatedUpdateKey::generate();
        let k4 = PreRotatedUpdateKey::generate();

        // v1 has X25519 + ML-KEM + ML-DSA_v1.
        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:withdraw-peer",
            mldsa_v1.public_key(),
            x25519_shared.as_bytes(),
            Some(&mlkem_v1),
            None,
            None,
            &[2, 1],
        );
        let (peer_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();

        // v2 keeps X25519, WITHDRAWS ML-KEM (None), and rotates ML-DSA -> mldsa_v2!
        let state2 = build_v2_did_document_from_pubkeys_with_mlkem(
            &peer_did,
            mldsa_v2.public_key(),
            x25519_shared.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let e2 =
            create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();

        // v3 rotates ML-DSA -> mldsa_v3 (tested via `apply_verified_did_log` delegation path).
        let state3 = build_v2_did_document_from_pubkeys_with_mlkem(
            &peer_did,
            mldsa_v3.public_key(),
            x25519_shared.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let e3 =
            create_update_entry(&e2.version_id, &state3, k3, &k4, "2026-12-08T10:10:00Z").unwrap();

        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2.clone()]).unwrap();
        let jsonl_v3 = serialize_did_jsonl(&[e1.clone(), e2.clone(), e3.clone()]).unwrap();

        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{peer_did}\"]\n"),
        )
        .unwrap();

        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        // Connect v1 -> ML-KEM and ML-DSA_v1 are stored.
        let r1 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x25519_shared.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: Some(BASE64_STANDARD.encode(mlkem_v1)),
                    peer_mldsa65_pub_b64: Some(
                        BASE64_STANDARD.encode(mldsa_v1.public_key().as_bytes()),
                    ),
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v1,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(matches!(r1, AgentResponse::Connected { .. }));
        assert_eq!(
            daemon
                .peers_by_did
                .lock()
                .get(&peer_did)
                .unwrap()
                .mlkem768_pub,
            Some(mlkem_v1)
        );

        // Seed sender_key_cache with stale v1 ML-DSA key.
        daemon.insert_sender_key_cache(
            &peer_did,
            SenderKeyCacheEntry::Verified {
                keys: vec![mldsa_v1.public_key().clone()],
                version_ids: vec![e1.version_id.clone()],
            },
        );

        // Connect v2 (ML-KEM withdrawn, X25519 unchanged) -> MUST clear mlkem768_pub to None,
        // update mldsa65_pub to mldsa_v2, AND evict stale sender_key_cache!
        let r2 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::EnsurePeer {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x25519_shared.as_bytes()),
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: Some(
                        BASE64_STANDARD.encode(mldsa_v2.public_key().as_bytes()),
                    ),
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v2,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(matches!(r2, AgentResponse::Connected { .. }));
        {
            let book = daemon.peers_by_did.lock();
            let entry = book.get(&peer_did).unwrap();
            assert_eq!(
                entry.mlkem768_pub, None,
                "withdrawn ML-KEM key MUST be cleared to None on signed v2 update"
            );
            assert_eq!(entry.mldsa65_pub.as_ref(), Some(mldsa_v2.public_key()));
            assert_eq!(entry.last_webvh_seq, Some(2));
        }
        assert!(
            !daemon.sender_key_cache.lock().contains_key(&peer_did),
            "stale sender_key_cache entry MUST be evicted on verified log update"
        );

        // Now verify `apply_verified_did_log` (delegation/sealed resolution path) with v3:
        // must atomically update `entry.mldsa65_pub` -> mldsa_v3 AND evict sender_key_cache!
        daemon.insert_sender_key_cache(
            &peer_did,
            SenderKeyCacheEntry::Verified {
                keys: vec![mldsa_v2.public_key().clone()],
                version_ids: vec![e1.version_id.clone(), e2.version_id.clone()],
            },
        );
        let verified_v3 =
            verify_did_log(&peer_did, &jsonl_v3, None, Utc::now().timestamp()).unwrap();
        daemon
            .apply_verified_did_log(&peer_did, &verified_v3, true)
            .unwrap();
        {
            let book = daemon.peers_by_did.lock();
            let entry = book.get(&peer_did).unwrap();
            assert_eq!(entry.mldsa65_pub.as_ref(), Some(mldsa_v3.public_key()));
            assert_eq!(entry.last_webvh_seq, Some(3));
        }
        assert!(!daemon.sender_key_cache.lock().contains_key(&peer_did));
    }

    #[tokio::test]
    async fn webvh_unpinned_sealed_sender_tip_persists_across_cache_clear_and_restart() {
        use std::sync::Arc as StdArc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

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

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let sender_x = *IdentityKeypair::generate().public_key();
        let mldsa_v1 = MlDsa65KeyPair::generate().unwrap();
        let mldsa_v2 = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let k3 = PreRotatedUpdateKey::generate();

        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            &format!("did:webvh:{{SCID}}:127.0.0.1%3A{port}:agents:unpinned-sender"),
            mldsa_v1.public_key(),
            sender_x.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (sender_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
        let state2 = build_v2_did_document_from_pubkeys_with_mlkem(
            &sender_did,
            mldsa_v2.public_key(),
            sender_x.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let e2 =
            create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();
        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2.clone()]).unwrap();

        let served_jsonl = StdArc::new(Mutex::new(jsonl_v2.clone()));
        let served_clone = StdArc::clone(&served_jsonl);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let body = served_clone.lock().clone().into_bytes();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{sender_did}\"]\nallow_inline_did_logs = true\n"),
        )
        .unwrap();

        let start_daemon = |state_dir: &Path| {
            let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.to_path_buf());
            cfg.accept_weak_custody = true;
            cfg.allow_insecure_local_relay = true;
            AgentDaemon::start(cfg)
        };

        let daemon = start_daemon(dir.path()).await.unwrap();
        assert!(
            !daemon.peers_by_did.lock().contains_key(&sender_did),
            "sender must NOT be registered in peers_by_did"
        );

        // 1. Resolve unpinned sender at v2 -> authenticate & persist tip into webvh_tips.cbor.
        let mut fetch_state = PollDidFetchState::default();
        let res = daemon
            .resolve_sender_mldsa65_keys(&sender_did, &mut fetch_state)
            .await;
        let pending_ids = match res {
            SenderKeyResolution::Keys {
                keys,
                pending_tip_version_ids: Some(ids),
            } => {
                assert_eq!(keys, vec![mldsa_v2.public_key().clone()]);
                ids
            }
            _ => panic!("expected verified v2 keys with pending tip for unpinned sender"),
        };
        daemon
            .webvh_tips
            .check_and_persist(
                daemon.state_dir(),
                &sender_did,
                &pending_ids,
                TipUpdateOptions::default(),
                &HashSet::new(),
            )
            .expect("persist authenticated unpinned sender v2 tip");

        // 2. Switch directory to rollback (v1), clear cache, and restart daemon ->
        //    unpinned sender v1 rollback MUST be rejected fail-closed!
        *served_jsonl.lock() = jsonl_v1.clone();
        daemon.sender_key_cache.lock().clear();
        drop(daemon);

        let daemon = start_daemon(dir.path()).await.unwrap();
        assert_eq!(
            daemon.webvh_tips.get(&sender_did),
            Some((2, e2.version_id.clone()))
        );
        let mut fetch_state = PollDidFetchState::default();
        let rollback_res = daemon
            .resolve_sender_mldsa65_keys(&sender_did, &mut fetch_state)
            .await;
        assert!(
            matches!(rollback_res, SenderKeyResolution::UntrustedOrInvalid(_)),
            "unpinned sealed sender v1 rollback after restart must be rejected fail-closed"
        );

        // 3. P2-7: Inline log fallback MUST NOT hide live pin/integrity error or accept an older
        //    inline v1 snapshot when v2 is pinned!
        let inline_res = daemon
            .resolve_did_logs_for_dids(
                std::slice::from_ref(&sender_did),
                std::slice::from_ref(&jsonl_v1),
                Utc::now().timestamp(),
            )
            .await;
        assert!(
            inline_res.is_err(),
            "inline v1 fallback must fail closed when live check hits rollback/integrity error"
        );
    }

    #[tokio::test]
    async fn direct_udp_send_fragments_at_udp_budget_and_reassembles() {
        let (_dir, daemon) = test_daemon().await;
        let remote = RemotePeer::new().await;
        let peer_id = register(&daemon, ALICE, &remote.public).await;
        // Bind the peer's direct UDP address and complete a Wire v2 handshake.
        {
            let mut book = daemon.peers_by_did.lock();
            book.get_mut(ALICE).unwrap().addr = Some(remote.addr());
        }
        remote.handshake(&daemon).await;
        remote.send(&daemon, b"confirm").await;
        assert_eq!(drain(&daemon).len(), 1);

        let payload: Vec<u8> = (0..3_000usize).map(|i| (i % 251) as u8).collect();

        // Relay budget still fits 3,000 B in a single packet.
        let relay_pkts = daemon
            .session_manager
            .prepare_outbound_fragmented(
                peer_id,
                &payload,
                layr0_sdk::standalone::RELAY_FRAGMENT_BUDGET,
            )
            .unwrap();
        assert_eq!(
            relay_pkts.len(),
            1,
            "3,000 B payload must still fit in 1 packet under RELAY_FRAGMENT_BUDGET"
        );

        // Direct UDP send via AgentOp::Send must fragment at UDP_FRAGMENT_BUDGET (1,400 B).
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };
        let resp = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Send {
                    peer_did: ALICE.to_string(),
                    payload: payload.clone(),
                    sealed: Some(false),
                    in_reply_to: None,
                    request_receipt: false,
                },
            )
            .await;

        let packets_sent = match resp {
            AgentResponse::Sent {
                bytes_sent,
                packets_sent,
                sealed,
                ..
            } => {
                assert_eq!(bytes_sent, payload.len());
                assert!(!sealed);
                packets_sent
            }
            other => panic!("expected Sent, got {other:?}"),
        };
        assert!(
            packets_sent >= 3,
            "3,000 B direct UDP payload must split into >= 3 fragments under 1,400 B budget, got {packets_sent}"
        );

        let mut reassembled = None;
        for idx in 0..packets_sent {
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(2), remote.socket.recv(&mut buf))
                .await
                .expect("UDP fragment should arrive")
                .unwrap();
            assert!(
                n <= UDP_FRAGMENT_BUDGET,
                "UDP fragment {idx} size {n} exceeded UDP_FRAGMENT_BUDGET ({UDP_FRAGMENT_BUDGET})"
            );
            if let Ok(InboundOutcome::Complete(_, plaintext, _)) =
                remote.sm.process_inbound_assembled(&buf[..n])
            {
                reassembled = Some(plaintext);
            }
        }
        assert_eq!(
            reassembled.as_deref(),
            Some(payload.as_slice()),
            "direct UDP fragments must reassemble identically to the 3,000 B payload"
        );
    }

    /// Spawn a minimal HTTP v2 mock relay storing sealed envelopes and recording ACKed IDs.
    async fn spawn_sealed_mock_relay() -> (
        String,
        Arc<Mutex<Vec<(String, String, String)>>>,
        Arc<Mutex<Vec<String>>>,
    ) {
        use axum::extract::State;
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use serde_json::{json, Value};

        #[derive(Clone)]
        struct RelayMockState {
            inbox: Arc<Mutex<Vec<(String, String, String)>>>,
            acked: Arc<Mutex<Vec<String>>>,
        }

        let inbox: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let acked: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let state = RelayMockState {
            inbox: Arc::clone(&inbox),
            acked: Arc::clone(&acked),
        };

        let app = Router::new()
            .route("/health", get(|| async { Json(json!({ "status": "ok" })) }))
            .route(
                "/v2/messages",
                get(|State(st): State<RelayMockState>| async move {
                    let msgs: Vec<Value> = st
                        .inbox
                        .lock()
                        .iter()
                        .map(|(id, from, payload)| {
                            json!({
                                "id": id,
                                "from": from,
                                "payload": payload,
                                "type": SEALED_PQ_V1_RELAY_TYPE,
                            })
                        })
                        .collect();
                    Json(json!({ "messages": msgs, "has_more": false }))
                }),
            )
            .route(
                "/v2/send",
                post(|| async { Json(json!({ "ok": true, "id": 1 })) }),
            )
            .route(
                "/v2/messages/ack-batch",
                post(
                    |State(st): State<RelayMockState>, Json(body): Json<Value>| async move {
                        let ids: Vec<String> = body
                            .get("ids")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let mut inbox = st.inbox.lock();
                        inbox.retain(|(id, _, _)| !ids.contains(id));
                        st.acked.lock().extend(ids.clone());
                        Json(json!({ "ok": true, "acked": ids.len() }))
                    },
                ),
            )
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), inbox, acked)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sealed_retry_after_tip_write_failure_persists_sender_tip_on_real_recv() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use layr0_core::crypto::sealed::seal_envelope;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        CustodyIdentity::create_and_persist(
            &lock,
            &crate::custody::InitIdentityOptions {
                host: "example.test".to_string(),
                path_segments: vec!["agents".to_string(), "recipient".to_string()],
                with_legacy_ed25519: true,
                accept_weak_custody: true,
                force: true,
                allowed_client_uids: Vec::new(),
            },
        )
        .unwrap();
        drop(lock);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let sender_x = *IdentityKeypair::generate().public_key();
        let mldsa_v1 = MlDsa65KeyPair::generate().unwrap();
        let mldsa_v2 = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let k3 = PreRotatedUpdateKey::generate();

        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            &format!("did:webvh:{{SCID}}:127.0.0.1%3A{port}:agents:retry-sender"),
            mldsa_v1.public_key(),
            sender_x.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (sender_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
        let state2 = build_v2_did_document_from_pubkeys_with_mlkem(
            &sender_did,
            mldsa_v2.public_key(),
            sender_x.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let e2 =
            create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();
        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2.clone()]).unwrap();

        let served = Arc::new(Mutex::new(jsonl_v2.clone()));
        let served_clone = Arc::clone(&served);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let body = served_clone.lock().clone().into_bytes();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let (relay_url, relay_inbox, relay_acked) = spawn_sealed_mock_relay().await;
        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{sender_did}\"]\n"),
        )
        .unwrap();

        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        cfg.relay_url = Some(relay_url.clone());
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        // Build a real sealed-pq-v1 envelope from the unpinned sender to this daemon.
        let (recip_did, recip_x, recip_mlkem) = {
            let id = daemon.identity.read().await;
            (
                id.did().to_string(),
                id.x25519_public_bytes(),
                id.mlkem768_public_bytes(),
            )
        };
        let env = seal_envelope(
            &sender_did,
            &mldsa_v2,
            SealedRecipient {
                did: &recip_did,
                x25519_pk: &recip_x,
                mlkem768_pk: &recip_mlkem,
            },
            b"first-contact-retry-payload",
            Utc::now().timestamp().max(0) as u64,
            DEFAULT_SEALED_TTL_SECS,
        )
        .unwrap();
        let payload_b64 = BASE64_STANDARD.encode(env.to_cbor().unwrap());
        relay_inbox
            .lock()
            .push(("msg-retry-1".to_string(), sender_did.clone(), payload_b64));

        // 1. Force first-contact tip write failure (read-only state_dir):
        //    real Recv MUST deliver 0 messages and leave envelope UNACKED on relay!
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let r1 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        match r1 {
            AgentResponse::Received { messages } => assert!(
                messages.is_empty(),
                "Recv must deliver 0 messages when first-contact tip write fails"
            ),
            other => panic!("expected Received, got {other:?}"),
        }
        assert!(
            relay_acked.lock().is_empty(),
            "envelope must stay unacked on relay after tip write failure"
        );
        assert!(
            daemon.sender_key_cache.lock().contains_key(&sender_did),
            "cache should hold verified keys + version_ids so retry exercises the cache-hit path"
        );

        // 2. Restore storage and retry real Recv (hitting sender_key_cache!):
        //    MUST deliver the 1 message, ACK it on relay, AND durably persist v2 in webvh_tips.cbor!
        let r2 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await;
        match r2 {
            AgentResponse::Received { messages } => {
                assert_eq!(messages.len(), 1);
                assert_eq!(messages[0].from_did, sender_did);
                assert_eq!(messages[0].payload, b"first-contact-retry-payload");
            }
            other => panic!("expected Received(1), got {other:?}"),
        }
        assert_eq!(*relay_acked.lock(), vec!["msg-retry-1".to_string()]);

        // Reload webvh_tips.cbor from disk independently to verify durable persistence!
        let reloaded = WebvhTipStore::load(dir.path()).unwrap();
        assert_eq!(
            reloaded.get(&sender_did),
            Some((2, e2.version_id.clone())),
            "cache-hit sealed retry MUST durably persist sender tip to webvh_tips.cbor"
        );

        // Restart daemon with directory serving rollback v1 -> MUST reject!
        *served.lock() = jsonl_v1;
        drop(daemon);
        let mut cfg2 = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg2.accept_weak_custody = true;
        cfg2.allow_insecure_local_relay = true;
        let daemon2 = AgentDaemon::start(cfg2).await.unwrap();
        let mut fetch_state = PollDidFetchState::default();
        assert!(matches!(
            daemon2
                .resolve_sender_mldsa65_keys(&sender_did, &mut fetch_state)
                .await,
            SenderKeyResolution::UntrustedOrInvalid(_)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn split_crash_and_0300_dir_quarantine_stale_keys_and_prevent_post_rename_drift() {
        use std::os::unix::fs::PermissionsExt;

        use layr0_core::crypto::pq::MlKem768DecapsulationKey;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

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

        let x_shared = *IdentityKeypair::generate().public_key();
        let (_, mlkem_v1) = MlKem768DecapsulationKey::generate().unwrap();
        let mldsa = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let k3 = PreRotatedUpdateKey::generate();

        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:split-peer",
            mldsa.public_key(),
            x_shared.as_bytes(),
            Some(&mlkem_v1),
            None,
            None,
            &[2, 1],
        );
        let (peer_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
        // v2 withdraws ML-KEM while keeping X25519.
        let state2 = build_v2_did_document_from_pubkeys_with_mlkem(
            &peer_did,
            mldsa.public_key(),
            x_shared.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let e2 =
            create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();
        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2.clone()]).unwrap();

        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{peer_did}\"]\n"),
        )
        .unwrap();

        let start_daemon = |state_dir: &Path| {
            let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.to_path_buf());
            cfg.accept_weak_custody = true;
            AgentDaemon::start(cfg)
        };

        let daemon = start_daemon(dir.path()).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        // Establish v1 (with mlkem_v1).
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x_shared.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: Some(BASE64_STANDARD.encode(mlkem_v1)),
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v1.clone(),
                            witness_json: None,
                        }),
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
        let v1_peers_cbor = fs::read(dir.path().join("peers.cbor")).unwrap();

        // Part A: Write/search-only (0o300) state_dir MUST fail BEFORE rename() so disk stays at v1!
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o300)).unwrap();
        let res_0300 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x_shared.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v2.clone(),
                        witness_json: None,
                    }),
                },
            )
            .await;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            matches!(&res_0300, AgentResponse::Error { code, .. } if code == "persistence_failed"),
            "0300 dir must fail closed with persistence_failed, got {res_0300:?}"
        );
        // Disk MUST still hold v1 (rename never happened before dir open failed!).
        let disk_tips = WebvhTipStore::load(dir.path()).unwrap();
        assert_eq!(
            disk_tips.get(&peer_did),
            Some((1, e1.version_id.clone())),
            "0300 dir must fail BEFORE renaming webvh_tips.cbor to v2"
        );

        // Part B: Simulate crash between renames (v2 in webvh_tips.cbor, v1 in peers.cbor):
        daemon
            .webvh_tips
            .check_and_persist(
                dir.path(),
                &peer_did,
                &[e1.version_id.clone(), e2.version_id.clone()],
                TipUpdateOptions {
                    peer_verified: true,
                    ..Default::default()
                },
                &HashSet::new(),
            )
            .unwrap();
        fs::write(dir.path().join("peers.cbor"), &v1_peers_cbor).unwrap();
        drop(daemon);

        // Restart daemon -> split peer MUST be quarantined (NOT loaded with stale v1 mlkem_v1)!
        let daemon = start_daemon(dir.path()).await.unwrap();
        assert!(
            !daemon.peers_by_did.lock().contains_key(&peer_did),
            "split-crash peer with stale v1 peers.cbor and v2 tip must be quarantined on startup"
        );
        // Manual reconnect with stale v1 ML-KEM MUST be rejected!
        let manual_stale = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x_shared.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: Some(BASE64_STANDARD.encode(mlkem_v1)),
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: None,
                },
            )
            .await;
        assert!(
            matches!(&manual_stale, AgentResponse::Error { code, .. } if code == "webvh_key_change_requires_log"),
            "quarantined split peer must reject manual Connect, got {manual_stale:?}"
        );
        // Verified v1 log MUST be rejected!
        let v1_retry = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x_shared.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: Some(BASE64_STANDARD.encode(mlkem_v1)),
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v1,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(
            matches!(&v1_retry, AgentResponse::Error { code, .. } if code == "webvh_pin_violation"),
            "quarantined split peer must reject v1 rollback, got {v1_retry:?}"
        );
        // Verified v2 log cleanly restores the peer with mlkem768_pub == None!
        let v2_restore = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x_shared.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v2,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(matches!(v2_restore, AgentResponse::Connected { .. }));
        assert_eq!(
            daemon
                .peers_by_did
                .lock()
                .get(&peer_did)
                .unwrap()
                .mlkem768_pub,
            None
        );
    }

    #[tokio::test]
    async fn deactivation_and_final_x25519_withdrawal_remove_peer_and_block_manual_reconnect() {
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, verify_did_log,
            PreRotatedUpdateKey, WebvhLogEntry, WebvhParameters,
        };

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

        // Peer A: deactivated at v2.
        let xa = *IdentityKeypair::generate().public_key();
        let mldsa_a = MlDsa65KeyPair::generate().unwrap();
        let ka1 = PreRotatedUpdateKey::generate();
        let ka2 = PreRotatedUpdateKey::generate();
        let state_a1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:deact-peer",
            mldsa_a.public_key(),
            xa.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (did_a, ea1, _) =
            create_initial_entry(&state_a1, ka1, &ka2, "2026-12-08T10:00:00Z", false, None)
                .unwrap();
        let deact_params = WebvhParameters {
            method: None,
            scid: None,
            update_keys: Some(vec![ka2.multikey()]),
            next_key_hashes: Some(vec![]),
            witness: None,
            watchers: None,
            portable: None,
            deactivated: Some(true),
            ttl: None,
        };
        let deact_hash_doc = serde_json::json!({
            "versionId": ea1.version_id,
            "versionTime": "2026-12-08T10:05:00Z",
            "parameters": deact_params,
            "state": ea1.state,
        });
        let deact_hash = layr0_sdk::webvh::compute_jcs_entry_hash(&deact_hash_doc).unwrap();
        let deact_vid = format!("2-{deact_hash}");
        let deact_sign_doc = serde_json::json!({
            "versionId": deact_vid,
            "versionTime": "2026-12-08T10:05:00Z",
            "parameters": deact_params,
            "state": ea1.state,
        });
        let deact_proof = serde_json::to_value(
            ka2.consume_to_sign(&deact_sign_doc, "2026-12-08T10:05:00Z")
                .unwrap(),
        )
        .unwrap();
        let ea2 = WebvhLogEntry {
            version_id: deact_vid,
            version_time: "2026-12-08T10:05:00Z".to_string(),
            parameters: deact_params,
            state: ea1.state.clone(),
            proof: vec![deact_proof],
        };
        let jsonl_a1 = serialize_did_jsonl(std::slice::from_ref(&ea1)).unwrap();
        let jsonl_a2 = serialize_did_jsonl(&[ea1.clone(), ea2.clone()]).unwrap();

        // Peer B: withdraws all X25519 keys at v2, then restores a new X25519 key at v3.
        let xb1 = *IdentityKeypair::generate().public_key();
        let xb3 = *IdentityKeypair::generate().public_key();
        let mldsa_b = MlDsa65KeyPair::generate().unwrap();
        let kb1 = PreRotatedUpdateKey::generate();
        let kb2 = PreRotatedUpdateKey::generate();
        let kb3 = PreRotatedUpdateKey::generate();
        let kb4 = PreRotatedUpdateKey::generate();
        let state_b1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:nox25519-peer",
            mldsa_b.public_key(),
            xb1.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (did_b, eb1, _) =
            create_initial_entry(&state_b1, kb1, &kb2, "2026-12-08T10:00:00Z", false, None)
                .unwrap();
        // v2 removes keyAgreement (zero active X25519 keys!).
        let mut state_b2 = eb1.state.clone();
        state_b2["keyAgreement"] = serde_json::json!([]);
        let eb2 = create_update_entry(
            &eb1.version_id,
            &state_b2,
            kb2,
            &kb3,
            "2026-12-08T10:05:00Z",
        )
        .unwrap();
        let state_b3 = build_v2_did_document_from_pubkeys_with_mlkem(
            &did_b,
            mldsa_b.public_key(),
            xb3.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let eb3 = create_update_entry(
            &eb2.version_id,
            &state_b3,
            kb3,
            &kb4,
            "2026-12-08T10:10:00Z",
        )
        .unwrap();
        let jsonl_b1 = serialize_did_jsonl(std::slice::from_ref(&eb1)).unwrap();
        let jsonl_b2 = serialize_did_jsonl(&[eb1.clone(), eb2.clone()]).unwrap();
        let jsonl_b3 = serialize_did_jsonl(&[eb1.clone(), eb2.clone(), eb3.clone()]).unwrap();

        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{did_a}\", \"{did_b}\"]\n"),
        )
        .unwrap();

        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        // Register both Peer A and Peer B at v1.
        for (did, xpk, jsonl) in [(&did_a, &xa, &jsonl_a1), (&did_b, &xb1, &jsonl_b1)] {
            assert!(matches!(
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::Connect {
                            peer_did: did.clone(),
                            peer_x25519_pub_b64: BASE64_STANDARD.encode(xpk.as_bytes()),
                            peer_wire_versions: vec![2, 1],
                            peer_addr: None,
                            peer_mlkem768_pub_b64: None,
                            peer_mldsa65_pub_b64: None,
                            peer_webvh_log: Some(WebvhLogBundle {
                                did_jsonl: jsonl.clone(),
                                witness_json: None,
                            }),
                        },
                    )
                    .await,
                AgentResponse::Connected { .. }
            ));
        }

        // Observe Peer A deactivation via `apply_verified_did_log`:
        let ver_a2 = verify_did_log(&did_a, &jsonl_a2, None, Utc::now().timestamp()).unwrap();
        assert!(ver_a2.is_deactivated());
        daemon
            .apply_verified_did_log(&did_a, &ver_a2, true)
            .unwrap();
        assert!(
            !daemon.peers_by_did.lock().contains_key(&did_a),
            "deactivated peer must be removed from peers_by_did"
        );
        assert!(
            daemon.webvh_tips.get_record(&did_a).unwrap().deactivated,
            "webvh_tips must persist deactivated=true"
        );
        let manual_a = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: did_a.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(xa.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: None,
                },
            )
            .await;
        assert!(
            matches!(&manual_a, AgentResponse::Error { code, .. } if code == "webvh_key_change_requires_log"),
            "deactivated peer must reject manual reconnect, got {manual_a:?}"
        );

        // Observe Peer B final X25519 withdrawal via `apply_verified_did_log`:
        let ver_b2 = verify_did_log(&did_b, &jsonl_b2, None, Utc::now().timestamp()).unwrap();
        assert!(ver_b2.current_x25519_keys().is_empty());
        daemon
            .apply_verified_did_log(&did_b, &ver_b2, true)
            .unwrap();
        assert!(
            !daemon.peers_by_did.lock().contains_key(&did_b),
            "peer with zero active X25519 keys must be removed from peers_by_did"
        );
        let manual_b = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: did_b.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(xb1.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: None,
                },
            )
            .await;
        assert!(
            matches!(&manual_b, AgentResponse::Error { code, .. } if code == "webvh_key_change_requires_log"),
            "X25519-withdrawn peer must reject manual reconnect, got {manual_b:?}"
        );

        // Signed v3 adding a new active X25519 key cleanly restores Peer B!
        let restore_b3 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: did_b.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(xb3.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_b3,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(matches!(restore_b3, AgentResponse::Connected { .. }));
        assert_eq!(
            daemon.peers_by_did.lock().get(&did_b).unwrap().x25519_pub,
            xb3
        );
    }

    #[tokio::test]
    async fn transient_witness_500_leaves_sealed_mail_unacked_then_delivers_once_on_200() {
        use std::sync::atomic::AtomicBool;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use layr0_core::crypto::sealed::seal_envelope;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, serialize_did_jsonl, sign_eddsa_jcs_2022, PreRotatedUpdateKey,
            WitnessDescriptor, WitnessFileEntry, WitnessParameter,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        CustodyIdentity::create_and_persist(
            &lock,
            &crate::custody::InitIdentityOptions {
                host: "example.test".to_string(),
                path_segments: vec!["agents".to_string(), "recipient".to_string()],
                with_legacy_ed25519: true,
                accept_weak_custody: true,
                force: true,
                allowed_client_uids: Vec::new(),
            },
        )
        .unwrap();
        drop(lock);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let w1 = SigningIdentity::generate();
        let wp = WitnessParameter {
            threshold: 1,
            witnesses: vec![WitnessDescriptor {
                id: w1.to_did_key(),
                weight: 1,
            }],
        };
        let sender_x = *IdentityKeypair::generate().public_key();
        let sender_mldsa = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            &format!("did:webvh:{{SCID}}:127.0.0.1%3A{port}:agents:wit-sender"),
            sender_mldsa.public_key(),
            sender_x.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (sender_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, Some(wp))
                .unwrap();
        let jsonl = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let wit_doc = serde_json::json!({ "versionId": e1.version_id });
        let wit_proof = serde_json::to_value(
            sign_eddsa_jcs_2022(&w1, &wit_doc, "2026-12-08T10:00:01Z").unwrap(),
        )
        .unwrap();
        let witness_json = serde_json::to_string(&vec![WitnessFileEntry {
            version_id: e1.version_id.clone(),
            proof: vec![wit_proof],
        }])
        .unwrap();

        let witness_down = Arc::new(AtomicBool::new(true));
        let wd_clone = Arc::clone(&witness_down);
        let lb = jsonl.into_bytes();
        let wb = witness_json.into_bytes();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let lb = lb.clone();
                let wb = wb.clone();
                let wd = Arc::clone(&wd_clone);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let (status, body) = match path {
                        "/agents/wit-sender/did.jsonl" => ("200 OK", lb),
                        "/agents/wit-sender/did-witness.json" => {
                            if wd.load(Ordering::SeqCst) {
                                ("500 Internal Server Error", b"witness outage".to_vec())
                            } else {
                                ("200 OK", wb)
                            }
                        }
                        _ => ("404 Not Found", b"nope".to_vec()),
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let (relay_url, relay_inbox, relay_acked) = spawn_sealed_mock_relay().await;
        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{sender_did}\"]\n"),
        )
        .unwrap();

        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        cfg.relay_url = Some(relay_url);
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        let (recip_did, recip_x, recip_mlkem) = {
            let id = daemon.identity.read().await;
            (
                id.did().to_string(),
                id.x25519_public_bytes(),
                id.mlkem768_public_bytes(),
            )
        };
        let env = seal_envelope(
            &sender_did,
            &sender_mldsa,
            SealedRecipient {
                did: &recip_did,
                x25519_pk: &recip_x,
                mlkem768_pk: &recip_mlkem,
            },
            b"witness-outage-surviving-mail",
            Utc::now().timestamp().max(0) as u64,
            DEFAULT_SEALED_TTL_SECS,
        )
        .unwrap();
        relay_inbox.lock().push((
            "msg-wit-500".to_string(),
            sender_did.clone(),
            BASE64_STANDARD.encode(env.to_cbor().unwrap()),
        ));

        // 1. Witness returns HTTP 500 -> 0 delivered AND 0 ACKed (mail NOT discarded!).
        match daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await
        {
            AgentResponse::Received { messages } => assert!(messages.is_empty()),
            other => panic!("expected Received(0), got {other:?}"),
        }
        assert!(
            relay_acked.lock().is_empty(),
            "transient witness HTTP 500 MUST leave sealed mail unacked on relay"
        );
        assert_eq!(relay_inbox.lock().len(), 1);

        // 2. Witness recovers to HTTP 200 -> next poll delivers the mail EXACTLY ONCE & ACKs it!
        witness_down.store(false, Ordering::SeqCst);
        match daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await
        {
            AgentResponse::Received { messages } => {
                assert_eq!(messages.len(), 1);
                assert_eq!(messages[0].from_did, sender_did);
                assert_eq!(messages[0].payload, b"witness-outage-surviving-mail");
            }
            other => panic!("expected Received(1), got {other:?}"),
        }
        assert_eq!(*relay_acked.lock(), vec!["msg-wit-500".to_string()]);

        // 3. Subsequent poll delivers 0 messages (exact-once).
        match daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await
        {
            AgentResponse::Received { messages } => assert!(messages.is_empty()),
            other => panic!("expected Received(0), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn strict_cbor_schema_and_explicit_manual_provenance() {
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, serialize_did_jsonl, verify_did_log, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();

        // 1. webvh_tips.cbor with unsupported version 123 and missing `tips` field MUST fail!
        #[derive(Serialize)]
        struct BadTipFile {
            version: u8,
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&BadTipFile { version: 123 }, &mut buf).unwrap();
        fs::write(dir.path().join("webvh_tips.cbor"), &buf).unwrap();
        assert!(
            WebvhTipStore::load(dir.path()).is_err(),
            "webvh_tips.cbor with version 123 and missing tips MUST fail closed"
        );
        fs::remove_file(dir.path().join("webvh_tips.cbor")).unwrap();

        // 2. peers.cbor strict schema checks: bad version, duplicate DID, bad key, Manual+seq.
        let sm = SessionManager::new(IdentityKeypair::generate());
        let good_x = BASE64_STANDARD.encode(IdentityKeypair::generate().public_key().as_bytes());
        let bad_cases = [
            PersistedPeerState {
                version: 123,
                pins: vec![],
                v2_handshake_counter: 0,
                peers: vec![],
            },
            PersistedPeerState {
                version: 1,
                pins: vec![],
                v2_handshake_counter: 0,
                peers: vec![
                    PersistedPeerBookEntry {
                        did: ALICE.to_string(),
                        x25519_pub_b64: good_x.clone(),
                        mlkem768_pub_b64: None,
                        mldsa65_pub_b64: None,
                        wire_version: WIRE_VERSION_2,
                        addr: None,
                        key_source: PeerKeySource::Manual,
                        last_webvh_seq: None,
                        last_webvh_version_id: None,
                    },
                    PersistedPeerBookEntry {
                        did: ALICE.to_string(),
                        x25519_pub_b64: good_x.clone(),
                        mlkem768_pub_b64: None,
                        mldsa65_pub_b64: None,
                        wire_version: WIRE_VERSION_2,
                        addr: None,
                        key_source: PeerKeySource::Manual,
                        last_webvh_seq: None,
                        last_webvh_version_id: None,
                    },
                ],
            },
            PersistedPeerState {
                version: 1,
                pins: vec![],
                v2_handshake_counter: 0,
                peers: vec![PersistedPeerBookEntry {
                    did: ALICE.to_string(),
                    x25519_pub_b64: "not-base64!!!".to_string(),
                    mlkem768_pub_b64: None,
                    mldsa65_pub_b64: None,
                    wire_version: WIRE_VERSION_2,
                    addr: None,
                    key_source: PeerKeySource::Manual,
                    last_webvh_seq: None,
                    last_webvh_version_id: None,
                }],
            },
            PersistedPeerState {
                version: 1,
                pins: vec![],
                v2_handshake_counter: 0,
                peers: vec![PersistedPeerBookEntry {
                    did: ALICE.to_string(),
                    x25519_pub_b64: good_x,
                    mlkem768_pub_b64: None,
                    mldsa65_pub_b64: None,
                    wire_version: WIRE_VERSION_2,
                    addr: None,
                    key_source: PeerKeySource::Manual,
                    last_webvh_seq: Some(1),
                    last_webvh_version_id: Some(format!(
                        "1-{}",
                        layr0_sdk::webvh::sha256_multihash_b58(b"x")
                    )),
                }],
            },
        ];
        for (i, state) in bad_cases.iter().enumerate() {
            let mut b = Vec::new();
            ciborium::into_writer(state, &mut b).unwrap();
            fs::write(dir.path().join("peers.cbor"), &b).unwrap();
            assert!(
                load_persisted_peers(dir.path(), &sm).is_err(),
                "strict schema case {i} MUST be rejected"
            );
        }
        fs::remove_file(dir.path().join("peers.cbor")).unwrap();

        // 3. Explicit manual provenance: observing an active log for a manual peer MUST NOT
        //    silently promote it to VerifiedWebvhLog or attach last_webvh_seq across restart!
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

        let x_log = *IdentityKeypair::generate().public_key();
        let x_manual = *IdentityKeypair::generate().public_key();
        let mldsa = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:manual-prov",
            mldsa.public_key(),
            x_log.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (peer_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
        let jsonl = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();

        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{peer_did}\"]\n"),
        )
        .unwrap();
        let start_daemon = |state_dir: &Path| {
            let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.to_path_buf());
            cfg.accept_weak_custody = true;
            AgentDaemon::start(cfg)
        };

        let daemon = start_daemon(dir.path()).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x_manual.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: None,
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
        let ver = verify_did_log(&peer_did, &jsonl, None, Utc::now().timestamp()).unwrap();
        daemon
            .apply_verified_did_log(&peer_did, &ver, true)
            .unwrap();
        drop(daemon);

        let daemon = start_daemon(dir.path()).await.unwrap();
        let book = daemon.peers_by_did.lock();
        let entry = book.get(&peer_did).unwrap();
        assert_eq!(entry.key_source, PeerKeySource::Manual);
        assert_eq!(entry.last_webvh_seq, None);
        assert_eq!(entry.x25519_pub, x_manual);
        assert_eq!(daemon.webvh_tips.get(&peer_did), Some((1, e1.version_id)));
    }

    /// Helper: build a valid signed v2 deactivation `WebvhLogEntry` extending `prev`.
    fn make_deactivated_v2_entry(
        prev: &layr0_sdk::webvh::WebvhLogEntry,
        update_key: layr0_sdk::webvh::PreRotatedUpdateKey,
        timestamp: &str,
    ) -> layr0_sdk::webvh::WebvhLogEntry {
        use layr0_sdk::webvh::{compute_jcs_entry_hash, WebvhLogEntry, WebvhParameters};
        let params = WebvhParameters {
            method: None,
            scid: None,
            update_keys: Some(vec![update_key.multikey()]),
            next_key_hashes: Some(vec![]),
            witness: None,
            watchers: None,
            portable: None,
            deactivated: Some(true),
            ttl: None,
        };
        let hash_doc = serde_json::json!({
            "versionId": prev.version_id,
            "versionTime": timestamp,
            "parameters": params,
            "state": prev.state,
        });
        let hash = compute_jcs_entry_hash(&hash_doc).unwrap();
        let vid = format!("2-{hash}");
        let sign_doc = serde_json::json!({
            "versionId": vid,
            "versionTime": timestamp,
            "parameters": params,
            "state": prev.state,
        });
        let proof = serde_json::to_value(update_key.consume_to_sign(&sign_doc, timestamp).unwrap())
            .unwrap();
        WebvhLogEntry {
            version_id: vid,
            version_time: timestamp.to_string(),
            parameters: params,
            state: prev.state.clone(),
            proof: vec![proof],
        }
    }

    /// P1 #1 Round-3 regression test: verified v2 deactivation or final X25519 withdrawal MUST
    /// be durably committed through the shared retirement path BEFORE returning an error across
    /// `Connect`, `EnsurePeer`, AND `Recv` live signing-key lookup, while malformed or forked
    /// revocations make zero mutation.
    #[tokio::test]
    async fn revocation_and_x25519_withdrawal_commit_on_connect_ensure_peer_and_recv_lookup() {
        use layr0_core::crypto::sealed::seal_envelope;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");

        let init_daemon_dir = |dir: &Path, policy: &str| {
            let lock = StateDirLock::acquire(dir).unwrap();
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
            fs::write(dir.join("policy.toml"), policy).unwrap();
        };

        // --- Part A: Connect receives valid v2 deactivation for registered v1 peer ---
        {
            let dir = tempfile::tempdir().unwrap();
            let x1 = *IdentityKeypair::generate().public_key();
            let mldsa = MlDsa65KeyPair::generate().unwrap();
            let k1 = PreRotatedUpdateKey::generate();
            let k2 = PreRotatedUpdateKey::generate();
            let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
                "did:webvh:{SCID}:example.test:agents:r3-connect-deact",
                mldsa.public_key(),
                x1.as_bytes(),
                None,
                None,
                None,
                &[2, 1],
            );
            let (peer_did, e1, _) =
                create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None)
                    .unwrap();
            let e2_deact = make_deactivated_v2_entry(&e1, k2, "2026-12-08T10:05:00Z");
            let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
            let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2_deact.clone()]).unwrap();

            init_daemon_dir(dir.path(), &format!("allowed_peers = [\"{peer_did}\"]\n"));
            let start = |p: &Path| {
                let mut cfg = AgentDaemonConfig::for_state_dir(p.to_path_buf());
                cfg.accept_weak_custody = true;
                AgentDaemon::start(cfg)
            };
            let daemon = start(dir.path()).await.unwrap();
            let creds = PeerCredentials {
                pid: 0,
                uid: daemon.daemon_uid,
                gid: 0,
            };

            // Register signed v1.
            assert!(matches!(
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::Connect {
                            peer_did: peer_did.clone(),
                            peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                            peer_wire_versions: vec![2, 1],
                            peer_addr: None,
                            peer_mlkem768_pub_b64: None,
                            peer_mldsa65_pub_b64: None,
                            peer_webvh_log: Some(WebvhLogBundle {
                                did_jsonl: jsonl_v1.clone(),
                                witness_json: None,
                            }),
                        },
                    )
                    .await,
                AgentResponse::Connected { .. }
            ));

            // Malformed log MUST fail closed with zero mutation.
            let bad = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: "{not valid jsonl".to_string(),
                            witness_json: None,
                        }),
                    },
                )
                .await;
            assert!(matches!(bad, AgentResponse::Error { .. }));
            assert!(daemon.peers_by_did.lock().contains_key(&peer_did));

            // Valid v2 deactivation on Connect MUST reject AND durably retire the peer!
            let deact_resp = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v2,
                            witness_json: None,
                        }),
                    },
                )
                .await;
            assert!(
                matches!(&deact_resp, AgentResponse::Error { code, .. } if code == "invalid_webvh_log"),
                "deactivated v2 Connect must return invalid_webvh_log, got {deact_resp:?}"
            );
            assert!(!daemon.peers_by_did.lock().contains_key(&peer_did));
            drop(daemon);

            // Restart: v2 deactivation persisted; manual reconnect MUST fail closed.
            let daemon = start(dir.path()).await.unwrap();
            let tip = daemon.webvh_tips.get_record(&peer_did).unwrap();
            assert!(tip.deactivated && tip.protected && tip.last_seq == 2);
            let manual = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: None,
                    },
                )
                .await;
            assert!(
                matches!(&manual, AgentResponse::Error { code, .. } if code == "webvh_key_change_requires_log"),
                "manual reconnect after Connect deactivation must fail, got {manual:?}"
            );
        }

        // --- Part B: EnsurePeer receives valid v2 withdrawing final X25519 key ---
        {
            let dir = tempfile::tempdir().unwrap();
            let x1 = *IdentityKeypair::generate().public_key();
            let mldsa = MlDsa65KeyPair::generate().unwrap();
            let k1 = PreRotatedUpdateKey::generate();
            let k2 = PreRotatedUpdateKey::generate();
            let k3 = PreRotatedUpdateKey::generate();
            let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
                "did:webvh:{SCID}:example.test:agents:r3-ensure-nox",
                mldsa.public_key(),
                x1.as_bytes(),
                None,
                None,
                None,
                &[2, 1],
            );
            let (peer_did, e1, _) =
                create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None)
                    .unwrap();
            let mut state2 = e1.state.clone();
            if let Some(vms) = state2
                .get_mut("verificationMethod")
                .and_then(|v| v.as_array_mut())
            {
                vms.retain(|vm| {
                    vm.get("id").and_then(|v| v.as_str()) != Some(&format!("{peer_did}#key-x25519"))
                });
            }
            if let Some(obj) = state2.as_object_mut() {
                obj.insert("keyAgreement".to_string(), serde_json::json!([]));
            }
            let e2_nox =
                create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z")
                    .unwrap();
            let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
            let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2_nox.clone()]).unwrap();

            init_daemon_dir(dir.path(), &format!("allowed_peers = [\"{peer_did}\"]\n"));
            let start = |p: &Path| {
                let mut cfg = AgentDaemonConfig::for_state_dir(p.to_path_buf());
                cfg.accept_weak_custody = true;
                AgentDaemon::start(cfg)
            };
            let daemon = start(dir.path()).await.unwrap();
            let creds = PeerCredentials {
                pid: 0,
                uid: daemon.daemon_uid,
                gid: 0,
            };

            assert!(matches!(
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::Connect {
                            peer_did: peer_did.clone(),
                            peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                            peer_wire_versions: vec![2, 1],
                            peer_addr: None,
                            peer_mlkem768_pub_b64: None,
                            peer_mldsa65_pub_b64: None,
                            peer_webvh_log: Some(WebvhLogBundle {
                                did_jsonl: jsonl_v1,
                                witness_json: None,
                            }),
                        },
                    )
                    .await,
                AgentResponse::Connected { .. }
            ));

            let ensure_resp = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::EnsurePeer {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v2,
                            witness_json: None,
                        }),
                    },
                )
                .await;
            assert!(
                matches!(&ensure_resp, AgentResponse::Error { code, .. } if code == "webvh_key_mismatch"),
                "EnsurePeer with X25519-withdrawn v2 must reject, got {ensure_resp:?}"
            );
            assert!(!daemon.peers_by_did.lock().contains_key(&peer_did));
            drop(daemon);

            let daemon = start(dir.path()).await.unwrap();
            let tip = daemon.webvh_tips.get_record(&peer_did).unwrap();
            assert!(!tip.deactivated && tip.protected && tip.last_seq == 2);
            let manual = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: None,
                    },
                )
                .await;
            assert!(
                matches!(&manual, AgentResponse::Error { code, .. } if code == "webvh_key_change_requires_log"),
                "manual reconnect after EnsurePeer X25519 withdrawal must fail, got {manual:?}"
            );
        }

        // --- Part C: Registered X25519-only peer sees signed v2 deactivation during live Recv ---
        {
            let dir = tempfile::tempdir().unwrap();
            let did_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let did_port = did_listener.local_addr().unwrap().port();
            let x1 = *IdentityKeypair::generate().public_key();
            let mldsa = MlDsa65KeyPair::generate().unwrap();
            let k1 = PreRotatedUpdateKey::generate();
            let k2 = PreRotatedUpdateKey::generate();
            let mut state1 = build_v2_did_document_from_pubkeys_with_mlkem(
                &format!("did:webvh:{{SCID}}:127.0.0.1%3A{did_port}:agents:r3-recv-deact"),
                mldsa.public_key(),
                x1.as_bytes(),
                None,
                None,
                None,
                &[2, 1],
            );
            // Strip ML-DSA-65 from v1 so registered peer is X25519-only (`mldsa65_pub: None`).
            if let Some(vms) = state1
                .get_mut("verificationMethod")
                .and_then(|v| v.as_array_mut())
            {
                vms.retain(|vm| {
                    !vm.get("id")
                        .and_then(|v| v.as_str())
                        .is_some_and(|id| id.contains("mldsa"))
                });
            }
            if let Some(obj) = state1.as_object_mut() {
                obj.insert("authentication".to_string(), serde_json::json!([]));
                obj.insert("assertionMethod".to_string(), serde_json::json!([]));
            }
            let (peer_did, e1, _) =
                create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None)
                    .unwrap();
            let e2_deact = make_deactivated_v2_entry(&e1, k2, "2026-12-08T10:05:00Z");
            let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
            let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2_deact.clone()]).unwrap();

            let served_jsonl = Arc::new(Mutex::new(jsonl_v2));
            let served_for_srv = Arc::clone(&served_jsonl);
            let _did_srv = tokio::spawn(async move {
                use axum::{routing::get, Router};
                let app = Router::new().route(
                    "/agents/r3-recv-deact/did.jsonl",
                    get(move || {
                        let s = Arc::clone(&served_for_srv);
                        async move { s.lock().clone() }
                    }),
                );
                let _ = axum::serve(did_listener, app).await;
            });

            let (relay_url, relay_inbox, _relay_acked) = spawn_sealed_mock_relay().await;
            init_daemon_dir(
                dir.path(),
                &format!(
                    "allowed_peers = [\"{peer_did}\"]\nallowed_relay_urls = [\"{relay_url}\"]\n"
                ),
            );
            let start = |p: &Path| {
                let mut cfg = AgentDaemonConfig::for_state_dir(p.to_path_buf());
                cfg.accept_weak_custody = true;
                cfg.allow_insecure_local_relay = true;
                AgentDaemon::start(cfg)
            };
            let daemon = start(dir.path()).await.unwrap();
            let creds = PeerCredentials {
                pid: 0,
                uid: daemon.daemon_uid,
                gid: 0,
            };
            // Register X25519-only signed v1 peer before connecting the sealed mock relay.
            assert!(matches!(
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::Connect {
                            peer_did: peer_did.clone(),
                            peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                            peer_wire_versions: vec![2, 1],
                            peer_addr: None,
                            peer_mlkem768_pub_b64: None,
                            peer_mldsa65_pub_b64: None,
                            peer_webvh_log: Some(WebvhLogBundle {
                                did_jsonl: jsonl_v1,
                                witness_json: None,
                            }),
                        },
                    )
                    .await,
                AgentResponse::Connected { .. }
            ));
            assert!(daemon
                .peers_by_did
                .lock()
                .get(&peer_did)
                .unwrap()
                .mldsa65_pub
                .is_none());

            assert!(matches!(
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::ConnectRelay {
                            relay_url: relay_url.clone(),
                        },
                    )
                    .await,
                AgentResponse::RelayConnected { .. }
            ));

            let (recip_did, recip_x, recip_mlkem) = {
                let id = daemon.identity.read().await;
                (
                    id.did().to_string(),
                    id.x25519_public_bytes(),
                    id.mlkem768_public_bytes(),
                )
            };
            let env = seal_envelope(
                &peer_did,
                &mldsa,
                SealedRecipient {
                    did: &recip_did,
                    x25519_pk: &recip_x,
                    mlkem768_pk: &recip_mlkem,
                },
                b"sealed-from-deactivated-x25519-only-peer",
                Utc::now().timestamp().max(0) as u64,
                DEFAULT_SEALED_TTL_SECS,
            )
            .unwrap();
            relay_inbox.lock().push((
                "msg-recv-deact".to_string(),
                peer_did.clone(),
                BASE64_STANDARD.encode(env.to_cbor().unwrap()),
            ));

            // Real Recv fetches signed v2 deactivation, rejects the message, AND retires peer!
            let recv_resp = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Recv {
                        max_messages: Some(10),
                    },
                )
                .await;
            assert!(
                matches!(&recv_resp, AgentResponse::Received { messages } if messages.is_empty()),
                "Recv from deactivated peer must deliver 0 messages, got {recv_resp:?}"
            );
            assert!(!daemon.peers_by_did.lock().contains_key(&peer_did));
            drop(daemon);

            // Restart: deactivation persisted; manual reconnect MUST fail closed.
            let daemon = start(dir.path()).await.unwrap();
            let tip = daemon.webvh_tips.get_record(&peer_did).unwrap();
            assert!(tip.deactivated && tip.protected && tip.last_seq == 2);
            let manual = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: None,
                    },
                )
                .await;
            assert!(
                matches!(&manual, AgentResponse::Error { code, .. } if code == "webvh_key_change_requires_log"),
                "manual reconnect after Recv deactivation must fail, got {manual:?}"
            );
        }
    }

    /// P1 #2 Round-3 regression test: removing a deactivated or X25519-withdrawn peer from
    /// `peers_by_did` MUST NOT expose its tip to capacity eviction; 4,095 synthetic records +
    /// another verified Connect MUST NOT evict the disabled peer's tip, and full-protected capacity
    /// MUST fail closed instead of evicting protected tips.
    #[tokio::test]
    async fn tip_store_eviction_preserves_disabled_and_quarantined_peers_at_capacity() {
        use crate::agent::webvh_tips::{PersistedWebvhTip, MAX_PERSISTED_WEBVH_TIPS};
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, serialize_did_jsonl, sha256_multihash_b58, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::tempdir().unwrap();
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

        let x_rev = *IdentityKeypair::generate().public_key();
        let mldsa_rev = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:evict-revoked",
            mldsa_rev.public_key(),
            x_rev.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (revoked_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
        let e2_deact = make_deactivated_v2_entry(&e1, k2, "2026-12-08T10:05:00Z");
        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2_deact.clone()]).unwrap();

        let x_other = *IdentityKeypair::generate().public_key();
        let mldsa_other = MlDsa65KeyPair::generate().unwrap();
        let ok1 = PreRotatedUpdateKey::generate();
        let ok2 = PreRotatedUpdateKey::generate();
        let other_state = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:evict-other",
            mldsa_other.public_key(),
            x_other.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (other_did, oe1, _) =
            create_initial_entry(&other_state, ok1, &ok2, "2026-12-08T10:00:00Z", false, None)
                .unwrap();
        let other_jsonl = serialize_did_jsonl(std::slice::from_ref(&oe1)).unwrap();

        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{revoked_did}\", \"{other_did}\"]\n"),
        )
        .unwrap();

        let start = |p: &Path| {
            let mut cfg = AgentDaemonConfig::for_state_dir(p.to_path_buf());
            cfg.accept_weak_custody = true;
            AgentDaemon::start(cfg)
        };
        let daemon = start(dir.path()).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        // 1. Register v1, then deactivate at v2 (peer removed from peers_by_did, protected tip kept).
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: revoked_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x_rev.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v1.clone(),
                            witness_json: None,
                        }),
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
        let _ = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: revoked_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x_rev.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v2,
                        witness_json: None,
                    }),
                },
            )
            .await;
        let revoked_tip = daemon.webvh_tips.get_record(&revoked_did).unwrap();
        assert!(revoked_tip.deactivated && revoked_tip.protected);
        drop(daemon);

        // 2. Pack webvh_tips.cbor to MAX_PERSISTED_WEBVH_TIPS (4,096) with revoked_did as the
        //    OLDEST entry (updated_at_unix = 1) beside 4,095 newer ordinary synthetic tips.
        #[derive(Serialize)]
        struct RawTipFile {
            version: u8,
            tips: Vec<PersistedWebvhTip>,
        }
        let mut tips = Vec::with_capacity(MAX_PERSISTED_WEBVH_TIPS);
        tips.push(PersistedWebvhTip {
            updated_at_unix: 1,
            ..revoked_tip
        });
        for i in 0..(MAX_PERSISTED_WEBVH_TIPS - 1) {
            let scid = sha256_multihash_b58(format!("synth-sender-{i}").as_bytes());
            let hash = sha256_multihash_b58(format!("synth-vid-{i}").as_bytes());
            tips.push(PersistedWebvhTip {
                did: format!("did:webvh:{scid}:example.test:agents:s{i}"),
                last_seq: 1,
                last_version_id: format!("1-{hash}"),
                updated_at_unix: 10_000 + i as i64,
                deactivated: false,
                protected: false,
                peer_verified: false,
                transport_revoked: false,
                pending_signing_key_removal: false,
            });
        }
        let mut raw = Vec::new();
        ciborium::into_writer(&RawTipFile { version: 1, tips }, &mut raw).unwrap();
        fs::write(dir.path().join("webvh_tips.cbor"), &raw).unwrap();

        // 3. Restart and trigger one unrelated verified Connect (forces capacity eviction).
        let daemon = start(dir.path()).await.unwrap();
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: other_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x_other.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: other_jsonl,
                            witness_json: None,
                        }),
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
        drop(daemon);

        // 4. Restart again: revoked_did's tip MUST NOT have been evicted; both manual reconnect
        //    and signed v1 rollback MUST remain rejected!
        let daemon = start(dir.path()).await.unwrap();
        let survived = daemon
            .webvh_tips
            .get_record(&revoked_did)
            .expect("protected disabled peer tip MUST survive capacity eviction");
        assert!(survived.deactivated && survived.protected && survived.last_seq == 2);

        let manual = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: revoked_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x_rev.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: None,
                },
            )
            .await;
        assert!(
            matches!(&manual, AgentResponse::Error { code, .. } if code == "webvh_key_change_requires_log"),
            "manual reconnect for disabled peer must still fail after eviction pressure, got {manual:?}"
        );
        let rollback = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: revoked_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x_rev.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v1,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(
            matches!(&rollback, AgentResponse::Error { code, .. } if code == "webvh_pin_violation"),
            "signed v1 rollback for disabled peer must still fail after eviction pressure, got {rollback:?}"
        );
        drop(daemon);

        // 5. All 4,096 slots protected -> new ordinary admission MUST fail closed!
        let full_dir = tempfile::tempdir().unwrap();
        let mut all_protected = Vec::with_capacity(MAX_PERSISTED_WEBVH_TIPS);
        for i in 0..MAX_PERSISTED_WEBVH_TIPS {
            let scid = sha256_multihash_b58(format!("prot-did-{i}").as_bytes());
            let hash = sha256_multihash_b58(format!("prot-vid-{i}").as_bytes());
            all_protected.push(PersistedWebvhTip {
                did: format!("did:webvh:{scid}:example.test:agents:p{i}"),
                last_seq: 1,
                last_version_id: format!("1-{hash}"),
                updated_at_unix: 100 + i as i64,
                deactivated: false,
                protected: true,
                peer_verified: false,
                transport_revoked: false,
                pending_signing_key_removal: false,
            });
        }
        let mut full_raw = Vec::new();
        ciborium::into_writer(
            &RawTipFile {
                version: 1,
                tips: all_protected,
            },
            &mut full_raw,
        )
        .unwrap();
        fs::write(full_dir.path().join("webvh_tips.cbor"), &full_raw).unwrap();
        let full_store = WebvhTipStore::load(full_dir.path()).unwrap();
        let extra_scid = sha256_multihash_b58(b"overflow-ordinary");
        let extra_did = format!("did:webvh:{extra_scid}:example.test:agents:overflow");
        let extra_vid = format!("1-{}", sha256_multihash_b58(b"overflow-vid"));
        let res = full_store.check_and_persist(
            full_dir.path(),
            &extra_did,
            &[extra_vid],
            TipUpdateOptions::default(),
            &HashSet::new(),
        );
        assert!(
            matches!(res, Err(WebvhTipError::PersistenceFailed(_))),
            "all-protected tip store must reject new ordinary admissions fail-closed, got {res:?}"
        );
    }

    /// P1 #3 Round-3 regression test: pairing an original `Manual` peer snapshot (carrying v1
    /// ML-KEM) with the signed v2 tip from its first verified upgrade (where v2 removed ML-KEM)
    /// MUST quarantine the interrupted upgrade on startup and block manual reconnect carrying the
    /// withdrawn ML-KEM key until a verified v2 bundle reconciles it cleanly.
    #[tokio::test]
    async fn interrupted_first_verified_upgrade_of_manual_peer_quarantines_withdrawn_mlkem() {
        use layr0_core::crypto::pq::MlKem768DecapsulationKey;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::tempdir().unwrap();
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

        let x_shared = *IdentityKeypair::generate().public_key();
        let (_, mlkem_v1) = MlKem768DecapsulationKey::generate().unwrap();
        let mldsa = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let k3 = PreRotatedUpdateKey::generate();

        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:r3-manual-upg",
            mldsa.public_key(),
            x_shared.as_bytes(),
            Some(&mlkem_v1),
            None,
            None,
            &[2, 1],
        );
        let (peer_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
        let state2 = build_v2_did_document_from_pubkeys_with_mlkem(
            &peer_did,
            mldsa.public_key(),
            x_shared.as_bytes(),
            None, // v2 withdraws ML-KEM-768
            None,
            None,
            &[2, 1],
        );
        let e2 =
            create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();
        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2.clone()]).unwrap();

        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{peer_did}\"]\n"),
        )
        .unwrap();
        let start = |p: &Path| {
            let mut cfg = AgentDaemonConfig::for_state_dir(p.to_path_buf());
            cfg.accept_weak_custody = true;
            AgentDaemon::start(cfg)
        };

        let daemon = start(dir.path()).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        // 1. Register as a Manual peer with v1 ML-KEM and snapshot `peers.cbor`.
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x_shared.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: Some(BASE64_STANDARD.encode(mlkem_v1)),
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: None,
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
        let manual_peers_snapshot = fs::read(dir.path().join("peers.cbor")).unwrap();

        // 2. Perform first verified upgrade to v2 (which writes `peer_verified = true` to
        //    `webvh_tips.cbor` and removes ML-KEM in `peers.cbor`).
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x_shared.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v2.clone(),
                            witness_json: None,
                        }),
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
        drop(daemon);

        // 3. Model crash between the two renames: restore the pre-upgrade `Manual` peers.cbor
        //    snapshot alongside the v2 `webvh_tips.cbor`!
        fs::write(dir.path().join("peers.cbor"), &manual_peers_snapshot).unwrap();

        // 4. Restart: MUST quarantine the incomplete manual upgrade (do NOT restore v1 ML-KEM!).
        let daemon = start(dir.path()).await.unwrap();
        assert!(
            !daemon.peers_by_did.lock().contains_key(&peer_did),
            "interrupted first verified upgrade of Manual peer MUST be quarantined on startup"
        );

        // Unchanged manual reconnect carrying the withdrawn v1 ML-KEM MUST be rejected!
        let manual_retry = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x_shared.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: Some(BASE64_STANDARD.encode(mlkem_v1)),
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: None,
                },
            )
            .await;
        assert!(
            matches!(&manual_retry, AgentResponse::Error { code, .. } if code == "webvh_key_change_requires_log"),
            "manual reconnect after interrupted upgrade must fail closed, got {manual_retry:?}"
        );

        // Signed v1 rollback MUST be rejected!
        let v1_rollback = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x_shared.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: Some(BASE64_STANDARD.encode(mlkem_v1)),
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v1,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(
            matches!(&v1_rollback, AgentResponse::Error { code, .. } if code == "webvh_pin_violation"),
            "signed v1 rollback must fail closed, got {v1_rollback:?}"
        );

        // Verified v2 bundle reconciles and repairs cleanly with ML-KEM cleared to None!
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x_shared.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v2,
                            witness_json: None,
                        }),
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
        let book = daemon.peers_by_did.lock();
        let entry = book.get(&peer_did).unwrap();
        assert_eq!(entry.key_source, PeerKeySource::VerifiedWebvhLog);
        assert_eq!(entry.last_webvh_seq, Some(2));
        assert_eq!(entry.mlkem768_pub, None);
    }

    /// P1 #4 & P2 #6 Round-3 regression test:
    /// - Part A (P1 #4): Loopback witness sends HTTP 200 headers and stalls the body past the
    ///   3 s fetch timeout -> first `Recv` delivers 0 messages and leaves mail UNACKED -> witness
    ///   recovers -> next `Recv` delivers the message exactly once and ACKs it.
    /// - Part B (P2 #6): 3 rapid consecutive `Recv` calls during a witness HTTP 500 outage do
    ///   NOT burn strikes or ACK the message -> 4th `Recv` after recovery delivers it once!
    #[tokio::test]
    async fn witness_stalled_body_after_200_headers_and_rapid_500_polling_preserve_sealed_mail() {
        use layr0_core::crypto::sealed::seal_envelope;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, serialize_did_jsonl, sign_eddsa_jcs_2022, PreRotatedUpdateKey,
            WitnessDescriptor, WitnessFileEntry, WitnessParameter,
        };
        use std::sync::atomic::AtomicU8;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::tempdir().unwrap();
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

        let did_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let did_port = did_listener.local_addr().unwrap().port();

        let witness_signer = SigningIdentity::generate();
        let witness_param = WitnessParameter {
            threshold: 1,
            witnesses: vec![WitnessDescriptor {
                id: witness_signer.to_did_key(),
                weight: 1,
            }],
        };
        let sender_x = *IdentityKeypair::generate().public_key();
        let sender_mldsa = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            &format!("did:webvh:{{SCID}}:127.0.0.1%3A{did_port}:agents:r3-stall"),
            sender_mldsa.public_key(),
            sender_x.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (sender_did, e1, _) = create_initial_entry(
            &state1,
            k1,
            &k2,
            "2026-12-08T10:00:00Z",
            false,
            Some(witness_param),
        )
        .unwrap();
        let jsonl = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let witness_doc = serde_json::json!({ "versionId": e1.version_id });
        let proof = serde_json::to_value(
            sign_eddsa_jcs_2022(&witness_signer, &witness_doc, "2026-12-08T10:00:01Z").unwrap(),
        )
        .unwrap();
        let valid_witness_json = serde_json::to_string(&vec![WitnessFileEntry {
            version_id: e1.version_id.clone(),
            proof: vec![proof],
        }])
        .unwrap();

        // Mode: 0 = stall body after HTTP 200 headers, 1 = HTTP 500, 2 = valid HTTP 200.
        let mode = Arc::new(AtomicU8::new(0));
        let mode_srv = Arc::clone(&mode);
        let jsonl_bytes = jsonl.into_bytes();
        let wit_bytes = valid_witness_json.into_bytes();
        let _did_srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = did_listener.accept().await else {
                    break;
                };
                let mode_srv = Arc::clone(&mode_srv);
                let jsonl_bytes = jsonl_bytes.clone();
                let wit_bytes = wit_bytes.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    if path == "/agents/r3-stall/did.jsonl" {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            jsonl_bytes.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&jsonl_bytes).await;
                        let _ = stream.shutdown().await;
                    } else if path == "/agents/r3-stall/did-witness.json" {
                        match mode_srv.load(Ordering::SeqCst) {
                            0 => {
                                // Send HTTP 200 headers immediately, then stall body > 5 s.
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    wit_bytes.len()
                                );
                                let _ = stream.write_all(head.as_bytes()).await;
                                let _ = stream.flush().await;
                                tokio::time::sleep(std::time::Duration::from_secs(7)).await;
                            }
                            1 => {
                                let body = b"temporary outage";
                                let head = format!(
                                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = stream.write_all(head.as_bytes()).await;
                                let _ = stream.write_all(body).await;
                                let _ = stream.shutdown().await;
                            }
                            _ => {
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    wit_bytes.len()
                                );
                                let _ = stream.write_all(head.as_bytes()).await;
                                let _ = stream.write_all(&wit_bytes).await;
                                let _ = stream.shutdown().await;
                            }
                        }
                    }
                });
            }
        });

        let (relay_url, relay_inbox, relay_acked) = spawn_sealed_mock_relay().await;
        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{sender_did}\"]\nallowed_relay_urls = [\"{relay_url}\"]\n"),
        )
        .unwrap();

        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::ConnectRelay {
                        relay_url: relay_url.clone(),
                    },
                )
                .await,
            AgentResponse::RelayConnected { .. }
        ));

        let (recip_did, recip_x, recip_mlkem) = {
            let id = daemon.identity.read().await;
            (
                id.did().to_string(),
                id.x25519_public_bytes(),
                id.mlkem768_public_bytes(),
            )
        };

        // Part A (P1 #4): Stalled body after HTTP 200 headers -> unacked, then recovered -> delivered once!
        let env1 = seal_envelope(
            &sender_did,
            &sender_mldsa,
            SealedRecipient {
                did: &recip_did,
                x25519_pk: &recip_x,
                mlkem768_pk: &recip_mlkem,
            },
            b"stalled-body-surviving-mail",
            Utc::now().timestamp().max(0) as u64,
            DEFAULT_SEALED_TTL_SECS,
        )
        .unwrap();
        relay_inbox.lock().push((
            "msg-wit-stall".to_string(),
            sender_did.clone(),
            BASE64_STANDARD.encode(env1.to_cbor().unwrap()),
        ));

        let r1 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await;
        assert!(matches!(&r1, AgentResponse::Received { messages } if messages.is_empty()));
        assert!(
            relay_acked.lock().is_empty(),
            "stalled witness body after 200 headers MUST NOT ACK the sealed envelope!"
        );
        assert_eq!(relay_inbox.lock().len(), 1);

        // Recover -> delivers exactly once and ACKs.
        mode.store(2, Ordering::SeqCst);
        let r2 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await;
        match r2 {
            AgentResponse::Received { messages } => {
                assert_eq!(messages.len(), 1);
                assert_eq!(messages[0].payload, b"stalled-body-surviving-mail");
            }
            other => panic!("expected 1 delivered message after recovery, got {other:?}"),
        }
        assert_eq!(*relay_acked.lock(), vec!["msg-wit-stall".to_string()]);

        // Part B (P2 #6): Clear sender_key_cache, switch to HTTP 500, poll 3 times rapidly ->
        // MUST stay unacked across all 3 rapid polls, then deliver once on 4th poll after recovery!
        daemon.sender_key_cache.lock().clear();
        relay_acked.lock().clear();
        mode.store(1, Ordering::SeqCst);

        let env2 = seal_envelope(
            &sender_did,
            &sender_mldsa,
            SealedRecipient {
                did: &recip_did,
                x25519_pk: &recip_x,
                mlkem768_pk: &recip_mlkem,
            },
            b"rapid-poll-surviving-mail",
            Utc::now().timestamp().max(0) as u64,
            DEFAULT_SEALED_TTL_SECS,
        )
        .unwrap();
        relay_inbox.lock().push((
            "msg-wit-rapid-500".to_string(),
            sender_did.clone(),
            BASE64_STANDARD.encode(env2.to_cbor().unwrap()),
        ));

        for poll_idx in 1..=3 {
            let r = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Recv {
                        max_messages: Some(10),
                    },
                )
                .await;
            assert!(
                matches!(&r, AgentResponse::Received { messages } if messages.is_empty()),
                "rapid poll {poll_idx} during HTTP 500 must deliver 0 messages"
            );
            assert!(
                relay_acked.lock().is_empty(),
                "rapid poll {poll_idx} within witness cooldown MUST NOT ACK valid sealed mail; acked={:?} audit={}",
                *relay_acked.lock(),
                fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default()
            );
        }

        // 4th poll after witness recovers delivers exactly once and ACKs!
        mode.store(2, Ordering::SeqCst);
        let r4 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await;
        match r4 {
            AgentResponse::Received { messages } => {
                assert_eq!(messages.len(), 1);
                assert_eq!(messages[0].payload, b"rapid-poll-surviving-mail");
            }
            other => panic!("expected 1 delivered message on 4th poll, got {other:?}"),
        }
        assert_eq!(*relay_acked.lock(), vec!["msg-wit-rapid-500".to_string()]);
    }

    /// P3 #7 & P2 #5 Round-3 / Round-5 regression test: trailing bytes after valid CBOR payloads
    /// MUST be rejected fail-closed in both `webvh_tips.cbor` and `peers.cbor`, and a queued
    /// `Connect` that has ALREADY passed the outer freeze guard MUST be rejected by the inner
    /// commit-lock freeze check when `persistence_quarantined` is set while it waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cbor_trailing_bytes_rejected_and_persistence_freeze_enforced() {
        use layr0_core::identity::IdentityKeypair;
        use layr0_sdk::webvh::sha256_multihash_b58;

        let dir = tempfile::tempdir().unwrap();

        // 1. Valid `webvh_tips.cbor` + trailing 0xff byte -> rejected fail-closed.
        let store = WebvhTipStore::load(dir.path()).unwrap();
        let scid = sha256_multihash_b58(b"trailing-tip");
        let did = format!("did:webvh:{scid}:example.test:agents:trail");
        let vid = format!("1-{}", sha256_multihash_b58(b"trailing-vid"));
        store
            .check_and_persist(
                dir.path(),
                &did,
                &[vid],
                TipUpdateOptions::default(),
                &HashSet::new(),
            )
            .unwrap();
        let tips_path = dir.path().join("webvh_tips.cbor");
        let mut tip_bytes = fs::read(&tips_path).unwrap();
        tip_bytes.push(0xff);
        fs::write(&tips_path, &tip_bytes).unwrap();
        let err = WebvhTipStore::load(dir.path()).err().unwrap();
        assert!(
            err.to_string().contains("trailing byte"),
            "webvh_tips.cbor trailing byte must be rejected, got: {err}"
        );
        fs::remove_file(&tips_path).unwrap();

        // 2. Valid `peers.cbor` + trailing 0xff byte -> rejected fail-closed.
        let sm = SessionManager::new(IdentityKeypair::generate());
        let valid_state = PersistedPeerState {
            version: 1,
            pins: vec![],
            v2_handshake_counter: 0,
            peers: vec![],
        };
        let mut peer_bytes = Vec::new();
        ciborium::into_writer(&valid_state, &mut peer_bytes).unwrap();
        peer_bytes.push(0xff);
        fs::write(dir.path().join("peers.cbor"), &peer_bytes).unwrap();
        let peer_err = load_persisted_peers(dir.path(), &sm).err().unwrap();
        assert!(
            peer_err.to_string().contains("trailing byte"),
            "peers.cbor trailing byte must be rejected, got: {peer_err}"
        );
        fs::remove_file(dir.path().join("peers.cbor")).unwrap();

        // 3. P3 #5: Deterministic queued-writer persistence freeze test. Hold `peers_persist_lock`,
        //    queue real `op_connect` (v2) and `persist_peers` writers behind it, flip
        //    `persistence_quarantined = true` while holding the lock, release the lock, and assert
        //    both queued writers fail closed and NEITHER `peers.cbor` nor `webvh_tips.cbor` changes!
        use layr0_core::identity::MlDsa65KeyPair;
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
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

        let x1 = *IdentityKeypair::generate().public_key();
        let x2 = *IdentityKeypair::generate().public_key();
        let mldsa = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let k3 = PreRotatedUpdateKey::generate();
        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:freeze-peer",
            mldsa.public_key(),
            x1.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (peer_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
        let state2 = build_v2_did_document_from_pubkeys_with_mlkem(
            &peer_did,
            mldsa.public_key(),
            x2.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let e2 =
            create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();
        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2 = serialize_did_jsonl(&[e1, e2]).unwrap();

        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{peer_did}\"]\n"),
        )
        .unwrap();
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        let daemon = Arc::new(AgentDaemon::start(cfg).await.unwrap());
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v1,
                            witness_json: None,
                        }),
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
        let peers_before = fs::read(dir.path().join("peers.cbor")).unwrap();
        let tips_before = fs::read(dir.path().join("webvh_tips.cbor")).unwrap();

        // Hold the shared commit lock on a dedicated thread so the multi-thread Tokio runtime
        // genuinely polls `connect_task` past the outer freeze check (`persistence_quarantined ==
        // false`) right up to the rendezvous hook before `peers_persist_lock.lock()`, then flip
        // `persistence_quarantined = true` BEFORE releasing the commit lock!
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let d_hold = Arc::clone(&daemon);
        let holder_thread = std::thread::spawn(move || {
            let _guard = d_hold.peers_persist_lock.lock();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            d_hold.persistence_quarantined.store(true, Ordering::SeqCst);
        });
        locked_rx.recv().unwrap();

        let entered = Arc::new(Notify::new());
        *daemon.connect_before_commit_lock_notify.lock() = Some(Arc::clone(&entered));
        let d_connect = Arc::clone(&daemon);
        let did_for_task = peer_did.clone();
        let connect_task = tokio::spawn(async move {
            d_connect
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: did_for_task,
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x2.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v2,
                            witness_json: None,
                        }),
                    },
                )
                .await
        });
        // Deterministic rendezvous: proves `connect_task` ALREADY passed the outer freeze guard
        // AND finished `verify_and_bind_rpc_webvh`, and is now entering `peers_persist_lock.lock()`.
        entered.notified().await;
        let d_persist = Arc::clone(&daemon);
        let persist_task = std::thread::spawn(move || d_persist.persist_peers());
        tokio::time::sleep(Duration::from_millis(25)).await;
        release_tx.send(()).unwrap();
        holder_thread.join().unwrap();
        *daemon.connect_before_commit_lock_notify.lock() = None;

        let connect_resp = connect_task.await.unwrap();
        assert!(
            matches!(&connect_resp, AgentResponse::Error { code, .. } if code == "persistence_failed"),
            "queued Connect writer must observe inside-lock freeze, got {connect_resp:?}"
        );
        assert!(
            persist_task.join().unwrap().is_err(),
            "queued persist_peers writer must observe inside-lock freeze"
        );
        assert_eq!(
            fs::read(dir.path().join("peers.cbor")).unwrap(),
            peers_before,
            "peers.cbor must NOT change after persistence freeze"
        );
        assert_eq!(
            fs::read(dir.path().join("webvh_tips.cbor")).unwrap(),
            tips_before,
            "webvh_tips.cbor must NOT change after persistence freeze"
        );
    }

    /// P1 #2 Round-4 regression test: a quarantined peer (v1 `peers.cbor` + v2 `webvh_tips.cbor`)
    /// MUST commit later verified v3 final X25519 withdrawal via `Connect` / `EnsurePeer`,
    /// rejecting signed v2 after restart while allowing verified v4 restoring X25519.
    #[tokio::test]
    async fn quarantined_peer_commits_later_v3_x25519_withdrawal_and_blocks_v2_replay() {
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::tempdir().unwrap();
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

        let x1 = *IdentityKeypair::generate().public_key();
        let x2 = *IdentityKeypair::generate().public_key();
        let x4 = *IdentityKeypair::generate().public_key();
        let mldsa = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let k3 = PreRotatedUpdateKey::generate();
        let k4 = PreRotatedUpdateKey::generate();
        let k5 = PreRotatedUpdateKey::generate();

        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:r4-quar-v3",
            mldsa.public_key(),
            x1.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (peer_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
        let state2 = build_v2_did_document_from_pubkeys_with_mlkem(
            &peer_did,
            mldsa.public_key(),
            x2.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let e2 =
            create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();
        let mut state3 = e2.state.clone();
        if let Some(vms) = state3
            .get_mut("verificationMethod")
            .and_then(|v| v.as_array_mut())
        {
            vms.retain(|vm| {
                vm.get("id").and_then(|v| v.as_str()) != Some(&format!("{peer_did}#key-x25519"))
            });
        }
        if let Some(obj) = state3.as_object_mut() {
            obj.insert("keyAgreement".to_string(), serde_json::json!([]));
        }
        let e3 =
            create_update_entry(&e2.version_id, &state3, k3, &k4, "2026-12-08T10:10:00Z").unwrap();
        let state4 = build_v2_did_document_from_pubkeys_with_mlkem(
            &peer_did,
            mldsa.public_key(),
            x4.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let e4 =
            create_update_entry(&e3.version_id, &state4, k4, &k5, "2026-12-08T10:15:00Z").unwrap();

        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2.clone()]).unwrap();
        let jsonl_v3 = serialize_did_jsonl(&[e1.clone(), e2.clone(), e3.clone()]).unwrap();
        let jsonl_v4 = serialize_did_jsonl(&[e1, e2, e3, e4]).unwrap();

        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{peer_did}\"]\n"),
        )
        .unwrap();
        let start = |p: &Path| {
            let mut cfg = AgentDaemonConfig::for_state_dir(p.to_path_buf());
            cfg.accept_weak_custody = true;
            AgentDaemon::start(cfg)
        };

        // 1. Register v1, snapshot peers.cbor, advance to v2, then restore v1 peers.cbor next to
        //    v2 webvh_tips.cbor to produce a genuine quarantined peer on restart.
        let daemon = start(dir.path()).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v1,
                            witness_json: None,
                        }),
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
        let v1_peers = fs::read(dir.path().join("peers.cbor")).unwrap();
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x2.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v2.clone(),
                            witness_json: None,
                        }),
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
        drop(daemon);
        fs::write(dir.path().join("peers.cbor"), &v1_peers).unwrap();

        // 2. Restart: peer is quarantined (not in `peers_by_did`). Submit verified v3 final
        //    X25519 withdrawal via `EnsurePeer` -> MUST advance disk tip to protected v3!
        let daemon = start(dir.path()).await.unwrap();
        assert!(!daemon.peers_by_did.lock().contains_key(&peer_did));
        let v3_resp = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::EnsurePeer {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x2.as_bytes()),
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v3,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(
            matches!(&v3_resp, AgentResponse::Error { code, .. } if code == "webvh_key_mismatch"),
            "v3 X25519 withdrawal on quarantined peer must return webvh_key_mismatch, got {v3_resp:?}"
        );
        drop(daemon);

        // 3. Restart: protected v3 is on disk; signed v2 MUST be rejected, verified v4 MUST succeed!
        let daemon = start(dir.path()).await.unwrap();
        let tip = daemon.webvh_tips.get_record(&peer_did).unwrap();
        assert!(tip.last_seq == 3 && tip.protected && !tip.deactivated);
        let v2_replay = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x2.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v2,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(
            matches!(&v2_replay, AgentResponse::Error { code, .. } if code == "webvh_pin_violation"),
            "signed v2 must be rejected after v3 withdrawal on quarantined peer, got {v2_replay:?}"
        );
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x4.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v4,
                            witness_json: None,
                        }),
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
    }

    /// P2 #3 Round-4 regression test: mixed outage (witness 500 -> log 503 -> immediate 3rd Recv
    /// hitting negative cache with zero HTTP requests) MUST keep the per-envelope cooldown and
    /// never ACK valid sealed mail, then deliver exactly once upon recovery.
    #[tokio::test]
    async fn mixed_witness_500_log_503_and_negative_cache_preserve_sealed_mail() {
        use layr0_core::crypto::sealed::seal_envelope;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, serialize_did_jsonl, sign_eddsa_jcs_2022, PreRotatedUpdateKey,
            WitnessDescriptor, WitnessFileEntry, WitnessParameter,
        };
        use std::sync::atomic::{AtomicU8, AtomicUsize};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::tempdir().unwrap();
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

        let did_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let did_port = did_listener.local_addr().unwrap().port();
        let witness_signer = SigningIdentity::generate();
        let witness_param = WitnessParameter {
            threshold: 1,
            witnesses: vec![WitnessDescriptor {
                id: witness_signer.to_did_key(),
                weight: 1,
            }],
        };
        let sender_x = *IdentityKeypair::generate().public_key();
        let sender_mldsa = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            &format!("did:webvh:{{SCID}}:127.0.0.1%3A{did_port}:agents:r4-mixed"),
            sender_mldsa.public_key(),
            sender_x.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (sender_did, e1, _) = create_initial_entry(
            &state1,
            k1,
            &k2,
            "2026-12-08T10:00:00Z",
            false,
            Some(witness_param),
        )
        .unwrap();
        let jsonl = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let witness_doc = serde_json::json!({ "versionId": e1.version_id });
        let proof = serde_json::to_value(
            sign_eddsa_jcs_2022(&witness_signer, &witness_doc, "2026-12-08T10:00:01Z").unwrap(),
        )
        .unwrap();
        let valid_witness_json = serde_json::to_string(&vec![WitnessFileEntry {
            version_id: e1.version_id.clone(),
            proof: vec![proof],
        }])
        .unwrap();

        // Mode: 0 = log 200 + witness 500, 1 = log 503, 2 = log 200 + witness 200.
        let mode = Arc::new(AtomicU8::new(0));
        let http_hits = Arc::new(AtomicUsize::new(0));
        let mode_srv = Arc::clone(&mode);
        let hits_srv = Arc::clone(&http_hits);
        let jsonl_bytes = jsonl.into_bytes();
        let wit_bytes = valid_witness_json.into_bytes();
        let _did_srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = did_listener.accept().await else {
                    break;
                };
                let mode_srv = Arc::clone(&mode_srv);
                let hits_srv = Arc::clone(&hits_srv);
                let jsonl_bytes = jsonl_bytes.clone();
                let wit_bytes = wit_bytes.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let cur = mode_srv.load(Ordering::SeqCst);
                    let (status, body): (&str, &[u8]) = match (cur, path) {
                        (1, "/agents/r4-mixed/did.jsonl") => {
                            ("503 Service Unavailable", b"log down")
                        }
                        (0, "/agents/r4-mixed/did-witness.json") => {
                            ("500 Internal Server Error", b"witness down")
                        }
                        (_, "/agents/r4-mixed/did.jsonl") => ("200 OK", &jsonl_bytes),
                        (_, "/agents/r4-mixed/did-witness.json") => ("200 OK", &wit_bytes),
                        _ => ("404 Not Found", b"not found"),
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let (relay_url, relay_inbox, relay_acked) = spawn_sealed_mock_relay().await;
        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{sender_did}\"]\nallowed_relay_urls = [\"{relay_url}\"]\n"),
        )
        .unwrap();
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::ConnectRelay {
                        relay_url: relay_url.clone(),
                    },
                )
                .await,
            AgentResponse::RelayConnected { .. }
        ));

        let (recip_did, recip_x, recip_mlkem) = {
            let id = daemon.identity.read().await;
            (
                id.did().to_string(),
                id.x25519_public_bytes(),
                id.mlkem768_public_bytes(),
            )
        };
        let env = seal_envelope(
            &sender_did,
            &sender_mldsa,
            SealedRecipient {
                did: &recip_did,
                x25519_pk: &recip_x,
                mlkem768_pk: &recip_mlkem,
            },
            b"mixed-outage-surviving-mail",
            Utc::now().timestamp().max(0) as u64,
            DEFAULT_SEALED_TTL_SECS,
        )
        .unwrap();
        relay_inbox.lock().push((
            "msg-mixed-1".to_string(),
            sender_did.clone(),
            BASE64_STANDARD.encode(env.to_cbor().unwrap()),
        ));

        // Poll 1: Witness HTTP 500 -> enters witness cooldown, unacked.
        let r1 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await;
        assert!(matches!(&r1, AgentResponse::Received { messages } if messages.is_empty()));
        assert!(relay_acked.lock().is_empty());

        // Poll 2: Log HTTP 503 -> populates negative cache, stays in witness cooldown, unacked.
        mode.store(1, Ordering::SeqCst);
        let r2 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await;
        assert!(matches!(&r2, AgentResponse::Received { messages } if messages.is_empty()));
        assert!(relay_acked.lock().is_empty());

        // Poll 3 (immediate): hits negative cache -> ZERO new HTTP hits AND STILL unacked!
        let hits_before_p3 = http_hits.load(Ordering::SeqCst);
        let r3 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await;
        assert!(matches!(&r3, AgentResponse::Received { messages } if messages.is_empty()));
        assert_eq!(
            http_hits.load(Ordering::SeqCst),
            hits_before_p3,
            "negative cache hit must issue zero HTTP requests"
        );
        assert!(
            relay_acked.lock().is_empty(),
            "negative-cache hit during mixed witness/log outage MUST NOT ACK sealed mail"
        );

        // Poll 4: server recovers (after negative cache expires/clears) -> delivers ONCE and ACKs!
        mode.store(2, Ordering::SeqCst);
        daemon.sender_key_cache.lock().clear();
        let r4 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await;
        match r4 {
            AgentResponse::Received { messages } => {
                assert_eq!(messages.len(), 1);
                assert_eq!(messages[0].payload, b"mixed-outage-surviving-mail");
            }
            other => panic!("expected 1 delivered message after mixed recovery, got {other:?}"),
        }
        assert_eq!(*relay_acked.lock(), vec!["msg-mixed-1".to_string()]);
    }

    /// P2 #4 Round-4 regression test: explicit transport update (`Connect` / `ObserveWebvhLog`)
    /// submitting a verified v2 final X25519 withdrawal for an existing `Manual` peer MUST retire
    /// the withdrawn manual transport key and block manual reuse before & after restart, while
    /// unrelated delegation observations still preserve independent `Manual` provenance.
    #[tokio::test]
    async fn explicit_transport_withdrawal_retires_manual_peer_while_delegation_preserves_manual() {
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, verify_did_log,
            PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::tempdir().unwrap();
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

        let x_manual = *IdentityKeypair::generate().public_key();
        let mldsa = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let k3 = PreRotatedUpdateKey::generate();
        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:r4-manual-nox",
            mldsa.public_key(),
            x_manual.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (peer_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
        let mut state2 = e1.state.clone();
        if let Some(vms) = state2
            .get_mut("verificationMethod")
            .and_then(|v| v.as_array_mut())
        {
            vms.retain(|vm| {
                vm.get("id").and_then(|v| v.as_str()) != Some(&format!("{peer_did}#key-x25519"))
            });
        }
        if let Some(obj) = state2.as_object_mut() {
            obj.insert("keyAgreement".to_string(), serde_json::json!([]));
        }
        let e2 =
            create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();
        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2 = serialize_did_jsonl(&[e1, e2]).unwrap();

        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{peer_did}\"]\n"),
        )
        .unwrap();
        let start = |p: &Path| {
            let mut cfg = AgentDaemonConfig::for_state_dir(p.to_path_buf());
            cfg.accept_weak_custody = true;
            AgentDaemon::start(cfg)
        };
        let daemon = start(dir.path()).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        // 1. Register as explicit Manual peer.
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x_manual.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: None,
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));

        // 2. Unrelated delegation observation (active v1) preserves Manual provenance.
        let ver_v1 = verify_did_log(&peer_did, &jsonl_v1, None, Utc::now().timestamp()).unwrap();
        daemon
            .apply_verified_did_log(&peer_did, &ver_v1, true)
            .unwrap();
        assert_eq!(
            daemon
                .peers_by_did
                .lock()
                .get(&peer_did)
                .unwrap()
                .key_source,
            PeerKeySource::Manual
        );

        // 3. Explicit transport update (`Connect` with verified v2 withdrawing all X25519 keys)
        //    MUST retire the withdrawn Manual peer and protect v2!
        let withdraw_resp = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x_manual.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v2,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(
            matches!(&withdraw_resp, AgentResponse::Error { code, .. } if code == "webvh_key_mismatch"),
            "explicit v2 X25519 withdrawal must reject, got {withdraw_resp:?}"
        );
        assert!(!daemon.peers_by_did.lock().contains_key(&peer_did));

        // Manual reuse BEFORE restart MUST be rejected!
        let manual_before = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x_manual.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: None,
                },
            )
            .await;
        assert!(
            matches!(&manual_before, AgentResponse::Error { code, .. } if code == "webvh_key_change_requires_log"),
            "manual reuse after explicit X25519 withdrawal must fail before restart, got {manual_before:?}"
        );
        drop(daemon);

        // Restart: protected v2 tip persists and manual reuse AFTER restart MUST be rejected!
        let daemon = start(dir.path()).await.unwrap();
        let tip = daemon.webvh_tips.get_record(&peer_did).unwrap();
        assert!(tip.last_seq == 2 && tip.protected);
        let manual_after = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x_manual.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: None,
                },
            )
            .await;
        assert!(
            matches!(&manual_after, AgentResponse::Error { code, .. } if code == "webvh_key_change_requires_log"),
            "manual reuse after explicit X25519 withdrawal must fail after restart, got {manual_after:?}"
        );
    }

    /// P1 #2 Round-5 regression test: an authenticated unregistered sender that persisted a v1
    /// tip via sealed `Recv` MUST advance and protect its tip on explicit `ObserveWebvhLog`
    /// carrying verified v2 final X25519 withdrawal so signed v1 fails after restart and verified
    /// v3 restoring X25519 succeeds (while truly unknown first-contact DIDs remain read-only).
    #[tokio::test]
    async fn authenticated_unregistered_sender_commits_explicit_x25519_withdrawal_and_blocks_v1_replay(
    ) {
        use layr0_core::crypto::sealed::seal_envelope;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::tempdir().unwrap();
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

        let did_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let did_port = did_listener.local_addr().unwrap().port();
        let x1 = *IdentityKeypair::generate().public_key();
        let x3 = *IdentityKeypair::generate().public_key();
        let mldsa = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let k3 = PreRotatedUpdateKey::generate();
        let k4 = PreRotatedUpdateKey::generate();

        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            &format!("did:webvh:{{SCID}}:127.0.0.1%3A{did_port}:agents:r5-unreg"),
            mldsa.public_key(),
            x1.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (sender_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();

        let mut state2 = e1.state.clone();
        if let Some(vms) = state2
            .get_mut("verificationMethod")
            .and_then(|v| v.as_array_mut())
        {
            vms.retain(|vm| {
                vm.get("id").and_then(|v| v.as_str()) != Some(&format!("{sender_did}#key-x25519"))
            });
        }
        if let Some(obj) = state2.as_object_mut() {
            obj.insert("keyAgreement".to_string(), serde_json::json!([]));
        }
        let e2 =
            create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();

        let state3 = build_v2_did_document_from_pubkeys_with_mlkem(
            &sender_did,
            mldsa.public_key(),
            x3.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let e3 =
            create_update_entry(&e2.version_id, &state3, k3, &k4, "2026-12-08T10:10:00Z").unwrap();

        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2.clone()]).unwrap();
        let jsonl_v3 = serialize_did_jsonl(&[e1, e2, e3]).unwrap();

        let served = Arc::new(Mutex::new(jsonl_v1.clone()));
        let served_srv = Arc::clone(&served);
        let _did_srv = tokio::spawn(async move {
            use axum::{routing::get, Router};
            let app = Router::new().route(
                "/agents/r5-unreg/did.jsonl",
                get(move || {
                    let s = Arc::clone(&served_srv);
                    async move { s.lock().clone() }
                }),
            );
            let _ = axum::serve(did_listener, app).await;
        });

        let (relay_url, relay_inbox, _relay_acked) = spawn_sealed_mock_relay().await;
        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{sender_did}\"]\nallowed_relay_urls = [\"{relay_url}\"]\n"),
        )
        .unwrap();
        let start = |p: &Path| {
            let mut cfg = AgentDaemonConfig::for_state_dir(p.to_path_buf());
            cfg.accept_weak_custody = true;
            cfg.allow_insecure_local_relay = true;
            AgentDaemon::start(cfg)
        };
        let daemon = start(dir.path()).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::ConnectRelay {
                        relay_url: relay_url.clone(),
                    },
                )
                .await,
            AgentResponse::RelayConnected { .. }
        ));

        // 1. Receive a valid sealed message from the UNREGISTERED v1 sender -> persists v1 tip.
        let (recip_did, recip_x, recip_mlkem) = {
            let id = daemon.identity.read().await;
            (
                id.did().to_string(),
                id.x25519_public_bytes(),
                id.mlkem768_public_bytes(),
            )
        };
        let env = seal_envelope(
            &sender_did,
            &mldsa,
            SealedRecipient {
                did: &recip_did,
                x25519_pk: &recip_x,
                mlkem768_pk: &recip_mlkem,
            },
            b"unregistered-v1-authenticated",
            Utc::now().timestamp().max(0) as u64,
            DEFAULT_SEALED_TTL_SECS,
        )
        .unwrap();
        relay_inbox.lock().push((
            "msg-r5-unreg".to_string(),
            sender_did.clone(),
            BASE64_STANDARD.encode(env.to_cbor().unwrap()),
        ));
        let r = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await;
        assert!(matches!(&r, AgentResponse::Received { messages } if messages.len() == 1));
        assert!(!daemon.peers_by_did.lock().contains_key(&sender_did));
        let v1_tip = daemon.webvh_tips.get_record(&sender_did).unwrap();
        assert!(v1_tip.last_seq == 1 && !v1_tip.protected);

        // 2. Submit explicit `ObserveWebvhLog` with verified v2 withdrawing all X25519 keys ->
        //    MUST advance & protect the authenticated sender tip to v2!
        let obs = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::ObserveWebvhLog {
                    peer_did: sender_did.clone(),
                    peer_webvh_log: WebvhLogBundle {
                        did_jsonl: jsonl_v2,
                        witness_json: None,
                    },
                },
            )
            .await;
        assert!(
            matches!(&obs, AgentResponse::WebvhLogObserved { retired: true, .. }),
            "explicit v2 X25519 withdrawal for authenticated unregistered sender must retire/protect tip, got {obs:?}"
        );
        drop(daemon);

        // 3. Restart: protected v2 tip persists; signed v1 registration MUST fail closed, and
        //    verified v3 restoring X25519 MUST succeed!
        let daemon = start(dir.path()).await.unwrap();
        let v2_tip = daemon.webvh_tips.get_record(&sender_did).unwrap();
        assert!(v2_tip.last_seq == 2 && v2_tip.protected && !v2_tip.deactivated);

        let v1_replay = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: sender_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v1,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(
            matches!(&v1_replay, AgentResponse::Error { code, .. } if code == "webvh_pin_violation"),
            "signed v1 registration after explicit v2 X25519 withdrawal must fail, got {v1_replay:?}"
        );

        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: sender_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x3.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v3,
                            witness_json: None,
                        }),
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
    }

    /// Round 6 P1 #1 regression:
    /// Authenticated unregistered sender (`Recv` persisted unprotected v1 tip) -> verified v2
    /// keeps X25519 and withdraws the final ML-DSA-65 signing key -> BOTH `ObserveWebvhLog`
    /// (MCP/CLI path) AND live `Recv` lookup advance and protect the v2 tip so restarting with
    /// v1 served rejects stale-key mail and v1 registration, keeps X25519 transport usable, keeps
    /// unknown first-contact DIDs read-only, and allows verified v3 restoring a signer to recover.
    #[tokio::test]
    async fn unregistered_sender_signing_key_withdrawal_persists_via_observe_and_live_recv() {
        use layr0_core::crypto::sealed::seal_envelope;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");

        fn strip_mldsa_from_doc(doc: &serde_json::Value) -> serde_json::Value {
            let mut stripped = doc.clone();
            let keep_ids: HashSet<String> = stripped
                .get("keyAgreement")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(vms) = stripped
                .get_mut("verificationMethod")
                .and_then(|v| v.as_array_mut())
            {
                vms.retain(|vm| {
                    vm.get("id")
                        .and_then(|v| v.as_str())
                        .is_some_and(|id| keep_ids.contains(id))
                });
            }
            if let Some(obj) = stripped.as_object_mut() {
                obj.insert("authentication".to_string(), serde_json::json!([]));
                obj.insert("assertionMethod".to_string(), serde_json::json!([]));
            }
            stripped
        }

        for via_live_recv in [false, true] {
            let dir = tempfile::tempdir().unwrap();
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

            let did_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let did_port = did_listener.local_addr().unwrap().port();
            let x1 = *IdentityKeypair::generate().public_key();
            let mldsa_v1 = MlDsa65KeyPair::generate().unwrap();
            let mldsa_v3 = MlDsa65KeyPair::generate().unwrap();
            let k1 = PreRotatedUpdateKey::generate();
            let k2 = PreRotatedUpdateKey::generate();
            let k3 = PreRotatedUpdateKey::generate();
            let k4 = PreRotatedUpdateKey::generate();

            let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
                &format!("did:webvh:{{SCID}}:127.0.0.1%3A{did_port}:agents:r6-sign"),
                mldsa_v1.public_key(),
                x1.as_bytes(),
                None,
                None,
                None,
                &[2, 1],
            );
            let (sender_did, e1, _) =
                create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None)
                    .unwrap();
            let state2 = strip_mldsa_from_doc(&e1.state);
            let e2 = create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z")
                .unwrap();
            let state3 = build_v2_did_document_from_pubkeys_with_mlkem(
                &sender_did,
                mldsa_v3.public_key(),
                x1.as_bytes(),
                None,
                None,
                None,
                &[2, 1],
            );
            let e3 = create_update_entry(&e2.version_id, &state3, k3, &k4, "2026-12-08T10:10:00Z")
                .unwrap();

            let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
            let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2.clone()]).unwrap();
            let jsonl_v3 = serialize_did_jsonl(&[e1, e2, e3]).unwrap();

            // Unknown first-contact DID (must remain read-only on v2 signing withdrawal).
            let unk_x = *IdentityKeypair::generate().public_key();
            let unk_mldsa = MlDsa65KeyPair::generate().unwrap();
            let uk1 = PreRotatedUpdateKey::generate();
            let uk2 = PreRotatedUpdateKey::generate();
            let uk3 = PreRotatedUpdateKey::generate();
            let unk_s1 = build_v2_did_document_from_pubkeys_with_mlkem(
                &format!("did:webvh:{{SCID}}:127.0.0.1%3A{did_port}:agents:r6-unknown"),
                unk_mldsa.public_key(),
                unk_x.as_bytes(),
                None,
                None,
                None,
                &[2, 1],
            );
            let (unknown_did, ue1, _) =
                create_initial_entry(&unk_s1, uk1, &uk2, "2026-12-08T10:00:00Z", false, None)
                    .unwrap();
            let ue2 = create_update_entry(
                &ue1.version_id,
                &strip_mldsa_from_doc(&ue1.state),
                uk2,
                &uk3,
                "2026-12-08T10:05:00Z",
            )
            .unwrap();
            let unknown_v2 = serialize_did_jsonl(&[ue1, ue2]).unwrap();

            let served = Arc::new(Mutex::new(jsonl_v1.clone()));
            let served_srv = Arc::clone(&served);
            let _did_srv = tokio::spawn(async move {
                use axum::{routing::get, Router};
                let app = Router::new().route(
                    "/agents/r6-sign/did.jsonl",
                    get(move || {
                        let s = Arc::clone(&served_srv);
                        async move { s.lock().clone() }
                    }),
                );
                let _ = axum::serve(did_listener, app).await;
            });

            let (relay_url, relay_inbox, _relay_acked) = spawn_sealed_mock_relay().await;
            fs::write(
                dir.path().join("policy.toml"),
                format!(
                    "allowed_peers = [\"{sender_did}\", \"{unknown_did}\"]\nallowed_relay_urls = [\"{relay_url}\"]\n"
                ),
            )
            .unwrap();
            let start = |p: &Path| {
                let mut cfg = AgentDaemonConfig::for_state_dir(p.to_path_buf());
                cfg.accept_weak_custody = true;
                cfg.allow_insecure_local_relay = true;
                AgentDaemon::start(cfg)
            };
            let daemon = start(dir.path()).await.unwrap();
            let creds = PeerCredentials {
                pid: 0,
                uid: daemon.daemon_uid,
                gid: 0,
            };
            assert!(matches!(
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::ConnectRelay {
                            relay_url: relay_url.clone(),
                        },
                    )
                    .await,
                AgentResponse::RelayConnected { .. }
            ));

            // 0. Truly unknown first-contact DID observing v2 signing withdrawal MUST create zero tip.
            let unk_obs = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::ObserveWebvhLog {
                        peer_did: unknown_did.clone(),
                        peer_webvh_log: WebvhLogBundle {
                            did_jsonl: unknown_v2,
                            witness_json: None,
                        },
                    },
                )
                .await;
            assert!(matches!(unk_obs, AgentResponse::WebvhLogObserved { .. }));
            assert!(
                daemon.webvh_tips.get_record(&unknown_did).is_none(),
                "unknown first-contact DID must stay read-only on signing withdrawal"
            );

            let (recip_did, recip_x, recip_mlkem) = {
                let id = daemon.identity.read().await;
                (
                    id.did().to_string(),
                    id.x25519_public_bytes(),
                    id.mlkem768_public_bytes(),
                )
            };
            let enqueue = |msg_id: &str, signer: &MlDsa65KeyPair, body: &[u8]| {
                let env = seal_envelope(
                    &sender_did,
                    signer,
                    SealedRecipient {
                        did: &recip_did,
                        x25519_pk: &recip_x,
                        mlkem768_pk: &recip_mlkem,
                    },
                    body,
                    Utc::now().timestamp().max(0) as u64,
                    DEFAULT_SEALED_TTL_SECS,
                )
                .unwrap();
                relay_inbox.lock().push((
                    msg_id.to_string(),
                    sender_did.clone(),
                    BASE64_STANDARD.encode(env.to_cbor().unwrap()),
                ));
            };

            // 1. Successful sealed Recv from unregistered v1 sender -> unprotected v1 tip.
            enqueue("r6-v1-ok", &mldsa_v1, b"hello-v1");
            let r1 = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Recv {
                        max_messages: Some(10),
                    },
                )
                .await;
            assert!(matches!(&r1, AgentResponse::Received { messages } if messages.len() == 1));
            assert!(!daemon.peers_by_did.lock().contains_key(&sender_did));
            let t1 = daemon.webvh_tips.get_record(&sender_did).unwrap();
            assert!(t1.last_seq == 1 && !t1.protected);

            // 2. Observe v2 (X25519 active, ML-DSA-65 withdrawn) via ObserveWebvhLog OR live Recv.
            if via_live_recv {
                *served.lock() = jsonl_v2.clone();
                daemon.sender_key_cache.lock().remove(&sender_did);
                enqueue("r6-v2-live-reject", &mldsa_v1, b"stale-after-v2");
                let r2 = daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::Recv {
                            max_messages: Some(10),
                        },
                    )
                    .await;
                assert!(matches!(&r2, AgentResponse::Received { messages } if messages.is_empty()));
            } else {
                let obs = daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::ObserveWebvhLog {
                            peer_did: sender_did.clone(),
                            peer_webvh_log: WebvhLogBundle {
                                did_jsonl: jsonl_v2.clone(),
                                witness_json: None,
                            },
                        },
                    )
                    .await;
                assert!(
                    matches!(&obs, AgentResponse::WebvhLogObserved { retired: true, .. }),
                    "expected retired=true for unregistered signing withdrawal, got {obs:?}"
                );
            }
            drop(daemon);

            // 3. Restart with directory serving v1 again -> protected v2 tip persists; v1 mail and
            //    v1 registration BOTH fail closed!
            *served.lock() = jsonl_v1.clone();
            let daemon = start(dir.path()).await.unwrap();
            let t2 = daemon.webvh_tips.get_record(&sender_did).unwrap();
            assert!(
                t2.last_seq == 2 && t2.protected && !t2.deactivated && !t2.transport_revoked,
                "via_live_recv={via_live_recv}: expected protected v2 signing-withdrawal tip, got {t2:?}"
            );
            assert!(matches!(
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::ConnectRelay {
                            relay_url: relay_url.clone(),
                        },
                    )
                    .await,
                AgentResponse::RelayConnected { .. }
            ));

            enqueue("r6-v1-stale-after-restart", &mldsa_v1, b"stale-v1");
            let r_stale = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Recv {
                        max_messages: Some(10),
                    },
                )
                .await;
            assert!(
                matches!(&r_stale, AgentResponse::Received { messages } if messages.is_empty()),
                "via_live_recv={via_live_recv}: stale v1 mail must be rejected after restart"
            );

            let v1_connect = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: sender_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: Some(
                            BASE64_STANDARD.encode(mldsa_v1.public_key().as_bytes()),
                        ),
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v1,
                            witness_json: None,
                        }),
                    },
                )
                .await;
            assert!(
                matches!(&v1_connect, AgentResponse::Error { code, .. } if code == "webvh_pin_violation"),
                "via_live_recv={via_live_recv}: v1 registration must fail closed, got {v1_connect:?}"
            );

            // 4. X25519 remains usable with transport-only v2 Connect, and v3 restoring mldsa_v3 recovers!
            let v2_transport = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: sender_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: None,
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v2,
                            witness_json: None,
                        }),
                    },
                )
                .await;
            assert!(
                matches!(&v2_transport, AgentResponse::Connected { .. }),
                "via_live_recv={via_live_recv}: transport-only v2 Connect must keep X25519 usable, got {v2_transport:?}"
            );

            *served.lock() = jsonl_v3.clone();
            let v3_connect = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: sender_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: Some(
                            BASE64_STANDARD.encode(mldsa_v3.public_key().as_bytes()),
                        ),
                        peer_webvh_log: Some(WebvhLogBundle {
                            did_jsonl: jsonl_v3,
                            witness_json: None,
                        }),
                    },
                )
                .await;
            assert!(matches!(&v3_connect, AgentResponse::Connected { .. }));

            enqueue("r6-v3-recovered", &mldsa_v3, b"recovered-v3");
            let r_v3 = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Recv {
                        max_messages: Some(10),
                    },
                )
                .await;
            assert!(
                matches!(&r_v3, AgentResponse::Received { messages } if messages.len() == 1),
                "via_live_recv={via_live_recv}: verified v3 restoring signer must deliver, got {r_v3:?}"
            );
        }
    }

    /// Round 6 P1 #2 regression:
    /// Interrupted manual signing-key removal (`webvh_tips.cbor` committed with
    /// `pending_signing_key_removal = true` paired with unchanged `peers.cbor` carrying old
    /// `Manual` signer) MUST suppress the stale signer on restart (0 stale-key deliveries),
    /// preserve independent manual transport, reject manual re-injection of the withdrawn signer,
    /// and allow verified v3 restoring a new signer to reconcile cleanly.
    #[tokio::test]
    async fn interrupted_manual_signing_key_removal_suppresses_stale_signer_on_restart() {
        use layr0_core::crypto::sealed::seal_envelope;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::tempdir().unwrap();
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

        let did_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let did_port = did_listener.local_addr().unwrap().port();
        let x1 = *IdentityKeypair::generate().public_key();
        let mldsa_v1 = MlDsa65KeyPair::generate().unwrap();
        let mldsa_v3 = MlDsa65KeyPair::generate().unwrap();
        let k1 = PreRotatedUpdateKey::generate();
        let k2 = PreRotatedUpdateKey::generate();
        let k3 = PreRotatedUpdateKey::generate();
        let k4 = PreRotatedUpdateKey::generate();

        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            &format!("did:webvh:{{SCID}}:127.0.0.1%3A{did_port}:agents:r6-manual"),
            mldsa_v1.public_key(),
            x1.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (peer_did, e1, _) =
            create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
        let mut state2 = e1.state.clone();
        let keep_ids: HashSet<String> = state2
            .get("keyAgreement")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(vms) = state2
            .get_mut("verificationMethod")
            .and_then(|v| v.as_array_mut())
        {
            vms.retain(|vm| {
                vm.get("id")
                    .and_then(|v| v.as_str())
                    .is_some_and(|id| keep_ids.contains(id))
            });
        }
        if let Some(obj) = state2.as_object_mut() {
            obj.insert("authentication".to_string(), serde_json::json!([]));
            obj.insert("assertionMethod".to_string(), serde_json::json!([]));
        }
        let e2 =
            create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();
        let state3 = build_v2_did_document_from_pubkeys_with_mlkem(
            &peer_did,
            mldsa_v3.public_key(),
            x1.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let e3 =
            create_update_entry(&e2.version_id, &state3, k3, &k4, "2026-12-08T10:10:00Z").unwrap();

        let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2.clone()]).unwrap();
        let jsonl_v3 = serialize_did_jsonl(&[e1.clone(), e2.clone(), e3]).unwrap();

        let served = Arc::new(Mutex::new(jsonl_v2.clone()));
        let served_srv = Arc::clone(&served);
        let _did_srv = tokio::spawn(async move {
            use axum::{routing::get, Router};
            let app = Router::new().route(
                "/agents/r6-manual/did.jsonl",
                get(move || {
                    let s = Arc::clone(&served_srv);
                    async move { s.lock().clone() }
                }),
            );
            let _ = axum::serve(did_listener, app).await;
        });

        let (relay_url, relay_inbox, _relay_acked) = spawn_sealed_mock_relay().await;
        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{peer_did}\"]\nallowed_relay_urls = [\"{relay_url}\"]\n"),
        )
        .unwrap();
        let start = |p: &Path| {
            let mut cfg = AgentDaemonConfig::for_state_dir(p.to_path_buf());
            cfg.accept_weak_custody = true;
            cfg.allow_insecure_local_relay = true;
            AgentDaemon::start(cfg)
        };
        let daemon = start(dir.path()).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        // 1. Register a Manual peer with x1 + mldsa_v1 and snapshot pre-removal peers.cbor.
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Connect {
                        peer_did: peer_did.clone(),
                        peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                        peer_wire_versions: vec![2, 1],
                        peer_addr: None,
                        peer_mlkem768_pub_b64: None,
                        peer_mldsa65_pub_b64: Some(
                            BASE64_STANDARD.encode(mldsa_v1.public_key().as_bytes()),
                        ),
                        peer_webvh_log: None,
                    },
                )
                .await,
            AgentResponse::Connected { .. }
        ));
        let orig_peers_cbor = fs::read(dir.path().join("peers.cbor")).unwrap();

        // 2. Exercise the REAL interrupted manual signing-key removal path: replace `peers.cbor`
        //    with a non-empty directory so `webvh_tips.cbor` commits v2 with
        //    `pending_signing_key_removal = true` and `peers.cbor` rename fails atomically.
        fs::remove_file(dir.path().join("peers.cbor")).unwrap();
        fs::create_dir(dir.path().join("peers.cbor")).unwrap();
        fs::write(dir.path().join("peers.cbor").join("blocker"), b"x").unwrap();

        let obs_fail = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::ObserveWebvhLog {
                    peer_did: peer_did.clone(),
                    peer_webvh_log: WebvhLogBundle {
                        did_jsonl: jsonl_v2.clone(),
                        witness_json: None,
                    },
                },
            )
            .await;
        assert!(
            matches!(&obs_fail, AgentResponse::Error { code, .. } if code == "persistence_failed"),
            "peers.cbor rename failure during manual signing-key removal must fail closed, got {obs_fail:?}"
        );
        let interrupted_tip = daemon.webvh_tips.get_record(&peer_did).unwrap();
        assert!(
            interrupted_tip.last_seq == 2
                && interrupted_tip.protected
                && interrupted_tip.pending_signing_key_removal
                && !interrupted_tip.transport_revoked,
            "production ObserveWebvhLog must persist protected pending_signing_key_removal tip before peers.cbor write, got {interrupted_tip:?}"
        );

        // Restore the original untouched `peers.cbor` (exact split-crash disk state).
        fs::remove_dir_all(dir.path().join("peers.cbor")).unwrap();
        fs::write(dir.path().join("peers.cbor"), &orig_peers_cbor).unwrap();
        drop(daemon);

        // 3. Restart: startup MUST keep Manual transport intact while suppressing stale mldsa_v1!
        let daemon = start(dir.path()).await.unwrap();
        {
            let book = daemon.peers_by_did.lock();
            let entry = book.get(&peer_did).expect("manual transport preserved");
            assert_eq!(entry.key_source, PeerKeySource::Manual);
            assert_eq!(entry.x25519_pub.to_bytes(), *x1.as_bytes());
            assert!(
                entry.mldsa65_pub.is_none(),
                "stale manual ML-DSA-65 signer must be suppressed on startup"
            );
        }
        assert!(matches!(
            daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::ConnectRelay {
                        relay_url: relay_url.clone(),
                    },
                )
                .await,
            AgentResponse::RelayConnected { .. }
        ));

        let (recip_did, recip_x, recip_mlkem) = {
            let id = daemon.identity.read().await;
            (
                id.did().to_string(),
                id.x25519_public_bytes(),
                id.mlkem768_public_bytes(),
            )
        };
        let enqueue = |msg_id: &str, signer: &MlDsa65KeyPair, body: &[u8]| {
            let env = seal_envelope(
                &peer_did,
                signer,
                SealedRecipient {
                    did: &recip_did,
                    x25519_pk: &recip_x,
                    mlkem768_pk: &recip_mlkem,
                },
                body,
                Utc::now().timestamp().max(0) as u64,
                DEFAULT_SEALED_TTL_SECS,
            )
            .unwrap();
            relay_inbox.lock().push((
                msg_id.to_string(),
                peer_did.clone(),
                BASE64_STANDARD.encode(env.to_cbor().unwrap()),
            ));
        };

        // 4. Stale-key sealed mail MUST be rejected (0 delivered)!
        enqueue("r6-manual-stale", &mldsa_v1, b"stale-manual-signer");
        let r_stale = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await;
        assert!(
            matches!(&r_stale, AgentResponse::Received { messages } if messages.is_empty()),
            "interrupted manual signing-key removal must block stale signer after restart"
        );

        // 5. Re-injecting stale signer manually MUST fail; unchanged manual transport succeeds!
        let reinject = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: Some(
                        BASE64_STANDARD.encode(mldsa_v1.public_key().as_bytes()),
                    ),
                    peer_webvh_log: None,
                },
            )
            .await;
        assert!(
            matches!(&reinject, AgentResponse::Error { code, .. } if code == "webvh_key_change_requires_log"),
            "manual reconnect re-injecting suppressed signer must fail, got {reinject:?}"
        );

        let manual_transport_ok = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: None,
                    peer_webvh_log: None,
                },
            )
            .await;
        assert!(
            matches!(&manual_transport_ok, AgentResponse::Connected { .. }),
            "unchanged manual transport must stay usable, got {manual_transport_ok:?}"
        );

        // 6. Verified v3 restoring mldsa_v3 reconciles cleanly and clears pending marker!
        *served.lock() = jsonl_v3.clone();
        let v3_ok = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: Some(
                        BASE64_STANDARD.encode(mldsa_v3.public_key().as_bytes()),
                    ),
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: jsonl_v3,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(matches!(&v3_ok, AgentResponse::Connected { .. }));
        let v3_tip = daemon.webvh_tips.get_record(&peer_did).unwrap();
        assert!(v3_tip.last_seq == 3 && !v3_tip.pending_signing_key_removal);

        enqueue("r6-manual-v3-ok", &mldsa_v3, b"reconciled-v3");
        let r_v3 = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await;
        assert!(
            matches!(&r_v3, AgentResponse::Received { messages } if messages.len() == 1),
            "verified v3 must deliver after reconciliation, got {r_v3:?}"
        );
    }

    /// Round 6 P1 #3 regression:
    /// Direct `Connect` AND `EnsurePeer` carrying verified v2 (X25519 unchanged, ML-DSA-65
    /// withdrawn) PLUS stale optional `peer_mldsa65_pub_b64` MUST return `webvh_key_mismatch`
    /// AND advance disk to v2 with `mldsa65_pub = None` so restarting rejects stale-key mail,
    /// while transport-only v2 registration (omitting the stale signing pin) succeeds!
    #[tokio::test]
    async fn direct_connect_and_ensure_peer_commit_signing_withdrawal_despite_stale_optional_signer(
    ) {
        use layr0_core::crypto::sealed::seal_envelope;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");

        for use_ensure_peer in [false, true] {
            let dir = tempfile::tempdir().unwrap();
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

            let did_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let did_port = did_listener.local_addr().unwrap().port();
            let x1 = *IdentityKeypair::generate().public_key();
            let mldsa_v1 = MlDsa65KeyPair::generate().unwrap();
            let k1 = PreRotatedUpdateKey::generate();
            let k2 = PreRotatedUpdateKey::generate();
            let k3 = PreRotatedUpdateKey::generate();

            let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
                &format!("did:webvh:{{SCID}}:127.0.0.1%3A{did_port}:agents:r6-rpc"),
                mldsa_v1.public_key(),
                x1.as_bytes(),
                None,
                None,
                None,
                &[2, 1],
            );
            let (peer_did, e1, _) =
                create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None)
                    .unwrap();
            let mut state2 = e1.state.clone();
            let keep_ids: HashSet<String> = state2
                .get("keyAgreement")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(vms) = state2
                .get_mut("verificationMethod")
                .and_then(|v| v.as_array_mut())
            {
                vms.retain(|vm| {
                    vm.get("id")
                        .and_then(|v| v.as_str())
                        .is_some_and(|id| keep_ids.contains(id))
                });
            }
            if let Some(obj) = state2.as_object_mut() {
                obj.insert("authentication".to_string(), serde_json::json!([]));
                obj.insert("assertionMethod".to_string(), serde_json::json!([]));
            }
            let e2 = create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z")
                .unwrap();

            let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
            let jsonl_v2 = serialize_did_jsonl(&[e1, e2]).unwrap();

            let served = Arc::new(Mutex::new(jsonl_v2.clone()));
            let served_srv = Arc::clone(&served);
            let _did_srv = tokio::spawn(async move {
                use axum::{routing::get, Router};
                let app = Router::new().route(
                    "/agents/r6-rpc/did.jsonl",
                    get(move || {
                        let s = Arc::clone(&served_srv);
                        async move { s.lock().clone() }
                    }),
                );
                let _ = axum::serve(did_listener, app).await;
            });

            let (relay_url, relay_inbox, _relay_acked) = spawn_sealed_mock_relay().await;
            fs::write(
                dir.path().join("policy.toml"),
                format!(
                    "allowed_peers = [\"{peer_did}\"]\nallowed_relay_urls = [\"{relay_url}\"]\n"
                ),
            )
            .unwrap();
            let start = |p: &Path| {
                let mut cfg = AgentDaemonConfig::for_state_dir(p.to_path_buf());
                cfg.accept_weak_custody = true;
                cfg.allow_insecure_local_relay = true;
                AgentDaemon::start(cfg)
            };
            let daemon = start(dir.path()).await.unwrap();
            let creds = PeerCredentials {
                pid: 0,
                uid: daemon.daemon_uid,
                gid: 0,
            };

            // 1. Register verified v1 peer (X25519 + ML-DSA-65).
            assert!(matches!(
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::Connect {
                            peer_did: peer_did.clone(),
                            peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                            peer_wire_versions: vec![2, 1],
                            peer_addr: None,
                            peer_mlkem768_pub_b64: None,
                            peer_mldsa65_pub_b64: Some(
                                BASE64_STANDARD.encode(mldsa_v1.public_key().as_bytes()),
                            ),
                            peer_webvh_log: Some(WebvhLogBundle {
                                did_jsonl: jsonl_v1,
                                witness_json: None,
                            }),
                        },
                    )
                    .await,
                AgentResponse::Connected { .. }
            ));

            // 2. Submit verified v2 (X25519 unchanged, ML-DSA-65 withdrawn) + stale optional signer.
            let stale_resp = if use_ensure_peer {
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::EnsurePeer {
                            peer_did: peer_did.clone(),
                            peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                            peer_mlkem768_pub_b64: None,
                            peer_mldsa65_pub_b64: Some(
                                BASE64_STANDARD.encode(mldsa_v1.public_key().as_bytes()),
                            ),
                            peer_webvh_log: Some(WebvhLogBundle {
                                did_jsonl: jsonl_v2.clone(),
                                witness_json: None,
                            }),
                        },
                    )
                    .await
            } else {
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::Connect {
                            peer_did: peer_did.clone(),
                            peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                            peer_wire_versions: vec![2, 1],
                            peer_addr: None,
                            peer_mlkem768_pub_b64: None,
                            peer_mldsa65_pub_b64: Some(
                                BASE64_STANDARD.encode(mldsa_v1.public_key().as_bytes()),
                            ),
                            peer_webvh_log: Some(WebvhLogBundle {
                                did_jsonl: jsonl_v2.clone(),
                                witness_json: None,
                            }),
                        },
                    )
                    .await
            };
            assert!(
                matches!(&stale_resp, AgentResponse::Error { code, .. } if code == "webvh_key_mismatch"),
                "use_ensure_peer={use_ensure_peer}: stale optional signer must return webvh_key_mismatch, got {stale_resp:?}"
            );
            drop(daemon);

            // 3. Restart: disk MUST be at v2 with mldsa65_pub cleared so stale-key mail is rejected!
            let daemon = start(dir.path()).await.unwrap();
            {
                let book = daemon.peers_by_did.lock();
                let entry = book.get(&peer_did).expect("X25519 peer still registered");
                assert_eq!(entry.last_webvh_seq, Some(2));
                assert!(
                    entry.mldsa65_pub.is_none(),
                    "use_ensure_peer={use_ensure_peer}: withdrawn mldsa65_pub must be cleared on disk"
                );
            }
            let tip = daemon.webvh_tips.get_record(&peer_did).unwrap();
            assert!(tip.last_seq == 2 && tip.protected);

            assert!(matches!(
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::ConnectRelay {
                            relay_url: relay_url.clone(),
                        },
                    )
                    .await,
                AgentResponse::RelayConnected { .. }
            ));
            let (recip_did, recip_x, recip_mlkem) = {
                let id = daemon.identity.read().await;
                (
                    id.did().to_string(),
                    id.x25519_public_bytes(),
                    id.mlkem768_public_bytes(),
                )
            };
            let env = seal_envelope(
                &peer_did,
                &mldsa_v1,
                SealedRecipient {
                    did: &recip_did,
                    x25519_pk: &recip_x,
                    mlkem768_pk: &recip_mlkem,
                },
                b"stale-after-direct-rpc",
                Utc::now().timestamp().max(0) as u64,
                DEFAULT_SEALED_TTL_SECS,
            )
            .unwrap();
            relay_inbox.lock().push((
                "r6-rpc-stale".to_string(),
                peer_did.clone(),
                BASE64_STANDARD.encode(env.to_cbor().unwrap()),
            ));
            let r_stale = daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Recv {
                        max_messages: Some(10),
                    },
                )
                .await;
            assert!(
                matches!(&r_stale, AgentResponse::Received { messages } if messages.is_empty()),
                "use_ensure_peer={use_ensure_peer}: stale-key sealed mail must be rejected after restart"
            );

            // 4. Transport-only registration with v2 (no stale signing pin) still succeeds!
            let transport_ok = if use_ensure_peer {
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::EnsurePeer {
                            peer_did: peer_did.clone(),
                            peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                            peer_mlkem768_pub_b64: None,
                            peer_mldsa65_pub_b64: None,
                            peer_webvh_log: Some(WebvhLogBundle {
                                did_jsonl: jsonl_v2,
                                witness_json: None,
                            }),
                        },
                    )
                    .await
            } else {
                daemon
                    .handle_op_with_creds(
                        creds,
                        AgentOp::Connect {
                            peer_did: peer_did.clone(),
                            peer_x25519_pub_b64: BASE64_STANDARD.encode(x1.as_bytes()),
                            peer_wire_versions: vec![2, 1],
                            peer_addr: None,
                            peer_mlkem768_pub_b64: None,
                            peer_mldsa65_pub_b64: None,
                            peer_webvh_log: Some(WebvhLogBundle {
                                did_jsonl: jsonl_v2,
                                witness_json: None,
                            }),
                        },
                    )
                    .await
            };
            assert!(
                matches!(
                    &transport_ok,
                    AgentResponse::Connected { .. }
                ),
                "use_ensure_peer={use_ensure_peer}: transport-only v2 registration must succeed, got {transport_ok:?}"
            );
        }
    }

    /// P2-1 regression test: `resolve_did_logs_for_dids` MUST scope monotonic pin enforcement
    /// strictly to `needed_dids`. If `<state_dir>/did_logs/` contains a stale v1 file for DID A
    /// while the daemon has pinned DID A at v2, delegation and approval checks for an unrelated
    /// owner B MUST succeed cleanly, while checks for DID A itself MUST still fail closed with
    /// `WEBVH_PIN_VIOLATION`.
    #[tokio::test]
    async fn resolve_did_logs_scopes_pin_checks_to_needed_dids_ignoring_stale_unrelated_files() {
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::delegation_v1::{
            compute_action_digest_v1, compute_delegation_digest_v1, sign_approval_v1,
            sign_delegation_v1, DelegationScopeV1, UnsignedApprovalV1, UnsignedDelegationV1,
        };
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        CustodyIdentity::create_and_persist(
            &lock,
            &crate::custody::InitIdentityOptions {
                host: "example.test".to_string(),
                path_segments: vec!["agents".to_string(), "verifier".to_string()],
                with_legacy_ed25519: true,
                accept_weak_custody: true,
                force: true,
                allowed_client_uids: Vec::new(),
            },
        )
        .unwrap();
        drop(lock);

        // Owner A: v1 -> v2 key rotation. Daemon will pin A at v2, while `did_logs/owner-a.jsonl`
        // holds a stale v1 snapshot.
        let owner_a_x = *IdentityKeypair::generate().public_key();
        let owner_a_kp_v1 = MlDsa65KeyPair::generate().unwrap();
        let owner_a_kp_v2 = MlDsa65KeyPair::generate().unwrap();
        let a_k1 = PreRotatedUpdateKey::generate();
        let a_k2 = PreRotatedUpdateKey::generate();
        let a_k3 = PreRotatedUpdateKey::generate();
        let a_state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:127.0.0.1%3A9:owners:owner-a",
            owner_a_kp_v1.public_key(),
            owner_a_x.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (owner_a_did, a_e1, _) =
            create_initial_entry(&a_state1, a_k1, &a_k2, "2026-12-08T10:00:00Z", false, None)
                .unwrap();
        let a_state2 = build_v2_did_document_from_pubkeys_with_mlkem(
            &owner_a_did,
            owner_a_kp_v2.public_key(),
            owner_a_x.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let a_e2 = create_update_entry(
            &a_e1.version_id,
            &a_state2,
            a_k2,
            &a_k3,
            "2026-12-08T10:05:00Z",
        )
        .unwrap();
        let owner_a_jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&a_e1)).unwrap();

        // Owner B: unrelated valid v1 owner in `did_logs/owner-b.jsonl`.
        let owner_b_x = *IdentityKeypair::generate().public_key();
        let owner_b_kp = MlDsa65KeyPair::generate().unwrap();
        let b_k1 = PreRotatedUpdateKey::generate();
        let b_k2 = PreRotatedUpdateKey::generate();
        let b_state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:127.0.0.1%3A9:owners:owner-b",
            owner_b_kp.public_key(),
            owner_b_x.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (owner_b_did, b_e1, _) =
            create_initial_entry(&b_state1, b_k1, &b_k2, "2026-12-08T10:00:00Z", false, None)
                .unwrap();
        let owner_b_jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&b_e1)).unwrap();

        let did_logs_dir = dir.path().join(crate::agent::owner_auth::DID_LOGS_DIRNAME);
        fs::create_dir_all(&did_logs_dir).unwrap();
        fs::write(did_logs_dir.join("owner-a.jsonl"), &owner_a_jsonl_v1).unwrap();
        fs::write(did_logs_dir.join("owner-b.jsonl"), &owner_b_jsonl_v1).unwrap();

        fs::write(
            dir.path().join("policy.toml"),
            format!("trusted_owner_roots = [\"{owner_a_did}\", \"{owner_b_did}\"]\n"),
        )
        .unwrap();

        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();

        // Pin Owner A at v2 in durable `webvh_tips.cbor` while `did_logs/owner-a.jsonl` stays v1.
        daemon
            .webvh_tips
            .check_and_persist(
                daemon.state_dir(),
                &owner_a_did,
                &[a_e1.version_id.clone(), a_e2.version_id.clone()],
                TipUpdateOptions::default(),
                &HashSet::new(),
            )
            .expect("pin owner A at v2");

        // Direct resolver check: resolving ONLY owner B returns ONLY owner B's log cleanly.
        let resolved_b = daemon
            .resolve_did_logs_for_dids(
                std::slice::from_ref(&owner_b_did),
                &[],
                Utc::now().timestamp(),
            )
            .await
            .expect("unrelated stale owner-a.jsonl must not fail owner B resolution");
        assert_eq!(resolved_b.len(), 1);
        assert_eq!(resolved_b[0].did(), owner_b_did);

        let now = Utc::now().timestamp().max(0) as u64;
        let subject_did = daemon.identity.read().await.did().to_string();
        let action_payload = serde_json::json!({
            "deal_id": "deal-scope-001",
            "amount_minor": 5000,
            "currency": "USD"
        });
        let action_digest = compute_action_digest_v1(&action_payload).unwrap();

        let make_delegation_and_approval = |owner_did: &str, kp: &MlDsa65KeyPair, tag: &str| {
            let dlg = sign_delegation_v1(
                &UnsignedDelegationV1 {
                    id: format!("01JQX7W3K9M2N4P5Q6R7S8T9{tag}"),
                    issuer: owner_did.to_string(),
                    subject: subject_did.clone(),
                    scopes: vec![DelegationScopeV1 {
                        capability: "deal:commit".into(),
                        requires_approval: true,
                        max_amount_minor: Some(100_000),
                        currency: Some("USD".into()),
                        max_per_hour: Some(10),
                        max_per_day: Some(50),
                    }],
                    not_before: now - 60,
                    expires_at: now + 3600,
                    prf: None,
                },
                kp,
                true,
            )
            .unwrap();
            let dlg_digest = compute_delegation_digest_v1(&dlg);
            let appr = sign_approval_v1(
                &UnsignedApprovalV1 {
                    id: format!("01JQX7W3K9M2N4P5Q6R7S8TA{tag}"),
                    owner_did: owner_did.to_string(),
                    agent_did: subject_did.clone(),
                    delegation_digest: dlg_digest,
                    action_kind: "deal:commit".into(),
                    action_digest: action_digest.clone(),
                    issued_at: now - 10,
                    expires_at: now + 600,
                    nonce: format!("nonce-scope-test-000-{tag}"),
                },
                kp,
                true,
            )
            .unwrap();
            (
                serde_json::to_string(&dlg.to_json_value()).unwrap(),
                serde_json::to_string(&appr.to_json_value()).unwrap(),
            )
        };

        let (b_dlg_json, b_appr_json) =
            make_delegation_and_approval(&owner_b_did, &owner_b_kp, "B1");
        let (a_dlg_json, a_appr_json) =
            make_delegation_and_approval(&owner_a_did, &owner_a_kp_v1, "A1");

        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        // 1. Owner B delegation & approval MUST succeed despite stale unrelated owner-a.jsonl.
        let b_dlg_resp = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::VerifyDelegationV1 {
                    leaf_json: b_dlg_json.clone(),
                    parents_json: Vec::new(),
                    did_logs: Vec::new(),
                    expected_subject: Some(subject_did.clone()),
                    expected_owner_did: Some(owner_b_did.clone()),
                    clock_skew_secs: None,
                },
            )
            .await;
        assert!(
            matches!(b_dlg_resp, AgentResponse::DelegationVerified { .. }),
            "owner B delegation must succeed with stale unrelated owner-a.jsonl, got {b_dlg_resp:?}"
        );

        let b_appr_resp = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::VerifyApprovalV1 {
                    approval_json: b_appr_json,
                    leaf_json: b_dlg_json,
                    parents_json: Vec::new(),
                    did_logs: Vec::new(),
                    action_kind: "deal:commit".into(),
                    action_digest: Some(action_digest.clone()),
                    action_payload_json: None,
                    expected_agent_did: Some(subject_did.clone()),
                    expected_owner_did: Some(owner_b_did.clone()),
                    action_resource: None,
                    action_amount_minor: Some(5000),
                    action_currency: Some("USD".into()),
                    clock_skew_secs: None,
                },
            )
            .await;
        assert!(
            matches!(b_appr_resp, AgentResponse::ApprovalVerified { .. }),
            "owner B approval must succeed with stale unrelated owner-a.jsonl, got {b_appr_resp:?}"
        );

        // 2. Owner A delegation & approval MUST still fail closed with WEBVH_PIN_VIOLATION!
        let a_dlg_resp = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::VerifyDelegationV1 {
                    leaf_json: a_dlg_json.clone(),
                    parents_json: Vec::new(),
                    did_logs: Vec::new(),
                    expected_subject: Some(subject_did.clone()),
                    expected_owner_did: Some(owner_a_did.clone()),
                    clock_skew_secs: None,
                },
            )
            .await;
        assert!(
            matches!(&a_dlg_resp, AgentResponse::Error { code, .. } if code == "WEBVH_PIN_VIOLATION"),
            "owner A delegation must fail closed with WEBVH_PIN_VIOLATION, got {a_dlg_resp:?}"
        );

        let a_appr_resp = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::VerifyApprovalV1 {
                    approval_json: a_appr_json,
                    leaf_json: a_dlg_json,
                    parents_json: Vec::new(),
                    did_logs: Vec::new(),
                    action_kind: "deal:commit".into(),
                    action_digest: Some(action_digest),
                    action_payload_json: None,
                    expected_agent_did: Some(subject_did),
                    expected_owner_did: Some(owner_a_did),
                    action_resource: None,
                    action_amount_minor: Some(5000),
                    action_currency: Some("USD".into()),
                    clock_skew_secs: None,
                },
            )
            .await;
        assert!(
            matches!(&a_appr_resp, AgentResponse::Error { code, .. } if code == "WEBVH_PIN_VIOLATION"),
            "owner A approval must fail closed with WEBVH_PIN_VIOLATION, got {a_appr_resp:?}"
        );
    }

    /// P2-2(a) regression test: a failing sender with 5 queued sealed envelopes whose
    /// `did-witness.json` returns HTTP 500 MUST consume only 1 remote DID fetch budget unit
    /// during the poll (memoized per DID for the rest of the poll pass), letting a healthy 2nd
    /// sender succeed and deliver in the SAME poll, and recovering immediately on the next poll.
    #[tokio::test]
    async fn witness_unavailable_memoized_per_did_within_poll_preserves_budget_for_healthy_sender()
    {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use layr0_core::crypto::sealed::seal_envelope;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, serialize_did_jsonl, sign_eddsa_jcs_2022, PreRotatedUpdateKey,
            WitnessDescriptor, WitnessFileEntry, WitnessParameter,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        CustodyIdentity::create_and_persist(
            &lock,
            &crate::custody::InitIdentityOptions {
                host: "example.test".to_string(),
                path_segments: vec!["agents".to_string(), "recipient".to_string()],
                with_legacy_ed25519: true,
                accept_weak_custody: true,
                force: true,
                allowed_client_uids: Vec::new(),
            },
        )
        .unwrap();
        drop(lock);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let make_witnessed_sender = |slug: &str| {
            let w = SigningIdentity::generate();
            let wp = WitnessParameter {
                threshold: 1,
                witnesses: vec![WitnessDescriptor {
                    id: w.to_did_key(),
                    weight: 1,
                }],
            };
            let x = *IdentityKeypair::generate().public_key();
            let mldsa = MlDsa65KeyPair::generate().unwrap();
            let k1 = PreRotatedUpdateKey::generate();
            let k2 = PreRotatedUpdateKey::generate();
            let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
                &format!("did:webvh:{{SCID}}:127.0.0.1%3A{port}:agents:{slug}"),
                mldsa.public_key(),
                x.as_bytes(),
                None,
                None,
                None,
                &[2, 1],
            );
            let (did, e1, _) =
                create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, Some(wp))
                    .unwrap();
            let jsonl = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
            let wit_doc = serde_json::json!({ "versionId": e1.version_id });
            let wit_proof = serde_json::to_value(
                sign_eddsa_jcs_2022(&w, &wit_doc, "2026-12-08T10:00:01Z").unwrap(),
            )
            .unwrap();
            let wit_json = serde_json::to_string(&vec![WitnessFileEntry {
                version_id: e1.version_id.clone(),
                proof: vec![wit_proof],
            }])
            .unwrap();
            (did, mldsa, jsonl.into_bytes(), wit_json.into_bytes())
        };

        let (did_a, kp_a, log_a, wit_a) = make_witnessed_sender("memo-fail-a");
        let (did_b, kp_b, log_b, wit_b) = make_witnessed_sender("memo-healthy-b");

        let a_witness_down = Arc::new(AtomicBool::new(true));
        let a_witness_hits = Arc::new(AtomicUsize::new(0));
        let a_down_srv = Arc::clone(&a_witness_down);
        let a_hits_srv = Arc::clone(&a_witness_hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let log_a = log_a.clone();
                let wit_a = wit_a.clone();
                let log_b = log_b.clone();
                let wit_b = wit_b.clone();
                let a_down = Arc::clone(&a_down_srv);
                let a_hits = Arc::clone(&a_hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let (status, body) = match path {
                        "/agents/memo-fail-a/did.jsonl" => ("200 OK", log_a),
                        "/agents/memo-fail-a/did-witness.json" => {
                            a_hits.fetch_add(1, Ordering::SeqCst);
                            if a_down.load(Ordering::SeqCst) {
                                ("500 Internal Server Error", b"witness outage".to_vec())
                            } else {
                                ("200 OK", wit_a)
                            }
                        }
                        "/agents/memo-healthy-b/did.jsonl" => ("200 OK", log_b),
                        "/agents/memo-healthy-b/did-witness.json" => ("200 OK", wit_b),
                        _ => ("404 Not Found", b"nope".to_vec()),
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let (relay_url, relay_inbox, relay_acked) = spawn_sealed_mock_relay().await;
        fs::write(
            dir.path().join("policy.toml"),
            format!("allowed_peers = [\"{did_a}\", \"{did_b}\"]\n"),
        )
        .unwrap();

        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        cfg.relay_url = Some(relay_url);
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        let (recip_did, recip_x, recip_mlkem) = {
            let id = daemon.identity.read().await;
            (
                id.did().to_string(),
                id.x25519_public_bytes(),
                id.mlkem768_public_bytes(),
            )
        };
        let now = Utc::now().timestamp().max(0) as u64;

        // Queue 5 envelopes from failing sender A ahead of 1 envelope from healthy sender B.
        for i in 1..=5 {
            let env_a = seal_envelope(
                &did_a,
                &kp_a,
                SealedRecipient {
                    did: &recip_did,
                    x25519_pk: &recip_x,
                    mlkem768_pk: &recip_mlkem,
                },
                format!("from-a-{i}").as_bytes(),
                now,
                DEFAULT_SEALED_TTL_SECS,
            )
            .unwrap();
            relay_inbox.lock().push((
                format!("msg-a-{i}"),
                did_a.clone(),
                BASE64_STANDARD.encode(env_a.to_cbor().unwrap()),
            ));
        }
        let env_b = seal_envelope(
            &did_b,
            &kp_b,
            SealedRecipient {
                did: &recip_did,
                x25519_pk: &recip_x,
                mlkem768_pk: &recip_mlkem,
            },
            b"from-b-healthy",
            now,
            DEFAULT_SEALED_TTL_SECS,
        )
        .unwrap();
        relay_inbox.lock().push((
            "msg-b-1".to_string(),
            did_b.clone(),
            BASE64_STANDARD.encode(env_b.to_cbor().unwrap()),
        ));

        // Poll 1: A consumes only 1 fetch unit (memoized for envelopes 2..5), so healthy B
        // receives the 2nd fetch unit and delivers in the SAME poll!
        match daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await
        {
            AgentResponse::Received { messages } => {
                assert_eq!(messages.len(), 1, "healthy sender B must deliver in Poll 1");
                assert_eq!(messages[0].from_did, did_b);
                assert_eq!(messages[0].payload, b"from-b-healthy");
            }
            other => panic!("expected Received(1), got {other:?}"),
        }
        assert_eq!(
            a_witness_hits.load(Ordering::SeqCst),
            1,
            "failing sender A with 5 queued envelopes must spend only 1 witness fetch in Poll 1"
        );
        assert_eq!(
            relay_acked.lock().as_slice(),
            &["msg-b-1".to_string()],
            "only healthy B's envelope must be ACKed; all 5 of A's envelopes stay durable"
        );

        // Poll 2 after A's witness recovers: no cross-poll negative cache, so all 5 deliver!
        a_witness_down.store(false, Ordering::SeqCst);
        match daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await
        {
            AgentResponse::Received { messages } => {
                assert_eq!(
                    messages.len(),
                    5,
                    "all 5 envelopes from sender A must deliver immediately on witness recovery"
                );
                assert!(messages.iter().all(|m| m.from_did == did_a));
            }
            other => panic!("expected Received(5), got {other:?}"),
        }
    }

    /// P2-2(b) regression test: 2 failing DIDs with 1 envelope each queued ahead of a healthy
    /// 3rd sender (and 3 failing DIDs ahead of a healthy 4th sender) MUST NOT permanently starve
    /// the healthy sender across consecutive polls because deferred DIDs rotate fairly for the
    /// `MAX_SENDER_DID_FETCHES_PER_POLL` (2) budget.
    #[tokio::test]
    async fn fair_did_fetch_budget_rotation_prevents_two_failing_senders_starving_third_sender() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use layr0_core::crypto::sealed::seal_envelope;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, serialize_did_jsonl, sign_eddsa_jcs_2022, PreRotatedUpdateKey,
            WitnessDescriptor, WitnessFileEntry, WitnessParameter,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        CustodyIdentity::create_and_persist(
            &lock,
            &crate::custody::InitIdentityOptions {
                host: "example.test".to_string(),
                path_segments: vec!["agents".to_string(), "recipient".to_string()],
                with_legacy_ed25519: true,
                accept_weak_custody: true,
                force: true,
                allowed_client_uids: Vec::new(),
            },
        )
        .unwrap();
        drop(lock);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let make_witnessed_sender = |slug: &str| {
            let w = SigningIdentity::generate();
            let wp = WitnessParameter {
                threshold: 1,
                witnesses: vec![WitnessDescriptor {
                    id: w.to_did_key(),
                    weight: 1,
                }],
            };
            let x = *IdentityKeypair::generate().public_key();
            let mldsa = MlDsa65KeyPair::generate().unwrap();
            let k1 = PreRotatedUpdateKey::generate();
            let k2 = PreRotatedUpdateKey::generate();
            let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
                &format!("did:webvh:{{SCID}}:127.0.0.1%3A{port}:agents:{slug}"),
                mldsa.public_key(),
                x.as_bytes(),
                None,
                None,
                None,
                &[2, 1],
            );
            let (did, e1, _) =
                create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, Some(wp))
                    .unwrap();
            let jsonl = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
            let wit_doc = serde_json::json!({ "versionId": e1.version_id });
            let wit_proof = serde_json::to_value(
                sign_eddsa_jcs_2022(&w, &wit_doc, "2026-12-08T10:00:01Z").unwrap(),
            )
            .unwrap();
            let wit_json = serde_json::to_string(&vec![WitnessFileEntry {
                version_id: e1.version_id.clone(),
                proof: vec![wit_proof],
            }])
            .unwrap();
            (did, mldsa, jsonl.into_bytes(), wit_json.into_bytes())
        };

        let (did_a, kp_a, log_a, _wit_a) = make_witnessed_sender("rot-fail-a");
        let (did_b, kp_b, log_b, _wit_b) = make_witnessed_sender("rot-fail-b");
        let (did_c, kp_c, log_c, wit_c) = make_witnessed_sender("rot-healthy-c");
        let (did_d, kp_d, log_d, _wit_d) = make_witnessed_sender("rot-fail-d");
        let (did_e, kp_e, log_e, wit_e) = make_witnessed_sender("rot-healthy-e");

        let c_hits = Arc::new(AtomicUsize::new(0));
        let c_hits_srv = Arc::clone(&c_hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let log_a = log_a.clone();
                let log_b = log_b.clone();
                let log_c = log_c.clone();
                let wit_c = wit_c.clone();
                let log_d = log_d.clone();
                let log_e = log_e.clone();
                let wit_e = wit_e.clone();
                let c_hits = Arc::clone(&c_hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let (status, body) = match path {
                        "/agents/rot-fail-a/did.jsonl" => ("200 OK", log_a),
                        "/agents/rot-fail-a/did-witness.json" => {
                            ("500 Internal Server Error", b"a witness down".to_vec())
                        }
                        "/agents/rot-fail-b/did.jsonl" => ("200 OK", log_b),
                        "/agents/rot-fail-b/did-witness.json" => {
                            ("500 Internal Server Error", b"b witness down".to_vec())
                        }
                        "/agents/rot-healthy-c/did.jsonl" => {
                            c_hits.fetch_add(1, Ordering::SeqCst);
                            ("200 OK", log_c)
                        }
                        "/agents/rot-healthy-c/did-witness.json" => ("200 OK", wit_c),
                        "/agents/rot-fail-d/did.jsonl" => ("200 OK", log_d),
                        "/agents/rot-fail-d/did-witness.json" => {
                            ("500 Internal Server Error", b"d witness down".to_vec())
                        }
                        "/agents/rot-healthy-e/did.jsonl" => ("200 OK", log_e),
                        "/agents/rot-healthy-e/did-witness.json" => ("200 OK", wit_e),
                        _ => ("404 Not Found", b"nope".to_vec()),
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let (relay_url, relay_inbox, relay_acked) = spawn_sealed_mock_relay().await;
        fs::write(
            dir.path().join("policy.toml"),
            format!(
                "allowed_peers = [\"{did_a}\", \"{did_b}\", \"{did_c}\", \"{did_d}\", \"{did_e}\"]\n"
            ),
        )
        .unwrap();

        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        cfg.relay_url = Some(relay_url);
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        let (recip_did, recip_x, recip_mlkem) = {
            let id = daemon.identity.read().await;
            (
                id.did().to_string(),
                id.x25519_public_bytes(),
                id.mlkem768_public_bytes(),
            )
        };
        let now = Utc::now().timestamp().max(0) as u64;
        let push_sealed = |msg_id: &str, sender_did: &str, kp: &MlDsa65KeyPair, body: &[u8]| {
            let env = seal_envelope(
                sender_did,
                kp,
                SealedRecipient {
                    did: &recip_did,
                    x25519_pk: &recip_x,
                    mlkem768_pk: &recip_mlkem,
                },
                body,
                now,
                DEFAULT_SEALED_TTL_SECS,
            )
            .unwrap();
            relay_inbox.lock().push((
                msg_id.to_string(),
                sender_did.to_string(),
                BASE64_STANDARD.encode(env.to_cbor().unwrap()),
            ));
        };

        // Phase 1: 2 failing senders (A, B) ahead of healthy 3rd sender (C).
        push_sealed("msg-rot-a", &did_a, &kp_a, b"from-a");
        push_sealed("msg-rot-b", &did_b, &kp_b, b"from-b");
        push_sealed("msg-rot-c", &did_c, &kp_c, b"from-c-healthy");

        // Poll 1: A and B spend the 2-fetch budget; C is deferred without losing mail.
        match daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await
        {
            AgentResponse::Received { messages } => assert!(messages.is_empty()),
            other => panic!("expected Received(0) on Poll 1, got {other:?}"),
        }
        assert_eq!(c_hits.load(Ordering::SeqCst), 0);
        assert!(relay_acked.lock().is_empty());

        // Poll 2: C is prioritized from the deferred queue and MUST succeed despite A & B
        // remaining first in fixed relay inbox order!
        match daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Recv {
                    max_messages: Some(10),
                },
            )
            .await
        {
            AgentResponse::Received { messages } => {
                assert_eq!(
                    messages.len(),
                    1,
                    "healthy 3rd sender C must deliver on Poll 2"
                );
                assert_eq!(messages[0].from_did, did_c);
                assert_eq!(messages[0].payload, b"from-c-healthy");
            }
            other => panic!("expected Received(1) on Poll 2, got {other:?}"),
        }
        assert_eq!(relay_acked.lock().as_slice(), &["msg-rot-c".to_string()]);

        // Phase 2: Add a 3rd failing sender D ahead of healthy 4th sender E while A & B remain
        // failing in the inbox -> E MUST still deliver within 2 polls via FIFO rotation.
        push_sealed("msg-rot-d", &did_d, &kp_d, b"from-d");
        push_sealed("msg-rot-e", &did_e, &kp_e, b"from-e-healthy");

        let mut e_delivered = false;
        for _ in 0..3 {
            match daemon
                .handle_op_with_creds(
                    creds,
                    AgentOp::Recv {
                        max_messages: Some(10),
                    },
                )
                .await
            {
                AgentResponse::Received { messages } => {
                    if messages
                        .iter()
                        .any(|m| m.from_did == did_e && m.payload == b"from-e-healthy")
                    {
                        e_delivered = true;
                        break;
                    }
                }
                other => panic!("expected Received, got {other:?}"),
            }
        }
        assert!(
            e_delivered,
            "healthy sender E behind 3 failing senders (A, B, D) must deliver via fair rotation"
        );
    }

    /// P2-A regression test: when peer A is registered at v1 and `<state_dir>/did_logs/` holds
    /// peer A's signed v2 deactivation tombstone, resolving an unrelated owner B MUST succeed
    /// (returning only B's log) AND still apply A's verified deactivation so peer A is retired
    /// from `peers_by_did` with stored tip seq=2 deactivated.
    #[tokio::test]
    async fn resolve_did_logs_applies_unrelated_deactivation_retiring_registered_peer() {
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, serialize_did_jsonl, PreRotatedUpdateKey, WebvhLogEntry,
            WebvhParameters,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        CustodyIdentity::create_and_persist(
            &lock,
            &crate::custody::InitIdentityOptions {
                host: "example.test".to_string(),
                path_segments: vec!["agents".to_string(), "verifier".to_string()],
                with_legacy_ed25519: true,
                accept_weak_custody: true,
                force: true,
                allowed_client_uids: Vec::new(),
            },
        )
        .unwrap();
        drop(lock);

        // Peer A: v1 active -> v2 signed deactivation tombstone.
        let xa = *IdentityKeypair::generate().public_key();
        let mldsa_a = MlDsa65KeyPair::generate().unwrap();
        let ka1 = PreRotatedUpdateKey::generate();
        let ka2 = PreRotatedUpdateKey::generate();
        let state_a1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:agents:deact-peer-a",
            mldsa_a.public_key(),
            xa.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (peer_a_did, ea1, _) =
            create_initial_entry(&state_a1, ka1, &ka2, "2026-12-08T10:00:00Z", false, None)
                .unwrap();
        let deact_params = WebvhParameters {
            method: None,
            scid: None,
            update_keys: Some(vec![ka2.multikey()]),
            next_key_hashes: Some(vec![]),
            witness: None,
            watchers: None,
            portable: None,
            deactivated: Some(true),
            ttl: None,
        };
        let deact_hash_doc = serde_json::json!({
            "versionId": ea1.version_id,
            "versionTime": "2026-12-08T10:05:00Z",
            "parameters": deact_params,
            "state": ea1.state,
        });
        let deact_hash = layr0_sdk::webvh::compute_jcs_entry_hash(&deact_hash_doc).unwrap();
        let deact_vid = format!("2-{deact_hash}");
        let deact_sign_doc = serde_json::json!({
            "versionId": deact_vid,
            "versionTime": "2026-12-08T10:05:00Z",
            "parameters": deact_params,
            "state": ea1.state,
        });
        let deact_proof = serde_json::to_value(
            ka2.consume_to_sign(&deact_sign_doc, "2026-12-08T10:05:00Z")
                .unwrap(),
        )
        .unwrap();
        let ea2 = WebvhLogEntry {
            version_id: deact_vid.clone(),
            version_time: "2026-12-08T10:05:00Z".to_string(),
            parameters: deact_params,
            state: ea1.state.clone(),
            proof: vec![deact_proof],
        };
        let peer_a_jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&ea1)).unwrap();
        let peer_a_jsonl_v2_deact = serialize_did_jsonl(&[ea1, ea2]).unwrap();

        // Owner B: unrelated active v1 owner in `<state_dir>/did_logs/`.
        let xb = *IdentityKeypair::generate().public_key();
        let mldsa_b = MlDsa65KeyPair::generate().unwrap();
        let kb1 = PreRotatedUpdateKey::generate();
        let kb2 = PreRotatedUpdateKey::generate();
        let state_b1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.test:owners:owner-b",
            mldsa_b.public_key(),
            xb.as_bytes(),
            None,
            None,
            None,
            &[2, 1],
        );
        let (owner_b_did, eb1, _) =
            create_initial_entry(&state_b1, kb1, &kb2, "2026-12-08T10:00:00Z", false, None)
                .unwrap();
        let owner_b_jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&eb1)).unwrap();

        fs::write(
            dir.path().join("policy.toml"),
            format!(
                "allowed_peers = [\"{peer_a_did}\"]\ntrusted_owner_roots = [\"{owner_b_did}\"]\n"
            ),
        )
        .unwrap();

        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };

        // 1. Register peer A at v1 via verified did:webvh Connect.
        let conn = daemon
            .handle_op_with_creds(
                creds,
                AgentOp::Connect {
                    peer_did: peer_a_did.clone(),
                    peer_x25519_pub_b64: BASE64_STANDARD.encode(xa.as_bytes()),
                    peer_wire_versions: vec![2, 1],
                    peer_addr: None,
                    peer_mlkem768_pub_b64: None,
                    peer_mldsa65_pub_b64: Some(
                        BASE64_STANDARD.encode(mldsa_a.public_key().as_bytes()),
                    ),
                    peer_webvh_log: Some(WebvhLogBundle {
                        did_jsonl: peer_a_jsonl_v1,
                        witness_json: None,
                    }),
                },
            )
            .await;
        assert!(
            matches!(conn, AgentResponse::Connected { .. }),
            "registering peer A at v1 must succeed, got {conn:?}"
        );
        assert!(daemon.peers_by_did.lock().contains_key(&peer_a_did));
        let tip_before = daemon.webvh_tips.get_record(&peer_a_did).unwrap();
        assert_eq!(tip_before.last_seq, 1);
        assert!(!tip_before.deactivated);

        // 2. Place peer A's signed v2 deactivation and owner B's v1 log in `<state_dir>/did_logs/`.
        let did_logs_dir = dir.path().join(crate::agent::owner_auth::DID_LOGS_DIRNAME);
        fs::create_dir_all(&did_logs_dir).unwrap();
        fs::write(did_logs_dir.join("peer-a.jsonl"), &peer_a_jsonl_v2_deact).unwrap();
        fs::write(did_logs_dir.join("owner-b.jsonl"), &owner_b_jsonl_v1).unwrap();

        // 3. Resolve ONLY unrelated owner B -> B succeeds (only B returned), AND peer A's
        //    verified v2 deactivation retires peer A and persists tip seq=2 deactivated!
        let resolved_b = daemon
            .resolve_did_logs_for_dids(
                std::slice::from_ref(&owner_b_did),
                &[],
                Utc::now().timestamp(),
            )
            .await
            .expect("resolving unrelated owner B must succeed");
        assert_eq!(resolved_b.len(), 1);
        assert_eq!(resolved_b[0].did(), owner_b_did);

        assert!(
            !daemon.peers_by_did.lock().contains_key(&peer_a_did),
            "peer A must be retired from peers_by_did when its signed v2 deactivation is observed"
        );
        let tip_after = daemon.webvh_tips.get_record(&peer_a_did).unwrap();
        assert_eq!(tip_after.last_seq, 2);
        assert_eq!(tip_after.last_version_id, deact_vid);
        assert!(
            tip_after.deactivated,
            "peer A stored tip must be marked deactivated at seq=2"
        );
    }

    /// P3-A regression test: vanished reserved DIDs under persistent truncated polls MUST NOT
    /// lock out healthy uncached senders, and MUST expire after `MAX_UNSEEN_TRUNCATED_DID_POLLS`.
    #[tokio::test]
    async fn vanished_reservations_do_not_starve_healthy_sender_under_truncated_polls() {
        let (_dir, daemon) = test_daemon().await;
        let vanished_1 = "did:webvh:vanished1:example.test:agents:v1";
        let vanished_2 = "did:webvh:vanished2:example.test:agents:v2";
        let healthy = "did:webvh:healthy:example.test:agents:h1";

        {
            let mut q = daemon.deferred_did_fetches.lock();
            q.push_back(vanished_1.to_string());
            q.push_back(vanished_2.to_string());
        }

        // Poll 1 (truncated): both vanished DIDs are reserved; healthy DID is deferred to queue.
        let mut p1 = daemon.begin_sealed_did_fetch_poll(None);
        assert!(!p1.try_claim_fetch(healthy));
        daemon
            .deferred_did_fetches
            .lock()
            .push_back(healthy.to_string());
        daemon.finish_sealed_did_fetch_poll(&p1, false);

        // Poll 2 (truncated): vanished DIDs rotated to BACK, so healthy DID is reserved and
        // MUST claim fetch budget immediately on Poll 2!
        let mut p2 = daemon.begin_sealed_did_fetch_poll(None);
        assert!(
            p2.try_claim_fetch(healthy),
            "healthy uncached sender must not be starved by vanished reservations under truncated polls"
        );
        daemon.deferred_did_fetches.lock().remove(healthy);
        daemon.finish_sealed_did_fetch_poll(&p2, false);

        // After enough truncated polls without vanished_1/vanished_2 appearing, both expire.
        for _ in 0..=MAX_UNSEEN_TRUNCATED_DID_POLLS {
            let state = daemon.begin_sealed_did_fetch_poll(None);
            daemon.finish_sealed_did_fetch_poll(&state, false);
        }
        let q = daemon.deferred_did_fetches.lock();
        assert!(
            q.order.is_empty() && q.unseen_truncated_polls.is_empty(),
            "vanished reservations must expire cleanly after MAX_UNSEEN_TRUNCATED_DID_POLLS"
        );
    }

    #[test]
    fn relay_poll_backoff_transitions_and_caps() {
        let fast = Duration::from_millis(500);
        let ceiling = Duration::from_secs(15);
        let active_window = Duration::from_secs(30);
        let mut backoff = RelayPollBackoff::new(fast, ceiling, active_window);
        let t0 = Instant::now();

        // Pending handshake, deferred ACK, or handled work stays at fast_interval (500ms).
        assert_eq!(backoff.next_sleep(t0, true, false, None), fast);
        assert_eq!(backoff.next_sleep(t0, false, true, None), fast);
        backoff.on_poll_success(true, false, false);
        assert_eq!(backoff.next_sleep(t0, false, false, None), fast);

        // Active conversation window stays at active_interval (1s) even when poll was empty.
        backoff.on_poll_success(false, true, false);
        assert_eq!(
            backoff.next_sleep(t0 + Duration::from_secs(5), false, false, Some(t0)),
            Duration::from_secs(1)
        );

        // Once outside active window with no pending handshakes, idle polls back off exponentially:
        // 1s -> 2s -> 4s -> 8s -> 15s -> 15s.
        let idle_now = t0 + Duration::from_secs(45);
        let mut observed = Vec::new();
        for _ in 0..6 {
            observed.push(backoff.next_sleep(idle_now, false, false, Some(t0)));
            backoff.on_poll_success(false, false, false);
        }
        assert_eq!(
            observed,
            vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
                Duration::from_secs(15),
                Duration::from_secs(15),
            ]
        );

        // Notify wakes and resets idle backoff back to 0.
        backoff.on_woken_by_notify();
        assert_eq!(
            backoff.next_sleep(idle_now, false, false, None),
            Duration::from_secs(1)
        );

        // P2-A: After many consecutive idle polls (>10), a SINGLE transient 503 or single
        // repeated 429 MUST start at the gentle initial error step (<= 1s), NEVER jumping
        // straight to 30s because `consecutive_error_polls` is independent of
        // `consecutive_idle_polls`.
        let mut idle_then_503 = RelayPollBackoff::new(fast, ceiling, active_window);
        for _ in 0..12 {
            idle_then_503.on_poll_success(false, false, false);
        }
        assert_eq!(
            idle_then_503.next_sleep(idle_now, false, false, None),
            Duration::from_secs(15)
        );
        idle_then_503.on_poll_error(false);
        assert_eq!(
            idle_then_503.next_sleep(idle_now, false, false, None),
            Duration::from_millis(500)
        );
        idle_then_503.on_poll_error(false);
        assert_eq!(
            idle_then_503.next_sleep(idle_now, false, false, None),
            Duration::from_secs(1)
        );
        idle_then_503.on_poll_error(false);
        assert_eq!(
            idle_then_503.next_sleep(idle_now, false, false, None),
            Duration::from_secs(2)
        );
        // Any successful poll resets consecutive_error_polls back to 0.
        idle_then_503.on_poll_success(false, false, false);
        idle_then_503.on_poll_error(false);
        assert_eq!(
            idle_then_503.next_sleep(idle_now, false, false, None),
            Duration::from_millis(500)
        );

        let mut idle_then_429 = RelayPollBackoff::new(fast, ceiling, active_window);
        for _ in 0..12 {
            idle_then_429.on_poll_success(false, false, false);
        }
        idle_then_429.on_poll_error(true);
        assert_eq!(
            idle_then_429.next_sleep(idle_now, false, false, None),
            Duration::from_secs(1)
        );
        idle_then_429.on_poll_error(true);
        assert_eq!(
            idle_then_429.next_sleep(idle_now, false, false, None),
            Duration::from_secs(2)
        );
        idle_then_429.on_poll_error(true);
        assert_eq!(
            idle_then_429.next_sleep(idle_now, false, false, None),
            Duration::from_secs(4)
        );
        idle_then_429.on_poll_error(true);
        assert_eq!(
            idle_then_429.next_sleep(idle_now, false, false, None),
            Duration::from_secs(8)
        );
        idle_then_429.on_poll_error(true);
        assert_eq!(
            idle_then_429.next_sleep(idle_now, false, false, None),
            Duration::from_secs(16)
        );
        idle_then_429.on_poll_error(true);
        assert_eq!(
            idle_then_429.next_sleep(idle_now, false, false, None),
            RELAY_ERROR_BACKOFF_CAP
        );

        // Errors still back off even while a handshake is pending.
        backoff.on_poll_error(false);
        assert_eq!(
            backoff.next_sleep(idle_now, true, false, Some(idle_now)),
            Duration::from_millis(500)
        );
        backoff.on_poll_error(true);
        assert_eq!(
            backoff.next_sleep(idle_now, true, false, Some(idle_now)),
            Duration::from_secs(2)
        );
        backoff.on_poll_error(true);
        assert_eq!(
            backoff.next_sleep(idle_now, true, false, Some(idle_now)),
            Duration::from_secs(4)
        );

        // Default 2s idle ceiling keeps idle responders inside the 3s Wire v2 handshake window.
        let mut default_backoff = RelayPollBackoff::new(
            Duration::from_millis(500),
            Duration::from_secs(DEFAULT_RELAY_IDLE_POLL_SECS),
            DEFAULT_RELAY_ACTIVE_WINDOW,
        );
        assert_eq!(
            default_backoff.next_sleep(idle_now, false, false, None),
            Duration::from_secs(1)
        );
        default_backoff.on_poll_success(false, false, false);
        assert_eq!(
            default_backoff.next_sleep(idle_now, false, false, None),
            Duration::from_secs(2)
        );
        default_backoff.on_poll_success(false, false, false);
        assert_eq!(
            default_backoff.next_sleep(idle_now, false, false, None),
            Duration::from_secs(2)
        );

        // High test-overridden fast_interval (e.g. 60s) is never clamped down by default 2s ceiling.
        let slow_test_backoff = RelayPollBackoff::new(
            Duration::from_secs(60),
            Duration::from_secs(DEFAULT_RELAY_IDLE_POLL_SECS),
            Duration::from_secs(30),
        );
        assert_eq!(
            slow_test_backoff.next_sleep(t0, false, false, None),
            Duration::from_secs(60)
        );

        // Programmatic Duration::MAX is clamped to MAX_RELAY_IDLE_POLL_INTERVAL (300s) so
        // `Instant + Duration` arithmetic can never panic on overflow.
        let clamped_backoff = RelayPollBackoff::new(
            Duration::from_millis(500),
            Duration::MAX,
            Duration::from_secs(30),
        );
        assert_eq!(clamped_backoff.idle_ceiling, MAX_RELAY_IDLE_POLL_INTERVAL);
    }

    #[test]
    fn cli_parses_relay_idle_poll_secs_and_rejects_out_of_range() {
        use crate::cli::{Cli, Command};
        use clap::Parser;

        let default_cli = Cli::try_parse_from(["layr0", "agent"]).unwrap();
        match default_cli.command {
            Command::Agent {
                relay_idle_poll_secs,
                ..
            } => assert_eq!(relay_idle_poll_secs, DEFAULT_RELAY_IDLE_POLL_SECS),
            other => panic!("expected Agent, got {other:?}"),
        }

        let custom_cli =
            Cli::try_parse_from(["layr0", "agent", "--relay-idle-poll-secs", "25"]).unwrap();
        match custom_cli.command {
            Command::Agent {
                relay_idle_poll_secs,
                ..
            } => assert_eq!(relay_idle_poll_secs, 25),
            other => panic!("expected Agent, got {other:?}"),
        }

        assert!(Cli::try_parse_from(["layr0", "agent", "--relay-idle-poll-secs", "0"]).is_err());
        assert!(Cli::try_parse_from(["layr0", "agent", "--relay-idle-poll-secs", "301"]).is_err());
    }

    #[test]
    fn relay_poll_backoff_ws_mode_defers_idle_polls_to_reconcile_interval() {
        let t0 = Instant::now();
        let mut backoff = RelayPollBackoff::new(
            Duration::from_millis(500),
            Duration::from_secs(DEFAULT_RELAY_IDLE_POLL_SECS),
            Duration::from_secs(30),
        );
        let reconcile = Duration::from_secs(DEFAULT_RELAY_WS_RECONCILE_SECS);

        // Even during the 30s active window, healthy WS backs off straight to reconcile interval.
        assert_eq!(
            backoff.next_sleep_with_ws(t0, false, false, Some(t0), true, reconcile, t0),
            reconcile
        );
        // After 30s elapsed since anchor, sleeps only the remaining 90s.
        let t30 = t0 + Duration::from_secs(30);
        assert_eq!(
            backoff.next_sleep_with_ws(t30, false, false, Some(t0), true, reconcile, t0),
            Duration::from_secs(90)
        );
        // Deferred ACKs still retry promptly at fast_interval even while WS is connected.
        assert_eq!(
            backoff.next_sleep_with_ws(t0, false, true, None, true, reconcile, t0),
            Duration::from_millis(500)
        );
        // Active in-flight handshake keeps 1s safety net while WS is connected.
        assert_eq!(
            backoff.next_sleep_with_ws(t0, true, false, None, true, reconcile, t0),
            Duration::from_secs(1)
        );
        // HTTP drain error uses error backoff instead of waiting 120s.
        backoff.on_poll_error(false);
        assert_eq!(
            backoff.next_sleep_with_ws(t0, false, false, None, true, reconcile, t0),
            Duration::from_millis(500)
        );
        // WS push wake MUST NOT clear HTTP 429 rate-limit backoff state.
        backoff.on_poll_error(true);
        let rl_before = backoff.next_sleep_with_ws(t0, false, false, None, true, reconcile, t0);
        backoff.on_ws_push_wake();
        assert!(backoff.last_poll_rate_limited);
        assert_eq!(
            backoff.next_sleep_with_ws(t0, false, false, None, true, reconcile, t0),
            rl_before
        );
        // Leftover truncated/full-queue drain work retries at fast_interval instead of 120s.
        backoff.on_poll_success_with_more(true, false, false, true);
        assert_eq!(
            backoff.next_sleep_with_ws(t0, false, false, None, true, reconcile, t0),
            Duration::from_millis(500)
        );
        // Normal drained poll returns to reconcile interval.
        backoff.on_poll_success_with_more(true, false, false, false);
        assert_eq!(
            backoff.next_sleep_with_ws(t0, false, false, Some(t0), true, reconcile, t0),
            reconcile
        );
        // When WS disconnects after an idle poll, falls back immediately to standard HTTP polling schedule.
        backoff.on_poll_success_with_more(false, true, false, false);
        backoff.on_woken_by_notify();
        assert_eq!(
            backoff.next_sleep_with_ws(t0, false, false, Some(t0), false, reconcile, t0),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn cli_parses_relay_ws_flags_and_bounds() {
        use crate::cli::{Cli, Command};
        use clap::Parser;

        let default_cli = Cli::try_parse_from(["layr0", "agent"]).unwrap();
        match default_cli.command {
            Command::Agent {
                relay_ws,
                relay_ws_reconcile_secs,
                ..
            } => {
                assert!(relay_ws);
                assert_eq!(relay_ws_reconcile_secs, DEFAULT_RELAY_WS_RECONCILE_SECS);
            }
            other => panic!("expected Agent, got {other:?}"),
        }

        let disabled_cli = Cli::try_parse_from([
            "layr0",
            "agent",
            "--relay-ws=false",
            "--relay-ws-reconcile-secs",
            "60",
        ])
        .unwrap();
        match disabled_cli.command {
            Command::Agent {
                relay_ws,
                relay_ws_reconcile_secs,
                ..
            } => {
                assert!(!relay_ws);
                assert_eq!(relay_ws_reconcile_secs, 60);
            }
            other => panic!("expected Agent, got {other:?}"),
        }

        assert!(Cli::try_parse_from(["layr0", "agent", "--relay-ws-reconcile-secs", "0"]).is_err());
        assert!(
            Cli::try_parse_from(["layr0", "agent", "--relay-ws-reconcile-secs", "3601"]).is_err()
        );
    }

    /// Regression test (P2-1 + P2-2 #3): `op_ensure_peer_quiet` MUST always verify
    /// `peer_webvh_log` even when keys match, reject malformed / rolled-back / forked logs,
    /// advance the persisted monotonic tip while keeping `peer_id` + any live session intact,
    /// and upgrade `Manual` registrations to `VerifiedWebvhLog`.
    #[tokio::test]
    async fn op_ensure_peer_quiet_verifies_webvh_log_advances_tip_and_preserves_session() {
        use layr0_core::crypto::pq::MlKem768DecapsulationKey;
        use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
        use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
        use layr0_sdk::webvh::{
            create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
        };

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        {
            let lock = StateDirLock::acquire(dir.path()).unwrap();
            CustodyIdentity::create_and_persist(
                &lock,
                &crate::custody::InitIdentityOptions {
                    host: "example.com".into(),
                    path_segments: vec!["agents".into(), "alice".into()],
                    with_legacy_ed25519: false,
                    accept_weak_custody: true,
                    force: true,
                    allowed_client_uids: Vec::new(),
                },
            )
            .unwrap();
        }
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let creds = PeerCredentials {
            uid: daemon.daemon_uid,
            gid: 0,
            pid: 0,
        };

        // Construct a valid 2-entry `did:webvh` log whose v1 and v2 carry IDENTICAL keys
        // (same X25519, ML-KEM-768, ML-DSA-65), plus an alternate forked v2' with identical keys.
        let mldsa = MlDsa65KeyPair::generate().unwrap();
        let x25519 = IdentityKeypair::generate();
        let (_, mlkem_ek) = MlKem768DecapsulationKey::generate().unwrap();

        let k1 = PreRotatedUpdateKey::generate();
        let k2_b64 = SigningIdentity::generate().signing_key_base64();
        let k2_real = PreRotatedUpdateKey::from_signing_identity(
            SigningIdentity::from_base64(&k2_b64).unwrap(),
        );
        let k2_fork = PreRotatedUpdateKey::from_signing_identity(
            SigningIdentity::from_base64(&k2_b64).unwrap(),
        );
        let k3_real = PreRotatedUpdateKey::generate();
        let k3_fork = PreRotatedUpdateKey::generate();

        let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
            "did:webvh:{SCID}:example.com:agents:bob",
            mldsa.public_key(),
            x25519.public_key().as_bytes(),
            Some(&mlkem_ek),
            None,
            None,
            &[2, 1],
        );
        let (peer_did, e1, _) =
            create_initial_entry(&state1, k1, &k2_real, "2026-12-08T10:00:00Z", false, None)
                .unwrap();

        let state_same_keys = build_v2_did_document_from_pubkeys_with_mlkem(
            &peer_did,
            mldsa.public_key(),
            x25519.public_key().as_bytes(),
            Some(&mlkem_ek),
            None,
            None,
            &[2, 1],
        );
        let e2_real = create_update_entry(
            &e1.version_id,
            &state_same_keys,
            k2_real,
            &k3_real,
            "2026-12-08T10:05:00Z",
        )
        .unwrap();
        let e2_fork = create_update_entry(
            &e1.version_id,
            &state_same_keys,
            k2_fork,
            &k3_fork,
            "2026-12-08T10:06:00Z",
        )
        .unwrap();

        let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
        let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2_real.clone()]).unwrap();
        let jsonl_fork = serialize_did_jsonl(&[e1.clone(), e2_fork.clone()]).unwrap();

        let x25519_b64 = BASE64_STANDARD.encode(x25519.public_key().as_bytes());
        let mlkem_b64 = Some(BASE64_STANDARD.encode(mlkem_ek));
        let mldsa_b64 = Some(BASE64_STANDARD.encode(mldsa.public_key().as_bytes()));

        // 1. Register initially as Manual, then ensure quiet registration with verified v1 upgrades
        //    `key_source` from `Manual` -> `VerifiedWebvhLog`.
        let manual = daemon
            .op_ensure_peer_quiet(
                creds,
                peer_did.clone(),
                x25519_b64.clone(),
                mlkem_b64.clone(),
                mldsa_b64.clone(),
                None,
            )
            .await;
        assert!(
            matches!(manual, AgentResponse::Connected { .. }),
            "{manual:?}"
        );
        assert_eq!(
            daemon
                .peers_by_did
                .lock()
                .get(&peer_did)
                .unwrap()
                .key_source,
            PeerKeySource::Manual
        );

        let v1_resp = daemon
            .op_ensure_peer_quiet(
                creds,
                peer_did.clone(),
                x25519_b64.clone(),
                mlkem_b64.clone(),
                mldsa_b64.clone(),
                Some(WebvhLogBundle {
                    did_jsonl: jsonl_v1.clone(),
                    witness_json: None,
                }),
            )
            .await;
        let v1_peer_id = match v1_resp {
            AgentResponse::Connected { peer_id, .. } => PeerId(peer_id),
            other => panic!("expected Connected for v1 upgrade, got {other:?}"),
        };
        {
            let book = daemon.peers_by_did.lock();
            let entry = book.get(&peer_did).unwrap();
            assert_eq!(entry.key_source, PeerKeySource::VerifiedWebvhLog);
            assert_eq!(entry.last_webvh_seq, Some(1));
        }

        // Start a Wire v2 handshake on `v1_peer_id` so we can prove advancing to v2 with
        // identical keys preserves the exact `peer_id` and active session state.
        daemon
            .initiate_peer_handshake(&peer_did, x25519.public_key(), v1_peer_id)
            .unwrap();
        assert!(daemon
            .session_manager
            .peer_session_state(v1_peer_id)
            .is_some());

        // 2. Advance to verified v2 (identical keys): tip advances to seq 2 while `peer_id`
        //    and the in-progress session stay intact!
        let v2_resp = daemon
            .op_ensure_peer_quiet(
                creds,
                peer_did.clone(),
                x25519_b64.clone(),
                mlkem_b64.clone(),
                mldsa_b64.clone(),
                Some(WebvhLogBundle {
                    did_jsonl: jsonl_v2.clone(),
                    witness_json: None,
                }),
            )
            .await;
        match v2_resp {
            AgentResponse::Connected { peer_id, .. } => assert_eq!(PeerId(peer_id), v1_peer_id),
            other => panic!("expected Connected reusing peer_id on v2 tip advance, got {other:?}"),
        }
        assert!(
            daemon
                .session_manager
                .peer_session_state(v1_peer_id)
                .is_some(),
            "quiet registration with unchanged verified keys must NOT retire existing session"
        );
        {
            let book = daemon.peers_by_did.lock();
            let entry = book.get(&peer_did).unwrap();
            assert_eq!(entry.last_webvh_seq, Some(2));
            assert_eq!(
                entry.last_webvh_version_id.as_deref(),
                Some(e2_real.version_id.as_str())
            );
        }

        // 3. Rolled-back v1 log (matching keys) MUST be rejected fail-closed!
        let rollback = daemon
            .op_ensure_peer_quiet(
                creds,
                peer_did.clone(),
                x25519_b64.clone(),
                mlkem_b64.clone(),
                mldsa_b64.clone(),
                Some(WebvhLogBundle {
                    did_jsonl: jsonl_v1,
                    witness_json: None,
                }),
            )
            .await;
        match rollback {
            AgentResponse::Error { code, .. } => assert_eq!(code, "webvh_pin_violation"),
            other => {
                panic!("rolled-back webvh log with matching keys must fail closed, got {other:?}")
            }
        }

        // 4. Forked v2' log (matching keys) MUST be rejected fail-closed!
        let fork = daemon
            .op_ensure_peer_quiet(
                creds,
                peer_did.clone(),
                x25519_b64.clone(),
                mlkem_b64.clone(),
                mldsa_b64.clone(),
                Some(WebvhLogBundle {
                    did_jsonl: jsonl_fork,
                    witness_json: None,
                }),
            )
            .await;
        match fork {
            AgentResponse::Error { code, .. } => assert_eq!(code, "webvh_pin_violation"),
            other => panic!("forked webvh log with matching keys must fail closed, got {other:?}"),
        }

        // 5. Malformed log (matching keys) MUST be rejected fail-closed!
        let malformed = daemon
            .op_ensure_peer_quiet(
                creds,
                peer_did.clone(),
                x25519_b64,
                mlkem_b64,
                mldsa_b64,
                Some(WebvhLogBundle {
                    did_jsonl: "{not-valid-jsonl\n".to_string(),
                    witness_json: None,
                }),
            )
            .await;
        assert!(
            matches!(malformed, AgentResponse::Error { .. }),
            "malformed webvh log with matching keys must fail closed, got {malformed:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn daemon_handle_shutdown_releases_state_dir_lock_with_open_connection() {
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        {
            let lock = StateDirLock::acquire(dir.path()).unwrap();
            let options = crate::custody::InitIdentityOptions {
                host: "127.0.0.1%3A9".to_string(),
                path_segments: vec!["agents".into(), "shutdown-lock".into()],
                with_legacy_ed25519: false,
                accept_weak_custody: true,
                force: true,
                allowed_client_uids: Vec::new(),
            };
            CustodyIdentity::create_and_persist(&lock, &options).unwrap();
        }
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        let handle = {
            let daemon = AgentDaemon::start(cfg).await.unwrap();
            daemon.spawn_serving().await.unwrap()
        };
        let sock = handle.socket_path().to_path_buf();

        // Hold an open blocking WaitInbox connection on `agent.sock` so a server-side
        // connection task owns an `Arc<AgentDaemon>` when `shutdown()` is called.
        let waiter = tokio::spawn(async move {
            let _ = crate::agent::socket::AgentClient::new(sock)
                .call(&AgentOp::WaitInbox {
                    from_did: None,
                    after_seq: None,
                    after_boot_id: None,
                    timeout_ms: 10_000,
                })
                .await;
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while handle.daemon.wait_inbox_waiters.load(Ordering::Acquire) == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "WaitInbox handler never entered"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        handle.shutdown().await;
        // `<state_dir>/lock` MUST be released immediately with zero retry/sleep.
        let lock = StateDirLock::acquire(dir.path())
            .expect("DaemonHandle::shutdown must release StateDirLock even with open connections");
        drop(lock);
        let _ = waiter.await;
    }

    /// Regression test (Round 2 P3-2): when Attempt 1 of `establish_post_invite_relay_session`
    /// posts `0x07(R1)` cleanly and Attempt 2's resend fails to post, the daemon MUST keep `R1`
    /// and `repeatable_init` intact so an in-flight `0x08(R1)` from the inviter still completes.
    #[tokio::test]
    async fn post_invite_failed_resend_preserves_pending_receiver_index() {
        use axum::extract::State;
        use axum::http::StatusCode;
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use layr0_core::identity::IdentityKeypair;

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        {
            let lock = StateDirLock::acquire(dir.path()).unwrap();
            CustodyIdentity::create_and_persist(
                &lock,
                &crate::custody::InitIdentityOptions {
                    host: "example.com".into(),
                    path_segments: vec!["agents".into(), "bob-resend".into()],
                    with_legacy_ed25519: false,
                    accept_weak_custody: true,
                    force: true,
                    allowed_client_uids: Vec::new(),
                },
            )
            .unwrap();
        }
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();

        #[derive(Clone, Default)]
        struct StubState {
            send_calls: Arc<AtomicU64>,
            first_init: Arc<parking_lot::Mutex<Option<Vec<u8>>>>,
        }

        let state = StubState::default();
        let app = Router::new()
            .route(
                "/health",
                get(|| async {
                    Json(serde_json::json!({
                        "status": "ok",
                        "service": "layr0-relay",
                        "version": "0.6.1"
                    }))
                }),
            )
            .route(
                "/v2/messages",
                get(|| async { Json(serde_json::json!({"messages": [], "has_more": false})) }),
            )
            .route(
                "/v2/send",
                post(
                    |State(st): State<StubState>, Json(body): Json<serde_json::Value>| async move {
                        let call = st.send_calls.fetch_add(1, Ordering::SeqCst) + 1;
                        if call == 1 {
                            let raw = BASE64_STANDARD
                                .decode(body["payload"].as_str().unwrap())
                                .unwrap();
                            *st.first_init.lock() = Some(raw);
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({"ok": true, "id": 1})),
                            )
                        } else {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({"error": "simulated resend outage"})),
                            )
                        }
                    },
                ),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let relay_url = format!("http://{addr}");
        let (relay, _) = DaemonRelayClient::connect(&relay_url, true, &EgressPolicy::default())
            .await
            .unwrap();
        *daemon.relay_client.write() = Some(relay.clone());

        let peer_x25519 = IdentityKeypair::generate();
        let peer_pub = *peer_x25519.public_key();
        let peer_did = "did:key:z6MkResendPeer".to_string();
        let creds = PeerCredentials {
            uid: daemon.daemon_uid,
            gid: 0,
            pid: 0,
        };
        let connected = daemon
            .op_connect_quiet(
                creds,
                peer_did.clone(),
                BASE64_STANDARD.encode(peer_pub.as_bytes()),
                vec![2],
                None,
                None,
                None,
                None,
            )
            .await;
        let peer_id = match connected {
            AgentResponse::Connected { peer_id, .. } => PeerId(peer_id),
            other => panic!("expected Connected, got {other:?}"),
        };

        let res = daemon
            .establish_post_invite_relay_session(
                &peer_did,
                peer_id,
                &peer_pub,
                &relay,
                Duration::from_secs(2),
            )
            .await;
        assert!(
            res.is_err(),
            "Attempt 2 500 error should return Err, got {res:?}"
        );
        assert_eq!(
            state.send_calls.load(Ordering::SeqCst),
            2,
            "must have attempted initial send + one resend"
        );

        let first_init = state
            .first_init
            .lock()
            .clone()
            .expect("first 0x07 must be captured");
        let first_sender_idx = HandshakeInitPQ::decode_from(&first_init)
            .unwrap()
            .sender_index;

        assert_eq!(
            daemon.session_manager.peer_session_state(peer_id),
            Some(SessionState::AwaitingConfirm),
            "failed resend must keep AwaitingConfirm session alive"
        );
        assert_eq!(
            daemon.session_manager.receiver_index_for_peer(peer_id),
            Some(first_sender_idx),
            "failed resend must preserve Attempt 1's receiver index"
        );
        assert!(
            daemon
                .peers_by_did
                .lock()
                .get(&peer_did)
                .unwrap()
                .repeatable_init
                .is_some(),
            "failed resend must keep repeatable_init intact"
        );

        // Prove an in-flight `0x08` answering Attempt 1's `0x07` still completes cleanly!
        let peer_mgr = SessionManager::new(peer_x25519);
        let own_x25519_pub = {
            let id = daemon.identity.read().await;
            x25519_dalek::PublicKey::from(id.x25519_public_bytes())
        };
        let resp_pkt = peer_mgr
            .accept_v2_handshake_init(
                &first_init,
                &own_x25519_pub,
                PeerId(1),
                None,
                OversightMode::Autonomous,
                None,
            )
            .unwrap();
        let (completed_id, _) = daemon
            .session_manager
            .complete_v2_handshake_resp_confirming(&resp_pkt, Some(&peer_did))
            .expect("in-flight 0x08 for preserved receiver index must complete");
        assert_eq!(completed_id, peer_id);
        assert!(daemon.session_manager.is_session_upgraded(peer_id));

        server.abort();
    }

    /// Regression test (Round 2 P3-1): a freshly invited peer gets a bounded repeat budget
    /// matching `POST_INVITE_HANDSHAKE_BACKOFFS_MS.len() - 1` so slow pairings do not log
    /// false `relay_poison_dropped` entries, while any replay beyond that budget is still audited.
    #[tokio::test]
    async fn post_invite_repeat_budget_excuses_backoff_repeats_and_audits_flood() {
        use axum::http::StatusCode;
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use layr0_core::identity::IdentityKeypair;

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        {
            let lock = StateDirLock::acquire(dir.path()).unwrap();
            CustodyIdentity::create_and_persist(
                &lock,
                &crate::custody::InitIdentityOptions {
                    host: "example.com".into(),
                    path_segments: vec!["agents".into(), "alice-budget".into()],
                    with_legacy_ed25519: false,
                    accept_weak_custody: true,
                    force: true,
                    allowed_client_uids: Vec::new(),
                },
            )
            .unwrap();
        }
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();

        let app = Router::new()
            .route(
                "/health",
                get(|| async {
                    Json(serde_json::json!({
                        "status": "ok",
                        "service": "layr0-relay",
                        "version": "0.6.1"
                    }))
                }),
            )
            .route(
                "/v2/send",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({"ok": true, "id": 1})),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let (relay, _) =
            DaemonRelayClient::connect(&format!("http://{addr}"), true, &EgressPolicy::default())
                .await
                .unwrap();

        let peer_x25519 = IdentityKeypair::generate();
        let peer_pub = *peer_x25519.public_key();
        let peer_did = "did:key:z6MkBudgetPeer".to_string();
        let creds = PeerCredentials {
            uid: daemon.daemon_uid,
            gid: 0,
            pid: 0,
        };
        let connected = daemon
            .op_connect_quiet(
                creds,
                peer_did.clone(),
                BASE64_STANDARD.encode(peer_pub.as_bytes()),
                vec![2],
                None,
                None,
                None,
                None,
            )
            .await;
        assert!(matches!(connected, AgentResponse::Connected { .. }));

        // Simulate `register_invited_peer` granting the bounded post-invite repeat budget.
        let budget = (POST_INVITE_HANDSHAKE_BACKOFFS_MS.len().saturating_sub(1)) as u8;
        daemon
            .peers_by_did
            .lock()
            .get_mut(&peer_did)
            .unwrap()
            .post_invite_repeat_budget = budget;

        let peer_mgr = SessionManager::new(peer_x25519);
        let own_x25519_pub = {
            let id = daemon.identity.read().await;
            x25519_dalek::PublicKey::from(id.x25519_public_bytes())
        };
        let init_pkt = peer_mgr
            .initiate_v2_handshake(
                &own_x25519_pub,
                PeerId(1),
                OversightMode::Autonomous,
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap();
        let make_env = |id: &str| relay_http::RelayInboxEnvelope {
            id: id.to_string(),
            from: peer_did.clone(),
            to: "did:example:self".to_string(),
            msg_type: "session_setup".to_string(),
            payload: BASE64_STANDARD.encode(&init_pkt),
            receiver_index: None,
            setup_mac: None,
            created_at: None,
        };

        let mut acks = Vec::new();
        let mut fetches = PollDidFetchState::default();
        // Copy 1: accepted.
        assert!(
            daemon
                .process_relay_session_setup(&relay, &make_env("env-0"), &mut acks, &mut fetches)
                .await
        );
        // Copies 2..=1+budget (all honest post-invite backoff repeats): excused quietly.
        for i in 1..=budget {
            daemon
                .process_relay_session_setup(
                    &relay,
                    &make_env(&format!("env-{i}")),
                    &mut acks,
                    &mut fetches,
                )
                .await;
        }
        let audit_before_flood =
            std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
        assert!(
            !audit_before_flood.contains("rejected 0x07 HandshakeInitPQ"),
            "honest post-invite repeats within budget must not log poison: {audit_before_flood}"
        );

        // Next copy beyond budget: MUST be audited as replay poison!
        daemon
            .process_relay_session_setup(&relay, &make_env("env-flood"), &mut acks, &mut fetches)
            .await;
        let audit_after_flood =
            std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
        assert!(
            audit_after_flood.contains("rejected 0x07 HandshakeInitPQ"),
            "repeat beyond post-invite budget must still be audited: {audit_after_flood}"
        );

        server.abort();
    }
}
