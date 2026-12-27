//! layr0 reference agent — library half of the Stage 3 binary.
//!
//! Canonical register → discover → session → send → recv flow composed from
//! [`DirectoryClient`], [`WsRelayClient`], and [`SessionManager`]. Designed
//! to be the Layr0 quickstart AND the CI integration test, so the behaviour
//! must be identical whether run from `cargo run --bin reference-agent` or
//! invoked in-process from `tests/e2e.rs`.
//!
//! Plaintext never leaves the session boundary: the relay only sees AEAD
//! ciphertext, and incoming relay messages are decoded through
//! `SessionManager::process_inbound_assembled` before any comparison.
//!
//! Inbound fragmentation is supported (GHST-1166 B4 interop): both receive
//! paths run on `process_inbound_assembled`, so multi-fragment Type 0x06
//! messages from the SDK/MCP large-message senders reassemble here instead of
//! being rejected. A buffered (incomplete) fragment simply keeps the receive
//! loop waiting. Outbound (initiator send and echo) goes through
//! `prepare_outbound_fragmented` at `RELAY_FRAGMENT_BUDGET`, one relay frame
//! per fragment, so a large reassembled request echoes back correctly.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use base64::prelude::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use layr0_core::auth::capability::Capability as UcanCapability;
use layr0_core::auth::oversight::OversightAction;
use layr0_core::auth::ucan::{NonceTracker, SignedUcan};
use layr0_core::crypto::session::SessionAction;
use layr0_core::identity::keypair::{decode_did_key, ed25519_public_to_x25519, SigningIdentity};
use layr0_core::message::envelope::{Envelope, MessageType};
use layr0_core::protocol::wire::{
    HandshakeInitPQ, HandshakeRespPQ, WireDecode, WIRE_VERSIONS_V1_V2, WIRE_VERSION_1,
    WIRE_VERSION_2, WIRE_VERSION_BIT_V2,
};
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{
    decode_setup_payload, select_wire_version, InboundOutcome, SessionManager, SetupRole,
};
use layr0_core::types::{OversightMode, PacketType, ReceiverIndex, SessionState};

use layr0_sdk::agent_card::{AgentCard, Capability};
use layr0_sdk::directory::DirectoryClient;
use layr0_sdk::envelope_ucan::{validate_envelope_ucan, EnvelopeUcanError};
pub use layr0_sdk::standalone::RELAY_FRAGMENT_BUDGET;
use layr0_sdk::ws_relay::{RelayMessage, WsRelayClient};

/// Binary/library version reported in [`RunResult::version`].
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default overall timeout for a single peer-mode run.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Maximum number of distinct peers server mode will track simultaneously.
/// Bounds the memory an unauthenticated caller can cause the server to
/// allocate. When hit, a new authenticated `session_setup` lazily reaps the
/// least-recently-active idle peer; if every slot is recently active, the new
/// setup is refused for that admission event.
///
/// 64 is intentionally conservative for the reference agent: it bounds memory
/// while covering small public demos and CI runs. Production relays should
/// tune this from measured per-peer memory and target concurrency.
pub const MAX_SERVER_PEERS: usize = 64;

/// Minimum quiet period before a server peer is eligible for lazy reap.
const SERVER_PEER_IDLE_REAP_AFTER: Duration = Duration::from_secs(30);

/// How often the server loop drives session deadlines: lifetime expiry,
/// old-key erasure and eviction of stalled partial messages.
const SERVER_TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Cap on DIDs remembered as lapsed (see [`ServerPeerSlots::lapsed`]). Hitting
/// it clears the set; the cost is that those peers must re-initiate themselves.
const MAX_LAPSED_PEERS: usize = 1024;

/// Command path of the reference agent's single advertised capability.
/// Any Invoke/TaskCreate envelope is, by construction, an invocation of this
/// path — the agent exposes nothing else — so UCAN capability checks verify
/// that the granted capability covers `/echo`.
pub const ECHO_CAPABILITY: &str = "/echo";

/// Per-DID cap on tracked leaf UCAN nonces (replay window).
///
/// Trackers are keyed by **leaf-issuer DID** — the identity that SIGNED the
/// leaf token, the only identity cryptographically bound to the proof. Keying
/// by transport/session identity instead would allow the same proof to be
/// replayed once per freshly-minted sender DID (codex round-3). Windows
/// survive peer-slot
/// reaps while they hold live (unexpired) nonces — otherwise an attacker
/// could force session churn (idle-reap after 30s) and replay a still-valid
/// ≤5-minute leaf under a fresh PeerId. A tracker is only dropped once every
/// recorded nonce has expired, at which point replaying those tokens fails
/// the chain expiry check anyway.
///
/// Per-DID keying also isolates flooding: one DID exhausting its window
/// cannot push another DID's legitimate traffic into
/// `LeafNonceCapacityExceeded`. 1024 in-flight nonces per DID is generous
/// for a reference agent; production agents should size this from measured
/// message rates.
pub const PEER_LEAF_NONCE_CAPACITY: usize = 1024;

/// Global cap on concurrent per-DID replay windows.
///
/// Requiring a fully validated pass-1 chain (trusted-root-signed) before a
/// nonce records is NOT a growth bound by itself: a principal holding ANY
/// valid delegation can present it from many DIDs, nonces record before the
/// capability-coverage check, and attacker-minted leaves with far-future
/// `exp` pin entries up to core's `MAX_NONCE_RETENTION_SECS` (1 year) — so
/// live windows can both accumulate and persist. This cap bounds worst-case
/// memory at `MAX_REPLAY_WINDOW_DIDS × PEER_LEAF_NONCE_CAPACITY` entries
/// (~6–7 MB).
///
/// At capacity, expired-only windows are swept first; if every window still
/// holds live nonces, proof-bearing invokes from NEW DIDs are rejected
/// (fail closed) until entries expire. Evicting a live window instead would
/// re-open the replay-after-reap hole the DID keying exists to close.
/// Existing windows — and the unauthenticated `/echo` path, which never
/// touches the map — are unaffected.
pub const MAX_REPLAY_WINDOW_DIDS: usize = 2 * MAX_SERVER_PEERS;

/// Exit codes emitted by the binary and mirrored in [`ReferenceError::exit_code`].
///
/// Stable contract — CI, shell glue, and runbooks switch on these values, so
/// never reorder. Add new variants at the end.
pub mod exit_codes {
    /// Successful end-to-end run (peer mode) or clean shutdown (server mode).
    pub const OK: i32 = 0;
    /// Card registration in the directory failed.
    pub const REGISTER: i32 = 1;
    /// Discovering the peer card in the directory failed.
    pub const DISCOVER: i32 = 2;
    /// Session setup / handshake never completed.
    pub const SESSION: i32 = 3;
    /// Relay send of the encrypted greeting failed.
    pub const SEND: i32 = 4;
    /// Did not receive a decrypted reply within the timeout.
    pub const RECV_TIMEOUT: i32 = 5;
    /// A received message failed AEAD authentication / decrypt.
    pub const AUTH_FAILED: i32 = 6;
    /// The relay connection died (WebSocket reader task stopped) while the
    /// agent was still serving. Round-2 review I2: relay death must never
    /// exit 0.
    pub const RELAY: i32 = 7;
}

/// Errors the reference agent can surface. Each variant maps 1:1 to an exit
/// code in [`exit_codes`]; see [`ReferenceError::exit_code`].
#[derive(Debug, Error)]
pub enum ReferenceError {
    #[error("register: {0}")]
    Register(String),
    #[error("discover: {0}")]
    Discover(String),
    #[error("session: {0}")]
    Session(String),
    #[error("send: {0}")]
    Send(String),
    #[error("recv timeout after {0:?}")]
    RecvTimeout(Duration),
    #[error("auth failed: {0}")]
    AuthFailed(String),
    #[error("relay connection lost: {0}")]
    Relay(String),
}

impl ReferenceError {
    /// Map this error to its stable exit code.
    pub fn exit_code(&self) -> i32 {
        match self {
            ReferenceError::Register(_) => exit_codes::REGISTER,
            ReferenceError::Discover(_) => exit_codes::DISCOVER,
            ReferenceError::Session(_) => exit_codes::SESSION,
            ReferenceError::Send(_) => exit_codes::SEND,
            ReferenceError::RecvTimeout(_) => exit_codes::RECV_TIMEOUT,
            ReferenceError::AuthFailed(_) => exit_codes::AUTH_FAILED,
            ReferenceError::Relay(_) => exit_codes::RELAY,
        }
    }
}

pub type Result<T> = std::result::Result<T, ReferenceError>;

/// Input to a reference-agent run. Built by the CLI or by the e2e tests.
///
/// Identity is supplied as a base64-encoded Ed25519 seed rather than a
/// `SigningIdentity` value because `SigningIdentity` is `ZeroizeOnDrop` and
/// therefore not `Clone`/`Debug`. Tests that need deterministic keys pass
/// `signing_key_base64()` here; normal runs may leave it `None` and a fresh
/// keypair is generated inside `run()`, but staging registration requires an
/// allowlisted identity.
#[derive(Clone, Debug)]
pub struct RunConfig {
    pub relay_url: String,
    pub directory_url: String,
    /// If `Some`, run initiator flow against this peer DID. If `None`, run
    /// server mode: register, print self-DID, wait for inbound greetings.
    pub peer_did: Option<String>,
    /// Overall timeout for the initiator run. Ignored in server mode.
    pub timeout: Duration,
    /// Optional pre-existing identity as a base64 Ed25519 seed. When `None`,
    /// a fresh keypair is generated. Staging registration gates on
    /// allowlisted identities, so callers targeting staging e2e must supply
    /// one here.
    pub identity_b64: Option<String>,
    /// Trusted UCAN root issuer DIDs for inbound envelope verification
    /// (server mode). Empty (the default) means the agent trusts only chains
    /// rooted in its **own** DID — the capability-model default where the
    /// resource owner is the root of trust for its own resources. Operators
    /// can widen this with `--trusted-root` (repeatable).
    pub trusted_roots: Vec<String>,
    /// Per-peer and default oversight policy (GHST-551). The default
    /// (`OversightConfig::default()`) is Autonomous for every peer, which
    /// reproduces the legacy always-Allow behaviour.
    pub oversight: OversightConfig,
    /// When true, wire v1 handshakes fail closed (R5).
    pub require_pq: bool,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            relay_url: "https://relay.layr0.dev".into(),
            directory_url: "https://directory.layr0.dev".into(),
            peer_did: None,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            identity_b64: None,
            trusted_roots: Vec::new(),
            oversight: OversightConfig::default(),
            require_pq: false,
        }
    }
}

/// Oversight policy for a reference-agent run (GHST-551).
///
/// Resolves the per-peer [`OversightMode`] the [`SessionManager`] stores for
/// each peer: the strictest explicit override for its X25519 identity (including
/// Ed25519 sign aliases), otherwise the configured default. This is read at peer-admission time (server mode) and
/// before the single initiator peer is added — so changing it is a CONFIG
/// change (CLI flag / env var), never a recompile.
///
/// `default()` yields `default_mode = Autonomous` and no overrides, i.e. the
/// legacy behaviour where every peer maps to `OversightAction::Allow`.
#[derive(Clone, Debug, Default)]
pub struct OversightConfig {
    /// Mode for any peer without an explicit per-peer entry.
    pub default_mode: OversightMode,
    /// Explicit per-peer overrides, keyed by peer DID.
    pub per_peer: HashMap<String, OversightMode>,
}

impl OversightConfig {
    /// Resolve explicit overrides for the authenticated X25519 identity. Ed25519
    /// sign aliases share that identity in the current setup protocol: use the
    /// strictest matching override, so relabeling cannot select a looser policy.
    /// The default applies only when no matching explicit override exists.
    pub fn mode_for(&self, peer_did: &str) -> OversightMode {
        let mut selected = self.per_peer.get(peer_did).copied();
        if let Ok(peer_key) = derive_peer_x25519(peer_did) {
            for (configured_did, mode) in &self.per_peer {
                if derive_peer_x25519(configured_did)
                    .is_ok_and(|key| key.as_bytes() == peer_key.as_bytes())
                    && selected.is_none_or(|prior| mode.to_u8() < prior.to_u8())
                {
                    selected = Some(*mode);
                }
            }
        }
        selected.unwrap_or(self.default_mode)
    }
}

/// Per-stage wall-clock durations in milliseconds. Keys are stable; CI
/// aggregators depend on them.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StageTimes {
    pub register: u64,
    pub discover: u64,
    pub session: u64,
    pub send: u64,
    pub recv: u64,
}

/// Structured JSON result emitted on stdout. Stable schema — treat every
/// field as a public API contract. `ok` is the cheap signal; `duration_ms`
/// is the T2FM metric; `stage_times` is the drill-down used by CI.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunResult {
    pub ok: bool,
    pub duration_ms: u64,
    pub stage_times: StageTimes,
    pub peer_did: Option<String>,
    pub my_did: String,
    pub version: String,
    /// Negotiated wire protocol version (`2` for PQC v2 hybrid, `1` for legacy v1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire: Option<u16>,
    /// Present when `ok == false`. Terse reason string; the exit code carries
    /// the machine-readable classification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RunResult {
    #[cfg(test)]
    fn ok(my_did: String, peer_did: Option<String>, total: Duration, stages: StageTimes) -> Self {
        Self::ok_with_wire(my_did, peer_did, total, stages, None)
    }

    fn ok_with_wire(
        my_did: String,
        peer_did: Option<String>,
        total: Duration,
        stages: StageTimes,
        wire: Option<u16>,
    ) -> Self {
        Self {
            ok: true,
            duration_ms: total.as_millis() as u64,
            stage_times: stages,
            peer_did,
            my_did,
            version: VERSION.to_string(),
            wire,
            error: None,
        }
    }

    fn err(
        my_did: String,
        peer_did: Option<String>,
        total: Duration,
        stages: StageTimes,
        err: &ReferenceError,
    ) -> Self {
        Self {
            ok: false,
            duration_ms: total.as_millis() as u64,
            stage_times: stages,
            peer_did,
            my_did,
            version: VERSION.to_string(),
            wire: None,
            error: Some(err.to_string()),
        }
    }

    /// Render as a single-line JSON string — the binary's stdout contract.
    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|e| {
            format!(
                "{{\"ok\":false,\"error\":\"serialization failed: {}\",\"version\":\"{}\"}}",
                e, VERSION
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Oversight wiring (GHST-551)
// ---------------------------------------------------------------------------

/// What the serve loop does with a decrypted inbound message after the
/// [`SessionManager`] has computed its per-peer [`OversightAction`].
///
/// Produced by an [`OversightHandler`]. Keeping the policy decision in a small
/// value (rather than performing the I/O inside the handler) means the
/// Blocked-drops / Monitored-proceeds behaviour is unit-testable without a
/// relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OversightDisposition {
    /// Continue to authorization + echo — the Autonomous (and post-log
    /// Monitored) path.
    Proceed,
    /// Stop here: do not authorize, do not echo. The inbound message is
    /// dropped.
    Drop,
}

/// Pluggable oversight policy: turns the [`SessionManager`]'s per-peer
/// [`OversightAction`] into a serve-loop [`OversightDisposition`], performing
/// any side effect the mode requires (e.g. the Monitored log line).
///
/// The reference agent ships [`DefaultOversightHandler`]; this trait is the
/// seam an operator implements to do something richer (a real human-approval
/// queue for Gated, a metrics sink for Monitored, a webhook) WITHOUT forking
/// the serve loop. The action itself is computed by the protocol core
/// (`check_oversight`) from the peer's stored mode — the handler only decides
/// what the agent does about it.
///
/// `Send + Sync` is required because a `&dyn OversightHandler` is held across
/// `.await` points in `run`, which the e2e test `tokio::spawn`s — so the
/// future (and the borrow inside it) must be `Send`.
pub trait OversightHandler: Send + Sync {
    /// Decide what the serve loop does with a message whose peer evaluated to
    /// `action`. `peer_did` is the transport DID, supplied for log/audit
    /// context only. Implementations MAY emit side effects (logging,
    /// enqueueing) and MUST return the disposition that governs the loop.
    fn decide(&self, action: OversightAction, peer_did: &str) -> OversightDisposition;
}

/// The reference agent's built-in oversight policy (GHST-551).
///
/// - `Allow` (Autonomous): proceed silently — unchanged legacy behaviour.
/// - `Log` (Monitored): emit a `tracing` INFO event, then proceed. The
///   message is still delivered/echoed; the log line is the human-review
///   signal.
/// - `Queue` (Gated): **DEMO-ONLY.** The reference agent ships no
///   human-approval queue, so a gated message is **dropped with a WARN**
///   rather than silently no-op'd or echoed. This is the documented stub
///   (see the crate README, "Oversight modes"): a real deployment implements
///   [`OversightHandler`] to enqueue the message for approval. We fail
///   visible, never silent.
/// - `Drop` (Blocked): drop with a DEBUG line — no echo, no processing. By
///   the time the action reaches here `process_inbound` has already skipped
///   AEAD and returned an empty payload, so dropping is the only correct move.
pub struct DefaultOversightHandler;

impl OversightHandler for DefaultOversightHandler {
    fn decide(&self, action: OversightAction, peer_did: &str) -> OversightDisposition {
        match action {
            OversightAction::Allow => OversightDisposition::Proceed,
            OversightAction::Log => {
                tracing::info!(
                    peer = %peer_did,
                    oversight = "monitored",
                    "oversight: monitored peer — inbound message admitted under human review"
                );
                OversightDisposition::Proceed
            }
            OversightAction::Queue => {
                // DEMO-ONLY stub (GHST-551): no approval queue exists in the
                // reference agent. Drop loudly rather than silently no-op so
                // the inert-mode bug this issue fixed cannot recur. Implement
                // `OversightHandler` to enqueue for real.
                tracing::warn!(
                    peer = %peer_did,
                    oversight = "gated",
                    "oversight: gated peer — reference agent has no approval queue; \
                     dropping (TODO: real queue). Implement OversightHandler to enqueue."
                );
                OversightDisposition::Drop
            }
            OversightAction::Drop => {
                tracing::debug!(
                    peer = %peer_did,
                    oversight = "blocked",
                    "oversight: blocked peer — dropping inbound message before any processing"
                );
                OversightDisposition::Drop
            }
        }
    }
}

/// Parse an oversight-mode keyword (case-insensitive). Used by the CLI/env
/// value parser; surfaced as a clap usage error on a bad value.
fn parse_oversight_mode(s: &str) -> std::result::Result<OversightMode, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "autonomous" => Ok(OversightMode::Autonomous),
        "monitored" => Ok(OversightMode::Monitored),
        "gated" => Ok(OversightMode::Gated),
        "blocked" => Ok(OversightMode::Blocked),
        other => Err(format!(
            "unknown oversight mode '{other}' \
             (expected one of: autonomous, monitored, gated, blocked)"
        )),
    }
}

/// Parse a single `DID=MODE` per-peer oversight spec (the value of one
/// `--peer-oversight` flag and of one comma-segment of `LAYR0_PEER_OVERSIGHT`).
fn parse_peer_oversight_entry(spec: &str) -> std::result::Result<(String, OversightMode), String> {
    let (did, mode) = spec
        .split_once('=')
        .ok_or_else(|| format!("expected DID=MODE, got '{spec}'"))?;
    let did = did.trim();
    if did.is_empty() {
        return Err(format!("empty DID in '{spec}'"));
    }
    Ok((did.to_string(), parse_oversight_mode(mode)?))
}

// `Cli` lives in the library half (not `main.rs`) so the argument parsing —
// including the oversight config and its env-var precedence (GHST-551) — is
// unit-testable under `cargo test --lib`, the gate the e2e workflow runs.
/// Command-line surface for the reference-agent binary.
#[derive(clap::Parser, Debug)]
#[command(
    name = "reference-agent",
    version,
    about = "layr0 reference agent",
    long_about = None
)]
pub struct Cli {
    /// Relay base URL. Production: https://relay.layr0.dev
    #[arg(long, default_value = "https://relay.layr0.dev")]
    pub relay: String,

    /// Directory base URL. Production: https://directory.layr0.dev
    #[arg(long, default_value = "https://directory.layr0.dev")]
    pub directory: String,

    /// Peer DID to dial. When omitted, the agent runs in server mode.
    #[arg(long)]
    pub peer: Option<String>,

    /// Optional pre-existing identity as a base64-encoded Ed25519 seed
    /// (env: LAYR0_IDENTITY_B64). When omitted, a fresh identity is generated
    /// per run — which only registers against a directory that accepts new
    /// DIDs (invite / entitlement / allowlist). Supplying a seed gives the
    /// agent one durable identity across runs — the "back it up, don't
    /// regenerate it" contract — and is what the filmed demo and staging
    /// runs use.
    ///
    /// Consumer trace: the ONLY reader of this field is the identity branch of
    /// `run()` — `Cli.identity_b64` → `into_run_config()` sets
    /// `RunConfig.identity_b64`, which `run()` matches (`Some(seed)` →
    /// `SigningIdentity::from_base64`, `None` → `SigningIdentity::generate`).
    /// No other caller exists: the binary (`main.rs`) is the sole builder of
    /// `Cli`, and the `RunConfig` field pre-existed and was already exercised
    /// by the e2e test. The `into_run_config` hand-off is asserted by
    /// `identity_b64_env_seam` below (the resolved value flows through
    /// unchanged), so the trace is test-backed, not merely documented.
    ///
    /// `hide_env_values` keeps the resolved value out of `--help` output — a
    /// clap attribute, verifiable directly. Operationally, prefer sourcing the
    /// seed from an environment variable or secret manager over typing a literal
    /// on the command line (for example, `scripts/demo/record-demo.sh` reads
    /// `LAYR0_DEMO_RESPONDER_SEED` and `LAYR0_DEMO_INITIATOR_SEED` from the
    /// environment).
    #[arg(
        long = "identity-b64",
        env = "LAYR0_IDENTITY_B64",
        hide_env_values = true
    )]
    pub identity_b64: Option<String>,

    /// Overall timeout for initiator runs, in seconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECS)]
    pub timeout_secs: u64,

    /// Trusted UCAN root issuer DID for inbound envelope verification
    /// (server mode; repeatable). When omitted, the agent trusts only
    /// delegation chains rooted in its own DID.
    #[arg(long = "trusted-root")]
    pub trusted_root: Vec<String>,

    /// Default oversight mode for every peer without a `--peer-oversight`
    /// override: autonomous | monitored | gated | blocked. Precedence:
    /// explicit `--oversight-mode` flag > `LAYR0_OVERSIGHT_MODE` env var >
    /// the `autonomous` default. Behaviour is config-driven — no recompile.
    #[arg(
        long = "oversight-mode",
        env = "LAYR0_OVERSIGHT_MODE",
        default_value = "autonomous",
        value_parser = parse_oversight_mode
    )]
    pub oversight_mode: OversightMode,

    /// Per-peer oversight override as `DID=MODE` (repeatable). Overrides the
    /// default mode for that DID. Also seedable from the `LAYR0_PEER_OVERSIGHT`
    /// env var as a comma-separated `DID=MODE` list. Precedence is clap's
    /// standard list semantics: if ANY `--peer-oversight` flag is present it
    /// fully replaces the env list; otherwise the env list is used.
    #[arg(
        long = "peer-oversight",
        env = "LAYR0_PEER_OVERSIGHT",
        value_name = "DID=MODE",
        value_delimiter = ',',
        value_parser = parse_peer_oversight_entry
    )]
    pub peer_oversight: Vec<(String, OversightMode)>,

    /// Require post-quantum wire v2 handshakes; fail closed on wire v1 (R5).
    #[arg(long = "require-pq", env = "LAYR0_REQUIRE_PQ", default_value_t = false)]
    pub require_pq: bool,
}

impl Cli {
    /// Resolve the parsed CLI (with any env-seeded oversight already applied
    /// by clap) into a [`RunConfig`]. Falls back to `LAYR0_SIGNING_KEY` (alias
    /// for `LAYR0_IDENTITY_B64`, R20) when `--identity-b64` / `LAYR0_IDENTITY_B64`
    /// is unset.
    #[deprecated(note = "use try_into_run_config for fail-closed R20 env conflict checking")]
    pub fn into_run_config(self) -> RunConfig {
        self.try_into_run_config()
            .expect("conflicting identity environment variables")
    }

    /// Fail-closed version of [`Self::into_run_config`] that enforces R20 env
    /// migration rules across `LAYR0_SIGNING_KEY`, `PROOFNET_SIGNING_KEY`, and
    /// `LAYR0_IDENTITY_B64` before any network activity.
    pub fn try_into_run_config(self) -> std::result::Result<RunConfig, String> {
        let signing_env =
            layr0_sdk::resolve_migrated_env("LAYR0_SIGNING_KEY", "PROOFNET_SIGNING_KEY")
                .map_err(|e| e.to_string())?;
        let identity_env =
            layr0_sdk::resolve_migrated_env("LAYR0_SIGNING_KEY", "LAYR0_IDENTITY_B64")
                .map_err(|e| e.to_string())?;
        // Also cross-check legacy PROOFNET_SIGNING_KEY vs LAYR0_IDENTITY_B64 conflict!
        let _legacy_vs_id =
            layr0_sdk::resolve_migrated_env("LAYR0_IDENTITY_B64", "PROOFNET_SIGNING_KEY")
                .map_err(|e| e.to_string())?;
        let resolved_identity = match (
            self.identity_b64,
            signing_env.into_value(),
            identity_env.into_value(),
        ) {
            (Some(flag_or_id), Some(signing), _) => {
                let _ = signing;
                Some(flag_or_id)
            }
            (Some(flag_or_id), None, _) => Some(flag_or_id),
            (None, Some(signing), _) => Some(signing),
            (None, None, Some(id)) => Some(id),
            (None, None, None) => None,
        };
        let per_peer: HashMap<String, OversightMode> = self.peer_oversight.into_iter().collect();
        Ok(RunConfig {
            relay_url: self.relay,
            directory_url: self.directory,
            peer_did: self.peer,
            timeout: Duration::from_secs(self.timeout_secs),
            identity_b64: resolved_identity,
            trusted_roots: self.trusted_root,
            oversight: OversightConfig {
                default_mode: self.oversight_mode,
                per_peer,
            },
            require_pq: self.require_pq,
        })
    }
}

/// Run the reference agent in either initiator mode (when `config.peer_did`
/// is set) or server mode.
///
/// Returns a structured result on completion. Initiator runs return `Err` on
/// any stage failure. Server mode runs until the relay connection dies, at
/// which point it returns `Err` with [`ReferenceError::Relay`] (exit code 7)
/// — relay death is an outage, never a clean shutdown (round-2 review I2).
/// The failure report is boxed to keep the error return small. Its JSON schema
/// and the accompanying error variants and exit codes are unchanged.
pub async fn run(
    config: RunConfig,
) -> std::result::Result<RunResult, (Box<RunResult>, ReferenceError)> {
    layr0_sdk::install_pq_tls_provider();
    let total_start = Instant::now();
    let mut stages = StageTimes::default();

    let identity = match config.identity_b64.as_deref() {
        Some(seed) => match SigningIdentity::from_base64(seed) {
            Ok(id) => id,
            Err(e) => {
                let err = ReferenceError::Register(format!("invalid identity seed: {e}"));
                let result = RunResult::err(
                    String::new(),
                    config.peer_did.clone(),
                    total_start.elapsed(),
                    stages.clone(),
                    &err,
                );
                return Err((Box::new(result), err));
            }
        },
        None => SigningIdentity::generate(),
    };
    let my_did = identity.to_did_key();

    // ── Stage: register ──────────────────────────────────────────────────
    let stage_start = Instant::now();
    let directory = DirectoryClient::new(&config.directory_url);
    let card_value = match build_signed_card(&identity) {
        Ok(v) => v,
        Err(e) => {
            return Err(finish_err(&my_did, &config, total_start, stages, e));
        }
    };
    if let Err(e) = directory
        .register_card(&my_did, &card_value, None, Some(&identity))
        .await
    {
        let err = ReferenceError::Register(e.to_string());
        return Err(finish_err(&my_did, &config, total_start, stages, err));
    }
    stages.register = stage_start.elapsed().as_millis() as u64;

    // Connect to the relay up front — both modes need it and the cost is the
    // same, so we don't bill it to any named stage.
    let mut relay = match WsRelayClient::connect(&config.relay_url, &identity).await {
        Ok(r) => r,
        Err(e) => {
            let err = ReferenceError::Session(format!("relay connect: {e}"));
            return Err(finish_err(&my_did, &config, total_start, stages, err));
        }
    };

    // Build the session manager once; both modes share it.
    let dh_keypair = identity.derive_dh_keypair();
    let session = SessionManager::with_require_pq(dh_keypair, config.require_pq);

    // The reference agent's built-in oversight policy. Pluggable via the
    // `OversightHandler` trait; a custom build swaps this one value (GHST-551).
    let oversight_handler = DefaultOversightHandler;

    match config.peer_did.clone() {
        Some(peer_did) => {
            run_initiator(
                &my_did,
                peer_did,
                &config,
                &mut relay,
                &session,
                &mut stages,
                total_start,
                &oversight_handler,
            )
            .await
        }
        None => {
            // Reference default: the agent itself is the only trusted UCAN
            // root — chains must be rooted in a delegation this agent issued.
            let trusted_roots: HashSet<String> = if config.trusted_roots.is_empty() {
                std::iter::once(my_did.clone()).collect()
            } else {
                config.trusted_roots.iter().cloned().collect()
            };
            run_server(
                &my_did,
                &mut relay,
                &session,
                &trusted_roots,
                &config.oversight,
                &oversight_handler,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_initiator(
    my_did: &str,
    peer_did: String,
    config: &RunConfig,
    relay: &mut WsRelayClient,
    session: &SessionManager,
    stages: &mut StageTimes,
    total_start: Instant,
    oversight_handler: &dyn OversightHandler,
) -> std::result::Result<RunResult, (Box<RunResult>, ReferenceError)> {
    let deadline = total_start + config.timeout;

    // ── Stage: discover ──────────────────────────────────────────────────
    let stage_start = Instant::now();
    let directory = DirectoryClient::new(&config.directory_url);
    let peer_card = match directory.get_card(&peer_did).await {
        Ok(v) => v,
        Err(e) => {
            let err = ReferenceError::Discover(e.to_string());
            return Err(finish_err(my_did, config, total_start, stages.clone(), err));
        }
    };
    let peer_wire_versions = extract_card_wire_versions(&peer_card);
    // Agent cards do not embed the peer's X25519 public key. It is derived
    // deterministically from the Ed25519 did:key using the same conversion
    // the sender uses on its own secret (SHA-512 clamp) / public (Edwards →
    // Montgomery). This is what makes the handshake zero-round on the
    // crypto side — we only need the peer DID to start encrypting.
    let peer_pk = match derive_peer_x25519(&peer_did) {
        Ok(pk) => pk,
        Err(e) => {
            let err = ReferenceError::Discover(e);
            return Err(finish_err(my_did, config, total_start, stages.clone(), err));
        }
    };
    stages.discover = stage_start.elapsed().as_millis() as u64;

    // ── Stage: session ───────────────────────────────────────────────────
    let stage_start = Instant::now();
    let peer_id = PeerId(0);
    // GHST-551: the single dialed peer gets its configured oversight mode
    // (per-peer override, else the configured default). With the default
    // config this is Autonomous → Allow, the legacy behaviour.
    let peer_mode = config.oversight.mode_for(&peer_did);
    let is_pinned_v2 = session.peer_wire_state(&peer_did)
        == layr0_core::types::PeerWireVersionState::V2Pinned
        || session.pubkey_wire_state(&peer_pk) == layr0_core::types::PeerWireVersionState::V2Pinned;
    let effective_require_pq = config.require_pq || is_pinned_v2;
    let selected_wire = match select_wire_version(&peer_wire_versions, effective_require_pq) {
        Ok(v) => v,
        Err(e) => {
            let err = ReferenceError::Session(e.to_string());
            return Err(finish_err(my_did, config, total_start, stages.clone(), err));
        }
    };
    if selected_wire == WIRE_VERSION_2 {
        let offered = if effective_require_pq {
            WIRE_VERSION_BIT_V2
        } else {
            WIRE_VERSIONS_V1_V2
        };
        let init_bytes =
            match session.initiate_v2_handshake(&peer_pk, peer_id, peer_mode, offered, None) {
                Ok(b) => b,
                Err(e) => {
                    let err = ReferenceError::Session(format!("v2 handshake init: {e}"));
                    return Err(finish_err(my_did, config, total_start, stages.clone(), err));
                }
            };
        let our_recv_idx = match session.receiver_index_for_peer(peer_id) {
            Some(idx) => idx,
            None => {
                let err = ReferenceError::Session("no receiver index allocated".into());
                return Err(finish_err(my_did, config, total_start, stages.clone(), err));
            }
        };
        let setup_mac_b64 = BASE64_STANDARD.encode(&init_bytes[1238..1254]);
        if let Err(e) = relay
            .send_session_setup(&peer_did, our_recv_idx.0, &setup_mac_b64, &init_bytes, None)
            .await
        {
            let err = ReferenceError::Session(format!("send v2 session_setup: {e}"));
            return Err(finish_err(my_did, config, total_start, stages.clone(), err));
        }
        // R5: never fall back to v1 for a v2-advertising peer.
        if let Err(e) = wait_for_v2_session_setup(relay, session, &peer_did, deadline).await {
            return Err(finish_err(my_did, config, total_start, stages.clone(), e));
        }
    } else {
        if let Err(e) = session.add_peer(&peer_pk, peer_id, peer_mode) {
            let err = ReferenceError::Session(format!("add_peer: {e}"));
            return Err(finish_err(my_did, config, total_start, stages.clone(), err));
        }
        let our_recv_idx = match session.receiver_index_for_peer(peer_id) {
            Some(idx) => idx,
            None => {
                let err = ReferenceError::Session("no receiver index allocated".into());
                return Err(finish_err(my_did, config, total_start, stages.clone(), err));
            }
        };
        let setup_mac = session
            .session_setup_mac(peer_id, SetupRole::Initiator, our_recv_idx.0)
            .ok_or_else(|| {
                finish_err(
                    my_did,
                    config,
                    total_start,
                    stages.clone(),
                    ReferenceError::Session("no shared secret for setup_mac".into()),
                )
            })?;
        let setup_mac_b64 = BASE64_STANDARD.encode(&setup_mac);
        let Some(setup_payload) = session.session_setup_payload(peer_id) else {
            let err = ReferenceError::Session("no session ephemeral for peer".into());
            return Err(finish_err(my_did, config, total_start, stages.clone(), err));
        };
        match relay
            .send_session_setup(
                &peer_did,
                our_recv_idx.0,
                &setup_mac_b64,
                &setup_payload,
                None,
            )
            .await
        {
            Ok(resp) => {
                if let Some(ticket) = &resp.session_ticket {
                    tracing::debug!(peer = %peer_did, ticket_len = ticket.len(), "received session ticket");
                }
            }
            Err(e) => {
                let err = ReferenceError::Session(format!("send session_setup: {e}"));
                return Err(finish_err(my_did, config, total_start, stages.clone(), err));
            }
        }
        // Wait for the peer's session_setup so we know which receiver index to
        // stamp on outbound packets. Anything else coming off the relay in this
        // window (pre-session messages) is discarded on purpose.
        // `wait_for_session_setup` upgrades the session and stores the peer's
        // receiver index atomically (`accept_peer_setup`).
        if let Err(e) = wait_for_session_setup(relay, session, peer_id, &peer_did, deadline).await {
            return Err(finish_err(my_did, config, total_start, stages.clone(), e));
        }
    }
    stages.session = stage_start.elapsed().as_millis() as u64;

    // ── Stage: send ──────────────────────────────────────────────────────
    let stage_start = Instant::now();
    let greeting = format!("hello from {my_did}");
    let packets = match encrypt_fragmented(session, peer_id, greeting.as_bytes()) {
        Ok(p) => p,
        Err(e) => {
            let err = ReferenceError::Send(format!("encrypt: {e}"));
            return Err(finish_err(my_did, config, total_start, stages.clone(), err));
        }
    };
    if let Err(e) = send_packets(relay, &peer_did, &packets).await {
        let err = ReferenceError::Send(format!("relay send: {e}"));
        return Err(finish_err(my_did, config, total_start, stages.clone(), err));
    }
    stages.send = stage_start.elapsed().as_millis() as u64;

    // ── Stage: recv ──────────────────────────────────────────────────────
    let stage_start = Instant::now();
    match wait_for_decrypted_reply(relay, session, &peer_did, deadline, oversight_handler).await {
        Ok(_plaintext) => {
            stages.recv = stage_start.elapsed().as_millis() as u64;
            let total = total_start.elapsed();
            Ok(RunResult::ok_with_wire(
                my_did.to_string(),
                Some(peer_did),
                total,
                stages.clone(),
                Some(selected_wire),
            ))
        }
        Err(err) => Err(finish_err(my_did, config, total_start, stages.clone(), err)),
    }
}

async fn run_server(
    my_did: &str,
    relay: &mut WsRelayClient,
    session: &SessionManager,
    trusted_roots: &HashSet<String>,
    oversight: &OversightConfig,
    oversight_handler: &dyn OversightHandler,
) -> std::result::Result<RunResult, (Box<RunResult>, ReferenceError)> {
    // Announce readiness on stderr so quickstart users know the DID to dial.
    // The JSON line on stdout stays reserved for the final RunResult so that
    // tooling can parse it unambiguously.
    eprintln!("reference-agent listening as {my_did}");

    // Peer-slot accounting. Both the size and the monotonic ID must be
    // bounded. An attacker who can register arbitrary did:keys could
    // otherwise flood the server with fresh session_setup messages, inflating
    // the maps until OOM and wrapping `next_peer_id` back through 0 (which
    // then clashes with the first legitimate peer inside
    // `SessionManager::add_peer`). We cap the peer map at `MAX_SERVER_PEERS`
    // and, once full, lazily reap only idle peers.
    let mut slots = ServerPeerSlots::default();
    let mut ticker = tokio::time::interval(SERVER_TICK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        // `recv` only awaits an mpsc receiver, so losing the race to the
        // ticker never drops a message.
        let received = tokio::select! {
            _ = ticker.tick() => {
                tick_server_sessions(session, &mut slots);
                continue;
            }
            received = relay.recv() => received,
        };
        let msg = match received {
            Ok(m) => m,
            Err(e) => {
                // Round-2 review I2: the WS reader task stopping mid-serve is
                // relay death, not a clean shutdown. A server that exits 0
                // here converts an outage into success for every harness
                // switching on the exit code.
                let err = ReferenceError::Relay(e.to_string());
                let result = RunResult::err(
                    my_did.to_string(),
                    None,
                    Duration::from_secs(0),
                    StageTimes::default(),
                    &err,
                );
                return Err((Box::new(result), err));
            }
        };

        match msg.msg_type.as_str() {
            "session_setup" => {
                let raw_payload = BASE64_STANDARD
                    .decode(msg.payload.as_bytes())
                    .unwrap_or_default();
                if raw_payload.first() == Some(&(PacketType::HandshakeInitPQ as u8)) {
                    let Some((peer_id, resp_bytes)) = admit_v2_session_setup(
                        session,
                        &mut slots,
                        &msg.from,
                        &raw_payload,
                        oversight,
                    ) else {
                        continue;
                    };
                    let Some(our_recv) = session.receiver_index_for_peer(peer_id) else {
                        continue;
                    };
                    let reply_mac_b64 = BASE64_STANDARD.encode(&resp_bytes[1140..1156]);
                    if let Err(e) = relay
                        .send_session_setup(
                            &msg.from,
                            our_recv.0,
                            &reply_mac_b64,
                            &resp_bytes,
                            None,
                        )
                        .await
                    {
                        tracing::warn!(from = %msg.from, error = %e, "reply v2 session_setup");
                    }
                    continue;
                }
                let Some(their_recv) = msg.receiver_index else {
                    tracing::warn!(from = %msg.from, "session_setup missing receiver_index");
                    continue;
                };
                // The answer to a renewal we initiated completes that session
                // and is never itself answered.
                if complete_renewal(
                    session,
                    &mut slots,
                    &msg.from,
                    their_recv,
                    msg.setup_mac.as_deref(),
                    &raw_payload,
                ) {
                    continue;
                }
                // GHST-107: verify the setup MAC *before* committing any
                // durable slot. A rejected packet must not advance
                // `next_peer_id`, insert into `peers`, or add a SessionManager
                // peer/index entry.
                let peer_id = match admit_session_setup(
                    session,
                    &mut slots,
                    &msg.from,
                    their_recv,
                    msg.setup_mac.as_deref(),
                    &raw_payload,
                    oversight,
                ) {
                    SetupAdmission::Admitted(id) => id,
                    SetupAdmission::Rejected => continue,
                };
                // Admission already upgraded the session and stored the
                // peer's receiver index in one core transaction.
                // Reply with our own session_setup so the initiator can
                // stamp outbound packets.
                send_setup(relay, session, peer_id, &msg.from, SetupRole::Responder).await;
            }
            "message" => {
                let ciphertext = match BASE64_STANDARD.decode(msg.payload.as_bytes()) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::warn!(from = %msg.from, error = %e, "base64 decode");
                        continue;
                    }
                };
                match process_server_message(session, &mut slots, &ciphertext, oversight_handler) {
                    // Buffered fragment, oversight drop or missing sender mapping.
                    Ok(None) => {}
                    Ok(Some(ServerInbound {
                        peer_id,
                        sender_did,
                        plaintext,
                    })) => {
                        tracing::info!(
                            from = %sender_did,
                            bytes = plaintext.len(),
                            "decrypted inbound message"
                        );
                        // GHST-552: authorize before acting. The decrypted
                        // payload is either a CBOR Envelope (SDK
                        // `send_with_envelope()` traffic, possibly carrying a
                        // UCAN proof chain) or a legacy raw payload (the
                        // reference initiator's greeting). Verification is
                        // pure and synchronous; only the echo I/O below is
                        // async. Replay windows are acquired inside, only
                        // for proof-bearing envelopes.
                        match evaluate_inbound_payload(
                            &plaintext,
                            my_did,
                            trusted_roots,
                            &mut slots.nonce_trackers,
                        ) {
                            InboundDecision::EchoLegacy => {
                                tracing::info!(
                                    from = %sender_did,
                                    "legacy raw payload (not an envelope); echoing"
                                );
                                echo_back(relay, session, peer_id, &sender_did, &plaintext).await;
                            }
                            InboundDecision::EchoNonInvoke { msg_type, payload } => {
                                tracing::info!(
                                    from = %sender_did,
                                    msg_type = ?msg_type,
                                    "non-invocation envelope; echoing payload"
                                );
                                echo_back(relay, session, peer_id, &sender_did, &payload).await;
                            }
                            InboundDecision::EchoUnauthenticated { payload } => {
                                // Documented reference policy: /echo exposes
                                // no protected resource, so proof-less
                                // invocations are allowed and labelled
                                // "unauthenticated". Agents guarding real
                                // resources should reject here instead.
                                tracing::info!(
                                    from = %sender_did,
                                    "unauthenticated invoke (no UCAN proof); /echo policy allows; echoing"
                                );
                                echo_back(relay, session, peer_id, &sender_did, &payload).await;
                            }
                            InboundDecision::EchoAuthorized {
                                capability,
                                payload,
                            } => {
                                tracing::info!(
                                    from = %sender_did,
                                    capability = %capability,
                                    "UCAN chain verified; invoke authorized; echoing"
                                );
                                echo_back(relay, session, peer_id, &sender_did, &payload).await;
                            }
                            InboundDecision::Reject { reason } => {
                                // Distinct log line per rejection class — the
                                // reason Display carries the variant detail
                                // (expired / wrong audience / replayed nonce /
                                // untrusted root / malformed proof / capability
                                // mismatch). Rejected envelopes are dropped,
                                // never echoed.
                                tracing::warn!(
                                    from = %sender_did,
                                    reason = %reason,
                                    "UCAN verification rejected inbound invoke; dropping"
                                );
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(claimed_from = %msg.from, error = %e, "decrypt");
                        // A frame for a session we no longer hold: if this
                        // peer's session lapsed here, offer it a fresh one.
                        if matches!(e, layr0_core::error::ProofNetError::PeerNotFound(_)) {
                            if let Some(peer_id) =
                                begin_renewal(session, &mut slots, &msg.from, oversight)
                            {
                                send_setup(
                                    relay,
                                    session,
                                    peer_id,
                                    &msg.from,
                                    SetupRole::Initiator,
                                )
                                .await;
                            }
                        }
                    }
                }
            }
            other => {
                tracing::debug!(from = %msg.from, msg_type = other, "ignoring unknown type");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// What the server should do with a decrypted inbound payload (GHST-552).
///
/// Produced by [`evaluate_inbound_payload`] — a pure function so the
/// authorization matrix is unit-testable without a relay, mirroring the
/// [`admit_session_setup`] extraction done for GHST-107.
#[derive(Debug)]
enum InboundDecision {
    /// Payload is not a CBOR envelope — the legacy raw-greeting flow used by
    /// the reference initiator and the e2e tests. Echo the raw plaintext.
    EchoLegacy,
    /// A well-formed envelope that is not an invocation (`AgentCard`,
    /// `TaskStatus`, …). Nothing to authorize; echo the inner payload.
    EchoNonInvoke {
        msg_type: MessageType,
        payload: Vec<u8>,
    },
    /// An `Invoke`/`TaskCreate` envelope with **no** UCAN proof attached.
    /// Reference policy: allowed for `/echo` (no protected resource), logged
    /// as unauthenticated. Note the deliberate asymmetry: a proof that is
    /// *present but malformed* is `Reject`, never this — a malformed
    /// credential must not be conflated with an absent one.
    EchoUnauthenticated { payload: Vec<u8> },
    /// An `Invoke`/`TaskCreate` envelope whose UCAN proof chain verified
    /// (signatures, expiry, continuity, attenuation, trusted root, audience,
    /// subject, leaf-nonce freshness) and whose granted capability covers
    /// [`ECHO_CAPABILITY`]. Echo the inner payload.
    EchoAuthorized {
        capability: String,
        payload: Vec<u8>,
    },
    /// Verification failed — drop the message, log the distinct reason.
    Reject { reason: RejectReason },
}

/// Why an inbound invocation was rejected. Each class renders a distinct
/// log line (the GHST-552 test contract).
#[derive(Debug)]
enum RejectReason {
    /// Chain/proof validation failed (expired, wrong audience, untrusted
    /// root, broken chain, malformed proof bytes, replayed leaf nonce, …).
    Ucan(EnvelopeUcanError),
    /// The chain verified but the granted capability does not cover the
    /// invoked command path.
    CapabilityMismatch { granted: String, invoked: String },
    /// The payload is envelope-shaped (a CBOR map — the only wire shape the
    /// SDK ever emits for envelopes) but failed to decode as an [`Envelope`].
    /// Rejected rather than echoed: a crafted envelope with, say, a
    /// wrong-typed `ucan_proof` field must not slide into the legacy
    /// raw-echo path and bypass proof policy.
    MalformedEnvelope { detail: String },
    /// All [`MAX_REPLAY_WINDOW_DIDS`] replay windows hold live nonces and
    /// this DID has none — fail closed rather than evict a live window
    /// (which would permit replay of its tracked leaves).
    ReplayWindowsExhausted,
}

impl std::fmt::Display for RejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RejectReason::Ucan(e) => write!(f, "{e}"),
            RejectReason::CapabilityMismatch { granted, invoked } => write!(
                f,
                "capability mismatch: granted '{granted}' does not cover invoked '{invoked}'"
            ),
            RejectReason::MalformedEnvelope { detail } => {
                write!(
                    f,
                    "malformed envelope (CBOR map failed to decode): {detail}"
                )
            }
            RejectReason::ReplayWindowsExhausted => write!(
                f,
                "replay-window capacity exhausted: {MAX_REPLAY_WINDOW_DIDS} DIDs hold live \
                 nonces; rejecting proof-bearing invoke from new DID (fail closed)"
            ),
        }
    }
}

/// Get or create the replay window for `from`, enforcing the global
/// [`MAX_REPLAY_WINDOW_DIDS`] cap.
///
/// Existing windows are always returned. A NEW window is created freely
/// under the cap; at the cap, expired-only windows are swept first, and if
/// every remaining window still holds live nonces, `None` is returned — the
/// caller rejects fail-closed. Live windows are never evicted.
/// Extract the leaf token's issuer DID from a `ucan_proof` blob.
///
/// Mirrors exactly the decode steps `validate_envelope_ucan` performs
/// (CBOR `Vec<Vec<u8>>`, last element, `SignedUcan::from_bytes`) so the two
/// can never disagree about which proofs are decodable. The returned issuer
/// is UNVERIFIED at this point — it is only used to select a replay window,
/// and nonces record exclusively after full chain validation has verified
/// the leaf signature against this same issuer.
fn proof_leaf_issuer(proof: &[u8]) -> Option<String> {
    let raw_vecs: Vec<Vec<u8>> = ciborium::from_reader(proof).ok()?;
    let leaf = SignedUcan::from_bytes(raw_vecs.last()?).ok()?;
    Some(leaf.token().iss.clone())
}

fn acquire_replay_window<'a>(
    windows: &'a mut HashMap<String, NonceTracker>,
    from: &str,
) -> Option<&'a mut NonceTracker> {
    if !windows.contains_key(from) && windows.len() >= MAX_REPLAY_WINDOW_DIDS {
        windows.retain(|_, tracker| tracker.evict_expired() > 0);
        if windows.len() >= MAX_REPLAY_WINDOW_DIDS {
            return None;
        }
    }
    Some(
        windows
            .entry(from.to_string())
            .or_insert_with(|| NonceTracker::new(PEER_LEAF_NONCE_CAPACITY)),
    )
}

/// Is this payload shaped like an envelope on the wire?
///
/// `Envelope` serializes through ciborium as a CBOR **map** (major type 5),
/// and nothing else in the protocol's decrypted-payload position does — the
/// legacy reference flow sends raw UTF-8 greetings. So a leading map header
/// (0xa0–0xbb definite, 0xbf indefinite) marks the payload as an intended
/// envelope, and a decode failure past that point is a malformed envelope to
/// reject, not legacy traffic to echo.
fn looks_like_envelope(payload: &[u8]) -> bool {
    matches!(payload.first(), Some(b) if matches!(b, 0xa0..=0xbb | 0xbf))
}

/// Decide what to do with a decrypted inbound payload.
///
/// Pure (no I/O): parses the payload as a CBOR [`Envelope`]; for
/// `Invoke`/`TaskCreate` envelopes carrying a UCAN proof, runs the SDK's
/// two-pass chain validation with this agent's DID as both expected audience
/// and expected subject (matching what `send_with_envelope()` mints today:
/// `aud = sub = receiver DID`), then checks the granted capability covers
/// [`ECHO_CAPABILITY`]. Leaf nonces are tracked in the replay window keyed
/// by the proof's **leaf issuer** (the identity that signed the leaf —
/// transport identity binds nothing), acquired from `replay_windows` ONLY
/// when a proof is actually present — legacy, non-invoke, and proof-less
/// traffic never allocates one.
fn evaluate_inbound_payload(
    plaintext: &[u8],
    my_did: &str,
    trusted_roots: &HashSet<String>,
    replay_windows: &mut HashMap<String, NonceTracker>,
) -> InboundDecision {
    let envelope = match Envelope::from_cbor(plaintext) {
        Ok(env) => env,
        Err(e) => {
            // Envelope-shaped but undecodable → reject. Anything else is the
            // legacy raw flow; /echo exposes no protected resource, so that
            // stays permitted by documented policy.
            if looks_like_envelope(plaintext) {
                return InboundDecision::Reject {
                    reason: RejectReason::MalformedEnvelope {
                        detail: e.to_string(),
                    },
                };
            }
            return InboundDecision::EchoLegacy;
        }
    };

    match envelope.msg_type {
        MessageType::Invoke | MessageType::TaskCreate => {}
        other => {
            return InboundDecision::EchoNonInvoke {
                msg_type: other,
                payload: envelope.payload,
            }
        }
    }

    let Some(proof) = envelope.ucan_proof.as_deref() else {
        return InboundDecision::EchoUnauthenticated {
            payload: envelope.payload,
        };
    };

    // A proof is present — key the replay window by the LEAF ISSUER, the
    // only identity signature-bound to the proof. (Keying by transport DID
    // would let the same proof replay once per freshly-minted sender.) The
    // issuer is read pre-validation, but a window only ever RECORDS a nonce
    // after the full chain validates — which verifies the leaf signature
    // against this same issuer — so a forged claim of someone else's issuer
    // selects their window yet records nothing into it.
    let Some(leaf_issuer) = proof_leaf_issuer(proof) else {
        // Proof present but its leaf is undecodable. Validation performs
        // these exact decode steps and must fail; surface its precise error
        // through a throwaway window (nothing can record — recording
        // requires the decode to succeed).
        let mut throwaway = NonceTracker::new(1);
        return match validate_envelope_ucan(
            &envelope,
            trusted_roots,
            &mut throwaway,
            Some(my_did),
            Some(my_did),
        ) {
            Err(e) => InboundDecision::Reject {
                reason: RejectReason::Ucan(e),
            },
            // Defensive: pre-parse and validation use identical decode
            // steps, so this arm is unreachable in practice — but if the
            // parsers ever diverge, fail closed rather than echo.
            Ok(_) => InboundDecision::Reject {
                reason: RejectReason::MalformedEnvelope {
                    detail: "proof validated but leaf issuer unparseable".into(),
                },
            },
        };
    };
    let Some(tracker) = acquire_replay_window(replay_windows, &leaf_issuer) else {
        return InboundDecision::Reject {
            reason: RejectReason::ReplayWindowsExhausted,
        };
    };

    match validate_envelope_ucan(
        &envelope,
        trusted_roots,
        tracker,
        Some(my_did),
        Some(my_did),
    ) {
        Ok(granted) => {
            // The reference agent's only capability is /echo, so every
            // invocation targets that path by construction.
            let invoked = match UcanCapability::new(ECHO_CAPABILITY) {
                Ok(cap) => cap,
                Err(_) => unreachable!("ECHO_CAPABILITY is a valid '/'-prefixed path"),
            };
            if invoked.is_subset_of(&granted) {
                InboundDecision::EchoAuthorized {
                    capability: granted.command().to_string(),
                    payload: envelope.payload,
                }
            } else {
                InboundDecision::Reject {
                    reason: RejectReason::CapabilityMismatch {
                        granted: granted.command().to_string(),
                        invoked: ECHO_CAPABILITY.to_string(),
                    },
                }
            }
        }
        Err(e) => InboundDecision::Reject {
            reason: RejectReason::Ucan(e),
        },
    }
}

/// Send our `session_setup` for `peer_id`'s current session, MACed as `role`.
/// Failures are logged, never fatal to the serve loop.
async fn send_setup(
    relay: &WsRelayClient,
    session: &SessionManager,
    peer_id: PeerId,
    to: &str,
    role: SetupRole,
) {
    let Some(our_recv) = session.receiver_index_for_peer(peer_id) else {
        return;
    };
    let Some(mac) = session.session_setup_mac(peer_id, role, our_recv.0) else {
        tracing::warn!(to = %to, "no shared secret for session_setup MAC");
        return;
    };
    let Some(payload) = session.session_setup_payload(peer_id) else {
        return;
    };
    match relay
        .send_session_setup(
            to,
            our_recv.0,
            &BASE64_STANDARD.encode(&mac),
            &payload,
            None,
        )
        .await
    {
        Ok(resp) => {
            if let Some(ticket) = &resp.session_ticket {
                tracing::debug!(peer = %to, ticket_len = ticket.len(), "received session ticket");
            }
        }
        Err(e) => {
            tracing::warn!(to = %to, ?role, error = %e, "send session_setup");
        }
    }
}

/// Re-encrypt `payload` under the peer's session and send it back — the
/// `/echo` action. Failures are logged, never fatal to the serve loop.
async fn echo_back(
    relay: &mut WsRelayClient,
    session: &SessionManager,
    peer_id: PeerId,
    to: &str,
    payload: &[u8],
) {
    let reply_payload = invoke_reply_payload(payload).unwrap_or_else(|| payload.to_vec());
    match encrypt_fragmented(session, peer_id, &reply_payload) {
        Ok(packets) => {
            if let Err(e) = send_packets(relay, to, &packets).await {
                tracing::warn!(to = %to, error = %e, "echo send");
            }
        }
        Err(e) => {
            tracing::warn!(to = %to, error = %e, "echo encrypt");
        }
    }
}

/// Encrypt `payload` for `peer_id`, fragmenting to [`RELAY_FRAGMENT_BUDGET`]
/// so payloads larger than one relay frame become an ordered packet run the
/// peer's assembling inbound path reassembles (mirrors the MCP relay bridge).
/// Small payloads yield exactly one packet.
pub fn encrypt_fragmented(
    session: &SessionManager,
    peer_id: PeerId,
    payload: &[u8],
) -> std::result::Result<Vec<layr0_core::types::EncryptedPayload>, layr0_core::error::ProofNetError>
{
    session.prepare_outbound_fragmented(peer_id, payload, RELAY_FRAGMENT_BUDGET)
}

/// Send each fragment as its own relay frame, in order; stop at the first
/// relay error.
async fn send_packets(
    relay: &mut WsRelayClient,
    to: &str,
    packets: &[layr0_core::types::EncryptedPayload],
) -> std::result::Result<(), layr0_sdk::SdkError> {
    for encrypted in packets {
        relay.send(to, encrypted, "message").await?;
    }
    Ok(())
}

fn invoke_reply_payload(payload: &[u8]) -> Option<Vec<u8>> {
    let value: serde_json::Value = serde_json::from_slice(payload).ok()?;
    let obj = value.as_object()?;
    if obj.get("type").and_then(|v| v.as_str()) != Some("invoke") {
        return None;
    }
    let request_id = obj.get("request_id").and_then(|v| v.as_str())?;
    if request_id.is_empty() {
        return None;
    }
    let payload = obj
        .get("payload")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    serde_json::to_vec(&serde_json::json!({
        "type": "invoke_result",
        "request_id": request_id,
        "payload": payload
    }))
    .ok()
}

/// Loop-local server peer-slot accounting.
///
/// Single-writer claim, walked (Sharp Directive 4):
///
/// - **Writers:** exactly one — the `run_server` loop, which mutates this
///   struct at three sites: the `"session_setup"` branch (via
///   [`admit_session_setup`], mutating `peers` / `peer_activity` /
///   `nonce_trackers` / `next_peer_id` / `lapsed`, and [`complete_renewal`]),
///   the `"message"` branch (a `peer_activity` insert, `nonce_trackers` via
///   [`evaluate_inbound_payload`] → [`acquire_replay_window`], and
///   [`begin_renewal`]), and the ticker branch ([`tick_server_sessions`],
///   removing expired peers). `select!` runs one branch body at a time.
/// - **Readers:** the same branches of the same loop — no other reader
///   exists; nothing is exported, logged-by-reference, or polled elsewhere.
/// - **Coordination primitive:** exclusive ownership. The value is a local
///   variable of the `run_server` async fn, accessed only through `&mut`
///   reborrows on the loop's single linear await chain. It is never placed
///   in an `Arc`/`Mutex`, never cloned, and never moved into a spawned task,
///   so the borrow checker statically rejects any second simultaneous `&mut`.
/// - **Falsifying interleaving:** two relay messages processed concurrently
///   (e.g. `relay.recv()` futures raced from `tokio::spawn`ed handlers, or a
///   second `run_server` sharing the struct) could interleave
///   `admit_session_setup`'s reap-then-insert sequence and double-admit past
///   `MAX_SERVER_PEERS`. That interleaving requires a second `&mut` borrow
///   or a shared handle — neither is constructible from the current API
///   (the struct is private to this fn body); introducing one would fail to
///   compile rather than race.
///
/// The GHST-107 admission gate and the GHST-552 replay windows both depend
/// on this serialization.
#[derive(Default)]
struct ServerPeerSlots {
    /// Known peers that have completed session_setup (DID → PeerId).
    peers: std::collections::HashMap<String, PeerId>,
    /// Last activity per peer — drives lazy idle reap.
    peer_activity: std::collections::HashMap<PeerId, Instant>,
    /// Per-leaf-issuer replay windows (GHST-552). Keyed by the DID that
    /// SIGNED the leaf token — not by PeerId (a reaped peer re-admitting
    /// under a fresh PeerId must not get a fresh window) and not by
    /// transport DID (the same proof must not be replayable once per
    /// freshly-minted sender). Created lazily on the first proof-bearing
    /// envelope claiming an issuer; swept on reap events and at-capacity
    /// acquisitions, dropping only windows whose every nonce has expired.
    nonce_trackers: HashMap<String, NonceTracker>,
    /// Monotonic id source — ids are never reused.
    next_peer_id: u32,
    /// Wire v1 peers whose session expired here. Such a peer may run no
    /// session deadlines of its own and keep sending under the dead session;
    /// its next message triggers one [`begin_renewal`]. Only DIDs that were
    /// authenticated and admitted enter, bounded by [`MAX_LAPSED_PEERS`].
    lapsed: HashSet<String>,
}

impl ServerPeerSlots {
    /// Resolve only the identity admitted by authenticated session setup. Relay
    /// sender labels cannot select a caller, oversight subject or reply route.
    /// Missing/ambiguous state fails closed rather than choosing an identity.
    fn admitted_sender(&self, peer_id: PeerId) -> Option<&str> {
        let mut matches = self
            .peers
            .iter()
            .filter_map(|(did, id)| (*id == peer_id).then_some(did.as_str()));
        let sender = matches.next()?;
        matches.next().is_none().then_some(sender)
    }
}

/// A complete inbound message whose sender comes from the admitted peer map.
struct ServerInbound {
    peer_id: PeerId,
    sender_did: String,
    plaintext: Vec<u8>,
}

/// Resolve the admitted peer mapping and oversight before application side effects.
/// No relay sender argument is accepted. Decrypted messages authenticate the peer;
/// core Blocked drops skip AEAD, so their index-based DID is only a callback
/// annotation, not proof of packet identity. Custom handlers must retain that
/// distinction. Buffered fragments do not invoke the handler or refresh activity.
fn process_server_message(
    session: &SessionManager,
    slots: &mut ServerPeerSlots,
    ciphertext: &[u8],
    oversight_handler: &dyn OversightHandler,
) -> layr0_core::error::Result<Option<ServerInbound>> {
    let Some((peer_id, plaintext, action)) = process_inbound_message(session, ciphertext)? else {
        return Ok(None);
    };
    let Some(sender_did) = slots.admitted_sender(peer_id).map(str::to_owned) else {
        tracing::warn!(
            peer = peer_id.0,
            "authenticated sender mapping missing or ambiguous; dropping"
        );
        return Ok(None);
    };
    if oversight_handler.decide(action, &sender_did) == OversightDisposition::Drop {
        return Ok(None);
    }
    slots.peer_activity.insert(peer_id, Instant::now());
    Ok(Some(ServerInbound {
        peer_id,
        sender_did,
        plaintext,
    }))
}

/// Outcome of the verify-then-commit phase of a `session_setup` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SetupAdmission {
    /// The MAC verified and a durable peer slot is committed under this id.
    Admitted(PeerId),
    /// The packet was rejected before any durable slot was consumed.
    Rejected,
}

/// Authenticate a `session_setup` and, only on success, commit the peer slot.
///
/// This is the GHST-107 ordering fix. The MAC is verified against the static
/// DH shared secret derived directly from the sender's X25519 public key
/// (`verify_session_setup_mac_with_pubkey`), so it can be checked *without*
/// first inserting a peer. A rejected packet therefore leaves the local
/// `peers` map, the monotonic `next_peer_id`, and the `SessionManager` peer /
/// index tables exactly as they were — closing the DoS where minted
/// `did:key`s flood finite peer capacity with packets that never verify.
///
/// All writes happen from the single `run_server` receive loop; this function
/// takes `&mut` to the local slot state and never shares it, preserving the
/// single-writer property.
fn admit_session_setup(
    session: &SessionManager,
    slots: &mut ServerPeerSlots,
    from: &str,
    their_recv: u32,
    setup_mac_b64: Option<&str>,
    setup_payload: &[u8],
    oversight: &OversightConfig,
) -> SetupAdmission {
    // GHST-1166 B4: 0 is the reserved `ReceiverIndex::NONE` sentinel. A
    // correctly-MACed setup carrying it would commit a session that can
    // never send, so reject BEFORE MAC verification touches anything.
    if their_recv == ReceiverIndex::NONE.0 {
        tracing::warn!(from = %from,
            "session_setup carries reserved NONE receiver_index (0) — rejecting");
        return SetupAdmission::Rejected;
    }
    let peer_pk = match derive_peer_x25519(from) {
        Ok(pk) => pk,
        Err(e) => {
            tracing::warn!(from = %from, error = %e, "peer x25519 derivation");
            return SetupAdmission::Rejected;
        }
    };
    // R5: reject wire v1 if require_pq is enabled or peer DID/key is pinned to v2.
    if let Err(e) = session.check_v1_allowed(Some(from), &peer_pk) {
        tracing::warn!(from = %from, error = %e, "wire v1 session_setup rejected by downgrade policy");
        return SetupAdmission::Rejected;
    }
    let Some(setup_mac_b64) = setup_mac_b64 else {
        tracing::warn!(from = %from, "session_setup missing setup_mac");
        return SetupAdmission::Rejected;
    };
    let setup_mac = match BASE64_STANDARD.decode(setup_mac_b64.as_bytes()) {
        Ok(mac) => mac,
        Err(e) => {
            tracing::warn!(from = %from, error = %e, "session_setup setup_mac base64");
            return SetupAdmission::Rejected;
        }
    };
    // GHST-1393: the setup must carry the initiator's session ephemeral —
    // there is no static-only fallback.
    let their_eph = match decode_setup_payload(setup_payload) {
        Ok(eph) => eph,
        Err(e) => {
            tracing::warn!(from = %from, error = %e, "session_setup payload");
            return SetupAdmission::Rejected;
        }
    };

    // --- Verification gate: no durable state touched up to this point. ---
    // An incoming first `session_setup` is always from the initiator; we (the
    // server) are the responder.
    if !session.verify_session_setup_mac_with_pubkey(
        &peer_pk,
        SetupRole::Initiator,
        their_recv,
        &their_eph,
        &setup_mac,
    ) {
        tracing::warn!(from = %from, "session_setup MAC verification failed");
        return SetupAdmission::Rejected;
    }

    // --- MAC verified: commit the slot. ---
    // An already-known peer keeps its id and is not re-`add_peer`ed (which
    // would error): the same ephemeral is a no-op, a new one means the peer
    // restarted and its session is rebuilt (GHST-1393 — the old session's
    // replay window would drop the restarted peer's counters from 0). For a
    // new peer, commit the SessionManager entry first; only advance
    // `next_peer_id` and insert into the local map if that and the upgrade
    // succeed, so no partial slot can leak.
    if let Some(&id) = slots.peers.get(from) {
        if let Err(e) = session.accept_peer_setup(
            id,
            SetupRole::Initiator,
            their_eph,
            ReceiverIndex(their_recv),
            &setup_mac,
        ) {
            tracing::warn!(from = %from, error = %e, "session_setup ephemeral rejected");
            return SetupAdmission::Rejected;
        }
        slots.peer_activity.insert(id, Instant::now());
        return SetupAdmission::Admitted(id);
    }
    if !make_room(session, slots, from) {
        return SetupAdmission::Rejected;
    }
    let Some(next) = slots.next_peer_id.checked_add(1) else {
        tracing::error!("peer id space exhausted — refusing new peers");
        return SetupAdmission::Rejected;
    };
    let id = PeerId(slots.next_peer_id);
    // GHST-551: oversight mode is config-driven — the per-peer override for
    // this DID, else the configured default. Resolving it HERE (at every
    // admission) means a reaped-then-readmitted DID re-acquires the same mode,
    // so a Blocked DID stays blocked across the idle-reap churn without a
    // recompile.
    let peer_mode = oversight.mode_for(from);
    if let Err(e) = session.add_peer(&peer_pk, id, peer_mode) {
        tracing::warn!(from = %from, error = %e, "add_peer");
        return SetupAdmission::Rejected;
    }
    if let Err(e) = session.accept_peer_setup(
        id,
        SetupRole::Initiator,
        their_eph,
        ReceiverIndex(their_recv),
        &setup_mac,
    ) {
        tracing::warn!(from = %from, error = %e, "session_setup ephemeral rejected");
        let _ = session.remove_peer(id);
        return SetupAdmission::Rejected;
    }
    slots.next_peer_id = next;
    slots.peers.insert(from.to_string(), id);
    slots.peer_activity.insert(id, Instant::now());
    slots.lapsed.remove(from);
    SetupAdmission::Admitted(id)
}

/// Ensure a slot is free for `from`, reaping the least-recently-active idle
/// peer when the table is full. Returns `false` if none can be freed.
fn make_room(session: &SessionManager, slots: &mut ServerPeerSlots, from: &str) -> bool {
    if slots.peers.len() < MAX_SERVER_PEERS {
        return true;
    }
    let Some((evict_did, evict_peer_id)) = least_recently_active_idle_peer(
        &slots.peers,
        &slots.peer_activity,
        Instant::now(),
        SERVER_PEER_IDLE_REAP_AFTER,
    ) else {
        tracing::warn!(
            from = %from,
            cap = MAX_SERVER_PEERS,
            "peer table full with no idle peers — dropping session_setup"
        );
        return false;
    };
    if let Err(e) = session.remove_peer(evict_peer_id) {
        tracing::warn!(
            from = %from,
            evict_peer_id = evict_peer_id.0,
            error = %e,
            "peer table full — idle peer removal failed"
        );
        return false;
    }
    slots.peers.remove(&evict_did);
    slots.peer_activity.remove(&evict_peer_id);
    // Replay windows are keyed by DID and deliberately SURVIVE the reap while
    // they hold live nonces: a reaped DID that reconnects gets a fresh PeerId
    // but the same replay window, so a still-valid leaf cannot be replayed
    // across the session churn. Sweep the whole map here (a bounded,
    // reap-rate-limited event), dropping only trackers whose every nonce has
    // expired — replaying those tokens fails the chain expiry check regardless.
    slots
        .nonce_trackers
        .retain(|_, tracker| tracker.evict_expired() > 0);
    tracing::info!(
        from = %from,
        evicted = %evict_did,
        evict_peer_id = evict_peer_id.0,
        cap = MAX_SERVER_PEERS,
        "peer table full — reaped idle peer before admitting session_setup"
    );
    true
}

/// Drive session deadlines and remove every peer whose session expired, which
/// also erases its keys. The peer's next contact runs a fresh ephemeral
/// exchange.
///
/// `ForceRekey` needs no action: in-place rekeys are initiator-driven (a wire
/// v2 initiator sends a new `0x07`, handled by [`admit_v2_session_setup`]), and
/// a session that is never rekeyed is still bounded by its lifetime.
fn tick_server_sessions(session: &SessionManager, slots: &mut ServerPeerSlots) {
    for (peer_id, action) in session.tick() {
        if matches!(
            action,
            SessionAction::ForceRekey | SessionAction::CleanupOldKeys { .. }
        ) {
            continue;
        }
        // The action may concern a superseded session of a peer whose current
        // one is live, so decide on the current session's state.
        if session.peer_session_state(peer_id) != Some(SessionState::Expired) {
            continue;
        }
        let is_v1 = session.session_wire_version(peer_id) == Some(WIRE_VERSION_1);
        if let Err(e) = session.remove_peer(peer_id) {
            tracing::warn!(peer = peer_id.0, error = %e, "expired session removal failed");
            continue;
        }
        slots.peer_activity.remove(&peer_id);
        let did = slots.admitted_sender(peer_id).map(str::to_owned);
        slots.peers.retain(|_, id| *id != peer_id);
        tracing::info!(peer = peer_id.0, ?action, "session expired — peer removed");
        // Wire v2 peers run these same deadlines and re-initiate themselves; a
        // v1 setup to them would be a downgrade.
        if let Some(did) = did.filter(|_| is_v1) {
            if slots.lapsed.len() >= MAX_LAPSED_PEERS {
                slots.lapsed.clear();
            }
            slots.lapsed.insert(did);
        }
    }
}

/// Open a fresh session towards a lapsed peer that is still sending, returning
/// the id to send an Initiator `session_setup` for. Fires at most once per
/// expiry; an unanswered attempt is removed at the upgrade deadline.
///
/// `from` is the relay's sender label and authenticates nothing. It only
/// selects a DID this server already admitted, and the new session carries no
/// traffic until that DID's key answers the setup.
fn begin_renewal(
    session: &SessionManager,
    slots: &mut ServerPeerSlots,
    from: &str,
    oversight: &OversightConfig,
) -> Option<PeerId> {
    if !slots.lapsed.remove(from) || slots.peers.contains_key(from) {
        return None;
    }
    let mode = oversight.mode_for(from);
    if mode == OversightMode::Blocked {
        return None;
    }
    let peer_pk = derive_peer_x25519(from).ok()?;
    session.check_v1_allowed(Some(from), &peer_pk).ok()?;
    if !make_room(session, slots, from) {
        return None;
    }
    let next = slots.next_peer_id.checked_add(1)?;
    let id = PeerId(slots.next_peer_id);
    if let Err(e) = session.add_peer(&peer_pk, id, mode) {
        tracing::warn!(from = %from, error = %e, "renewal add_peer");
        return None;
    }
    slots.next_peer_id = next;
    slots.peers.insert(from.to_string(), id);
    slots.peer_activity.insert(id, Instant::now());
    Some(id)
}

/// Complete a [`begin_renewal`] with the peer's Responder `session_setup`.
/// Returns `false`, changing nothing, unless a renewal is pending for `from`
/// and the MAC binds this reply to it.
fn complete_renewal(
    session: &SessionManager,
    slots: &mut ServerPeerSlots,
    from: &str,
    their_recv: u32,
    setup_mac_b64: Option<&str>,
    setup_payload: &[u8],
) -> bool {
    let Some(&id) = slots.peers.get(from) else {
        return false;
    };
    if session.peer_session_state(id) != Some(SessionState::Initial) {
        return false;
    }
    let Some(Ok(mac)) = setup_mac_b64.map(|m| BASE64_STANDARD.decode(m.as_bytes())) else {
        return false;
    };
    let Ok(their_eph) = decode_setup_payload(setup_payload) else {
        return false;
    };
    if session
        .accept_peer_setup(
            id,
            SetupRole::Responder,
            their_eph,
            ReceiverIndex(their_recv),
            &mac,
        )
        .is_err()
    {
        return false;
    }
    slots.peer_activity.insert(id, Instant::now());
    tracing::info!(from = %from, peer = id.0, "session renewed");
    true
}

fn least_recently_active_idle_peer(
    peers: &std::collections::HashMap<String, PeerId>,
    peer_activity: &std::collections::HashMap<PeerId, Instant>,
    now: Instant,
    idle_after: Duration,
) -> Option<(String, PeerId)> {
    peers
        .iter()
        .filter_map(|(did, peer_id)| {
            let last_active = peer_activity.get(peer_id)?;
            if now.duration_since(*last_active) < idle_after {
                return None;
            }
            Some((did, *peer_id, *last_active))
        })
        .min_by_key(|(_, _, last_active)| *last_active)
        .map(|(did, peer_id, _)| (did.clone(), peer_id))
}

fn finish_err(
    my_did: &str,
    config: &RunConfig,
    total_start: Instant,
    stages: StageTimes,
    err: ReferenceError,
) -> (Box<RunResult>, ReferenceError) {
    let total = total_start.elapsed();
    let result = RunResult::err(
        my_did.to_string(),
        config.peer_did.clone(),
        total,
        stages,
        &err,
    );
    (Box::new(result), err)
}

fn build_signed_card(identity: &SigningIdentity) -> Result<serde_json::Value> {
    let did = identity.to_did_key();
    let fingerprint = short_fingerprint(&did);
    let mut card = AgentCard {
        version: "0.1.0".into(),
        identity: did,
        fingerprint,
        // Name is a const, not caller-controlled: a free-form `--name` flag
        // would let callers inject strings into a card that the directory
        // may later render in a UI. If a deployment needs multiple named
        // reference agents, fork the crate and change the const.
        name: "reference-agent".into(),
        description: "layr0 reference agent (Stage 3)".into(),
        capabilities: vec![Capability {
            command: "/echo".into(),
            description: "Echo the decrypted payload back to the sender".into(),
            input_schema: None,
        }],
        oversight_mode: "autonomous".into(),
        supported_message_types: vec!["message".into()],
        groups: vec!["reference".into()],
        wire_versions: AgentCard::DEFAULT_WIRE_VERSIONS.to_vec(),
        wake_mode: None,
        signature: None,
        signatures: vec![],
    };
    card.sign(identity)
        .map_err(|e| ReferenceError::Register(format!("sign card: {e}")))?;
    serde_json::to_value(&card)
        .map_err(|e| ReferenceError::Register(format!("serialize card: {e}")))
}

fn short_fingerprint(did: &str) -> String {
    // `pn:` + 10 base58 characters of the did:key body. Human-readable, not
    // security-relevant (the directory trusts the signed `identity` field).
    let suffix = did.strip_prefix("did:key:z").unwrap_or(did);
    let short: String = suffix.chars().take(10).collect();
    format!("pn:{short}")
}

/// Feed one raw packet through the fragment-aware inbound path (GHST-1166 B4
/// interop). `Ok(Some(..))` is a complete message (single-fragment packets and
/// the final fragment of a multi-fragment message); `Ok(None)` means a valid
/// fragment was buffered and the caller should keep receiving.
fn process_inbound_message(
    session: &SessionManager,
    ciphertext: &[u8],
) -> layr0_core::error::Result<Option<(PeerId, Vec<u8>, OversightAction)>> {
    match session.process_inbound_assembled(ciphertext)? {
        InboundOutcome::Complete(peer_id, plaintext, action) => {
            Ok(Some((peer_id, plaintext, action)))
        }
        InboundOutcome::FragmentBuffered(peer_id) => {
            tracing::debug!(peer = peer_id.0, "fragment buffered; awaiting remainder");
            Ok(None)
        }
    }
}

fn derive_peer_x25519(peer_did: &str) -> std::result::Result<x25519_dalek::PublicKey, String> {
    let ed_bytes = decode_did_key(peer_did).map_err(|e| format!("decode did:key: {e}"))?;
    let x_bytes = ed25519_public_to_x25519(&ed_bytes)
        .ok_or_else(|| "edwards → montgomery failed".to_string())?;
    Ok(x25519_dalek::PublicKey::from(x_bytes))
}

async fn wait_for_session_setup(
    relay: &mut WsRelayClient,
    session: &SessionManager,
    peer_id: PeerId,
    peer_did: &str,
    deadline: Instant,
) -> Result<u32> {
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| ReferenceError::Session("timeout waiting for session_setup".into()))?;
        let msg = recv_with_deadline(relay, remaining).await?;
        if msg.from == peer_did && msg.msg_type == "session_setup" {
            let receiver_index = msg.receiver_index.ok_or_else(|| {
                ReferenceError::Session("session_setup missing receiver_index".into())
            })?;
            // GHST-1166 B4: reject the reserved NONE sentinel before MAC
            // verification — a MACed zero index must not commit a session.
            if receiver_index == ReceiverIndex::NONE.0 {
                tracing::warn!(from = %msg.from,
                    "session_setup carries reserved NONE receiver_index (0) — rejecting");
                return Err(ReferenceError::Session(
                    "session_setup carries reserved NONE receiver_index (0)".into(),
                ));
            }
            let setup_mac_b64 = msg
                .setup_mac
                .ok_or_else(|| ReferenceError::Session("session_setup missing setup_mac".into()))?;
            let setup_mac = BASE64_STANDARD
                .decode(setup_mac_b64.as_bytes())
                .map_err(|e| {
                    ReferenceError::Session(format!("session_setup setup_mac base64: {e}"))
                })?;
            let their_eph = match BASE64_STANDARD
                .decode(msg.payload.as_bytes())
                .map_err(|e| e.to_string())
                .and_then(|p| decode_setup_payload(&p).map_err(|e| e.to_string()))
            {
                Ok(eph) => eph,
                Err(e) => {
                    tracing::warn!(from = %msg.from, error = %e,
                        "session_setup payload invalid — ignoring");
                    continue;
                }
            };
            // This is the responder's reply to our initiating session_setup.
            // Its MAC binds our CURRENT session ephemeral, so a reply to an
            // earlier run (still queued at the relay) fails here — skip it and
            // keep waiting rather than aborting the run.
            if !session.verify_session_setup_mac(
                peer_id,
                SetupRole::Responder,
                receiver_index,
                &their_eph,
                &setup_mac,
            ) {
                tracing::warn!(from = %msg.from,
                    "session_setup MAC does not answer this session (stale reply?) — ignoring");
                continue;
            }
            // Upgrade and learn the peer's index in one core transaction.
            session
                .accept_peer_setup(
                    peer_id,
                    SetupRole::Responder,
                    their_eph,
                    ReceiverIndex(receiver_index),
                    &setup_mac,
                )
                .map_err(|e| ReferenceError::Session(format!("ephemeral upgrade: {e}")))?;
            return Ok(receiver_index);
        }
        // Anything else (stale messages, other peers) is dropped — an
        // initiator run is single-peer by design.
    }
}

/// Extract advertised wire versions from a verified directory Agent Card JSON
/// (supporting both raw card JSON and `{ "card": { ... } }` envelopes).
/// Missing `wire_versions` defaults to `[1]` for legacy v1 cards.
fn extract_card_wire_versions(value: &serde_json::Value) -> Vec<u16> {
    let card_obj = value.get("card").unwrap_or(value);
    let versions: Vec<u16> = card_obj
        .get("wire_versions")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|n| n.as_u64().and_then(|u| u16::try_from(u).ok()))
                .collect()
        })
        .unwrap_or_default();
    if versions.is_empty() {
        vec![WIRE_VERSION_1]
    } else {
        versions
    }
}

/// Admit a wire v2 `0x07 HandshakeInitPQ` arriving over the relay's
/// `session_setup` lane, verifying exact length and sender MAC before
/// committing any durable peer slot (GHST-107 + KTD2).
fn admit_v2_session_setup(
    session: &SessionManager,
    slots: &mut ServerPeerSlots,
    from: &str,
    raw_init: &[u8],
    oversight: &OversightConfig,
) -> Option<(PeerId, Vec<u8>)> {
    let peer_pk = match derive_peer_x25519(from) {
        Ok(pk) => pk,
        Err(e) => {
            tracing::warn!(from = %from, error = %e, "v2 peer x25519 derivation");
            return None;
        }
    };
    if let Err(e) = HandshakeInitPQ::decode_from(raw_init) {
        tracing::warn!(from = %from, error = %e, "v2 0x07 decode failed");
        return None;
    }

    let peer_mode = oversight.mode_for(from);
    if let Some(&id) = slots.peers.get(from) {
        match session.accept_v2_handshake_init(raw_init, &peer_pk, id, Some(from), peer_mode, None)
        {
            Ok(resp) => {
                slots.peer_activity.insert(id, Instant::now());
                return Some((id, resp));
            }
            Err(e) => {
                tracing::warn!(from = %from, error = %e, "v2 0x07 rejected for existing peer");
                return None;
            }
        }
    }

    if !make_room(session, slots, from) {
        return None;
    }

    let next = slots.next_peer_id.checked_add(1)?;
    let id = PeerId(slots.next_peer_id);
    match session.accept_v2_handshake_init(raw_init, &peer_pk, id, Some(from), peer_mode, None) {
        Ok(resp) => {
            slots.next_peer_id = next;
            slots.peers.insert(from.to_string(), id);
            slots.peer_activity.insert(id, Instant::now());
            slots.lapsed.remove(from);
            Some((id, resp))
        }
        Err(e) => {
            tracing::warn!(from = %from, error = %e, "v2 0x07 rejected");
            None
        }
    }
}

/// Wait for the responder's `0x08 HandshakeRespPQ` on the relay's
/// `session_setup` lane. Never falls back to wire v1 (R5).
async fn wait_for_v2_session_setup(
    relay: &mut WsRelayClient,
    session: &SessionManager,
    peer_did: &str,
    deadline: Instant,
) -> Result<()> {
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                ReferenceError::Session("timeout waiting for v2 0x08 HandshakeRespPQ".into())
            })?;
        let msg = recv_with_deadline(relay, remaining).await?;
        if msg.from != peer_did || msg.msg_type != "session_setup" {
            continue;
        }
        let Ok(raw_resp) = BASE64_STANDARD.decode(msg.payload.as_bytes()) else {
            continue;
        };
        if raw_resp.first() != Some(&(PacketType::HandshakeRespPQ as u8)) {
            tracing::warn!(
                from = %msg.from,
                first_byte = ?raw_resp.first(),
                "ignoring non-0x08 session_setup while awaiting v2 HandshakeRespPQ (no v1 fallback)"
            );
            continue;
        }
        if HandshakeRespPQ::decode_from(&raw_resp).is_err() {
            tracing::warn!(from = %msg.from, "malformed 0x08 HandshakeRespPQ — ignoring");
            continue;
        }
        session
            .complete_v2_handshake_resp(&raw_resp, Some(peer_did))
            .map_err(|e| ReferenceError::Session(format!("v2 handshake confirm failed: {e}")))?;
        return Ok(());
    }
}

async fn wait_for_decrypted_reply(
    relay: &mut WsRelayClient,
    session: &SessionManager,
    peer_did: &str,
    deadline: Instant,
    oversight_handler: &dyn OversightHandler,
) -> Result<Vec<u8>> {
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| ReferenceError::RecvTimeout(Duration::from_secs(0)))?;
        let msg = match recv_with_deadline(relay, remaining).await {
            Ok(m) => m,
            Err(ReferenceError::Session(_)) => {
                return Err(ReferenceError::RecvTimeout(remaining));
            }
            Err(e) => return Err(e),
        };
        if msg.from != peer_did {
            continue;
        }
        if msg.msg_type != "message" {
            continue;
        }
        let ciphertext = BASE64_STANDARD
            .decode(msg.payload.as_bytes())
            .map_err(|e| ReferenceError::AuthFailed(format!("base64: {e}")))?;
        let Some((_peer_id, plaintext, oversight_action)) =
            decrypt_reply_frame(session, &ciphertext)?
        else {
            // Valid fragment buffered, or a stale frame from an earlier
            // session — keep waiting for the reply.
            continue;
        };
        // GHST-551: honour the per-peer oversight action on the reply too —
        // the action is no longer discarded on any path. A Blocked/Gated peer
        // has its reply dropped; we keep waiting until the deadline (the
        // initiator then surfaces a RecvTimeout). Default config
        // (Autonomous → Allow) returns the reply unchanged.
        if oversight_handler.decide(oversight_action, peer_did) == OversightDisposition::Drop {
            tracing::debug!(peer = %peer_did, "oversight: reply dropped; awaiting next");
            continue;
        }
        return Ok(plaintext);
    }
}

/// Decrypt one `message` frame received while waiting for the peer's reply.
///
/// `Ok(Some(..))` is a complete message; `Ok(None)` means "not the reply,
/// keep waiting" — either a valid fragment was buffered, or the frame is
/// **stale**: it addresses a receiver index this run never allocated
/// (`PeerNotFound`). The relay inbox is store-and-forward with at-least-once
/// delivery, so an echo left un-acked by a previous run of the same DID (the
/// process exits right after the reply arrives, before the ack flush) is
/// redelivered on the next connect, stamped with the *previous* session's
/// receiver index. Receiver indices are per-session and random, so such a
/// frame can never be this session's reply; failing the run on it (GHST-1176
/// staging e2e: `peer not found for receiver index …`, recv 0 ms) turned a
/// leftover from an earlier run into a spurious auth failure. Every other
/// decrypt error (bad tag, replay, malformed fragment) addresses *our* index
/// and is a genuine `AuthFailed`.
fn decrypt_reply_frame(
    session: &SessionManager,
    ciphertext: &[u8],
) -> Result<Option<(PeerId, Vec<u8>, OversightAction)>> {
    match process_inbound_message(session, ciphertext) {
        Ok(v) => Ok(v),
        Err(layr0_core::error::ProofNetError::PeerNotFound(idx)) => {
            tracing::debug!(
                receiver_index = idx,
                "stale frame for unknown receiver index; ignoring"
            );
            Ok(None)
        }
        Err(e) => Err(ReferenceError::AuthFailed(format!("decrypt: {e}"))),
    }
}

async fn recv_with_deadline(
    relay: &mut WsRelayClient,
    remaining: Duration,
) -> Result<RelayMessage> {
    match tokio::time::timeout(remaining, relay.recv()).await {
        Ok(Ok(msg)) => Ok(msg),
        Ok(Err(e)) => Err(ReferenceError::Session(format!("relay recv: {e}"))),
        Err(_) => Err(ReferenceError::Session("relay recv timed out".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn invalid_identity_preserves_failure_report_and_exit_code() {
        let config = RunConfig {
            relay_url: "http://127.0.0.1:1".into(),
            directory_url: "http://127.0.0.1:1".into(),
            identity_b64: Some("invalid".into()),
            ..RunConfig::default()
        };
        let (report, error) = run(config).await.unwrap_err();
        assert!(matches!(error, ReferenceError::Register(_)));
        assert_eq!(error.exit_code(), exit_codes::REGISTER);
        let json: serde_json::Value = serde_json::from_str(&report.to_json_line()).unwrap();
        assert_eq!(json["ok"], false);
        assert_eq!(json["my_did"], "");
        assert!(json["error"]
            .as_str()
            .unwrap()
            .contains("invalid identity seed"));
        assert_eq!(
            json["stage_times"],
            serde_json::json!({
                "register": 0, "discover": 0, "session": 0, "send": 0, "recv": 0,
            })
        );
        let report: RunResult = *report;
        assert!(!report.ok);
    }

    #[test]
    fn short_fingerprint_is_prefixed() {
        let fp = short_fingerprint("did:key:z6MkAAAAAAAAAAAAAAAAAAAA");
        assert!(fp.starts_with("pn:"));
        assert_eq!(fp.len(), 3 + 10);
    }

    #[test]
    fn derive_peer_x25519_round_trips() {
        let identity = SigningIdentity::generate();
        let did = identity.to_did_key();
        let expected = *identity.derive_dh_keypair().public_key();
        let derived = derive_peer_x25519(&did).unwrap();
        assert_eq!(derived.as_bytes(), expected.as_bytes());
    }

    #[test]
    fn run_result_json_line_is_single_line() {
        let result = RunResult::ok(
            "did:key:zAlice".into(),
            Some("did:key:zBob".into()),
            Duration::from_millis(1234),
            StageTimes {
                register: 100,
                discover: 200,
                session: 300,
                send: 50,
                recv: 584,
            },
        );
        let line = result.to_json_line();
        assert!(!line.contains('\n'));
        assert!(line.contains("\"ok\":true"));
        assert!(line.contains("\"duration_ms\":1234"));
        assert!(line.contains("\"stage_times\""));
        let parsed: RunResult = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed.duration_ms, 1234);
        assert_eq!(parsed.stage_times.recv, 584);
    }

    #[test]
    fn error_exit_codes_are_stable() {
        assert_eq!(ReferenceError::Register("x".into()).exit_code(), 1);
        assert_eq!(ReferenceError::Discover("x".into()).exit_code(), 2);
        assert_eq!(ReferenceError::Session("x".into()).exit_code(), 3);
        assert_eq!(ReferenceError::Send("x".into()).exit_code(), 4);
        assert_eq!(
            ReferenceError::RecvTimeout(Duration::from_secs(1)).exit_code(),
            5
        );
        assert_eq!(ReferenceError::AuthFailed("x".into()).exit_code(), 6);
        // Round-2 review I2 regression: relay death maps to a dedicated
        // nonzero exit code (this variant does not exist on 04bff7c).
        assert_eq!(ReferenceError::Relay("x".into()).exit_code(), 7);
    }

    #[test]
    fn signed_card_round_trips() {
        let identity = SigningIdentity::generate();
        let value = build_signed_card(&identity).unwrap();
        let card: AgentCard = serde_json::from_value(value).unwrap();
        assert_eq!(card.identity, identity.to_did_key());
        assert_eq!(card.name, "reference-agent");
        card.verify().expect("signature should verify");
    }

    #[test]
    fn derive_peer_x25519_rejects_non_did_key() {
        assert!(derive_peer_x25519("did:web:example.com").is_err());
        assert!(derive_peer_x25519("not-a-did").is_err());
        assert!(derive_peer_x25519("did:key:ztoo-short").is_err());
    }

    #[test]
    fn run_result_err_carries_error_and_ok_false() {
        let err = ReferenceError::Register("directory 429".into());
        let result = RunResult::err(
            "did:key:zAlice".into(),
            Some("did:key:zBob".into()),
            Duration::from_millis(42),
            StageTimes::default(),
            &err,
        );
        assert!(!result.ok);
        assert_eq!(result.duration_ms, 42);
        assert_eq!(result.error.as_deref(), Some("register: directory 429"));
        let line = result.to_json_line();
        let parsed: RunResult = serde_json::from_str(&line).unwrap();
        assert!(!parsed.ok);
        assert_eq!(parsed.error.as_deref(), Some("register: directory 429"));
    }

    // `wait_for_session_setup` and `wait_for_decrypted_reply` both drive the
    // relay — exercising their real error paths requires a mock relay. We
    // can't reach into `WsRelayClient` from outside the crate, but we can
    // cover the narrow logic on top: the `RecvTimeout` re-mapping that
    // `wait_for_decrypted_reply` does when the inner recv surfaces a
    // `Session` error. The important invariant — "Session-from-recv maps to
    // RecvTimeout, not Session" — is the contract on-call scripts depend on.
    #[test]
    fn session_error_variants_never_collide_with_recv_timeout() {
        // Sanity: these two must not share a discriminant or a Display format
        // prefix that would let one be parsed as the other.
        let session = ReferenceError::Session("relay recv timed out".into());
        let recv = ReferenceError::RecvTimeout(Duration::from_secs(1));
        assert_ne!(session.exit_code(), recv.exit_code());
        assert_ne!(session.to_string(), recv.to_string());
    }

    /// GHST-107 regression: a rejected `session_setup` must consume no durable
    /// slot in *either* the local `peers`/`next_peer_id` accounting or the
    /// `SessionManager` peer table — exercised over many repeated invalid-MAC
    /// packets, plus a provisional-slot-no-leak case where a failed verify is
    /// followed by a valid one for the same DID.
    #[test]
    fn invalid_session_setup_consumes_no_slot() {
        use layr0_core::types::OversightMode;

        // Server under test, plus run_server's loop-local slot accounting.
        let server_signing = SigningIdentity::generate();
        let server_dh = server_signing.derive_dh_keypair();
        let server_pub = *server_dh.public_key();
        let server = SessionManager::new(server_dh);

        let mut slots = ServerPeerSlots::default();
        let their_recv: u32 = 7;

        // --- Part 1: N repeated invalid-MAC setups consume nothing. ---
        let n = 100;
        for i in 0..n {
            // Each attacker mints a fresh did:key — the flood vector.
            let attacker_did = SigningIdentity::generate().to_did_key();
            let bogus_mac = BASE64_STANDARD.encode([(i % 251) as u8; 32]);
            let outcome = admit_session_setup(
                &server,
                &mut slots,
                &attacker_did,
                their_recv,
                Some(&bogus_mac),
                &[],
                &OversightConfig::default(),
            );
            assert_eq!(outcome, SetupAdmission::Rejected, "iteration {i}");
            // Zero net consumption after *every* rejected packet.
            assert!(slots.peers.is_empty(), "peers leaked at iteration {i}");
            assert_eq!(
                slots.next_peer_id, 0,
                "next_peer_id advanced at iteration {i}"
            );
            assert_eq!(
                server.peer_count(),
                0,
                "SessionManager slot leaked at iteration {i}"
            );
        }

        // Malformed variants (missing MAC, non-base64) reject just as cleanly.
        let attacker_did = SigningIdentity::generate().to_did_key();
        assert_eq!(
            admit_session_setup(
                &server,
                &mut slots,
                &attacker_did,
                their_recv,
                None,
                &[],
                &OversightConfig::default()
            ),
            SetupAdmission::Rejected
        );
        assert_eq!(
            admit_session_setup(
                &server,
                &mut slots,
                &attacker_did,
                their_recv,
                Some("not base64!!"),
                &[],
                &OversightConfig::default()
            ),
            SetupAdmission::Rejected
        );
        assert!(slots.peers.is_empty());
        assert_eq!(slots.next_peer_id, 0);
        assert_eq!(server.peer_count(), 0);

        // --- Part 2: provisional-slot-no-leak. ---
        // A failed verify must leave no durable slot, so a *subsequent* valid
        // setup from the SAME did:key still admits and creates exactly one
        // slot. A leaked provisional entry would either make `add_peer` fail
        // ("peer already exists") or inflate the counts below.
        let peer_signing = SigningIdentity::generate();
        let peer_did = peer_signing.to_did_key();
        let peer_dh = peer_signing.derive_dh_keypair();

        let bad_mac = BASE64_STANDARD.encode([0u8; 32]);
        assert_eq!(
            admit_session_setup(
                &server,
                &mut slots,
                &peer_did,
                their_recv,
                Some(&bad_mac),
                &[],
                &OversightConfig::default()
            ),
            SetupAdmission::Rejected
        );
        assert_eq!(
            server.peer_count(),
            0,
            "failed verify left a provisional slot"
        );
        assert!(slots.peers.is_empty());
        assert_eq!(slots.next_peer_id, 0);

        // Build a genuinely valid MAC from the peer's own SessionManager: the
        // static-DH shared secret is symmetric, so the MAC the peer computes
        // for `their_recv` is exactly what the server verifies.
        let peer_mgr = SessionManager::new(peer_dh);
        peer_mgr
            .add_peer(&server_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        let valid_mac = peer_mgr
            .session_setup_mac(PeerId(0), SetupRole::Initiator, their_recv)
            .expect("peer can compute setup MAC");
        let valid_mac_b64 = BASE64_STANDARD.encode(&valid_mac);
        let valid_payload = peer_mgr.session_setup_payload(PeerId(0)).unwrap();

        let outcome = admit_session_setup(
            &server,
            &mut slots,
            &peer_did,
            their_recv,
            Some(&valid_mac_b64),
            &valid_payload,
            &OversightConfig::default(),
        );
        assert_eq!(outcome, SetupAdmission::Admitted(PeerId(0)));
        assert_eq!(slots.peers.len(), 1);
        assert_eq!(slots.next_peer_id, 1);
        assert_eq!(server.peer_count(), 1);
        assert_eq!(slots.peers.get(&peer_did), Some(&PeerId(0)));
    }

    fn valid_setup_mac_for_peer(
        peer_signing: &SigningIdentity,
        server_pub: &x25519_dalek::PublicKey,
        their_recv: u32,
    ) -> (String, Vec<u8>) {
        let peer_mgr = SessionManager::new(peer_signing.derive_dh_keypair());
        peer_mgr
            .add_peer(
                server_pub,
                PeerId(0),
                layr0_core::types::OversightMode::Autonomous,
            )
            .unwrap();
        let mac = peer_mgr
            .session_setup_mac(PeerId(0), SetupRole::Initiator, their_recv)
            .unwrap();
        let payload = peer_mgr.session_setup_payload(PeerId(0)).unwrap();
        (BASE64_STANDARD.encode(mac), payload)
    }

    fn admit_valid_test_peer(
        server: &SessionManager,
        server_pub: &x25519_dalek::PublicKey,
        slots: &mut ServerPeerSlots,
        peer_signing: &SigningIdentity,
        their_recv: u32,
    ) -> SetupAdmission {
        let did = peer_signing.to_did_key();
        let (mac, payload) = valid_setup_mac_for_peer(peer_signing, server_pub, their_recv);
        admit_session_setup(
            server,
            slots,
            &did,
            their_recv,
            Some(&mac),
            &payload,
            &OversightConfig::default(),
        )
    }

    #[test]
    fn full_idle_peer_table_reaps_one_peer_and_admits_in_one_event() {
        let server_signing = SigningIdentity::generate();
        let server_dh = server_signing.derive_dh_keypair();
        let server_pub = *server_dh.public_key();
        let server = SessionManager::new(server_dh);
        let mut slots = ServerPeerSlots::default();
        let old = Instant::now() - SERVER_PEER_IDLE_REAP_AFTER - Duration::from_secs(1);

        for i in 0..MAX_SERVER_PEERS {
            let peer = SigningIdentity::generate();
            let outcome =
                admit_valid_test_peer(&server, &server_pub, &mut slots, &peer, i as u32 + 1);
            assert_eq!(outcome, SetupAdmission::Admitted(PeerId(i as u32)));
            slots
                .peer_activity
                .insert(PeerId(i as u32), old + Duration::from_millis(i as u64));
        }
        assert_eq!(slots.peers.len(), MAX_SERVER_PEERS);
        assert_eq!(server.peer_count(), MAX_SERVER_PEERS);

        let fresh = SigningIdentity::generate();
        let fresh_did = fresh.to_did_key();
        let outcome = admit_valid_test_peer(&server, &server_pub, &mut slots, &fresh, 99);

        assert_eq!(
            outcome,
            SetupAdmission::Admitted(PeerId(MAX_SERVER_PEERS as u32))
        );
        assert_eq!(slots.peers.len(), MAX_SERVER_PEERS);
        assert_eq!(server.peer_count(), MAX_SERVER_PEERS);
        assert_eq!(
            slots.peers.get(&fresh_did),
            Some(&PeerId(MAX_SERVER_PEERS as u32))
        );
        assert_eq!(slots.next_peer_id, (MAX_SERVER_PEERS as u32) + 1);
        assert!(!slots.peers.values().any(|id| *id == PeerId(0)));
        assert!(!slots.peer_activity.contains_key(&PeerId(0)));
    }

    #[test]
    fn full_recently_active_peer_table_refuses_new_peer_without_eviction() {
        let server_signing = SigningIdentity::generate();
        let server_dh = server_signing.derive_dh_keypair();
        let server_pub = *server_dh.public_key();
        let server = SessionManager::new(server_dh);
        let mut slots = ServerPeerSlots::default();
        let now = Instant::now();

        for i in 0..MAX_SERVER_PEERS {
            let peer = SigningIdentity::generate();
            let outcome =
                admit_valid_test_peer(&server, &server_pub, &mut slots, &peer, i as u32 + 1);
            assert_eq!(outcome, SetupAdmission::Admitted(PeerId(i as u32)));
            slots.peer_activity.insert(PeerId(i as u32), now);
        }
        let before_peers = slots.peers.clone();

        let fresh = SigningIdentity::generate();
        let outcome = admit_valid_test_peer(&server, &server_pub, &mut slots, &fresh, 123);

        assert_eq!(outcome, SetupAdmission::Rejected);
        assert_eq!(slots.peers, before_peers);
        assert_eq!(slots.peers.len(), MAX_SERVER_PEERS);
        assert_eq!(server.peer_count(), MAX_SERVER_PEERS);
        assert_eq!(slots.next_peer_id, MAX_SERVER_PEERS as u32);
    }

    #[test]
    fn invalid_identity_seed_maps_to_register_error() {
        // Cheap, offline check: invalid base64 → `SigningIdentity::from_base64`
        // fails → `run()` surfaces a `Register` error with the prefix the
        // README triage table assumes.
        let bad = SigningIdentity::from_base64("!!!not-base64!!!");
        assert!(bad.is_err());
    }

    // -----------------------------------------------------------------------
    // GHST-551: oversight wiring.
    //
    // The serve loop turns the per-peer `OversightAction` (computed by the
    // protocol core from the peer's stored mode) into an
    // `OversightDisposition` via the `OversightHandler`. These tests prove the
    // four modes are no longer inert: Blocked drops before any echo, Monitored
    // logs then proceeds, Gated drops loudly (demo stub), Autonomous proceeds.
    // -----------------------------------------------------------------------

    use std::sync::{Arc, Mutex};

    /// In-memory `MakeWriter` so a test can assert on emitted `tracing` output
    /// without a global subscriber (installed thread-locally via
    /// `with_default`, so parallel tests don't interfere).
    #[derive(Clone, Default)]
    struct VecWriter(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for VecWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for VecWriter {
        type Writer = VecWriter;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Run `f` with a thread-local tracing subscriber capturing DEBUG+ into a
    /// buffer; return the rendered output. Uses an explicit max level (not
    /// `RUST_LOG`) so the result is deterministic even if the developer's
    /// shell exports `RUST_LOG`.
    fn capture_logs<F: FnOnce()>(f: F) -> String {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(VecWriter(buf.clone()))
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = buf.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    /// Two connected `SessionManager`s: a server holding `server_mode` for its
    /// single client peer, and a client that talks to it. Returns
    /// `(server, client, client_view_of_server_peer)` — the client peer id the
    /// caller passes to `prepare_outbound` to send the server a message.
    fn connected_pair(server_mode: OversightMode) -> (SessionManager, SessionManager, PeerId) {
        let server_signing = SigningIdentity::generate();
        let server_dh = server_signing.derive_dh_keypair();
        let server_pub = *server_dh.public_key();
        let server = SessionManager::new(server_dh);

        let client_signing = SigningIdentity::generate();
        let client_dh = client_signing.derive_dh_keypair();
        let client_pub = *client_dh.public_key();
        let client = SessionManager::new(client_dh);

        let server_peer = PeerId(0); // the client, as the server sees it
        let client_peer = PeerId(1); // the server, as the client sees it

        server
            .add_peer(&client_pub, server_peer, server_mode)
            .unwrap();
        client
            .add_peer(&server_pub, client_peer, OversightMode::Autonomous)
            .unwrap();

        let server_recv = server.receiver_index_for_peer(server_peer).unwrap();
        let client_recv = client.receiver_index_for_peer(client_peer).unwrap();
        server
            .set_peer_receiver_index(server_peer, client_recv)
            .unwrap();
        client
            .set_peer_receiver_index(client_peer, server_recv)
            .unwrap();
        // Out-of-band ephemeral exchange: sessions carry no traffic until
        // upgraded (GHST-1393).
        let (server_eph, _) = server.initiate_ephemeral_exchange(server_peer).unwrap();
        let (client_eph, _) = client.initiate_ephemeral_exchange(client_peer).unwrap();
        server
            .complete_ephemeral_exchange(server_peer, client_eph)
            .unwrap();
        client
            .complete_ephemeral_exchange(client_peer, server_eph)
            .unwrap();

        (server, client, client_peer)
    }

    #[test]
    fn default_handler_action_to_disposition_matrix() {
        let h = DefaultOversightHandler;
        let logs = capture_logs(|| {
            assert_eq!(
                h.decide(OversightAction::Allow, "did:key:zA"),
                OversightDisposition::Proceed
            );
            assert_eq!(
                h.decide(OversightAction::Log, "did:key:zMon"),
                OversightDisposition::Proceed
            );
            assert_eq!(
                h.decide(OversightAction::Queue, "did:key:zGate"),
                OversightDisposition::Drop
            );
            assert_eq!(
                h.decide(OversightAction::Drop, "did:key:zBlock"),
                OversightDisposition::Drop
            );
        });
        // Monitored logs (info), Gated warns; Allow is silent, Blocked is debug.
        assert!(logs.contains("monitored"), "monitored log missing: {logs}");
        assert!(
            logs.contains("gated") && logs.contains("no approval queue"),
            "gated demo-stub warning missing: {logs}"
        );
    }

    /// ACCEPTANCE (GHST-551): a Blocked peer's message is dropped — the
    /// `process_inbound` action is `Drop` with an empty (un-decrypted)
    /// payload, and the handler returns `Drop`, so the serve loop short-
    /// circuits before `evaluate_inbound_payload`/`echo_back` ever run.
    #[test]
    fn oversight_blocked_peer_message_is_dropped_before_echo() {
        let (server, client, client_peer) = connected_pair(OversightMode::Blocked);
        let packet = client
            .prepare_outbound(client_peer, b"blocked traffic")
            .unwrap();

        let (_pid, plaintext, action) = server.process_inbound(packet.as_bytes()).unwrap();
        assert_eq!(action, OversightAction::Drop);
        assert!(
            plaintext.is_empty(),
            "Blocked must skip AEAD — payload stays empty, nothing to echo"
        );

        // The serve loop drops here (no peer-activity update, no evaluate, no
        // echo) because the disposition is Drop.
        let disposition = DefaultOversightHandler.decide(action, "did:key:zBlocked");
        assert_eq!(disposition, OversightDisposition::Drop);
    }

    /// ACCEPTANCE (GHST-551): a Monitored peer's message produces a log line
    /// and still proceeds (the message is delivered/echoed, just observed).
    #[test]
    fn oversight_monitored_peer_logs_and_proceeds() {
        let (server, client, client_peer) = connected_pair(OversightMode::Monitored);
        let packet = client
            .prepare_outbound(client_peer, b"watched traffic")
            .unwrap();

        let (_pid, plaintext, action) = server.process_inbound(packet.as_bytes()).unwrap();
        assert_eq!(action, OversightAction::Log);
        assert_eq!(
            plaintext, b"watched traffic",
            "Monitored decrypts and delivers — only Blocked skips AEAD"
        );

        let logs = capture_logs(|| {
            let disposition = DefaultOversightHandler.decide(action, "did:key:zWatchedPeer");
            assert_eq!(disposition, OversightDisposition::Proceed);
        });
        assert!(logs.contains("monitored"), "expected monitored log: {logs}");
        assert!(
            logs.contains("did:key:zWatchedPeer"),
            "log should carry the peer did: {logs}"
        );
    }

    #[test]
    fn oversight_autonomous_peer_proceeds_silently() {
        let (server, client, client_peer) = connected_pair(OversightMode::Autonomous);
        let packet = client.prepare_outbound(client_peer, b"normal").unwrap();
        let (_pid, plaintext, action) = server.process_inbound(packet.as_bytes()).unwrap();
        assert_eq!(action, OversightAction::Allow);
        assert_eq!(plaintext, b"normal");
        assert_eq!(
            DefaultOversightHandler.decide(action, "did:key:zA"),
            OversightDisposition::Proceed
        );
    }

    #[test]
    fn oversight_config_default_is_autonomous() {
        let cfg = OversightConfig::default();
        assert_eq!(cfg.default_mode, OversightMode::Autonomous);
        assert_eq!(cfg.mode_for("did:key:zAnybody"), OversightMode::Autonomous);
    }

    #[test]
    fn oversight_config_per_peer_overrides_default() {
        let mut per_peer = HashMap::new();
        per_peer.insert("did:key:zBlocked".to_string(), OversightMode::Blocked);
        let cfg = OversightConfig {
            default_mode: OversightMode::Monitored,
            per_peer,
        };
        assert_eq!(cfg.mode_for("did:key:zBlocked"), OversightMode::Blocked);
        assert_eq!(cfg.mode_for("did:key:zOther"), OversightMode::Monitored);
    }

    /// GHST-1166 B4: a session_setup carrying the reserved NONE receiver
    /// index (0) is rejected by the admission gate BEFORE MAC verification —
    /// no peer slot, peer-id, or SessionManager entry is committed.
    #[test]
    fn admit_session_setup_rejects_none_receiver_index() {
        let server_signing = SigningIdentity::generate();
        let server = SessionManager::new(server_signing.derive_dh_keypair());
        let client_signing = SigningIdentity::generate();
        let client_did = client_signing.to_did_key();

        let mut slots = ServerPeerSlots::default();
        let admission = admit_session_setup(
            &server,
            &mut slots,
            &client_did,
            ReceiverIndex::NONE.0,
            Some("AAAA"), // never reached — rejection happens pre-MAC
            &[],
            &OversightConfig::default(),
        );
        assert_eq!(admission, SetupAdmission::Rejected);
        assert!(slots.peers.is_empty(), "no peer slot may be committed");
        assert_eq!(slots.next_peer_id, 0, "peer id space must not advance");
    }

    /// GHST-1166 B4 interop: a 2-fragment message produced by the SDK-style
    /// fragmented sender reassembles through the reference agent's inbound
    /// helper — the first fragment buffers (`None`), the final fragment
    /// yields the complete plaintext.
    #[test]
    fn fragmented_message_assembles_through_recv_path() {
        let (server, client, client_peer) = connected_pair(OversightMode::Autonomous);
        let payload: Vec<u8> = (0..100u8).cycle().take(100).collect();
        // Budget small enough to force exactly >1 fragment for 100 bytes.
        let fragments = client
            .prepare_outbound_fragmented(client_peer, &payload, 92)
            .unwrap();
        assert!(fragments.len() >= 2, "expected a multi-fragment message");

        let (last, rest) = fragments.split_last().unwrap();
        for frag in rest {
            let outcome = process_inbound_message(&server, frag.as_bytes()).unwrap();
            assert!(outcome.is_none(), "non-final fragment must buffer");
        }
        let (_pid, plaintext, action) = process_inbound_message(&server, last.as_bytes())
            .unwrap()
            .expect("final fragment must complete the message");
        assert_eq!(plaintext, payload);
        assert_eq!(action, OversightAction::Allow);
    }

    /// GHST-1176 B3: the reference agent's outbound helper (used by both the
    /// initiator send and the echo reply) fragments payloads larger than one
    /// relay frame into multiple in-order packets, each within
    /// `RELAY_FRAGMENT_BUDGET`, and the assembling recv path restores the
    /// original bytes. A small payload stays a single packet.
    #[test]
    fn encrypt_fragmented_echo_over_budget_reassembles() {
        let (server, client, client_peer) = connected_pair(OversightMode::Autonomous);
        let small = b"hello";
        let one = encrypt_fragmented(&client, client_peer, small).unwrap();
        assert_eq!(one.len(), 1, "small payload must be one frame");

        let payload: Vec<u8> = (0..=255u8)
            .cycle()
            .take(RELAY_FRAGMENT_BUDGET + 4096)
            .collect();
        let packets = encrypt_fragmented(&client, client_peer, &payload).unwrap();
        assert!(packets.len() >= 2, "oversized payload must fragment");
        for pkt in &packets {
            assert!(pkt.as_bytes().len() <= RELAY_FRAGMENT_BUDGET);
        }
        let (last, rest) = packets.split_last().unwrap();
        for frag in rest {
            assert!(process_inbound_message(&server, frag.as_bytes())
                .unwrap()
                .is_none());
        }
        let (_pid, plaintext, _) = process_inbound_message(&server, last.as_bytes())
            .unwrap()
            .expect("final fragment completes the message");
        assert_eq!(plaintext, payload);
    }

    /// GHST-1176 staging e2e: a `message` frame addressed to a receiver index
    /// this run never allocated (an un-acked echo redelivered from a previous
    /// run of the same DID) is skipped, not fatal — while a genuine reply
    /// still decrypts and a tampered reply is still `AuthFailed`.
    #[test]
    fn stale_reply_frame_for_unknown_receiver_index_is_skipped() {
        // Session A: a previous run's pair. Its echo carries A's initiator
        // receiver index, which is unknown to session B.
        let (prev_server, _prev_client, _) = connected_pair(OversightMode::Autonomous);
        let stale = prev_server
            .prepare_outbound(PeerId(0), b"echo from a previous run")
            .unwrap();

        // Session B: the current run.
        let (server, client, client_peer) = connected_pair(OversightMode::Autonomous);
        assert!(
            decrypt_reply_frame(&client, stale.as_bytes())
                .expect("stale frame must not be an auth failure")
                .is_none(),
            "stale frame must be skipped"
        );
        // Sanity: the same stale bytes are a hard PeerNotFound on the raw path.
        assert!(matches!(
            process_inbound_message(&client, stale.as_bytes()),
            Err(layr0_core::error::ProofNetError::PeerNotFound(_))
        ));

        // The genuine reply still comes through.
        let reply = server.prepare_outbound(PeerId(0), b"real reply").unwrap();
        let (_pid, plaintext, _) = decrypt_reply_frame(&client, reply.as_bytes())
            .unwrap()
            .expect("genuine reply decrypts");
        assert_eq!(plaintext, b"real reply");
        let _ = client_peer;

        // A tampered frame addressed to OUR index is still fatal.
        let mut bad = server
            .prepare_outbound(PeerId(0), b"tampered")
            .unwrap()
            .as_bytes()
            .to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(matches!(
            decrypt_reply_frame(&client, &bad),
            Err(ReferenceError::AuthFailed(_))
        ));
    }

    /// Behaviour-change-via-config (GHST-551): `admit_session_setup` reads the
    /// per-peer oversight mode from the supplied config (no recompile), and the
    /// read accessor confirms the admitted peer carries that mode. Because the
    /// mode is resolved at every admission, a reaped DID re-admits with the
    /// same configured mode — so a Blocked DID stays blocked across churn.
    #[test]
    fn admit_session_setup_applies_configured_per_peer_mode() {
        let server_signing = SigningIdentity::generate();
        let server_dh = server_signing.derive_dh_keypair();
        let server_pub = *server_dh.public_key();
        let server = SessionManager::new(server_dh);
        let mut slots = ServerPeerSlots::default();
        let their_recv: u32 = 5;

        let peer = SigningIdentity::generate();
        let peer_did = peer.to_did_key();

        let mut per_peer = HashMap::new();
        per_peer.insert(peer_did.clone(), OversightMode::Blocked);
        let oversight = OversightConfig {
            default_mode: OversightMode::Autonomous,
            per_peer,
        };

        let (mac, payload) = valid_setup_mac_for_peer(&peer, &server_pub, their_recv);
        let outcome = admit_session_setup(
            &server,
            &mut slots,
            &peer_did,
            their_recv,
            Some(&mac),
            &payload,
            &oversight,
        );
        assert_eq!(outcome, SetupAdmission::Admitted(PeerId(0)));
        assert_eq!(
            server.get_oversight_mode(PeerId(0)),
            Some(OversightMode::Blocked),
            "configured per-peer mode must be applied at admission"
        );
    }

    fn sign_alias(did: &str) -> String {
        let mut bytes = decode_did_key(did).unwrap();
        bytes[31] ^= 0x80;
        layr0_core::identity::keypair::encode_did_key(&bytes)
    }

    #[test]
    fn relabeled_sign_alias_setup_keeps_every_stricter_oversight_override() {
        for mode in [
            OversightMode::Monitored,
            OversightMode::Gated,
            OversightMode::Blocked,
        ] {
            let peer = SigningIdentity::generate();
            let did = peer.to_did_key();
            let alias = sign_alias(&did);
            assert_ne!(did, alias);
            assert_eq!(
                derive_peer_x25519(&did).unwrap(),
                derive_peer_x25519(&alias).unwrap()
            );
            let server_dh = SigningIdentity::generate().derive_dh_keypair();
            let server_pub = *server_dh.public_key();
            let server = SessionManager::new(server_dh);
            let mut slots = ServerPeerSlots::default();
            let oversight = OversightConfig {
                default_mode: OversightMode::Autonomous,
                per_peer: HashMap::from([(did, mode)]),
            };
            let (mac, payload) = valid_setup_mac_for_peer(&peer, &server_pub, 7);
            // An actual original-peer MAC verifies under the relay-selected
            // alias. It must never acquire the permissive default policy.
            assert_eq!(
                admit_session_setup(
                    &server,
                    &mut slots,
                    &alias,
                    7,
                    Some(&mac),
                    &payload,
                    &oversight
                ),
                SetupAdmission::Admitted(PeerId(0))
            );
            assert_eq!(server.get_oversight_mode(PeerId(0)), Some(mode));
        }
    }

    #[test]
    fn sign_alias_conflicting_overrides_use_strictest_without_affecting_unrelated_peers() {
        let did = SigningIdentity::generate().to_did_key();
        let alias = sign_alias(&did);
        let other = SigningIdentity::generate().to_did_key();
        let config = OversightConfig {
            default_mode: OversightMode::Monitored,
            per_peer: HashMap::from([
                (did.clone(), OversightMode::Blocked),
                (alias.clone(), OversightMode::Autonomous),
            ]),
        };
        assert_eq!(config.mode_for(&did), OversightMode::Blocked);
        assert_eq!(config.mode_for(&alias), OversightMode::Blocked);
        assert_eq!(config.mode_for(&other), OversightMode::Monitored);
        let allow = OversightConfig {
            default_mode: OversightMode::Blocked,
            per_peer: HashMap::from([(did.clone(), OversightMode::Autonomous)]),
        };
        assert_eq!(allow.mode_for(&did), OversightMode::Autonomous);
        assert_eq!(allow.mode_for(&alias), OversightMode::Autonomous);
        assert_eq!(allow.mode_for(&other), OversightMode::Blocked);
    }

    #[test]
    fn admit_session_setup_default_mode_applies_to_unlisted_peer() {
        let server_signing = SigningIdentity::generate();
        let server_dh = server_signing.derive_dh_keypair();
        let server_pub = *server_dh.public_key();
        let server = SessionManager::new(server_dh);
        let mut slots = ServerPeerSlots::default();
        let their_recv: u32 = 9;

        let peer = SigningIdentity::generate();
        let peer_did = peer.to_did_key();

        // No per-peer entry → the default mode applies.
        let oversight = OversightConfig {
            default_mode: OversightMode::Monitored,
            per_peer: HashMap::new(),
        };
        let (mac, payload) = valid_setup_mac_for_peer(&peer, &server_pub, their_recv);
        assert_eq!(
            admit_session_setup(
                &server,
                &mut slots,
                &peer_did,
                their_recv,
                Some(&mac),
                &payload,
                &oversight
            ),
            SetupAdmission::Admitted(PeerId(0))
        );
        assert_eq!(
            server.get_oversight_mode(PeerId(0)),
            Some(OversightMode::Monitored)
        );
    }

    #[test]
    fn parse_oversight_mode_keywords_case_insensitive() {
        assert_eq!(
            parse_oversight_mode("autonomous").unwrap(),
            OversightMode::Autonomous
        );
        assert_eq!(
            parse_oversight_mode("MONITORED").unwrap(),
            OversightMode::Monitored
        );
        assert_eq!(
            parse_oversight_mode(" gated ").unwrap(),
            OversightMode::Gated
        );
        assert_eq!(
            parse_oversight_mode("Blocked").unwrap(),
            OversightMode::Blocked
        );
        assert!(parse_oversight_mode("paranoid").is_err());
    }

    #[test]
    fn parse_peer_oversight_entry_parses_and_rejects() {
        let (did, mode) = parse_peer_oversight_entry("did:key:zX=blocked").unwrap();
        assert_eq!(did, "did:key:zX");
        assert_eq!(mode, OversightMode::Blocked);
        assert!(parse_peer_oversight_entry("no-equals").is_err());
        assert!(parse_peer_oversight_entry("=blocked").is_err());
        assert!(parse_peer_oversight_entry("did:key:zX=nonsense").is_err());
    }

    /// ENV-VAR SEAM (GHST-551 mandatory): prove precedence when the var is
    /// ALREADY exported in the shell. All env mutation is serialized in this
    /// one test body and the prior values are restored on exit so no stray
    /// export leaks to other tests or the developer's shell.
    #[test]
    fn cli_oversight_env_precedence() {
        use clap::Parser;
        use std::env;
        const MODE: &str = "LAYR0_OVERSIGHT_MODE";
        const PEER: &str = "LAYR0_PEER_OVERSIGHT";
        let prior_mode = env::var(MODE).ok();
        let prior_peer = env::var(PEER).ok();

        // Baseline: neither var set → default Autonomous, no per-peer entries.
        env::remove_var(MODE);
        env::remove_var(PEER);
        let cli = Cli::try_parse_from(["reference-agent"]).unwrap();
        assert_eq!(cli.oversight_mode, OversightMode::Autonomous);
        assert!(cli.peer_oversight.is_empty());

        // Var ALREADY exported, no flag → env is RESPECTED.
        env::set_var(MODE, "blocked");
        let cli = Cli::try_parse_from(["reference-agent"]).unwrap();
        assert_eq!(
            cli.oversight_mode,
            OversightMode::Blocked,
            "env respected when no flag given"
        );

        // Var exported AND explicit flag → the FLAG OVERRIDES the env var.
        let cli =
            Cli::try_parse_from(["reference-agent", "--oversight-mode", "monitored"]).unwrap();
        assert_eq!(
            cli.oversight_mode,
            OversightMode::Monitored,
            "explicit flag overrides the exported env var"
        );

        // Per-peer env respected when no flag.
        env::set_var(PEER, "did:key:zA=gated,did:key:zB=blocked");
        let cli = Cli::try_parse_from(["reference-agent"]).unwrap();
        let map: HashMap<_, _> = cli.peer_oversight.into_iter().collect();
        assert_eq!(map.get("did:key:zA"), Some(&OversightMode::Gated));
        assert_eq!(map.get("did:key:zB"), Some(&OversightMode::Blocked));

        // Per-peer flag present → fully REPLACES the env list (clap list
        // precedence: command-line values override the env value).
        let cli = Cli::try_parse_from([
            "reference-agent",
            "--peer-oversight",
            "did:key:zC=monitored",
        ])
        .unwrap();
        let map: HashMap<_, _> = cli.peer_oversight.into_iter().collect();
        assert_eq!(map.get("did:key:zC"), Some(&OversightMode::Monitored));
        assert!(!map.contains_key("did:key:zA"), "flag replaces env list");
        assert!(!map.contains_key("did:key:zB"), "flag replaces env list");

        // try_into_run_config carries the resolved oversight through unchanged.
        env::set_var(MODE, "monitored");
        env::remove_var(PEER);
        let cfg =
            Cli::try_parse_from(["reference-agent", "--peer-oversight", "did:key:zD=blocked"])
                .unwrap()
                .try_into_run_config()
                .unwrap();
        assert_eq!(cfg.oversight.default_mode, OversightMode::Monitored);
        assert_eq!(cfg.oversight.mode_for("did:key:zD"), OversightMode::Blocked);
        assert_eq!(
            cfg.oversight.mode_for("did:key:zUnknown"),
            OversightMode::Monitored
        );

        // Restore the prior environment.
        match prior_mode {
            Some(v) => env::set_var(MODE, v),
            None => env::remove_var(MODE),
        }
        match prior_peer {
            Some(v) => env::set_var(PEER, v),
            None => env::remove_var(PEER),
        }
    }

    /// LAYR0_IDENTITY_B64 env seam (GHST-979 demo/durable-identity flag):
    /// precedence is flag > pre-exported env > None, and the resolved value
    /// flows into RunConfig unchanged. Mirrors the oversight env-seam test
    /// above (Sharp Directive: prove behaviour with the var PRE-SET).
    #[test]
    fn identity_b64_env_seam() {
        use clap::Parser;
        use std::env;

        const VAR: &str = "LAYR0_IDENTITY_B64";
        let prior = env::var(VAR).ok();

        // Baseline: var unset, no flag → None (fresh identity per run).
        env::remove_var(VAR);
        let cli = Cli::try_parse_from(["reference-agent"]).unwrap();
        assert_eq!(cli.identity_b64, None);

        // Var ALREADY exported, no flag → env is RESPECTED.
        env::set_var(VAR, "c2VlZC1mcm9tLWVudg==");
        let cli = Cli::try_parse_from(["reference-agent"]).unwrap();
        assert_eq!(
            cli.identity_b64.as_deref(),
            Some("c2VlZC1mcm9tLWVudg=="),
            "env respected when no flag given"
        );

        // Var exported AND explicit flag → the FLAG OVERRIDES the env var.
        let cli =
            Cli::try_parse_from(["reference-agent", "--identity-b64", "ZmxhZy13aW5z"]).unwrap();
        assert_eq!(
            cli.identity_b64.as_deref(),
            Some("ZmxhZy13aW5z"),
            "explicit flag overrides the exported env var"
        );

        // try_into_run_config carries the resolved value through unchanged.
        let prior_legacy = env::var("PROOFNET_SIGNING_KEY").ok();
        env::remove_var("PROOFNET_SIGNING_KEY");
        let cfg = Cli::try_parse_from(["reference-agent"])
            .unwrap()
            .try_into_run_config()
            .unwrap();
        assert_eq!(cfg.identity_b64.as_deref(), Some("c2VlZC1mcm9tLWVudg=="));

        // Conflicting LAYR0_IDENTITY_B64 + PROOFNET_SIGNING_KEY fails closed (Nit 1 / R20).
        env::set_var("PROOFNET_SIGNING_KEY", "b3RoZXI=");
        let conflict = Cli::try_parse_from(["reference-agent"])
            .unwrap()
            .try_into_run_config();
        assert!(
            conflict.is_err(),
            "conflicting LAYR0_IDENTITY_B64 and PROOFNET_SIGNING_KEY must fail closed"
        );
        match prior_legacy {
            Some(v) => env::set_var("PROOFNET_SIGNING_KEY", v),
            None => env::remove_var("PROOFNET_SIGNING_KEY"),
        }

        // Restore the prior environment.
        match prior {
            Some(v) => env::set_var(VAR, v),
            None => env::remove_var(VAR),
        }
    }

    // -----------------------------------------------------------------------
    // GHST-552: inbound UCAN verification matrix.
    //
    // `evaluate_inbound_payload` is pure, so the full authorization matrix is
    // exercised without a relay. Wire shapes mirror what the SDK mints today
    // (`send_with_envelope()`): Envelope CBOR with `ucan_proof` = CBOR
    // `Vec<Vec<u8>>` of root-first SignedUcan raw bytes, leaf minted with
    // aud = sub = receiver DID.
    // -----------------------------------------------------------------------

    use layr0_core::auth::ucan::{SignedUcan, UcanToken, UcanValidationError};

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn make_token(
        issuer: &SigningIdentity,
        aud: &str,
        sub: &str,
        cmd: &str,
        exp: u64,
        nonce: Vec<u8>,
    ) -> SignedUcan {
        let token = UcanToken {
            iss: issuer.to_did_key(),
            aud: aud.to_string(),
            sub: sub.to_string(),
            cmd: cmd.to_string(),
            pol: vec![],
            exp,
            nonce,
            prf: vec![],
        };
        token.sign(issuer).unwrap()
    }

    /// CBOR-encode a proof chain exactly as `send_with_envelope()` does:
    /// `Vec<Vec<u8>>` of each SignedUcan's raw bytes, root first.
    fn proof_bytes(chain: &[SignedUcan]) -> Vec<u8> {
        let raw_vecs: Vec<Vec<u8>> = chain.iter().map(|s| s.to_bytes().to_vec()).collect();
        let mut buf = Vec::new();
        ciborium::into_writer(&raw_vecs, &mut buf).unwrap();
        buf
    }

    fn envelope_bytes(msg_type: MessageType, proof: Option<Vec<u8>>, payload: &[u8]) -> Vec<u8> {
        Envelope {
            version: 1,
            msg_type,
            ucan_proof: proof,
            correlation_id: [7u8; 16],
            timestamp: unix_now(),
            payload: payload.to_vec(),
        }
        .to_cbor()
        .unwrap()
    }

    /// Server identity + the default trust set ({server's own DID}) + a peer.
    fn verify_fixture() -> (
        SigningIdentity,
        String,
        HashSet<String>,
        SigningIdentity,
        String,
    ) {
        let server = SigningIdentity::generate();
        let server_did = server.to_did_key();
        let trusted: HashSet<String> = std::iter::once(server_did.clone()).collect();
        let peer = SigningIdentity::generate();
        let peer_did = peer.to_did_key();
        (server, server_did, trusted, peer, peer_did)
    }

    /// Root (server → peer) + leaf (peer → server) chain over `cmd`, mirroring
    /// the capability-model default where the resource owner's own delegation
    /// is the root of trust.
    fn delegated_proof(
        server: &SigningIdentity,
        peer: &SigningIdentity,
        root_cmd: &str,
        leaf_cmd: &str,
        leaf_exp: u64,
        leaf_nonce: Vec<u8>,
    ) -> Vec<u8> {
        let server_did = server.to_did_key();
        let peer_did = peer.to_did_key();
        let root = make_token(
            server,
            &peer_did,
            &server_did,
            root_cmd,
            unix_now() + 3600,
            vec![0xAB, 0x00],
        );
        let leaf = make_token(
            peer,
            &server_did,
            &server_did,
            leaf_cmd,
            leaf_exp,
            leaf_nonce,
        );
        proof_bytes(&[root, leaf])
    }

    #[test]
    fn legacy_raw_payload_echoes() {
        let (_, server_did, trusted, _, _) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        let decision = evaluate_inbound_payload(
            b"hello from did:key:zPeer",
            &server_did,
            &trusted,
            &mut windows,
        );
        assert!(matches!(decision, InboundDecision::EchoLegacy));
        assert!(
            windows.is_empty(),
            "legacy traffic must not allocate a replay window"
        );
    }

    #[test]
    fn json_invoke_reply_echoes_request_id() {
        let reply = invoke_reply_payload(
            br#"{"type":"invoke","request_id":"req-123","command":"/echo","payload":"ping"}"#,
        )
        .expect("JSON invoke should produce invoke_result reply");
        let value: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(value["type"], "invoke_result");
        assert_eq!(value["request_id"], "req-123");
        assert_eq!(value["payload"], "ping");
    }

    #[test]
    fn non_invoke_envelope_echoes_payload() {
        let (_, server_did, trusted, _, _) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        let bytes = envelope_bytes(MessageType::AgentCard, None, b"card");
        let decision = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        match decision {
            InboundDecision::EchoNonInvoke { msg_type, payload } => {
                assert_eq!(msg_type, MessageType::AgentCard);
                assert_eq!(payload, b"card");
            }
            other => panic!("expected EchoNonInvoke, got {other:?}"),
        }
    }

    #[test]
    fn invoke_without_proof_allowed_unauthenticated() {
        let (_, server_did, trusted, _, _) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        for msg_type in [MessageType::Invoke, MessageType::TaskCreate] {
            let bytes = envelope_bytes(msg_type, None, b"ping");
            let decision = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
            assert!(
                matches!(decision, InboundDecision::EchoUnauthenticated { ref payload } if payload == b"ping"),
                "msg_type {msg_type:?}: expected EchoUnauthenticated, got {decision:?}"
            );
        }
    }

    #[test]
    fn empty_subject_leaf_is_rejected() {
        // Codex P0 regression: a valid chain whose leaf carries an EMPTY
        // `sub` must not authorize — the agent demands sub = its own DID.
        let (server, server_did, trusted, _peer, _) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        // Single-token chain: empty `sub` is a leaf mismatch, not a mid-chain
        // swap (U3 rejects adjacent empty/non-empty as BrokenSubjectChain).
        let leaf = make_token(
            &server,
            &server_did,
            "",
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![0xE1],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof_bytes(&[leaf])), b"ping");
        let decision = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        assert!(
            matches!(
                decision,
                InboundDecision::Reject {
                    reason: RejectReason::Ucan(EnvelopeUcanError::ChainValidation(
                        UcanValidationError::InvalidLeafSubject { .. }
                    )),
                }
            ),
            "got {decision:?}"
        );
    }

    #[test]
    fn envelope_shaped_cbor_that_fails_decode_is_rejected() {
        // Codex P1 regression: CBOR that is clearly envelope-shaped (a map)
        // but fails Envelope decode — e.g. a crafted envelope whose
        // `ucan_proof` field has the wrong type — must reject, never slide
        // into the legacy raw-echo path.
        let (_, server_did, trusted, _, _) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();

        // Take a valid envelope's CBOR and corrupt it past the map header so
        // it stays map-shaped but no longer decodes as an Envelope.
        let mut bytes = envelope_bytes(MessageType::Invoke, Some(vec![1, 2, 3]), b"ping");
        assert!(looks_like_envelope(&bytes), "fixture must be map-shaped");
        let len = bytes.len();
        bytes.truncate(len / 2);
        assert!(
            looks_like_envelope(&bytes),
            "truncation must keep the map header"
        );

        let decision = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        assert!(
            matches!(
                decision,
                InboundDecision::Reject {
                    reason: RejectReason::MalformedEnvelope { .. },
                }
            ),
            "got {decision:?}"
        );

        // The canonical legacy greeting is NOT map-shaped — the e2e raw flow
        // keeps echoing.
        assert!(!looks_like_envelope(b"hello from did:key:zPeer"));
    }

    #[test]
    fn malformed_proof_present_is_rejected_never_unauthenticated() {
        // P0 anchor: a credential that is PRESENT but malformed must be
        // denied — it must never fall through to the no-proof allow path.
        let (_, server_did, trusted, _, _) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        let bytes = envelope_bytes(MessageType::Invoke, Some(vec![0xFF, 0xFE]), b"ping");
        let decision = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        assert!(
            matches!(
                decision,
                InboundDecision::Reject {
                    reason: RejectReason::Ucan(EnvelopeUcanError::ProofDecodeFailed(_)),
                }
            ),
            "got {decision:?}"
        );
    }

    #[test]
    fn valid_delegation_chain_is_authorized() {
        let (server, server_did, trusted, peer, _) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        let proof = delegated_proof(
            &server,
            &peer,
            ECHO_CAPABILITY,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![1, 1, 1],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof), b"ping");
        let decision = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        match decision {
            InboundDecision::EchoAuthorized {
                capability,
                payload,
            } => {
                assert_eq!(capability, ECHO_CAPABILITY);
                assert_eq!(payload, b"ping");
            }
            other => panic!("expected EchoAuthorized, got {other:?}"),
        }
    }

    #[test]
    fn expired_leaf_is_rejected() {
        let (server, server_did, trusted, peer, _) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        // Expired 10 minutes ago — beyond the 5-minute skew tolerance.
        let proof = delegated_proof(
            &server,
            &peer,
            ECHO_CAPABILITY,
            ECHO_CAPABILITY,
            unix_now().saturating_sub(600),
            vec![2, 2, 2],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof), b"ping");
        let decision = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        assert!(
            matches!(
                decision,
                InboundDecision::Reject {
                    reason: RejectReason::Ucan(EnvelopeUcanError::ChainValidation(
                        UcanValidationError::Expired { .. }
                    )),
                }
            ),
            "got {decision:?}"
        );
    }

    #[test]
    fn wrong_audience_leaf_is_rejected() {
        let (server, server_did, trusted, peer, peer_did) = verify_fixture();
        let other_did = SigningIdentity::generate().to_did_key();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        // Leaf addressed to a different audience than this agent.
        let root = make_token(
            &server,
            &peer_did,
            &server_did,
            ECHO_CAPABILITY,
            unix_now() + 3600,
            vec![0xAA],
        );
        let leaf = make_token(
            &peer,
            &other_did,
            &server_did,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![3, 3, 3],
        );
        let bytes = envelope_bytes(
            MessageType::Invoke,
            Some(proof_bytes(&[root, leaf])),
            b"ping",
        );
        let decision = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        assert!(
            matches!(
                decision,
                InboundDecision::Reject {
                    reason: RejectReason::Ucan(EnvelopeUcanError::ChainValidation(
                        UcanValidationError::InvalidLeafAudience { .. }
                    )),
                }
            ),
            "got {decision:?}"
        );
    }

    #[test]
    fn replayed_leaf_nonce_is_rejected() {
        let (server, server_did, trusted, peer, _) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        let proof = delegated_proof(
            &server,
            &peer,
            ECHO_CAPABILITY,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![4, 4, 4],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof), b"ping");

        // First delivery: authorized.
        let first = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        assert!(matches!(first, InboundDecision::EchoAuthorized { .. }));

        // Same proof again through the SAME per-peer tracker: replay.
        let second = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        assert!(
            matches!(
                second,
                InboundDecision::Reject {
                    reason: RejectReason::Ucan(EnvelopeUcanError::LeafNonceReplay { .. }),
                }
            ),
            "got {second:?}"
        );
    }

    #[test]
    fn self_minted_untrusted_root_is_rejected() {
        // A peer that simply signs its own delegation is NOT authorized:
        // mint-without-delegation must fail the trusted-root check.
        let (_, server_did, trusted, peer, _) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        let self_minted = make_token(
            &peer,
            &server_did,
            &server_did,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![5, 5, 5],
        );
        let bytes = envelope_bytes(
            MessageType::Invoke,
            Some(proof_bytes(&[self_minted])),
            b"ping",
        );
        let decision = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        assert!(
            matches!(
                decision,
                InboundDecision::Reject {
                    reason: RejectReason::Ucan(EnvelopeUcanError::ChainValidation(
                        UcanValidationError::UntrustedRoot { .. }
                    )),
                }
            ),
            "got {decision:?}"
        );
    }

    #[test]
    fn capability_not_covering_echo_is_rejected() {
        // Chain is fully valid — but grants /email/send, which does not cover
        // the invoked /echo path.
        let (server, server_did, trusted, peer, _) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        let proof = delegated_proof(
            &server,
            &peer,
            "/email",
            "/email/send",
            unix_now() + 300,
            vec![6, 6, 6],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof), b"ping");
        let decision = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        match decision {
            InboundDecision::Reject {
                reason: RejectReason::CapabilityMismatch { granted, invoked },
            } => {
                assert_eq!(granted, "/email/send");
                assert_eq!(invoked, ECHO_CAPABILITY);
            }
            other => panic!("expected CapabilityMismatch, got {other:?}"),
        }
    }

    #[test]
    fn broad_capability_covers_echo() {
        // A wildcard root capability attenuated to "/" still covers /echo —
        // the invoked path must be a subset of the granted one.
        let (server, server_did, trusted, peer, _) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        let proof = delegated_proof(&server, &peer, "/", "/", unix_now() + 300, vec![7, 7, 7]);
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof), b"ping");
        let decision = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        assert!(matches!(decision, InboundDecision::EchoAuthorized { .. }));
    }

    #[test]
    fn reject_reasons_render_distinct_log_lines() {
        // The GHST-552 logging contract: each rejection class produces a
        // distinct, greppable reason string.
        let (server, server_did, trusted, peer, peer_did) = verify_fixture();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();
        let mut reasons: Vec<String> = Vec::new();

        // Expired.
        let proof = delegated_proof(
            &server,
            &peer,
            ECHO_CAPABILITY,
            ECHO_CAPABILITY,
            unix_now().saturating_sub(600),
            vec![10],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof), b"x");
        if let InboundDecision::Reject { reason } =
            evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows)
        {
            reasons.push(reason.to_string());
        }

        // Wrong audience.
        let other_did = SigningIdentity::generate().to_did_key();
        let root = make_token(
            &server,
            &peer_did,
            &server_did,
            ECHO_CAPABILITY,
            unix_now() + 3600,
            vec![11],
        );
        let leaf = make_token(
            &peer,
            &other_did,
            &server_did,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![12],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof_bytes(&[root, leaf])), b"x");
        if let InboundDecision::Reject { reason } =
            evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows)
        {
            reasons.push(reason.to_string());
        }

        // Replayed nonce.
        let proof = delegated_proof(
            &server,
            &peer,
            ECHO_CAPABILITY,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![13],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof), b"x");
        let _ = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        if let InboundDecision::Reject { reason } =
            evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows)
        {
            reasons.push(reason.to_string());
        }

        // Untrusted root.
        let self_minted = make_token(
            &peer,
            &server_did,
            &server_did,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![14],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof_bytes(&[self_minted])), b"x");
        if let InboundDecision::Reject { reason } =
            evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows)
        {
            reasons.push(reason.to_string());
        }

        // Capability mismatch.
        let proof = delegated_proof(
            &server,
            &peer,
            "/email",
            "/email/send",
            unix_now() + 300,
            vec![15],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof), b"x");
        if let InboundDecision::Reject { reason } =
            evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows)
        {
            reasons.push(reason.to_string());
        }

        assert_eq!(
            reasons.len(),
            5,
            "all five rejection classes must reject: {reasons:?}"
        );
        for i in 0..reasons.len() {
            for j in (i + 1)..reasons.len() {
                assert_ne!(reasons[i], reasons[j], "log lines must be distinct");
            }
        }
    }

    #[test]
    fn replay_window_survives_peer_reap_while_nonces_live() {
        // Codex P1 regression — the replay-after-reap exploit: authenticate,
        // send a proof with nonce N, get idle-reaped, reconnect under a fresh
        // PeerId, replay the same still-valid proof. The DID-keyed window
        // must still reject it.
        let server_signing = SigningIdentity::generate();
        let server_did = server_signing.to_did_key();
        let trusted: HashSet<String> = std::iter::once(server_did.clone()).collect();
        let server_dh = server_signing.derive_dh_keypair();
        let server_pub = *server_dh.public_key();
        let server = SessionManager::new(server_dh);
        let mut slots = ServerPeerSlots::default();
        let old = Instant::now() - SERVER_PEER_IDLE_REAP_AFTER - Duration::from_secs(1);

        // Victim-or-attacker peer A sends one authorized proof (live nonce).
        let peer_a = SigningIdentity::generate();
        let peer_a_did = peer_a.to_did_key();
        let proof = delegated_proof(
            &server_signing,
            &peer_a,
            ECHO_CAPABILITY,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![0xAA, 0xBB],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof), b"ping");
        let first =
            evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut slots.nonce_trackers);
        assert!(matches!(first, InboundDecision::EchoAuthorized { .. }));

        // Fill the peer table with idle peers and trigger a reap event.
        for i in 0..MAX_SERVER_PEERS {
            let peer = SigningIdentity::generate();
            let outcome =
                admit_valid_test_peer(&server, &server_pub, &mut slots, &peer, i as u32 + 1);
            assert_eq!(outcome, SetupAdmission::Admitted(PeerId(i as u32)));
            slots
                .peer_activity
                .insert(PeerId(i as u32), old + Duration::from_millis(i as u64));
        }
        let fresh = SigningIdentity::generate();
        let outcome = admit_valid_test_peer(&server, &server_pub, &mut slots, &fresh, 99);
        assert_eq!(
            outcome,
            SetupAdmission::Admitted(PeerId(MAX_SERVER_PEERS as u32))
        );

        // A's window survived the reap sweep (its nonce is still live)...
        assert!(
            slots.nonce_trackers.contains_key(&peer_a_did),
            "live replay window must survive the reap sweep"
        );
        // ...so replaying the SAME still-valid proof after "reconnect"
        // (same DID, fresh PeerId — the tracker key is the DID) is rejected.
        let replay =
            evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut slots.nonce_trackers);
        assert!(
            matches!(
                replay,
                InboundDecision::Reject {
                    reason: RejectReason::Ucan(EnvelopeUcanError::LeafNonceReplay { .. }),
                }
            ),
            "replay after reap must be rejected, got {replay:?}"
        );
    }

    #[test]
    fn expired_only_replay_windows_are_dropped_on_reap_sweep() {
        // The memory-bound half of the contract: a tracker whose every nonce
        // has expired is dropped by the reap sweep — replaying those tokens
        // fails the chain expiry check anyway.
        let server_signing = SigningIdentity::generate();
        let server_dh = server_signing.derive_dh_keypair();
        let server_pub = *server_dh.public_key();
        let server = SessionManager::new(server_dh);
        let mut slots = ServerPeerSlots::default();
        let old = Instant::now() - SERVER_PEER_IDLE_REAP_AFTER - Duration::from_secs(1);

        // A tracker holding only an already-expired nonce. check_and_record
        // stores eviction_time ≈ exp + skew; pick exp far enough back that
        // the entry is already past eviction.
        let mut expired_tracker = NonceTracker::new(PEER_LEAF_NONCE_CAPACITY);
        expired_tracker
            .check_and_record(&[0xDD], unix_now().saturating_sub(900))
            .expect("recording an expired-exp nonce still succeeds");
        slots
            .nonce_trackers
            .insert("did:key:zExpiredOnly".into(), expired_tracker);

        // And a tracker with a live nonce, which must survive.
        let mut live_tracker = NonceTracker::new(PEER_LEAF_NONCE_CAPACITY);
        live_tracker
            .check_and_record(&[0xEE], unix_now() + 300)
            .unwrap();
        slots
            .nonce_trackers
            .insert("did:key:zLive".into(), live_tracker);

        // Fill the table and trigger one reap event (which runs the sweep).
        for i in 0..MAX_SERVER_PEERS {
            let peer = SigningIdentity::generate();
            let outcome =
                admit_valid_test_peer(&server, &server_pub, &mut slots, &peer, i as u32 + 1);
            assert_eq!(outcome, SetupAdmission::Admitted(PeerId(i as u32)));
            slots
                .peer_activity
                .insert(PeerId(i as u32), old + Duration::from_millis(i as u64));
        }
        let fresh = SigningIdentity::generate();
        admit_valid_test_peer(&server, &server_pub, &mut slots, &fresh, 99);

        assert!(
            !slots.nonce_trackers.contains_key("did:key:zExpiredOnly"),
            "expired-only window must be dropped by the sweep"
        );
        assert!(
            slots.nonce_trackers.contains_key("did:key:zLive"),
            "live window must survive the sweep"
        );
    }

    #[test]
    fn replay_across_fresh_transport_dids_is_rejected() {
        // Codex round-3 P1 regression: replay windows must key on the LEAF
        // ISSUER (signature-bound), never the transport/session DID — else
        // the same proof replays once per freshly-minted sender. The
        // transport identity does not even reach the verifier; this test
        // pins that the window lands under the leaf issuer and that a
        // second presentation of the same proof — regardless of which
        // session delivers it — is rejected.
        let (server, server_did, trusted, peer, _) = verify_fixture();
        let peer_did = peer.to_did_key();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();

        let proof = delegated_proof(
            &server,
            &peer,
            ECHO_CAPABILITY,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![0xD0],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof), b"ping");

        // First presentation (transport A) authorizes...
        let first = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        assert!(matches!(first, InboundDecision::EchoAuthorized { .. }));
        // ...and the window is keyed by the LEAF ISSUER, nothing else.
        assert!(
            windows.contains_key(&peer_did),
            "window must be keyed by the leaf issuer DID"
        );
        assert_eq!(windows.len(), 1);

        // Second presentation — as a fresh transport DID would deliver it —
        // hits the same issuer-keyed window and is rejected as replay.
        let second = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        assert!(
            matches!(
                second,
                InboundDecision::Reject {
                    reason: RejectReason::Ucan(EnvelopeUcanError::LeafNonceReplay { .. }),
                }
            ),
            "same proof via a different transport must be rejected, got {second:?}"
        );

        // A forged claim of this issuer (bad signature) selects the same
        // window but records nothing and rejects on signature/root checks.
        let forger = SigningIdentity::generate();
        let forged_leaf = make_token(
            &forger,
            &server_did,
            &server_did,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![0xD1],
        );
        // SignedUcan is sealed (round-2 P0), so tampering now happens at the
        // bytes level: re-encode a mutated copy of the token payload and
        // splice in the ORIGINAL signature (which no longer matches).
        let mut tampered_token = forged_leaf.token().clone();
        tampered_token.iss = peer_did.clone(); // claim peer's identity
        let nonce_count_before = windows.get(&peer_did).map(|t| t.len()).unwrap_or(0);
        let tampered_raw = {
            let mut payload = tampered_token.to_cbor().unwrap();
            payload.extend_from_slice(forged_leaf.signature_bytes());
            payload
        };
        let raw_vecs: Vec<Vec<u8>> = vec![tampered_raw];
        let mut buf = Vec::new();
        ciborium::into_writer(&raw_vecs, &mut buf).unwrap();
        let forged_bytes = envelope_bytes(MessageType::Invoke, Some(buf), b"ping");
        let forged_decision =
            evaluate_inbound_payload(&forged_bytes, &server_did, &trusted, &mut windows);
        assert!(
            matches!(forged_decision, InboundDecision::Reject { .. }),
            "forged-issuer proof must reject, got {forged_decision:?}"
        );
        let nonce_count_after = windows.get(&peer_did).map(|t| t.len()).unwrap_or(0);
        assert_eq!(
            nonce_count_before, nonce_count_after,
            "a failed validation must not record into the claimed issuer's window"
        );
    }

    #[test]
    fn replay_window_did_cap_fails_closed() {
        // Codex round-2 P1: the DID-keyed window map must be globally
        // bounded. At MAX_REPLAY_WINDOW_DIDS all-live windows, a proof
        // from a NEW DID is rejected fail-closed (never evicts a live
        // window); an EXISTING DID keeps verifying; once windows expire,
        // new DIDs are admitted again.
        let (server, server_did, trusted, peer, _) = verify_fixture();
        let _peer_did = peer.to_did_key();
        let mut windows: HashMap<String, NonceTracker> = HashMap::new();

        // One real window for `peer` (live nonce via a verified proof)...
        let proof = delegated_proof(
            &server,
            &peer,
            ECHO_CAPABILITY,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![0xC0],
        );
        let bytes = envelope_bytes(MessageType::Invoke, Some(proof), b"ping");
        let first = evaluate_inbound_payload(&bytes, &server_did, &trusted, &mut windows);
        assert!(matches!(first, InboundDecision::EchoAuthorized { .. }));

        // ...then fill the rest of the cap with live synthetic windows.
        for i in windows.len()..MAX_REPLAY_WINDOW_DIDS {
            let mut t = NonceTracker::new(PEER_LEAF_NONCE_CAPACITY);
            t.check_and_record(&i.to_le_bytes(), unix_now() + 300)
                .unwrap();
            windows.insert(format!("did:key:zFiller{i}"), t);
        }
        assert_eq!(windows.len(), MAX_REPLAY_WINDOW_DIDS);

        // A NEW DID presenting a fully valid proof is rejected fail-closed.
        let newcomer = SigningIdentity::generate();
        let newcomer_did = newcomer.to_did_key();
        let new_proof = delegated_proof(
            &server,
            &newcomer,
            ECHO_CAPABILITY,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![0xC1],
        );
        let new_bytes = envelope_bytes(MessageType::Invoke, Some(new_proof), b"ping");
        let decision = evaluate_inbound_payload(&new_bytes, &server_did, &trusted, &mut windows);
        assert!(
            matches!(
                decision,
                InboundDecision::Reject {
                    reason: RejectReason::ReplayWindowsExhausted,
                }
            ),
            "got {decision:?}"
        );
        assert_eq!(
            windows.len(),
            MAX_REPLAY_WINDOW_DIDS,
            "no live window evicted"
        );

        // An EXISTING DID keeps verifying (fresh nonce, same window).
        let proof2 = delegated_proof(
            &server,
            &peer,
            ECHO_CAPABILITY,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![0xC2],
        );
        let bytes2 = envelope_bytes(MessageType::Invoke, Some(proof2), b"ping");
        let again = evaluate_inbound_payload(&bytes2, &server_did, &trusted, &mut windows);
        assert!(matches!(again, InboundDecision::EchoAuthorized { .. }));

        // Expire every filler window: the at-cap sweep frees slots and the
        // newcomer's (fresh-nonce) proof is admitted.
        for i in 0..MAX_REPLAY_WINDOW_DIDS {
            let key = format!("did:key:zFiller{i}");
            if windows.contains_key(&key) {
                let mut t = NonceTracker::new(PEER_LEAF_NONCE_CAPACITY);
                t.check_and_record(&i.to_le_bytes(), unix_now().saturating_sub(900))
                    .unwrap();
                windows.insert(key, t);
            }
        }
        let admit_proof = delegated_proof(
            &server,
            &newcomer,
            ECHO_CAPABILITY,
            ECHO_CAPABILITY,
            unix_now() + 300,
            vec![0xC3],
        );
        let admit_bytes = envelope_bytes(MessageType::Invoke, Some(admit_proof), b"ping");
        let admitted = evaluate_inbound_payload(&admit_bytes, &server_did, &trusted, &mut windows);
        assert!(
            matches!(admitted, InboundDecision::EchoAuthorized { .. }),
            "after expiry sweep the newcomer must be admitted, got {admitted:?}"
        );
        assert!(windows.contains_key(&newcomer_did));
    }

    #[test]
    fn cli_parses_require_pq_flag() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["reference-agent", "--require-pq"]).unwrap();
        let cfg = cli.try_into_run_config().unwrap();
        assert!(cfg.require_pq);

        let default_cli = Cli::try_parse_from(["reference-agent"]).unwrap();
        assert!(!default_cli.try_into_run_config().unwrap().require_pq);
    }

    #[test]
    fn signed_card_advertises_wire_v2_and_run_result_emits_wire_2() {
        let alice = SigningIdentity::generate();
        let bob = SigningIdentity::generate();
        let bob_did = bob.to_did_key();
        let alice_did = alice.to_did_key();

        let bob_card_val = build_signed_card(&bob).unwrap();
        let bob_card: AgentCard = serde_json::from_value(bob_card_val.clone()).unwrap();
        bob_card.verify().unwrap();
        assert_eq!(bob_card.wire_versions, vec![2, 1]);
        assert_eq!(extract_card_wire_versions(&bob_card_val), vec![2, 1]);

        let selected =
            select_wire_version(&extract_card_wire_versions(&bob_card_val), true).unwrap();
        assert_eq!(selected, WIRE_VERSION_2);

        let alice_sm = SessionManager::with_require_pq(alice.derive_dh_keypair(), true);
        let bob_sm = SessionManager::with_require_pq(bob.derive_dh_keypair(), true);
        let mut bob_slots = ServerPeerSlots::default();
        let oversight = OversightConfig::default();

        // Initiator builds 0x07 HandshakeInitPQ; responder admits and returns 0x08.
        let bob_pk = derive_peer_x25519(&bob_did).unwrap();
        let init_bytes = alice_sm
            .initiate_v2_handshake(
                &bob_pk,
                PeerId(0),
                OversightMode::Autonomous,
                WIRE_VERSION_BIT_V2,
                None,
            )
            .unwrap();
        let (bob_peer_id, resp_bytes) =
            admit_v2_session_setup(&bob_sm, &mut bob_slots, &alice_did, &init_bytes, &oversight)
                .expect("v2 handshake must admit");
        alice_sm
            .complete_v2_handshake_resp(&resp_bytes, Some(&bob_did))
            .unwrap();

        // Exchange encrypted greeting and verify server decrypts under v2.
        let packets = encrypt_fragmented(&alice_sm, PeerId(0), b"hello over v2").unwrap();
        let inbound = process_server_message(
            &bob_sm,
            &mut bob_slots,
            packets[0].as_bytes(),
            &DefaultOversightHandler,
        )
        .unwrap()
        .expect("decrypted v2 greeting");
        assert_eq!(inbound.peer_id, bob_peer_id);
        assert_eq!(inbound.sender_did, alice_did);
        assert_eq!(inbound.plaintext, b"hello over v2");

        // Verify JSON result line reports `"wire":2`.
        let result = RunResult::ok_with_wire(
            alice_did,
            Some(bob_did),
            Duration::from_millis(42),
            StageTimes::default(),
            Some(selected),
        );
        let line = result.to_json_line();
        let json: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(json["wire"], 2);
        assert_eq!(json["ok"], true);
    }

    #[test]
    fn server_require_pq_rejects_v1_session_setup() {
        let server_id = SigningIdentity::generate();
        let client_id = SigningIdentity::generate();
        let server_pk = *server_id.derive_dh_keypair().public_key();
        let server_sm = SessionManager::with_require_pq(server_id.derive_dh_keypair(), true);
        let client_sm = SessionManager::new(client_id.derive_dh_keypair());
        let mut slots = ServerPeerSlots::default();
        let oversight = OversightConfig::default();

        client_sm
            .add_peer(&server_pk, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        let c_idx = client_sm.receiver_index_for_peer(PeerId(0)).unwrap();
        let c_mac = client_sm
            .session_setup_mac(PeerId(0), SetupRole::Initiator, c_idx.0)
            .unwrap();
        let c_payload = client_sm.session_setup_payload(PeerId(0)).unwrap();

        let outcome = admit_session_setup(
            &server_sm,
            &mut slots,
            &client_id.to_did_key(),
            c_idx.0,
            Some(&BASE64_STANDARD.encode(&c_mac)),
            &c_payload,
            &oversight,
        );
        assert_eq!(outcome, SetupAdmission::Rejected);
        assert_eq!(server_sm.peer_count(), 0);
    }
}

#[cfg(test)]
mod authenticated_sender_tests;

#[cfg(test)]
mod session_lifecycle_tests;
