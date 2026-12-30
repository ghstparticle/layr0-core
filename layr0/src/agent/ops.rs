//! Closed typed CBOR RPC protocol between clients (`layr0 mcp`, `layr0 proxy`,
//! CLI subcommands) and the `layr0 agent` custody daemon (KTD8 / R17).
//!
//! Security invariants enforced by the type system:
//! - NO key-export operation exists.
//! - NO generic `sign(bytes)` oracle exists.
//! - `#[serde(deny_unknown_fields)]` rejects unknown or smuggled fields fail-closed.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use layr0_mcp::leases::{OnExpiry, PeerLease, Timestamp};
use layr0_sdk::agent_card::{Capability, WakeMode};

use crate::agent::policy::PeerMode;
use crate::custody::CustodyLevel;

/// Wire protocol version byte prefixed before every socket frame.
pub const SOCKET_PROTOCOL_VERSION: u8 = 1;

/// Maximum CBOR RPC frame payload size (4 MiB).
pub const MAX_RPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Verified `did:webvh` log bundle forwarded to `layr0 agent` so the custody daemon
/// independently verifies the log and atomically derives both active keys and monotonic tip pins.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WebvhLogBundle {
    pub did_jsonl: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_json: Option<String>,
}

/// Closed set of typed operations accepted by `layr0 agent`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentOp {
    /// Inspect daemon identity, custody level, wire versions, and peer counts.
    Status,

    /// Connect the daemon to an authorized Layr0 Wire v2 HTTP relay.
    ConnectRelay { relay_url: String },

    /// Register a peer and initiate a wire v2 hybrid X25519+ML-KEM-768 handshake.
    Connect {
        peer_did: String,
        peer_x25519_pub_b64: String,
        #[serde(default)]
        peer_wire_versions: Vec<u16>,
        /// Optional UDP endpoint (`host:port`) for direct peer-to-peer delivery.
        #[serde(default)]
        peer_addr: Option<String>,
        /// Optional base64-encoded 1,184-byte ML-KEM-768 encapsulation key for `sealed-pq-v1` offline delivery.
        #[serde(default)]
        peer_mlkem768_pub_b64: Option<String>,
        /// Optional base64-encoded 1,952-byte ML-DSA-65 public key for verifying inbound `sealed-pq-v1` envelopes.
        #[serde(default)]
        peer_mldsa65_pub_b64: Option<String>,
        /// Optional verified `did:webvh` log bundle (`did.jsonl` + optional `did-witness.json`).
        /// When supplied, the daemon independently verifies the log, binds the peer's keys to the
        /// log, clears withdrawn keys, and enforces monotonic log-tip pinning.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_webvh_log: Option<WebvhLogBundle>,
    },

    /// Submit an independently verified `did:webvh` log bundle (for example a deactivation or
    /// final X25519 withdrawal fetched by a client before `Connect`/`EnsurePeer`) so the custody
    /// daemon verifies DID, witness, policy, and prefix continuity and durably retires any known
    /// or quarantined peer registration without requiring an inactive transport key.
    ObserveWebvhLog {
        peer_did: String,
        peer_webvh_log: WebvhLogBundle,
    },

    /// Register a peer like [`AgentOp::Connect`], but keep a Wire v2 session that recently
    /// carried inbound traffic under the same keys instead of replacing it.
    EnsurePeer {
        peer_did: String,
        peer_x25519_pub_b64: String,
        #[serde(default)]
        peer_mlkem768_pub_b64: Option<String>,
        #[serde(default)]
        peer_mldsa65_pub_b64: Option<String>,
        /// Optional verified `did:webvh` log bundle (`did.jsonl` + optional `did-witness.json`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_webvh_log: Option<WebvhLogBundle>,
    },

    /// Encrypt and transmit an application payload over an established session, or
    /// asynchronously via a `sealed-pq-v1` offline post-quantum envelope over the relay.
    Send {
        peer_did: String,
        #[serde(with = "serde_bytes_vec")]
        payload: Vec<u8>,
        /// Delivery mode control:
        /// - `Some(true)`: force asynchronous `sealed-pq-v1` offline envelope over HTTP v2 relay.
        /// - `Some(false)`: strict forward-secret Wire v2 ONLY (forbid silent fallback to `sealed-pq-v1`).
        /// - `None` (default): prefer interactive Wire v2; automatically fall back to `sealed-pq-v1`
        ///   if the peer is offline, has a pinned ML-KEM-768 key, and `policy.allow_sealed_fallback` is true.
        #[serde(default)]
        sealed: Option<bool>,
    },

    /// Drain decrypted inbound messages queued by the daemon's session manager.
    Recv {
        #[serde(default)]
        max_messages: Option<usize>,
    },

    /// Drain decrypted inbound messages from one sender. Other senders' messages stay queued,
    /// and their sealed envelopes stay on the relay.
    RecvFrom {
        from_did: String,
        #[serde(default)]
        max_messages: Option<usize>,
    },

    /// Block until a sender has a message newer than `after_seq`, or until `timeout_ms`
    /// (capped at 30 seconds). Consumes nothing and returns no message content.
    WaitInbox {
        #[serde(default)]
        from_did: Option<String>,
        #[serde(default)]
        after_seq: Option<u64>,
        /// Optional `daemon_boot_id` from a previous `Inbox` response. When present and
        /// different from the running daemon's `boot_id`, `after_seq` resets to 0 so a
        /// post-restart `seq=1` arrival is never masked by a pre-restart `after_seq=1`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after_boot_id: Option<String>,
        timeout_ms: u64,
    },

    /// Sign an outbound HTTP request with RFC 9421 `sig2` (`ml-dsa-65`) + optional `sig1` (`ed25519`).
    SignHttpRequest {
        method: String,
        target_uri: String,
        #[serde(with = "serde_bytes_vec", default)]
        body: Vec<u8>,
        #[serde(default)]
        ttl_secs: Option<u64>,
        #[serde(default)]
        signature_agent_url: Option<String>,
    },

    /// Sign a strictly scoped `GET <status_url>/v1/reports/<report_id>/status` pull-fallback
    /// request with pure ML-DSA-65 RFC 9421 `sig2` covering ONLY `@method`, `@target-uri`,
    /// `content-digest`, `date`, and `layr0-did`. Never signs arbitrary paths or non-empty bodies.
    SignBugStatusRequest {
        report_id: String,
        status_url: String,
    },

    /// Sign a strictly scoped `GET <directory_origin>/search[?<query>]` request with pure
    /// ML-DSA-65 RFC 9421 `sig2` covering ONLY `@method`, `@target-uri`, `content-digest`,
    /// `date`, `layr0-did`, and `x-layr0-did`. Never signs non-`/search` paths, non-GET
    /// methods, or non-empty bodies.
    SignDirectorySearch { target_uri: String },

    /// Issue a policy-checked v2 COSE delegation (`COSE_Sign1` or overlap `COSE_Sign`).
    IssueDelegation {
        aud: String,
        sub: String,
        cmd: String,
        #[serde(default)]
        pol: Vec<Vec<String>>,
        ttl_secs: u64,
        #[serde(default)]
        prf: Vec<String>,
        #[serde(default)]
        meta: Option<BTreeMap<String, String>>,
        #[serde(default)]
        dual_sign: bool,
    },

    /// Issue a policy-gated pure ML-DSA-65 `COSE_Sign1 -49` `/email/send` delegation
    /// bound to a configured MultiMail mailbox and service DID (PR4a).
    IssueEmailDelegation {
        mailbox: String,
        ttl_secs: u64,
        #[serde(default)]
        service_did: Option<String>,
    },

    /// Sign an A2A Agent Card using RFC 8785 JCS + detached JWS (`ML-DSA-65` + optional `Ed25519`).
    SignCard {
        name: String,
        description: String,
        #[serde(default)]
        capabilities: Vec<Capability>,
        #[serde(default)]
        oversight_mode: Option<String>,
        #[serde(default)]
        supported_message_types: Vec<String>,
        #[serde(default)]
        groups: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wake_mode: Option<WakeMode>,
    },

    /// Have the connected relay call `url` whenever a message for this agent arrives, signed with
    /// HMAC-SHA256 under `secret`. Replaces an earlier registration. Requires `operator.sock`:
    /// the relay tells that URL who writes to this agent and when.
    SetWebhook { url: String, secret: SecretString },

    /// Remove this agent's webhook from the connected relay. Requires `operator.sock`.
    ClearWebhook,

    /// Ask the connected relay which webhook is registered. Requires `operator.sock`.
    WebhookStatus,

    /// Show the peers in force in the running daemon. Requires `operator.sock`.
    ListPeers,

    /// Apply `peer_mode`, `allowed_peers`, and `peer_leases` from `policy.toml` now, and close the
    /// sessions of peers that are no longer admitted. Other policy settings keep their values
    /// until a restart. Requires `operator.sock`.
    ReloadPeers {
        /// Also close this peer's session, even if `peer_mode = "open"` still admits it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        disconnect: Option<String>,
    },

    /// Record a one-time invite. The caller makes the token and sends only its hash, so the token
    /// itself is never in the daemon before the invited peer presents it. Requires
    /// `operator.sock`.
    CreateInvite {
        /// Hex SHA-256 of the 43-character token.
        token_sha256: String,
        ttl_secs: u64,
        /// Local nickname for the peer that redeems the invite.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alias: Option<String>,
        /// Only this DID may redeem the invite.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bound_did: Option<String>,
        /// Lease granted to the peer, counted from the moment it redeems the invite.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_ttl_secs: Option<u64>,
        #[serde(default)]
        on_expiry: OnExpiry,
    },

    /// List open invites. Requires `operator.sock`.
    ListInvites,

    /// Cancel an open invite. Requires `operator.sock`.
    RevokeInvite { id: String },

    /// Answer the invite of `peer_did`: resolve its keys, and send it the token in a sealed
    /// message. Requires `operator.sock`, so an operator who may not use `agent.sock` can pair.
    AnswerInvite {
        peer_did: String,
        /// Without a token, only check that the invite could be answered, and send nothing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<SecretString>,
    },

    /// Perform a pre-rotated `did:webvh` log update (key rotation or legacy alias bind).
    /// Requires `operator.sock` + either isolated operator UID or out-of-band `operator_secret`.
    WebvhUpdate {
        action: WebvhUpdateAction,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operator_secret: Option<String>,
    },

    /// Operator approval or denial for a parked out-of-policy request.
    /// Requires `operator.sock` + either isolated operator UID or out-of-band `operator_secret`.
    Approve {
        approval_id: String,
        allow: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operator_secret: Option<String>,
    },

    /// Encrypt and transmit an application payload carrying an owner-issued
    /// `layr0-delegation-v1` chain (and optional `layr0-approval-v1` record) over
    /// Wire v2 or `sealed-pq-v1`. Agent custody NEVER signs or mints owner records.
    SendAuthorized {
        peer_did: String,
        #[serde(with = "serde_bytes_vec")]
        payload: Vec<u8>,
        #[serde(default)]
        sealed: Option<bool>,
        /// Optional raw JSON string of a `layr0-delegation-v1` record or `{ leaf, parents }` bundle.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_delegation_json: Option<String>,
        /// Optional raw JSON string of a `layr0-approval-v1` record.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_approval_json: Option<String>,
        /// When `true` and `owner_delegation_json` is `None`, read and attach the
        /// operator-provisioned `<state_dir>/owner_delegation.json` bundle (read-only).
        #[serde(default)]
        attach_owner_delegation: bool,
        /// Optional concrete `<domain>:<action>` kind bound to `owner_approval_json`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_kind: Option<String>,
        /// Optional canonical JSON action payload bound to `owner_approval_json`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_payload_json: Option<String>,
        /// Optional concrete action resource bound to `owner_approval_json`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_resource: Option<String>,
        /// Optional monetary amount in minor currency units bound to `owner_approval_json`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_amount_minor: Option<u64>,
        /// Optional ISO-4217 uppercase 3-letter currency bound to `owner_approval_json`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_currency: Option<String>,
    },

    /// Read the operator-provisioned read-only `<state_dir>/owner_delegation.json`
    /// chain bundle (if present) and configured `trusted_owner_roots`. Never writes
    /// or signs any owner delegation.
    GetOwnerDelegation,

    /// Verify a `layr0-delegation-v1` pure ML-DSA-65 chain against operator-configured
    /// `trusted_owner_roots` (empty = fail-closed) and verified `did:webvh` logs
    /// (`WebvhKeyResolverV1`).
    VerifyDelegationV1 {
        /// Raw JSON string of the leaf `layr0-delegation-v1` record (`<= 32 KiB`).
        leaf_json: String,
        /// Optional raw JSON strings of parent `layr0-delegation-v1` records (`<= 16`).
        #[serde(default)]
        parents_json: Vec<String>,
        /// Optional inline `did.jsonl` logs verified via `verify_did_log` (deactivated logs always fail closed).
        #[serde(default)]
        did_logs: Vec<String>,
        /// Optional required leaf subject DID.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_subject: Option<String>,
        /// Optional required root owner DID (must also belong to policy `trusted_owner_roots`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_owner_did: Option<String>,
        /// Optional clock skew tolerance (`0..=300`, default `0`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clock_skew_secs: Option<u64>,
    },

    /// Verify a `layr0-approval-v1` pure ML-DSA-65 human-owner approval bound to a
    /// `layr0-delegation-v1` chain, atomically checking and persisting `approval.nonce`
    /// to `<state_dir>/approval_nonces.cbor` ONLY AFTER cryptographic verification succeeds.
    VerifyApprovalV1 {
        /// Raw JSON string of the `layr0-approval-v1` record (`<= 32 KiB`).
        approval_json: String,
        /// Raw JSON string of the leaf `layr0-delegation-v1` record (`<= 32 KiB`).
        leaf_json: String,
        /// Optional raw JSON strings of parent `layr0-delegation-v1` records (`<= 16`).
        #[serde(default)]
        parents_json: Vec<String>,
        /// Optional inline `did.jsonl` logs verified via `verify_did_log` (deactivated logs always fail closed).
        #[serde(default)]
        did_logs: Vec<String>,
        /// Required concrete `<domain>:<action>` kind (wildcards forbidden).
        action_kind: String,
        /// Expected 64-hex lowercase SHA-256 action digest (exclusive with `action_payload_json`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_digest: Option<String>,
        /// Canonical JSON action payload (`SHA-256(JCS(payload))`; exclusive with `action_digest`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_payload_json: Option<String>,
        /// Optional required acting agent DID.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_agent_did: Option<String>,
        /// Optional required root owner DID (must also belong to policy `trusted_owner_roots`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_owner_did: Option<String>,
        /// Optional concrete action resource (wildcard `*` rejected).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_resource: Option<String>,
        /// Optional monetary amount in minor currency units.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_amount_minor: Option<u64>,
        /// Optional ISO-4217 uppercase 3-letter currency.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_currency: Option<String>,
        /// Optional clock skew tolerance (`0..=300`, default `0`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clock_skew_secs: Option<u64>,
    },
}

impl AgentOp {
    /// Operations served on `operator.sock` only.
    pub const fn requires_operator_channel(&self) -> bool {
        matches!(
            self,
            Self::Approve { .. }
                | Self::WebvhUpdate { .. }
                | Self::SetWebhook { .. }
                | Self::ClearWebhook
                | Self::WebhookStatus
                | Self::ListPeers
                | Self::ReloadPeers { .. }
                | Self::CreateInvite { .. }
                | Self::ListInvites
                | Self::RevokeInvite { .. }
                | Self::AnswerInvite { .. }
        )
    }

    /// Stable short operation name used in `audit.jsonl` entries.
    pub const fn op_name(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::ConnectRelay { .. } => "connect_relay",
            Self::Connect { .. } => "connect",
            Self::EnsurePeer { .. } => "ensure_peer",
            Self::ObserveWebvhLog { .. } => "observe_webvh_log",
            Self::Send { .. } => "send",
            Self::Recv { .. } => "recv",
            Self::RecvFrom { .. } => "recv_from",
            Self::WaitInbox { .. } => "wait_inbox",
            Self::SignHttpRequest { .. } => "sign_http_request",
            Self::SignBugStatusRequest { .. } => "sign_bug_status_request",
            Self::SignDirectorySearch { .. } => "sign_directory_search",
            Self::IssueDelegation { .. } => "issue_delegation",
            Self::IssueEmailDelegation { .. } => "issue_email_delegation",
            Self::SignCard { .. } => "sign_card",
            Self::SetWebhook { .. } => "set_webhook",
            Self::ClearWebhook => "clear_webhook",
            Self::WebhookStatus => "webhook_status",
            Self::ListPeers => "list_peers",
            Self::ReloadPeers { .. } => "reload_peers",
            Self::CreateInvite { .. } => "create_invite",
            Self::ListInvites => "list_invites",
            Self::RevokeInvite { .. } => "revoke_invite",
            Self::AnswerInvite { .. } => "answer_invite",
            Self::WebvhUpdate { .. } => "webvh_update",
            Self::Approve { .. } => "approve",
            Self::SendAuthorized { .. } => "send_authorized",
            Self::GetOwnerDelegation => "get_owner_delegation",
            Self::VerifyDelegationV1 { .. } => "verify_delegation_v1",
            Self::VerifyApprovalV1 { .. } => "verify_approval_v1",
        }
    }
}

/// A secret in a request, such as a webhook key or an invite token. Zeroized on drop and never
/// printed.
#[derive(Clone, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(secret: String) -> Self {
        Self(secret)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString(..)")
    }
}

/// Allowed `did:webvh` log mutations.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebvhUpdateAction {
    /// Rotate the primary ML-DSA-65 signing key via a single-use pre-rotated update key.
    RotateMldsa65,
    /// Bind the optional legacy Ed25519 `did:key` alias with a reciprocal `layr0-alias-v1` proof.
    BindLegacyAlias,
}

/// Decrypted message returned by `AgentOp::Recv`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonInboxMessage {
    pub from_did: String,
    #[serde(with = "serde_bytes_vec")]
    pub payload: Vec<u8>,
    pub received_at: String,
    pub wire_version: u16,
    /// `true` when delivered via an asynchronous `sealed-pq-v1` offline envelope.
    #[serde(default)]
    pub sealed: bool,
    /// Optional daemon-computed JSON verification summary when the inbound message
    /// carried a `layr0-authorized-message-v1` (`layr0-delegation-v1` / `layr0-approval-v1`) bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_auth_json: Option<String>,
}

/// One sender with undelivered messages, as reported by [`AgentOp::WaitInbox`]. Metadata only.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingSender {
    pub from_did: String,
    /// Messages queued in the daemon plus sealed envelopes listed on the relay.
    pub count: usize,
    /// Arrival number of this sender's newest message. Restarts at zero with the daemon.
    pub last_seq: u64,
}

/// One peer as the running daemon sees it, reported by [`AgentOp::ListPeers`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LivePeer {
    pub did: String,
    /// Named in `allowed_peers`.
    pub pinned: bool,
    /// May exchange messages right now, taking the mode and the lease into account.
    pub admitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<PeerLease>,
    /// Has a Wire v2 session.
    pub session: bool,
}

/// An open invite. Holds nothing that could redeem it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InviteInfo {
    pub id: String,
    pub expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_ttl_secs: Option<u64>,
    #[serde(default)]
    pub on_expiry: OnExpiry,
}

/// Typed response envelope returned by `layr0 agent`. Never contains private key material.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum AgentResponse {
    Status {
        did: String,
        kid: String,
        legacy_did: Option<String>,
        mldsa65_pub_b64: String,
        x25519_pub_b64: String,
        /// Base64-encoded 1,184-byte ML-KEM-768 encapsulation key for `sealed-pq-v1` offline delivery.
        #[serde(default)]
        mlkem768_pub_b64: String,
        legacy_ed25519_pub_b64: Option<String>,
        custody_level: CustodyLevel,
        wire_versions: Vec<u16>,
        require_pq: bool,
        listen_addr: String,
        peer_count: usize,
        pinned_v2_peers: usize,
        pending_approvals: Vec<String>,
        protocol_version: u8,
        /// Daemon-owned 26-char Crockford Base32 ULID session ID assigned to the caller.
        #[serde(default)]
        session_id: String,
        /// Peer admission mode the daemon enforces. `None` from daemons that predate `peer_mode`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_mode: Option<PeerMode>,
        /// Bound mailboxes configured in `policy.toml` (`allowed_mailboxes`).
        #[serde(default)]
        allowed_mailboxes: Vec<String>,
        /// Configured MultiMail v2 service DID (`multimail_service_did`), if any.
        #[serde(default)]
        multimail_service_did: Option<String>,
        /// Connected HTTP v2 relay origin URL, if any.
        #[serde(default)]
        relay_url: Option<String>,
        /// Active relay receive transport (`"websocket"` or `"http-poll"`), when a relay is connected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_transport: Option<String>,
        /// Operator-configured trusted owner root DIDs (empty = fail-closed).
        #[serde(default)]
        trusted_owner_roots: Vec<String>,
        /// `true` when a read-only operator-provisioned `<state_dir>/owner_delegation.json` exists.
        #[serde(default)]
        has_owner_delegation: bool,
        /// Random 16-byte lowercase hex identifier generated at daemon startup.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        daemon_boot_id: Option<String>,
        /// What the owner should know: expired leases, and (on `operator.sock` only) new pairings.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        owner_notices: Vec<String>,
    },

    /// Answer to [`AgentOp::ListPeers`] and [`AgentOp::ReloadPeers`].
    Peers {
        /// Where the daemon reads `policy.toml`, so that a client can tell it edited another one.
        state_dir: String,
        peer_mode: PeerMode,
        peers: Vec<LivePeer>,
        /// Peers whose registration and session this request ended.
        disconnected: Vec<String>,
        owner_notices: Vec<String>,
    },

    /// Answer to [`AgentOp::AnswerInvite`].
    InviteAnswer {
        peer_did: String,
        /// `false` if this was only a check.
        sent: bool,
    },

    /// Answer to the other invite operations: the invites that were created, listed, or revoked.
    Invites {
        invites: Vec<InviteInfo>,
    },

    RelayConnected {
        relay_url: String,
        status: String,
    },

    Connected {
        peer_did: String,
        peer_id: u32,
        wire_version: u16,
        session_ready: bool,
    },

    WebvhLogObserved {
        peer_did: String,
        /// `true` when the verified log durably retired an existing or quarantined peer.
        retired: bool,
    },

    Sent {
        peer_did: String,
        bytes_sent: usize,
        packets_sent: usize,
        wire_version: u16,
        /// `true` when delivered via an asynchronous `sealed-pq-v1` offline envelope.
        #[serde(default)]
        sealed: bool,
    },

    Received {
        messages: Vec<DaemonInboxMessage>,
    },

    Inbox {
        /// Highest arrival number so far; pass it back as `after_seq`.
        seq: u64,
        /// Random 16-byte lowercase hex identifier generated at daemon startup.
        /// Changes across daemon restarts so watchers detect `seq` reset even on `1 -> 1`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        daemon_boot_id: Option<String>,
        pending: Vec<PendingSender>,
    },

    SignedHttpRequest {
        #[serde(default)]
        did: String,
        /// Daemon-owned 26-char Crockford Base32 ULID covered as `layr0-session` in `sig2`.
        #[serde(default)]
        session_id: String,
        content_digest: String,
        date: String,
        signature_input: String,
        signature: String,
        signature_agent: Option<String>,
    },

    /// Webhook registration of this agent, as reported by `relay_url`.
    Webhook {
        relay_url: String,
        registered: bool,
        #[serde(default)]
        url: Option<String>,
        /// Failed deliveries in a row. Relays pause or drop a webhook that keeps failing.
        #[serde(default)]
        consecutive_failures: Option<u64>,
        #[serde(default)]
        disabled_until: Option<String>,
    },

    DelegationIssued {
        #[serde(with = "serde_bytes_vec")]
        cose_bytes: Vec<u8>,
        dual_signed: bool,
    },

    CardSigned {
        card_json: String,
    },

    WebvhUpdated {
        did: String,
        version_id: String,
        kid: String,
        did_jsonl: String,
    },

    Approved {
        approval_id: String,
        allow: bool,
    },

    PendingApproval {
        approval_id: String,
        reason: String,
    },

    OwnerDelegation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle_json: Option<String>,
        #[serde(default)]
        trusted_owner_roots: Vec<String>,
    },

    DelegationVerified {
        result_json: String,
    },

    ApprovalVerified {
        result_json: String,
    },

    Error {
        code: String,
        message: String,
    },
}

mod serde_bytes_vec {
    use base64::prelude::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&BASE64_STANDARD.encode(bytes))
        } else {
            serializer.serialize_bytes(bytes)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BytesOrB64;

        impl<'de> serde::de::Visitor<'de> for BytesOrB64 {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("CBOR byte string, byte sequence, or base64 string")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                BASE64_STANDARD.decode(v).map_err(E::custom)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_any(BytesOrB64)
    }
}
