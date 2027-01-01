//! Typed policy engine and out-of-policy approval queue for `layr0 agent` (U13 / R17).
//!
//! Policy is loaded from `<state_dir>/policy.toml` and enforces:
//! - Unix socket peer authorization (`allowed_uids`, `allowed_gids`, `operator_uids`)
//! - Strict disjointness between `allowed_uids` and `operator_uids` in dedicated-UID mode
//! - `IssueDelegation`:
//!   - `allowed_cmd_prefixes`
//!   - `allowed_audiences` (out-of-policy audience parks as `PendingApproval(id)` and fails closed on timeout)
//!   - `max_ttl_secs` (`<= 86_400` s / 24h for `/email/*`)
//!   - `bound_from` (`pol` MUST contain a single `["==", ".from", bound_from]`; duplicate `.from` rejected)
//! - Peer admission: explicit `peer_mode` (`"open"` or `"allowlist"`) plus `allowed_peers`, and
//!   expiring `peer_leases` in either mode
//! - `SignHttpRequest`: **default-deny** `allowed_http_hosts` allowlist (empty = deny all;
//!   explicit hostnames or explicit `"*"` opt-in required).

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use layr0_mcp::leases::{check_peer_settings, OnExpiry, PeerLeases};
use layr0_sdk::delegation_v2::{normalize_addr_spec, PolicyPredicate};
use layr0_sdk::egress::EgressPolicy;

pub use super::wake::{WakeConfig, WakeMode};
pub use layr0_mcp::leases::PeerMode;

/// Maximum default delegation TTL (24 hours per R9 / U13).
pub const MAX_EMAIL_DELEGATION_TTL_SECS: u64 = 86_400;

/// Unique approval handle for a parked out-of-policy request.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ApprovalId(pub String);

impl ApprovalId {
    pub fn generate() -> Self {
        Self(format!("apr-{}", uuid::Uuid::new_v4().simple()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ApprovalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Typed result of policy evaluation — makes skipping approval or conflating
/// pending with allowed unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyDecision {
    Allowed,
    PendingApproval { id: ApprovalId, reason: String },
    Denied(String),
}

/// Comment block written above `peer_mode` in a new `policy.toml`.
const POLICY_TOML_HEADER: &str = r#"# Layr0 daemon policy.
#
# peer_mode decides who may exchange messages with this agent:
#   "open"       Any peer DID. allowed_peers must stay empty.
#   "allowlist"  Only the DIDs in allowed_peers. An empty list admits nobody.
#
# `layr0 peer add --pin <did>` switches to an allowlist and applies it at once. After editing
# peers by hand, run `layr0 peer reload`; for other settings, restart `layr0 agent`.
"#;

/// Daemon policy loaded from `<state_dir>/policy.toml`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    /// Whether any peer is admitted or only those in `allowed_peers`. A file that omits it
    /// gets a mode inferred by [`PolicyConfig::from_toml`].
    pub peer_mode: PeerMode,
    /// Peer DIDs admitted when `peer_mode` is `"allowlist"`, enforced on direct UDP and relay
    /// paths (`Connect`, `Send`, and inbound packets). Must be empty when it is `"open"`.
    pub allowed_peers: Vec<String>,
    /// Authorized Unix UIDs permitted to connect to the agent socket (`agent.sock`).
    /// Empty means only the daemon's own effective UID is allowed.
    pub allowed_uids: Vec<u32>,
    /// Authorized Unix GIDs permitted to connect to `agent.sock` (e.g. `layr0-clients`).
    pub allowed_gids: Vec<u32>,
    /// UIDs authorized to connect to `operator.sock`.
    /// Empty means only the daemon's own effective UID is allowed.
    pub operator_uids: Vec<u32>,
    /// Allowed capability command prefixes for `IssueDelegation` (e.g. `["/email/", "/a2a/"]`).
    pub allowed_cmd_prefixes: Vec<String>,
    /// Pre-approved delegation audiences (`aud` DIDs). Audiences outside this list
    /// park for explicit operator approval via `layr0 approve <id>` on `operator.sock`
    /// and fail closed on timeout.
    pub allowed_audiences: Vec<String>,
    /// Maximum delegation TTL in seconds (default 86400 = 24h).
    pub max_ttl_secs: u64,
    /// Optional bound sender mailbox (`addr-spec`). When set, `IssueDelegation`
    /// requires a single `["==", ".from", "<bound_from>"]` predicate in `pol`.
    pub bound_from: Option<String>,
    /// Bound-mailbox allowlist for `IssueEmailDelegation` (**default-deny** when empty!).
    /// Only mailboxes listed here are pre-approved for `/email/send` delegations;
    /// unbound mailboxes are denied immediately in same-UID mode or parked for
    /// operator approval ONLY when dedicated-UID operator isolation is active.
    pub allowed_mailboxes: Vec<String>,
    /// Configured MultiMail v2 service DID used as `aud` for `IssueEmailDelegation`
    /// (fails closed when unconfigured or mismatched!).
    pub multimail_service_did: Option<String>,
    /// Host allowlist for `SignHttpRequest` (`target_uri` host).
    /// **Default-deny:** empty denies all outbound HTTP signing! Add explicit hostnames
    /// (e.g. `["directory.layr0.dev", "relay.layr0.dev"]`) or explicit `"*"` to opt in.
    pub allowed_http_hosts: Vec<String>,
    /// Relay origin URL allowlist for `ConnectRelay` (normalized `scheme://host[:port]`).
    /// When empty, permits ONLY `https://relay.layr0.dev` plus any operator `--relay-url`
    /// passed to `layr0 agent`. When populated, enforces a strict allowlist (plus any
    /// explicit operator `--relay-url`). Never permits arbitrary untrusted URLs.
    pub allowed_relay_urls: Vec<String>,
    /// Endpoints, normally the directory and the relay, that may resolve to a private address
    /// (e.g. `["directory.layr0.dev", "relay.layr0.dev"]`). **Default empty:** every host must
    /// resolve to public addresses. Entries are an exact `host` (port 443) or `host:port`.
    /// This permits no relay: `allowed_relay_urls` still applies. See [`EgressPolicy`].
    pub allow_private_dns_endpoints: Vec<String>,
    /// HTTP `CONNECT` proxy (`http://host:port`) for `allow_private_dns_endpoints`, and for
    /// nothing else. The daemon ignores proxy variables in the environment.
    pub https_proxy: Option<String>,
    /// Seconds a parked out-of-policy request waits for `layr0 approve` before failing closed.
    pub approval_timeout_secs: u64,
    /// Whether `AgentOp::Send` with `sealed: None` may automatically fall back to non-FS
    /// `sealed-pq-v1` offline envelopes when a peer has a pinned ML-KEM-768 key and no
    /// interactive Wire v2 handshake completes. Set `false` for strict forward-secrecy only.
    pub allow_sealed_fallback: bool,
    /// Trusted human-owner root `did:webvh` DIDs for `layr0-delegation-v1` and
    /// `layr0-approval-v1` verification. **Default empty = fail-closed** (all owner
    /// delegation/approval verifications are rejected with `UNTRUSTED_ROOT` until an
    /// operator explicitly configures at least one trusted owner root DID).
    pub trusted_owner_roots: Vec<String>,
    /// Allow caller-supplied inline `did_logs` fallback on `VerifyDelegationV1` /
    /// `VerifyApprovalV1` for offline testing ONLY (**default `false`**).
    /// Even when `true`, live `did:webvh` fetches and operator `<state_dir>/did_logs/`
    /// ALWAYS take precedence over inline logs, and deactivation ALWAYS wins.
    pub allow_inline_did_logs: bool,
    /// Expiring leases by peer DID, honoured in both peer modes. A peer without one never
    /// expires. Last scalar-free tables come at the end because TOML tables must follow plain values.
    #[serde(skip_serializing_if = "PeerLeases::is_empty")]
    pub peer_leases: PeerLeases,
    /// Optional operator-configured native wake dispatcher (`[wake]` table).
    /// **Default-off** (`None` or `enabled = false`). Strictly operator-configured in
    /// `<state_dir>/policy.toml`; never editable over IPC or MCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake: Option<WakeConfig>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            peer_mode: PeerMode::Open,
            allowed_peers: Vec::new(),
            allowed_uids: Vec::new(),
            allowed_gids: Vec::new(),
            operator_uids: Vec::new(),
            allowed_cmd_prefixes: vec!["/email/".to_string(), "/a2a/".to_string()],
            allowed_audiences: Vec::new(),
            max_ttl_secs: MAX_EMAIL_DELEGATION_TTL_SECS,
            bound_from: None,
            allowed_mailboxes: Vec::new(),
            multimail_service_did: None,
            allowed_http_hosts: Vec::new(),
            allowed_relay_urls: Vec::new(),
            allow_private_dns_endpoints: Vec::new(),
            https_proxy: None,
            approval_timeout_secs: 30,
            allow_sealed_fallback: true,
            trusted_owner_roots: Vec::new(),
            allow_inline_did_logs: false,
            peer_leases: PeerLeases::new(),
            wake: None,
        }
    }
}

impl PolicyConfig {
    /// Load `<state_dir>/policy.toml` if present, otherwise return safe defaults.
    pub fn load_or_default(state_dir: &Path) -> Result<Self, String> {
        let path = state_dir.join("policy.toml");
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let (policy, mode_was_set) =
            Self::from_toml(&text).map_err(|e| format!("invalid {}: {e}", path.display()))?;
        #[cfg(unix)]
        if policy.wake.as_ref().is_some_and(|w| w.enabled) {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(&path)
                .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
            if meta.mode() & 0o022 != 0 {
                return Err(format!(
                    "{} has insecure permissions {:04o} while [wake] is enabled; \
                     run `chmod 600 {}` (must not be group- or world-writable)",
                    path.display(),
                    meta.mode() & 0o7777,
                    path.display()
                ));
            }
        }
        if !mode_was_set && policy.peer_mode == PeerMode::Open {
            tracing::warn!(
                path = %path.display(),
                "policy.toml has no peer_mode and allowed_peers is empty, so every peer is \
                 admitted; set peer_mode = \"open\" to keep this, or peer_mode = \"allowlist\" \
                 to admit only allowed_peers"
            );
        }
        Ok(policy)
    }

    /// Parse and validate `policy.toml` text. The flag says whether the file set `peer_mode`.
    ///
    /// Files written before `peer_mode` existed keep their meaning: a non-empty
    /// `allowed_peers` is an allowlist, an empty one is open.
    pub fn from_toml(text: &str) -> Result<(Self, bool), String> {
        #[derive(Deserialize)]
        struct ExplicitMode {
            peer_mode: Option<PeerMode>,
        }

        let mut policy: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        let explicit: ExplicitMode = toml::from_str(text).map_err(|e| e.to_string())?;
        let mode_was_set = explicit.peer_mode.is_some();
        if !mode_was_set && !policy.allowed_peers.is_empty() {
            policy.peer_mode = PeerMode::Allowlist;
        }
        policy.validate_peers()?;
        if let Some(wake) = &policy.wake {
            wake.validate()?;
        }
        Ok((policy, mode_was_set))
    }

    /// Refuse peer settings that would silently have no effect.
    fn validate_peers(&self) -> Result<(), String> {
        check_peer_settings(self.peer_mode, &self.allowed_peers, &self.peer_leases)
    }

    /// The endpoints that may be reached through private DNS or `https_proxy`.
    pub fn egress_policy(&self) -> Result<EgressPolicy, String> {
        EgressPolicy::new(
            &self.allow_private_dns_endpoints,
            self.https_proxy.as_deref(),
        )
    }

    /// Text of a new `policy.toml`, with the comment block that explains the peer settings.
    pub(crate) fn render_new(&self) -> Result<String, String> {
        let body = toml::to_string_pretty(self)
            .map_err(|e| format!("serialize default policy.toml: {e}"))?;
        Ok(format!("{POLICY_TOML_HEADER}{body}"))
    }

    /// Write `policy.toml` to `state_dir` if it does not yet exist.
    pub fn write_default_if_missing(&self, state_dir: &Path) -> Result<(), String> {
        let path = state_dir.join("policy.toml");
        if path.exists() {
            return Ok(());
        }
        self.validate_peers()?;
        let rendered = self.render_new()?;
        crate::custody::atomic_write_bytes(&path, rendered.as_bytes(), 0o600)
            .map_err(|e| e.to_string())
    }

    /// Returns `true` ONLY when dedicated-UID client isolation is active (`allowed_uids` is
    /// non-empty), effective `operator_uids` (explicit or `[daemon_uid]`) is strictly
    /// disjoint from `allowed_uids`, AND (when `allowed_gids` is non-empty on Unix) no
    /// effective operator UID has a primary GID in `allowed_gids` (P0 #1 / Round-2 Nit 2).
    pub fn has_isolated_operator(&self, daemon_uid: u32) -> bool {
        if self.allowed_uids.is_empty() {
            return false;
        }
        let effective_operators: &[u32] = if self.operator_uids.is_empty() {
            std::slice::from_ref(&daemon_uid)
        } else {
            &self.operator_uids
        };
        if !effective_operators
            .iter()
            .all(|op_uid| !self.allowed_uids.contains(op_uid))
        {
            return false;
        }
        #[cfg(unix)]
        if !self.allowed_gids.is_empty() {
            for &op_uid in effective_operators {
                let pw = unsafe { libc::getpwuid(op_uid) };
                if pw.is_null() {
                    return false;
                }
                let primary_gid = unsafe { (*pw).pw_gid };
                if self.allowed_gids.contains(&primary_gid) {
                    return false;
                }
            }
        }
        true
    }

    /// When dedicated-UID client separation is active (`allowed_uids` configured),
    /// validate that `operator_uids` (or `daemon_uid` when `operator_uids` is empty)
    /// is strictly disjoint from `allowed_uids` so agent clients can never hold
    /// operator approval or key-rotation privileges (P0 #1).
    pub fn validate_disjoint_uids(&self, daemon_uid: u32) -> Result<(), String> {
        if self.allowed_uids.is_empty() {
            return Ok(());
        }
        let effective_operators: Vec<u32> = if self.operator_uids.is_empty() {
            vec![daemon_uid]
        } else {
            self.operator_uids.clone()
        };
        for op_uid in &effective_operators {
            if self.allowed_uids.contains(op_uid) {
                return Err(format!(
                    "policy misconfiguration: UID {op_uid} appears in both allowed_uids \
                     (agent clients) and operator_uids; agent and operator UIDs MUST be disjoint"
                ));
            }
        }
        Ok(())
    }

    /// Check whether a socket caller (`uid`, `gid`) is authorized to issue agent ops.
    pub fn authorize_peer(&self, daemon_uid: u32, peer_uid: u32, peer_gid: u32) -> bool {
        if self.allowed_uids.is_empty() && self.allowed_gids.is_empty() {
            return peer_uid == daemon_uid;
        }
        self.allowed_uids.contains(&peer_uid) || self.allowed_gids.contains(&peer_gid)
    }

    /// Check whether a socket caller is authorized on `operator.sock`.
    pub fn authorize_operator(&self, daemon_uid: u32, peer_uid: u32) -> bool {
        if self.operator_uids.is_empty() {
            peer_uid == daemon_uid
        } else {
            self.operator_uids.contains(&peer_uid)
        }
    }

    /// Evaluate an `IssueDelegation` request against `policy.toml`.
    pub fn evaluate_delegation(
        &self,
        aud: &str,
        cmd: &str,
        pol: &[Vec<String>],
        ttl_secs: u64,
    ) -> PolicyDecision {
        // 1. Validate TTL bounds (fail closed).
        if ttl_secs == 0 {
            return PolicyDecision::Denied("delegation ttl_secs must be > 0".into());
        }
        let effective_max_ttl = if cmd.starts_with("/email/") {
            self.max_ttl_secs.min(MAX_EMAIL_DELEGATION_TTL_SECS)
        } else {
            self.max_ttl_secs
        };
        if ttl_secs > effective_max_ttl {
            return PolicyDecision::Denied(format!(
                "delegation ttl_secs ({ttl_secs}) exceeds policy max_ttl_secs ({effective_max_ttl})"
            ));
        }

        // 2. Validate command prefix allowlist.
        if !self
            .allowed_cmd_prefixes
            .iter()
            .any(|prefix| cmd.starts_with(prefix))
        {
            return PolicyDecision::Denied(format!(
                "delegation cmd '{cmd}' is not permitted by allowed_cmd_prefixes"
            ));
        }

        // 3. Validate all policy predicates parse cleanly; reject duplicate `.from`
        // predicates fail-closed (never let the last one silently win); enforce `bound_from`.
        let mut parsed_from: Option<String> = None;
        for stmt in pol {
            match PolicyPredicate::parse(stmt) {
                Ok(PolicyPredicate::FromEquals(addr)) => {
                    if parsed_from.is_some() {
                        return PolicyDecision::Denied(
                            "duplicate .from predicate in delegation policy".into(),
                        );
                    }
                    parsed_from = Some(addr);
                }
                Err(e) => {
                    return PolicyDecision::Denied(format!(
                        "unsupported/invalid pol predicate: {e}"
                    ));
                }
            }
        }
        if let Some(bound) = &self.bound_from {
            let expected = normalize_addr_spec(bound);
            match parsed_from {
                Some(ref actual) if *actual == expected => {}
                Some(ref actual) => {
                    return PolicyDecision::Denied(format!(
                        "delegation pol.from '{actual}' does not match policy bound_from '{expected}'"
                    ));
                }
                None => {
                    return PolicyDecision::Denied(format!(
                        "delegation missing required pol.from predicate matching bound_from '{expected}'"
                    ));
                }
            }
        }

        // 4. Audience allowlist: in-policy -> Allowed; out-of-policy -> PendingApproval!
        if self.allowed_audiences.iter().any(|a| a == aud) {
            PolicyDecision::Allowed
        } else {
            PolicyDecision::PendingApproval {
                id: ApprovalId::generate(),
                reason: format!("audience '{aud}' is outside policy allowed_audiences"),
            }
        }
    }

    /// Evaluate a policy-gated `IssueEmailDelegation` request (`cmd = "/email/send"`,
    /// `pol = [["==", ".from", mailbox]]`, `ttl_secs <= 86_400`).
    ///
    /// Returns `(PolicyDecision, Option<(normalized_mailbox, resolved_service_did)>)`.
    /// Hard policy violations (invalid mailbox, TTL `0` or `> 86_400`, missing/mismatched
    /// MultiMail service DID, disallowed `/email/send` command prefix) ALWAYS return
    /// `PolicyDecision::Denied` and are NEVER parked.
    /// An unbound mailbox (not in `allowed_mailboxes`, default-deny when empty) returns
    /// `PolicyDecision::PendingApproval` — which the daemon denies immediately in same-UID
    /// mode and parks ONLY when `has_isolated_operator()` is true.
    pub fn evaluate_email_delegation(
        &self,
        mailbox: &str,
        ttl_secs: u64,
        requested_service_did: Option<&str>,
    ) -> (PolicyDecision, Option<(String, String)>) {
        // 1. Validate & normalize mailbox addr-spec.
        let normalized_mailbox = normalize_addr_spec(mailbox);
        if !is_valid_email_addr_spec(&normalized_mailbox) {
            return (
                PolicyDecision::Denied(format!(
                    "invalid mailbox address '{mailbox}' for email delegation"
                )),
                None,
            );
        }

        // 2. Enforce strict TTL bounds: 1..=min(max_ttl_secs, 86_400).
        if ttl_secs == 0 {
            return (
                PolicyDecision::Denied("email delegation ttl_secs must be > 0".into()),
                None,
            );
        }
        let effective_max_ttl = self.max_ttl_secs.min(MAX_EMAIL_DELEGATION_TTL_SECS);
        if ttl_secs > effective_max_ttl {
            return (
                PolicyDecision::Denied(format!(
                    "email delegation ttl_secs ({ttl_secs}) exceeds max allowed ({effective_max_ttl}s)"
                )),
                None,
            );
        }

        // 3. Ensure `/email/send` is permitted by `allowed_cmd_prefixes`.
        if !self
            .allowed_cmd_prefixes
            .iter()
            .any(|prefix| "/email/send".starts_with(prefix))
        {
            return (
                PolicyDecision::Denied(
                    "email delegation cmd '/email/send' is not permitted by allowed_cmd_prefixes"
                        .into(),
                ),
                None,
            );
        }

        // 4. Resolve & validate MultiMail service DID (`aud`). Fail closed if unconfigured or mismatched!
        let resolved_aud = match (
            self.multimail_service_did
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            requested_service_did
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            (Some(configured), Some(req)) if configured == req => configured.to_string(),
            (Some(configured), Some(req)) => {
                return (
                    PolicyDecision::Denied(format!(
                        "service_did '{req}' does not match configured multimail_service_did '{configured}'"
                    )),
                    None,
                );
            }
            (Some(configured), None) => configured.to_string(),
            (None, Some(req)) if self.allowed_audiences.iter().any(|a| a == req) => req.to_string(),
            (None, Some(req)) => {
                return (
                    PolicyDecision::Denied(format!(
                        "multimail_service_did is unconfigured and service_did '{req}' is not in allowed_audiences"
                    )),
                    None,
                );
            }
            (None, None) => {
                return (
                    PolicyDecision::Denied(
                        "multimail_service_did is not configured in policy.toml".into(),
                    ),
                    None,
                );
            }
        };

        // 5. Enforce bound-mailbox allowlist (default-deny when `allowed_mailboxes` is empty!).
        let is_bound = self
            .allowed_mailboxes
            .iter()
            .any(|m| normalize_addr_spec(m) == normalized_mailbox);
        if is_bound {
            (
                PolicyDecision::Allowed,
                Some((normalized_mailbox, resolved_aud)),
            )
        } else {
            let reason = if self.allowed_mailboxes.is_empty() {
                format!(
                    "mailbox '{normalized_mailbox}' is not bound (allowed_mailboxes is empty; default-deny)"
                )
            } else {
                format!("mailbox '{normalized_mailbox}' is not in policy allowed_mailboxes")
            };
            (
                PolicyDecision::PendingApproval {
                    id: ApprovalId::generate(),
                    reason,
                },
                Some((normalized_mailbox, resolved_aud)),
            )
        }
    }

    /// Evaluate a `SignHttpRequest` target URI against `allowed_http_hosts` (**default-deny**, P1 #4).
    ///
    /// An empty `allowed_http_hosts` rejects every request (`host_not_allowed`). Operators must
    /// explicitly list allowed hostnames (or `"*"` for explicit wildcard opt-in).
    pub fn evaluate_http_sign(&self, target_uri: &str) -> PolicyDecision {
        let parsed = match reqwest::Url::parse(target_uri) {
            Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => u,
            _ => {
                return PolicyDecision::Denied(format!(
                    "invalid target_uri '{target_uri}' for RFC 9421 signing"
                ));
            }
        };
        let host = parsed.host_str().unwrap_or_default();
        if self.allowed_http_hosts.is_empty() {
            return PolicyDecision::Denied(format!(
                "host_not_allowed: allowed_http_hosts is empty (default-deny); add '{host}' to policy.toml"
            ));
        }
        if self
            .allowed_http_hosts
            .iter()
            .any(|h| h == "*" || h.eq_ignore_ascii_case(host))
        {
            PolicyDecision::Allowed
        } else {
            PolicyDecision::Denied(format!(
                "host_not_allowed: target host '{host}' is not permitted by policy allowed_http_hosts"
            ))
        }
    }

    /// Evaluate a `ConnectRelay` URL against `allowed_relay_urls` and any operator-supplied
    /// `--relay-url` (fail-closed; never permits arbitrary attacker URLs).
    ///
    /// - When `allowed_relay_urls` is empty AND the operator supplied `--relay-url`:
    ///   locks the daemon strictly to that operator `--relay-url` (does NOT permit
    ///   switching to `https://relay.layr0.dev`!).
    /// - When `allowed_relay_urls` is empty AND no operator `--relay-url` was supplied:
    ///   permits ONLY `https://relay.layr0.dev`.
    /// - When `allowed_relay_urls` is populated: enforces the explicit normalized allowlist
    ///   (plus any explicit operator `--relay-url`).
    pub fn evaluate_relay_url(
        &self,
        raw_url: &str,
        operator_relay_url: Option<&str>,
    ) -> PolicyDecision {
        let candidate = match crate::agent::relay_http::normalize_relay_origin(raw_url) {
            Ok(norm) => norm,
            Err(e) => {
                return PolicyDecision::Denied(format!("invalid relay_url '{raw_url}': {e}"));
            }
        };

        let normalized_operator = operator_relay_url
            .and_then(|u| crate::agent::relay_http::normalize_relay_origin(u).ok());

        if self.allowed_relay_urls.is_empty() {
            if let Some(op_norm) = normalized_operator {
                if candidate == op_norm {
                    return PolicyDecision::Allowed;
                }
                return PolicyDecision::Denied(format!(
                    "relay URL '{candidate}' is not permitted (daemon is locked to operator --relay-url '{op_norm}'; add additional URLs to allowed_relay_urls in policy.toml)"
                ));
            }
            if candidate == crate::agent::relay_http::DEFAULT_MANAGED_RELAY_URL {
                return PolicyDecision::Allowed;
            }
            return PolicyDecision::Denied(format!(
                "relay URL '{candidate}' is not permitted (default allows only {}; add to allowed_relay_urls in policy.toml)",
                crate::agent::relay_http::DEFAULT_MANAGED_RELAY_URL
            ));
        }

        if normalized_operator
            .as_deref()
            .is_some_and(|op_norm| op_norm == candidate)
        {
            return PolicyDecision::Allowed;
        }

        let matched = self.allowed_relay_urls.iter().any(|entry| {
            crate::agent::relay_http::normalize_relay_origin(entry)
                .is_ok_and(|norm| norm == candidate)
        });
        if matched {
            PolicyDecision::Allowed
        } else {
            PolicyDecision::Denied(format!(
                "relay URL '{candidate}' is not in policy allowed_relay_urls"
            ))
        }
    }

    /// [`Self::evaluate_peer_at`] the current time.
    pub fn evaluate_peer(&self, peer_did: &str) -> PolicyDecision {
        self.evaluate_peer_at(peer_did, chrono::Utc::now().timestamp())
    }

    /// Evaluate a peer DID against its lease, `peer_mode`, and `allowed_peers`, for UDP and relay
    /// paths alike. A lease that expired with `on_expiry = "deny"` refuses the peer in both modes.
    ///
    /// A non-empty `allowed_peers` is always enforced. [`Self::from_toml`] refuses it next to
    /// `peer_mode = "open"`; a policy built in code that way is treated as an allowlist.
    pub fn evaluate_peer_at(&self, peer_did: &str, now: i64) -> PolicyDecision {
        if let Some(lease) = self.peer_leases.get(peer_did) {
            if lease.on_expiry == OnExpiry::Deny && lease.is_expired(now) {
                return PolicyDecision::Denied(format!(
                    "the lease of peer DID '{peer_did}' expired at {}; renew it with \
                     `layr0 peer renew`",
                    lease.expires_at
                ));
            }
        }
        if self.allowed_peers.is_empty() {
            return match self.peer_mode {
                PeerMode::Open => PolicyDecision::Allowed,
                PeerMode::Allowlist => PolicyDecision::Denied(format!(
                    "peer DID '{peer_did}' is not permitted: peer_mode is \"allowlist\" and \
                     allowed_peers is empty"
                )),
            };
        }
        if self.allowed_peers.iter().any(|p| p == peer_did) {
            PolicyDecision::Allowed
        } else {
            PolicyDecision::Denied(format!(
                "peer DID '{peer_did}' is not permitted by policy allowed_peers"
            ))
        }
    }
}

/// Validate normalized email `addr-spec` syntax (rejects whitespace, controls,
/// angle brackets, slashes, empty local/domain parts, and malformed dots).
pub fn is_valid_email_addr_spec(addr: &str) -> bool {
    if addr.is_empty() || addr.len() > 254 {
        return false;
    }
    if addr.bytes().any(|b| {
        b <= 0x20 || b == 0x7f || matches!(b, b',' | b'<' | b'>' | b'/' | b'\\' | b'?' | b'#')
    }) {
        return false;
    }
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || domain.contains('@')
    {
        return false;
    }
    if domain.is_empty()
        || domain.len() > 253
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Concurrent approval registry tracking parked out-of-policy requests.
#[derive(Default)]
pub struct ApprovalRegistry {
    pending: Mutex<HashMap<ApprovalId, PendingEntry>>,
}

struct PendingEntry {
    summary: String,
    tx: oneshot::Sender<bool>,
}

impl ApprovalRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a parked request and return a oneshot receiver that resolves
    /// when an operator runs `layr0 approve <id>` on `operator.sock`.
    pub fn register(&self, id: ApprovalId, summary: String) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(id, PendingEntry { summary, tx });
        rx
    }

    /// Resolve a pending request (`allow = true` or `false`). Returns `Err` if unknown/expired.
    pub fn resolve(&self, id: &ApprovalId, allow: bool) -> Result<(), String> {
        let entry = self
            .pending
            .lock()
            .remove(id)
            .ok_or_else(|| format!("no pending approval found for id '{id}'"))?;
        let _ = entry.tx.send(allow);
        Ok(())
    }

    /// Remove an expired approval entry on timeout (fail-closed cleanup).
    pub fn cancel(&self, id: &ApprovalId) {
        self.pending.lock().remove(id);
    }

    /// List currently pending approval IDs and summaries (served ONLY on `operator.sock`!).
    pub fn list_pending(&self) -> Vec<String> {
        self.pending
            .lock()
            .iter()
            .map(|(id, e)| format!("{id}: {}", e.summary))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_relay_policy_permits_managed_and_operator_only() {
        let pol = PolicyConfig::default();
        assert_eq!(
            pol.evaluate_relay_url("https://relay.layr0.dev", None),
            PolicyDecision::Allowed
        );
        assert_eq!(
            pol.evaluate_relay_url("HTTPS://RELAY.LAYR0.DEV:443/", None),
            PolicyDecision::Allowed
        );
        assert!(matches!(
            pol.evaluate_relay_url("https://evil.example", None),
            PolicyDecision::Denied(_)
        ));
        assert_eq!(
            pol.evaluate_relay_url("http://127.0.0.1:8787/", Some("http://127.0.0.1:8787")),
            PolicyDecision::Allowed
        );
        // P2-1: When operator configured --relay-url with empty allowed_relay_urls,
        // switching to https://relay.layr0.dev MUST fail closed!
        assert!(matches!(
            pol.evaluate_relay_url(
                "https://relay.layr0.dev",
                Some("https://private.relay.example")
            ),
            PolicyDecision::Denied(_)
        ));
    }

    #[test]
    fn populated_allowed_relay_urls_enforces_strict_allowlist() {
        let pol = PolicyConfig {
            allowed_relay_urls: vec!["https://relay.corp.example:8443/".to_string()],
            ..PolicyConfig::default()
        };
        assert_eq!(
            pol.evaluate_relay_url("HTTPS://RELAY.CORP.EXAMPLE:8443", None),
            PolicyDecision::Allowed
        );
        // Managed default is NOT allowed when explicit allowlist is populated.
        assert!(matches!(
            pol.evaluate_relay_url("https://relay.layr0.dev", None),
            PolicyDecision::Denied(_)
        ));
        assert!(matches!(
            pol.evaluate_relay_url("https://evil.example", None),
            PolicyDecision::Denied(_)
        ));
    }

    #[test]
    fn allowed_peers_policy_enforces_strict_list_when_populated() {
        let open = PolicyConfig::default();
        assert_eq!(
            open.evaluate_peer("did:webvh:abc:example.com:agents:bob"),
            PolicyDecision::Allowed
        );

        let strict = PolicyConfig {
            allowed_peers: vec!["did:webvh:abc:example.com:agents:bob".to_string()],
            ..PolicyConfig::default()
        };
        assert_eq!(
            strict.evaluate_peer("did:webvh:abc:example.com:agents:bob"),
            PolicyDecision::Allowed
        );
        assert!(matches!(
            strict.evaluate_peer("did:webvh:xyz:example.com:agents:mallory"),
            PolicyDecision::Denied(_)
        ));
    }

    const BOB: &str = "did:webvh:abc:example.com:agents:bob";
    const MALLORY: &str = "did:webvh:xyz:example.com:agents:mallory";

    fn admits(policy: &PolicyConfig, did: &str) -> bool {
        policy.evaluate_peer(did) == PolicyDecision::Allowed
    }

    #[test]
    fn explicit_allowlist_with_no_peers_denies_everyone() {
        for text in [
            "peer_mode = \"allowlist\"\nallowed_peers = []\n",
            "peer_mode = \"allowlist\"\n",
        ] {
            let (policy, mode_was_set) = PolicyConfig::from_toml(text).unwrap();
            assert!(mode_was_set);
            assert_eq!(policy.peer_mode, PeerMode::Allowlist);
            assert!(!admits(&policy, BOB), "{text}");
        }
    }

    #[test]
    fn explicit_modes_admit_who_they_say() {
        let (open, _) = PolicyConfig::from_toml("peer_mode = \"open\"\n").unwrap();
        assert!(admits(&open, BOB) && admits(&open, MALLORY));

        let text = format!("peer_mode = \"allowlist\"\nallowed_peers = [\"{BOB}\"]\n");
        let (strict, _) = PolicyConfig::from_toml(&text).unwrap();
        assert!(admits(&strict, BOB) && !admits(&strict, MALLORY));
    }

    #[test]
    fn open_mode_with_peers_is_a_configuration_error() {
        let text = format!("peer_mode = \"open\"\nallowed_peers = [\"{BOB}\"]\n");
        let err = PolicyConfig::from_toml(&text).unwrap_err();
        assert!(err.contains("allowed_peers is not empty"), "{err}");

        // The same contradiction built in code still enforces the list and is never written.
        let policy = PolicyConfig {
            peer_mode: PeerMode::Open,
            allowed_peers: vec![BOB.to_string()],
            ..PolicyConfig::default()
        };
        assert!(admits(&policy, BOB) && !admits(&policy, MALLORY));
        let dir = tempfile::TempDir::new().unwrap();
        assert!(policy.write_default_if_missing(dir.path()).is_err());
        assert!(!dir.path().join("policy.toml").exists());
    }

    #[test]
    fn unknown_peer_mode_is_a_parse_error() {
        for value in ["\"closed\"", "\"Allowlist\"", "\"\"", "true", "[\"open\"]"] {
            let text = format!("peer_mode = {value}\n");
            assert!(PolicyConfig::from_toml(&text).is_err(), "{value}");
        }
        let err = PolicyConfig::from_toml("peer_mode = \"closed\"\n").unwrap_err();
        assert!(err.contains("open") && err.contains("allowlist"), "{err}");
    }

    #[test]
    fn omitted_peer_mode_keeps_its_old_meaning() {
        for text in ["", "allowed_peers = []\n", "max_ttl_secs = 60\n"] {
            let (policy, mode_was_set) = PolicyConfig::from_toml(text).unwrap();
            assert!(!mode_was_set);
            assert_eq!(policy.peer_mode, PeerMode::Open);
            assert!(admits(&policy, BOB), "{text}");
        }
        let text = format!("allowed_peers = [\"{BOB}\"]\n");
        let (policy, mode_was_set) = PolicyConfig::from_toml(&text).unwrap();
        assert!(!mode_was_set);
        assert_eq!(policy.peer_mode, PeerMode::Allowlist);
        assert!(admits(&policy, BOB) && !admits(&policy, MALLORY));
    }

    #[test]
    fn written_policy_states_its_mode_and_loads_back() {
        for (peer_mode, allowed_peers) in [
            (PeerMode::Open, vec![]),
            (PeerMode::Allowlist, vec![]),
            (PeerMode::Allowlist, vec![BOB.to_string()]),
        ] {
            let dir = tempfile::TempDir::new().unwrap();
            let policy = PolicyConfig {
                peer_mode,
                allowed_peers: allowed_peers.clone(),
                ..PolicyConfig::default()
            };
            policy.write_default_if_missing(dir.path()).unwrap();
            let text = fs::read_to_string(dir.path().join("policy.toml")).unwrap();
            assert!(
                text.contains(&format!("\npeer_mode = \"{peer_mode}\"\n")),
                "{text}"
            );
            let (loaded, mode_was_set) = PolicyConfig::from_toml(&text).unwrap();
            assert!(mode_was_set);
            assert_eq!(loaded.peer_mode, peer_mode);
            assert_eq!(loaded.allowed_peers, allowed_peers);
        }
    }

    #[test]
    fn egress_settings_are_off_by_default_and_never_permit_a_relay() {
        let default = PolicyConfig::default();
        assert_eq!(default.egress_policy(), Ok(EgressPolicy::default()));

        let text = "allow_private_dns_endpoints = [\"relay.example.com\"]\n\
                    https_proxy = \"http://proxy.corp.internal:3128\"\n";
        let (policy, _) = PolicyConfig::from_toml(text).unwrap();
        assert_ne!(policy.egress_policy().unwrap(), EgressPolicy::default());
        assert!(matches!(
            policy.evaluate_relay_url("https://relay.example.com", None),
            PolicyDecision::Denied(_)
        ));
    }
}
