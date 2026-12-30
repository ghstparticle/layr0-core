//! `layr0 mcp` subcommand (U14 / R19 / R20 / KTD10).
//!
//! - Serves MCP over **stdio by default** (`--http` opts into HTTP).
//! - Connects to `layr0 agent` via `LAYR0_AGENT_SOCKET` (or `--socket`) so MCP
//!   NEVER reads private keys or env key variables when the custody daemon is in use.
//! - Fail-closed default custody seam (P2 #12): when neither `LAYR0_AGENT_SOCKET`,
//!   `--socket`, nor explicit ephemeral key env vars (`LAYR0_SIGNING_KEY` /
//!   `PROOFNET_SIGNING_KEY`) are set, checks `<state_dir>/identity.cbor` — if a v2
//!   custody identity exists, connects to `<state_dir>/agent.sock` or fails closed
//!   telling the user to start `layr0 agent` instead of falling back to legacy `identity.key`!
//! - Wraps all peer-originated tool outputs in `{ "provenance": "untrusted_peer_data", "data": ... }`.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use layr0_mcp::push::{DaemonInboxStatus, InboundNotice};
use layr0_mcp::tools::{
    DaemonBridge, DaemonEmailStatus, DaemonSendAuthorizedRequest, DaemonSignedHttpHeaders,
    DaemonVerifyApprovalV1Request, DaemonVerifyDelegationV1Request, FetchedWebvhLog, InboxMessage,
};
use layr0_mcp::{run_mcp_server, McpServerOptions};

use crate::agent::ops::{AgentOp, AgentResponse, WebvhLogBundle};
use crate::agent::socket::AgentClient;
use crate::custody::CustodyIdentity;

/// [`DaemonBridge`] implementation talking to `layr0 agent` over its Unix socket.
pub struct SocketDaemonBridge {
    client: AgentClient,
}

impl SocketDaemonBridge {
    pub fn new(client: AgentClient) -> Self {
        Self { client }
    }
}

impl DaemonBridge for SocketDaemonBridge {
    fn connect_relay(
        &self,
        relay_url: String,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move {
            let op = AgentOp::ConnectRelay { relay_url };
            match self.client.call(&op).await? {
                AgentResponse::RelayConnected { relay_url, status } => Ok(json!({
                    "status": status,
                    "relay_url": relay_url,
                })),
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!(
                    "unexpected daemon response to ConnectRelay: {other:?}"
                )),
            }
        })
    }

    fn connect_peer(
        &self,
        peer_did: String,
        peer_x25519_pub_b64: String,
        peer_wire_versions: Vec<u16>,
        peer_addr: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        self.connect_peer_with_pq_keys(
            peer_did,
            peer_x25519_pub_b64,
            None,
            None,
            peer_wire_versions,
            peer_addr,
        )
    }

    fn connect_peer_with_pq_keys(
        &self,
        peer_did: String,
        peer_x25519_pub_b64: String,
        peer_mlkem768_pub_b64: Option<String>,
        peer_mldsa65_pub_b64: Option<String>,
        peer_wire_versions: Vec<u16>,
        peer_addr: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        self.connect_peer_with_pq_keys_and_webvh(
            peer_did,
            peer_x25519_pub_b64,
            peer_mlkem768_pub_b64,
            peer_mldsa65_pub_b64,
            peer_wire_versions,
            peer_addr,
            None,
        )
    }

    fn connect_peer_with_pq_keys_and_webvh(
        &self,
        peer_did: String,
        peer_x25519_pub_b64: String,
        peer_mlkem768_pub_b64: Option<String>,
        peer_mldsa65_pub_b64: Option<String>,
        peer_wire_versions: Vec<u16>,
        peer_addr: Option<String>,
        peer_webvh_log: Option<FetchedWebvhLog>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move {
            let op = AgentOp::Connect {
                peer_did,
                peer_x25519_pub_b64,
                peer_wire_versions,
                peer_addr,
                peer_mlkem768_pub_b64,
                peer_mldsa65_pub_b64,
                peer_webvh_log: peer_webvh_log.map(|l| WebvhLogBundle {
                    did_jsonl: l.did_jsonl,
                    witness_json: l.witness_json,
                }),
            };
            match self.client.call(&op).await? {
                AgentResponse::Connected {
                    peer_did,
                    peer_id,
                    wire_version,
                    session_ready,
                } => Ok(json!({
                    "status": "added",
                    "peer_did": peer_did,
                    "peer_id": peer_id,
                    "wire_version": wire_version,
                    "session_status": if session_ready { "active" } else { "pending" },
                })),
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!("unexpected daemon response to Connect: {other:?}")),
            }
        })
    }

    fn observe_webvh_log(
        &self,
        peer_did: String,
        peer_webvh_log: FetchedWebvhLog,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async move {
            let op = AgentOp::ObserveWebvhLog {
                peer_did,
                peer_webvh_log: WebvhLogBundle {
                    did_jsonl: peer_webvh_log.did_jsonl,
                    witness_json: peer_webvh_log.witness_json,
                },
            };
            match self.client.call(&op).await? {
                AgentResponse::WebvhLogObserved { .. } => Ok(()),
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!(
                    "unexpected daemon response to ObserveWebvhLog: {other:?}"
                )),
            }
        })
    }

    fn send_message(
        &self,
        peer_did: String,
        payload: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        self.send_message_with_mode(peer_did, payload, None)
    }

    fn send_sealed_message(
        &self,
        peer_did: String,
        payload: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        self.send_message_with_mode(peer_did, payload, Some(true))
    }

    fn send_message_with_mode(
        &self,
        peer_did: String,
        payload: Vec<u8>,
        sealed: Option<bool>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move {
            let op = AgentOp::Send {
                peer_did: peer_did.clone(),
                payload,
                sealed,
            };
            match self.client.call(&op).await? {
                AgentResponse::Sent {
                    peer_did,
                    bytes_sent,
                    packets_sent,
                    wire_version,
                    sealed,
                } => Ok(json!({
                    "status": "sent",
                    "to": peer_did,
                    "message_length": bytes_sent,
                    "packets_sent": packets_sent,
                    "wire_version": wire_version,
                    "encrypted": true,
                    "sealed": sealed,
                })),
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!("unexpected daemon response to Send: {other:?}")),
            }
        })
    }

    fn send_authorized_message(
        &self,
        req: DaemonSendAuthorizedRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move {
            let op = AgentOp::SendAuthorized {
                peer_did: req.peer_did,
                payload: req.payload,
                sealed: req.sealed,
                owner_delegation_json: req.owner_delegation_json,
                owner_approval_json: req.owner_approval_json,
                attach_owner_delegation: req.attach_owner_delegation,
                action_kind: req.action_kind,
                action_payload_json: req.action_payload_json,
                action_resource: req.action_resource,
                action_amount_minor: req.action_amount_minor,
                action_currency: req.action_currency,
            };
            match self.client.call(&op).await? {
                AgentResponse::Sent {
                    peer_did,
                    bytes_sent,
                    packets_sent,
                    wire_version,
                    sealed,
                } => Ok(json!({
                    "status": "sent",
                    "to": peer_did,
                    "message_length": bytes_sent,
                    "packets_sent": packets_sent,
                    "wire_version": wire_version,
                    "encrypted": true,
                    "sealed": sealed,
                    "owner_authorized": true,
                })),
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!(
                    "unexpected daemon response to SendAuthorized: {other:?}"
                )),
            }
        })
    }

    fn get_owner_delegation(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>, String>> + Send + '_>> {
        Box::pin(async move {
            match self.client.call(&AgentOp::GetOwnerDelegation).await? {
                AgentResponse::OwnerDelegation { bundle_json, .. } => Ok(bundle_json),
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!(
                    "unexpected daemon response to GetOwnerDelegation: {other:?}"
                )),
            }
        })
    }

    fn verify_delegation_v1(
        &self,
        req: DaemonVerifyDelegationV1Request,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move {
            let op = AgentOp::VerifyDelegationV1 {
                leaf_json: req.leaf_json,
                parents_json: req.parents_json,
                did_logs: req.did_logs,
                expected_subject: req.expected_subject,
                expected_owner_did: req.expected_owner_did,
                clock_skew_secs: req.clock_skew_secs,
            };
            match self.client.call(&op).await? {
                AgentResponse::DelegationVerified { result_json } => {
                    serde_json::from_str::<Value>(&result_json)
                        .map_err(|e| format!("invalid daemon DelegationVerified JSON: {e}"))
                }
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!(
                    "unexpected daemon response to VerifyDelegationV1: {other:?}"
                )),
            }
        })
    }

    fn verify_approval_v1(
        &self,
        req: DaemonVerifyApprovalV1Request,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move {
            let op = AgentOp::VerifyApprovalV1 {
                approval_json: req.approval_json,
                leaf_json: req.leaf_json,
                parents_json: req.parents_json,
                did_logs: req.did_logs,
                action_kind: req.action_kind,
                action_digest: req.action_digest,
                action_payload_json: req.action_payload_json,
                expected_agent_did: req.expected_agent_did,
                expected_owner_did: req.expected_owner_did,
                action_resource: req.action_resource,
                action_amount_minor: req.action_amount_minor,
                action_currency: req.action_currency,
                clock_skew_secs: req.clock_skew_secs,
            };
            match self.client.call(&op).await? {
                AgentResponse::ApprovalVerified { result_json } => {
                    serde_json::from_str::<Value>(&result_json)
                        .map_err(|e| format!("invalid daemon ApprovalVerified JSON: {e}"))
                }
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!(
                    "unexpected daemon response to VerifyApprovalV1: {other:?}"
                )),
            }
        })
    }

    fn recv_messages(
        &self,
        max_messages: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<InboxMessage>, String>> + Send + '_>> {
        Box::pin(async move {
            let op = AgentOp::Recv {
                max_messages: Some(max_messages),
            };
            match self.client.call(&op).await? {
                AgentResponse::Received { messages } => Ok(messages
                    .into_iter()
                    .map(|m| InboxMessage {
                        from: m.from_did,
                        payload: String::from_utf8_lossy(&m.payload).into_owned(),
                        received_at: m.received_at,
                        owner_auth: m
                            .owner_auth_json
                            .as_deref()
                            .and_then(|s| serde_json::from_str::<Value>(s).ok()),
                    })
                    .collect()),
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!("unexpected daemon response to Recv: {other:?}")),
            }
        })
    }

    fn wait_inbox(
        &self,
        after_seq: u64,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<DaemonInboxStatus, String>> + Send + '_>> {
        self.wait_inbox_with_boot_id(after_seq, None, timeout)
    }

    fn wait_inbox_with_boot_id(
        &self,
        after_seq: u64,
        after_boot_id: Option<String>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<DaemonInboxStatus, String>> + Send + '_>> {
        Box::pin(async move {
            let op = AgentOp::WaitInbox {
                from_did: None,
                after_seq: Some(after_seq),
                after_boot_id,
                timeout_ms: timeout.as_millis() as u64,
            };
            match self.client.call(&op).await? {
                AgentResponse::Inbox {
                    seq,
                    daemon_boot_id,
                    pending,
                } => Ok(DaemonInboxStatus {
                    seq,
                    daemon_boot_id,
                    pending: pending
                        .into_iter()
                        .map(|p| {
                            let notice = InboundNotice {
                                from: p.from_did,
                                pending: p.count,
                            };
                            (notice, p.last_seq)
                        })
                        .collect(),
                }),
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!(
                    "unexpected daemon response to WaitInbox: {other:?}"
                )),
            }
        })
    }

    fn sign_http_request(
        &self,
        method: String,
        target_uri: String,
        body: Vec<u8>,
        ttl_secs: Option<u64>,
    ) -> Pin<Box<dyn Future<Output = Result<DaemonSignedHttpHeaders, String>> + Send + '_>> {
        Box::pin(async move {
            let op = AgentOp::SignHttpRequest {
                method,
                target_uri,
                body,
                ttl_secs,
                signature_agent_url: None,
            };
            match self.client.call(&op).await? {
                AgentResponse::SignedHttpRequest {
                    did,
                    session_id,
                    content_digest,
                    date,
                    signature_input,
                    signature,
                    signature_agent,
                } => Ok(DaemonSignedHttpHeaders {
                    did,
                    session_id,
                    content_digest,
                    date,
                    signature_input,
                    signature,
                    signature_agent,
                }),
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!(
                    "unexpected daemon response to SignHttpRequest: {other:?}"
                )),
            }
        })
    }

    fn sign_directory_search(
        &self,
        target_uri: String,
    ) -> Pin<Box<dyn Future<Output = Result<DaemonSignedHttpHeaders, String>> + Send + '_>> {
        Box::pin(async move {
            let op = AgentOp::SignDirectorySearch { target_uri };
            match self.client.call(&op).await? {
                AgentResponse::SignedHttpRequest {
                    did,
                    session_id,
                    content_digest,
                    date,
                    signature_input,
                    signature,
                    signature_agent,
                } => Ok(DaemonSignedHttpHeaders {
                    did,
                    session_id,
                    content_digest,
                    date,
                    signature_input,
                    signature,
                    signature_agent,
                }),
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!(
                    "unexpected daemon response to SignDirectorySearch: {other:?}"
                )),
            }
        })
    }

    fn issue_email_delegation(
        &self,
        mailbox: String,
        ttl_secs: u64,
        service_did: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + '_>> {
        Box::pin(async move {
            let op = AgentOp::IssueEmailDelegation {
                mailbox,
                ttl_secs,
                service_did,
            };
            match self.client.call(&op).await? {
                AgentResponse::DelegationIssued {
                    cose_bytes,
                    dual_signed: false,
                } => Ok(cose_bytes),
                AgentResponse::DelegationIssued {
                    dual_signed: true, ..
                } => Err(
                    "custody daemon returned dual-signed COSE_Sign instead of pure ML-DSA-65 COSE_Sign1"
                        .to_string(),
                ),
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!(
                    "unexpected daemon response to IssueEmailDelegation: {other:?}"
                )),
            }
        })
    }

    fn email_status(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<DaemonEmailStatus, String>> + Send + '_>> {
        Box::pin(async move {
            match self.client.call(&AgentOp::Status).await? {
                AgentResponse::Status {
                    did,
                    session_id,
                    allowed_mailboxes,
                    multimail_service_did,
                    ..
                } => Ok(DaemonEmailStatus {
                    did,
                    session_id,
                    allowed_mailboxes,
                    multimail_service_did,
                }),
                AgentResponse::Error { code, message } => Err(format!("{code}: {message}")),
                other => Err(format!("unexpected daemon response to Status: {other:?}")),
            }
        })
    }
}

pub struct McpSubcommandArgs {
    pub http: bool,
    pub port: u16,
    pub relay: Option<String>,
    pub name: Option<String>,
    pub mcp_protocol: Option<String>,
    pub socket: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
}

pub async fn run_mcp(args: McpSubcommandArgs) -> Result<(), Box<dyn std::error::Error>> {
    // 0. Fail closed on unexpanded template placeholders (e.g. `${user_config.state_dir}`)
    //    before any custody or fallback check runs.
    if let Some(ref dir) = args.state_dir {
        CustodyIdentity::reject_unexpanded_template_path("--state-dir", dir)?;
    }
    if let Some(ref sock) = args.socket {
        CustodyIdentity::reject_unexpanded_template_path("--socket", sock)?;
    }
    for var in ["LAYR0_STATE_DIR", "LAYR0_CONFIG_DIR", "LAYR0_AGENT_SOCKET"] {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() {
                CustodyIdentity::reject_unexpanded_template_path(var, std::path::Path::new(&val))?;
            }
        }
    }

    // 1. Check explicit --socket, then --state-dir/agent.sock, then LAYR0_AGENT_SOCKET
    //    (R20 production identity seam).
    let explicit_state_dir = args.state_dir.clone();
    let explicit_socket = args.socket.clone();
    let mut configured_socket = args
        .socket
        .or_else(|| args.state_dir.as_ref().map(|d| d.join("agent.sock")))
        .or_else(|| {
            std::env::var_os("LAYR0_AGENT_SOCKET")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });

    // 2. Fail-closed custody check (P2 #12): when no socket and no explicit ephemeral key
    //    env var are set, if a v2 custody identity exists at `<state_dir>/identity.cbor`,
    //    require `layr0 agent` at `<state_dir>/agent.sock` instead of silently falling back
    //    to legacy in-process `identity.key`!
    if configured_socket.is_none()
        && std::env::var_os("LAYR0_SIGNING_KEY").is_none()
        && std::env::var_os("PROOFNET_SIGNING_KEY").is_none()
    {
        if let Ok(state_dir) = CustodyIdentity::default_state_dir() {
            if state_dir.join("identity.cbor").exists() {
                let default_sock = state_dir.join("agent.sock");
                if default_sock.exists() {
                    configured_socket = Some(default_sock);
                } else {
                    return Err(format!(
                        "custody identity exists at {}, but layr0 agent is not running \
                         (expected socket at {}); start `layr0 agent` or set LAYR0_AGENT_SOCKET \
                         rather than falling back to legacy in-process identity.key",
                        state_dir.join("identity.cbor").display(),
                        default_sock.display()
                    )
                    .into());
                }
            }
        }
    }

    let env_state_dir = std::env::var("LAYR0_STATE_DIR").ok();
    let env_config_dir = std::env::var("LAYR0_CONFIG_DIR").ok();
    let resolved_dirs = resolve_mcp_state_dirs_with_env(
        explicit_state_dir.as_deref(),
        explicit_socket.as_deref(),
        configured_socket.as_deref(),
        env_state_dir.as_deref(),
        env_config_dir.as_deref(),
        layr0_mcp::tools::config_dir,
    )?;

    let (daemon_bridge, daemon_did) = if let Some(sock_path) = configured_socket {
        let client = AgentClient::new(&sock_path);
        match client.call(&AgentOp::Status).await {
            Ok(AgentResponse::Status { did, .. }) => {
                let bridge: Arc<dyn DaemonBridge> = Arc::new(SocketDaemonBridge::new(client));
                (Some(bridge), Some(did))
            }
            Ok(AgentResponse::Error { code, message }) => {
                return Err(format!(
                    "layr0 agent at {} returned error ({code}): {message}",
                    sock_path.display()
                )
                .into());
            }
            Ok(other) => {
                return Err(
                    format!("unexpected Status response from layr0 agent: {other:?}").into(),
                );
            }
            Err(e) => {
                return Err(format!(
                    "layr0 agent socket ({}) is unreachable: {e}",
                    sock_path.display()
                )
                .into());
            }
        }
    } else {
        (None, None)
    };

    run_mcp_server(McpServerOptions {
        stdio: !args.http,
        port: args.port,
        relay: args.relay,
        name: args.name,
        mcp_protocol: args.mcp_protocol,
        wrap_untrusted_peer_data: true,
        daemon_bridge,
        daemon_did,
        inbound_notifications: true,
        binary_label: "layr0 mcp",
        state_dir: resolved_dirs.state_dir,
        extra_read_only_blocklist_dirs: resolved_dirs.extra_read_only_blocklist_dirs,
    })
    .await
}

#[derive(Debug, PartialEq, Eq)]
struct ResolvedMcpStateDirs {
    state_dir: Option<PathBuf>,
    extra_read_only_blocklist_dirs: Vec<PathBuf>,
}

/// Resolve MCP state directory and read-only inherited blocklist directories.
///
/// - Explicit `--state-dir` is 100% isolated (never inherits default `config_dir()/blocklist.json`).
/// - When `LAYR0_STATE_DIR` / `LAYR0_CONFIG_DIR` is set, MCP uses `config_dir()` directly.
/// - When `state_dir` is inferred solely from `--socket` / `LAYR0_AGENT_SOCKET` (parent
///   directory contains `aliases.toml` or `identity.cbor`), inherit default `config_dir()`
///   as a read-only blocklist directory so pre-upgrade permanent blocks remain enforced
///   without mutating the default directory.
fn resolve_mcp_state_dirs_with_env(
    explicit_state_dir: Option<&std::path::Path>,
    explicit_socket: Option<&std::path::Path>,
    configured_socket: Option<&std::path::Path>,
    env_state_dir: Option<&str>,
    env_config_dir: Option<&str>,
    default_config_dir: impl FnOnce() -> Result<PathBuf, String>,
) -> Result<ResolvedMcpStateDirs, String> {
    if let Some(dir) = explicit_state_dir {
        return Ok(ResolvedMcpStateDirs {
            state_dir: Some(dir.to_path_buf()),
            extra_read_only_blocklist_dirs: Vec::new(),
        });
    }
    let has_env_dir = env_state_dir.is_some_and(|v| !v.trim().is_empty())
        || env_config_dir.is_some_and(|v| !v.trim().is_empty());
    if has_env_dir {
        return Ok(ResolvedMcpStateDirs {
            state_dir: None,
            extra_read_only_blocklist_dirs: Vec::new(),
        });
    }
    let inferred = explicit_socket
        .or(configured_socket)
        .and_then(|sock| sock.parent())
        .filter(|parent| {
            parent.join(layr0_mcp::aliases::ALIASES_FILE_NAME).exists()
                || parent.join("identity.cbor").exists()
        })
        .map(PathBuf::from);
    let extra_read_only_blocklist_dirs = if let Some(inferred_dir) = &inferred {
        let default_dir = default_config_dir()?;
        if inferred_dir != &default_dir {
            vec![default_dir]
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    Ok(ResolvedMcpStateDirs {
        state_dir: inferred,
        extra_read_only_blocklist_dirs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_state_dir_does_not_inherit_default_blocklist() {
        let dir = tempfile::TempDir::new().unwrap();
        let default_dir = dir.path().join("default");
        let bot_dir = dir.path().join("bot");
        std::fs::create_dir_all(&bot_dir).unwrap();
        std::fs::write(bot_dir.join("identity.cbor"), b"stub").unwrap();
        let sock = bot_dir.join("agent.sock");

        let resolved =
            resolve_mcp_state_dirs_with_env(Some(&bot_dir), None, Some(&sock), None, None, || {
                Ok(default_dir.clone())
            })
            .unwrap();
        assert_eq!(resolved.state_dir, Some(bot_dir));
        assert!(resolved.extra_read_only_blocklist_dirs.is_empty());
    }

    #[test]
    fn socket_inferred_state_dir_inherits_default_blocklist_read_only() {
        let dir = tempfile::TempDir::new().unwrap();
        let default_dir = dir.path().join("default");
        let bot_dir = dir.path().join("bot");
        std::fs::create_dir_all(&bot_dir).unwrap();
        std::fs::write(bot_dir.join("identity.cbor"), b"stub").unwrap();
        let sock = bot_dir.join("agent.sock");

        let resolved =
            resolve_mcp_state_dirs_with_env(None, Some(&sock), Some(&sock), None, None, || {
                Ok(default_dir.clone())
            })
            .unwrap();
        assert_eq!(resolved.state_dir, Some(bot_dir));
        assert_eq!(resolved.extra_read_only_blocklist_dirs, vec![default_dir]);
    }

    #[test]
    fn env_state_dir_prevents_socket_inference() {
        let dir = tempfile::TempDir::new().unwrap();
        let default_dir = dir.path().join("default");
        let bot_dir = dir.path().join("bot");
        std::fs::create_dir_all(&bot_dir).unwrap();
        std::fs::write(bot_dir.join("identity.cbor"), b"stub").unwrap();
        let sock = bot_dir.join("agent.sock");

        let resolved = resolve_mcp_state_dirs_with_env(
            None,
            Some(&sock),
            Some(&sock),
            Some("/custom/state"),
            None,
            || Ok(default_dir.clone()),
        )
        .unwrap();
        assert_eq!(resolved.state_dir, None);
        assert!(resolved.extra_read_only_blocklist_dirs.is_empty());
    }
}
