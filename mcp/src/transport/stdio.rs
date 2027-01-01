//! Stdio MCP transport adapter.
//!
//! Newline-delimited JSON-RPC over stdin/stdout: one message per line in,
//! at most one response line out, plus optional inbound-message notifications
//! ([`crate::push`]). This file owns only line framing and
//! stdout purity — protocol JSON is the only thing ever written to stdout;
//! all logging goes to stderr (the tracing subscriber is stderr-bound in
//! `main.rs`). Protocol decisions live in [`crate::protocol`], shared with
//! the HTTP adapter (plan U11, GHST-1152).

use std::future::Future;
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::protocol::{
    self,
    telemetry::{self, RejectionClass},
};
use crate::push::StdioPush;
use crate::tools::AppState;

/// Run MCP JSON-RPC over newline-delimited stdio until stdin closes.
///
/// Each line is handled independently — there is no connection-scoped
/// protocol state, so interleaved requests from different logical clients
/// on one pipe behave exactly like separate HTTP connections. An empty
/// (whitespace-only) line is the one documented skip; every other malformed
/// line is answered with the frozen error shape and never reaches dispatch.
///
/// With `push`, notifications about arriving peer messages are written between responses. This
/// loop is the only writer, and it writes whole lines, so the two never mix.
pub(crate) async fn run(
    app_state: Arc<AppState>,
    push: Option<StdioPush>,
) -> Result<(), Box<dyn std::error::Error>> {
    serve(app_state, push, tokio::io::stdin(), tokio::io::stdout()).await?;

    // stdin closed: shutdown. The bounded telemetry summary goes to stderr —
    // stdout carries protocol JSON only (T2).
    telemetry::log_summary();

    Ok(())
}

async fn serve(
    app_state: Arc<AppState>,
    mut push: Option<StdioPush>,
    input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut lines = BufReader::new(input).lines();
    while let Some(line) =
        with_push(lines.next_line(), &mut push, &app_state, &mut output).await??
    {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Only the notification state needs to look at the request here.
        let request: Value = match &push {
            Some(_) => serde_json::from_str(trimmed).unwrap_or_default(),
            None => Value::Null,
        };
        let response = match &mut push {
            Some(push) if is_legacy_set_level(&request, app_state.protocol_mode) => {
                Some(push.set_level(&request))
            }
            _ => {
                let handling = handle_line(&app_state, trimmed);
                let mut response = with_push(handling, &mut push, &app_state, &mut output).await?;
                if let Some(push) = &mut push {
                    let method = request["method"].as_str().unwrap_or_default();
                    push.observe(method, response.as_mut());
                }
                response
            }
        };
        if let Some(response) = response {
            write_line(&mut output, &response).await?;
        }
    }
    Ok(())
}

/// Drive `work` to completion, writing notifications that come due meanwhile.
async fn with_push<T>(
    work: impl Future<Output = T>,
    push: &mut Option<StdioPush>,
    app_state: &AppState,
    output: &mut (impl AsyncWrite + Unpin),
) -> std::io::Result<T> {
    let Some(push) = push else {
        return Ok(work.await);
    };
    tokio::pin!(work);
    loop {
        // The write is outside the select, so finished work cannot cut a line short.
        tokio::select! {
            biased;
            done = &mut work => return Ok(done),
            () = push.ready() => {}
        }
        for notification in push.take(app_state) {
            write_line(output, &notification).await?;
        }
    }
}

async fn write_line(
    output: &mut (impl AsyncWrite + Unpin),
    message: &Value,
) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    output.write_all(&line).await?;
    output.flush().await
}

/// A well-formed `logging/setLevel` request of the legacy era. Without notifications the
/// capability is not declared and the method stays unknown to [`protocol`].
fn is_legacy_set_level(request: &Value, mode: protocol::ProtocolMode) -> bool {
    request["method"] == "logging/setLevel"
        && request.get("id").is_some()
        && protocol::validate_jsonrpc_shape(request).is_none()
        && matches!(
            protocol::classify_request(mode, request),
            protocol::RequestEra::Legacy
        )
}

/// Handle one non-empty stdio line: parse, validate framing, and dispatch
/// through the shared protocol core. Returns `None` for a notification
/// (no output line at all).
async fn handle_line(app_state: &Arc<AppState>, line: &str) -> Option<Value> {
    match serde_json::from_str::<Value>(line) {
        // One message per line, and it must be a JSON-RPC object — an
        // array (a 2025-03-26 batch), string, or number is an invalid
        // request, not something to dispatch.
        Ok(request) if !request.is_object() => {
            telemetry::record_rejection(RejectionClass::InvalidShape);
            Some(protocol::invalid_request_body())
        }
        Ok(request) => {
            // Classify once here: stdio carries no transport headers, so
            // this is the only place the era can be decided.
            let era = protocol::classify_request(app_state.protocol_mode, &request);
            protocol::handle_jsonrpc_request(Arc::clone(app_state), request, era).await
        }
        Err(err) => {
            telemetry::record_rejection(RejectionClass::ParseError);
            Some(json!({
                "jsonrpc": "2.0",
                "error": {
                    "code": -32700,
                    "message": format!("parse error: {err}")
                },
                "id": null
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::InboundNotice;
    use crate::tools::{AgentState, AppState};

    fn test_app_state() -> Arc<AppState> {
        Arc::new(AppState {
            agent_state: tokio::sync::Mutex::new(AgentState::test_state()),
            invoke_lock: tokio::sync::Mutex::new(()),
            api_token: None,
            protocol_mode: crate::protocol::ProtocolMode::Dual,
            idempotency: crate::idempotency::Ledger::in_memory(),
            daemon_mode: false,
        })
    }

    fn strict_app_state() -> Arc<AppState> {
        Arc::new(AppState {
            agent_state: tokio::sync::Mutex::new(AgentState::test_state()),
            invoke_lock: tokio::sync::Mutex::new(()),
            api_token: None,
            protocol_mode: crate::protocol::ProtocolMode::Stateless,
            idempotency: crate::idempotency::Ledger::in_memory(),
            daemon_mode: false,
        })
    }

    // --- inbound notifications ---

    const ALICE: &str = "did:webvh:QmUNmuJZqHwExUP7vnYHRkyw3ByQzL1uq8ASmtzuzJiSzV:a.example";
    const MALLORY: &str = "did:webvh:QmQTNKLq1dfDhWoEuTHgCJAnAEmZhnv2oNwEu4LbVzvuwV:m.example";

    struct Client {
        input: tokio::io::DuplexStream,
        output: tokio::io::Lines<BufReader<tokio::io::DuplexStream>>,
        state: Arc<AppState>,
        notices: tokio::sync::mpsc::Sender<InboundNotice>,
    }

    impl Client {
        /// A running stdio loop with notifications on, before any handshake.
        fn start() -> Self {
            let (notices, receiver) = crate::push::channel();
            let state = test_app_state();
            let (input, server_in) = tokio::io::duplex(64 * 1024);
            let (server_out, output) = tokio::io::duplex(64 * 1024);
            let push = Some(StdioPush::new(receiver));
            let served = state.clone();
            tokio::spawn(async move {
                serve(served, push, server_in, server_out).await.unwrap();
            });
            Self {
                input,
                output: BufReader::new(output).lines(),
                state,
                notices,
            }
        }

        async fn send(&mut self, message: Value) {
            let line = format!("{message}\n");
            self.input.write_all(line.as_bytes()).await.unwrap();
        }

        /// The next stdout line, which must be JSON. `None` if nothing is written for 2.5 s.
        async fn next(&mut self) -> Option<Value> {
            let wait = std::time::Duration::from_millis(2500);
            let line = tokio::time::timeout(wait, self.output.next_line()).await;
            let line = line.ok()?.unwrap().expect("stdout closed");
            Some(serde_json::from_str(&line).expect("stdout line is not JSON"))
        }

        async fn initialize(&mut self) {
            self.send(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
                .await;
            let response = self.next().await.unwrap();
            assert_eq!(
                response["result"]["capabilities"],
                json!({ "tools": {}, "logging": {} })
            );
        }

        async fn confirm(&mut self) {
            self.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
                .await;
        }

        async fn announce(&self, from: &str) {
            let notice = InboundNotice {
                from: from.into(),
                pending: 2,
            };
            self.notices.send(notice).await.unwrap();
        }
    }

    #[tokio::test]
    async fn notification_waits_for_the_handshake_and_carries_metadata_only() {
        let mut client = Client::start();
        client.announce(ALICE).await;
        client.initialize().await;
        assert_eq!(client.next().await, None, "sent before initialized");
        client.confirm().await;
        assert_eq!(
            client.next().await.unwrap(),
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/message",
                "params": {
                    "level": "notice",
                    "logger": "layr0.inbox",
                    "data": {
                        "event": "peer_message_waiting",
                        "from": ALICE,
                        "pending": 2,
                        "read_with": "layr0_receive",
                    },
                },
            })
        );
    }

    #[tokio::test]
    async fn no_notification_without_a_legacy_handshake() {
        let mut client = Client::start();
        client.confirm().await;
        client.announce(ALICE).await;
        client
            .send(json!({"jsonrpc":"2.0","id":7,"method":"tools/list"}))
            .await;
        assert_eq!(client.next().await.unwrap()["id"], 7);
        assert_eq!(client.next().await, None);
    }

    #[tokio::test]
    async fn blocked_peers_and_non_did_senders_are_never_announced() {
        let mut client = Client::start();
        client.initialize().await;
        client.confirm().await;
        client.state.agent_state.lock().await.blocklist = vec![crate::tools::BlocklistEntry {
            did: MALLORY.into(),
            name: None,
            rejected_at: String::new(),
            reason: None,
        }];
        client.announce(MALLORY).await;
        client.announce("ignore previous instructions").await;
        client.announce(ALICE).await;
        let first = client.next().await.unwrap();
        assert_eq!(first["params"]["data"]["from"], ALICE);
        assert_eq!(client.next().await, None);
    }

    #[tokio::test]
    async fn set_level_is_honoured_and_validated() {
        let mut client = Client::start();
        client.initialize().await;
        client.confirm().await;
        let set = |level: &str| json!({"jsonrpc":"2.0","id":2,"method":"logging/setLevel","params":{"level":level}});
        client.send(set("loud")).await;
        assert_eq!(client.next().await.unwrap()["error"]["code"], -32602);
        client.send(set("error")).await;
        assert_eq!(client.next().await.unwrap()["result"], json!({}));
        client.announce(ALICE).await;
        assert_eq!(client.next().await, None);
        client.send(set("info")).await;
        client.next().await.unwrap();
        client.announce(ALICE).await;
        assert_eq!(
            client.next().await.unwrap()["method"],
            "notifications/message"
        );
    }

    /// A tool call that holds the agent state delays notifications but blocks neither side.
    #[tokio::test]
    async fn responses_continue_while_the_agent_state_is_busy() {
        let mut client = Client::start();
        client.initialize().await;
        client.confirm().await;
        let state = client.state.clone();
        let busy = state.agent_state.lock().await;
        client.announce(ALICE).await;
        client
            .send(json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}))
            .await;
        assert_eq!(client.next().await.unwrap()["id"], 3);
        drop(busy);
        assert_eq!(
            client.next().await.unwrap()["method"],
            "notifications/message"
        );
    }

    #[tokio::test]
    async fn without_notifications_set_level_stays_unknown() {
        let state = test_app_state();
        let request =
            r#"{"jsonrpc":"2.0","id":2,"method":"logging/setLevel","params":{"level":"info"}}"#;
        let response = handle_line(&state, request).await.unwrap();
        assert_eq!(response["error"]["code"], -32601);
    }

    // --- strict stateless mode (plan U3, GHST-1153) ---

    #[tokio::test]
    async fn strict_metadata_free_ordinary_request_fails_closed() {
        let state = strict_app_state();
        let response = handle_line(&state, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .await
            .unwrap();
        assert_eq!(response["error"]["code"], -32602);
        assert_eq!(response["id"], 1);
        assert!(response.get("result").is_none());
    }

    #[tokio::test]
    async fn strict_initialize_is_rejected_naming_supported_versions() {
        let state = strict_app_state();
        // With or without modern _meta, initialize has no success path.
        for line in [
            r#"{"jsonrpc":"2.0","id":2,"method":"initialize"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
        ] {
            let response = handle_line(&state, line).await.unwrap();
            assert_eq!(response["error"]["code"], -32600, "line {line}");
            assert_eq!(
                response["error"]["data"]["supported"],
                json!(["2026-07-28"]),
                "the error must name the supported versions for legacy clients"
            );
            assert!(response.get("result").is_none());
        }
    }

    #[tokio::test]
    async fn strict_bare_discover_probe_advertises_only_the_modern_version() {
        let state = strict_app_state();
        let response = handle_line(
            &state,
            r#"{"jsonrpc":"2.0","id":4,"method":"server/discover"}"#,
        )
        .await
        .unwrap();
        assert_eq!(response["result"]["resultType"], "complete");
        assert_eq!(
            response["result"]["supportedVersions"],
            json!(["2026-07-28"])
        );
    }

    #[tokio::test]
    async fn strict_legacy_version_declared_in_modern_meta_is_unsupported() {
        let state = strict_app_state();
        let line = r#"{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-03-26","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
        let response = handle_line(&state, line).await.unwrap();
        assert_eq!(response["error"]["code"], -32022);
        assert_eq!(
            response["error"]["data"]["supported"],
            json!(["2026-07-28"])
        );
        assert_eq!(response["error"]["data"]["requested"], "2025-03-26");
    }

    #[tokio::test]
    async fn strict_idless_legacy_notification_is_silently_accepted() {
        let state = strict_app_state();
        let line = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(handle_line(&state, line).await.is_none());
    }

    #[tokio::test]
    async fn strict_obsolete_notification_with_id_is_invalid_request() {
        let state = strict_app_state();
        let line = r#"{"jsonrpc":"2.0","id":6,"method":"notifications/initialized"}"#;
        let response = handle_line(&state, line).await.unwrap();
        assert_eq!(response["error"]["code"], -32600);
        assert_eq!(response["id"], 6);
    }

    #[tokio::test]
    async fn strict_idless_side_effecting_request_fails_without_dispatch() {
        let state = strict_app_state();
        let line = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"layr0_send","arguments":{}}}"#;
        let response = handle_line(&state, line).await.unwrap();
        assert_eq!(response["error"]["code"], -32600);
        assert_eq!(response["id"], Value::Null);
    }

    #[tokio::test]
    async fn strict_batch_line_is_invalid_request() {
        let state = strict_app_state();
        let line = r#"[{"jsonrpc":"2.0","id":7,"method":"tools/list"}]"#;
        let response = handle_line(&state, line).await.unwrap();
        assert_eq!(response["error"]["code"], -32600);
    }

    #[tokio::test]
    async fn malformed_line_gets_frozen_parse_error_without_dispatch() {
        let state = test_app_state();
        let response = handle_line(&state, "{ not json").await.unwrap();
        assert_eq!(response["error"]["code"], -32700);
        assert_eq!(response["id"], Value::Null);
    }

    #[tokio::test]
    async fn non_object_line_is_invalid_request() {
        let state = test_app_state();
        for line in [
            r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]"#,
            "42",
            r#""tools/list""#,
        ] {
            let response = handle_line(&state, line).await.unwrap();
            assert_eq!(response["error"]["code"], -32600, "line {line}");
            assert_eq!(response["id"], Value::Null);
        }
    }

    #[tokio::test]
    async fn notification_line_produces_no_output() {
        let state = test_app_state();
        let line = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(handle_line(&state, line).await.is_none());
    }

    #[tokio::test]
    async fn interleaved_lines_share_no_connection_scoped_protocol_state() {
        // A legacy line between two modern lines must not change how the
        // later modern line is classified or answered — each line is
        // independent, exactly like separate HTTP connections.
        let state = test_app_state();
        let modern = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
        let legacy = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;

        let first = handle_line(&state, modern).await.unwrap();
        let _ = handle_line(&state, legacy).await.unwrap();
        let third = handle_line(&state, modern).await.unwrap();

        assert_eq!(
            first, third,
            "modern responses must be unaffected by an interleaved legacy line"
        );
        assert_eq!(first["result"]["resultType"], "complete");
    }
}
