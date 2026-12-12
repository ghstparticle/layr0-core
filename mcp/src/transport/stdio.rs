//! Stdio MCP transport adapter.
//!
//! Newline-delimited JSON-RPC over stdin/stdout: one message per line in,
//! at most one response line out. This file owns only line framing and
//! stdout purity — protocol JSON is the only thing ever written to stdout;
//! all logging goes to stderr (the tracing subscriber is stderr-bound in
//! `main.rs`). Protocol decisions live in [`crate::protocol`], shared with
//! the HTTP adapter (plan U11, GHST-1152).

use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::protocol::{
    self,
    telemetry::{self, RejectionClass},
};
use crate::tools::AppState;

/// Run MCP JSON-RPC over newline-delimited stdio until stdin closes.
///
/// Each line is handled independently — there is no connection-scoped
/// protocol state, so interleaved requests from different logical clients
/// on one pipe behave exactly like separate HTTP connections. An empty
/// (whitespace-only) line is the one documented skip; every other malformed
/// line is answered with the frozen error shape and never reaches dispatch.
pub async fn run(app_state: Arc<AppState>) -> Result<(), Box<dyn std::error::Error>> {
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = handle_line(&app_state, trimmed).await;

        if let Some(response) = response {
            stdout
                .write_all(serde_json::to_string(&response)?.as_bytes())
                .await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }

    // stdin closed: shutdown. The bounded telemetry summary goes to stderr —
    // stdout carries protocol JSON only (T2).
    telemetry::log_summary();

    Ok(())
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
    use crate::tools::{AgentState, AppState};

    fn test_app_state() -> Arc<AppState> {
        Arc::new(AppState {
            agent_state: tokio::sync::Mutex::new(AgentState::test_state()),
            invoke_lock: tokio::sync::Mutex::new(()),
            api_token: None,
            protocol_mode: crate::protocol::ProtocolMode::Dual,
            idempotency: crate::idempotency::Ledger::in_memory(),
        })
    }

    fn strict_app_state() -> Arc<AppState> {
        Arc::new(AppState {
            agent_state: tokio::sync::Mutex::new(AgentState::test_state()),
            invoke_lock: tokio::sync::Mutex::new(()),
            api_token: None,
            protocol_mode: crate::protocol::ProtocolMode::Stateless,
            idempotency: crate::idempotency::Ledger::in_memory(),
        })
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
