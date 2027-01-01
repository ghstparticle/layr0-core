//! Shared MCP protocol core (plan U2, GHST-1151).
//!
//! Request classification, JSON-RPC shape validation, response envelopes,
//! and the legacy compatibility boundary — everything both transports must
//! agree on — live here. The transports (`transport/http.rs` for HTTP,
//! `transport/stdio.rs` for stdio; plan U11) add only framing, security
//! gates, header enforcement, and status mapping.
//!
//! The frozen contract is `docs/adr/mcp-stateless-protocol-boundary.md`;
//! every behavior here maps to a matrix row there.

pub(crate) mod headers;
pub(crate) mod legacy;
pub(crate) mod modern;
pub(crate) mod request;
pub(crate) mod response;
pub mod telemetry;

use std::sync::Arc;

use serde_json::{json, Value};

use crate::idempotency::{self, Begin};
use crate::tools::{self, AppState};

pub use request::ProtocolMode;
pub(crate) use request::{classify_era, classify_request, RequestEra};
pub(crate) use response::invalid_request_body;

use request::{META_CLIENT_CAPABILITIES, META_PROTOCOL_VERSION};
use response::{ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_UNSUPPORTED_PROTOCOL_VERSION};

/// JSON-RPC 2.0 shape validation shared by both transports (ADR rows M1/M2,
/// plan U5 shape matrix). Returns the `-32600` rejection for a message whose
/// envelope is malformed — wrong or missing `jsonrpc`, an id that is neither
/// a string nor an integer, a missing/empty/non-string `method`, or a
/// non-object `params` — before era-specific dispatch can run. The echoed id
/// follows M5: the request's id when it could be read as a legal id, `null`
/// otherwise.
pub(crate) fn validate_jsonrpc_shape(request: &Value) -> Option<Value> {
    let legal_id = match request.get("id") {
        None => Value::Null,
        Some(Value::String(s)) => Value::String(s.clone()),
        Some(Value::Number(n)) if n.is_i64() || n.is_u64() => Value::Number(n.clone()),
        // Null, bool, float, array, object: not a legal request id (M2), and
        // not an id that can be echoed.
        Some(_) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "error": {
                    "code": ERR_INVALID_REQUEST,
                    "message": "invalid request: id must be a string or an integer",
                },
                "id": null,
            }));
        }
    };

    let reject = |message: &str| {
        Some(json!({
            "jsonrpc": "2.0",
            "error": { "code": ERR_INVALID_REQUEST, "message": message },
            "id": legal_id.clone(),
        }))
    };

    if request.get("jsonrpc").map(|v| v == "2.0") != Some(true) {
        return reject("invalid request: jsonrpc must be the string \"2.0\"");
    }
    match request.get("method") {
        Some(Value::String(m)) if !m.is_empty() => {}
        _ => return reject("invalid request: method must be a non-empty string"),
    }
    if let Some(params) = request.get("params") {
        if !params.is_object() {
            return reject("invalid request: params must be an object");
        }
    }
    None
}

/// Handle one MCP JSON-RPC message without applying transport-specific auth.
///
/// `era` is decided by the caller — `classify_request` on stdio, inline in
/// `handle_mcp` where header enforcement needs it first — so a message is
/// classified exactly once and the transport and dispatch layers cannot
/// disagree about which revision they are serving.
///
/// Only `notifications/*` methods are notifications: sent id-less they get
/// no JSON-RPC response on any transport (2026-07-28 §Messages) — over HTTP
/// `202 Accepted` with an empty body, on stdio no stdout line — and this
/// returns `None`. An id-less *request* method is rejected with an id-null
/// `-32600` error (`Some`) before dispatch, so it can never execute side
/// effects as blind fire-and-forget. An explicit `"id": null` is likewise
/// rejected before dispatch: a request ID MUST be a string or an integer and
/// MUST NOT be `null` (ADR row M2), so a null id is an invalid request, not
/// an id to answer under.
pub(crate) async fn handle_jsonrpc_request(
    state: Arc<AppState>,
    request: Value,
    era: RequestEra,
) -> Option<Value> {
    // Adoption telemetry at the single classification seam (plan U10/R18):
    // era, bounded client-family bucket, legacy-handshake use going in; the
    // frozen rejection class coming out. Aggregate counters only — nothing
    // from the request itself is stored or logged.
    {
        let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
        telemetry::record_request(&era, method, &params);
    }
    let response = handle_jsonrpc_request_inner(state, request, era).await;
    if let Some(res) = &response {
        if let Some(code) = res["error"]["code"].as_i64() {
            telemetry::record_error_code(code);
        }
    }
    response
}

async fn handle_jsonrpc_request_inner(
    state: Arc<AppState>,
    request: Value,
    era: RequestEra,
) -> Option<Value> {
    let is_notification = request.get("id").is_none();

    // Envelope shape first (M1/M2): a malformed message is rejected before
    // notification semantics or dispatch — including a malformed id-less
    // message, which per H5 is a notification the server cannot accept and is
    // answered with an id-null error rather than silently dropped.
    if let Some(rejection) = validate_jsonrpc_shape(&request) {
        return Some(rejection);
    }

    // Only `notifications/*` methods may be sent id-less. An id-less request
    // method (e.g. `tools/call`) would EXECUTE its side effects while giving
    // the caller no success/failure signal — a blind fire-and-forget path
    // where retries silently duplicate effects — so it is rejected without
    // dispatch. Per spec, a notification the server cannot accept is answered
    // with an error (id-less over HTTP; an error line over stdio).
    if is_notification {
        let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("");
        if method.starts_with("notifications/") && state.protocol_mode == ProtocolMode::Stateless {
            // Strict mode: an id-less legacy notification (e.g. the obsolete
            // `notifications/initialized`) is accepted — no response, and no
            // dispatch at all, so it cannot touch handler code either.
            return None;
        }
        if !method.starts_with("notifications/") {
            return Some(json!({
                "jsonrpc": "2.0",
                "error": {
                    "code": ERR_INVALID_REQUEST,
                    "message": format!(
                        "invalid request: method '{method}' requires an id; \
                         only notifications/* may be sent as notifications"
                    ),
                },
                "id": null,
            }));
        }
    }

    let response = dispatch_jsonrpc(state, request, era).await;
    (!is_notification).then_some(response)
}

/// Execute one tool call (the pre-U4 dispatch path, unchanged).
async fn call_tool(state: &Arc<AppState>, tool_name: &str, args: Value) -> Result<Value, String> {
    if tool_name == "layr0_invoke" {
        // invoke manages its own locking so the relay bridge can deliver
        // the reply during the wait (GHST-712).
        tools::handle_invoke(args, state).await
    } else if tool_name == "layr0_search" {
        // layr0_search is strictly read-only and performs outbound directory + did:webvh
        // log fetches; snapshot read-only handles under the lock and release it before
        // any network I/O so concurrent tools and the relay bridge are never stalled.
        tools::handle_search(args, state).await
    } else {
        let mut agent_state = state.agent_state.lock().await;
        tools::handle_tool_call(tool_name, args, &mut agent_state).await
    }
}

/// Execute one tool call under the durable idempotency ledger (plan U4,
/// GHST-1155; ADR "Idempotency records" row). The record is bound to the
/// authenticated principal, the currently loaded agent DID, the tool, and a
/// canonical digest of the arguments — same key + same digest replays the
/// stored logical outcome, same key + different digest conflicts, and an
/// interrupted execution answers outcome-unknown rather than re-executing.
/// The ledger is consulted BEFORE the agent-state lock is taken, so a waiter
/// never blocks the executor.
///
/// Identity-mutating tools (create/load/deregister) change — or clear — the
/// loaded DID as their effect, so a DID-bound record would be unfindable on
/// retry: the retry looks up under the NEW did, misses the completed record,
/// and re-executes (for create_identity that regenerates and overwrites
/// identity.key — B1, GHST-1163). Their records bind to the constant
/// [`STATE_OWNER_SCOPE`] instead: the state directory IS the owner identity
/// (ADR DEC-5/U9), and there is exactly one principal per state directory,
/// so the record stays principal-bound.
const STATE_OWNER_SCOPE: &str = "state-owner";

fn changes_loaded_did(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "layr0_create_identity" | "layr0_load_identity" | "layr0_deregister"
    )
}

async fn call_tool_keyed(
    state: &Arc<AppState>,
    tool_name: &str,
    args: Value,
    key: &str,
) -> Result<Value, String> {
    let principal = state.principal_id();
    let did = if changes_loaded_did(tool_name) {
        STATE_OWNER_SCOPE.to_string()
    } else {
        let agent_state = state.agent_state.lock().await;
        agent_state
            .identity_did
            .clone()
            .unwrap_or_else(|| "-".to_string())
    };
    let digest = idempotency::canonical_digest(tool_name, &args);

    let outcome_unknown: Result<Value, String> = Err(format!(
        "idempotency outcome unknown: the operation recorded under key '{key}' was \
         interrupted before its outcome was stored; it may or may not have taken \
         effect and will not be blindly re-executed. Verify out of band, then \
         retry with a NEW key if the effect did not happen."
    ));

    match state
        .idempotency
        .begin(&principal, &did, tool_name, key, &digest)
    {
        Begin::Execute(guard) => {
            let result = call_tool(state, tool_name, args).await;
            state.idempotency.complete(guard, &result);
            result
        }
        Begin::Replay(outcome) => outcome.into_result(),
        Begin::Conflict => Err(format!(
            "idempotency conflict: key '{key}' was already used for {tool_name} with \
             different arguments; a key binds one logical operation — use a new key"
        )),
        Begin::OutcomeUnknown => outcome_unknown,
        Begin::CapacityExhausted => Err(
            "idempotency capacity exhausted: the ledger is full of live operations; \
             retry later (pending records are never evicted to make room)"
                .to_string(),
        ),
        Begin::Wait(mut rx) => {
            // Another caller holds the same key right now (AE9): wait for its
            // outcome instead of executing a second submission.
            let _ = tokio::time::timeout(idempotency::DUPLICATE_WAIT, rx.changed()).await;
            match state
                .idempotency
                .lookup(&principal, &did, tool_name, key, &digest)
            {
                Some(Begin::Replay(outcome)) => outcome.into_result(),
                Some(Begin::Conflict) => Err(format!(
                    "idempotency conflict: key '{key}' was already used for {tool_name} \
                     with different arguments"
                )),
                _ => outcome_unknown,
            }
        }
    }
}

async fn dispatch_jsonrpc(state: Arc<AppState>, request: Value, era: RequestEra) -> Value {
    let id = request.get("id").cloned();
    let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(json!({}));

    // A version this mode does not serve is rejected before any work is done,
    // so the client can retry with something from `data.supported`. In strict
    // stateless mode the list names only 2026-07-28 — including a body that
    // declared the legacy revision in modern `_meta` (P2 is dual-only).
    if let RequestEra::Unsupported { requested } = &era {
        return json!({
            "jsonrpc": "2.0",
            "error": {
                "code": ERR_UNSUPPORTED_PROTOCOL_VERSION,
                "message": "Unsupported protocol version",
                "data": {
                    "supported": state.protocol_mode.supported_versions(),
                    "requested": requested,
                }
            },
            "id": id
        });
    }

    if state.protocol_mode == ProtocolMode::Stateless {
        // Strict mode has no successful legacy handshake path: `initialize`
        // fails closed without dispatch on any transport and, per Versioning
        // §Backward Compatibility, the error names the supported versions —
        // legacy clients have no fall-forward mechanism otherwise.
        if method == "initialize" {
            return json!({
                "jsonrpc": "2.0",
                "error": {
                    "code": ERR_INVALID_REQUEST,
                    "message": "invalid request: initialize is not served in stateless mode; \
                         declare a supported protocol version in params._meta",
                    "data": { "supported": state.protocol_mode.supported_versions() },
                },
                "id": id
            });
        }
        // Every ordinary strict-mode request must carry modern per-request
        // metadata (S2); the bare `server/discover` probe is the only
        // metadata-free request served (DEC-3), and it classified Modern
        // above. Nothing metadata-free ever reaches a handler. An id-bearing
        // `notifications/*` is exempt so it falls through to the `-32600`
        // invalid-request arm: it is a malformed notification, not an
        // ordinary call missing metadata.
        if matches!(era, RequestEra::Legacy) && !method.starts_with("notifications/") {
            return json!({
                "jsonrpc": "2.0",
                "error": {
                    "code": ERR_INVALID_PARAMS,
                    "message": format!("invalid params: missing required _meta field {META_PROTOCOL_VERSION}"),
                },
                "id": id
            });
        }
    }

    // Required per-request `_meta` fields in the modern era (S2): a modern
    // request must declare its protocol version — a modern-shaped `_meta`
    // without one is the partial signal R20 forbids from falling through to
    // legacy — and its client capabilities. `server/discover` is exempt: it
    // is the era probe, and rejecting a bare probe would defeat its purpose.
    if matches!(era, RequestEra::Modern { .. })
        && method != "server/discover"
        && params
            .get("_meta")
            .and_then(|m| m.get(META_PROTOCOL_VERSION))
            .and_then(|v| v.as_str())
            .is_none()
    {
        return json!({
            "jsonrpc": "2.0",
            "error": {
                "code": ERR_INVALID_PARAMS,
                "message": format!("invalid params: missing or malformed required _meta field {META_PROTOCOL_VERSION}"),
            },
            "id": id
        });
    }
    if matches!(era, RequestEra::Modern { .. })
        && method != "server/discover"
        && params
            .get("_meta")
            .and_then(|m| m.get(META_CLIENT_CAPABILITIES))
            .is_none()
    {
        return json!({
            "jsonrpc": "2.0",
            "error": {
                "code": ERR_INVALID_PARAMS,
                "message": format!("invalid params: missing required _meta field {META_CLIENT_CAPABILITIES}"),
            },
            "id": id
        });
    }

    let result = match method {
        "server/discover" => Ok(modern::add_cacheable_result_fields(
            &era,
            modern::discover_result(state.protocol_mode, state.daemon_mode),
        )),

        "initialize" => Ok(legacy::initialize_result(state.daemon_mode)),

        // A notification MUST NOT carry an "id" (JSON-RPC 2.0 / MCP spec), so
        // one that does is a malformed request rather than a notification.
        // The id-less spelling — the well-formed one — never reaches a caller:
        // `handle_jsonrpc_request` drops this response as a notification's.
        "notifications/initialized" => {
            return json!({
                "jsonrpc": "2.0",
                "error": { "code": ERR_INVALID_REQUEST, "message": "invalid request: notifications/initialized must not carry an id" },
                "id": id
            });
        }

        "tools/list" => Ok(modern::add_cacheable_result_fields(
            &era,
            json!({ "tools": tools::tool_list_for_mode(state.daemon_mode) }),
        )),

        "tools/call" => {
            let tool_name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));

            // A malformed idempotency key is invalid params, not a silently
            // unkeyed (and therefore retry-unsafe) execution.
            let idempotency_key = match idempotency::key_from_meta(&params) {
                Ok(key) => key,
                Err(msg) => {
                    return json!({
                        "jsonrpc": "2.0",
                        "error": { "code": ERR_INVALID_PARAMS, "message": format!("invalid params: {msg}") },
                        "id": id
                    });
                }
            };

            let call_result = match idempotency_key {
                Some(key) => call_tool_keyed(&state, tool_name, args, &key).await,
                None => call_tool(&state, tool_name, args).await,
            };
            match call_result {
                Ok(result) => {
                    let text = serde_json::to_string(&result).unwrap_or_default();
                    Ok(json!({
                        "content": [{ "type": "text", "text": text }]
                    }))
                }
                Err(err) => Ok(json!({
                    "content": [{ "type": "text", "text": err }],
                    "isError": true
                })),
            }
        }

        _ => Err(format!("unknown method: {method}")),
    };

    match result {
        Ok(res) => {
            let res = if matches!(era, RequestEra::Modern { .. }) {
                modern::finish_modern_result(res)
            } else {
                res
            };
            json!({ "jsonrpc": "2.0", "result": res, "id": id })
        }
        Err(err) => json!({
            "jsonrpc": "2.0",
            "error": { "code": response::ERR_METHOD_NOT_FOUND, "message": err },
            "id": id
        }),
    }
}

#[cfg(test)]
mod idempotency_dispatch_tests {
    use super::*;
    use crate::idempotency::META_IDEMPOTENCY_KEY;
    use crate::tools::{AgentState, InboxMessage};

    fn app_state_with_inbox(messages: &[(&str, &str)]) -> Arc<AppState> {
        let mut agent_state = AgentState::test_state();
        for (from, payload) in messages {
            agent_state.inbox_push(InboxMessage {
                from: from.to_string(),
                payload: payload.to_string(),
                received_at: String::new(),
                owner_auth: None,
                contract: Default::default(),
            });
        }
        Arc::new(AppState {
            daemon_mode: agent_state.daemon_bridge.is_some(),
            agent_state: tokio::sync::Mutex::new(agent_state),
            invoke_lock: tokio::sync::Mutex::new(()),
            api_token: None,
            protocol_mode: ProtocolMode::Dual,
            idempotency: crate::idempotency::Ledger::in_memory(),
        })
    }

    fn keyed_receive(id: u64, key: &str) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "layr0_receive",
                "arguments": {},
                "_meta": { META_IDEMPOTENCY_KEY: key }
            }
        })
    }

    fn content_json(response: &Value) -> Value {
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .expect("tool content text");
        serde_json::from_str(text).expect("tool content is JSON")
    }

    /// AE10: a keyed `layr0_receive` is a durable keyed retrieval — the
    /// destructive drain happens once, and a retry under the same key (the
    /// response-loss case) replays the SAME batch instead of returning an
    /// empty inbox, so no message is silently lost.
    #[tokio::test]
    async fn keyed_receive_retry_replays_the_same_batch() {
        let state = app_state_with_inbox(&[("did:key:zPeerAAAAAAAAAAAA", "hello")]);
        let first =
            handle_jsonrpc_request(state.clone(), keyed_receive(1, "rcv-1"), RequestEra::Legacy)
                .await
                .unwrap();
        let first_body = content_json(&first);
        assert_eq!(first_body["count"], 1, "first receive drains the message");

        // The response was "lost"; the client retries with the same key. The
        // inbox is now empty, but the stored batch is replayed byte-for-byte.
        let retry =
            handle_jsonrpc_request(state.clone(), keyed_receive(2, "rcv-1"), RequestEra::Legacy)
                .await
                .unwrap();
        assert_eq!(
            content_json(&retry),
            first_body,
            "retry must replay the drained batch"
        );

        // A NEW key is a genuinely new receive and sees the now-empty inbox —
        // the message was delivered exactly once per key, not duplicated.
        let fresh = handle_jsonrpc_request(state, keyed_receive(3, "rcv-2"), RequestEra::Legacy)
            .await
            .unwrap();
        assert_eq!(content_json(&fresh)["count"], 0);
    }

    /// AE10 concurrency: two concurrent keyed receives with DIFFERENT keys
    /// split the inbox — every message is delivered to exactly one caller,
    /// none is lost and none is duplicated.
    #[tokio::test]
    async fn concurrent_keyed_receives_neither_lose_nor_duplicate() {
        let state = app_state_with_inbox(&[
            ("did:key:zPeerAAAAAAAAAAAA", "m1"),
            ("did:key:zPeerAAAAAAAAAAAA", "m2"),
        ]);
        let (a, b) = tokio::join!(
            handle_jsonrpc_request(state.clone(), keyed_receive(1, "rcv-a"), RequestEra::Legacy),
            handle_jsonrpc_request(state.clone(), keyed_receive(2, "rcv-b"), RequestEra::Legacy),
        );
        let (a, b) = (content_json(&a.unwrap()), content_json(&b.unwrap()));
        let total = a["count"].as_u64().unwrap() + b["count"].as_u64().unwrap();
        assert_eq!(total, 2, "both messages delivered exactly once: {a} / {b}");
    }

    /// Same key, different arguments → conflict, no execution (AE9 edge).
    #[tokio::test]
    async fn keyed_call_with_different_args_conflicts() {
        let state = app_state_with_inbox(&[]);
        let call = |id: u64, did: &str| {
            json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {
                    "name": "layr0_reject",
                    "arguments": { "peer_did": did },
                    "_meta": { META_IDEMPOTENCY_KEY: "rej-1" }
                }
            })
        };
        let first = handle_jsonrpc_request(
            state.clone(),
            call(1, "did:key:zPeerAAAAAAAAAAAA"),
            RequestEra::Legacy,
        )
        .await
        .unwrap();
        assert_ne!(
            first["result"]["isError"],
            json!(true),
            "first reject executes: {first}"
        );
        let second = handle_jsonrpc_request(
            state,
            call(2, "did:key:zPeerBBBBBBBBBBBB"),
            RequestEra::Legacy,
        )
        .await
        .unwrap();
        assert_eq!(second["result"]["isError"], json!(true));
        let text = second["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("idempotency conflict"), "got: {text}");
    }

    /// A malformed idempotency key is invalid params — never a silent unkeyed
    /// execution of a side-effecting tool.
    #[tokio::test]
    async fn malformed_idempotency_key_is_invalid_params_without_dispatch() {
        let state = app_state_with_inbox(&[("did:key:zPeerAAAAAAAAAAAA", "m1")]);
        let request = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "layr0_receive",
                "arguments": {},
                "_meta": { META_IDEMPOTENCY_KEY: 42 }
            }
        });
        let response = handle_jsonrpc_request(state.clone(), request, RequestEra::Legacy)
            .await
            .unwrap();
        assert_eq!(response["error"]["code"], response::ERR_INVALID_PARAMS);
        // The inbox was not drained: dispatch never ran.
        assert_eq!(state.agent_state.lock().await.inbox.len(), 1);
    }

    // --- JSON-RPC envelope shape (ADR rows M1/M2; plan U5 shape matrix) ---

    /// Malformed envelopes are `-32600` before dispatch: wrong/missing
    /// `jsonrpc`, illegal id types, missing/empty/non-string `method`,
    /// non-object `params`. The inbox probe proves zero dispatch.
    #[tokio::test]
    async fn malformed_envelope_shapes_are_invalid_request_without_dispatch() {
        let malformed = [
            // jsonrpc member wrong, missing, or non-string
            json!({ "id": 1, "method": "tools/list" }),
            json!({ "jsonrpc": "1.0", "id": 1, "method": "tools/list" }),
            json!({ "jsonrpc": 2.0, "id": 1, "method": "tools/list" }),
            // illegal id types (string/integer are the only legal ids, M2)
            json!({ "jsonrpc": "2.0", "id": true, "method": "tools/list" }),
            json!({ "jsonrpc": "2.0", "id": 1.5, "method": "tools/list" }),
            json!({ "jsonrpc": "2.0", "id": [1], "method": "tools/list" }),
            json!({ "jsonrpc": "2.0", "id": {"a": 1}, "method": "tools/list" }),
            json!({ "jsonrpc": "2.0", "id": null, "method": "tools/list" }),
            // method missing, empty, or non-string
            json!({ "jsonrpc": "2.0", "id": 1 }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "" }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": 42 }),
            // params present but not an object
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": ["layr0_receive"] }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": "x" }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": null }),
        ];
        for request in malformed {
            let state = app_state_with_inbox(&[("did:key:zPeerAAAAAAAAAAAA", "m1")]);
            let era = classify_request(state.protocol_mode, &request);
            let response = handle_jsonrpc_request(state.clone(), request.clone(), era)
                .await
                .unwrap_or_else(|| panic!("{request} must be answered, not dropped"));
            assert_eq!(
                response["error"]["code"], ERR_INVALID_REQUEST,
                "{request} must be -32600: {response}"
            );
            assert!(response.get("result").is_none());
            assert_eq!(
                state.agent_state.lock().await.inbox.len(),
                1,
                "{request} must not reach dispatch"
            );
        }
    }

    /// M5: the shape rejection echoes the request id when it could be read as
    /// a legal id, and `null` when it could not.
    #[tokio::test]
    async fn shape_rejection_echoes_only_legal_ids() {
        let state = app_state_with_inbox(&[]);
        let readable = json!({ "jsonrpc": "1.0", "id": "req-9", "method": "tools/list" });
        let era = classify_request(state.protocol_mode, &readable);
        let response = handle_jsonrpc_request(state.clone(), readable, era)
            .await
            .unwrap();
        assert_eq!(response["id"], "req-9");

        let unreadable = json!({ "jsonrpc": "2.0", "id": true, "method": "tools/list" });
        let era = classify_request(state.protocol_mode, &unreadable);
        let response = handle_jsonrpc_request(state, unreadable, era)
            .await
            .unwrap();
        assert_eq!(response["id"], Value::Null);
    }

    /// R20 at the dispatch layer: a partial modern signal (`_meta` with
    /// capabilities but no version, or a malformed `_meta`) is rejected
    /// `-32602` without dispatch — never served under legacy semantics.
    #[tokio::test]
    async fn partial_modern_meta_is_rejected_not_served_as_legacy() {
        for meta in [
            json!({ META_CLIENT_CAPABILITIES: {} }),
            json!({ META_PROTOCOL_VERSION: 20260728, META_CLIENT_CAPABILITIES: {} }),
            json!("2026-07-28"),
        ] {
            let state = app_state_with_inbox(&[("did:key:zPeerAAAAAAAAAAAA", "m1")]);
            let request = json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "layr0_receive", "arguments": {}, "_meta": meta }
            });
            let era = classify_request(state.protocol_mode, &request);
            let response = handle_jsonrpc_request(state.clone(), request.clone(), era)
                .await
                .unwrap();
            assert_eq!(
                response["error"]["code"], ERR_INVALID_PARAMS,
                "{request}: {response}"
            );
            assert_eq!(
                state.agent_state.lock().await.inbox.len(),
                1,
                "{request} must not reach dispatch"
            );
        }
    }

    /// A malformed id-less message is a notification the server cannot accept:
    /// answered with an id-null error (H5), never silently executed.
    #[tokio::test]
    async fn malformed_idless_message_is_answered_not_dropped() {
        let state = app_state_with_inbox(&[]);
        let request = json!({ "method": "notifications/initialized" });
        let era = classify_request(state.protocol_mode, &request);
        let response = handle_jsonrpc_request(state, request, era).await.unwrap();
        assert_eq!(response["error"]["code"], ERR_INVALID_REQUEST);
        assert_eq!(response["id"], Value::Null);
    }

    /// F3: `layr0_search` releases `state.agent_state` lock before any network I/O, so
    /// concurrent MCP tool calls (and the relay bridge) are never blocked while a slow
    /// directory or DID host responds.
    #[tokio::test]
    async fn layr0_search_does_not_block_concurrent_tool_calls_on_agent_state_lock() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;
        use tokio::sync::Notify;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let arrived_srv = Arc::clone(&arrived);
        let release_srv = Arc::clone(&release);

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap() > 2 {
                line.clear();
            }
            arrived_srv.notify_one();
            release_srv.notified().await;
            let body = r#"{"results":[],"next_cursor":null}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(body.as_bytes()).await;
        });

        let state = app_state_with_inbox(&[]);
        let peer_did = layr0_core::identity::SigningIdentity::generate().to_did_key();
        {
            let mut guard = state.agent_state.lock().await;
            guard.directory_url = Some(format!("http://{addr}"));
            guard
                .peers
                .push(tools::PeerEntry::new(peer_did.clone(), None, None));
        }

        let search_state = Arc::clone(&state);
        let search_req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "layr0_search",
                "arguments": { "browse": true, "q": "slow" }
            }
        });
        let search_task = tokio::spawn(async move {
            handle_jsonrpc_request(search_state, search_req, RequestEra::Legacy)
                .await
                .unwrap()
        });

        // Wait until the slow directory has received the search request and is stalled.
        arrived.notified().await;

        // A concurrent tool call that DOES acquire `agent_state.lock()` MUST complete promptly!
        let concurrent_req = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "layr0_request_notice",
                "arguments": { "peer_did": peer_did }
            }
        });
        let concurrent_resp = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            handle_jsonrpc_request(Arc::clone(&state), concurrent_req, RequestEra::Legacy),
        )
        .await
        .expect("concurrent tool call must not stall behind layr0_search network I/O")
        .unwrap();
        assert!(
            concurrent_resp.get("result").is_some(),
            "concurrent tool succeeded: {concurrent_resp}"
        );

        // Unblock the slow directory and confirm layr0_search finishes cleanly.
        release.notify_one();
        let search_resp = search_task.await.unwrap();
        assert!(
            search_resp.get("result").is_some(),
            "layr0_search succeeded: {search_resp}"
        );
        let text = search_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("tool text");
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["provenance"], "untrusted_peer_data");
        assert_eq!(parsed["data"]["mode"], "browse");
        assert_eq!(parsed["data"]["request_signed"], false);
        server.await.unwrap();
    }
}
