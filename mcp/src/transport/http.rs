//! HTTP MCP server for layr0.
//!
//! Serves MCP JSON-RPC via `POST /mcp` and receives relay webhook
//! pushes via `POST /webhook`. Runs as a persistent process with
//! WsRelayClient providing real-time message delivery.
//!
//! This file is the HTTP *transport adapter* (plan U11, GHST-1152; formerly
//! `server.rs`): security gates (Origin, bearer auth), body framing (bounded
//! raw bytes, content type, JSON parse), header enforcement, and HTTP status
//! mapping. All protocol decisions — era classification, shape validation,
//! dispatch, response envelopes, legacy compatibility — live in
//! [`crate::protocol`] (plan U2, GHST-1151).

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use tracing::{debug, info, warn};

use layr0_sdk::ws_relay::RelayMessage;

use crate::protocol::{
    self, classify_era,
    headers::enforce_transport_headers,
    response::{
        forbidden_origin_body, invalid_request_body, invalid_request_error, parse_error_body,
        unauthorized_body, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST,
        ERR_UNSUPPORTED_PROTOCOL_VERSION,
    },
    telemetry::{self, RejectionClass},
    RequestEra,
};
use crate::relay_bridge;
use crate::tools::AppState;

/// Upper bound on a `/mcp` request body, enforced before JSON parsing so an
/// oversize body is refused with the frozen error shape rather than parsed
/// (ADR §1.8 gap 4, plan R14). The router's [`DefaultBodyLimit`] sits just
/// above this so the bytes reach the handler and the rejection body is ours,
/// not the framework's; anything beyond even that slack is cut off by axum as
/// a hard memory guard.
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Build the axum router with shared state.
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(
            "/mcp",
            post(handle_mcp)
                .get(handle_mcp_method_not_allowed)
                .delete(handle_mcp_method_not_allowed),
        )
        .route("/webhook", post(handle_webhook))
        .route("/health", get(handle_health))
        .route("/status", get(handle_status))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES + 1024))
        .with_state(state)
}

/// GET/DELETE on `/mcp` are relics of the pre-2026-07-28 Streamable HTTP
/// shape (standalone SSE stream via GET, session termination via DELETE).
/// Neither mechanism exists in this revision, so both methods are rejected
/// with `405 Method Not Allowed` (MCP 2026-07-28 Streamable HTTP §Earlier
/// Streamable HTTP Revisions).
pub(super) async fn handle_mcp_method_not_allowed() -> StatusCode {
    StatusCode::METHOD_NOT_ALLOWED
}

/// Health check endpoint.
async fn handle_health() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "layr0-mcp", "version": env!("CARGO_PKG_VERSION") }))
}

/// Rich status endpoint — returns diagnostic state for debugging.
async fn handle_status(State(state): State<Arc<AppState>>) -> Json<Value> {
    let agent_state = state.agent_state.lock().await;
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "identity": agent_state.identity_did.as_deref(),
        "relay_connected": agent_state.relay.is_some(),
        "peer_count": agent_state.peers.len(),
        "peers_with_session": agent_state.peers.iter().filter(|p| p.peer_id.is_some()).count(),
        "inbox_depth": agent_state.inbox.len(),
        "agent_name": &agent_state.agent_name,
        // Bounded protocol adoption/rejection counters (plan U10, R18) —
        // aggregate values over a closed label set, no request data.
        "protocol_telemetry": telemetry::snapshot(),
    }))
}

/// Webhook endpoint — receives relay push deliveries.
///
/// The relay POSTs the message JSON directly. We verify the HMAC signature
/// if a webhook secret is configured, then process the message through the
/// same path as the bridge task.
async fn handle_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    // DNS-rebinding guard (MCP spec, all revisions since 2025-03-26).
    if !origin_allowed(&headers) {
        return StatusCode::FORBIDDEN;
    }

    // Bearer auth check (in addition to HMAC on body)
    if let Some(status) = check_bearer_auth(&headers, &state) {
        return status;
    }

    // Parse message
    let msg: RelayMessage = match serde_json::from_slice(&body) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "webhook: invalid JSON");
            return StatusCode::BAD_REQUEST;
        }
    };

    // Verify HMAC if secret is configured
    {
        let agent_state = state.agent_state.lock().await;
        if let Some(secret) = agent_state.webhook_secret.as_deref() {
            let sig_header = headers
                .get("x-layr0-signature")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !verify_hmac(&body, sig_header, secret) {
                warn!("webhook: HMAC verification failed");
                return StatusCode::UNAUTHORIZED;
            }
        }
    }

    // Skip self-echo
    {
        let agent_state = state.agent_state.lock().await;
        if let Some(my_did) = agent_state.identity_did.as_deref() {
            if msg.from == my_did {
                debug!("webhook: skipping self-echo");
                return StatusCode::OK;
            }
        }
    }

    // Process through the bridge's message handler (reused for webhook path)
    // The bridge task handles WS messages; webhooks go through the same logic
    // We call the process function directly here — it handles session_setup
    // and AEAD decryption identically regardless of delivery source.
    relay_bridge::process_webhook_message(&msg, &state).await;
    info!(from = %msg.from, msg_type = %msg.msg_type, "webhook: delivered");

    StatusCode::OK
}

fn verify_hmac(body: &[u8], sig_header: &str, secret: &str) -> bool {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    let expected_hex = match sig_header.strip_prefix("sha256=") {
        Some(hex) => hex,
        None => return false,
    };

    let mut mac = match Hmac::<Sha256>::new_from_slice(secret.as_bytes()) {
        Ok(m) => m,
        Err(_) => return false,
    };
    mac.update(body);
    let computed = hex::encode(mac.finalize().into_bytes());

    // Constant-time comparison
    use subtle::ConstantTimeEq;
    computed.as_bytes().ct_eq(expected_hex.as_bytes()).into()
}

/// Verify Bearer token from Authorization header against AppState.api_token.
/// Returns `None` if auth passes (or no token is configured), or `Some(response)` on failure.
fn check_bearer_auth(headers: &HeaderMap, state: &AppState) -> Option<StatusCode> {
    // No token configured — auth disabled.
    let expected = state.api_token.as_ref()?;

    let provided = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    match provided {
        Some(token) => {
            // Constant-time comparison to prevent timing attacks.
            // Both strings are hex-encoded (fixed 64 chars), so length is equal.
            use subtle::ConstantTimeEq;
            if token.as_bytes().ct_eq(expected.as_bytes()).into() {
                None // Auth passes
            } else {
                warn!("bearer auth: invalid token");
                Some(StatusCode::UNAUTHORIZED)
            }
        }
        None => {
            warn!("bearer auth: missing Authorization header");
            Some(StatusCode::UNAUTHORIZED)
        }
    }
}

/// Validate the `Origin` header against the DNS-rebinding policy required by
/// the MCP spec (all revisions since 2025-03-26): servers MUST validate
/// `Origin` on HTTP transports to prevent DNS-rebinding attacks from a
/// malicious webpage.
///
/// Policy: no `Origin` header → allow (non-browser client, e.g. curl or a
/// server-to-server relay webhook); an `Origin` whose host is a loopback name
/// or address — `localhost`, `127.0.0.1`, or the IPv6 `[::1]`, on any scheme
/// or port — → allow; anything else, including an opaque `Origin: null`, →
/// reject. Host comparison is ASCII-case-insensitive, since host names are.
///
/// Returns `true` if the request should proceed. Callers that need a body for
/// the 403 build it with `forbidden_origin_body`; the webhook path, which
/// answers with a bare status, does not.
fn origin_allowed(headers: &HeaderMap) -> bool {
    // No Origin header — non-browser client, allow.
    let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) else {
        return true;
    };

    // `Uri::host` keeps the brackets around an IPv6 literal; strip them so
    // `[::1]` compares as the address it denotes.
    let host = origin.parse::<axum::http::Uri>().ok().and_then(|u| {
        u.host().map(|h| {
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase()
        })
    });

    match host.as_deref() {
        Some("localhost") | Some("127.0.0.1") | Some("::1") => true,
        _ => {
            warn!(origin = %origin, "rejected: untrusted Origin header (DNS-rebinding guard)");
            false
        }
    }
}

/// True when the request's `Content-Type` names JSON (`application/json`,
/// with or without parameters such as `charset`). A missing or different
/// media type is rejected before the body is parsed: the endpoint accepts
/// exactly one representation, and parsing a body the client did not declare
/// as JSON invites request-smuggling disagreements with intermediaries.
fn content_type_is_json(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false)
}

/// MCP JSON-RPC endpoint. Handles server/discover, initialize, tools/list,
/// tools/call.
///
/// Gate order (plan R14): Origin → bearer auth → content type → body size →
/// JSON parse → shape → header enforcement → dispatch. Authentication runs
/// before parsing, so an unauthenticated caller can never make the server
/// parse attacker-controlled JSON, and every rejection body below is the
/// frozen JSON-RPC error model — no framework-shaped error escapes.
///
/// A request body with no `"id"` field is a JSON-RPC *notification* and per
/// the MCP spec must be answered with `202 Accepted` and an empty body —
/// never `200` + a JSON payload, which is not a valid notification response.
async fn handle_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    if !origin_allowed(&headers) {
        telemetry::record_rejection(RejectionClass::Origin);
        return (StatusCode::FORBIDDEN, Json(forbidden_origin_body())).into_response();
    }

    // Auth precedes parsing (R14), so no request id exists yet to echo.
    if let Some(status) = check_bearer_auth(&headers, &state) {
        telemetry::record_rejection(RejectionClass::Auth);
        return (status, Json(unauthorized_body())).into_response();
    }

    serve_authorized_mcp(state, headers, body, MAX_BODY_BYTES).await
}

/// The part of [`handle_mcp`] after the Origin and token checks. The caller must have done both.
pub(super) async fn serve_authorized_mcp(
    state: Arc<AppState>,
    headers: HeaderMap,
    body: Bytes,
    max_body_bytes: usize,
) -> axum::response::Response {
    if !content_type_is_json(&headers) {
        telemetry::record_rejection(RejectionClass::InvalidShape);
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(invalid_request_error(
                "invalid request: Content-Type must be application/json",
            )),
        )
            .into_response();
    }

    if body.len() > max_body_bytes {
        telemetry::record_rejection(RejectionClass::InvalidShape);
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(invalid_request_error(format!(
                "invalid request: body exceeds {max_body_bytes} bytes"
            ))),
        )
            .into_response();
    }

    let request: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            telemetry::record_rejection(RejectionClass::ParseError);
            return (StatusCode::BAD_REQUEST, Json(parse_error_body(err))).into_response();
        }
    };

    // One message per POST: an array (a 2025-03-26 batch), string, or number
    // is not a JSON-RPC request or notification at all, so it is answered as
    // an invalid request rather than dispatched. This is the one syntactically
    // broken body that is *not* treated as a notification — there is no `id`
    // member to be absent from, so "no response" would leave the client with
    // nothing to diagnose.
    if !request.is_object() {
        telemetry::record_rejection(RejectionClass::InvalidShape);
        return (StatusCode::BAD_REQUEST, Json(invalid_request_body())).into_response();
    }

    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(json!({}));
    let era = classify_era(state.protocol_mode, method, &params);
    let is_modern = matches!(era, RequestEra::Modern { .. });

    if let Some(body) = enforce_transport_headers(&headers, &era, method, &params, &id) {
        telemetry::record_rejection(RejectionClass::HeaderMismatch);
        return (StatusCode::BAD_REQUEST, Json(body)).into_response();
    }

    match protocol::handle_jsonrpc_request(state, request, era).await {
        // A notification: accepted, no body, whatever processing produced.
        None => StatusCode::ACCEPTED.into_response(),
        Some(res) => (error_status(&res, is_modern), Json(res)).into_response(),
    }
}

/// Map a JSON-RPC response body to its HTTP status (frozen contract rows
/// V2, S2, M2, H7; UNRESOLVED U-4 pins the remaining 200s for the dual
/// window).
fn error_status(res: &Value, is_modern: bool) -> StatusCode {
    match res["error"]["code"].as_i64() {
        // A modern server that does not implement the requested RPC method
        // answers HTTP 404 (MCP 2026-07-28 Streamable HTTP §Protocol Version
        // Header) — this distinguishes a modern MCP endpoint's "unknown
        // method" from a 404 returned by a server that doesn't host the MCP
        // endpoint at all. The rule arrived with this revision, so legacy
        // traffic keeps 2025-03-26's plain 200 + JSON-RPC error; the body is
        // the same either way.
        Some(-32601) if is_modern => StatusCode::NOT_FOUND,
        // An unsupported protocol version is 400 Bad Request with the -32022
        // body (ADR row V2 — was a named GAP, fixed at U2).
        Some(ERR_UNSUPPORTED_PROTOCOL_VERSION) => StatusCode::BAD_REQUEST,
        // A modern request missing a required _meta field is 400 with the
        // -32602 body (ADR row S2 — was a named GAP, fixed at U2).
        Some(ERR_INVALID_PARAMS) => StatusCode::BAD_REQUEST,
        // Invalid request shape rejected before dispatch — an id-less request
        // method or an explicit null id, both answered under a null id — is
        // HTTP 400, matching the non-object-body convention. An id-bearing
        // -32600 (a notification method carrying an id) keeps 200 for the
        // dual window (UNRESOLVED U-4).
        Some(ERR_INVALID_REQUEST) if res["id"].is_null() => StatusCode::BAD_REQUEST,
        _ => StatusCode::OK,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::headers::{decode_header_value, must_be_sent_plain};
    use crate::protocol::modern::CACHEABLE_RESULT_TTL_MS;
    use crate::protocol::request::{
        classify_request, META_CLIENT_CAPABILITIES, META_PROTOCOL_VERSION, META_SERVER_INFO,
        PROTOCOL_VERSION_LEGACY, PROTOCOL_VERSION_MODERN,
    };
    use crate::protocol::ProtocolMode;
    use crate::tools::{AgentState, AppState};
    use axum::extract::State;
    use base64::prelude::*;

    fn test_app_state(api_token: Option<String>) -> Arc<AppState> {
        Arc::new(AppState {
            agent_state: tokio::sync::Mutex::new(AgentState::test_state()),
            invoke_lock: tokio::sync::Mutex::new(()),
            api_token,
            protocol_mode: ProtocolMode::Dual,
            idempotency: crate::idempotency::Ledger::in_memory(),
            daemon_mode: false,
        })
    }

    fn headers_with_origin(origin: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("origin", origin.parse().unwrap());
        h
    }

    /// Classify + dispatch, the way both real entrypoints do. Era is a caller
    /// decision now, so the handler tests make it the same way stdio does.
    async fn dispatch(state: Arc<AppState>, request: Value) -> Option<Value> {
        let era = classify_request(state.protocol_mode, &request);
        protocol::handle_jsonrpc_request(state, request, era).await
    }

    /// Drive `handle_mcp` the way axum does: serialized body bytes, with
    /// `content-type: application/json` supplied unless the test already set
    /// one (the content-type gate is under test elsewhere).
    async fn post_mcp_with_state(
        state: Arc<AppState>,
        mut headers: HeaderMap,
        request: &Value,
    ) -> axum::response::Response {
        if !headers.contains_key(axum::http::header::CONTENT_TYPE) {
            headers.insert(
                axum::http::header::CONTENT_TYPE,
                "application/json".parse().unwrap(),
            );
        }
        let body = Bytes::from(serde_json::to_vec(request).unwrap());
        handle_mcp(State(state), headers, body).await
    }

    // --- origin_allowed: DNS-rebinding guard ---

    #[test]
    fn origin_absent_is_allowed() {
        assert!(origin_allowed(&HeaderMap::new()));
    }

    #[test]
    fn origin_localhost_is_allowed_any_scheme_and_port() {
        assert!(origin_allowed(&headers_with_origin(
            "http://localhost:3000"
        )));
        assert!(origin_allowed(&headers_with_origin("https://localhost")));
        assert!(origin_allowed(&headers_with_origin(
            "http://127.0.0.1:9999"
        )));
    }

    #[test]
    fn origin_ipv6_loopback_is_allowed() {
        assert!(origin_allowed(&headers_with_origin("http://[::1]:8080")));
        assert!(origin_allowed(&headers_with_origin("http://[::1]")));
    }

    #[test]
    fn origin_host_comparison_is_case_insensitive() {
        assert!(origin_allowed(&headers_with_origin(
            "http://LOCALHOST:3000"
        )));
        assert!(origin_allowed(&headers_with_origin("HTTP://LocalHost")));
    }

    #[test]
    fn origin_null_is_rejected() {
        // `Origin: null` is what a sandboxed iframe or a redirected
        // cross-origin request sends. It names no host, so it is not loopback.
        assert!(!origin_allowed(&headers_with_origin("null")));
    }

    #[test]
    fn origin_untrusted_host_is_rejected() {
        assert!(!origin_allowed(&headers_with_origin(
            "https://evil.example.com"
        )));
        // A host merely *containing* a loopback label is still untrusted.
        assert!(!origin_allowed(&headers_with_origin(
            "https://localhost.evil.example.com"
        )));
    }

    #[test]
    fn forbidden_origin_body_is_an_idless_jsonrpc_error() {
        let body = forbidden_origin_body();
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["id"], Value::Null);
        let code = body["error"]["code"].as_i64().unwrap();
        assert!(
            (-32019..=-32000).contains(&code),
            "code {code} not in implementation-defined range"
        );
    }

    // --- notifications/initialized carrying an id must error, not succeed ---

    #[tokio::test]
    async fn notifications_initialized_with_id_is_invalid_request() {
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "id": 7
        });
        let response = dispatch(state, request).await.unwrap();
        assert_eq!(response["error"]["code"], -32600);
        assert_eq!(response["id"], 7);
    }

    #[tokio::test]
    async fn notifications_initialized_without_id_returns_none() {
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        assert!(dispatch(state, request).await.is_none());
    }

    // --- handle_mcp: transport-level behavior ---

    // --- era classification ---

    fn modern_meta() -> Value {
        json!({
            META_PROTOCOL_VERSION: PROTOCOL_VERSION_MODERN,
            META_CLIENT_CAPABILITIES: {},
        })
    }

    #[test]
    fn classify_era_reads_modern_meta() {
        let params = json!({ "_meta": modern_meta() });
        assert_eq!(
            classify_era(ProtocolMode::Dual, "tools/list", &params),
            RequestEra::Modern {
                version: PROTOCOL_VERSION_MODERN.to_string()
            }
        );
    }

    #[test]
    fn classify_era_treats_declared_legacy_version_as_modern_transport() {
        // A client that declares 2025-03-26 in _meta is speaking the modern
        // per-request shape about a version we support, so it is not Unsupported.
        let params = json!({ "_meta": { META_PROTOCOL_VERSION: PROTOCOL_VERSION_LEGACY } });
        assert_eq!(
            classify_era(ProtocolMode::Dual, "tools/list", &params),
            RequestEra::Modern {
                version: PROTOCOL_VERSION_LEGACY.to_string()
            }
        );
    }

    #[test]
    fn classify_era_without_meta_is_legacy() {
        assert_eq!(
            classify_era(ProtocolMode::Dual, "initialize", &json!({})),
            RequestEra::Legacy
        );
        assert_eq!(
            classify_era(ProtocolMode::Dual, "tools/list", &json!({})),
            RequestEra::Legacy
        );
    }

    #[test]
    fn classify_era_bare_discover_probe_is_modern() {
        assert_eq!(
            classify_era(ProtocolMode::Dual, "server/discover", &json!({})),
            RequestEra::Modern {
                version: PROTOCOL_VERSION_MODERN.to_string()
            }
        );
    }

    #[test]
    fn classify_era_unknown_version_is_unsupported() {
        let params = json!({ "_meta": { META_PROTOCOL_VERSION: "1900-01-01" } });
        assert_eq!(
            classify_era(ProtocolMode::Dual, "tools/list", &params),
            RequestEra::Unsupported {
                requested: "1900-01-01".to_string()
            }
        );
    }

    // --- server/discover ---

    #[tokio::test]
    async fn server_discover_returns_supported_versions_and_capabilities() {
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "id": "discover-1",
            "method": "server/discover",
            "params": { "_meta": modern_meta() }
        });
        let response = dispatch(state, request).await.unwrap();
        let result = &response["result"];

        assert_eq!(response["id"], "discover-1");
        assert_eq!(result["resultType"], "complete");
        assert_eq!(
            result["supportedVersions"],
            json!([PROTOCOL_VERSION_MODERN, PROTOCOL_VERSION_LEGACY])
        );
        assert!(result["capabilities"]["tools"].is_object());
        assert_eq!(result["_meta"][META_SERVER_INFO]["name"], "layr0-mcp");
        assert!(result["instructions"].is_string());
    }

    #[tokio::test]
    async fn server_discover_answers_a_bare_probe() {
        // The stdio backward-compatibility probe may arrive with no params.
        let state = test_app_state(None);
        let request = json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover" });
        let response = dispatch(state, request).await.unwrap();
        assert_eq!(response["result"]["resultType"], "complete");
        assert!(response["result"]["supportedVersions"].is_array());
    }

    // --- modern envelope on ordinary methods ---

    #[tokio::test]
    async fn modern_tools_list_carries_result_type_and_server_info() {
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/list",
            "params": { "_meta": modern_meta() }
        });
        let response = dispatch(state, request).await.unwrap();
        let result = &response["result"];

        assert_eq!(result["resultType"], "complete");
        assert_eq!(
            result["_meta"][META_SERVER_INFO]["version"],
            env!("CARGO_PKG_VERSION")
        );
        assert!(
            result["tools"].as_array().is_some_and(|t| !t.is_empty()),
            "modern tools/list must still return the tool list"
        );
    }

    #[tokio::test]
    async fn modern_meta_preserves_client_supplied_meta_keys() {
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/list",
            "params": { "_meta": modern_meta() }
        });
        let response = dispatch(state, request).await.unwrap();
        // serverInfo is added, and it is the only _meta key we inject.
        let meta = response["result"]["_meta"].as_object().unwrap();
        assert_eq!(meta.len(), 1);
        assert!(meta.contains_key(META_SERVER_INFO));
    }

    // --- cacheability metadata (2026-07-28 CacheableResult) ---

    #[tokio::test]
    async fn modern_tools_list_carries_cacheability_metadata() {
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/list",
            "params": { "_meta": modern_meta() }
        });
        let response = dispatch(state, request).await.unwrap();
        let result = &response["result"];
        assert_eq!(result["ttlMs"], CACHEABLE_RESULT_TTL_MS);
        assert_eq!(result["cacheScope"], "public");
    }

    #[tokio::test]
    async fn modern_server_discover_carries_cacheability_metadata() {
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "server/discover",
            "params": { "_meta": modern_meta() }
        });
        let response = dispatch(state, request).await.unwrap();
        let result = &response["result"];
        assert_eq!(result["ttlMs"], CACHEABLE_RESULT_TTL_MS);
        assert_eq!(result["cacheScope"], "public");
    }

    #[tokio::test]
    async fn legacy_tools_list_has_no_cacheability_metadata() {
        let state = test_app_state(None);
        let request = json!({ "jsonrpc": "2.0", "method": "tools/list", "id": 22 });
        let response = dispatch(state, request).await.unwrap();
        let result = response["result"].as_object().unwrap();
        assert!(!result.contains_key("ttlMs"));
        assert!(!result.contains_key("cacheScope"));
    }

    #[tokio::test]
    async fn modern_tools_call_does_not_carry_cacheability_metadata() {
        // Cacheability applies to tools/list and server/discover only —
        // tools/call results are per-invocation and must never be cached.
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/call",
            "params": { "_meta": modern_meta(), "name": "layr0_create_identity", "arguments": {} }
        });
        let response = dispatch(state, request).await.unwrap();
        let result = response["result"].as_object().unwrap();
        assert!(!result.contains_key("ttlMs"));
        assert!(!result.contains_key("cacheScope"));
    }

    #[tokio::test]
    async fn modern_tools_list_is_sorted_and_deterministic_across_calls() {
        let state = test_app_state(None);
        let request = || {
            json!({
                "jsonrpc": "2.0",
                "id": 24,
                "method": "tools/list",
                "params": { "_meta": modern_meta() }
            })
        };
        let first = dispatch(state.clone(), request()).await.unwrap();
        let second = dispatch(state, request()).await.unwrap();
        assert_eq!(
            first, second,
            "consecutive tools/list calls must be byte-identical"
        );

        let names: Vec<&str> = first["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        let mut sorted_names = names.clone();
        sorted_names.sort();
        assert_eq!(names, sorted_names, "tools/list must be sorted by name");
    }

    // --- unsupported version ---

    #[tokio::test]
    async fn unsupported_version_returns_32022_with_supported_list() {
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/list",
            "params": { "_meta": {
                META_PROTOCOL_VERSION: "1900-01-01",
                META_CLIENT_CAPABILITIES: {},
            }}
        });
        let response = dispatch(state, request).await.unwrap();

        assert_eq!(response["id"], 9);
        assert_eq!(response["error"]["code"], -32022);
        assert_eq!(
            response["error"]["data"]["supported"],
            json!([PROTOCOL_VERSION_MODERN, PROTOCOL_VERSION_LEGACY])
        );
        assert_eq!(response["error"]["data"]["requested"], "1900-01-01");
        assert!(response.get("result").is_none());
    }

    #[tokio::test]
    async fn unsupported_version_is_rejected_even_for_discover() {
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "server/discover",
            "params": { "_meta": { META_PROTOCOL_VERSION: "2099-01-01" } }
        });
        let response = dispatch(state, request).await.unwrap();
        assert_eq!(response["error"]["code"], -32022);
    }

    // --- required per-request _meta fields ---

    #[tokio::test]
    async fn modern_request_without_client_capabilities_is_invalid_params() {
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/list",
            "params": { "_meta": { META_PROTOCOL_VERSION: PROTOCOL_VERSION_MODERN } }
        });
        let response = dispatch(state, request).await.unwrap();
        assert_eq!(response["error"]["code"], -32602);
        assert_eq!(response["id"], 11);
    }

    // --- legacy responses must not drift ---

    #[tokio::test]
    async fn legacy_initialize_is_byte_identical() {
        let state = test_app_state(None);
        let request = json!({ "jsonrpc": "2.0", "method": "initialize", "id": 1 });
        let response = dispatch(state, request).await.unwrap();

        assert_eq!(
            response,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": { "name": "layr0-mcp", "version": env!("CARGO_PKG_VERSION") },
                    "capabilities": { "tools": {} },
                    "instructions": crate::protocol::legacy::INSTRUCTIONS_STANDALONE
                }
            })
        );
    }

    #[tokio::test]
    async fn legacy_tools_list_has_no_modern_envelope() {
        let state = test_app_state(None);
        let request = json!({ "jsonrpc": "2.0", "method": "tools/list", "id": 2 });
        let response = dispatch(state, request).await.unwrap();
        let result = response["result"].as_object().unwrap();

        assert!(!result.contains_key("resultType"));
        assert!(!result.contains_key("_meta"));
        assert_eq!(
            result.len(),
            1,
            "legacy tools/list result is {{tools}} only"
        );
    }

    #[tokio::test]
    async fn modern_era_unknown_method_still_errors_32601() {
        // Methods removed in 2026-07-28 (ping, logging/setLevel) stay unknown.
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "ping",
            "params": { "_meta": modern_meta() }
        });
        let response = dispatch(state, request).await.unwrap();
        assert_eq!(response["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn handle_mcp_rejects_untrusted_origin_with_403() {
        let state = test_app_state(None);
        let headers = headers_with_origin("https://evil.example.com");
        let request = json!({ "jsonrpc": "2.0", "method": "initialize", "id": 1 });

        let response = post_mcp_with_state(state, headers, &request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn handle_mcp_notification_gets_202_with_empty_body() {
        let state = test_app_state(None);
        let request = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });

        let response = post_mcp_with_state(state, HeaderMap::new(), &request).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(body.is_empty(), "notification response body must be empty");
    }

    // ---------------------------------------------------------------------
    // Streamable HTTP request-metadata header enforcement (GHST-1097)
    // ---------------------------------------------------------------------

    fn headers_with(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    async fn post_mcp(headers: HeaderMap, request: Value) -> axum::response::Response {
        let state = test_app_state(None);
        post_mcp_with_state(state, headers, &request).await
    }

    async fn body_of(response: axum::response::Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    // --- item 1: MCP-Protocol-Version header ---

    #[tokio::test]
    async fn protocol_version_header_matching_body_succeeds() {
        let request = json!({
            "jsonrpc": "2.0", "id": 20, "method": "tools/list",
            "params": { "_meta": modern_meta() }
        });
        let headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/list"),
        ]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn protocol_version_header_mismatching_body_is_400_32020() {
        let request = json!({
            "jsonrpc": "2.0", "id": 21, "method": "tools/list",
            "params": { "_meta": modern_meta() }
        });
        let headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_LEGACY),
            ("mcp-method", "tools/list"),
        ]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_of(response).await;
        assert_eq!(body["error"]["code"], -32020);
        assert_eq!(body["id"], 21);
    }

    #[tokio::test]
    async fn protocol_version_header_absent_with_modern_body_is_mismatch() {
        let request = json!({
            "jsonrpc": "2.0", "id": 22, "method": "tools/list",
            "params": { "_meta": modern_meta() }
        });
        let headers = headers_with(&[("mcp-method", "tools/list")]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32020);
    }

    #[tokio::test]
    async fn protocol_version_header_absent_with_legacy_body_is_treated_as_legacy() {
        let request = json!({ "jsonrpc": "2.0", "id": 23, "method": "tools/list" });
        let response = post_mcp(HeaderMap::new(), request).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    // --- item 2: Mcp-Method header ---

    #[tokio::test]
    async fn mcp_method_header_mismatching_body_is_400_32020() {
        let request = json!({
            "jsonrpc": "2.0", "id": 24, "method": "tools/list",
            "params": { "_meta": modern_meta() }
        });
        let headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/call"),
        ]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32020);
    }

    #[tokio::test]
    async fn mcp_method_header_required_on_modern_request() {
        let request = json!({
            "jsonrpc": "2.0", "id": 25, "method": "tools/list",
            "params": { "_meta": modern_meta() }
        });
        let headers = headers_with(&[("mcp-protocol-version", PROTOCOL_VERSION_MODERN)]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32020);
    }

    #[tokio::test]
    async fn mcp_method_header_not_required_on_legacy_request() {
        let request = json!({ "jsonrpc": "2.0", "id": 26, "method": "tools/list" });
        let response = post_mcp(HeaderMap::new(), request).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    // --- item 3: Mcp-Name header (modern tools/call only) ---

    #[tokio::test]
    async fn mcp_name_header_matching_body_succeeds_on_modern_tools_call() {
        let request = json!({
            "jsonrpc": "2.0", "id": 27, "method": "tools/call",
            "params": {
                "name": "layr0_create_identity",
                "arguments": {},
                "_meta": modern_meta(),
            }
        });
        let mut headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/call"),
        ]);
        headers.insert("mcp-name", "layr0_create_identity".parse().unwrap());
        let response = post_mcp(headers, request).await;
        assert_ne!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn mcp_name_header_mismatching_body_name_is_400_32020() {
        let request = json!({
            "jsonrpc": "2.0", "id": 28, "method": "tools/call",
            "params": {
                "name": "layr0_create_identity",
                "arguments": {},
                "_meta": modern_meta(),
            }
        });
        let mut headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/call"),
        ]);
        headers.insert("mcp-name", "some_other_tool".parse().unwrap());
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32020);
    }

    #[tokio::test]
    async fn mcp_name_header_missing_on_modern_tools_call_is_400_32020() {
        let request = json!({
            "jsonrpc": "2.0", "id": 29, "method": "tools/call",
            "params": {
                "name": "layr0_create_identity",
                "arguments": {},
                "_meta": modern_meta(),
            }
        });
        let headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/call"),
        ]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32020);
    }

    #[tokio::test]
    async fn mcp_name_header_not_required_on_modern_non_tools_call() {
        let request = json!({
            "jsonrpc": "2.0", "id": 30, "method": "tools/list",
            "params": { "_meta": modern_meta() }
        });
        let headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/list"),
        ]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    // --- item 4: non-ASCII base64 sentinel encoding ---

    #[tokio::test]
    async fn mcp_name_header_accepts_base64_sentinel_encoding() {
        // A tool name outside the header-safe set is only reachable through
        // the sentinel, so this is the encoding's reason to exist. Header
        // validation must decode it and match it against the body name; the
        // call itself then fails on the unknown tool, which is not our concern
        // here — only that it was not rejected at 400.
        let name = "layr0_créer_identité";
        let encoded = format!("=?base64?{}?=", BASE64_STANDARD.encode(name));
        let request = json!({
            "jsonrpc": "2.0", "id": 31, "method": "tools/call",
            "params": {
                "name": name,
                "arguments": {},
                "_meta": modern_meta(),
            }
        });
        let mut headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/call"),
        ]);
        headers.insert("mcp-name", encoded.parse().unwrap());
        let response = post_mcp(headers, request).await;
        assert_ne!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn mcp_name_header_malformed_base64_sentinel_is_400_32020() {
        let request = json!({
            "jsonrpc": "2.0", "id": 32, "method": "tools/call",
            "params": {
                "name": "layr0_create_identity",
                "arguments": {},
                "_meta": modern_meta(),
            }
        });
        let mut headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/call"),
        ]);
        headers.insert(
            "mcp-name",
            "=?base64?not-valid-base64!!!?=".parse().unwrap(),
        );
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32020);
    }

    #[tokio::test]
    async fn mcp_name_header_sentinel_wrapping_plain_ascii_is_400_32020() {
        // "layr0_create_identity" is representable as a plain header value, so
        // wrapping it in the sentinel is a non-conforming encoding that hides
        // the value from every intermediary. Reject rather than decode.
        let request = json!({
            "jsonrpc": "2.0", "id": 37, "method": "tools/call",
            "params": {
                "name": "layr0_create_identity",
                "arguments": {},
                "_meta": modern_meta(),
            }
        });
        let mut headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/call"),
        ]);
        let encoded = format!(
            "=?base64?{}?=",
            BASE64_STANDARD.encode("layr0_create_identity")
        );
        headers.insert("mcp-name", encoded.parse().unwrap());
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32020);
    }

    #[tokio::test]
    async fn mcp_name_header_sentinel_decoding_to_invalid_utf8_is_400_32020() {
        let request = json!({
            "jsonrpc": "2.0", "id": 38, "method": "tools/call",
            "params": {
                "name": "layr0_create_identity",
                "arguments": {},
                "_meta": modern_meta(),
            }
        });
        let mut headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/call"),
        ]);
        // 0xFF is valid base64 payload but never valid UTF-8.
        let encoded = format!("=?base64?{}?=", BASE64_STANDARD.encode([0xFFu8, 0xFE]));
        headers.insert("mcp-name", encoded.parse().unwrap());
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32020);
    }

    #[test]
    fn sentinel_is_required_only_for_values_that_cannot_ride_in_the_clear() {
        // Plain-representable values must be sent plain...
        assert!(must_be_sent_plain("get_weather"));
        assert!(must_be_sent_plain("file:///projects/app/config.json"));
        // ...but these three cases are exactly why the sentinel exists, and
        // are the spec's own §Value Encoding examples.
        assert!(!must_be_sent_plain("Hello, 世界")); // non-ASCII
        assert!(!must_be_sent_plain(" padded ")); // leading/trailing space
        assert!(!must_be_sent_plain("line1\nline2")); // control character
        assert!(!must_be_sent_plain("=?base64?literal?=")); // sentinel-shaped
    }

    #[test]
    fn decode_header_value_round_trips_values_that_need_the_sentinel() {
        for original in [
            "Hello, 世界",
            " padded ",
            "line1\nline2",
            "=?base64?literal?=",
        ] {
            let encoded = format!("=?base64?{}?=", BASE64_STANDARD.encode(original));
            assert_eq!(
                decode_header_value(&encoded).as_deref(),
                Some(original),
                "sentinel-encoded {original:?} must decode back to itself"
            );
        }
    }

    // --- duplicate metadata headers (header smuggling) ---

    #[tokio::test]
    async fn duplicated_metadata_header_is_400_32020() {
        // Two values for one metadata header let an intermediary reading the
        // first disagree with a server reading the last. Reject the request
        // rather than pick a side.
        for name in ["mcp-protocol-version", "mcp-method", "mcp-name"] {
            let request = json!({
                "jsonrpc": "2.0", "id": 39, "method": "tools/call",
                "params": {
                    "name": "layr0_create_identity",
                    "arguments": {},
                    "_meta": modern_meta(),
                }
            });
            let mut headers = headers_with(&[
                ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
                ("mcp-method", "tools/call"),
            ]);
            headers.insert("mcp-name", "layr0_create_identity".parse().unwrap());
            // `append` adds a second value rather than replacing the first.
            let header_name = axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap();
            headers.append(header_name, "layr0_create_identity".parse().unwrap());

            let response = post_mcp(headers, request).await;
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "duplicated {name} must be rejected"
            );
            assert_eq!(body_of(response).await["error"]["code"], -32020);
        }
    }

    // --- malformed (non-UTF8) header values ---

    #[tokio::test]
    async fn malformed_protocol_version_and_method_header_values_are_400_32020() {
        for name in ["mcp-protocol-version", "mcp-method"] {
            let request = json!({
                "jsonrpc": "2.0", "id": 40, "method": "tools/list",
                "params": { "_meta": modern_meta() }
            });
            let mut headers = headers_with(&[
                ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
                ("mcp-method", "tools/list"),
            ]);
            // Latin-1 bytes are a legal HeaderValue but not valid UTF-8, so
            // the value cannot be read as a string to compare against.
            let header_name = axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap();
            headers.insert(
                header_name,
                axum::http::HeaderValue::from_bytes(&[0xC0, 0xAF]).unwrap(),
            );

            let response = post_mcp(headers, request).await;
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "malformed {name} must be rejected"
            );
            assert_eq!(body_of(response).await["error"]["code"], -32020);
        }
    }

    #[tokio::test]
    async fn malformed_sentinel_in_protocol_version_header_is_400_32020() {
        let request = json!({
            "jsonrpc": "2.0", "id": 41, "method": "tools/list",
            "params": { "_meta": modern_meta() }
        });
        let mut headers = headers_with(&[("mcp-method", "tools/list")]);
        headers.insert(
            "mcp-protocol-version",
            "=?base64?not-valid-base64!!!?=".parse().unwrap(),
        );
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32020);
    }

    // --- silent-downgrade guard: header present, body legacy ---

    #[tokio::test]
    async fn protocol_version_header_with_legacy_body_is_400_32020() {
        // A proxy that strips `params._meta` would leave exactly this shape.
        // Serving it as legacy would silently downgrade a modern client.
        let request = json!({ "jsonrpc": "2.0", "id": 42, "method": "tools/list" });
        let headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/list"),
        ]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32020);
    }

    #[tokio::test]
    async fn bogus_protocol_version_header_with_legacy_body_is_400_32020() {
        // Same guard, with a version we do not serve in the header: the body
        // still declares nothing, so this is a mismatch, not -32022.
        let request = json!({ "jsonrpc": "2.0", "id": 43, "method": "tools/list" });
        let headers = headers_with(&[
            ("mcp-protocol-version", "1999-01-01"),
            ("mcp-method", "tools/list"),
        ]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32020);
    }

    #[tokio::test]
    async fn unsupported_body_version_answers_32022_not_header_mismatch() {
        // The body named a version we do not implement; the header agrees with
        // it. -32022 names what we do support, so it wins over -32020.
        let request = json!({
            "jsonrpc": "2.0", "id": 44, "method": "tools/list",
            "params": { "_meta": {
                META_PROTOCOL_VERSION: "1999-01-01",
                META_CLIENT_CAPABILITIES: {},
            }}
        });
        let headers = headers_with(&[
            ("mcp-protocol-version", "1999-01-01"),
            ("mcp-method", "tools/list"),
        ]);
        let response = post_mcp(headers, request).await;
        assert_eq!(body_of(response).await["error"]["code"], -32022);
    }

    // --- GAP fixes (ADR §1.8): protocol errors carry the spec's HTTP status ---

    #[tokio::test]
    async fn unsupported_version_over_http_is_400_with_32022_body() {
        // ADR row V2 (was GAP): -32022 must ride an HTTP 400, not a 200.
        let request = json!({
            "jsonrpc": "2.0", "id": 45, "method": "tools/list",
            "params": { "_meta": {
                META_PROTOCOL_VERSION: "1999-01-01",
                META_CLIENT_CAPABILITIES: {},
            }}
        });
        let response = post_mcp(HeaderMap::new(), request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32022);
    }

    #[tokio::test]
    async fn missing_client_capabilities_over_http_is_400_with_32602_body() {
        // ADR row S2 (was GAP): a modern request missing a required _meta
        // field is 400 Bad Request with the -32602 body.
        let request = json!({
            "jsonrpc": "2.0", "id": 46, "method": "tools/list",
            "params": { "_meta": { META_PROTOCOL_VERSION: PROTOCOL_VERSION_MODERN } }
        });
        let headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/list"),
        ]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_of(response).await["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn explicit_null_id_is_rejected_as_invalid_request() {
        // ADR row M2 (was GAP): a request ID MUST NOT be null. `"id": null`
        // is not a notification (the member is present) and not an id to
        // answer under — it is an invalid request, rejected without dispatch.
        let request = json!({ "jsonrpc": "2.0", "id": null, "method": "tools/list" });
        let response = post_mcp(HeaderMap::new(), request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_of(response).await;
        assert_eq!(body["error"]["code"], -32600);
        assert_eq!(body["id"], Value::Null);
        assert!(body.get("result").is_none());
    }

    #[tokio::test]
    async fn wrong_content_type_is_rejected_before_parse() {
        // ADR §1.8 gap 4: the content-type gate runs before JSON parsing and
        // answers with the frozen error shape, not a framework body.
        let state = test_app_state(None);
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            "text/plain".parse().unwrap(),
        );
        let body = Bytes::from_static(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
        let response = handle_mcp(State(state), headers, body).await;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let body = body_of(response).await;
        assert_eq!(body["error"]["code"], -32600);
        assert_eq!(body["id"], Value::Null);
    }

    #[tokio::test]
    async fn missing_content_type_is_rejected_before_parse() {
        let state = test_app_state(None);
        let body = Bytes::from_static(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
        let response = handle_mcp(State(state), HeaderMap::new(), body).await;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(body_of(response).await["error"]["code"], -32600);
    }

    #[tokio::test]
    async fn json_content_type_with_charset_parameter_is_accepted() {
        let state = test_app_state(None);
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            "application/json; charset=utf-8".parse().unwrap(),
        );
        let body = Bytes::from_static(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
        let response = handle_mcp(State(state), headers, body).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn oversize_body_is_rejected_with_frozen_error_before_parse() {
        // ADR §1.8 gap 4: the size bound runs before JSON parsing. The body
        // here is valid JSON — it must never be parsed or dispatched.
        let state = test_app_state(None);
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        let padding = "x".repeat(MAX_BODY_BYTES);
        let oversize = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{{\"pad\":\"{padding}\"}}}}"
        );
        let response = handle_mcp(State(state), headers, Bytes::from(oversize)).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = body_of(response).await;
        assert_eq!(body["error"]["code"], -32600);
        assert_eq!(body["id"], Value::Null);
    }

    #[tokio::test]
    async fn malformed_json_is_400_with_frozen_parse_error() {
        // Framework-shaped extractor errors must not escape: a body that is
        // not JSON gets the same -32700 shape the stdio transport emits.
        let state = test_app_state(None);
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        let body = Bytes::from_static(b"{ not json");
        let response = handle_mcp(State(state), headers, body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_of(response).await;
        assert_eq!(body["error"]["code"], -32700);
        assert_eq!(body["id"], Value::Null);
    }

    #[tokio::test]
    async fn unauthorized_body_is_idless_and_precedes_parse() {
        // Auth runs before the body is parsed (R14), so the 401 body cannot
        // echo a request id — and must be produced even for a non-JSON body.
        let state = test_app_state(Some("a".repeat(64)));
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        let body = Bytes::from_static(b"{ not json");
        let response = handle_mcp(State(state), headers, body).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = body_of(response).await;
        assert_eq!(body["error"]["code"], -32000);
        assert_eq!(body["id"], Value::Null);
    }

    // --- notifications: an id-less body never gets a JSON-RPC response ---

    #[tokio::test]
    async fn idless_request_method_is_rejected_400_32600() {
        // `tools/list` is a request method: sent id-less it would execute
        // with no way to signal success/failure, so it is rejected without
        // dispatch (adversary residual 1, PR #42).
        let request = json!({
            "jsonrpc": "2.0", "method": "tools/list",
            "params": { "_meta": { META_PROTOCOL_VERSION: PROTOCOL_VERSION_MODERN } }
        });
        let headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "tools/list"),
        ]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: Value = body_of(response).await;
        assert_eq!(body["error"]["code"], ERR_INVALID_REQUEST);
        assert!(body["id"].is_null());
    }

    #[tokio::test]
    async fn idless_unknown_request_method_is_rejected_400_32600() {
        let request = json!({ "jsonrpc": "2.0", "method": "ping" });
        let response = post_mcp(HeaderMap::new(), request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: Value = body_of(response).await;
        assert_eq!(body["error"]["code"], ERR_INVALID_REQUEST);
    }

    #[tokio::test]
    async fn idless_unknown_notification_is_202_empty() {
        // An unrecognized `notifications/*` method is still a notification:
        // silently dropped, 202, no body.
        let request = json!({ "jsonrpc": "2.0", "method": "notifications/whatever" });
        let response = post_mcp(HeaderMap::new(), request).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(body.is_empty());
    }

    // --- non-object bodies: batches and scalars ---

    #[tokio::test]
    async fn non_object_bodies_are_400_32600() {
        // 2026-07-28 carries one message per POST, so a 2025-03-26 batch array
        // is an invalid request rather than something to unpack.
        let bodies = [
            json!([{ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }]),
            json!([]),
            json!("tools/list"),
            json!(42),
        ];
        for body in bodies {
            let response = post_mcp(HeaderMap::new(), body.clone()).await;
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "body {body} must be rejected"
            );
            let parsed = body_of(response).await;
            assert_eq!(parsed["error"]["code"], -32600);
            assert_eq!(parsed["id"], Value::Null);
        }
    }

    // --- webhook shares the DNS-rebinding guard ---

    #[tokio::test]
    async fn webhook_rejects_untrusted_origin_with_403() {
        let state = test_app_state(None);
        let headers = headers_with_origin("https://evil.example.com");
        let status = handle_webhook(State(state), headers, Bytes::from_static(b"{}")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn webhook_without_origin_passes_the_origin_gate() {
        // Real relay traffic is server-to-server and sends no Origin. It may
        // still fail later on parse or HMAC — it must not fail at the gate.
        let state = test_app_state(None);
        let status =
            handle_webhook(State(state), HeaderMap::new(), Bytes::from_static(b"{}")).await;
        assert_ne!(status, StatusCode::FORBIDDEN);
    }

    // --- item 5: GET/DELETE on /mcp ---

    #[tokio::test]
    async fn get_and_delete_on_mcp_endpoint_are_405() {
        // handle_mcp_method_not_allowed is what build_router wires GET and
        // DELETE /mcp to (no GET/DELETE-specific branching), so calling it
        // directly exercises the same handler both HTTP methods reach.
        assert_eq!(
            handle_mcp_method_not_allowed().await,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    // --- item 6: unknown JSON-RPC method over HTTP is 404 in the modern era ---

    #[tokio::test]
    async fn legacy_unknown_method_over_http_stays_200_with_32601_body() {
        // The 404-for-unknown-method rule arrived with 2026-07-28. A legacy
        // client gets 2025-03-26's answer: HTTP 200 carrying the JSON-RPC
        // error, which is what its client library expects to parse.
        let request = json!({ "jsonrpc": "2.0", "id": 33, "method": "ping" });
        let response = post_mcp(HeaderMap::new(), request).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_of(response).await["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn unknown_method_over_http_is_404_in_modern_era() {
        let request = json!({
            "jsonrpc": "2.0", "id": 34, "method": "ping",
            "params": { "_meta": modern_meta() }
        });
        let headers = headers_with(&[
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "ping"),
        ]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(body_of(response).await["error"]["code"], -32601);
    }

    // --- item 7: Mcp-Session-Id / Last-Event-ID are ignored ---

    #[tokio::test]
    async fn session_id_and_last_event_id_headers_are_ignored_and_never_echoed() {
        let request = json!({ "jsonrpc": "2.0", "id": 35, "method": "tools/list" });
        let headers = headers_with(&[
            ("mcp-session-id", "some-stale-session-id"),
            ("last-event-id", "42"),
        ]);
        let response = post_mcp(headers, request).await;
        assert_eq!(response.status(), StatusCode::OK);

        let response_headers = response.headers().clone();
        assert!(
            response_headers.get("mcp-session-id").is_none(),
            "server must not mint or echo a session id"
        );
        let body = body_of(response).await;
        assert!(body["result"]["tools"].as_array().is_some());
    }

    // --- item 8: legacy traffic is completely unaffected (covered by the
    // pre-existing suite above running unchanged; this adds an explicit
    // no-headers-at-all smoke test for tools/call). ---

    #[tokio::test]
    async fn legacy_tools_call_with_no_transport_headers_is_unaffected() {
        let request = json!({
            "jsonrpc": "2.0", "id": 36, "method": "tools/call",
            "params": { "name": "layr0_create_identity", "arguments": {} }
        });
        let response = post_mcp(HeaderMap::new(), request).await;
        assert_ne!(response.status(), StatusCode::BAD_REQUEST);
        assert_ne!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn handle_mcp_regular_request_gets_200_with_json_body() {
        let state = test_app_state(None);
        let request = json!({ "jsonrpc": "2.0", "method": "initialize", "id": 1 });

        let response = post_mcp_with_state(state, HeaderMap::new(), &request).await;
        assert_eq!(response.status(), StatusCode::OK);

        let parsed = body_of(response).await;
        assert_eq!(parsed["id"], 1);
        assert_eq!(parsed["result"]["serverInfo"]["name"], "layr0-mcp");
    }
}
