//! Frozen JSON-RPC error bodies and codes (MCP 2026-07-28).
//!
//! Every error the protocol layer can emit is built here, so both transports
//! answer with the same frozen shape and no framework-generated error body
//! ever reaches a client.

use serde_json::{json, Value};

/// `UnsupportedProtocolVersionError` (MCP 2026-07-28 §Error Codes).
pub(crate) const ERR_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;
/// JSON-RPC `Invalid params` — used for a modern request missing a required
/// `_meta` field.
pub(crate) const ERR_INVALID_PARAMS: i64 = -32602;

/// `HeaderMismatch` (MCP 2026-07-28 Streamable HTTP §Request Metadata /
/// §Server Validation) — a Streamable HTTP request-metadata header
/// (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`) is missing, malformed,
/// or disagrees with the corresponding request body field.
pub(crate) const ERR_HEADER_MISMATCH: i64 = -32020;
/// JSON-RPC `Invalid Request` — malformed request shape (wrong body type,
/// id-less request method, id-carrying notification, null request id).
pub(crate) const ERR_INVALID_REQUEST: i64 = -32600;
/// JSON-RPC `Parse error` — the body/line was not valid JSON at all.
pub(crate) const ERR_PARSE: i64 = -32700;
/// JSON-RPC `Method not found` — unknown RPC method.
pub(crate) const ERR_METHOD_NOT_FOUND: i64 = -32601;

/// The JSON-RPC body a POST or stdio line must not be: an array (a
/// 2025-03-26 batch — this revision carries exactly one message per POST,
/// 2026-07-28 Streamable HTTP §Sending Messages), a string, a number, or any
/// other non-object.
pub(crate) fn invalid_request_body() -> Value {
    json!({
        "jsonrpc": "2.0",
        "error": {
            "code": ERR_INVALID_REQUEST,
            "message": "invalid request: body must be a single JSON-RPC request or notification object"
        },
        "id": null
    })
}

/// An id-less `-32600` invalid-request error with a caller-supplied message —
/// the shape shared by every request the server refuses before it can trust
/// the request's own id (null id, oversize body, wrong content type).
pub(crate) fn invalid_request_error(message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "error": { "code": ERR_INVALID_REQUEST, "message": message.into() },
        "id": null
    })
}

/// The `-32700` parse-error body both transports answer non-JSON input with.
pub(crate) fn parse_error_body(err: impl std::fmt::Display) -> Value {
    json!({
        "jsonrpc": "2.0",
        "error": { "code": ERR_PARSE, "message": format!("parse error: {err}") },
        "id": null
    })
}

/// A `-32020` HeaderMismatch body echoing the request's id.
pub(crate) fn header_mismatch_body(id: &Value, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "error": { "code": ERR_HEADER_MISMATCH, "message": message.into() },
        "id": id.clone()
    })
}

/// The JSON-RPC error body accompanying a 403 from the DNS-rebinding guard.
/// The spec allows the 403 body to be a JSON-RPC error response with no `id`
/// (2026-07-28 Streamable HTTP §Security & Endpoint).
pub(crate) fn forbidden_origin_body() -> Value {
    json!({
        "jsonrpc": "2.0",
        "error": { "code": -32000, "message": "forbidden: untrusted Origin header" },
        "id": null
    })
}

/// The JSON-RPC error body accompanying a 401 from the bearer-token gate.
/// Authentication runs before the body is parsed (plan R14), so no request id
/// is available to echo.
pub(crate) fn unauthorized_body() -> Value {
    json!({
        "jsonrpc": "2.0",
        "error": { "code": -32000, "message": "unauthorized: missing or invalid bearer token" },
        "id": null
    })
}
