//! Streamable HTTP request-metadata header validation (MCP 2026-07-28
//! §Standard Request Headers, §Value Encoding, §Server Validation).
//!
//! HTTP-only by nature, but protocol policy rather than transport plumbing:
//! which headers are required, how the sentinel encoding decodes, and what
//! disagreement with the body means are all frozen-contract rules (ADR rows
//! H8–H12), so they live in the shared protocol core.

use axum::http::HeaderMap;
use base64::prelude::*;
use serde_json::Value;

use super::request::{RequestEra, META_PROTOCOL_VERSION};
use super::response::header_mismatch_body;

/// True when `value` is one a conforming client MUST have sent as a plain
/// header value rather than sentinel-wrapped, per MCP 2026-07-28 Streamable
/// HTTP §Value Encoding. Encoding is mandatory exactly when the value cannot
/// be carried safely in the clear, so a value is "plain-only" when all three
/// hold:
///
/// * every character is visible ASCII, space, or horizontal tab (RFC 9110
///   field-value characters), so nothing forces the escape hatch;
/// * it has no leading or trailing whitespace, which a header value would
///   otherwise lose to field-value trimming; and
/// * it is not itself shaped like the sentinel — a literal `=?base64?…?=`
///   value MUST be encoded, or a decoder could not tell it from a wrapper.
///
/// Wrapping such a value is rejected: the sentinel exists so that values
/// which cannot ride in the clear still reach the server, and using it for a
/// value that could have been sent plainly blinds every header-inspecting
/// intermediary between the client and us for no protocol benefit.
pub(crate) fn must_be_sent_plain(value: &str) -> bool {
    let field_value_safe = value.chars().all(|c| c == '\t' || (' '..='~').contains(&c));
    let padded = value.starts_with([' ', '\t']) || value.ends_with([' ', '\t']);
    let sentinel_shaped = value.starts_with("=?base64?") && value.ends_with("?=");

    field_value_safe && !padded && !sentinel_shaped
}

/// Decode a Streamable HTTP request-metadata header value, applying the
/// `=?base64?...?=` sentinel encoding (MCP 2026-07-28 Streamable HTTP §Value
/// Encoding) when present. A plain value is returned unchanged. Returns
/// `None` — a malformed header value — if the sentinel wrapper is present but
/// the inner payload is not valid base64, is not valid UTF-8 once decoded, or
/// decodes to a value [`must_be_sent_plain`] says never needed wrapping.
pub(crate) fn decode_header_value(raw: &str) -> Option<String> {
    match raw
        .strip_prefix("=?base64?")
        .and_then(|rest| rest.strip_suffix("?="))
    {
        Some(encoded) => {
            let bytes = BASE64_STANDARD.decode(encoded).ok()?;
            let decoded = String::from_utf8(bytes).ok()?;
            (!must_be_sent_plain(&decoded)).then_some(decoded)
        }
        None => Some(raw.to_string()),
    }
}

/// One request-metadata header's state, after reading and decoding it.
enum HeaderState {
    /// The header was not sent at all.
    Absent,
    /// The header was sent but could not be read as a decoded string —
    /// non-UTF8 bytes, or a `=?base64?...?=` sentinel wrapping invalid
    /// base64/UTF-8.
    Malformed,
    /// The header was sent and decoded successfully to this value.
    Present(String),
}

fn read_header(headers: &HeaderMap, name: &str) -> HeaderState {
    match headers.get(name) {
        None => HeaderState::Absent,
        Some(raw) => match raw.to_str().ok().and_then(decode_header_value) {
            Some(value) => HeaderState::Present(value),
            None => HeaderState::Malformed,
        },
    }
}

/// Enforce the Streamable HTTP request-metadata headers introduced by MCP
/// 2026-07-28 (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`) against the
/// already-classified [`RequestEra`] of the body — this is the seam
/// `classify_era` exists for, so era is decided once and reused rather than
/// re-sniffing `_meta` here.
///
/// Legacy requests (no modern `_meta`, no `MCP-Protocol-Version` header) are
/// unaffected by design: this server supports pre-2025-06-18 clients per the
/// spec's backward-compatibility allowance, so an absent header is treated as
/// `2025-03-26` traffic rather than rejected. A body that carries modern
/// `_meta` without the header, or a header that disagrees with the body, is
/// a `HeaderMismatch` — including the downgrade direction, where the
/// header is present but the body carries no `_meta` protocol version — with
/// one deliberate exception: a body declaring an *unsupported* version
/// (`RequestEra::Unsupported`) skips header comparison entirely so the
/// dispatcher's more actionable `-32022` (which names the supported
/// versions) wins over a less informative `-32020`. That
/// pairing means something between the client and us stripped `params._meta`,
/// and answering it as legacy would silently serve a modern client under the
/// older revision's rules.
///
/// Each of the three metadata headers may appear at most once. HTTP allows a
/// repeated field name, and the two values need not agree — an intermediary
/// that reads the first while we read the last is exactly the split-brain
/// §Server Validation exists to prevent — so a repeat is rejected outright
/// rather than resolved by picking one.
///
/// A bare `server/discover` (no `_meta`, no metadata headers) is exempt from
/// the required-header rules: it is the spec's backward-compatibility probe
/// and must succeed against a dual-era server exactly as it does on stdio.
/// Any metadata headers it DOES carry are still validated for consistency.
///
/// `Mcp-Session-Id` and `Last-Event-ID` are pre-2026-07-28 session/resumption
/// headers this revision removed; this function does not read them anywhere,
/// so they are implicitly ignored, matching the spec's "ignore, don't mint or
/// echo" guidance for a server that only implements this revision.
pub(crate) fn enforce_transport_headers(
    headers: &HeaderMap,
    era: &RequestEra,
    method: &str,
    params: &Value,
    id: &Value,
) -> Option<Value> {
    let modern_version = match era {
        RequestEra::Modern { version } => Some(version.as_str()),
        _ => None,
    };
    // Whether the BODY itself declared a protocol version. `server/discover`
    // may legitimately arrive bare (no `_meta`, no headers) — it is the
    // backward-compatibility probe and classifies Modern by exception — so
    // the modern REQUIRED-header rules apply only when the body actually
    // declared a version. Headers that are present are still validated for
    // consistency on every request.
    let body_declared_version = params
        .get("_meta")
        .and_then(|m| m.get(META_PROTOCOL_VERSION))
        .is_some();
    let requires_modern_headers = modern_version.is_some() && body_declared_version;

    // --- at most one of each metadata header ---
    for name in ["mcp-protocol-version", "mcp-method", "mcp-name"] {
        if headers.get_all(name).iter().count() > 1 {
            return Some(header_mismatch_body(
                id,
                format!("Header mismatch: {name} was sent more than once"),
            ));
        }
    }

    // --- MCP-Protocol-Version ---
    match read_header(headers, "mcp-protocol-version") {
        HeaderState::Present(hv) => match era {
            RequestEra::Modern { version } => {
                if hv != *version {
                    return Some(header_mismatch_body(
                        id,
                        format!(
                            "Header mismatch: MCP-Protocol-Version header value '{hv}' does not match body value '{version}'"
                        ),
                    ));
                }
            }
            RequestEra::Legacy => {
                return Some(header_mismatch_body(
                    id,
                    format!(
                        "Header mismatch: MCP-Protocol-Version header value '{hv}' is present but the request body declares no protocol version in params._meta"
                    ),
                ));
            }
            // The body named a version we do not implement. `-32022`, which
            // lists what we do support, is the more useful answer than a
            // mismatch, so let the dispatcher produce it.
            RequestEra::Unsupported { .. } => {}
        },
        HeaderState::Malformed => {
            return Some(header_mismatch_body(
                id,
                "Header mismatch: MCP-Protocol-Version header value is malformed",
            ));
        }
        HeaderState::Absent => {
            if requires_modern_headers {
                return Some(header_mismatch_body(
                    id,
                    "Header mismatch: modern request body declares a protocol version but the MCP-Protocol-Version header is missing",
                ));
            }
        }
    }

    // --- Mcp-Method ---
    match read_header(headers, "mcp-method") {
        HeaderState::Present(hv) => {
            if hv != method {
                return Some(header_mismatch_body(
                    id,
                    format!(
                        "Header mismatch: Mcp-Method header value '{hv}' does not match body value '{method}'"
                    ),
                ));
            }
        }
        HeaderState::Malformed => {
            return Some(header_mismatch_body(
                id,
                "Header mismatch: Mcp-Method header value is malformed",
            ));
        }
        HeaderState::Absent => {
            if requires_modern_headers {
                return Some(header_mismatch_body(
                    id,
                    "Header mismatch: modern request missing required Mcp-Method header",
                ));
            }
        }
    }

    // --- Mcp-Name (required on modern tools/call only) ---
    if requires_modern_headers && method == "tools/call" {
        let body_name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
        match read_header(headers, "mcp-name") {
            HeaderState::Present(hv) => {
                if hv != body_name {
                    return Some(header_mismatch_body(
                        id,
                        format!(
                            "Header mismatch: Mcp-Name header value '{hv}' does not match body value '{body_name}'"
                        ),
                    ));
                }
            }
            HeaderState::Malformed => {
                return Some(header_mismatch_body(
                    id,
                    "Header mismatch: Mcp-Name header value is malformed",
                ));
            }
            HeaderState::Absent => {
                return Some(header_mismatch_body(
                    id,
                    "Header mismatch: modern tools/call missing required Mcp-Name header",
                ));
            }
        }
    }

    None
}
