//! Modern (2026-07-28) result shaping: the stateless result envelope and the
//! `CacheableResult` fields.

use serde_json::{json, Value};

use super::request::{ProtocolMode, RequestEra, META_SERVER_INFO};

/// This server's `Implementation` object (name + version).
pub(crate) fn server_info() -> Value {
    json!({ "name": "layr0-mcp", "version": env!("CARGO_PKG_VERSION") })
}

/// The `server/discover` result body (without the modern envelope fields,
/// which [`finish_modern_result`] adds). `supportedVersions` follows the
/// operating mode: strict stateless mode advertises only 2026-07-28.
pub(crate) fn discover_result(mode: ProtocolMode) -> Value {
    json!({
        "supportedVersions": mode.supported_versions(),
        "capabilities": { "tools": {} },
        "instructions": "layr0 agent-to-agent identity and encrypted messaging. \
    Create an identity, discover a peer by DID, then send and receive end-to-end \
    encrypted messages.",
    })
}

/// Time-to-live, in milliseconds, that a modern client may cache the
/// `tools/list` and `server/discover` results for. Both results are
/// identical for every caller (no per-session or per-capability variation),
/// so 5 minutes balances staleness risk against avoiding a round trip on
/// every tool invocation.
pub(crate) const CACHEABLE_RESULT_TTL_MS: u64 = 300_000;

/// Stamp a modern `tools/list` or `server/discover` result with the
/// `CacheableResult` fields from the 2026-07-28 spec: `ttlMs` and
/// `cacheScope`. Both results are identical for every caller, so
/// `cacheScope` is always `"public"`. Only called for these two methods —
/// `tools/call` results are per-invocation and must not be cached.
///
/// A legacy-era result passes through untouched: `CacheableResult` does not
/// exist in 2025-03-26, so adding the fields there would be drift.
pub(crate) fn add_cacheable_result_fields(era: &RequestEra, mut result: Value) -> Value {
    if !matches!(era, RequestEra::Modern { .. }) {
        return result;
    }
    let Some(obj) = result.as_object_mut() else {
        return result;
    };
    obj.entry("ttlMs")
        .or_insert_with(|| json!(CACHEABLE_RESULT_TTL_MS));
    obj.entry("cacheScope").or_insert_with(|| json!("public"));
    result
}

/// Stamp a modern result with the fields every 2026-07-28 result carries:
/// the mandatory `resultType` and the recommended `_meta` serverInfo.
///
/// Existing keys are never overwritten — a handler that already set
/// `resultType` (e.g. a future `input_required` MRTR result) keeps its value.
pub(crate) fn finish_modern_result(mut result: Value) -> Value {
    let Some(obj) = result.as_object_mut() else {
        return result;
    };
    obj.entry("resultType").or_insert_with(|| json!("complete"));
    match obj.entry("_meta") {
        serde_json::map::Entry::Vacant(slot) => {
            slot.insert(json!({ META_SERVER_INFO: server_info() }));
        }
        serde_json::map::Entry::Occupied(mut slot) => {
            if let Some(meta) = slot.get_mut().as_object_mut() {
                meta.entry(META_SERVER_INFO).or_insert_with(server_info);
            }
        }
    }
    result
}
