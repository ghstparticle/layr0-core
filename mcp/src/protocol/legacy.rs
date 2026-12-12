//! Legacy (2025-03-26) compatibility boundary.
//!
//! Everything handshake-era lives here so that legacy removal (plan U8,
//! DEC-4) deletes this module and its call sites without touching tool
//! semantics. Legacy responses must never drift: no `resultType`, no
//! `_meta`, no cache fields, `initialize` byte-identical to the pre-2026
//! shape (ADR row P5).

use serde_json::{json, Value};

use super::request::PROTOCOL_VERSION_LEGACY;

/// The legacy `initialize` result, byte-identical to what this server
/// returned before 2026-07-28 support was added.
pub(crate) fn initialize_result() -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION_LEGACY,
        "serverInfo": { "name": "layr0-mcp", "version": env!("CARGO_PKG_VERSION") },
        "capabilities": { "tools": {} }
    })
}
