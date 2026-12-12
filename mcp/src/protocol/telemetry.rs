//! Bounded protocol adoption + safety telemetry (plan U10, GHST-1158;
//! plan R18; ADR §4 threat addendum).
//!
//! In-process aggregate counters over a **closed label set**: effective mode,
//! transport, protocol era, a small fixed client-family allowlist, the frozen
//! rejection classes, and legacy-handshake use. Every dimension below is an
//! enum or a fixed table — payloads, tool arguments, DIDs, tokens, raw
//! headers, and unbounded client strings never become labels, counter keys,
//! or log fields. The one free-form input read (the self-reported
//! `clientInfo.name`, S4) is collapsed into an allowlist bucket and the raw
//! string is dropped on the floor.
//!
//! Counters are process-local lock-free atomics (relaxed ordering — these are
//! statistics, not synchronization) and reset on restart; under the
//! one-owner-per-DID topology (ADR DEC-5) a process IS the deployment unit,
//! so process-local aggregation is the aggregation pipeline. Exposed on
//! `GET /status` and summarized to stderr (never stdout — T2 stdout purity).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use serde_json::{json, Value};

use super::request::RequestEra;

/// `_meta` key carrying the client's self-reported identity (S4). Read only
/// to derive the bounded family bucket; never stored or logged raw.
const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";

/// The fixed client-family allowlist. A self-reported client name that
/// case-insensitively contains one of these substrings lands in that bucket;
/// anything else collapses to `other`, and an absent/non-string name is
/// `none`. Growing this table is a code change, never a runtime effect —
/// that is what keeps the label set bounded against adversarial names.
const CLIENT_FAMILIES: [&str; 6] = [
    "claude",
    "cursor",
    "vscode",
    "windsurf",
    "goose",
    "inspector",
];
const FAMILY_OTHER: usize = CLIENT_FAMILIES.len();
const FAMILY_NONE: usize = CLIENT_FAMILIES.len() + 1;
const FAMILY_SLOTS: usize = CLIENT_FAMILIES.len() + 2;

/// The frozen rejection classes (ADR §1 error model). One counter per class;
/// no other rejection label can exist.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RejectionClass {
    /// `-32700` — the body/line was not JSON.
    ParseError,
    /// `-32600` — malformed envelope, non-object body, id-less request
    /// method, oversize body, wrong content type.
    InvalidShape,
    /// `-32602` — missing/malformed required `_meta` fields or params.
    InvalidParams,
    /// `-32022` — declared protocol version not served by this mode.
    UnsupportedVersion,
    /// `-32020` — transport metadata header missing/malformed/mismatched.
    HeaderMismatch,
    /// `-32601` — unknown RPC method.
    UnknownMethod,
    /// 401 — missing or invalid bearer token (HTTP only).
    Auth,
    /// 403 — untrusted Origin (HTTP only).
    Origin,
}

const REJECTION_SLOTS: usize = 8;

impl RejectionClass {
    fn slot(self) -> usize {
        match self {
            Self::ParseError => 0,
            Self::InvalidShape => 1,
            Self::InvalidParams => 2,
            Self::UnsupportedVersion => 3,
            Self::HeaderMismatch => 4,
            Self::UnknownMethod => 5,
            Self::Auth => 6,
            Self::Origin => 7,
        }
    }
}

const REJECTION_NAMES: [&str; REJECTION_SLOTS] = [
    "parse-error",
    "invalid-shape",
    "invalid-params",
    "unsupported-version",
    "header-mismatch",
    "unknown-method",
    "auth",
    "origin",
];

struct Telemetry {
    /// Startup facts, set once: "dual"/"stateless" and "http"/"stdio".
    mode: OnceLock<&'static str>,
    transport: OnceLock<&'static str>,
    /// Requests by classified era: modern / legacy / unsupported.
    era: [AtomicU64; 3],
    /// Legacy `initialize` handshake requests (any era, any outcome).
    legacy_handshake: AtomicU64,
    client_family: [AtomicU64; FAMILY_SLOTS],
    rejections: [AtomicU64; REJECTION_SLOTS],
}

const ERA_NAMES: [&str; 3] = ["modern", "legacy", "unsupported"];

static TELEMETRY: Telemetry = Telemetry {
    mode: OnceLock::new(),
    transport: OnceLock::new(),
    era: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
    legacy_handshake: AtomicU64::new(0),
    client_family: [const { AtomicU64::new(0) }; FAMILY_SLOTS],
    rejections: [const { AtomicU64::new(0) }; REJECTION_SLOTS],
};

/// Record the process's effective mode and transport, once at startup.
/// Both values come from a closed enum, never from request data.
pub(crate) fn set_startup(mode: &'static str, transport: &'static str) {
    let _ = TELEMETRY.mode.set(mode);
    let _ = TELEMETRY.transport.set(transport);
}

/// Collapse a self-reported client name into its bounded family slot.
fn family_slot(params: &Value) -> usize {
    let name = params
        .get("_meta")
        .and_then(|m| m.get(META_CLIENT_INFO))
        .and_then(|c| c.get("name"))
        .and_then(|n| n.as_str());
    match name {
        None => FAMILY_NONE,
        Some(name) => {
            let lowered = name.to_ascii_lowercase();
            CLIENT_FAMILIES
                .iter()
                .position(|family| lowered.contains(family))
                .unwrap_or(FAMILY_OTHER)
        }
    }
}

/// Record one classified request: era, client-family bucket, and
/// legacy-handshake use. Called from the single classification/dispatch seam
/// (`handle_jsonrpc_request`), so both transports feed the same counters.
pub(crate) fn record_request(era: &RequestEra, method: &str, params: &Value) {
    let era_slot = match era {
        RequestEra::Modern { .. } => 0,
        RequestEra::Legacy => 1,
        RequestEra::Unsupported { .. } => 2,
    };
    TELEMETRY.era[era_slot].fetch_add(1, Ordering::Relaxed);
    TELEMETRY.client_family[family_slot(params)].fetch_add(1, Ordering::Relaxed);
    if method == "initialize" {
        TELEMETRY.legacy_handshake.fetch_add(1, Ordering::Relaxed);
    }
}

/// Record one rejection by frozen class (transport-level gates call this
/// directly for the classes only they can see: auth, origin, framing).
pub(crate) fn record_rejection(class: RejectionClass) {
    TELEMETRY.rejections[class.slot()].fetch_add(1, Ordering::Relaxed);
}

/// Record a dispatched response's error code, if any. Codes map onto the
/// frozen classes; the implementation-defined `-32000` family is recorded at
/// the transport gates (auth/origin) that emit it, never here, so it cannot
/// be double-counted.
pub(crate) fn record_error_code(code: i64) {
    let class = match code {
        -32700 => RejectionClass::ParseError,
        -32600 => RejectionClass::InvalidShape,
        -32602 => RejectionClass::InvalidParams,
        -32022 => RejectionClass::UnsupportedVersion,
        -32020 => RejectionClass::HeaderMismatch,
        -32601 => RejectionClass::UnknownMethod,
        _ => return,
    };
    record_rejection(class);
}

/// The bounded aggregate snapshot served on `/status` and summarized to
/// stderr. Every key is a compile-time constant; every value is a counter.
pub(crate) fn snapshot() -> Value {
    let era: serde_json::Map<String, Value> = ERA_NAMES
        .iter()
        .zip(TELEMETRY.era.iter())
        .map(|(name, c)| (name.to_string(), json!(c.load(Ordering::Relaxed))))
        .collect();
    let mut family: serde_json::Map<String, Value> = CLIENT_FAMILIES
        .iter()
        .zip(TELEMETRY.client_family.iter())
        .map(|(name, c)| (name.to_string(), json!(c.load(Ordering::Relaxed))))
        .collect();
    family.insert(
        "other".into(),
        json!(TELEMETRY.client_family[FAMILY_OTHER].load(Ordering::Relaxed)),
    );
    family.insert(
        "none".into(),
        json!(TELEMETRY.client_family[FAMILY_NONE].load(Ordering::Relaxed)),
    );
    let rejections: serde_json::Map<String, Value> = REJECTION_NAMES
        .iter()
        .zip(TELEMETRY.rejections.iter())
        .map(|(name, c)| (name.to_string(), json!(c.load(Ordering::Relaxed))))
        .collect();

    json!({
        "mode": TELEMETRY.mode.get().copied().unwrap_or("unset"),
        "transport": TELEMETRY.transport.get().copied().unwrap_or("unset"),
        "requests": era,
        "legacy_handshake": TELEMETRY.legacy_handshake.load(Ordering::Relaxed),
        "client_family": family,
        "rejections": rejections,
    })
}

/// Write the bounded summary line to stderr (T2: never stdout). Called on
/// stdio shutdown and periodically from the HTTP process.
pub(crate) fn log_summary() {
    eprintln!("layr0-mcp protocol telemetry: {}", snapshot());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R18 (`telemetry_labels_are_bounded_and_non_sensitive`, unit half —
    /// the binary-level half lives in `mcp/tests/protocol_telemetry.rs`):
    /// the snapshot's key set is closed — recording requests with hostile,
    /// high-cardinality client names, DIDs, or token-shaped strings changes
    /// counter VALUES only, never the label set, and none of those strings
    /// appear anywhere in the emitted snapshot.
    #[test]
    fn telemetry_labels_are_bounded_and_non_sensitive() {
        let keys_of =
            |v: &Value| -> Vec<String> { v.as_object().unwrap().keys().cloned().collect() };
        let before = snapshot();

        let hostile = vec![
            "did:key:zSECRETSECRETSECRET".to_string(),
            "Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            "totally-unheard-of-client-9f8e7d6c".to_string(),
            "q".repeat(4096),
        ];
        for name in &hostile {
            let params = json!({
                "_meta": { META_CLIENT_INFO: { "name": name } },
                "arguments": { "peer_did": "did:key:zPeerSecret", "payload": name },
            });
            record_request(
                &RequestEra::Modern {
                    version: "2026-07-28".into(),
                },
                "tools/call",
                &params,
            );
        }
        record_error_code(-32022);
        record_error_code(-31999); // outside the frozen classes: ignored
        record_rejection(RejectionClass::Auth);

        let after = snapshot();
        assert_eq!(keys_of(&before), keys_of(&after));
        assert_eq!(
            keys_of(&before["client_family"]),
            keys_of(&after["client_family"])
        );
        assert_eq!(
            keys_of(&before["rejections"]),
            keys_of(&after["rejections"])
        );

        let rendered = after.to_string();
        for sensitive in [
            "did:key", "Bearer", "zSECRET", "9f8e7d6c", "payload", "qqqq",
        ] {
            assert!(
                !rendered.contains(sensitive),
                "telemetry must not carry {sensitive:?}: {rendered}"
            );
        }
    }

    #[test]
    fn unknown_client_names_collapse_to_other_and_absent_to_none() {
        let with_name = |name: &str| json!({ "_meta": { META_CLIENT_INFO: { "name": name } } });
        assert_eq!(family_slot(&with_name("some-new-agent-v3")), FAMILY_OTHER);
        assert_eq!(family_slot(&with_name("Claude Code")), 0);
        assert_eq!(family_slot(&with_name("CURSOR nightly")), 1);
        assert_eq!(family_slot(&json!({})), FAMILY_NONE);
        assert_eq!(
            family_slot(&json!({ "_meta": { META_CLIENT_INFO: { "name": 42 } } })),
            FAMILY_NONE
        );
    }
}
