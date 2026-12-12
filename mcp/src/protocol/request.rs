//! Request-era classification (MCP 2026-07-28 dual-era support).
//!
//! The era is a per-request property: this server is *dual-era* and decides
//! from the request itself, never from connection state (the whole point of
//! the stateless revision). Header enforcement and cacheability metadata
//! reuse this decision rather than re-sniffing `_meta`.

use serde_json::{json, Value};

/// The modern, stateless protocol revision: version/identity/capabilities ride
/// in each request's `params._meta` and no `initialize` handshake occurs.
pub const PROTOCOL_VERSION_MODERN: &str = "2026-07-28";

/// The legacy, handshake-based revision this server has always spoken.
pub const PROTOCOL_VERSION_LEGACY: &str = "2025-03-26";

/// Every version this server serves, newest first. Reported by
/// `server/discover` and in `UnsupportedProtocolVersionError.data.supported`.
pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 2] =
    [PROTOCOL_VERSION_MODERN, PROTOCOL_VERSION_LEGACY];

/// Which protocol eras this server process serves — fixed at startup from
/// `--mcp-protocol` / `LAYR0_MCP_PROTOCOL` (plan U3, GHST-1153; ADR DEC-2)
/// and threaded to the classifier as an immutable value, never mutated after
/// parse. Not per-client state: R11 (no protocol state in `AppState`) is
/// about request-derived fields; this is operator configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolMode {
    /// Serve 2026-07-28 alongside the legacy 2025-03-26 handshake era.
    /// Metadata-free ordinary requests classify Legacy (dual window only).
    Dual,
    /// Strict stateless: only 2026-07-28 is served. Every ordinary request
    /// must carry modern `_meta`; the bare `server/discover` probe (DEC-3)
    /// is the sole metadata-free request that succeeds; there is no
    /// successful legacy handshake path.
    Stateless,
}

impl ProtocolMode {
    /// Parse an operator-supplied mode value. Anything but the two exact
    /// tokens is a startup error — the caller must fail closed (exit
    /// non-zero), never fall back to a default.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "dual" => Ok(Self::Dual),
            "stateless" => Ok(Self::Stateless),
            other => Err(format!(
                "invalid protocol mode {other:?}: expected \"dual\" or \"stateless\""
            )),
        }
    }

    /// The protocol versions this mode serves, newest first. Drives
    /// `server/discover.supportedVersions` and the `-32022` supported list,
    /// so strict mode never advertises the legacy revision.
    pub(crate) fn supported_versions(self) -> &'static [&'static str] {
        match self {
            Self::Dual => &SUPPORTED_PROTOCOL_VERSIONS,
            Self::Stateless => &[PROTOCOL_VERSION_MODERN],
        }
    }
}

/// `_meta` key carrying the protocol version of a modern request.
pub(crate) const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
/// `_meta` key carrying the client's capabilities for a modern request.
pub(crate) const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
/// `_meta` key under which a modern result reports the server's identity.
pub(crate) const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

/// Which protocol era a single request is to be served under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RequestEra {
    /// Request carried `_meta["io.modelcontextprotocol/protocolVersion"]` with
    /// a version this server supports. Results get `resultType` + serverInfo.
    Modern { version: String },
    /// No modern `_meta` — `initialize`-era semantics, byte-identical to what
    /// this server returned before 2026-07-28 support was added.
    Legacy,
    /// Request declared a protocol version this server does not implement.
    /// Must be answered with `-32022` listing the supported versions.
    Unsupported { requested: String },
}

/// Classify a request into its protocol era from its `params`.
///
/// `method` matters for exactly one case: `server/discover` is the modern
/// backward-compatibility probe, so a probe that omits `_meta` entirely is
/// still answered with a `DiscoverResult` (under the newest version) rather
/// than an error — otherwise the probe could not distinguish a dual-era server
/// from a legacy one. That probe exemption holds in both modes (DEC-3).
///
/// `mode` narrows which declared versions count as served: in strict
/// stateless mode a body declaring the legacy revision in modern `_meta` is
/// `Unsupported` — dual mode's P2 courtesy does not apply. A metadata-free
/// ordinary request still classifies `Legacy` in strict mode; the dispatch
/// layer fails it closed (missing required `_meta`, S2) rather than serving
/// it, so the era name records what the request *was*, not what it gets.
pub(crate) fn classify_era(mode: ProtocolMode, method: &str, params: &Value) -> RequestEra {
    let declared = params
        .get("_meta")
        .and_then(|m| m.get(META_PROTOCOL_VERSION))
        .and_then(|v| v.as_str());

    match declared {
        Some(v) if mode.supported_versions().contains(&v) => RequestEra::Modern {
            version: v.to_string(),
        },
        Some(v) => RequestEra::Unsupported {
            requested: v.to_string(),
        },
        None if method == "server/discover" => RequestEra::Modern {
            version: PROTOCOL_VERSION_MODERN.to_string(),
        },
        // A partial modern signal — `_meta` that is modern-shaped (any
        // `io.modelcontextprotocol/*` key, or not an object at all) without a
        // declared version — is a malformed modern request, never legacy
        // traffic (plan R20; ADR P1). Classifying it Modern routes it into the
        // required-`_meta`-field rejections instead of legacy dispatch. A
        // `_meta` carrying only foreign keys (e.g. `io.layr0/idempotencyKey`)
        // is not a modern signal: legacy-era keyed tool calls ride there.
        None if is_partial_modern_meta(params) => RequestEra::Modern {
            version: PROTOCOL_VERSION_MODERN.to_string(),
        },
        None => RequestEra::Legacy,
    }
}

/// True when `params._meta` is present and modern-shaped but carries no
/// protocol version (see `classify_era`).
fn is_partial_modern_meta(params: &Value) -> bool {
    match params.get("_meta") {
        None => false,
        Some(Value::Object(meta)) => meta
            .keys()
            .any(|k| k.starts_with("io.modelcontextprotocol/")),
        // `_meta` that is not an object is malformed metadata: fail closed
        // as a modern-shaped request rather than serving it as legacy.
        Some(_) => true,
    }
}

/// Classify a whole request object's era. The stdio entrypoint has no
/// transport headers to enforce, so this is where it makes the single era
/// decision that `handle_jsonrpc_request` then consumes; the HTTP entrypoint
/// classifies inline because it needs `method` and `params` for header
/// enforcement anyway.
pub(crate) fn classify_request(mode: ProtocolMode, request: &Value) -> RequestEra {
    let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(json!({}));
    classify_era(mode, method, &params)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_mode_parses_exact_tokens_only() {
        assert_eq!(ProtocolMode::parse("dual"), Ok(ProtocolMode::Dual));
        assert_eq!(
            ProtocolMode::parse("stateless"),
            Ok(ProtocolMode::Stateless)
        );
        for bad in ["", "Dual", "STATELESS", "strict", "dual ", "modern"] {
            assert!(
                ProtocolMode::parse(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn stateless_mode_advertises_only_the_modern_version() {
        assert_eq!(
            ProtocolMode::Stateless.supported_versions(),
            &[PROTOCOL_VERSION_MODERN]
        );
        assert_eq!(
            ProtocolMode::Dual.supported_versions(),
            &SUPPORTED_PROTOCOL_VERSIONS
        );
    }

    #[test]
    fn stateless_classify_treats_declared_legacy_version_as_unsupported() {
        // Dual mode's P2 courtesy (legacy version declared in modern _meta is
        // served as modern transport) does not exist in strict mode.
        let params = json!({ "_meta": { META_PROTOCOL_VERSION: PROTOCOL_VERSION_LEGACY } });
        assert_eq!(
            classify_era(ProtocolMode::Stateless, "tools/list", &params),
            RequestEra::Unsupported {
                requested: PROTOCOL_VERSION_LEGACY.to_string()
            }
        );
        assert_eq!(
            classify_era(ProtocolMode::Dual, "tools/list", &params),
            RequestEra::Modern {
                version: PROTOCOL_VERSION_LEGACY.to_string()
            }
        );
    }

    #[test]
    fn stateless_bare_discover_probe_is_still_modern() {
        assert_eq!(
            classify_era(ProtocolMode::Stateless, "server/discover", &json!({})),
            RequestEra::Modern {
                version: PROTOCOL_VERSION_MODERN.to_string()
            }
        );
    }

    #[test]
    fn partial_modern_meta_never_classifies_legacy() {
        // R20: `_meta` that is modern-shaped but missing the version — or not
        // an object at all — is a partial modern signal, classified Modern so
        // dispatch fails it closed instead of serving it as legacy.
        for params in [
            json!({ "_meta": { META_CLIENT_CAPABILITIES: {} } }),
            json!({ "_meta": "2026-07-28" }),
            json!({ "_meta": [META_PROTOCOL_VERSION] }),
            json!({ "_meta": null }),
        ] {
            for mode in [ProtocolMode::Dual, ProtocolMode::Stateless] {
                assert_eq!(
                    classify_era(mode, "tools/list", &params),
                    RequestEra::Modern {
                        version: PROTOCOL_VERSION_MODERN.to_string()
                    },
                    "params {params} in {mode:?}"
                );
            }
        }
        // A `_meta` carrying only foreign keys is NOT a modern signal:
        // legacy-era keyed tool calls put idempotency keys there.
        assert_eq!(
            classify_era(
                ProtocolMode::Dual,
                "tools/call",
                &json!({ "_meta": { "io.layr0/idempotencyKey": "k" } })
            ),
            RequestEra::Legacy
        );
    }

    #[test]
    fn stateless_metadata_free_request_classifies_legacy_for_dispatch_to_reject() {
        assert_eq!(
            classify_era(ProtocolMode::Stateless, "tools/list", &json!({})),
            RequestEra::Legacy
        );
    }
}
