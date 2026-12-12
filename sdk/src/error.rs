use thiserror::Error;

#[derive(Error, Debug)]
pub enum SdkError {
    #[error("control socket error: {0}")]
    ControlSocket(String),

    #[error("service error: {0}")]
    DaemonError(String),

    #[error("relay delivery capacity exhausted; reconnect explicitly after resolving backlog")]
    Backpressure,

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("deserialization error: {0}")]
    Deserialization(String),

    #[error("invalid agent card: {0}")]
    InvalidAgentCard(String),

    #[error("signature verification failed")]
    SignatureVerificationFailed,

    /// A single encrypted fragment would exceed the direct-UDP datagram limit
    /// (round-2 review I4). The SDK send path fragments large payloads via
    /// `SessionManager::prepare_outbound_fragmented` (B3, GHST-1165), so this
    /// is a defensive guard: it fires only when one fragment still cannot fit
    /// a datagram. Silently emitting an oversized datagram either fails at
    /// the OS level or IP-fragments unpredictably; both look like message
    /// loss.
    #[error("encrypted fragment of {size} bytes exceeds the direct-UDP datagram limit of {max}")]
    DatagramTooLarge { size: usize, max: usize },

    /// The relay/directory rejected the request because this client's protocol
    /// version is no longer supported. Parsed from an `upgrade_required` response
    /// body (GHST-567). Surfaced as a distinct, typed variant — rather than a
    /// generic [`SdkError::DaemonError`] string — so callers can detect the
    /// condition programmatically and prompt the operator to upgrade.
    #[error("{0}")]
    UpgradeRequired(UpgradeRequired),

    #[error("mm-proof error: {0}")]
    MmProof(#[from] crate::mm_proof::MmProofError),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("not implemented: {0}")]
    NotImplemented(String),
}

/// Structured details of a relay/directory `upgrade_required` rejection.
///
/// # Wire shape
///
/// The server signals an unsupported client by returning a JSON body of the form
/// (typically with HTTP `426 Upgrade Required`, possibly `400`):
///
/// ```json
/// { "error": "upgrade_required", "min_version": 2, "docs_url": "https://layr0.dev/upgrade" }
/// ```
///
/// `min_version` and `docs_url` are optional. `min_version` may be a JSON number
/// or string; both are normalized to a string here.
///
/// # Scope (GHST-567)
///
/// This is the **client-side** parse/surface path only. The relay/directory
/// **server-side emission** of this body, and the `GET /version` endpoints, are
/// owned by `layr0-infra` and are NOT implemented in this crate — see the
/// deferred follow-up. [`SdkError::from_relay_response`] recognizes the body and
/// produces [`SdkError::UpgradeRequired`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeRequired {
    /// HTTP status the server returned (e.g. `426` or `400`).
    pub status: u16,
    /// Minimum protocol version the server still accepts, if it reported one.
    /// Normalized to a string so a numeric or string JSON value both parse.
    pub min_version: Option<String>,
    /// URL to upgrade / migration documentation, if the server reported one.
    pub docs_url: Option<String>,
}

impl std::fmt::Display for UpgradeRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "relay requires a newer client: protocol upgrade required (HTTP {})",
            self.status
        )?;
        if let Some(v) = &self.min_version {
            write!(f, "; minimum supported version: {v}")?;
        }
        write!(f, "; upgrade the layr0 client (layr0-sdk) to continue")?;
        if let Some(u) = &self.docs_url {
            write!(f, " — see {u}")?;
        }
        Ok(())
    }
}

impl SdkError {
    /// Classify a non-success relay/directory HTTP response body.
    ///
    /// If `body` parses as a JSON object whose `error` field equals
    /// `"upgrade_required"`, returns a typed [`SdkError::UpgradeRequired`]
    /// carrying any reported `min_version` / `docs_url`. Otherwise falls back to a
    /// generic [`SdkError::DaemonError`] preserving the context, status, and raw
    /// body (the historical behavior).
    ///
    /// Robust to malformed bodies: a non-JSON body, a JSON value that is not an
    /// object, a missing/non-string `error` field, or wrong-typed
    /// `min_version`/`docs_url` values all fall through to `DaemonError` rather
    /// than panicking or misclassifying. `min_version` is accepted as either a
    /// JSON number or string; a non-string `docs_url` is simply dropped.
    pub fn from_relay_response(context: &str, status: u16, body: &str) -> Self {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(body)
        {
            if map.get("error").and_then(serde_json::Value::as_str) == Some("upgrade_required") {
                let min_version = map
                    .get("min_version")
                    .and_then(json_value_to_version_string);
                let docs_url = map
                    .get("docs_url")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string);
                return SdkError::UpgradeRequired(UpgradeRequired {
                    status,
                    min_version,
                    docs_url,
                });
            }
        }
        SdkError::DaemonError(format!("{context} {status}: {body}"))
    }

    /// Build the error returned when a relay *receive* channel closes.
    ///
    /// A background poll/WebSocket task that detects an `upgrade_required`
    /// rejection stops feeding the channel and records the typed
    /// [`UpgradeRequired`] for the foreground `recv()` to drain. This surfaces it:
    /// if an upgrade is pending it returns [`SdkError::UpgradeRequired`], otherwise
    /// a generic "task stopped" [`SdkError::DaemonError`] with `fallback`. Without
    /// this, a deprecated receive-only client would block in `recv()` forever
    /// instead of learning it must upgrade (GHST-567).
    pub fn relay_channel_closed(pending_upgrade: Option<UpgradeRequired>, fallback: &str) -> Self {
        match pending_upgrade {
            Some(u) => SdkError::UpgradeRequired(u),
            None => SdkError::DaemonError(fallback.to_string()),
        }
    }
}

/// Normalize a JSON `min_version` value to a string. Accepts a string or a
/// number; anything else (bool, null, array, object) yields `None` so a
/// malformed field never breaks the upgrade-required classification.
fn json_value_to_version_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub type Result<T> = std::result::Result<T, SdkError>;

#[cfg(test)]
mod tests {
    use super::*;

    fn upgrade(status: u16, body: &str) -> Option<UpgradeRequired> {
        match SdkError::from_relay_response("relay send", status, body) {
            SdkError::UpgradeRequired(u) => Some(u),
            _ => None,
        }
    }

    #[test]
    fn classifies_upgrade_required_with_all_fields() {
        let body = r#"{"error":"upgrade_required","min_version":2,"docs_url":"https://layr0.dev/upgrade"}"#;
        let u = upgrade(426, body).expect("should classify as UpgradeRequired");
        assert_eq!(u.status, 426);
        assert_eq!(u.min_version.as_deref(), Some("2"));
        assert_eq!(u.docs_url.as_deref(), Some("https://layr0.dev/upgrade"));
    }

    /// GHST-617 cross-repo contract anchor: the EXACT `upgrade_required` body the
    /// relay + directory emit (HTTP 426) when a client's signature version is below
    /// the minimum must round-trip into the typed `SdkError::UpgradeRequired`. This
    /// is the SDK half of the round-trip; layr0-infra emits this body byte-for-byte.
    /// Keep the literal in sync with the relay/directory `upgrade_required` response.
    #[test]
    fn server_upgrade_required_contract_round_trips() {
        let server_body = r#"{"error":"upgrade_required","min_version":1,"docs_url":"https://layr0.dev/upgrade"}"#;
        let u = upgrade(426, server_body)
            .expect("server upgrade_required body must classify as typed UpgradeRequired");
        assert_eq!(u.status, 426);
        assert_eq!(u.min_version.as_deref(), Some("1"));
        assert_eq!(u.docs_url.as_deref(), Some("https://layr0.dev/upgrade"));
    }

    #[test]
    fn classifies_upgrade_required_with_string_min_version() {
        let body = r#"{"error":"upgrade_required","min_version":"0.2.0"}"#;
        let u = upgrade(400, body).expect("should classify");
        assert_eq!(u.min_version.as_deref(), Some("0.2.0"));
        assert_eq!(u.docs_url, None);
    }

    #[test]
    fn classifies_upgrade_required_with_no_optional_fields() {
        let u = upgrade(426, r#"{"error":"upgrade_required"}"#).expect("should classify");
        assert_eq!(u.min_version, None);
        assert_eq!(u.docs_url, None);
        assert_eq!(u.status, 426);
    }

    #[test]
    fn non_upgrade_error_falls_through_to_daemon_error() {
        let body = r#"{"error":"rate_limited","retry_after":30}"#;
        match SdkError::from_relay_response("relay send", 429, body) {
            SdkError::DaemonError(msg) => {
                assert!(msg.contains("429"));
                assert!(msg.contains("rate_limited"));
            }
            other => panic!("expected DaemonError, got {other:?}"),
        }
    }

    #[test]
    fn non_json_body_falls_through_to_daemon_error() {
        match SdkError::from_relay_response("relay send", 500, "internal server error") {
            SdkError::DaemonError(msg) => {
                assert!(msg.contains("500"));
                assert!(msg.contains("internal server error"));
            }
            other => panic!("expected DaemonError, got {other:?}"),
        }
    }

    #[test]
    fn empty_body_falls_through_to_daemon_error() {
        assert!(upgrade(503, "").is_none());
    }

    #[test]
    fn json_array_body_falls_through() {
        // A JSON value that is not an object must not be misclassified.
        assert!(upgrade(400, r#"["upgrade_required"]"#).is_none());
    }

    #[test]
    fn json_string_body_falls_through() {
        assert!(upgrade(400, r#""upgrade_required""#).is_none());
    }

    #[test]
    fn error_field_wrong_type_falls_through() {
        // error is a number, not the string "upgrade_required".
        assert!(upgrade(426, r#"{"error":426}"#).is_none());
    }

    #[test]
    fn malformed_min_version_type_still_classifies_without_version() {
        // docs_url as a number and min_version as an object must not break the
        // classification nor panic; both are simply dropped.
        let body = r#"{"error":"upgrade_required","min_version":{"x":1},"docs_url":12345}"#;
        let u = upgrade(426, body).expect("should still classify as UpgradeRequired");
        assert_eq!(u.min_version, None);
        assert_eq!(u.docs_url, None);
    }

    #[test]
    fn min_version_null_is_none() {
        let body = r#"{"error":"upgrade_required","min_version":null,"docs_url":null}"#;
        let u = upgrade(426, body).expect("should classify");
        assert_eq!(u.min_version, None);
        assert_eq!(u.docs_url, None);
    }

    #[test]
    fn display_message_is_clear_and_actionable() {
        let u = UpgradeRequired {
            status: 426,
            min_version: Some("2".to_string()),
            docs_url: Some("https://layr0.dev/upgrade".to_string()),
        };
        let msg = u.to_string();
        assert!(msg.contains("upgrade"));
        assert!(msg.contains("426"));
        assert!(msg.contains("minimum supported version: 2"));
        assert!(msg.contains("https://layr0.dev/upgrade"));

        // Surfaced identically through SdkError's Display.
        let wrapped = SdkError::UpgradeRequired(u).to_string();
        assert!(wrapped.contains("https://layr0.dev/upgrade"));
    }

    #[test]
    fn relay_channel_closed_surfaces_pending_upgrade() {
        let pending = Some(UpgradeRequired {
            status: 426,
            min_version: Some("2".to_string()),
            docs_url: None,
        });
        match SdkError::relay_channel_closed(pending, "relay task stopped") {
            SdkError::UpgradeRequired(u) => {
                assert_eq!(u.status, 426);
                assert_eq!(u.min_version.as_deref(), Some("2"));
            }
            other => panic!("expected UpgradeRequired, got {other:?}"),
        }
    }

    #[test]
    fn relay_channel_closed_without_upgrade_is_generic() {
        match SdkError::relay_channel_closed(None, "relay task stopped") {
            SdkError::DaemonError(msg) => assert_eq!(msg, "relay task stopped"),
            other => panic!("expected DaemonError, got {other:?}"),
        }
    }

    #[test]
    fn display_message_omits_absent_optional_fields() {
        let u = UpgradeRequired {
            status: 400,
            min_version: None,
            docs_url: None,
        };
        let msg = u.to_string();
        assert!(msg.contains("400"));
        assert!(!msg.contains("minimum supported version"));
        assert!(!msg.contains("see "));
    }
}
