//! Opt-in `layr0 report-bug`: locally scrubbed, `sealed-pq-v1` encrypted bug reporting
//! and RFC 9421 `sig2` status polling.
//!
//! Security and privacy invariants:
//! - Strictly opt-in: never invoked automatically on errors, panics, or telemetry.
//! - Scrubs secrets, credentials, personal home paths, internal hostnames, RFC 1918 IPs,
//!   and emails locally BEFORE encryption or serialization, in strictly O(n) linear time.
//! - Fails closed when high-severity secrets (PEM private keys, API tokens, Authorization
//!   headers, credentialed URLs, secret assignments, sensitive diagnostic keys) are detected
//!   unless `--allow-redacted` is explicitly passed.
//! - Validates the final scrubbed payload against the bug-intake schema v1 bounds
//!   (UTF-16 char lengths, control characters, version/os_arch regexes, diagnostics
//!   depth/key/byte caps, duplicate JSON keys, and 32 KiB total UTF-8 byte cap).
//! - Delivers strictly via `sealed-pq-v1` (`AgentOp::Send { sealed: Some(true) }`) so
//!   webhook-woken intake workers work offline without interactive Wire v2 sessions.
//! - Signs `GET /v1/reports/<report_id>/status` pull checks inside `layr0 agent` via
//!   `AgentOp::SignBugStatusRequest` using pure ML-DSA-65 RFC 9421 `sig2` covering ONLY
//!   `@method`, `@target-uri`, `content-digest`, `date`, and `layr0-did`.

use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use base64::prelude::*;
use chrono::{DateTime, Utc};
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::time::Instant;

use layr0_mcp::tools::{resolve_peer_keys_with_evidence, wrap_untrusted_peer_data};

use crate::agent::ops::{AgentOp, AgentResponse, DaemonInboxMessage, WebvhLogBundle};
use crate::agent::relay_http::{normalize_relay_origin, DEFAULT_MANAGED_RELAY_URL};
use crate::cli::ReportBugArgs;
use crate::doctor::collect_sanitized_doctor_diagnostics;
use crate::messaging::{print_line, unexpected, Daemon};
use crate::shutdown::ShutdownWaiter;
use crate::verify::{is_globally_routable_ip, sanitize_terminal_str};

/// Default public status pull origin (`GET /v1/reports/:id/status`).
pub const DEFAULT_BUGS_STATUS_URL: &str = "https://bugs.ghstparticle.com";

/// Bug-intake schema v1 payload limits.
pub const MAX_PLAINTEXT_BYTES: usize = 32 * 1024;
pub const MAX_TITLE_CHARS: usize = 200;
pub const MAX_SUMMARY_CHARS: usize = 4_000;
pub const MAX_REPRO_CHARS: usize = 8_000;
pub const MAX_VERSION_CHARS: usize = 32;
pub const MAX_OS_ARCH_CHARS: usize = 41;
pub const MAX_DIAGNOSTICS_BYTES: usize = 8 * 1024;
pub const MAX_DIAGNOSTICS_KEYS: usize = 32;
pub const MAX_DIAGNOSTICS_DEPTH: usize = 3;
pub const MAX_DIAGNOSTICS_ARRAY_LEN: usize = 64;
pub const MAX_DIAGNOSTICS_KEY_LEN: usize = 64;

/// Maximum UTF-8 bytes read from `--summary-file` or `--repro-file` before rejecting.
const MAX_INPUT_FILE_BYTES: u64 = 64 * 1024;

/// Default `repro` string when neither `--repro` nor `--repro-file` is passed,
/// satisfying the schema v1 required `1..=8000` char `repro` field.
pub const DEFAULT_REPRO_TEXT: &str = "Not provided.";

/// Maximum response body read from `GET /v1/reports/:id/status` (64 KiB).
const MAX_STATUS_RESPONSE_BYTES: usize = 64 * 1024;
/// DNS lookup timeout for status pull requests.
const STATUS_DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// HTTP connect and request timeout for status pull requests.
const STATUS_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
/// Wait slice while awaiting an immediate `bug_report_receipt`.
const RECEIPT_WAIT_SLICE: Duration = Duration::from_secs(2);

type CliResult<T> = Result<T, Box<dyn Error>>;

/// Severity of a local client-side scrubber finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScrubSeverity {
    /// High-severity secret (private key, API token, credential): fails closed on send
    /// unless `--allow-redacted` is passed.
    Block,
    /// Medium-severity PII or internal identifier (home path, RFC 1918 IP, internal host, email):
    /// redacted locally and reported.
    Redact,
}

/// Aggregated count for one scrubber rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubFinding {
    pub rule: String,
    pub severity: ScrubSeverity,
    pub count: usize,
}

/// Result of scrubbing a text string or report payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubResult {
    pub text: String,
    pub findings: Vec<ScrubFinding>,
    pub blocked: bool,
    pub total_redactions: usize,
}

/// Wire JSON payload matching the bug-intake schema v1 contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BugReportPayload {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub schema_version: u8,
    pub repo: String,
    pub title: String,
    pub summary: String,
    pub repro: String,
    pub version: String,
    pub os_arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<Map<String, Value>>,
}

/// Parsed response from `GET /v1/reports/:id/status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BugStatusResponse {
    pub report_id: String,
    pub status: String,
    #[serde(default)]
    pub issue_url: Option<String>,
    #[serde(default)]
    pub state_reason: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub resolution_note: Option<String>,
    #[serde(default)]
    pub fixed_in: Option<String>,
}

/// Validate a report ID against the bug-intake schema v1 format (`^[A-Za-z0-9_-]{8,64}$`).
pub fn is_valid_report_id(id: &str) -> bool {
    (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Format the current binary's `<os>/<arch>` string to match schema v1 `OS_ARCH_RE`.
pub fn default_os_arch() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin".to_string(),
        other => other.to_ascii_lowercase(),
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64".to_string(),
        other => other.to_ascii_lowercase(),
    };
    format!("{os}/{arch}")
}

/// Default `version` string from Cargo package metadata (matches schema v1 `VERSION_RE`).
pub fn default_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Validate a `version` string against schema v1 `VERSION_RE` (`^[A-Za-z0-9][A-Za-z0-9.+-]{0,31}$`).
pub fn is_valid_version(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_VERSION_CHARS {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
}

/// Validate an `os_arch` string against schema v1 `OS_ARCH_RE` (`^[a-z0-9-]{2,20}/[a-z0-9_]{2,20}$`).
pub fn is_valid_os_arch(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_OS_ARCH_CHARS {
        return false;
    }
    let Some((os, arch)) = s.split_once('/') else {
        return false;
    };
    if arch.contains('/') {
        return false;
    }
    (2..=20).contains(&os.len())
        && (2..=20).contains(&arch.len())
        && os
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && arch
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn has_disallowed_control_chars(s: &str, allow_newlines: bool) -> bool {
    s.chars().any(|ch| {
        let c = ch as u32;
        if c == 0x7f {
            return true;
        }
        if c < 0x20 {
            if allow_newlines && matches!(c, 0x0a | 0x0d | 0x09) {
                return false;
            }
            return true;
        }
        false
    })
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn is_prohibited_diag_key(key: &str) -> bool {
    matches!(key, "__proto__" | "constructor" | "prototype")
}

fn check_diagnostics_tree(val: &Value, depth: usize, keys: &mut usize) -> Result<(), String> {
    if depth > MAX_DIAGNOSTICS_DEPTH {
        return Err(format!(
            "diagnostics exceeds maximum nesting depth {MAX_DIAGNOSTICS_DEPTH}"
        ));
    }
    match val {
        Value::Array(items) => {
            if items.len() > MAX_DIAGNOSTICS_ARRAY_LEN {
                return Err(format!(
                    "diagnostics array exceeds maximum {MAX_DIAGNOSTICS_ARRAY_LEN} elements"
                ));
            }
            for item in items {
                check_diagnostics_tree(item, depth + 1, keys)?;
            }
        }
        Value::Object(map) => {
            *keys = keys.saturating_add(map.len());
            if *keys > MAX_DIAGNOSTICS_KEYS {
                return Err(format!(
                    "diagnostics exceeds maximum {MAX_DIAGNOSTICS_KEYS} keys"
                ));
            }
            for (k, v) in map {
                if is_prohibited_diag_key(k)
                    || k.is_empty()
                    || utf16_len(k) > MAX_DIAGNOSTICS_KEY_LEN
                {
                    let preview: String = k.chars().take(32).collect();
                    return Err(format!("invalid diagnostics key '{preview}'"));
                }
                check_diagnostics_tree(v, depth + 1, keys)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Validate a [`BugReportPayload`] against all bug-intake schema v1 rules
/// and return its canonical UTF-8 serialized JSON bytes (`<= 32 KiB`).
pub fn validate_and_serialize_payload(payload: &BugReportPayload) -> Result<Vec<u8>, String> {
    if payload.msg_type != "bug_report" {
        return Err("type must be 'bug_report'".to_string());
    }
    if payload.schema_version != 1 {
        return Err("unsupported schema_version (expected 1)".to_string());
    }
    if !matches!(payload.repo.as_str(), "layr0-core" | "layr9" | "other") {
        return Err("repo must be one of layr0-core, layr9, other".to_string());
    }

    let title = payload.title.trim();
    if title.is_empty()
        || utf16_len(title) > MAX_TITLE_CHARS
        || has_disallowed_control_chars(title, false)
    {
        return Err(format!(
            "title must be a single-line string (1..={MAX_TITLE_CHARS} chars, no control chars)"
        ));
    }

    let summary = payload.summary.trim();
    if summary.is_empty()
        || utf16_len(summary) > MAX_SUMMARY_CHARS
        || has_disallowed_control_chars(summary, true)
    {
        return Err(format!(
            "summary must be 1..={MAX_SUMMARY_CHARS} chars with no disallowed control chars"
        ));
    }

    let repro = payload.repro.trim();
    if repro.is_empty()
        || utf16_len(repro) > MAX_REPRO_CHARS
        || has_disallowed_control_chars(repro, true)
    {
        return Err(format!(
            "repro must be 1..={MAX_REPRO_CHARS} chars with no disallowed control chars"
        ));
    }

    let version = payload.version.trim();
    if !is_valid_version(version) {
        return Err(
            "version must match semver/tag format (1..=32 chars, no slashes or underscores)"
                .to_string(),
        );
    }

    let os_arch = payload.os_arch.trim().to_ascii_lowercase();
    if !is_valid_os_arch(&os_arch) {
        return Err(
            "os_arch must match '<os>/<arch>' (e.g. darwin/arm64, linux/x86_64)".to_string(),
        );
    }

    if let Some(ref diag) = payload.diagnostics {
        let diag_val = Value::Object(diag.clone());
        let mut key_count = 0usize;
        check_diagnostics_tree(&diag_val, 0, &mut key_count)?;
        let diag_bytes = serde_json::to_vec(&diag_val)
            .map_err(|e| format!("failed to serialize diagnostics: {e}"))?;
        if diag_bytes.len() > MAX_DIAGNOSTICS_BYTES {
            return Err(format!("diagnostics exceeds {MAX_DIAGNOSTICS_BYTES} bytes"));
        }
    }

    let serialized =
        serde_json::to_vec(payload).map_err(|e| format!("failed to serialize payload: {e}"))?;
    if serialized.is_empty() || serialized.len() > MAX_PLAINTEXT_BYTES {
        return Err(format!(
            "serialized bug report payload ({} bytes) exceeds {MAX_PLAINTEXT_BYTES}-byte limit",
            serialized.len()
        ));
    }
    Ok(serialized)
}

/// Parse JSON rejecting duplicate object keys at every nesting depth (strict RFC 8259
/// duplicate-key guard).
pub fn parse_json_no_duplicate_keys(raw: &str) -> Result<Value, String> {
    struct UniqueJsonValue(Value);

    impl<'de> Deserialize<'de> for UniqueJsonValue {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct UniqueVisitor;

            impl<'de> Visitor<'de> for UniqueVisitor {
                type Value = UniqueJsonValue;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("any valid JSON value with unique object keys")
                }

                fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                    Ok(UniqueJsonValue(Value::Bool(v)))
                }

                fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                    Ok(UniqueJsonValue(Value::Number(v.into())))
                }

                fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                    Ok(UniqueJsonValue(Value::Number(v.into())))
                }

                fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                    let n = serde_json::Number::from_f64(v)
                        .ok_or_else(|| E::custom("non-finite JSON number"))?;
                    Ok(UniqueJsonValue(Value::Number(n)))
                }

                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(UniqueJsonValue(Value::String(v.to_string())))
                }

                fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                    Ok(UniqueJsonValue(Value::String(v)))
                }

                fn visit_none<E>(self) -> Result<Self::Value, E> {
                    Ok(UniqueJsonValue(Value::Null))
                }

                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(UniqueJsonValue(Value::Null))
                }

                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let mut out = Vec::new();
                    while let Some(elem) = seq.next_element::<UniqueJsonValue>()? {
                        out.push(elem.0);
                    }
                    Ok(UniqueJsonValue(Value::Array(out)))
                }

                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut out = Map::new();
                    while let Some((k, v)) = map.next_entry::<String, UniqueJsonValue>()? {
                        if out.contains_key(&k) {
                            return Err(de::Error::custom(format!("duplicate JSON key '{k}'")));
                        }
                        out.insert(k, v.0);
                    }
                    Ok(UniqueJsonValue(Value::Object(out)))
                }
            }

            deserializer.deserialize_any(UniqueVisitor)
        }
    }

    let mut de = serde_json::Deserializer::from_str(raw);
    let parsed = UniqueJsonValue::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(parsed.0)
}

// ============================================================================
// Pure-Rust O(n) Client-Side Secret & PII Scrubber
// ============================================================================

const ALWAYS_SENSITIVE_SEGMENTS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "apikey",
    "authorization",
    "credential",
    "credentials",
    "oauth",
    "bearer",
    "mnemonic",
    "cookie",
    "jwt",
];

const ALWAYS_SENSITIVE_PAIRS: &[&str] = &[
    "api_key",
    "secret_key",
    "private_key",
    "priv_key",
    "signing_key",
    "access_key",
    "master_key",
    "auth_header",
    "session_id",
    "recovery_phrase",
    "seed_phrase",
    "backup_phrase",
];

const COMPOUND_SENSITIVE_SEGMENTS: &[&str] = &["secret", "token", "pass", "pwd", "seed"];
const BARE_AMBIGUOUS_KEYS: &[&str] = &["secret", "token", "pass", "seed"];

const BENIGN_PASS_PREFIXES: &[&str] = &[
    "first", "second", "third", "one", "two", "single", "multi", "high", "low", "band", "all",
    "by", "over", "under", "free", "day", "boarding", "hall", "green",
];

const UNAMBIGUOUS_SECRET_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "apikey",
    "api_key",
    "secret",
    "accesstoken",
    "authtoken",
    "refreshtoken",
    "idtoken",
    "sessiontoken",
    "usertoken",
    "csrftoken",
    "githubtoken",
    "tokenvalue",
    "privatekey",
    "privkey",
    "signingkey",
    "accesskey",
    "masterkey",
    "authheader",
    "authorization",
    "sessionid",
    "dbpwd",
    "walletseed",
    "seedhex",
    "setcookie",
    "mnemonic",
    "passphrase",
    "seedphrase",
    "recoveryphrase",
    "credential",
    "bearer",
    "oauth",
];

/// Baseline sensitive diagnostics key substrings (monotonic superset of server rules).
const BASELINE_SENSITIVE_DIAG_SUBSTRINGS: &[&str] = &[
    "api_key",
    "api-key",
    "apikey",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "recovery_phrase",
    "recovery-phrase",
    "recoveryphrase",
    "authorization",
    "cookie",
    "private_key",
    "private-key",
    "privatekey",
    "priv_key",
    "priv-key",
    "privkey",
    "credential",
    "bearer",
    "session_id",
    "session-id",
    "sessionid",
    "access_key",
    "access-key",
    "accesskey",
    "signing_key",
    "signing-key",
    "signingkey",
    "webhook_secret",
    "webhook-secret",
    "client_secret",
    "client-secret",
    "master_key",
    "master-key",
    "masterkey",
    "seed",
    "mnemonic",
    "jwt",
    "oauth",
];

const TOKEN_COUNTER_PREFIXES: &[&str] = &[
    "max",
    "min",
    "total",
    "prompt",
    "completion",
    "input",
    "output",
    "cached",
    "used",
];

const TOKEN_COUNTER_SUFFIXES: &[&str] = &[
    "used", "count", "limit", "total", "usage", "budget", "per_sec", "len", "length",
];

fn is_token_counter_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase().replace('-', "_");
    for prefix in TOKEN_COUNTER_PREFIXES {
        if lower == format!("{prefix}tokens") || lower == format!("{prefix}_tokens") {
            return true;
        }
    }
    for suffix in TOKEN_COUNTER_SUFFIXES {
        if lower == format!("token{suffix}")
            || lower == format!("token_{suffix}")
            || lower == format!("tokens{suffix}")
            || lower == format!("tokens_{suffix}")
        {
            return true;
        }
    }
    false
}

fn split_identifier_segments(key: &str) -> Vec<String> {
    let mut expanded = String::with_capacity(key.len() + 8);
    let chars: Vec<char> = key.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if idx > 0 && ch.is_ascii_uppercase() {
            let prev = chars[idx - 1];
            let next_is_lower = chars.get(idx + 1).is_some_and(|c| c.is_ascii_lowercase());
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_is_lower)
            {
                expanded.push('_');
            }
        }
        expanded.push(ch.to_ascii_lowercase());
    }
    expanded
        .split(['_', '-'])
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn has_unambiguous_secret_substring(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    UNAMBIGUOUS_SECRET_SUBSTRINGS
        .iter()
        .any(|stem| lower.contains(stem))
}

fn is_benign_pass_compound(segments: &[String]) -> bool {
    segments.len() == 2
        && segments[1] == "pass"
        && BENIGN_PASS_PREFIXES.contains(&segments[0].as_str())
}

/// Classify a structured `diagnostics` key name (matching the server-side scrubber).
pub fn is_sensitive_diagnostics_key(key: &str) -> bool {
    if is_token_counter_key(key) {
        return false;
    }
    let segments = split_identifier_segments(key);
    if segments.is_empty() || is_benign_pass_compound(&segments) {
        return false;
    }
    let lower = key.to_ascii_lowercase();
    if BASELINE_SENSITIVE_DIAG_SUBSTRINGS
        .iter()
        .any(|stem| lower.contains(stem))
    {
        return true;
    }
    if has_unambiguous_secret_substring(key) {
        return true;
    }
    for seg in &segments {
        if ALWAYS_SENSITIVE_SEGMENTS.contains(&seg.as_str())
            || COMPOUND_SENSITIVE_SEGMENTS.contains(&seg.as_str())
            || seg == "auth"
        {
            return true;
        }
    }
    for pair in segments.windows(2) {
        let joined = format!("{}_{}", pair[0], pair[1]);
        if ALWAYS_SENSITIVE_PAIRS.contains(&joined.as_str()) {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AssignmentKeyKind {
    Always,
    Bare,
    None,
}

fn classify_assignment_key(key: &str) -> AssignmentKeyKind {
    if is_token_counter_key(key) {
        return AssignmentKeyKind::None;
    }
    let segments = split_identifier_segments(key);
    if segments.is_empty() {
        return AssignmentKeyKind::None;
    }
    if segments.len() == 1 && BARE_AMBIGUOUS_KEYS.contains(&segments[0].as_str()) {
        return AssignmentKeyKind::Bare;
    }
    if has_unambiguous_secret_substring(key) {
        return AssignmentKeyKind::Always;
    }
    if is_benign_pass_compound(&segments) {
        return AssignmentKeyKind::None;
    }
    for seg in &segments {
        if ALWAYS_SENSITIVE_SEGMENTS.contains(&seg.as_str()) {
            return AssignmentKeyKind::Always;
        }
    }
    for pair in segments.windows(2) {
        let joined = format!("{}_{}", pair[0], pair[1]);
        if ALWAYS_SENSITIVE_PAIRS.contains(&joined.as_str()) {
            return AssignmentKeyKind::Always;
        }
    }
    if segments.len() >= 2 {
        for seg in &segments {
            if COMPOUND_SENSITIVE_SEGMENTS.contains(&seg.as_str()) {
                return AssignmentKeyKind::Always;
            }
        }
    }
    AssignmentKeyKind::None
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn is_word_boundary_before(bytes: &[u8], i: usize) -> bool {
    i == 0 || !is_word_byte(bytes[i - 1])
}

#[inline]
fn is_word_boundary_after(bytes: &[u8], end: usize) -> bool {
    end >= bytes.len() || !is_word_byte(bytes[end])
}

#[inline]
fn is_base64url_or_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

/// A web address or a DID, which may follow a sensitive key without being a secret itself.
/// URLs with a password are redacted by [`match_credentialed_url`].
fn starts_with_public_address(value: &str) -> bool {
    [
        "http://",
        "https://",
        "ws://",
        "wss://",
        "did:webvh:",
        "did:key:",
    ]
    .iter()
    .any(|prefix| starts_with_ignore_ascii_case(value, prefix))
}

/// Whether a quote that closes before `rest` ends the value, as in `"abc",` but not `"ab":cd`.
fn quote_ends_value(rest: &str) -> bool {
    let mut chars = rest.chars();
    match chars.next() {
        None | Some(',' | ';' | ')' | ']' | '}') => true,
        Some('.' | '!' | '?') => chars.next().is_none_or(char::is_whitespace),
        Some(c) => c.is_whitespace(),
    }
}

/// Whether an unescaped quote at `s[u]` looks like the opening quote of a following token (e.g.
/// `api_key="Zx81..."` or `said "boom"`) rather than the closing quote of the current value.
fn is_likely_opening_quote(s: &str, u: usize) -> bool {
    let after = &s[u + 1..];
    if quote_ends_value(after) || after.starts_with("/>") || after.starts_with('>') {
        return false;
    }
    let before = s[..u].trim_end_matches([' ', '\t']);
    before.len() < u
        || matches!(
            before.as_bytes().last(),
            Some(b'=' | b':' | b'(' | b'[' | b'{' | b',' | b';' | b'|')
        )
}

/// How [`find_closing_quote`] handles an escaped quote at end of line when no unescaped closing
/// quote exists.
#[derive(Clone, Copy, PartialEq, Eq)]
enum UnclosedEscapedFallback {
    /// Return the last escaped quote unconditionally (used by KV assignment scanning, whose `None`
    /// branch falls back to single-word `kv_value_end`).
    Any,
    /// Only treat the last escaped quote as closing when the escaped-quote count is odd and it is
    /// immediately followed by a closing delimiter (used by CLI flag scanning, whose `None` branch
    /// fails closed through end of line).
    OddDelimited,
}

/// Find the byte offset of the closing `quote` in `s`, stopping at `\n` so scanning stays strictly
/// linear `O(n)` and never crosses unrelated lines (bare `\r` inside a closed quoted value is
/// allowed, while CRLF `\r\n` stops at `\n`).
///
/// Backslash escapes apply to `"` and `'` so values like `"my \"secret\" pass"` do not split at
/// an escaped quote; backticks are matched literally. When the first unescaped quote after an
/// escaped quote opens a following token (e.g.
/// `password="my secret pass phrase\" api_key="Zx81 kfQpLm"`), fall back to the last escaped
/// quote seen before it so neither secret leaks. When no unescaped quote exists before `\n`/EOF,
/// `eol_fallback` chooses between returning `last_escaped` unconditionally (KV caller) or requiring
/// an odd escaped-quote count followed by a closing delimiter (CLI caller, which fails closed to
/// end of line on `None`).
fn find_closing_quote(s: &str, quote: u8, eol_fallback: UnclosedEscapedFallback) -> Option<usize> {
    let bytes = s.as_bytes();
    let allow_escape = matches!(quote, b'"' | b'\'');
    let mut escaped = false;
    let mut last_escaped = None;
    let mut escaped_count = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            break;
        }
        if escaped {
            escaped = false;
            if b == quote {
                last_escaped = Some(i);
                escaped_count += 1;
            }
            continue;
        }
        if allow_escape && b == b'\\' {
            escaped = true;
            continue;
        }
        if b == quote {
            if let Some(esc) = last_escaped {
                if !s[esc + 1..i].trim().is_empty() && is_likely_opening_quote(s, i) {
                    return Some(esc);
                }
            }
            return Some(i);
        }
    }
    match eol_fallback {
        UnclosedEscapedFallback::Any => last_escaped,
        UnclosedEscapedFallback::OddDelimited => last_escaped.filter(|&esc| {
            escaped_count % 2 == 1 && {
                let after = &s[esc + 1..];
                quote_ends_value(after)
                    || matches!(after.as_bytes().first(), Some(b'>' | b'/' | b'|' | b'&'))
            }
        }),
    }
}

/// End of a trailing unquoted run starting immediately after a closing quote, stopping before
/// any adjacent sensitive key assignment (such as `|api_key: <val>`) so it is never swallowed.
fn post_quote_value_end(input: &str, start: usize, eol: usize) -> usize {
    let bytes = input.as_bytes();
    let mut scan = start;
    while scan < eol {
        let b = bytes[scan];
        if b >= 0x80 {
            let ch = input[scan..eol].chars().next().unwrap();
            if ch.is_whitespace() || ('\u{e000}'..='\u{f8ff}').contains(&ch) {
                break;
            }
            scan += ch.len_utf8();
            continue;
        }
        if b.is_ascii_whitespace() {
            break;
        }
        let is_id_start = b.is_ascii_alphanumeric() || b == b'_';
        let preceded_by_id = scan > start
            && (bytes[scan - 1].is_ascii_alphanumeric() || matches!(bytes[scan - 1], b'_' | b'-'));
        if is_id_start && !preceded_by_id {
            let mut key_end = scan;
            while key_end < eol
                && key_end - scan < 128
                && (bytes[key_end].is_ascii_alphanumeric() || matches!(bytes[key_end], b'_' | b'-'))
            {
                key_end += 1;
            }
            if classify_assignment_key(&input[scan..key_end]) != AssignmentKeyKind::None {
                let mut p = key_end;
                if p < eol && matches!(bytes[p], b'"' | b'\'') {
                    p += 1;
                }
                while p < eol && matches!(bytes[p], b' ' | b'\t') {
                    p += 1;
                }
                if p < eol && matches!(bytes[p], b':' | b'=') {
                    let is_path = bytes[p] == b':' && bytes.get(p + 1) == Some(&b':');
                    if !is_path {
                        let mut cut = scan;
                        while cut > start
                            && matches!(
                                bytes[cut - 1],
                                b'|' | b'>'
                                    | b'<'
                                    | b'/'
                                    | b'\\'
                                    | b'&'
                                    | b';'
                                    | b','
                                    | b'"'
                                    | b'\''
                            )
                        {
                            cut -= 1;
                        }
                        return kv_value_end(input, start, cut);
                    }
                }
            }
            scan = key_end;
            continue;
        }
        scan += 1;
    }
    kv_value_end(input, start, scan)
}

/// End of the value at `start` that has no quotes around it, or `start` if it is no secret.
///
/// The value goes on to the next whitespace, because any character may be part of a secret. Only
/// punctuation that belongs to the text around it is left out: a final `.` or an unpaired `)`.
/// `bugs-intake/src/scrubber.ts` in layr0-infra reads values the same way.
fn kv_value_end(input: &str, start: usize, eol: usize) -> usize {
    let rest = &input[start..eol];
    if starts_with_public_address(rest) {
        return start;
    }
    // Sentinels of earlier redactions are private-use characters (`pick_sentinel`).
    let is_end = |c: char| c.is_whitespace() || ('\u{e000}'..='\u{f8ff}').contains(&c);
    let mut value = &rest[..rest.find(is_end).unwrap_or(rest.len())];
    let count = |c: char| value.matches(c).count();
    let mut unpaired = [
        (')', count(')').saturating_sub(count('('))),
        (']', count(']').saturating_sub(count('['))),
        ('}', count('}').saturating_sub(count('{'))),
        ('"', count('"') % 2),
        ('\'', count('\'') % 2),
        ('`', count('`') % 2),
    ];
    while let Some(last) = value.chars().next_back() {
        if !matches!(last, ',' | ';' | '.' | '!' | '?') {
            match unpaired.iter_mut().find(|(c, n)| *c == last && *n > 0) {
                Some((_, n)) => *n -= 1,
                None => break,
            }
        }
        value = &value[..value.len() - 1];
    }
    start + value.len()
}

/// `value` without the quotes, brackets and punctuation around it.
fn kv_value_core(value: &str) -> &str {
    value
        .trim_start_matches(['(', '[', '{', '"', '\'', '`'])
        .trim_end_matches([')', ']', '}', '"', '\'', '`', '.', ',', ';', '!', '?'])
}

fn is_plain_english_word(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic() && chars.all(|c| c.is_ascii_lowercase())
}

/// Prose or a type after `token:`, such as `expired`, `Option::None` or `Option<String>`.
fn is_plain_words(value: &str) -> bool {
    value
        .split([':', '<', '>', ','])
        .all(|word| word.is_empty() || is_plain_english_word(word))
}

fn pick_sentinel(input: &str) -> Result<char, String> {
    for code in 0xE000u32..=0xF8FFu32 {
        if let Some(ch) = char::from_u32(code) {
            if !input.contains(ch) {
                return Ok(ch);
            }
        }
    }
    Err("scrubber failed closed: input exhausts Private Use Area sentinels".to_string())
}

fn is_sentinel_only(s: &str, sentinel: char) -> bool {
    let trimmed = s.trim();
    let Some(rest) = trimmed.strip_prefix(sentinel) else {
        return false;
    };
    let Some(inner) = rest.strip_suffix(sentinel) else {
        return false;
    };
    !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit())
}

fn push_slot(slots: &mut Vec<String>, sentinel: char, replacement: &str, out: &mut String) {
    let idx = slots.len();
    slots.push(replacement.to_string());
    out.push(sentinel);
    out.push_str(&idx.to_string());
    out.push(sentinel);
}

/// Apply an ASCII-triggered O(n) match function across `input`, replacing matched byte ranges
/// with collision-free sentinel slots. Non-ASCII characters are copied verbatim safely.
fn apply_scan_rule<F>(
    input: &str,
    sentinel: char,
    slots: &mut Vec<String>,
    mut try_match: F,
) -> (String, usize)
where
    F: FnMut(&str, usize) -> Option<(usize, &'static str)>,
{
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    let mut count = 0usize;

    while i < bytes.len() {
        if bytes[i] >= 0x80 {
            let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
            i += ch_len;
            continue;
        }
        if let Some((end, replacement)) = try_match(input, i) {
            debug_assert!(end > i && end <= bytes.len());
            out.push_str(&input[cursor..i]);
            push_slot(slots, sentinel, replacement, &mut out);
            cursor = end;
            i = end;
            count += 1;
        } else {
            i += 1;
        }
    }

    if count == 0 {
        (input.to_string(), 0)
    } else {
        out.push_str(&input[cursor..]);
        (out, count)
    }
}

fn match_pem_header(s: &str, i: usize, marker: &str) -> Option<usize> {
    if !s[i..].starts_with(marker) {
        return None;
    }
    let after_marker = i + marker.len();
    let tail = &s.as_bytes()[after_marker..];
    let suffix = b"PRIVATE KEY-----";
    let mut len = 0usize;
    while len <= 40 && len < tail.len() {
        if tail[len..].starts_with(suffix) {
            return Some(after_marker + len + suffix.len());
        }
        let b = tail[len];
        if !(b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ') {
            return None;
        }
        len += 1;
    }
    None
}

fn match_pem_private_key(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let header_end = match_pem_header(s, i, "-----BEGIN ")?;
    let mut pos = header_end;
    while let Some(rel) = s[pos..].find("-----END ") {
        let candidate = pos + rel;
        if let Some(end_pos) = match_pem_header(s, candidate, "-----END ") {
            return Some((end_pos, "[REDACTED:pem_private_key]"));
        }
        pos = candidate + "-----END ".len();
    }
    // Truncated PEM private key: redact through end of string.
    Some((s.len(), "[REDACTED:pem_private_key]"))
}

fn match_github_token(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if !is_word_boundary_before(bytes, i) {
        return None;
    }
    let rest = &s[i..];
    let (prefix_len, allow_underscore) = if rest.starts_with("github_pat_") {
        (11usize, true)
    } else if rest.len() >= 4
        && rest.starts_with("gh")
        && matches!(bytes[i + 2], b'p' | b'o' | b'u' | b's' | b'r')
        && bytes[i + 3] == b'_'
    {
        (4usize, false)
    } else {
        return None;
    };

    let mut end = i + prefix_len;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || (allow_underscore && bytes[end] == b'_'))
    {
        end += 1;
    }
    let body_len = end - (i + prefix_len);
    if (20..=255).contains(&body_len) && is_word_boundary_after(bytes, end) {
        Some((end, "[REDACTED:github_token]"))
    } else {
        None
    }
}

fn match_aws_access_key(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if !is_word_boundary_before(bytes, i) || i + 20 > bytes.len() {
        return None;
    }
    let prefix = &bytes[i..i + 4];
    if !matches!(prefix, b"AKIA" | b"ASIA" | b"AIDA" | b"AROA") {
        return None;
    }
    if bytes[i + 4..i + 20]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && is_word_boundary_after(bytes, i + 20)
    {
        Some((i + 20, "[REDACTED:aws_access_key]"))
    } else {
        None
    }
}

fn match_stripe_secret_key(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if !is_word_boundary_before(bytes, i) {
        return None;
    }
    let rest = &s[i..];
    let prefix_len = if rest.starts_with("sk_live_")
        || rest.starts_with("sk_test_")
        || rest.starts_with("rk_live_")
        || rest.starts_with("rk_test_")
    {
        8usize
    } else if rest.starts_with("whsec_") {
        6usize
    } else {
        return None;
    };
    let mut end = i + prefix_len;
    while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
        end += 1;
    }
    if end - (i + prefix_len) >= 16 && is_word_boundary_after(bytes, end) {
        Some((end, "[REDACTED:stripe_secret_key]"))
    } else {
        None
    }
}

fn match_slack_token(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if !is_word_boundary_before(bytes, i) || i + 5 > bytes.len() {
        return None;
    }
    if !s[i..].starts_with("xox")
        || !matches!(bytes[i + 3], b'b' | b'a' | b'p' | b'r' | b's')
        || bytes[i + 4] != b'-'
    {
        return None;
    }
    let mut end = i + 5;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-') {
        end += 1;
    }
    if end - (i + 5) >= 16 && is_word_boundary_after(bytes, end) {
        Some((end, "[REDACTED:slack_token]"))
    } else {
        None
    }
}

fn match_api_key_sk(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if !is_word_boundary_before(bytes, i) || !s[i..].starts_with("sk-") {
        return None;
    }
    let mut body_start = i + 3;
    for sub in ["proj-", "ant-", "live-", "test-"] {
        if s[body_start..].starts_with(sub) {
            body_start += sub.len();
            break;
        }
    }
    let mut end = body_start;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
    {
        end += 1;
    }
    if end - body_start >= 20 && is_word_boundary_after(bytes, end) {
        Some((end, "[REDACTED:api_key]"))
    } else {
        None
    }
}

fn starts_with_ignore_ascii_case(s: &str, pat: &str) -> bool {
    s.len() >= pat.len() && s.as_bytes()[..pat.len()].eq_ignore_ascii_case(pat.as_bytes())
}

fn match_authorization_header(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if !is_word_boundary_before(bytes, i)
        || !starts_with_ignore_ascii_case(&s[i..], "authorization")
    {
        return None;
    }
    let mut pos = i + "authorization".len();
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos >= bytes.len() || bytes[pos] != b':' {
        return None;
    }
    pos += 1;
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    let scheme_len = if starts_with_ignore_ascii_case(&s[pos..], "bearer") {
        6
    } else if starts_with_ignore_ascii_case(&s[pos..], "basic")
        || starts_with_ignore_ascii_case(&s[pos..], "token")
    {
        5
    } else {
        return None;
    };
    pos += scheme_len;
    let ws_start = pos;
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos == ws_start {
        return None;
    }
    let tok_start = pos;
    while pos < bytes.len() && is_base64url_or_token_byte(bytes[pos]) {
        pos += 1;
    }
    if pos - tok_start >= 8 {
        Some((pos, "Authorization: [REDACTED:auth_header]"))
    } else {
        None
    }
}

fn match_bearer_token(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if !is_word_boundary_before(bytes, i) || !starts_with_ignore_ascii_case(&s[i..], "bearer") {
        return None;
    }
    let mut pos = i + 6;
    let ws_start = pos;
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos == ws_start {
        return None;
    }
    let tok_start = pos;
    while pos < bytes.len() && is_base64url_or_token_byte(bytes[pos]) {
        pos += 1;
    }
    if pos - tok_start >= 16 && is_word_boundary_after(bytes, pos) {
        Some((pos, "Bearer [REDACTED:bearer_token]"))
    } else {
        None
    }
}

const CLI_SECRET_FLAGS: &[&str] = &[
    "--password",
    "--passwd",
    "--passphrase",
    "--api-key",
    "--apikey",
    "--secret",
    "--token",
    "--access-token",
    "--auth-token",
    "--client-secret",
    "--webhook-secret",
    "--private-key",
    "--signing-key",
    "--mnemonic",
];

fn match_cli_secret_flag(s: &str, i: usize, sentinel: char) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if bytes[i] != b'-' {
        return None;
    }
    if i > 0 && !bytes[i - 1].is_ascii_whitespace() {
        return None;
    }
    let flag = CLI_SECRET_FLAGS
        .iter()
        .find(|&&f| starts_with_ignore_ascii_case(&s[i..], f))?;
    let mut pos = i + flag.len();
    // Require whitespace separator (equals form is handled by KV assignment scanner).
    let ws_start = pos;
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos == ws_start || pos >= bytes.len() {
        return None;
    }
    let first = bytes[pos];
    if first == b'-' {
        return None;
    }
    // Neither scan may look for the end of the line first. With many flags on one long line that
    // would take quadratic time.
    if matches!(first, b'"' | b'\'' | b'`') {
        if let Some(rel_close) =
            find_closing_quote(&s[pos + 1..], first, UnclosedEscapedFallback::OddDelimited)
        {
            let close_idx = pos + 1 + rel_close;
            let inner = s[pos + 1..close_idx].trim();
            if inner.len() >= 6 && !is_sentinel_only(inner, sentinel) {
                return Some((close_idx + 1, "[REDACTED:cli_secret_flag]"));
            }
            return None;
        }
        // No closing quote on the line: fail closed through end of line without crossing lines.
        let eol = find_line_end(s, pos + 1);
        let inner = s[pos + 1..eol].trim();
        if inner.len() >= 6 && !is_sentinel_only(inner, sentinel) {
            return Some((eol, "[REDACTED:cli_secret_flag]"));
        }
        return None;
    }
    let end = kv_value_end(s, pos, bytes.len());
    (kv_value_core(&s[pos..end]).len() >= 6).then_some((end, "[REDACTED:cli_secret_flag]"))
}

fn find_line_end(text: &str, from: usize) -> usize {
    let bytes = text.as_bytes();
    match text[from..].find('\n') {
        None => bytes.len(),
        Some(rel) => {
            let lf = from + rel;
            if lf > from && bytes[lf - 1] == b'\r' {
                lf - 1
            } else {
                lf
            }
        }
    }
}

fn advance_past_newline(text: &str, eol: usize) -> usize {
    let bytes = text.as_bytes();
    if eol >= bytes.len() {
        return bytes.len();
    }
    if bytes[eol] == b'\r' && bytes.get(eol + 1) == Some(&b'\n') {
        return eol + 2;
    }
    if bytes[eol] == b'\n' {
        return eol + 1;
    }
    eol
}

fn is_valid_phrase_word_line(line: &str) -> (bool, bool, usize) {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('`')
        || trimmed.starts_with('#')
        || trimmed.starts_with("---")
    {
        return (false, false, 0);
    }

    // Check numbered (`1. abandon`, `1) abandon`, `12: abandon`) or bulleted (`- abandon`, `* abandon`, `• abandon`)
    let rest_opt = if let Some(r) = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("• "))
    {
        Some(r.trim_start())
    } else if let Some(r) = trimmed
        .strip_prefix("-\t")
        .or_else(|| trimmed.strip_prefix("*\t"))
    {
        Some(r.trim_start())
    } else {
        let b = trimmed.as_bytes();
        let mut d = 0usize;
        while d < b.len() && d < 2 && b[d].is_ascii_digit() {
            d += 1;
        }
        if d > 0
            && d < b.len()
            && matches!(b[d], b'.' | b')' | b':' | b'-')
            && b.get(d + 1).is_some_and(|c| matches!(c, b' ' | b'\t'))
        {
            Some(trimmed[d + 2..].trim_start())
        } else {
            None
        }
    };

    if let Some(rest) = rest_opt {
        let mut words = 0usize;
        for tok in rest.split_ascii_whitespace() {
            // Allow inline numbering like `1. abandon 2. ability`.
            let tb = tok.as_bytes();
            let is_inline_num = (tb.len() == 2
                && tb[0].is_ascii_digit()
                && matches!(tb[1], b'.' | b')' | b':' | b'-'))
                || (tb.len() == 3
                    && tb[0].is_ascii_digit()
                    && tb[1].is_ascii_digit()
                    && matches!(tb[2], b'.' | b')' | b':' | b'-'));
            if is_inline_num {
                continue;
            }
            if !(2..=25).contains(&tok.len())
                || !tb[0].is_ascii_alphabetic()
                || !tb
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            {
                return (false, false, 0);
            }
            words += 1;
        }
        if words > 0 {
            return (true, true, words);
        }
        return (false, false, 0);
    }

    // Plain lowercase BIP-39 / word-list line (1+ lowercase words, 3..=14 chars each)
    let mut words = 0usize;
    for tok in trimmed.split_ascii_whitespace() {
        if !(3..=14).contains(&tok.len()) || !tok.bytes().all(|c| c.is_ascii_lowercase()) {
            return (false, false, 0);
        }
        words += 1;
    }
    if words > 0 {
        (true, false, words)
    } else {
        (false, false, 0)
    }
}

fn match_recovery_phrase_header(s: &str, i: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if !is_word_boundary_before(bytes, i) {
        return None;
    }
    let mut pos = if starts_with_ignore_ascii_case(&s[i..], "mnemonic") {
        i + "mnemonic".len()
    } else {
        let prefix_len = if starts_with_ignore_ascii_case(&s[i..], "recovery") {
            8
        } else if starts_with_ignore_ascii_case(&s[i..], "backup")
            || starts_with_ignore_ascii_case(&s[i..], "secret")
        {
            6
        } else if starts_with_ignore_ascii_case(&s[i..], "seed") {
            4
        } else {
            return None;
        };
        let mut p = i + prefix_len;
        let sep_start = p;
        while p < bytes.len() && matches!(bytes[p], b' ' | b'\t' | b'_' | b'-') {
            p += 1;
        }
        if p == sep_start || !starts_with_ignore_ascii_case(&s[p..], "phrase") {
            return None;
        }
        p + "phrase".len()
    };

    if !is_word_boundary_after(bytes, pos) {
        return None;
    }
    // Optional ` is`
    let save = pos;
    let mut ws = pos;
    while ws < bytes.len() && matches!(bytes[ws], b' ' | b'\t') {
        ws += 1;
    }
    if ws > pos
        && starts_with_ignore_ascii_case(&s[ws..], "is")
        && is_word_boundary_after(bytes, ws + 2)
    {
        pos = ws + 2;
    } else {
        pos = save;
    }
    if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
        pos += 1;
    }
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos < bytes.len() && matches!(bytes[pos], b':' | b'=') {
        Some(pos + 1)
    } else {
        None
    }
}

/// Strictly O(n) recovery / seed / backup / secret phrase and mnemonic scanner
/// (handles inline values, backticks, blank lines, numbered/bulleted lists,
/// one-word-per-line lists, and fenced blocks).
fn scrub_recovery_phrases(input: &str, sentinel: char, slots: &mut Vec<String>) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    let mut count = 0usize;

    while i < bytes.len() {
        if bytes[i] >= 0x80 {
            let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
            i += ch_len;
            continue;
        }
        let Some(after_sep) = match_recovery_phrase_header(input, i) else {
            i += 1;
            continue;
        };

        let eol = find_line_end(input, after_sep);
        let same_line_raw = input[after_sep..eol].trim();
        let mut same_line_inner = same_line_raw
            .strip_suffix(',')
            .unwrap_or(same_line_raw)
            .trim();
        if same_line_inner.len() >= 2
            && ((same_line_inner.starts_with('"') && same_line_inner.ends_with('"'))
                || (same_line_inner.starts_with('\'') && same_line_inner.ends_with('\''))
                || (same_line_inner.starts_with('`') && same_line_inner.ends_with('`')))
        {
            same_line_inner = same_line_inner[1..same_line_inner.len() - 1].trim();
        }

        if is_sentinel_only(same_line_inner, sentinel) {
            i = after_sep;
            continue;
        }

        let same_line_has_value =
            same_line_inner.len() >= 8 && !same_line_inner.bytes().all(|b| b == b'`');
        let mut redact_end: Option<usize> = same_line_has_value.then_some(eol);

        if eol < bytes.len() {
            let mut pos = advance_past_newline(input, eol);
            // Allow at most 1 blank line immediately after header.
            if pos < bytes.len() {
                let next_eol = find_line_end(input, pos);
                if input[pos..next_eol].trim().is_empty() && next_eol < bytes.len() {
                    pos = advance_past_newline(input, next_eol);
                }
            }

            // Optional fenced code block inside the field.
            let mut fence_prefix: Option<&str> = None;
            if pos < bytes.len() {
                let fence_eol = find_line_end(input, pos);
                let fence_line = input[pos..fence_eol].trim();
                let ticks = fence_line.bytes().take_while(|&b| b == b'`').count();
                if ticks >= 3
                    && fence_line[ticks..]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                    && fence_eol < bytes.len()
                {
                    fence_prefix = Some(&fence_line[..ticks]);
                    pos = advance_past_newline(input, fence_eol);
                }
            }

            let mut total_words = 0usize;
            let mut any_numbered_or_bulleted = false;
            let mut matched_lines = 0usize;
            let mut last_matched_end: Option<usize> = None;
            let mut scan_pos = pos;

            while scan_pos < bytes.len() {
                let line_eol = find_line_end(input, scan_pos);
                let line_text = &input[scan_pos..line_eol];
                if let Some(fp) = fence_prefix {
                    if line_text.trim() == fp {
                        if matched_lines > 0 {
                            last_matched_end = Some(line_eol);
                        }
                        break;
                    }
                }
                let (ok, num_or_bul, words) = is_valid_phrase_word_line(line_text);
                if !ok {
                    break;
                }
                matched_lines += 1;
                total_words += words;
                any_numbered_or_bulleted |= num_or_bul;
                last_matched_end = Some(line_eol);
                if line_eol >= bytes.len() {
                    break;
                }
                scan_pos = advance_past_newline(input, line_eol);
            }

            if let Some(end) = last_matched_end {
                if any_numbered_or_bulleted || total_words >= 3 || same_line_has_value {
                    redact_end = Some(end);
                }
            }
        }

        if let Some(end) = redact_end {
            out.push_str(&input[cursor..i]);
            push_slot(slots, sentinel, "[REDACTED:recovery_phrase]", &mut out);
            cursor = end;
            i = end;
            count += 1;
        } else {
            i = after_sep;
        }
    }

    if count == 0 {
        (input.to_string(), 0)
    } else {
        out.push_str(&input[cursor..]);
        (out, count)
    }
}

fn match_jwt_token(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if !is_word_boundary_before(bytes, i) || !s[i..].starts_with("eyJ") {
        return None;
    }
    let scan_seg = |start: usize| -> usize {
        let mut p = start;
        while p < bytes.len()
            && (bytes[p].is_ascii_alphanumeric() || matches!(bytes[p], b'_' | b'-'))
        {
            p += 1;
        }
        p
    };
    let p1 = scan_seg(i + 3);
    if p1 - (i + 3) < 10 || !s[p1..].starts_with(".eyJ") {
        return None;
    }
    let p2 = scan_seg(p1 + 4);
    if p2 - (p1 + 4) < 10 || p2 >= bytes.len() || bytes[p2] != b'.' {
        return None;
    }
    let p3 = scan_seg(p2 + 1);
    if p3 - (p2 + 1) >= 10 && is_word_boundary_after(bytes, p3) {
        Some((p3, "[REDACTED:jwt]"))
    } else {
        None
    }
}

/// RFC 3986 URL of any scheme with a password: `scheme://[user]:password@host`.
///
/// Passwords pasted without percent-encoding match too. Linear: a scheme is read once, from its
/// first byte, and no later scan goes past the next `/`, so scans of different URLs do not overlap.
fn match_credentialed_url(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    let is_scheme_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.');
    let scan = |from: usize, accept: &dyn Fn(u8) -> bool| {
        let len = bytes[from..].iter().take_while(|b| accept(**b)).count();
        from + len
    };
    if i > 0 && is_scheme_byte(bytes[i - 1]) {
        return None;
    }
    let scheme_end = scan(i, &is_scheme_byte);
    // The run may start with a list dash or a digit from the text before the URL.
    if !bytes[i..scheme_end].iter().any(u8::is_ascii_alphabetic)
        || !bytes[scheme_end..].starts_with(b"://")
    {
        return None;
    }
    let user_start = scheme_end + 3;
    if bytes.get(user_start) == Some(&b'[') {
        return None; // IPv6 host
    }
    // Quotes and angle brackets end a URL in JSON, HTML and Markdown.
    let user_end = scan(user_start, &|b| {
        !b.is_ascii_whitespace() && !matches!(b, b':' | b'/' | b'"' | b'<' | b'>' | b'`')
    });
    if bytes.get(user_end) != Some(&b':') {
        return None;
    }
    let pass_start = user_end + 1;
    let port_end = scan(pass_start, &|b| b.is_ascii_digit());
    // `host:8080?name=` and `"host:8080"` have a port, not a password. Anything less clear may be
    // a password that was pasted as it is, such as `8080,abc` or `12)abc`.
    let ends_port = match bytes.get(port_end) {
        Some(b'"' | b'<' | b'>' | b'`') => true,
        Some(b'\'' | b')' | b',') => bytes
            .get(port_end + 1)
            .is_none_or(|b| b.is_ascii_whitespace() || b.is_ascii_punctuation()),
        Some(b'?') => {
            let name_end = scan(port_end + 1, &is_word_byte);
            name_end > port_end + 1 && bytes.get(name_end) == Some(&b'=')
        }
        _ => false,
    };
    let is_port = ends_port && (1..=5).contains(&(port_end - pass_start));
    if is_port {
        return None;
    }
    // The password goes on to the last `@`, because it may contain or start with one itself.
    let authority_end = scan(pass_start, &|b| !b.is_ascii_whitespace() && b != b'/');
    let pass_len = bytes[pass_start..authority_end]
        .iter()
        .rposition(|b| *b == b'@')
        .filter(|len| *len > 0)?;
    let host_start = pass_start + pass_len + 1;
    let host_end = scan(host_start, &|b| {
        !b.is_ascii_whitespace() && !matches!(b, b'/' | b'"' | b'\'' | b'<' | b'>' | b'`' | b')')
    });
    Some((host_end, "[REDACTED:credentialed_url]"))
}

fn scrub_kv_secret_assignments(
    input: &str,
    sentinel: char,
    slots: &mut Vec<String>,
) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    let mut count = 0usize;
    // Up to here the text is known to be plain words, so `token:token:token:...` is read once.
    let mut plain_until = 0usize;
    // End of the current line. It is looked up once per line, not once per key.
    let mut eol = 0usize;

    while i < bytes.len() {
        if bytes[i] >= 0x80 {
            let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
            i += ch_len;
            continue;
        }
        let is_id_start = bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_';
        let preceded_by_id =
            i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'_' | b'-'));
        if !is_id_start || preceded_by_id {
            i += 1;
            continue;
        }

        let key_start = i;
        let mut key_end = i;
        while key_end < bytes.len()
            && key_end - key_start < 128
            && (bytes[key_end].is_ascii_alphanumeric() || matches!(bytes[key_end], b'_' | b'-'))
        {
            key_end += 1;
        }
        let key = &input[key_start..key_end];
        let mut pos = key_end;
        let key_quoted = if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
            pos += 1;
            true
        } else {
            false
        };
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos >= bytes.len() || !matches!(bytes[pos], b':' | b'=') {
            i = key_end;
            continue;
        }
        let sep = bytes[pos];
        pos += 1;

        let kind = classify_assignment_key(key);
        // `Token::new` is a path, not an assignment.
        let is_path = sep == b':' && bytes.get(pos) == Some(&b':');
        let is_plain = kind == AssignmentKeyKind::Bare && pos < plain_until;
        if kind == AssignmentKeyKind::None || is_path || is_plain {
            i = pos;
            continue;
        }

        if eol < pos {
            eol = find_line_end(input, pos);
        }

        let mut val_start = pos;
        while val_start < eol && matches!(bytes[val_start], b' ' | b'\t') {
            val_start += 1;
        }

        let certain = kind == AssignmentKeyKind::Always || sep == b'=' || key_quoted;
        let mut redact_end: Option<usize> = None;
        if val_start < eol {
            let first = bytes[val_start];
            let close = matches!(first, b'"' | b'\'' | b'`')
                .then(|| {
                    find_closing_quote(
                        &input[val_start + 1..eol],
                        first,
                        UnclosedEscapedFallback::Any,
                    )
                })
                .flatten()
                .map(|rel_close| val_start + 1 + rel_close);
            if let Some(close) = close {
                let inner = input[val_start + 1..close].trim();
                let not_sentinel_only = !is_sentinel_only(inner, sentinel);
                let quoted_ok =
                    inner.len() >= 6 && not_sentinel_only && !inner.bytes().all(|b| b == b'`');
                if quote_ends_value(&input[close + 1..eol]) {
                    if quoted_ok {
                        redact_end = Some(close + 1);
                    }
                } else if not_sentinel_only {
                    // When non-delimiter text follows a closing quote (e.g. `/>`, `>`, `|psql`,
                    // literal `\n`, or `:Xk29...`), extend through the later of the closing quote
                    // and the trailing unquoted run (stopping before any adjacent sensitive key
                    // assignment) so quoted spaces are never split at the first word.
                    let val_end = (close + 1).max(post_quote_value_end(input, close + 1, eol));
                    let core = kv_value_core(&input[val_start..val_end]);
                    if quoted_ok || (certain && core.len() >= 6) {
                        redact_end = Some(val_end);
                    } else if !certain && is_plain_words(core) {
                        plain_until = val_end;
                    } else if !certain && core.len() >= 8 {
                        redact_end = Some(val_end);
                    }
                }
            } else {
                let val_end = kv_value_end(input, val_start, eol);
                let core = kv_value_core(&input[val_start..val_end]);
                if certain {
                    redact_end = (core.len() >= 6).then_some(val_end);
                } else if is_plain_words(core) {
                    plain_until = val_end;
                } else if core.len() >= 8 {
                    redact_end = Some(val_end);
                }
            }
        } else if eol < bytes.len() {
            // Next-line value (allowing at most 1 blank line, e.g. `password:\n\n<value>`).
            let mut next_start = advance_past_newline(input, eol);
            let mut next_eol = find_line_end(input, next_start);
            if input[next_start..next_eol].trim().is_empty() && next_eol < bytes.len() {
                next_start = advance_past_newline(input, next_eol);
                next_eol = find_line_end(input, next_start);
            }
            let next_trimmed = input[next_start..next_eol].trim();
            if next_trimmed.len() >= 6
                && !next_trimmed.starts_with("```")
                && !next_trimmed.starts_with('#')
                && !next_trimmed.starts_with("---")
                && !is_sentinel_only(next_trimmed, sentinel)
                && !next_trimmed.contains(sentinel)
            {
                let mut unwrapped = next_trimmed;
                let mut quoted_or_ticked = false;
                if unwrapped.len() >= 2
                    && ((unwrapped.starts_with('"') && unwrapped.ends_with('"'))
                        || (unwrapped.starts_with('\'') && unwrapped.ends_with('\''))
                        || (unwrapped.starts_with('`') && unwrapped.ends_with('`')))
                {
                    unwrapped = &unwrapped[1..unwrapped.len() - 1];
                    quoted_or_ticked = true;
                } else if unwrapped.len() >= 7
                    && (unwrapped.starts_with('"')
                        || unwrapped.starts_with('\'')
                        || unwrapped.starts_with('`'))
                {
                    unwrapped = &unwrapped[1..];
                    quoted_or_ticked = true;
                }
                let core = kv_value_core(unwrapped);
                if core.len() >= 6
                    && !unwrapped.contains(char::is_whitespace)
                    // A nested key, as in YAML.
                    && !unwrapped.ends_with(':')
                    && !starts_with_public_address(unwrapped)
                    && (certain
                        || quoted_or_ticked
                        || (core.len() >= 8 && !is_plain_words(core)))
                {
                    redact_end = Some(next_eol);
                }
            }
        }

        if let Some(end) = redact_end {
            out.push_str(&input[cursor..key_start]);
            push_slot(slots, sentinel, "[REDACTED:secret_assignment]", &mut out);
            cursor = end;
            i = end;
            count += 1;
        } else {
            i = pos;
        }
    }

    if count == 0 {
        (input.to_string(), 0)
    } else {
        out.push_str(&input[cursor..]);
        (out, count)
    }
}

fn match_personal_path_unix(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    let (prefix_len, replacement) = if s[i..].starts_with("/Users/") {
        (7usize, "/Users/[REDACTED:user]")
    } else if s[i..].starts_with("/home/") {
        (6usize, "/home/[REDACTED:user]")
    } else {
        return None;
    };
    let mut end = i + prefix_len;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'.' | b'_' | b'-'))
    {
        end += 1;
    }
    if end > i + prefix_len {
        Some((end, replacement))
    } else {
        None
    }
}

fn match_personal_path_windows(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if i + 9 > bytes.len() || !bytes[i].is_ascii_alphabetic() {
        return None;
    }
    if !starts_with_ignore_ascii_case(&s[i + 1..], ":\\users\\") {
        return None;
    }
    let mut end = i + 9;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'.' | b'_' | b'-'))
    {
        end += 1;
    }
    if end > i + 9 {
        Some((end, "C:\\Users\\[REDACTED:user]"))
    } else {
        None
    }
}

fn is_hostname_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')
}

fn match_internal_hostname(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if !bytes[i].is_ascii_alphanumeric() {
        return None;
    }
    if i > 0 {
        let prev = bytes[i - 1];
        if prev.is_ascii_alphanumeric() || prev == b'.' {
            return None;
        }
        // If preceded by `-`, allow starting here only when the run of `-` is a CLI flag /
        // leading punctuation prefix (not an interior hyphen like `foo-bar.internal`).
        if prev == b'-' {
            let mut back = i - 1;
            while back > 0 && bytes[back - 1] == b'-' {
                back -= 1;
            }
            if back > 0 && (bytes[back - 1].is_ascii_alphanumeric() || bytes[back - 1] == b'.') {
                return None;
            }
        }
    }
    let max_end = (i + 253).min(bytes.len());
    let mut end = i;
    while end < max_end && is_hostname_char(bytes[end]) {
        end += 1;
    }
    // Trim trailing dots (e.g. end of sentence `host.local.`).
    let mut candidate_end = end;
    while candidate_end > i && bytes[candidate_end - 1] == b'.' {
        candidate_end -= 1;
    }
    if candidate_end <= i {
        return None;
    }
    let candidate = &s[i..candidate_end];
    let lower = candidate.to_ascii_lowercase();

    // Check internal suffixes either at end of candidate (`box.internal`) or immediately
    // followed by `-` (`box.internal-`, `n1.tail2.ts.net--x`).
    const INTERNAL_SUFFIXES: &[&str] = &[
        ".internal",
        ".local",
        ".lan",
        ".intranet",
        ".corp",
        ".home.arpa",
        ".ts.net",
    ];
    let mut best_match_end: Option<usize> = None;
    for suf in INTERNAL_SUFFIXES {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(suf) {
            let match_len = search_from + rel + suf.len();
            search_from = search_from + rel + 1;
            if match_len <= suf.len() {
                continue;
            }
            let at_valid_boundary =
                match_len == candidate.len() || candidate.as_bytes().get(match_len) == Some(&b'-');
            if !at_valid_boundary {
                continue;
            }
            let matched = &candidate[..match_len];
            if matched.contains("..")
                || matched
                    .split('.')
                    .any(|lbl| lbl.is_empty() || lbl.starts_with('-') || lbl.ends_with('-'))
            {
                continue;
            }
            if best_match_end.is_none_or(|prev| match_len > prev) {
                best_match_end = Some(match_len);
            }
        }
    }

    best_match_end.map(|len| (i + len, "[REDACTED:internal_host]"))
}

fn match_rfc1918_ip(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if !bytes[i].is_ascii_digit() {
        return None;
    }
    if i > 0
        && (is_word_byte(bytes[i - 1])
            || (bytes[i - 1] == b'.' && i >= 2 && bytes[i - 2].is_ascii_digit()))
    {
        return None;
    }
    let mut pos = i;
    let mut octets = [0u8; 4];
    for (idx, slot) in octets.iter_mut().enumerate() {
        let start = pos;
        while pos < bytes.len() && pos - start < 3 && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == start {
            return None;
        }
        let Ok(val) = s[start..pos].parse::<u8>() else {
            return None;
        };
        *slot = val;
        if idx < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    // Reject digit/word continuation or a 5th dotted numeric octet (`10.0.0.1.2`),
    // while allowing sentence-ending punctuation (`Relay is at 10.0.0.5.`).
    if pos < bytes.len()
        && (is_word_byte(bytes[pos])
            || (bytes[pos] == b'.' && bytes.get(pos + 1).is_some_and(u8::is_ascii_digit)))
    {
        return None;
    }
    let [a, b, _, _] = octets;
    let is_private_or_cgnat = a == 10
        || (a == 192 && b == 168)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 100 && (64..=127).contains(&b));
    if is_private_or_cgnat {
        Some((pos, "[REDACTED:private_ip]"))
    } else {
        None
    }
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn match_email_address(s: &str, i: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if !is_email_local_byte(bytes[i]) {
        return None;
    }
    if i > 0 && is_email_local_byte(bytes[i - 1]) {
        return None;
    }
    let mut pos = i;
    while pos < bytes.len() && is_email_local_byte(bytes[pos]) {
        pos += 1;
    }
    if pos == i || pos >= bytes.len() || bytes[pos] != b'@' {
        return None;
    }
    pos += 1;
    let dom_start = pos;
    // Cap scanned domain length at RFC 5321's 253 bytes so pathological inputs like
    // `b@1.1.1...` (64 KiB) complete in strictly O(1) work per `@`.
    let dom_cap = (dom_start + 253).min(bytes.len());
    while pos < dom_cap && is_hostname_char(bytes[pos]) {
        pos += 1;
    }
    let dom_limit = pos;
    let raw_dom = &s[dom_start..dom_limit];
    if raw_dom.is_empty() || raw_dom.starts_with('.') {
        return None;
    }
    // Pre-compute the valid non-empty-label prefix limit in one linear pass so scanning
    // `.` positions never performs O(n^2) repeated `contains("..")` / `split('.')` checks.
    let valid_prefix_limit = raw_dom.find("..").unwrap_or(raw_dom.len());
    // Scan right-to-left over `.` positions so `alice@example.com-foo` stops cleanly at `.com`
    // (word boundary before `-`) while `alice@sub.example.co.uk` matches the full domain.
    for (dot_rel, _) in raw_dom[..valid_prefix_limit].rmatch_indices('.') {
        if dot_rel == 0 {
            continue;
        }
        let tld_start = dom_start + dot_rel + 1;
        let mut tld_end = tld_start;
        while tld_end < dom_limit && bytes[tld_end].is_ascii_alphabetic() {
            tld_end += 1;
        }
        if tld_end - tld_start >= 2 && is_word_boundary_after(bytes, tld_end) {
            return Some((tld_end, "[REDACTED:email]"));
        }
    }
    None
}

/// Scrub secrets, credentials, personal paths, internal hosts, RFC 1918 IPs, and emails
/// from `input` in strictly O(n) linear time with collision-free sentinel isolation.
pub fn scrub_text(input: &str) -> Result<ScrubResult, String> {
    let sentinel = pick_sentinel(input)?;
    let mut slots: Vec<String> = Vec::new();
    let mut slotted = input.to_string();
    let mut findings: Vec<ScrubFinding> = Vec::new();
    let mut blocked = false;
    let mut total_redactions = 0usize;

    let mut record = |rule: &str, severity: ScrubSeverity, count: usize| {
        if count > 0 {
            findings.push(ScrubFinding {
                rule: rule.to_string(),
                severity,
                count,
            });
            total_redactions += count;
            if severity == ScrubSeverity::Block {
                blocked = true;
            }
        }
    };

    // High-severity secret rules (Block)
    type ScanRuleFn = fn(&str, usize) -> Option<(usize, &'static str)>;
    let high_rules: &[(&str, ScanRuleFn)] = &[
        ("pem_private_key", match_pem_private_key),
        ("github_token", match_github_token),
        ("aws_access_key", match_aws_access_key),
        ("stripe_secret_key", match_stripe_secret_key),
        ("slack_token", match_slack_token),
        ("api_key_sk", match_api_key_sk),
        ("authorization_header", match_authorization_header),
        ("bearer_token", match_bearer_token),
        ("jwt_token", match_jwt_token),
        ("credentialed_url", match_credentialed_url),
    ];
    for &(name, func) in high_rules {
        let (next, count) = apply_scan_rule(&slotted, sentinel, &mut slots, func);
        slotted = next;
        record(name, ScrubSeverity::Block, count);
    }

    // Recovery / seed / backup / mnemonic phrase scanner (Block)
    let (next, phrase_count) = scrub_recovery_phrases(&slotted, sentinel, &mut slots);
    slotted = next;
    record("recovery_phrase", ScrubSeverity::Block, phrase_count);

    // Free-text key-value secret assignment rule (Block)
    let (next, kv_count) = scrub_kv_secret_assignments(&slotted, sentinel, &mut slots);
    slotted = next;
    record("kv_secret_assignment", ScrubSeverity::Block, kv_count);

    // CLI secret flag rule (`--password <secret>`, `--token <secret>`, etc.) (Block)
    let (next, cli_flag_count) = apply_scan_rule(&slotted, sentinel, &mut slots, |s, i| {
        match_cli_secret_flag(s, i, sentinel)
    });
    slotted = next;
    record("cli_secret_flag", ScrubSeverity::Block, cli_flag_count);

    // Medium-severity PII & local-environment rules (Redact)
    let medium_rules: &[(&str, ScanRuleFn)] = &[
        ("personal_path_unix", match_personal_path_unix),
        ("personal_path_windows", match_personal_path_windows),
        ("internal_hostname", match_internal_hostname),
        ("rfc1918_ip", match_rfc1918_ip),
        ("email_address", match_email_address),
    ];
    for &(name, func) in medium_rules {
        let (next, count) = apply_scan_rule(&slotted, sentinel, &mut slots, func);
        slotted = next;
        record(name, ScrubSeverity::Redact, count);
    }

    // Expand sentinel slots back to `[REDACTED:<category>]` placeholders.
    let mut expanded = String::with_capacity(slotted.len() + slots.len() * 24);
    let mut chars = slotted.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == sentinel {
            let mut digits = String::new();
            while let Some(&next_ch) = chars.peek() {
                chars.next();
                if next_ch == sentinel {
                    break;
                }
                digits.push(next_ch);
            }
            if let Ok(idx) = digits.parse::<usize>() {
                if let Some(val) = slots.get(idx) {
                    expanded.push_str(val);
                }
            }
        } else {
            expanded.push(ch);
        }
    }

    Ok(ScrubResult {
        text: expanded,
        findings,
        blocked,
        total_redactions,
    })
}

fn merge_findings(target: &mut BTreeMap<String, ScrubFinding>, items: &[ScrubFinding]) {
    for f in items {
        target
            .entry(f.rule.clone())
            .and_modify(|existing| {
                existing.count += f.count;
                if f.severity == ScrubSeverity::Block {
                    existing.severity = ScrubSeverity::Block;
                }
            })
            .or_insert_with(|| f.clone());
    }
}

/// Recursively scrub a diagnostics JSON tree BEFORE serialization so JSON escaping
/// cannot hide secrets or Windows paths, and block any sensitive key name.
pub fn scrub_diagnostics_value(
    val: &Value,
) -> Result<(Value, Vec<ScrubFinding>, bool, usize), String> {
    fn walk(
        node: &Value,
        merged: &mut BTreeMap<String, ScrubFinding>,
        blocked: &mut bool,
        total: &mut usize,
    ) -> Result<Value, String> {
        match node {
            Value::String(s) => {
                let res = scrub_text(s)?;
                merge_findings(merged, &res.findings);
                if res.blocked {
                    *blocked = true;
                }
                *total += res.total_redactions;
                Ok(Value::String(res.text))
            }
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(walk(item, merged, blocked, total)?);
                }
                Ok(Value::Array(out))
            }
            Value::Object(map) => {
                let mut out = Map::new();
                for (k, v) in map {
                    let key_res = scrub_text(k)?;
                    merge_findings(merged, &key_res.findings);
                    if key_res.blocked {
                        *blocked = true;
                    }
                    *total += key_res.total_redactions;
                    let clean_key = key_res.text;
                    if is_sensitive_diagnostics_key(k) && !v.is_null() {
                        merge_findings(
                            merged,
                            &[ScrubFinding {
                                rule: "sensitive_diagnostics_key".to_string(),
                                severity: ScrubSeverity::Block,
                                count: 1,
                            }],
                        );
                        *blocked = true;
                        *total += 1;
                        out.insert(clean_key, Value::String("[REDACTED:sensitive_key]".into()));
                    } else {
                        out.insert(clean_key, walk(v, merged, blocked, total)?);
                    }
                }
                Ok(Value::Object(out))
            }
            other => Ok(other.clone()),
        }
    }

    let mut merged = BTreeMap::new();
    let mut blocked = false;
    let mut total = 0usize;
    let scrubbed = walk(val, &mut merged, &mut blocked, &mut total)?;
    Ok((scrubbed, merged.into_values().collect(), blocked, total))
}

/// Scrub all fields of a [`BugReportPayload`] locally before validation/encryption.
pub fn scrub_report_payload(
    mut payload: BugReportPayload,
) -> Result<(BugReportPayload, Vec<ScrubFinding>, bool, usize), String> {
    let mut merged = BTreeMap::new();
    let mut blocked = false;
    let mut total = 0usize;

    let t = scrub_text(payload.title.trim())?;
    let s = scrub_text(payload.summary.trim())?;
    let r = scrub_text(payload.repro.trim())?;
    let v = scrub_text(payload.version.trim())?;
    let oa = scrub_text(&payload.os_arch.trim().to_ascii_lowercase())?;

    for part in [&t, &s, &r, &v, &oa] {
        merge_findings(&mut merged, &part.findings);
        blocked |= part.blocked;
        total += part.total_redactions;
    }

    payload.title = t.text;
    payload.summary = s.text;
    payload.repro = r.text;
    payload.version = v.text;
    payload.os_arch = oa.text;

    if let Some(diag) = payload.diagnostics.take() {
        let (scrubbed_val, diag_findings, diag_blocked, diag_total) =
            scrub_diagnostics_value(&Value::Object(diag))?;
        merge_findings(&mut merged, &diag_findings);
        blocked |= diag_blocked;
        total += diag_total;
        let Value::Object(scrubbed_map) = scrubbed_val else {
            return Err("internal error: diagnostics object did not remain an object".to_string());
        };
        payload.diagnostics = Some(scrubbed_map);
    }

    Ok((payload, merged.into_values().collect(), blocked, total))
}

// ============================================================================
// CLI Entrypoint: Submit, Dry-Run, and Status Pull
// ============================================================================

/// Execute `layr0 report-bug`.
pub async fn run_report_bug(args: ReportBugArgs) -> CliResult<i32> {
    if let Some(ref report_id) = args.status {
        return run_status_pull(report_id, &args).await;
    }
    run_submit(args).await
}

fn read_bounded_utf8_file(path: &Path, flag_name: &str) -> CliResult<String> {
    let file = File::open(path)
        .map_err(|e| format!("failed to open {flag_name} '{}': {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_INPUT_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {flag_name} '{}': {e}", path.display()))?;
    if buf.len() as u64 > MAX_INPUT_FILE_BYTES {
        return Err(format!(
            "{flag_name} '{}' exceeds {MAX_INPUT_FILE_BYTES}-byte read cap",
            path.display()
        )
        .into());
    }
    String::from_utf8(buf)
        .map_err(|_| format!("{flag_name} '{}' is not valid UTF-8", path.display()).into())
}

fn resolve_text_input(
    inline: Option<&str>,
    file: Option<&Path>,
    inline_flag: &str,
    file_flag: &str,
) -> CliResult<Option<String>> {
    if let Some(text) = inline {
        return Ok(Some(text.to_string()));
    }
    if let Some(path) = file {
        return Ok(Some(read_bounded_utf8_file(path, file_flag)?));
    }
    let _ = inline_flag;
    Ok(None)
}

async fn build_diagnostics(args: &ReportBugArgs) -> CliResult<Option<Map<String, Value>>> {
    let mut map: Option<Map<String, Value>> = None;
    if let Some(ref raw) = args.diagnostics {
        let parsed = parse_json_no_duplicate_keys(raw)
            .map_err(|e| format!("invalid --diagnostics JSON: {e}"))?;
        let Value::Object(obj) = parsed else {
            return Err("--diagnostics must be a JSON object".into());
        };
        map = Some(obj);
    }

    if args.include_doctor {
        let doctor_subset = collect_sanitized_doctor_diagnostics(
            args.daemon.state_dir.as_deref(),
            args.daemon.socket.as_deref(),
            args.daemon.relay.as_deref(),
            args.allow_insecure_local_did,
            args.dry_run,
        )
        .await?;
        let target = map.get_or_insert_with(Map::new);
        target.insert("doctor".to_string(), doctor_subset);
    }
    Ok(map)
}

fn require_to_target(to: Option<&str>) -> Result<String, String> {
    let trimmed = to.map(str::trim).unwrap_or_default();
    if trimmed.is_empty() {
        return Err(
            "missing bug-intake recipient DID: pass --to <did-or-alias> or set LAYR0_BUGS_DID \
             (use --dry-run to preview the scrubbed JSON payload locally without sending)"
                .to_string(),
        );
    }
    Ok(trimmed.to_string())
}

fn format_high_severity_rules(findings: &[ScrubFinding]) -> String {
    findings
        .iter()
        .filter(|f| f.severity == ScrubSeverity::Block)
        .map(|f| format!("{} (x{})", f.rule, f.count))
        .collect::<Vec<_>>()
        .join(", ")
}

async fn run_submit(args: ReportBugArgs) -> CliResult<i32> {
    let title = args
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(
            "missing --title (required unless --status <report_id> is passed; \
             try `layr0 report-bug --dry-run --title \"...\" --summary \"...\"`)",
        )?
        .to_string();

    let summary = resolve_text_input(
        args.summary.as_deref(),
        args.summary_file.as_deref(),
        "--summary",
        "--summary-file",
    )?
    .ok_or(
        "missing --summary or --summary-file (required unless --status <report_id> is passed)",
    )?;

    let repro = resolve_text_input(
        args.repro.as_deref(),
        args.repro_file.as_deref(),
        "--repro",
        "--repro-file",
    )?
    .unwrap_or_else(|| DEFAULT_REPRO_TEXT.to_string());

    // Fail closed immediately on actual send when --to / LAYR0_BUGS_DID is missing,
    // before touching any daemon socket or network endpoint.
    let target_peer = if args.dry_run {
        args.to
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else {
        Some(require_to_target(args.to.as_deref())?)
    };

    let diagnostics = build_diagnostics(&args).await?;

    let raw_payload = BugReportPayload {
        msg_type: "bug_report".to_string(),
        schema_version: 1,
        repo: args.repo.as_str().to_string(),
        title,
        summary,
        repro,
        version: default_version().to_string(),
        os_arch: default_os_arch(),
        diagnostics,
    };

    let (scrubbed_payload, findings, blocked, total_redactions) =
        scrub_report_payload(raw_payload)?;
    let serialized_bytes = validate_and_serialize_payload(&scrubbed_payload)?;

    if args.dry_run {
        if args.daemon.json {
            let mut out = json!({
                "status": "dry_run",
                "report_id": Value::Null,
                "mode": "sealed-pq-v1",
                "to": target_peer,
                "redactions": total_redactions,
                "blocked": blocked,
                "findings": findings,
                "payload_bytes": serialized_bytes.len(),
                "payload": scrubbed_payload,
            });
            if blocked {
                out["warning"] = json!(format!(
                    "high-severity secrets detected and redacted ({}); actual send will fail closed unless secrets are removed or --allow-redacted is passed",
                    format_high_severity_rules(&findings)
                ));
            }
            print_line(&serde_json::to_string_pretty(&out)?)?;
        } else {
            if total_redactions > 0 {
                eprintln!(
                    "layr0 report-bug: local scrubber applied {total_redactions} redaction(s) (dry-run; nothing sent)"
                );
            } else {
                eprintln!(
                    "layr0 report-bug: dry-run (0 local redactions, {} bytes; nothing sent)",
                    serialized_bytes.len()
                );
            }
            if blocked {
                eprintln!(
                    "layr0 report-bug: WARNING: high-severity secret(s) detected and redacted: {}. \
                     Remove them before sending, or pass --allow-redacted after inspecting the payload below.",
                    format_high_severity_rules(&findings)
                );
            }
            if target_peer.is_none() {
                eprintln!(
                    "layr0 report-bug: note: set --to <did-or-alias> or LAYR0_BUGS_DID when ready to send"
                );
            }
            print_line(&serde_json::to_string_pretty(&scrubbed_payload)?)?;
        }
        return Ok(0);
    }

    // Fail closed when high-severity secrets were detected unless --allow-redacted was explicitly passed.
    if blocked && !args.allow_redacted {
        return Err(format!(
            "refusing to send bug report: local scrubber detected {total_redactions} redaction(s) \
             including high-severity secret(s) [{}]. Inspect with --dry-run and remove the secret(s), \
             or re-run with --allow-redacted to send the redacted payload",
            format_high_severity_rules(&findings)
        )
        .into());
    }

    let raw_peer = target_peer.expect("non-dry-run validated target_peer");
    let daemon = Daemon::new(&args.daemon)?;
    let peer = daemon.resolve_peer(&raw_peer)?;
    daemon.refuse_blocked(peer.as_str())?;
    let mut relay_url = daemon.select_relay(args.daemon.relay.as_deref()).await?;

    let pins = json!({
        "peer_x25519_pub_b64": args.pin_x25519,
        "peer_mlkem768_pub_b64": args.pin_mlkem768,
        "peer_mldsa65_pub_b64": args.pin_mldsa65,
    });
    let keys = match resolve_peer_keys_with_evidence(
        &peer,
        &pins,
        args.allow_insecure_local_did,
        daemon.egress(),
    )
    .await
    {
        Ok(keys) => keys,
        Err(err) => {
            if let Some(disabling_log) = err.disabling_webvh_log {
                daemon
                    .call(&AgentOp::ObserveWebvhLog {
                        peer_did: peer.as_str().to_string(),
                        peer_webvh_log: WebvhLogBundle {
                            did_jsonl: disabling_log.did_jsonl,
                            witness_json: disabling_log.witness_json,
                        },
                    })
                    .await?;
            }
            return Err(err
                .message
                .replace("peer_x25519_pub_b64", "--pin-x25519")
                .replace("peer_mlkem768_pub_b64", "--pin-mlkem768")
                .replace("peer_mldsa65_pub_b64", "--pin-mldsa65")
                .into());
        }
    };

    if relay_url.is_none() {
        relay_url = Some(daemon.connect_relay(DEFAULT_MANAGED_RELAY_URL).await?);
    }

    daemon
        .call(&AgentOp::EnsurePeer {
            peer_did: peer.as_str().to_string(),
            peer_x25519_pub_b64: BASE64_STANDARD.encode(keys.x25519),
            peer_mlkem768_pub_b64: keys.mlkem768_b64,
            peer_mldsa65_pub_b64: keys.mldsa65_b64,
            peer_webvh_log: keys.webvh_log.map(|l| WebvhLogBundle {
                did_jsonl: l.did_jsonl,
                witness_json: l.witness_json,
            }),
        })
        .await?;

    // Pre-drain any earlier messages from the intake peer BEFORE sending so queued
    // `bug_report_update` notifications or older receipts are surfaced rather than dropped
    // or misattributed as the new report's receipt.
    let mut earlier_messages: Vec<Value> = Vec::new();
    if args.receipt_timeout > 0 {
        for msg in daemon.receive(Some(peer.as_str()), 100).await? {
            if !args.daemon.json {
                print_peer_notice("earlier message", &msg);
            }
            earlier_messages.push(format_inbound_peer_message(&msg));
        }
    }

    // Record timestamp immediately before sending so any stale pre-send receipt that was
    // still in flight cannot be mistaken for the new report's receipt.
    let sent_at = Utc::now();

    // Strictly sealed-pq-v1 delivery (offline ML-KEM-768 + X25519 + ML-DSA-65).
    // If sending fails AFTER earlier_messages were drained from the daemon, emit a JSON
    // error envelope including earlier_messages in `--json` mode before returning Err so
    // drained messages are never silently lost.
    let send_res: Result<usize, String> = match daemon
        .call(&AgentOp::Send {
            peer_did: peer.as_str().to_string(),
            payload: serialized_bytes,
            sealed: Some(true),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
    {
        Ok(AgentResponse::Sent {
            bytes_sent,
            sealed: true,
            ..
        }) => Ok(bytes_sent),
        Ok(AgentResponse::Sent { sealed: false, .. }) => {
            Err("daemon did not use sealed-pq-v1 mode as required".to_string())
        }
        Ok(other) => Err(unexpected(&other).to_string()),
        Err(e) => Err(e.to_string()),
    };

    let bytes_sent = match send_res {
        Ok(n) => n,
        Err(err_msg) => {
            if args.daemon.json {
                let mut out = json!({
                    "status": "error",
                    "error": err_msg,
                    "report_id": Value::Null,
                    "mode": "sealed-pq-v1",
                    "to": peer.as_str(),
                    "redactions": total_redactions,
                    "findings": findings,
                    "relay_url": relay_url,
                    "earlier_messages": earlier_messages,
                });
                if let Some(alias) = daemon.alias_for_did(peer.as_str()) {
                    out["peer_alias"] = json!(alias);
                }
                print_line(&serde_json::to_string_pretty(&out)?)?;
            }
            return Err(err_msg.into());
        }
    };

    if !args.daemon.json {
        if total_redactions > 0 {
            eprintln!(
                "layr0 report-bug: scrubbed {total_redactions} local redaction(s) before sealing"
            );
        }
        eprintln!(
            "layr0 report-bug: sent {bytes_sent} bytes via sealed-pq-v1 to {}",
            sanitize_terminal_str(peer.as_str())
        );
    }

    // From this point on, the sealed report HAS BEEN SENT. Never let a post-send receipt wait
    // failure (e.g. dropped daemon socket) turn into an empty-stdout exit-1 error that causes
    // callers to duplicate-submit!
    let mut other_messages: Vec<Value> = Vec::new();
    let mut receipt_error: Option<String> = None;
    let receipt = if args.receipt_timeout > 0 {
        match wait_for_receipt(
            &daemon,
            peer.as_str(),
            sent_at,
            Duration::from_secs(args.receipt_timeout),
            !args.daemon.json,
            &mut earlier_messages,
            &mut other_messages,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                receipt_error = Some(err.to_string());
                None
            }
        }
    } else {
        None
    };

    if let Some(ReceiptOutcome::Rejected { reason }) = receipt {
        if args.daemon.json {
            let mut out = json!({
                "status": "rejected",
                "reason": reason,
                "report_id": Value::Null,
                "receipt_correlated": false,
                "mode": "sealed-pq-v1",
                "to": peer.as_str(),
                "bytes_sent": bytes_sent,
                "redactions": total_redactions,
                "findings": findings,
                "relay_url": relay_url,
                "earlier_messages": earlier_messages,
                "other_messages": other_messages,
            });
            if let Some(alias) = daemon.alias_for_did(peer.as_str()) {
                out["peer_alias"] = json!(alias);
            }
            print_line(&serde_json::to_string_pretty(&out)?)?;
        }
        return Err(format!("bug report rejected by intake worker: {reason}").into());
    }

    let (status, report_id, trust_level, issue_url, duplicate_of) = match receipt {
        Some(ReceiptOutcome::Accepted {
            report_id,
            status,
            trust_level,
            issue_url,
            duplicate_of,
        }) => (
            status,
            Some(report_id),
            trust_level,
            issue_url,
            duplicate_of,
        ),
        _ => ("sent".to_string(), None, None, None, None),
    };

    if args.daemon.json {
        let mut out = json!({
            "status": status,
            "report_id": report_id,
            "mode": "sealed-pq-v1",
            "to": peer.as_str(),
            "bytes_sent": bytes_sent,
            "redactions": total_redactions,
            "findings": findings,
            "relay_url": relay_url,
            "earlier_messages": earlier_messages,
            "other_messages": other_messages,
        });
        if report_id.is_some() {
            // Intake v1 receipts do not yet carry a client-supplied correlation ID;
            // receipts are matched by arrival time after send.
            out["receipt_correlated"] = json!(false);
        }
        if let Some(alias) = daemon.alias_for_did(peer.as_str()) {
            out["peer_alias"] = json!(alias);
        }
        if let Some(tl) = trust_level {
            out["trust_level"] = json!(tl);
        }
        if let Some(url) = issue_url {
            out["issue_url"] = json!(url);
        }
        if let Some(dup) = duplicate_of {
            out["duplicate_of"] = json!(dup);
        }
        if let Some(ref err) = receipt_error {
            out["receipt_status"] = json!("error");
            out["receipt_error"] = json!(err);
        }
        print_line(&serde_json::to_string_pretty(&out)?)?;
    } else if let Some(ref rid) = report_id {
        print_line(&format!(
            "report_id={} status={} mode=sealed-pq-v1 receipt_correlated=false redactions={total_redactions}",
            sanitize_terminal_str(rid),
            sanitize_terminal_str(&status)
        ))?;
        if let Some(ref url) = issue_url {
            print_line(&format!("issue_url={}", sanitize_terminal_str(url)))?;
        }
        if let Some(ref dup) = duplicate_of {
            print_line(&format!("duplicate_of={}", sanitize_terminal_str(dup)))?;
        }
        eprintln!(
            "layr0 report-bug: note: receipt matched by arrival time (uncorrelated if another report was recently submitted)"
        );
        eprintln!(
            "layr0 report-bug: check status anytime with `layr0 report-bug --status {}`",
            sanitize_terminal_str(rid)
        );
    } else {
        print_line(&format!(
            "status=sent mode=sealed-pq-v1 redactions={total_redactions}"
        ))?;
        if let Some(ref err) = receipt_error {
            eprintln!(
                "layr0 report-bug: report was sent, but waiting for the receipt failed: {}. \
                 Do not re-submit; read the receipt later with `layr0 wait --from {}`",
                sanitize_terminal_str(err),
                sanitize_terminal_str(peer.as_str())
            );
        } else {
            eprintln!(
                "layr0 report-bug: no receipt arrived within {}s; read it later with `layr0 wait --from {}`",
                args.receipt_timeout,
                sanitize_terminal_str(peer.as_str())
            );
        }
    }

    Ok(0)
}

fn format_inbound_peer_message(msg: &DaemonInboxMessage) -> Value {
    let content = match serde_json::from_slice::<Value>(&msg.payload) {
        Ok(val) => json!({ "json": val }),
        Err(_) => match std::str::from_utf8(&msg.payload) {
            Ok(text) => json!({ "text": text }),
            Err(_) => json!({ "payload_b64": BASE64_STANDARD.encode(&msg.payload) }),
        },
    };
    json!({
        "from": msg.from_did,
        "received_at": msg.received_at,
        "wire_version": msg.wire_version,
        "sealed": msg.sealed,
        "message": wrap_untrusted_peer_data(content),
    })
}

fn print_peer_notice(label: &str, msg: &DaemonInboxMessage) {
    let preview = match std::str::from_utf8(&msg.payload) {
        Ok(text) => sanitize_terminal_str(text),
        Err(_) => format!("<{} binary bytes>", msg.payload.len()),
    };
    eprintln!(
        "layr0 report-bug: {label} from {}: {preview}",
        sanitize_terminal_str(&msg.from_did)
    );
}

fn is_message_from_before_send(msg: &DaemonInboxMessage, sent_at: DateTime<Utc>) -> bool {
    DateTime::parse_from_rfc3339(&msg.received_at)
        .ok()
        .is_some_and(|ts| ts.with_timezone(&Utc) < sent_at)
}

enum ReceiptOutcome {
    Accepted {
        report_id: String,
        status: String,
        trust_level: Option<String>,
        issue_url: Option<String>,
        duplicate_of: Option<String>,
    },
    Rejected {
        reason: String,
    },
}

async fn wait_for_receipt(
    daemon: &Daemon,
    peer_did: &str,
    sent_at: DateTime<Utc>,
    timeout: Duration,
    emit_human_stderr: bool,
    earlier_messages: &mut Vec<Value>,
    other_messages: &mut Vec<Value>,
) -> CliResult<Option<ReceiptOutcome>> {
    let mut shutdown = ShutdownWaiter::register()?;
    let deadline = Instant::now() + timeout;
    loop {
        // Pop strictly 1 message per receive so any messages queued after the matching receipt
        // remain safely in the daemon inbox, and surface every non-receipt message instead of
        // silently discarding it.
        while let Some(msg) = daemon.receive(Some(peer_did), 1).await?.pop() {
            if is_message_from_before_send(&msg, sent_at) {
                if emit_human_stderr {
                    print_peer_notice("earlier message", &msg);
                }
                earlier_messages.push(format_inbound_peer_message(&msg));
                continue;
            }
            if let Ok(val) = serde_json::from_slice::<Value>(&msg.payload) {
                match val.get("type").and_then(Value::as_str) {
                    Some("bug_report_receipt") => {
                        if let Some(report_id) = val.get("report_id").and_then(Value::as_str) {
                            let status = val
                                .get("status")
                                .and_then(Value::as_str)
                                .unwrap_or("quarantined")
                                .to_string();
                            return Ok(Some(ReceiptOutcome::Accepted {
                                report_id: report_id.to_string(),
                                status,
                                trust_level: val
                                    .get("trust_level")
                                    .and_then(Value::as_str)
                                    .map(str::to_string),
                                issue_url: val
                                    .get("issue_url")
                                    .and_then(Value::as_str)
                                    .map(str::to_string),
                                duplicate_of: val
                                    .get("duplicate_of")
                                    .and_then(Value::as_str)
                                    .map(str::to_string),
                            }));
                        }
                    }
                    Some("bug_report_rejected") => {
                        let reason = val
                            .get("reason")
                            .or_else(|| val.get("error"))
                            .and_then(Value::as_str)
                            .unwrap_or("rejected")
                            .to_string();
                        return Ok(Some(ReceiptOutcome::Rejected { reason }));
                    }
                    _ => {}
                }
            }
            if emit_human_stderr {
                print_peer_notice("other message while waiting for receipt", &msg);
            }
            other_messages.push(format_inbound_peer_message(&msg));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        let slice = RECEIPT_WAIT_SLICE.min(remaining);
        let wait_op = AgentOp::WaitInbox {
            from_did: Some(peer_did.to_string()),
            after_seq: None,
            after_boot_id: None,
            timeout_ms: slice.as_millis() as u64,
        };
        let started = Instant::now();
        tokio::select! {
            res = shutdown.wait() => {
                res?;
                return Ok(None);
            }
            res = daemon.call(&wait_op) => {
                res?;
            }
        }
        if started.elapsed() < Duration::from_millis(50) {
            tokio::time::sleep(Duration::from_millis(150).min(slice)).await;
        }
    }
}

// ============================================================================
// Status Pull (`GET /v1/reports/:id/status` with RFC 9421 `sig2` ML-DSA-65)
// ============================================================================

fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    unbracketed.parse::<IpAddr>().ok()
}

fn is_forbidden_status_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || !lower.contains('.') {
        return true;
    }
    matches!(
        lower.as_str(),
        "localhost" | "ip6-localhost" | "ip6-loopback" | "metadata.google.internal"
    ) || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower.ends_with(".localdomain")
}

struct ResolvedStatusEndpoint {
    origin: String,
    host: String,
    is_https: bool,
    pinned_addrs: Option<Vec<SocketAddr>>,
}

async fn resolve_status_endpoint(
    raw_url: &str,
    allow_insecure_local_status: bool,
) -> Result<ResolvedStatusEndpoint, String> {
    let origin =
        normalize_relay_origin(raw_url).map_err(|e| e.replace("relay URL", "--status-url"))?;
    let parsed = reqwest::Url::parse(&origin)
        .map_err(|e| format!("invalid normalized --status-url: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "--status-url missing host".to_string())?
        .to_ascii_lowercase();
    let port = parsed.port_or_known_default().unwrap_or(443);

    match parsed.scheme() {
        "http" => {
            if !allow_insecure_local_status {
                return Err(format!(
                    "refusing plaintext http:// --status-url '{origin}' without --allow-insecure-local-status"
                ));
            }
            let Some(ip) = parse_ip_literal(&host) else {
                return Err(format!(
                    "plaintext http:// --status-url '{origin}' is restricted strictly to loopback IP literals (127.0.0.1 / [::1])"
                ));
            };
            if !ip.is_loopback() {
                return Err(format!(
                    "plaintext http:// --status-url '{origin}' must target loopback (127.0.0.1 / [::1]), got {ip}"
                ));
            }
            Ok(ResolvedStatusEndpoint {
                origin,
                host,
                is_https: false,
                pinned_addrs: None,
            })
        }
        "https" => {
            if let Some(ip) = parse_ip_literal(&host) {
                if allow_insecure_local_status && ip.is_loopback() {
                    return Ok(ResolvedStatusEndpoint {
                        origin,
                        host,
                        is_https: true,
                        pinned_addrs: None,
                    });
                }
                if !is_globally_routable_ip(ip) {
                    return Err(format!(
                        "refusing non-globally-routable --status-url IP address {ip}"
                    ));
                }
                return Ok(ResolvedStatusEndpoint {
                    origin,
                    host,
                    is_https: true,
                    pinned_addrs: None,
                });
            }

            if is_forbidden_status_hostname(&host) {
                return Err(format!(
                    "refusing local/internal --status-url host '{host}'"
                ));
            }

            let resolved = tokio::time::timeout(
                STATUS_DNS_TIMEOUT,
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            .map_err(|_| format!("DNS resolution timed out for '{host}'"))?
            .map_err(|e| format!("DNS resolution failed for '{host}': {e}"))?;

            let addrs: Vec<SocketAddr> = resolved.collect();
            if addrs.is_empty() {
                return Err(format!("DNS returned no addresses for '{host}'"));
            }
            let mut seen = HashSet::new();
            let mut unique = Vec::with_capacity(addrs.len());
            for addr in addrs {
                if !is_globally_routable_ip(addr.ip()) {
                    return Err(format!(
                        "refusing --status-url '{host}' resolving to non-globally-routable IP {}",
                        addr.ip()
                    ));
                }
                if seen.insert(addr) {
                    unique.push(addr);
                }
            }
            Ok(ResolvedStatusEndpoint {
                origin,
                host,
                is_https: true,
                pinned_addrs: Some(unique),
            })
        }
        other => Err(format!("unsupported --status-url scheme '{other}'")),
    }
}

fn build_status_http_client(endpoint: &ResolvedStatusEndpoint) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(STATUS_HTTP_TIMEOUT)
        .timeout(STATUS_HTTP_TIMEOUT);
    if endpoint.is_https {
        builder = builder.min_tls_version(reqwest::tls::Version::TLS_1_3);
    }
    if let Some(ref addrs) = endpoint.pinned_addrs {
        builder = builder.resolve_to_addrs(&endpoint.host, addrs);
    }
    builder
        .build()
        .map_err(|e| format!("failed to construct HTTP client: {e}"))
}

async fn read_bounded_response_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            return Err(format!("status response body exceeds {max_bytes}-byte cap"));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed to read status response body: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("status response body exceeds {max_bytes}-byte cap"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn run_status_pull(report_id: &str, args: &ReportBugArgs) -> CliResult<i32> {
    let report_id = report_id.trim();
    if !is_valid_report_id(report_id) {
        return Err(format!(
            "invalid report_id '{}': expected 8..=64 ASCII alphanumeric, '_' or '-' characters",
            sanitize_terminal_str(report_id)
        )
        .into());
    }

    let endpoint =
        resolve_status_endpoint(&args.status_url, args.allow_insecure_local_status).await?;
    let target_uri = format!("{}/v1/reports/{report_id}/status", endpoint.origin);

    let daemon = Daemon::new(&args.daemon)?;
    let (did, content_digest, date, signature_input, signature) = match daemon
        .call(&AgentOp::SignBugStatusRequest {
            report_id: report_id.to_string(),
            status_url: endpoint.origin.clone(),
        })
        .await?
    {
        AgentResponse::SignedHttpRequest {
            did,
            content_digest,
            date,
            signature_input,
            signature,
            ..
        } => (did, content_digest, date, signature_input, signature),
        other => return Err(unexpected(&other)),
    };

    let client = build_status_http_client(&endpoint)?;
    let resp = client
        .get(&target_uri)
        .header("layr0-did", &did)
        .header("content-digest", &content_digest)
        .header("date", &date)
        .header("signature-input", &signature_input)
        .header("signature", &signature)
        .send()
        .await
        .map_err(|e| format!("status request to {} failed: {e}", endpoint.origin))?;

    let status_code = resp.status().as_u16();
    let body = read_bounded_response_bytes(resp, MAX_STATUS_RESPONSE_BYTES).await?;

    if status_code == 404 {
        let not_found = BugStatusResponse {
            report_id: report_id.to_string(),
            status: "not_found".to_string(),
            issue_url: None,
            state_reason: None,
            updated_at: None,
            resolution_note: None,
            fixed_in: None,
        };
        if args.daemon.json {
            print_line(&serde_json::to_string_pretty(&not_found)?)?;
        } else {
            eprintln!(
                "layr0 report-bug: report '{}' was not found (or does not belong to this identity)",
                sanitize_terminal_str(report_id)
            );
        }
        return Ok(1);
    }

    if status_code == 429 {
        return Err("status check rate-limited (HTTP 429); please wait and try again later".into());
    }

    if status_code != 200 {
        return Err(format!("status endpoint returned HTTP {status_code}").into());
    }

    let parsed: BugStatusResponse = serde_json::from_slice(&body)
        .map_err(|e| format!("invalid JSON from status endpoint: {e}"))?;
    if parsed.report_id != report_id {
        return Err(format!(
            "status endpoint returned mismatched report_id '{}' (expected '{}')",
            sanitize_terminal_str(&parsed.report_id),
            sanitize_terminal_str(report_id)
        )
        .into());
    }

    if args.daemon.json {
        print_line(&serde_json::to_string_pretty(&parsed)?)?;
    } else {
        print_line(&format!(
            "report_id={}",
            sanitize_terminal_str(&parsed.report_id)
        ))?;
        print_line(&format!("status={}", sanitize_terminal_str(&parsed.status)))?;
        if let Some(ref url) = parsed.issue_url {
            print_line(&format!("issue_url={}", sanitize_terminal_str(url)))?;
        }
        if let Some(ref reason) = parsed.state_reason {
            print_line(&format!("state_reason={}", sanitize_terminal_str(reason)))?;
        }
        if let Some(ref updated) = parsed.updated_at {
            print_line(&format!("updated_at={}", sanitize_terminal_str(updated)))?;
        }
        if let Some(ref note) = parsed.resolution_note {
            print_line(&format!("resolution_note={}", sanitize_terminal_str(note)))?;
        }
        if let Some(ref fixed) = parsed.fixed_in {
            print_line(&format!("fixed_in={}", sanitize_terminal_str(fixed)))?;
        }
    }

    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::BugReportRepo;

    fn sample_payload() -> BugReportPayload {
        BugReportPayload {
            msg_type: "bug_report".to_string(),
            schema_version: 1,
            repo: BugReportRepo::Layr0Core.as_str().to_string(),
            title: "Sealed envelope fails on retry".to_string(),
            summary: "When retrying an offline send, the CLI exits with status 1.".to_string(),
            repro: "1. Run layr0 send --sealed\n2. Observe exit code".to_string(),
            version: default_version().to_string(),
            os_arch: default_os_arch(),
            diagnostics: Some(
                json!({"subcommand": "send", "exit_code": 1})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        }
    }

    #[test]
    fn payload_schema_parity_valid_and_bounds() {
        let p = sample_payload();
        let bytes = validate_and_serialize_payload(&p).expect("valid payload");
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["type"], "bug_report");
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["repo"], "layr0-core");
        assert!(is_valid_version(parsed["version"].as_str().unwrap()));
        assert!(is_valid_os_arch(parsed["os_arch"].as_str().unwrap()));

        // Title > 200 chars rejected
        let mut bad_title = sample_payload();
        bad_title.title = "a".repeat(MAX_TITLE_CHARS + 1);
        assert!(validate_and_serialize_payload(&bad_title).is_err());

        // Title with newline rejected
        let mut nl_title = sample_payload();
        nl_title.title = "line1\nline2".to_string();
        assert!(validate_and_serialize_payload(&nl_title).is_err());

        // Empty repro rejected
        let mut empty_repro = sample_payload();
        empty_repro.repro = "   ".to_string();
        assert!(validate_and_serialize_payload(&empty_repro).is_err());

        // Disallowed repo rejected
        let mut bad_repo = sample_payload();
        bad_repo.repo = "unknown-repo".to_string();
        assert!(validate_and_serialize_payload(&bad_repo).is_err());

        // Version with slash or underscore rejected
        let mut bad_ver = sample_payload();
        bad_ver.version = "0.3.0_bad".to_string();
        assert!(validate_and_serialize_payload(&bad_ver).is_err());
        bad_ver.version = "0.3.0/dev".to_string();
        assert!(validate_and_serialize_payload(&bad_ver).is_err());

        // os_arch invalid format rejected
        let mut bad_os = sample_payload();
        bad_os.os_arch = "darwin/arm64/extra".to_string();
        assert!(validate_and_serialize_payload(&bad_os).is_err());
        bad_os.os_arch = "darwin".to_string();
        assert!(validate_and_serialize_payload(&bad_os).is_err());

        // Diagnostics depth > 3 rejected
        let mut deep_diag = sample_payload();
        deep_diag.diagnostics = Some(
            json!({"a": {"b": {"c": {"d": 1}}}})
                .as_object()
                .unwrap()
                .clone(),
        );
        assert!(validate_and_serialize_payload(&deep_diag).is_err());

        // Diagnostics depth == 3 accepted (matches bug-intake schema v1)
        let mut ok_depth = sample_payload();
        ok_depth.diagnostics = Some(
            json!({"a": {"b": {"c": "leaf"}}})
                .as_object()
                .unwrap()
                .clone(),
        );
        assert!(validate_and_serialize_payload(&ok_depth).is_ok());

        // Diagnostics > 32 keys rejected
        let mut many_keys = Map::new();
        for idx in 0..=MAX_DIAGNOSTICS_KEYS {
            many_keys.insert(format!("k{idx}"), json!(idx));
        }
        let mut too_many = sample_payload();
        too_many.diagnostics = Some(many_keys);
        assert!(validate_and_serialize_payload(&too_many).is_err());

        // Prohibited key rejected
        let mut proto_diag = sample_payload();
        let mut proto_map = Map::new();
        proto_map.insert("__proto__".to_string(), json!("bad"));
        proto_diag.diagnostics = Some(proto_map);
        assert!(validate_and_serialize_payload(&proto_diag).is_err());
    }

    #[test]
    fn duplicate_json_keys_rejected_in_diagnostics() {
        assert!(parse_json_no_duplicate_keys(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_json_no_duplicate_keys(r#"{"outer":{"k":1,"k":2}}"#).is_err());
        assert!(parse_json_no_duplicate_keys(r#"{"a":1,"b":{"c":2}}"#).is_ok());
    }

    #[test]
    fn scrubber_redacts_secrets_paths_hosts_ips_and_emails() {
        // Construct fake secret tokens at runtime so static secret scanners never false-positive.
        let fake_pem = format!(
            "-----{} RSA {}-----\nMIIEpAIBAAKCAQEAtest\n-----{} RSA {}-----",
            "BEGIN", "PRIVATE KEY", "END", "PRIVATE KEY"
        );
        let fake_gh = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let fake_sk = format!("{}-proj-{}", "sk", "XyZ9876543210AbCdEfGhIjKlMnOp");
        let fake_aws = format!("{}{}", "AKIA", "0123456789ABCDEF");
        let fake_auth = format!(
            "{}: {} {}",
            "Authorization", "Bearer", "eyJhbGciOiJFUzI1NiJ9.payloadtoken12345"
        );
        let fake_bearer = format!("{} {}", "Bearer", "supersecrettokenvalue1234567890");
        let fake_jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        );

        let sample = format!(
            "PEM:\n{fake_pem}\nGH={fake_gh}\nSK={fake_sk}\nAWS={fake_aws}\n\
             {fake_auth}\n{fake_bearer}\nJWT={fake_jwt}\n\
             Unix: /Users/alice/work/repo and /home/bob/.config/layr0\n\
             Win: C:\\Users\\carol\\AppData\\layr0\n\
             Hosts: build.internal, box.local, node-1.tail1234.ts.net\n\
             IPs: 10.0.1.5, 192.168.1.42, 172.20.4.9 (keep public 8.8.8.8 and 172.32.0.1)\n\
             Mail: alice.dev@example.org"
        );

        let res = scrub_text(&sample).unwrap();
        assert!(res.blocked, "high-severity secrets must set blocked=true");
        assert!(res.total_redactions >= 14);
        assert!(res.text.contains("[REDACTED:pem_private_key]"));
        assert!(res.text.contains("[REDACTED:github_token]"));
        assert!(res.text.contains("[REDACTED:api_key]"));
        assert!(res.text.contains("[REDACTED:aws_access_key]"));
        assert!(res.text.contains("Authorization: [REDACTED:auth_header]"));
        assert!(res.text.contains("Bearer [REDACTED:bearer_token]"));
        assert!(res.text.contains("[REDACTED:jwt]"));
        assert!(res.text.contains("/Users/[REDACTED:user]/work/repo"));
        assert!(res.text.contains("/home/[REDACTED:user]/.config/layr0"));
        assert!(res
            .text
            .contains("C:\\Users\\[REDACTED:user]\\AppData\\layr0"));
        assert!(!res.text.contains("build.internal"));
        assert!(!res.text.contains("box.local"));
        assert!(!res.text.contains("tail1234.ts.net"));
        assert!(!res.text.contains("10.0.1.5"));
        assert!(!res.text.contains("192.168.1.42"));
        assert!(!res.text.contains("172.20.4.9"));
        assert!(res.text.contains("8.8.8.8"));
        assert!(res.text.contains("172.32.0.1"));
        assert!(!res.text.contains("alice.dev@example.org"));
        assert!(res.text.contains("[REDACTED:email]"));
    }

    #[test]
    fn scrubber_distinguishes_medium_redact_vs_high_block() {
        let only_paths = scrub_text("Failed at /Users/alice/src/main.rs on 192.168.1.10").unwrap();
        assert!(
            !only_paths.blocked,
            "personal paths and RFC 1918 IPs are redact-only"
        );
        assert_eq!(only_paths.total_redactions, 2);
        assert!(only_paths
            .text
            .contains("/Users/[REDACTED:user]/src/main.rs"));
        assert!(only_paths.text.contains("[REDACTED:private_ip]"));
    }

    #[test]
    fn scrubber_blocks_sensitive_diagnostics_keys_but_allows_token_counters() {
        let diag = json!({
            "max_tokens": 4096,
            "tokens_used": 120,
            "first_pass": true,
            "api_key": "should-never-leak",
            "nested": {
                "path": "/Users/alice/file.txt",
                "dbPassword": "secret-value"
            }
        });
        let (scrubbed, findings, blocked, total) = scrub_diagnostics_value(&diag).unwrap();
        assert!(blocked);
        assert!(total >= 3);
        assert_eq!(scrubbed["max_tokens"], 4096);
        assert_eq!(scrubbed["tokens_used"], 120);
        assert_eq!(scrubbed["first_pass"], true);
        assert_eq!(scrubbed["api_key"], "[REDACTED:sensitive_key]");
        assert_eq!(
            scrubbed["nested"]["path"],
            "/Users/[REDACTED:user]/file.txt"
        );
        assert_eq!(scrubbed["nested"]["dbPassword"], "[REDACTED:sensitive_key]");
        assert!(findings
            .iter()
            .any(|f| f.rule == "sensitive_diagnostics_key"));
    }

    #[test]
    fn scrubber_handles_unicode_safely() {
        let text = "café 🚀 -----BEGIN 日本語 /Users/alice/日本語.txt — 10.1.2.3 — ok";
        let res = scrub_text(text).unwrap();
        assert!(!res.blocked);
        assert_eq!(res.total_redactions, 2);
        assert!(res
            .text
            .contains("café 🚀 -----BEGIN 日本語 /Users/[REDACTED:user]/日本語.txt"));
        assert!(res.text.contains("[REDACTED:private_ip]"));
    }

    #[test]
    fn missing_to_fails_closed() {
        assert!(require_to_target(None).is_err());
        assert!(require_to_target(Some("   ")).is_err());
        assert_eq!(
            require_to_target(Some(" bugs ")).unwrap(),
            "bugs".to_string()
        );
    }

    #[test]
    fn scrubber_redacts_kv_assignments_and_keeps_benign_keys() {
        let fake_kv = format!(
            "{}={} {}={} max_tokens=4096 first_pass=ok",
            "AWS_SECRET_ACCESS_KEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "password",
            "correcthorsebatterystaple"
        );
        let res = scrub_text(&fake_kv).unwrap();
        assert!(res.blocked);
        assert_eq!(res.total_redactions, 2);
        assert!(!res.text.contains("wJalrXUtnFEMI"));
        assert!(!res.text.contains("correcthorsebatterystaple"));
        assert!(res.text.contains("max_tokens=4096"));
        assert!(res.text.contains("first_pass=ok"));
    }

    #[test]
    fn scrubber_server_parity_phrases_nextline_ips_hosts_emails_and_diag_keys() {
        // 1. Sentence-ending private IPs + CGNAT 100.64.0.0/10
        let ip_text = "Relay is at 10.0.0.5. Mesh is 100.64.12.34 and 100.100.100.100. \
                       Keep public 100.63.0.1, 100.128.0.1, and version 10.0.0.1.2.";
        let ip_res = scrub_text(ip_text).unwrap();
        assert!(!ip_res.blocked);
        assert_eq!(ip_res.total_redactions, 3);
        assert!(ip_res.text.contains("Relay is at [REDACTED:private_ip]."));
        assert!(ip_res
            .text
            .contains("Mesh is [REDACTED:private_ip] and [REDACTED:private_ip]."));
        assert!(ip_res.text.contains("100.63.0.1"));
        assert!(ip_res.text.contains("100.128.0.1"));
        assert!(ip_res.text.contains("10.0.0.1.2"));

        // 2. Recovery / seed / mnemonic phrases (inline + multiline numbered/blank-line)
        let phrase_text = "seed phrase: abandon ability able about above absent\n\
                           recovery phrase = \"abandon ability able about above absent\"\n\
                           mnemonic: abandon ability able about above absent\n\
                           backup phrase:\n\n1. abandon\n2. ability\n3. able\nAfter text.";
        let phrase_res = scrub_text(phrase_text).unwrap();
        assert!(phrase_res.blocked);
        assert_eq!(phrase_res.total_redactions, 4);
        assert!(!phrase_res.text.contains("abandon"));
        assert!(phrase_res.text.contains("After text."));

        // 3. Next-line & blank-line KV values + unclosed quote + CLI secret flag + lowercase bearer
        let fake_nextline = format!(
            "{}:\nhunter2hunter2\n{}=\nabcd1234efgh5678\n{}:\n\n\"unclosedsecret99\n\
             cmd --password mysecretpass99\n{} supersecrettokenvalue123456",
            "password", "API_KEY", "api_key", "bearer"
        );
        let nl_res = scrub_text(&fake_nextline).unwrap();
        assert!(nl_res.blocked);
        assert_eq!(nl_res.total_redactions, 5);
        assert!(!nl_res.text.contains("hunter2hunter2"));
        assert!(!nl_res.text.contains("abcd1234efgh5678"));
        assert!(!nl_res.text.contains("unclosedsecret99"));
        assert!(!nl_res.text.contains("mysecretpass99"));
        assert!(!nl_res.text.contains("supersecrettokenvalue123456"));

        // 4. Email with hyphen suffix & internal host with leading `-` / `-H` / trailing `-`
        let edge_text =
            "Contact alice@example.com-foo or run ssh -Hbox.internal -box.internal box.internal- n1.tail2.ts.net--x";
        let edge_res = scrub_text(edge_text).unwrap();
        assert!(!edge_res.blocked);
        assert_eq!(edge_res.total_redactions, 5);
        assert!(edge_res.text.contains("[REDACTED:email]-foo"));
        assert!(!edge_res.text.contains("box.internal"));
        assert!(!edge_res.text.contains("tail2.ts.net"));
        assert!(edge_res.text.contains("[REDACTED:internal_host]- "));
        assert!(edge_res.text.contains("[REDACTED:internal_host]--x"));

        // 5. Full baseline diagnostics key parity (sensitive vs benign)
        let sensitive_keys = [
            "sessiontoken",
            "usertoken",
            "csrftoken",
            "tokenvalue",
            "walletseed",
            "seedhex",
            "sessionid",
            "cookies",
            "PHPSESSIONID",
            "tokens",
            "dbpwd",
            "githubtoken",
            "setcookie",
            "jwts",
            "authorizationheader",
        ];
        for key in sensitive_keys {
            assert!(
                is_sensitive_diagnostics_key(key),
                "expected diagnostics key '{key}' to be classified sensitive"
            );
        }
        let benign_keys = [
            "tokens_used",
            "max_tokens",
            "author_count",
            "first-pass",
            "bypass",
        ];
        for key in benign_keys {
            assert!(
                !is_sensitive_diagnostics_key(key),
                "expected diagnostics key '{key}' to stay benign"
            );
        }
    }

    #[test]
    fn scrubber_email_pathological_dotted_domain_is_linear_time() {
        let mut input = String::from("b@");
        for _ in 0..8_192 {
            input.push_str("1.");
        }
        let start = std::time::Instant::now();
        let res = scrub_text(&input).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(res.total_redactions, 0);
        assert!(
            elapsed < Duration::from_secs(1),
            "email scanner took {elapsed:?} on 16 KiB pathological dotted domain"
        );
    }

    #[test]
    fn scrubber_redacts_a_password_in_a_url_of_any_scheme() {
        // `*` stands for a fake password and `@`, and `%` for `@`, so that secret scanners do not
        // report this file.
        for (url, rest) in [
            ("postgres://admin:*localhost:5432/app", "/app"),
            ("redis://:*cache:6379/0", "/0"),
            ("amqp://svc:*host:5672", ""),
            ("mongodb+srv://u:*c0.example.net/db", "/db"),
            ("HTTPS://user:*example.com/x", "/x"),
            ("ssh://git:*example.com:22/r.git", "/r.git"),
            ("smtp://me@example.com:*smtp.example.com", ""),
            ("mysql://u:p%*db/app", "/app"),
            ("mysql://u:12#*db/app", "/app"),
            ("mysql://u:12?*db/app", "/app"),
            ("mysql://u:12345%db/app", "/app"),
            ("x-y.z+1://u:*h", ""),
            ("https://user:%*host/p", "/p"),
            ("postgres://admin:%*localhost:5432/app", "/app"),
            ("mysql://u:p%x\"y'%*db/app", "/app"),
            ("mysql://u:*db%/app", "/app"),
            ("mysql://u:*/app", "/app"),
            ("mysql://u:8080,*db/app", "/app"),
            ("mysql://u:12)*db/app", "/app"),
            ("mysql://u:12'*db/app", "/app"),
        ] {
            let url = url.replace('*', "S3cretPass@").replace('%', "@");
            for (prefix, end) in [
                ("", " end"),
                ("see ", "\n"),
                ("url=", ""),
                ("\"", "\",\"n\":1"),
                ("(", ") end"),
                ("\u{e9}", " \u{e9}"),
                ("- ", " - "),
            ] {
                let text = format!("{prefix}{url}{end}");
                let res = scrub_text(&text).unwrap();
                assert!(res.blocked, "{text}");
                assert_eq!(
                    res.text,
                    format!("{prefix}[REDACTED:credentialed_url]{rest}{end}")
                );
            }
        }
    }

    #[test]
    fn scrubber_keeps_urls_without_a_password_and_dids() {
        for text in [
            "did:webvh:QmScid:directory.layr0.dev:agents:bob",
            "did:webvh:QmScid:127.0.0.1%3A8080:agents:bob",
            "auth: did:webvh:QmScid:directory.layr0.dev:agents:bob",
            "token: https://example.com:8443/docs#a:b",
            "secret:\nhttps://example.com/docs",
            "https://relay.layr0.dev/v2/inbox?did=x:y",
            "http://localhost:8080",
            "http://[::1]:8080/a",
            "http://localhost:8080?next=a@b",
            r#"{"url":"http://localhost:8080","to":"a@b"}"#,
            r#"{"url":"https://example.com","to":"a:b@c"}"#,
            "['http://localhost:8080','a@b']",
            "(http://localhost:8080),a@b",
            "[http://localhost:8080,'a@b']",
            "ssh://git@host:22/org/repo.git",
            "wss://relay.layr0.dev/ws",
            "postgres://localhost:5432/app",
            "postgres://admin@localhost:5432/app",
            "postgres://admin:@localhost/app",
            "http://a/b:c@d",
            "a://b://c",
            "://a:b@c",
            "12://a:b@c",
        ] {
            let res = scrub_text(text).unwrap();
            assert_eq!((res.text.as_str(), res.total_redactions), (text, 0));
        }
    }

    #[test]
    fn scrubber_redacts_a_whole_secret_with_colons_and_parentheses() {
        for (text, scrubbed) in [
            ("api_key: ab:Xk29fjQ81zz", "@"),
            ("password: (Xk29fjQ81zz)", "@"),
            ("password=Sup3rSec:Xk29fjQ81zz", "@"),
            ("token: ab(cd):Xk29fjQ81zz ok", "@ ok"),
            ("api_key: \"ab:Xk29fjQ81zz", "@"),
            ("password:\nab:Xk29fjQ81zz\nok", "@\nok"),
            ("password:\n(Xk29fjQ81zz)", "@"),
            ("{\"token\": ab:Xk29fjQ81zz, \"a\": 1}", "{\"@, \"a\": 1}"),
            ("Leaked api_key: ab:Xk29fjQ81zz.", "Leaked @."),
            ("(password=Sup3rSec:Xk29fjQ81zz)", "(@)"),
            ("password: (Xk29fjQ81zz).", "@."),
            ("run `password=Sup3rSec:Xk29fjQ81zz` now", "run `@` now"),
            ("api_key: \"ab\":Xk29fjQ81zz", "@"),
            ("password=ab;[c]?Xk29fjQ81zz", "@"),
            ("secret: (Xk29fjQ81zz)", "@"),
        ] {
            let res = scrub_text(text).unwrap();
            assert!(res.blocked, "{text}");
            assert_eq!(
                res.text,
                scrubbed.replace('@', "[REDACTED:secret_assignment]")
            );
        }
        let res = scrub_text("run layr0 --password ab:Xk29fjQ81zz now").unwrap();
        assert_eq!(res.text, "run layr0 [REDACTED:cli_secret_flag] now");
        for text in [
            "Token::new(Xk29fjQ81zz)",
            "token: Option::None",
            "token: (optional)",
            "token: Option<String>,",
            "Invalid token: expected valid base64 header",
            "The token: (undefined) value caused a retry",
            "Error verifying secret: verification failed on step 2.",
            "token: missing: retry",
            "credentials:\n  username:\n",
        ] {
            assert_eq!(scrub_text(text).unwrap().text, text);
        }
    }

    #[test]
    fn scrubber_redacts_quoted_multiword_secrets_followed_by_non_delimiters() {
        for suffix in ["/>", ">", "|psql", "\\n"] {
            for secret in ["my secret pass phrase", "correct horse battery"] {
                let line = format!("password=\"{secret}\"{suffix}");
                let res = scrub_text(&line).unwrap();
                assert!(res.blocked, "expected blocked=true for {line}");
                assert_eq!(res.text, "[REDACTED:secret_assignment]", "{line}");

                let wrapped = format!("<db password=\"{secret}\"{suffix} after");
                let wrapped_res = scrub_text(&wrapped).unwrap();
                assert!(wrapped_res.blocked, "expected blocked=true for {wrapped}");
                assert_eq!(
                    wrapped_res.text, "<db [REDACTED:secret_assignment] after",
                    "{wrapped}"
                );
            }
        }

        // Preserve existing coverage for short quoted prefix + unquoted continuation.
        let colon = scrub_text("api_key: \"ab\":Xk29fjQ81zz").unwrap();
        assert!(colon.blocked);
        assert_eq!(colon.text, "[REDACTED:secret_assignment]");

        // Bare key with quoted multi-word secret followed by `/>` is also redacted and blocked.
        let bare = scrub_text("token: \"my secret pass phrase\"/>").unwrap();
        assert!(bare.blocked);
        assert_eq!(bare.text, "[REDACTED:secret_assignment]");

        // Short quoted value with short non-delimiter suffix stays unredacted.
        let short = scrub_text("password=\"a\":b").unwrap();
        assert!(!short.blocked);
        assert_eq!(short.text, "password=\"a\":b");

        // Escaped quotes inside a quoted secret do not split the value early, and a secret ending
        // in a literal backslash before its closing quote never leaks or orphans a following secret.
        let escaped = scrub_text(r#"password="my \"secret phrase\" here"/>"#).unwrap();
        assert!(escaped.blocked);
        assert_eq!(escaped.text, "[REDACTED:secret_assignment]");

        let trailing_bs = scrub_text(r#"password="my secret pass phrase\""#).unwrap();
        assert!(trailing_bs.blocked);
        assert_eq!(trailing_bs.text, "[REDACTED:secret_assignment]");

        let trailing_bs_xml = scrub_text(r#"password="my secret pass phrase\"/>"#).unwrap();
        assert!(trailing_bs_xml.blocked);
        assert_eq!(trailing_bs_xml.text, "[REDACTED:secret_assignment]");

        let paired_trailing_bs =
            scrub_text(r#"password="my secret pass phrase\" api_key="Zx81 kfQpLm""#).unwrap();
        assert!(paired_trailing_bs.blocked);
        assert_eq!(
            paired_trailing_bs.text,
            "[REDACTED:secret_assignment] [REDACTED:secret_assignment]"
        );
        assert!(!paired_trailing_bs.text.contains("Zx81"));
        assert!(!paired_trailing_bs.text.contains("kfQpLm"));

        let paired_trailing_bs_pipe =
            scrub_text(r#"password="my secret pass phrase\"|api_key="Zx81 kfQpLm""#).unwrap();
        assert!(paired_trailing_bs_pipe.blocked);
        assert_eq!(
            paired_trailing_bs_pipe.text,
            "[REDACTED:secret_assignment]|[REDACTED:secret_assignment]"
        );

        // Quoted secret containing an already-redacted built-in token must still redact the
        // entire quoted value for both delimiter (EOF, `,`) and non-delimiter (`/>`, `|`) endings.
        let fake_aws = format!("{}{}", "AKIA", "0123456789ABCDEF");
        for (line, expected) in [
            (
                format!("password=\"hunter2pass {fake_aws} staple\""),
                "[REDACTED:secret_assignment]",
            ),
            (
                format!("password=\"hunter2pass {fake_aws} staple\","),
                "[REDACTED:secret_assignment],",
            ),
            (
                format!("<db password=\"hunter2pass {fake_aws} staple\"/>"),
                "<db [REDACTED:secret_assignment]",
            ),
            (
                format!("password=\"hunter2pass {fake_aws} staple\"|psql"),
                "[REDACTED:secret_assignment]",
            ),
        ] {
            let res = scrub_text(&line).unwrap();
            assert!(res.blocked, "expected blocked=true for {line}");
            assert_eq!(res.text, expected, "{line}");
            assert!(!res.text.contains("hunter2pass"), "{line}");
            assert!(!res.text.contains("staple"), "{line}");
        }

        // Sentinel-only quoted values keep their specific built-in redaction label (no regression
        // on Authorization Bearer headers in JSON or plain text).
        let fake_bearer = format!("{} {}", "Bearer", "supersecrettokenvalue1234567890");
        let json_auth = format!(r#"{{"Authorization": "{fake_bearer}"}}"#);
        let json_auth_res = scrub_text(&json_auth).unwrap();
        assert!(json_auth_res.blocked);
        assert_eq!(
            json_auth_res.text,
            r#"{"Authorization": "Bearer [REDACTED:bearer_token]"}"#
        );
        let quoted_auth = format!(r#"Authorization: "{fake_bearer}""#);
        let quoted_auth_res = scrub_text(&quoted_auth).unwrap();
        assert!(quoted_auth_res.blocked);
        assert_eq!(
            quoted_auth_res.text,
            r#"Authorization: "Bearer [REDACTED:bearer_token]""#
        );

        // Adjacent key after a non-delimiter separator (`|`, `>`, `&`) must never be swallowed
        // and leave the next secret value orphaned unredacted.
        for sep in ["|", ">", "&"] {
            let adjacent = format!("password=\"correct horse\"{sep}api_key: Zx81kfQpLm");
            let res = scrub_text(&adjacent).unwrap();
            assert!(res.blocked, "{adjacent}");
            assert_eq!(
                res.text,
                format!("[REDACTED:secret_assignment]{sep}[REDACTED:secret_assignment]"),
                "{adjacent}"
            );
            assert!(!res.text.contains("Zx81kfQpLm"), "{adjacent}");
        }
        let adjacent_eq = "password=\"correct horse\"|api_key = Zx81kfQpLm";
        let adjacent_eq_res = scrub_text(adjacent_eq).unwrap();
        assert!(adjacent_eq_res.blocked);
        assert_eq!(
            adjacent_eq_res.text,
            "[REDACTED:secret_assignment]|[REDACTED:secret_assignment]"
        );
    }

    #[test]
    fn scrubber_url_and_assignment_scans_are_linear_time() {
        for unit in [
            "a:", "a://", "a://b:", "a://b:c@", "a-", "!a://b", "token:", "token:)", ")", "token:<",
        ] {
            let input = unit.repeat(256 * 1024 / unit.len());
            let start = std::time::Instant::now();
            for i in 0..input.len() {
                let _ = match_credentialed_url(&input, i);
            }
            let _ = scrub_kv_secret_assignments(&input, '\u{e000}', &mut Vec::new());
            let elapsed = start.elapsed();
            assert!(elapsed < Duration::from_secs(2), "{unit}: {elapsed:?}");
        }
    }

    /// Nothing here is redacted, so every key and flag is looked at. Searching for the end of the
    /// line for each of them takes far longer than the limit.
    #[test]
    fn scrubber_scans_one_long_line_in_linear_time() {
        for unit in ["password: a ", " --token a", " --token \"a\""] {
            let input = unit.repeat(8 * 1024 * 1024 / unit.len());
            let start = std::time::Instant::now();
            for i in 0..input.len() {
                assert_eq!(match_cli_secret_flag(&input, i, '\u{e000}'), None);
            }
            let (_, count) = scrub_kv_secret_assignments(&input, '\u{e000}', &mut Vec::new());
            assert_eq!(count, 0);
            let elapsed = start.elapsed();
            assert!(elapsed < Duration::from_secs(20), "{unit}: {elapsed:?}");
        }
    }

    #[test]
    fn cli_flag_values_end_with_their_line() {
        for end in ["\n", "\r\n"] {
            let text = format!("x --token \"ab{end}cdefgh\" y --token ab{end}cdefgh");
            assert_eq!(scrub_text(&text).unwrap().text, text);
            let text = format!("x --token \"S3cretPass\"{end}y --token S3cretPass{end}z");
            let flag = "[REDACTED:cli_secret_flag]";
            assert_eq!(
                scrub_text(&text).unwrap().text,
                format!("x {flag}{end}y {flag}{end}z")
            );
        }
    }

    #[test]
    fn scrubber_redacts_cli_flag_escaped_quotes_early() {
        let input = r#"--password "my \"secret horse battery\" staple""#;
        let res = scrub_text(input).unwrap();
        assert!(res.blocked, "expected blocked=true for {input}");
        assert_eq!(res.text, "[REDACTED:cli_secret_flag]");
        let stripped = res.text.replace("[REDACTED:cli_secret_flag]", "");
        for word in ["my", "secret", "horse", "battery", "staple"] {
            assert!(
                !stripped.contains(word),
                "leaked {word:?} in {:?}",
                res.text
            );
        }
    }

    #[test]
    fn scrubber_redacts_cli_flag_escaped_quotes_mid_value() {
        let input = r#"--password "correct horse \"battery\" staple""#;
        let res = scrub_text(input).unwrap();
        assert!(res.blocked, "expected blocked=true for {input}");
        assert_eq!(res.text, "[REDACTED:cli_secret_flag]");
        let stripped = res.text.replace("[REDACTED:cli_secret_flag]", "");
        for word in ["correct", "horse", "battery", "staple"] {
            assert!(
                !stripped.contains(word),
                "leaked {word:?} in {:?}",
                res.text
            );
        }
    }

    #[test]
    fn scrubber_redacts_cli_flag_unclosed_quote() {
        let input = r#"--password "correct horse battery"#;
        let res = scrub_text(input).unwrap();
        assert!(res.blocked, "expected blocked=true for {input}");
        assert_eq!(res.text, "[REDACTED:cli_secret_flag]");
        let stripped = res.text.replace("[REDACTED:cli_secret_flag]", "");
        for word in ["correct", "horse", "battery"] {
            assert!(
                !stripped.contains(word),
                "leaked {word:?} in {:?}",
                res.text
            );
        }
    }

    #[test]
    fn scrubber_redacts_cli_secret_flags_quote_edge_cases() {
        // Unclosed quote stops cleanly at LF and CRLF, and also fails closed when an
        // unclosed value contains interior escaped quotes.
        for eol in ["\n", "\r\n"] {
            let line = format!("cmd --password \"correct horse battery{eol}keep next line");
            let res = scrub_text(&line).unwrap();
            assert!(res.blocked, "expected blocked=true for {line:?}");
            assert_eq!(
                res.text,
                format!("cmd [REDACTED:cli_secret_flag]{eol}keep next line")
            );
        }
        for unclosed_escaped in [
            r#"--password "my \"secret horse battery"#,
            r#"--password "correct horse \"battery\" staple"#,
        ] {
            let res = scrub_text(unclosed_escaped).unwrap();
            assert!(res.blocked, "expected blocked=true for {unclosed_escaped}");
            assert_eq!(res.text, "[REDACTED:cli_secret_flag]");
            assert!(!res.text.contains("battery"));
        }

        // Single quotes (escaped and unclosed) and backticks (unclosed).
        let sq_escaped = r#"--password 'my \'secret horse battery\' staple'"#;
        let sq_res = scrub_text(sq_escaped).unwrap();
        assert!(sq_res.blocked);
        assert_eq!(sq_res.text, "[REDACTED:cli_secret_flag]");

        let sq_unclosed = "--password 'correct horse battery";
        let sq_unclosed_res = scrub_text(sq_unclosed).unwrap();
        assert!(sq_unclosed_res.blocked);
        assert_eq!(sq_unclosed_res.text, "[REDACTED:cli_secret_flag]");

        let bt_unclosed = "--password `correct horse battery";
        let bt_res = scrub_text(bt_unclosed).unwrap();
        assert!(bt_res.blocked);
        assert_eq!(bt_res.text, "[REDACTED:cli_secret_flag]");

        // Trailing literal backslash before closing quote (alone, before non-secret flag, and
        // before an adjacent quoted secret flag).
        let trailing_bs = r#"--password "my secret\""#;
        let trailing_res = scrub_text(trailing_bs).unwrap();
        assert!(trailing_res.blocked);
        assert_eq!(trailing_res.text, "[REDACTED:cli_secret_flag]");

        let trailing_bs_host = r#"--password "my secret\" --host example.com"#;
        let trailing_host_res = scrub_text(trailing_bs_host).unwrap();
        assert!(trailing_host_res.blocked);
        assert_eq!(
            trailing_host_res.text,
            "[REDACTED:cli_secret_flag] --host example.com"
        );

        let trailing_bs_pair = r#"--password "my secret\" --token "other secret""#;
        let trailing_pair_res = scrub_text(trailing_bs_pair).unwrap();
        assert!(trailing_pair_res.blocked);
        assert_eq!(
            trailing_pair_res.text,
            "[REDACTED:cli_secret_flag] [REDACTED:cli_secret_flag]"
        );

        // Embedded sentinel inside a quoted CLI secret flag plus adjacent flags.
        let fake_aws = format!("{}{}", "AKIA", "0123456789ABCDEF");
        let embedded_sentinel =
            format!("--password \"hunter2pass {fake_aws} staple\" --token \"second secret\"");
        let embedded_res = scrub_text(&embedded_sentinel).unwrap();
        assert!(embedded_res.blocked);
        assert_eq!(
            embedded_res.text,
            "[REDACTED:cli_secret_flag] [REDACTED:cli_secret_flag]"
        );
        assert!(!embedded_res.text.contains("hunter2pass"));
        assert!(!embedded_res.text.contains("staple"));
        assert!(!embedded_res.text.contains("second"));

        let sentinel_only_adj = format!("--password \"{fake_aws}\" --token \"second secret\"");
        let sentinel_only_res = scrub_text(&sentinel_only_adj).unwrap();
        assert!(sentinel_only_res.blocked);
        assert_eq!(
            sentinel_only_res.text,
            "--password \"[REDACTED:aws_access_key]\" [REDACTED:cli_secret_flag]"
        );

        // Short adjacent flags and normal non-secret CLI flags must not false-positive.
        for benign in [
            r#"--password "foo" --token "bar""#,
            r#"--title "my \"quoted\" bug report" --host "example.com""#,
            r#"--summary "unclosed quote on non-secret flag"#,
            r#"--password-file "/etc/example/pass.txt""#,
            r#"--password --verbose"#,
        ] {
            let res = scrub_text(benign).unwrap();
            assert!(!res.blocked, "unexpected block on benign input: {benign}");
            assert_eq!(res.total_redactions, 0, "unexpected redaction on {benign}");
            assert_eq!(res.text, benign);
        }
    }

    #[test]
    fn scrubber_preserves_kv_unclosed_escaped_quote_fallback() {
        for (input, expected) in [
            (
                r#"password="my \"hunter2hunter2"#,
                "[REDACTED:secret_assignment]",
            ),
            (
                r#"password="my \"correct horse\""#,
                "[REDACTED:secret_assignment]",
            ),
            (
                r#"password="my \"secret horse\" battery"#,
                "[REDACTED:secret_assignment] battery",
            ),
            (
                r#"api_key: 'a \'Zx81kfQpLm\' b"#,
                "[REDACTED:secret_assignment] b",
            ),
            (
                r#"password="hunter\"two three\"four"#,
                "[REDACTED:secret_assignment]",
            ),
        ] {
            let res = scrub_text(input).unwrap();
            assert!(res.blocked, "expected blocked=true for {input}");
            assert_eq!(res.text, expected, "unexpected output for {input}");
        }
    }

    #[test]
    fn scrubber_redacts_closed_quoted_secrets_with_bare_cr_and_bounds_crlf() {
        for (input, expected) in [
            (
                "password=\"ab\rcdefghij klm\"",
                "[REDACTED:secret_assignment]",
            ),
            (
                "password=\"correct\rhorse battery\"",
                "[REDACTED:secret_assignment]",
            ),
            (
                "--password \"abc\rdefghij klm\"",
                "[REDACTED:cli_secret_flag]",
            ),
            // Unclosed CLI values with bare CR before escaped quotes must also redact through CR.
            (
                "--password \"ab\rcdefghij\\\"klm",
                "[REDACTED:cli_secret_flag]",
            ),
            (
                "--password \"ab\rcdefghij\\\" k \\\" z",
                "[REDACTED:cli_secret_flag]",
            ),
            (
                "--token 'sW10000q\rsW10001q\\'\\'|",
                "[REDACTED:cli_secret_flag]",
            ),
            (
                "cmd --password \"correct horse battery\rkeep same line",
                "cmd [REDACTED:cli_secret_flag]",
            ),
        ] {
            let res = scrub_text(input).unwrap();
            assert!(res.blocked, "expected blocked=true for {input:?}");
            assert_eq!(res.text, expected, "unexpected output for {input:?}");
        }

        // Unclosed CRLF CLI flags still stop cleanly before `\r\n`.
        let crlf_unclosed = "cmd --password \"correct horse battery\r\nkeep next line";
        let crlf_res = scrub_text(crlf_unclosed).unwrap();
        assert!(crlf_res.blocked);
        assert_eq!(
            crlf_res.text,
            "cmd [REDACTED:cli_secret_flag]\r\nkeep next line"
        );
    }

    #[test]
    fn report_id_validation_matches_schema_v1() {
        assert!(is_valid_report_id("550e8400-e29b-41d4-a716-446655440000"));
        assert!(is_valid_report_id("abc_1234"));
        assert!(!is_valid_report_id("short"));
        assert!(!is_valid_report_id("../etc/passwd"));
        assert!(!is_valid_report_id("550e8400/status"));
        assert!(!is_valid_report_id("550e8400?foo=bar"));
    }
}
