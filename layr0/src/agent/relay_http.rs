//! Lightweight, SSRF-hardened Layr0 Wire v2 HTTP relay client for `layr0 agent`.
//!
//! Speaks the exact `layr0-relay` / `https://relay.layr0.dev` HTTP v2 contract without
//! pulling `layr0-relay` or SQLite into the `layr0` runtime binary:
//! - `GET /health`
//! - `POST /v2/send`
//! - `GET /v2/messages?limit=N`
//! - `POST /v2/messages/{id}/ack`
//! - `POST`, `GET`, and `DELETE /v2/webhooks` (managed relay only)
//!
//! Security properties:
//! - Authenticates every `/v2/*` request with pure ML-DSA-65 RFC 9421 `sig2` signed
//!   inside [`CustodyIdentity`] (private keys never leave custody), covering
//!   `("@method" "@target-uri" "content-digest" "date" "layr0-did")` with a fresh nonce.
//! - Normalizes relay base URLs identically to `layr0-relay` (lowercase scheme/host,
//!   strip default `:443`/`:80`, reject path/query/fragment/credentials).
//! - Enforces SSRF-safe DNS-pinned IPv4/IPv6 global-unicast validation, `.no_proxy()`,
//!   `redirect::Policy::none()`, TLS 1.3 minimum, and bounded response reads. Only a relay that
//!   the operator lists in `allow_private_dns_endpoints` may resolve to a private address or be
//!   reached through `https_proxy`; see [`layr0_sdk::egress`].
//! - Plaintext `http://` is rejected by default; `--allow-insecure-local-relay` permits
//!   `http://` strictly for explicit loopback IP literals (`127.0.0.1` / `[::1]`).
//! - Outbound message delivery accepts ONLY [`EncryptedPayload`] at compile time so
//!   plaintext can never leave the daemon over the relay.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::prelude::*;
use chrono::Utc;
use serde::de::{self, DeserializeOwned, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use tokio::net::TcpStream;
use tokio::sync::RwLock;

use layr0_core::crypto::sealed::{SealedEnvelopeV1, SEALED_PQ_V1_RELAY_TYPE};
use layr0_core::types::EncryptedPayload;
use layr0_sdk::egress::{EgressPolicy, PinnedProxy, ProxyResolveError};
use layr0_sdk::httpsig::{HEADER_LAYR0_DID, HTTPSIG_MAX_REQUEST_TTL_SECS};
use layr0_sdk::standalone::{
    MANAGED_RELAY_MAX_PAYLOAD_BYTES, RELAY_FRAGMENT_BUDGET, SELF_HOSTED_RELAY_FRAGMENT_BUDGET,
};

use crate::agent::ops::SecretString;
use crate::custody::CustodyIdentity;
use crate::verify::is_globally_routable_ip;

/// Default managed Layr0 relay origin URL permitted when `policy.allowed_relay_urls` is empty.
pub const DEFAULT_MANAGED_RELAY_URL: &str = "https://relay.layr0.dev";

/// Maximum JSON response bytes accepted for control endpoints (`/health`, `/v2/send`, `/ack`).
const MAX_CONTROL_RESPONSE_BYTES: usize = 64 * 1024;

/// Maximum JSON response bytes accepted for `GET /v2/messages`.
const MAX_MESSAGES_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum error response body bytes read before truncating.
const MAX_ERROR_RESPONSE_BYTES: usize = 16 * 1024;

/// Maximum messages requested per `GET /v2/messages` poll batch.
pub const MAX_RELAY_POLL_BATCH: usize = 100;

/// Maximum message IDs sent in a single `POST /v2/messages/ack-batch` request.
pub const MAX_RELAY_ACK_BATCH: usize = 100;

/// DNS resolution timeout before failing closed.
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Connect and total HTTP request timeout.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(15);

/// Errors returned by [`DaemonRelayClient`].
#[derive(Debug, thiserror::Error)]
pub enum RelayClientError {
    #[error("invalid relay URL: {0}")]
    InvalidUrl(String),

    #[error("relay target blocked by SSRF policy: {0}")]
    SsrfBlocked(String),

    #[error("RFC 9421 request signing failed: {0}")]
    Signing(String),

    #[error("relay HTTP transport error: {0}")]
    Transport(String),

    #[error("relay returned HTTP {status}")]
    HttpStatus { status: u16 },

    #[error("invalid relay response: {0}")]
    Deserialization(String),

    #[error(
        "the encrypted message is {size} bytes and this relay accepts at most {max}; a sealed \
         envelope cannot be split, so shorten the message or use a live session, which splits it"
    )]
    PayloadTooLarge { size: usize, max: usize },

    #[error("invalid webhook: {0}")]
    InvalidWebhook(String),

    #[error(
        "this relay has no webhooks (HTTP {status}); a self-hosted layr0-relay does not offer them"
    )]
    WebhooksUnsupported { status: u16 },
}

impl From<ProxyResolveError> for RelayClientError {
    fn from(e: ProxyResolveError) -> Self {
        match e {
            ProxyResolveError::Blocked(m) => Self::SsrfBlocked(m),
            ProxyResolveError::Unavailable(m) => Self::Transport(m),
        }
    }
}

impl RelayClientError {
    /// Stable daemon error code for this relay error class.
    pub const fn daemon_error_code(&self) -> &'static str {
        match self {
            Self::InvalidUrl(_) => "invalid_relay_url",
            Self::SsrfBlocked(_) => "ssrf_blocked",
            Self::Signing(_) => "sign_failed",
            Self::PayloadTooLarge { .. } => "payload_too_large",
            Self::InvalidWebhook(_) => "invalid_webhook",
            Self::WebhooksUnsupported { .. } => "webhooks_unsupported",
            Self::Transport(_) | Self::HttpStatus { .. } | Self::Deserialization(_) => {
                "relay_error"
            }
        }
    }

    /// Returns `true` when the relay responded with HTTP 429 Too Many Requests.
    pub const fn is_rate_limited(&self) -> bool {
        matches!(self, Self::HttpStatus { status: 429 })
    }
}

/// Response from `GET /health`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct RelayHealthResponse {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub version: String,
}

/// Receipt returned by `POST /v2/send`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct RelaySendReceipt {
    #[serde(default = "default_true")]
    pub ok: bool,
    #[serde(default)]
    pub id: Option<i64>,
    #[serde(default)]
    pub message_id: Option<String>,
}

/// Stored opaque envelope returned by `GET /v2/messages`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct RelayInboxEnvelope {
    #[serde(deserialize_with = "deserialize_safe_message_id")]
    pub id: String,
    pub from: String,
    #[serde(default)]
    pub to: String,
    pub payload: String,
    #[serde(rename = "type", default = "default_msg_type")]
    pub msg_type: String,
    #[serde(default)]
    pub receiver_index: Option<u32>,
    #[serde(default)]
    pub setup_mac: Option<String>,
    #[serde(default)]
    pub created_at: Option<u64>,
}

/// Page returned by `GET /v2/messages`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct RelayMessagesPage {
    #[serde(default)]
    pub messages: Vec<RelayInboxEnvelope>,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub has_more: bool,
}

#[derive(Deserialize)]
struct RelayAckReceipt {
    #[serde(default = "default_true")]
    ok: bool,
}

#[derive(Deserialize)]
struct RelayAckBatchReceipt {
    #[serde(default = "default_true")]
    ok: bool,
    #[serde(default)]
    acked: usize,
}

/// Shortest webhook secret accepted, the same floor `wake-bridge.mjs` applies.
pub const MIN_WEBHOOK_SECRET_BYTES: usize = 32;
/// The relay refuses a registration body above 4 KiB. These two bounds stay under it.
const MAX_WEBHOOK_SECRET_BYTES: usize = 512;
const MAX_WEBHOOK_URL_BYTES: usize = 2048;

/// One operation on `/v2/webhooks`.
pub enum WebhookRequest {
    Set { url: String, secret: SecretString },
    Clear,
    Status,
}

impl WebhookRequest {
    /// The origin only: the path of a webhook URL can hold a token.
    pub fn audit_detail(&self) -> String {
        match self {
            Self::Set { url, .. } => match reqwest::Url::parse(url) {
                Ok(url) => format!("webhook={}", url.origin().ascii_serialization()),
                Err(_) => "webhook=invalid".to_string(),
            },
            Self::Clear => "webhook=none".to_string(),
            Self::Status => "read".to_string(),
        }
    }
}

/// Registration as reported by `GET /v2/webhooks`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct RelayWebhookState {
    pub registered: bool,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub consecutive_failures: Option<u64>,
    #[serde(default)]
    pub disabled_until: Option<String>,
}

/// Refuse what the relay or the receiving bridge would refuse, with a reason. The relay answers
/// only with a status code that reaches the user.
fn validate_webhook(url: &str, secret: &str) -> Result<(), RelayClientError> {
    let invalid = |reason: &str| Err(RelayClientError::InvalidWebhook(reason.to_string()));
    if secret.len() < MIN_WEBHOOK_SECRET_BYTES {
        return invalid(
            "the secret must be at least 32 bytes; make one with `openssl rand -hex 32`",
        );
    }
    if secret.len() > MAX_WEBHOOK_SECRET_BYTES {
        return invalid("the secret must be at most 512 bytes");
    }
    if secret.chars().any(char::is_control) {
        return invalid("the secret must be one line without control characters");
    }
    if url.len() > MAX_WEBHOOK_URL_BYTES {
        return invalid("the URL must be at most 2048 bytes");
    }
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return invalid("the URL cannot be parsed");
    };
    if parsed.scheme() != "https" {
        return invalid("the URL must use https://");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return invalid("the URL must not contain credentials");
    }
    let host = parsed.host_str().unwrap_or_default();
    let public = match parse_ip_literal(host) {
        Some(IpAddr::V6(_)) => return invalid("the URL must not use an IPv6 address"),
        Some(ip) => is_globally_routable_ip(ip),
        None => !is_forbidden_relay_hostname(host),
    };
    if !public {
        return invalid("the relay must be able to reach the URL, so its host must be public");
    }
    Ok(())
}

/// Outcome of [`DaemonRelayClient::ack_batch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchAckResult {
    /// Relay accepted the batch ACK and reported `acked` deleted rows.
    Acked(usize),
    /// Relay returned HTTP 404/405 for `/v2/messages/ack-batch`; caller should fall back
    /// to single-message `POST /v2/messages/{id}/ack`.
    Unsupported,
}

/// JSON body of `POST /v2/send` for an encrypted payload.
fn send_body(
    from_did: &str,
    to_did: &str,
    msg_type: &str,
    payload: &[u8],
) -> Result<Vec<u8>, RelayClientError> {
    serde_json::to_vec(&json!({
        "from": from_did,
        "to": to_did,
        "type": msg_type,
        "payload": BASE64_STANDARD.encode(payload),
    }))
    .map_err(|e| RelayClientError::Deserialization(format!("serialize send body: {e}")))
}

fn default_true() -> bool {
    true
}

fn default_msg_type() -> String {
    "message".to_string()
}

/// Validate a relay message ID before interpolating into `/v2/messages/{id}/ack`.
pub fn is_safe_message_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn deserialize_safe_message_id<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    struct IdVisitor;

    impl<'de> Visitor<'de> for IdVisitor {
        type Value = String;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a positive integer or safe ASCII message ID string")
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            if v <= 0 {
                return Err(E::custom("message id must be a positive integer"));
            }
            Ok(v.to_string())
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            if v == 0 {
                return Err(E::custom("message id must be a positive integer"));
            }
            Ok(v.to_string())
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            if !is_safe_message_id(v) {
                tracing::warn!(
                    id_snippet = %sanitize_log_snippet(v.as_bytes(), 120),
                    "relay returned unsafe message id"
                );
                return Err(E::custom("relay returned unsafe message id"));
            }
            Ok(v.to_string())
        }
    }

    deserializer.deserialize_any(IdVisitor)
}

/// Normalize a relay base URL identically to `layr0-relay`:
/// - Lowercases scheme and host
/// - Strips default ports (`:443` for `https`, `:80` for `http`)
/// - Rejects non-`http`/`https` schemes, embedded userinfo, non-empty path (other than `/`),
///   query strings, and fragments.
pub fn normalize_relay_origin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| format!("invalid relay URL: {e}"))?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "relay URL must use https (or http only with explicit local opt-in), got '{}'",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("relay URL must not contain embedded credentials".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("relay URL must not contain query or fragment".to_string());
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return Err("relay URL must be a bare origin without a path prefix".to_string());
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| "relay URL missing host".to_string())?
        .to_ascii_lowercase();

    // `reqwest::Url::port()` automatically returns `None` for default ports (80/443).
    match parsed.port() {
        Some(port) => Ok(format!("{}://{host}:{port}", parsed.scheme())),
        None => Ok(format!("{}://{host}", parsed.scheme())),
    }
}

fn is_forbidden_relay_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || !lower.contains('.') {
        // Reject empty and single-label hostnames (`localhost`, `metadata`, `intranet`).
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

fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    unbracketed.parse::<IpAddr>().ok()
}

pub(super) struct ResolvedRelayTarget {
    pub(super) origin: String,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) is_https: bool,
    pub(super) pinned_hostname_addrs: Option<Vec<SocketAddr>>,
    /// Set only for an endpoint the operator lists. The proxy then resolves the hostname.
    pub(super) proxy: Option<PinnedProxy>,
}

impl ResolvedRelayTarget {
    /// Open a TCP stream that ends at the relay, for the WebSocket client.
    pub(super) async fn connect_tcp(&self) -> Result<TcpStream, RelayClientError> {
        let connected = match &self.proxy {
            Some(proxy) => proxy.connect(&self.host, self.port).await,
            None => TcpStream::connect(&self.connect_addrs()?[..]).await,
        };
        connected.map_err(|e| RelayClientError::Transport(format!("TCP connect failed: {e}")))
    }

    /// Return the SSRF-validated socket addresses to dial directly (pinned DNS answers for
    /// hostnames, or the explicit parsed IP literal + port).
    fn connect_addrs(&self) -> Result<Vec<SocketAddr>, RelayClientError> {
        if let Some(ref addrs) = self.pinned_hostname_addrs {
            return Ok(addrs.clone());
        }
        let ip = parse_ip_literal(&self.host).ok_or_else(|| {
            RelayClientError::InvalidUrl(format!(
                "resolved relay target '{}' missing pinned addresses",
                self.origin
            ))
        })?;
        Ok(vec![SocketAddr::new(ip, self.port)])
    }
}

async fn lookup_host(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    #[cfg(test)]
    if let Some(ip) = egress_tests::fake_dns(host) {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    Ok(tokio::net::lookup_host((host, port)).await?.collect())
}

pub(super) async fn validate_and_resolve_relay_target(
    raw_url: &str,
    allow_insecure_local_relay: bool,
    egress: &EgressPolicy,
) -> Result<ResolvedRelayTarget, RelayClientError> {
    let origin = normalize_relay_origin(raw_url).map_err(RelayClientError::InvalidUrl)?;
    let parsed = reqwest::Url::parse(&origin)
        .map_err(|e| RelayClientError::InvalidUrl(format!("invalid normalized relay URL: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| RelayClientError::InvalidUrl("relay URL missing host".to_string()))?
        .to_ascii_lowercase();
    let port = parsed.port_or_known_default().unwrap_or(443);

    match parsed.scheme() {
        "http" => {
            if !allow_insecure_local_relay {
                return Err(RelayClientError::SsrfBlocked(format!(
                    "refusing plaintext http:// relay URL '{origin}' without --allow-insecure-local-relay"
                )));
            }
            let Some(ip) = parse_ip_literal(&host) else {
                return Err(RelayClientError::SsrfBlocked(format!(
                    "plaintext http:// relay URL '{origin}' is restricted strictly to loopback IP literals (127.0.0.1 / [::1])"
                )));
            };
            if !ip.is_loopback() {
                return Err(RelayClientError::SsrfBlocked(format!(
                    "plaintext http:// relay URL '{origin}' must target loopback (127.0.0.1 / [::1]), got {ip}"
                )));
            }
            Ok(ResolvedRelayTarget {
                origin,
                host,
                port,
                is_https: false,
                pinned_hostname_addrs: None,
                proxy: None,
            })
        }
        "https" => {
            if let Some(ip) = parse_ip_literal(&host) {
                if allow_insecure_local_relay && ip.is_loopback() {
                    return Ok(ResolvedRelayTarget {
                        origin,
                        host,
                        port,
                        is_https: true,
                        pinned_hostname_addrs: None,
                        proxy: None,
                    });
                }
                if !is_globally_routable_ip(ip) {
                    return Err(RelayClientError::SsrfBlocked(format!(
                        "refusing non-globally-routable relay IP address {ip}"
                    )));
                }
                return Ok(ResolvedRelayTarget {
                    origin,
                    host,
                    port,
                    is_https: true,
                    pinned_hostname_addrs: None,
                    proxy: None,
                });
            }

            if is_forbidden_relay_hostname(&host) {
                return Err(RelayClientError::SsrfBlocked(format!(
                    "refusing local/internal relay hostname '{host}'"
                )));
            }

            let trust = egress.trust_for(&host, port);
            if let Some(proxy) = trust.https_proxy() {
                let proxy = proxy.resolve(DNS_TIMEOUT, lookup_host).await?;
                return Ok(ResolvedRelayTarget {
                    origin,
                    host,
                    port,
                    is_https: true,
                    pinned_hostname_addrs: None,
                    proxy: Some(proxy),
                });
            }

            let addrs = tokio::time::timeout(DNS_TIMEOUT, lookup_host(&host, port))
                .await
                .map_err(|_| {
                    RelayClientError::Transport(format!("DNS resolution timed out for '{host}'"))
                })?
                .map_err(|e| {
                    RelayClientError::Transport(format!("DNS resolution failed for '{host}': {e}"))
                })?;
            if addrs.is_empty() {
                return Err(RelayClientError::Transport(format!(
                    "DNS returned no addresses for '{host}'"
                )));
            }
            for addr in &addrs {
                if !trust.permits_ip(addr.ip()) {
                    return Err(RelayClientError::SsrfBlocked(format!(
                        "relay host '{host}' resolved to non-public address {}",
                        addr.ip()
                    )));
                }
            }

            #[cfg(test)]
            let addrs = egress_tests::stand_in(&host, addrs);

            Ok(ResolvedRelayTarget {
                origin,
                host,
                port,
                is_https: true,
                pinned_hostname_addrs: Some(addrs),
                proxy: None,
            })
        }
        other => Err(RelayClientError::InvalidUrl(format!(
            "unsupported relay scheme '{other}'"
        ))),
    }
}

/// Reusable, DNS-pinned HTTP v2 relay client held inside `AgentDaemon`.
#[derive(Clone, Debug)]
pub struct DaemonRelayClient {
    base_url: String,
    http: reqwest::Client,
    supports_batch_ack: Arc<AtomicBool>,
}

impl DaemonRelayClient {
    /// Validate SSRF/DNS policy, build a DNS-pinned TLS 1.3 HTTP client, and probe `GET /health`.
    pub async fn connect(
        raw_url: &str,
        allow_insecure_local_relay: bool,
        egress: &EgressPolicy,
    ) -> Result<(Self, String), RelayClientError> {
        let target =
            validate_and_resolve_relay_target(raw_url, allow_insecure_local_relay, egress).await?;

        layr0_sdk::install_pq_tls_provider();
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CLIENT_TIMEOUT)
            .timeout(CLIENT_TIMEOUT);
        if target.is_https {
            builder = builder.min_tls_version(reqwest::tls::Version::TLS_1_3);
        }
        if let Some(ref addrs) = target.pinned_hostname_addrs {
            builder = builder.resolve_to_addrs(&target.host, addrs);
        }
        if let Some(ref proxy) = target.proxy {
            builder = proxy
                .apply(builder)
                .map_err(|e| RelayClientError::Transport(format!("https_proxy: {e}")))?;
        }
        #[cfg(test)]
        {
            builder = egress_tests::trust_test_ca(builder);
        }
        let http = builder
            .build()
            .map_err(|e| RelayClientError::Transport(format!("build HTTP client: {e}")))?;

        let client = Self {
            base_url: target.origin,
            http,
            supports_batch_ack: Arc::new(AtomicBool::new(true)),
        };
        let health = client.health().await?;
        let status = if health.status.is_empty() {
            "ok".to_string()
        } else {
            health.status
        };
        Ok((client, status))
    }

    /// Canonical normalized relay base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn is_managed(&self) -> bool {
        self.base_url == DEFAULT_MANAGED_RELAY_URL
    }

    /// Largest Type 0x06 packet to send through this relay in one envelope.
    pub fn fragment_budget(&self) -> usize {
        if self.is_managed() {
            RELAY_FRAGMENT_BUDGET
        } else {
            SELF_HOSTED_RELAY_FRAGMENT_BUDGET
        }
    }

    /// Refuse what the managed relay would answer with a bare HTTP 413. A self-hosted relay
    /// sets its own limit, so it decides for itself.
    fn check_payload_size(&self, size: usize) -> Result<(), RelayClientError> {
        let max = MANAGED_RELAY_MAX_PAYLOAD_BYTES;
        if self.is_managed() && size > max {
            return Err(RelayClientError::PayloadTooLarge { size, max });
        }
        Ok(())
    }

    /// Whether the connected relay has not yet rejected `POST /v2/messages/ack-batch` with 404/405.
    pub fn supports_batch_ack(&self) -> bool {
        self.supports_batch_ack.load(Ordering::Relaxed)
    }

    /// Unauthenticated `GET /health` probe (rejects redirects and non-2xx statuses).
    pub async fn health(&self) -> Result<RelayHealthResponse, RelayClientError> {
        let url = format!("{}/health", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| RelayClientError::Transport(e.to_string()))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(RelayClientError::SsrfBlocked(format!(
                "relay /health returned forbidden redirect HTTP {}",
                status.as_u16()
            )));
        }
        if !status.is_success() {
            return Err(read_http_error(resp, status).await);
        }
        let bytes = read_bounded_bytes(resp, MAX_CONTROL_RESPONSE_BYTES).await?;
        if bytes.is_empty() {
            return Ok(RelayHealthResponse {
                status: "ok".to_string(),
                service: String::new(),
                version: String::new(),
            });
        }
        let parsed: RelayHealthResponse = serde_json::from_slice(&bytes).map_err(|e| {
            tracing::warn!(
                error = %sanitize_log_snippet(e.to_string().as_bytes(), 200),
                "malformed JSON in relay /health response"
            );
            RelayClientError::Deserialization(
                "malformed JSON in relay /health response".to_string(),
            )
        })?;
        if !parsed.status.is_empty()
            && !parsed.status.eq_ignore_ascii_case("ok")
            && !parsed.status.eq_ignore_ascii_case("healthy")
        {
            tracing::warn!(
                status = %sanitize_log_snippet(parsed.status.as_bytes(), 120),
                "relay /health reported unhealthy status"
            );
            return Err(RelayClientError::Deserialization(
                "relay /health reported unhealthy status".to_string(),
            ));
        }
        Ok(parsed)
    }

    /// Enqueue a Wire v2 `session_setup` packet (`0x07 HandshakeInitPQ` or `0x08 HandshakeRespPQ`)
    /// via authenticated `POST /v2/send`.
    pub async fn send_session_setup(
        &self,
        identity: &RwLock<CustodyIdentity>,
        to_did: &str,
        receiver_index: Option<u32>,
        setup_mac: Option<&str>,
        packet: &[u8],
    ) -> Result<RelaySendReceipt, RelayClientError> {
        let from_did = identity.read().await.did().to_string();
        let mut obj = json!({
            "from": from_did,
            "to": to_did,
            "type": "session_setup",
            "payload": BASE64_STANDARD.encode(packet),
        });
        if let Some(idx) = receiver_index {
            obj["receiver_index"] = json!(idx);
        }
        if let Some(mac) = setup_mac {
            obj["setup_mac"] = json!(mac);
        }
        let body = serde_json::to_vec(&obj)
            .map_err(|e| RelayClientError::Deserialization(format!("serialize send body: {e}")))?;

        let resp = self.send_signed(identity, "POST", "/v2/send", body).await?;
        let receipt: RelaySendReceipt =
            read_json_or_error(resp, MAX_CONTROL_RESPONSE_BYTES).await?;
        if !receipt.ok {
            return Err(RelayClientError::Deserialization(
                "relay session_setup returned ok=false".to_string(),
            ));
        }
        Ok(receipt)
    }

    /// Enqueue a Wire v2 AEAD-encrypted application packet via authenticated `POST /v2/send`.
    ///
    /// Takes [`EncryptedPayload`] so plaintext cannot be transmitted at compile time.
    pub async fn send_encrypted_message(
        &self,
        identity: &RwLock<CustodyIdentity>,
        to_did: &str,
        encrypted: &EncryptedPayload,
    ) -> Result<RelaySendReceipt, RelayClientError> {
        let from_did = identity.read().await.did().to_string();
        let packet = encrypted.as_bytes();
        self.check_payload_size(packet.len())?;
        let body = send_body(&from_did, to_did, "message", packet)?;

        let resp = self.send_signed(identity, "POST", "/v2/send", body).await?;
        let receipt: RelaySendReceipt =
            read_json_or_error(resp, MAX_CONTROL_RESPONSE_BYTES).await?;
        if !receipt.ok {
            return Err(RelayClientError::Deserialization(
                "relay send returned ok=false".to_string(),
            ));
        }
        Ok(receipt)
    }

    /// Enqueue a `sealed-pq-v1` asynchronous post-quantum sealed envelope via authenticated
    /// `POST /v2/send` with `type: "sealed_pq_v1"`.
    ///
    /// Takes [`SealedEnvelopeV1`] (hybrid X25519+ML-KEM-768 AEAD ciphertext signed with
    /// ML-DSA-65) so plaintext can never leave the daemon over the relay.
    pub async fn send_sealed_envelope(
        &self,
        identity: &RwLock<CustodyIdentity>,
        to_did: &str,
        envelope: &SealedEnvelopeV1,
    ) -> Result<RelaySendReceipt, RelayClientError> {
        let cbor = envelope.to_cbor().map_err(|e| {
            RelayClientError::Deserialization(format!("encode sealed_pq_v1 envelope: {e}"))
        })?;
        let from_did = identity.read().await.did().to_string();
        self.check_payload_size(cbor.len())?;
        let body = send_body(&from_did, to_did, SEALED_PQ_V1_RELAY_TYPE, &cbor)?;

        let resp = self.send_signed(identity, "POST", "/v2/send", body).await?;
        let receipt: RelaySendReceipt =
            read_json_or_error(resp, MAX_CONTROL_RESPONSE_BYTES).await?;
        if !receipt.ok {
            return Err(RelayClientError::Deserialization(
                "relay sealed_pq_v1 send returned ok=false".to_string(),
            ));
        }
        Ok(receipt)
    }

    /// Poll unread envelopes via authenticated `GET /v2/messages?limit=N`.
    pub async fn poll_messages(
        &self,
        identity: &RwLock<CustodyIdentity>,
        limit: usize,
    ) -> Result<RelayMessagesPage, RelayClientError> {
        self.poll_messages_page(identity, limit, None, None).await
    }

    /// Poll unread envelopes with optional exclusive `after_id` cursor and optional
    /// `type` filter (`session_setup`, `message`) via authenticated `GET /v2/messages`.
    pub async fn poll_messages_page(
        &self,
        identity: &RwLock<CustodyIdentity>,
        limit: usize,
        after_id: Option<&str>,
        msg_type: Option<&str>,
    ) -> Result<RelayMessagesPage, RelayClientError> {
        let bounded = limit.clamp(1, MAX_RELAY_POLL_BATCH);
        let mut path_and_query = format!("/v2/messages?limit={bounded}");
        if let Some(cursor) = after_id {
            if !is_safe_message_id(cursor) {
                tracing::warn!(
                    cursor_snippet = %sanitize_log_snippet(cursor.as_bytes(), 120),
                    "refusing unsafe after_id cursor"
                );
                return Err(RelayClientError::InvalidUrl(
                    "refusing unsafe after_id cursor".to_string(),
                ));
            }
            path_and_query.push_str("&after_id=");
            path_and_query.push_str(cursor);
        }
        if let Some(mt) = msg_type {
            if mt.is_empty()
                || mt.len() > 64
                || !mt
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                tracing::warn!(
                    type_snippet = %sanitize_log_snippet(mt.as_bytes(), 120),
                    "refusing unsafe message type filter"
                );
                return Err(RelayClientError::InvalidUrl(
                    "refusing unsafe message type filter".to_string(),
                ));
            }
            path_and_query.push_str("&type=");
            path_and_query.push_str(mt);
        }
        let resp = self
            .send_signed(identity, "GET", &path_and_query, Vec::new())
            .await?;
        read_json_or_error(resp, MAX_MESSAGES_RESPONSE_BYTES).await
    }

    /// Acknowledge and delete message `message_id` via authenticated `POST /v2/messages/{id}/ack`.
    pub async fn ack(
        &self,
        identity: &RwLock<CustodyIdentity>,
        message_id: &str,
    ) -> Result<(), RelayClientError> {
        if !is_safe_message_id(message_id) {
            tracing::warn!(
                id_snippet = %sanitize_log_snippet(message_id.as_bytes(), 120),
                "refusing unsafe message id on ack"
            );
            return Err(RelayClientError::InvalidUrl(
                "refusing unsafe message id".to_string(),
            ));
        }
        let path = format!("/v2/messages/{message_id}/ack");
        let resp = self
            .send_signed(identity, "POST", &path, Vec::new())
            .await?;
        let receipt: RelayAckReceipt = read_json_or_error(resp, MAX_CONTROL_RESPONSE_BYTES).await?;
        if !receipt.ok {
            return Err(RelayClientError::Deserialization(
                "relay ack returned ok=false".to_string(),
            ));
        }
        Ok(())
    }

    /// Acknowledge up to [`MAX_RELAY_ACK_BATCH`] (100) message IDs in a single authenticated
    /// `POST /v2/messages/ack-batch` call. If the remote relay returns HTTP `404` or `405`
    /// (older relay without batch ACK), remembers `supports_batch_ack = false` and returns
    /// [`BatchAckResult::Unsupported`] so callers fall back to single-message ACKs.
    pub async fn ack_batch(
        &self,
        identity: &RwLock<CustodyIdentity>,
        ids: &[String],
    ) -> Result<BatchAckResult, RelayClientError> {
        if ids.is_empty() {
            return Ok(BatchAckResult::Acked(0));
        }
        if !self.supports_batch_ack() {
            return Ok(BatchAckResult::Unsupported);
        }
        if ids.len() > MAX_RELAY_ACK_BATCH {
            return Err(RelayClientError::InvalidUrl(format!(
                "ack_batch exceeds maximum batch size ({MAX_RELAY_ACK_BATCH})"
            )));
        }
        for id in ids {
            if !is_safe_message_id(id) {
                tracing::warn!(
                    id_snippet = %sanitize_log_snippet(id.as_bytes(), 120),
                    "refusing unsafe message id on ack_batch"
                );
                return Err(RelayClientError::InvalidUrl(
                    "refusing unsafe message id".to_string(),
                ));
            }
        }
        let body = serde_json::to_vec(&json!({ "ids": ids }))
            .map_err(|_| RelayClientError::Deserialization("serialize ack_batch body".into()))?;
        let resp = self
            .send_signed(identity, "POST", "/v2/messages/ack-batch", body)
            .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND
            || status == reqwest::StatusCode::METHOD_NOT_ALLOWED
        {
            self.supports_batch_ack.store(false, Ordering::Relaxed);
            return Ok(BatchAckResult::Unsupported);
        }
        let receipt: RelayAckBatchReceipt =
            read_json_or_error(resp, MAX_CONTROL_RESPONSE_BYTES).await?;
        if !receipt.ok {
            return Err(RelayClientError::Deserialization(
                "relay ack-batch returned ok=false".to_string(),
            ));
        }
        Ok(BatchAckResult::Acked(receipt.acked))
    }

    /// Set, clear, or read this agent's webhook through authenticated `/v2/webhooks` calls, and
    /// return the resulting registration.
    pub async fn webhook(
        &self,
        identity: &RwLock<CustodyIdentity>,
        request: &WebhookRequest,
    ) -> Result<RelayWebhookState, RelayClientError> {
        let (method, body) = match request {
            WebhookRequest::Set { url, secret } => {
                validate_webhook(url, secret.expose())?;
                let body = json!({ "url": url, "secret": secret.expose() });
                ("POST", body.to_string().into_bytes())
            }
            WebhookRequest::Clear => ("DELETE", Vec::new()),
            WebhookRequest::Status => ("GET", Vec::new()),
        };
        let resp = self
            .send_signed(identity, method, "/v2/webhooks", body)
            .await?;
        let status = resp.status().as_u16();
        if matches!(status, 404 | 405) {
            return Err(RelayClientError::WebhooksUnsupported { status });
        }
        if let WebhookRequest::Status = request {
            return read_json_or_error(resp, MAX_CONTROL_RESPONSE_BYTES).await;
        }
        let receipt: RelayAckReceipt = read_json_or_error(resp, MAX_CONTROL_RESPONSE_BYTES).await?;
        if !receipt.ok {
            return Err(RelayClientError::Deserialization(
                "relay webhook request returned ok=false".to_string(),
            ));
        }
        Ok(match request {
            WebhookRequest::Set { url, .. } => RelayWebhookState {
                registered: true,
                url: Some(url.clone()),
                ..Default::default()
            },
            _ => RelayWebhookState::default(),
        })
    }

    async fn send_signed(
        &self,
        identity: &RwLock<CustodyIdentity>,
        method: &str,
        path_and_query: &str,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, RelayClientError> {
        let request_url = format!("{}{}", self.base_url, path_and_query);
        let created = Utc::now().timestamp().max(0) as u64;
        let nonce = uuid::Uuid::new_v4().to_string();

        let (did, sig_headers) = {
            let id = identity.read().await;
            let sig = id
                .sign_relay_http_request(
                    method,
                    &request_url,
                    &body,
                    created,
                    HTTPSIG_MAX_REQUEST_TTL_SECS,
                    &nonce,
                )
                .map_err(|e| RelayClientError::Signing(e.to_string()))?;
            (id.did().to_string(), sig)
        };

        let req_method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| RelayClientError::InvalidUrl(format!("invalid HTTP method: {e}")))?;

        let mut builder = self
            .http
            .request(req_method, &request_url)
            .header(HEADER_LAYR0_DID, &did)
            .header("content-digest", &sig_headers.content_digest)
            .header("date", &sig_headers.date)
            .header("signature-input", &sig_headers.signature_input)
            .header("signature", &sig_headers.signature);

        if !body.is_empty() {
            builder = builder
                .header("content-type", "application/json")
                .body(body);
        }

        builder
            .send()
            .await
            .map_err(|e| RelayClientError::Transport(e.to_string()))
    }
}

async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, RelayClientError> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(RelayClientError::Deserialization(format!(
            "relay response exceeds {max_bytes}-byte limit"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| RelayClientError::Transport(e.to_string()))?
    {
        if chunk.len() > max_bytes.saturating_sub(out.len()) {
            return Err(RelayClientError::Deserialization(format!(
                "relay response exceeds {max_bytes}-byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn sanitize_log_snippet(bytes: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(max_chars.min(text.len()));
    for ch in text.chars() {
        if out.len() >= max_chars {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

async fn read_http_error(resp: reqwest::Response, status: reqwest::StatusCode) -> RelayClientError {
    let bytes = read_bounded_bytes(resp, MAX_ERROR_RESPONSE_BYTES)
        .await
        .unwrap_or_default();
    let snippet = sanitize_log_snippet(&bytes, 200);
    // Log a short control-escaped snippet server-side ONLY; NEVER reflect untrusted
    // relay error body text into daemon/MCP error strings (prompt-injection guard).
    tracing::warn!(
        status = status.as_u16(),
        body_snippet = %snippet,
        "relay returned non-success HTTP status"
    );
    RelayClientError::HttpStatus {
        status: status.as_u16(),
    }
}

async fn read_json_or_error<T: DeserializeOwned>(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<T, RelayClientError> {
    let status = resp.status();
    if status.is_redirection() {
        return Err(RelayClientError::SsrfBlocked(format!(
            "relay returned forbidden redirect HTTP {}",
            status.as_u16()
        )));
    }
    if !status.is_success() {
        return Err(read_http_error(resp, status).await);
    }
    let bytes = read_bounded_bytes(resp, max_bytes).await?;
    serde_json::from_slice(&bytes).map_err(|e| {
        tracing::warn!(
            error = %sanitize_log_snippet(e.to_string().as_bytes(), 200),
            "malformed JSON in relay response"
        );
        RelayClientError::Deserialization("malformed JSON in relay response".to_string())
    })
}

#[cfg(test)]
pub(super) mod egress_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_relay_origins_identically_to_layr0_relay() {
        assert_eq!(
            normalize_relay_origin("HTTPS://RELAY.LAYR0.DEV:443/").unwrap(),
            "https://relay.layr0.dev"
        );
        assert_eq!(
            normalize_relay_origin("http://127.0.0.1:80/").unwrap(),
            "http://127.0.0.1"
        );
        assert_eq!(
            normalize_relay_origin("http://127.0.0.1:8787/").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert_eq!(
            normalize_relay_origin("http://[::1]:8787").unwrap(),
            "http://[::1]:8787"
        );

        // Reject path, query, fragment, userinfo, non-http(s) scheme
        assert!(normalize_relay_origin("https://relay.layr0.dev/prefix").is_err());
        assert!(normalize_relay_origin("https://relay.layr0.dev/?x=1").is_err());
        assert!(normalize_relay_origin("https://relay.layr0.dev/#frag").is_err());
        assert!(normalize_relay_origin("https://user:pass@relay.layr0.dev").is_err());
        assert!(normalize_relay_origin("ftp://relay.layr0.dev").is_err());
    }

    fn client_for(base_url: &str) -> DaemonRelayClient {
        layr0_sdk::install_pq_tls_provider();
        DaemonRelayClient {
            base_url: normalize_relay_origin(base_url).unwrap(),
            http: reqwest::Client::new(),
            supports_batch_ack: Arc::new(AtomicBool::new(true)),
        }
    }

    #[test]
    fn full_fragment_for_the_managed_relay_fits_64_kib_on_the_wire() {
        let managed = client_for("https://RELAY.layr0.dev:443/");
        let budget = managed.fragment_budget();
        let did = "d".repeat(1024);
        let body = send_body(&did, &did, "message", &vec![0xa5; budget]).unwrap();
        assert!(body.len() <= 65_536, "body is {} bytes", body.len());
        managed.check_payload_size(budget).unwrap();

        // The default cap of a self-hosted relay is 393,216 bytes of base64.
        let self_hosted = client_for("https://relay.example.com");
        assert!(self_hosted.fragment_budget().div_ceil(3) * 4 <= 393_216);
        assert!(self_hosted.fragment_budget() > budget);
    }

    #[test]
    fn managed_relay_refuses_an_oversized_envelope_before_sending() {
        let managed = client_for(DEFAULT_MANAGED_RELAY_URL);
        managed.check_payload_size(65_536).unwrap();
        let err = managed.check_payload_size(65_537).unwrap_err();
        assert_eq!(err.daemon_error_code(), "payload_too_large");
        assert!(err.to_string().contains("65537"), "{err}");

        client_for("https://relay.example.com")
            .check_payload_size(300 * 1024)
            .unwrap();
    }

    /// README.md and SKILL.md say that a 56 KiB sealed message fits whatever the DIDs are.
    #[test]
    fn sealed_message_of_56_kib_fits_the_managed_relay() {
        let did = "d".repeat(1024);
        let envelope = SealedEnvelopeV1 {
            version: 1,
            sender_did: did.clone(),
            recipient_did: did,
            msg_id: [0xff; 16],
            iat: u64::MAX - 1,
            exp: u64::MAX,
            ephemeral_x25519_pk: [0xff; 32],
            mlkem_ct: vec![0xff; 1088],
            ciphertext: vec![0xff; 56 * 1024 + 16],
            signature: vec![0xff; 3309],
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&envelope, &mut cbor).unwrap();
        client_for(DEFAULT_MANAGED_RELAY_URL)
            .check_payload_size(cbor.len())
            .unwrap();
    }

    #[test]
    fn webhooks_need_a_public_https_url_and_a_long_secret() {
        let secret = "s".repeat(MIN_WEBHOOK_SECRET_BYTES);
        for url in [
            "https://wake.example.com/wake/alice",
            "https://wake.example.com:8443/",
            "https://1.1.1.1/wake",
        ] {
            validate_webhook(url, &secret).unwrap();
        }
        for url in [
            "http://wake.example.com/wake",
            "ftp://wake.example.com",
            "wake.example.com",
            "https://user:pass@wake.example.com",
            "https://localhost/wake",
            "https://wake.internal/",
            "https://127.0.0.1/wake",
            "https://0x7f.1/wake",
            "https://10.0.0.1/wake",
            "https://[2606:4700::1111]/wake",
        ] {
            assert!(validate_webhook(url, &secret).is_err(), "{url}");
        }
        let long_url = format!("https://wake.example.com/{}", "a".repeat(2048));
        assert!(validate_webhook(&long_url, &secret).is_err());
        let ok_url = "https://wake.example.com/";
        for secret in [&secret[1..], &"s".repeat(513), &format!("{secret}\nx")] {
            assert!(validate_webhook(ok_url, secret).is_err());
        }
    }

    #[test]
    fn webhook_secret_and_url_path_stay_out_of_logs() {
        let secret = SecretString::new("hunter2-hunter2".to_string());
        assert!(!format!("{secret:?}").contains("hunter2"));
        let url = "https://wake.example.com/wake/token123".to_string();
        let detail = WebhookRequest::Set { url, secret }.audit_detail();
        assert_eq!(detail, "webhook=https://wake.example.com");
    }

    #[tokio::test]
    async fn ssrf_blocks_loopback_private_linklocal_and_local_hosts_by_default() {
        let strict = EgressPolicy::default();
        for blocked in [
            "http://127.0.0.1:8787",
            "http://[::1]:8787",
            "https://127.0.0.1:8443",
            "https://[::1]:8443",
            "https://169.254.169.254",
            "https://10.0.0.1",
            "https://192.168.1.1",
            "https://192.88.99.1",
            "https://[fe80::1]",
            "https://[fc00::1]",
            "https://[2001::1]",
            "https://[::ffff:0:10.0.0.1]",
            "https://[3fff::1]",
            "https://[5f00::1]",
            "https://[2001:2::1]",
            "https://[2001:10::1]",
            "https://[2001:20::1]",
            "https://[2001:db8::1]",
            "https://[2002:c000:0204::1]",
            "https://[64:ff9b::10.0.0.1]",
            "https://[64:ff9b:1::10.0.0.1]",
            "https://localhost:8443",
            "https://foo.localhost",
            "https://metadata.google.internal",
            "https://intranet",
        ] {
            let err = validate_and_resolve_relay_target(blocked, false, &strict)
                .await
                .err()
                .expect("expected SSRF rejection");
            assert!(
                matches!(err, RelayClientError::SsrfBlocked(_)),
                "expected SsrfBlocked for '{blocked}', got: {err:?}"
            );
        }

        // With allow_insecure_local_relay=true, ONLY explicit loopback IPs are allowed over http://
        assert!(
            validate_and_resolve_relay_target("http://127.0.0.1:8787", true, &strict)
                .await
                .is_ok()
        );
        assert!(
            validate_and_resolve_relay_target("http://[::1]:8787", true, &strict)
                .await
                .is_ok()
        );
        // Private / cloud metadata / non-loopback HTTP still blocked even with opt-in!
        for still_blocked in [
            "http://169.254.169.254",
            "http://10.0.0.1:8787",
            "http://localhost:8787",
            "http://relay.layr0.dev",
            "https://169.254.169.254",
            "https://10.0.0.1",
        ] {
            let err = validate_and_resolve_relay_target(still_blocked, true, &strict)
                .await
                .err()
                .expect("expected SSRF rejection even with allow_insecure_local_relay");
            assert!(
                matches!(err, RelayClientError::SsrfBlocked(_)),
                "expected SsrfBlocked for '{still_blocked}', got: {err:?}"
            );
        }
    }
}
