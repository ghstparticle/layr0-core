//! Public reusable HTTP client for the Layr0 Wire v2 `did:webvh` + RFC 9421 ML-DSA-65 relay protocol.
//!
//! Speaks:
//! - `GET /health`
//! - `POST /v2/send`
//! - `GET /v2/messages`
//! - `POST /v2/messages/{id}/ack`
//!
//! Every authenticated call signs RFC 9421 `sig2` (`alg="ml-dsa-65"`) over
//! `("@method" "@target-uri" "content-digest" "date" "layr0-did")` with a fresh nonce
//! and enforces canonical origin normalization, bounded response reads, `.no_proxy()`,
//! and no redirects.

use std::sync::Arc;
use std::time::Duration;

use base64::prelude::*;
use layr0_sdk::httpsig::{sign_http_request_with_extra_headers, HEADER_LAYR0_DID};
use layr0_sdk::MlDsa65Signer;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;

use crate::config::{validate_did_length_and_syntax, Clock, SystemClock};
use crate::store::StoredMessage;

/// Maximum JSON response bytes accepted for control endpoints (`/health`, `/v2/send`, `/ack`).
const MAX_CONTROL_RESPONSE_BYTES: usize = 64 * 1024;

/// Maximum JSON response bytes accepted for `GET /v2/messages` (supports up to 100 x 384 KiB).
const MAX_MESSAGES_RESPONSE_BYTES: usize = 48 * 1024 * 1024;

/// Maximum HTTP error body bytes read before truncating.
const MAX_ERROR_RESPONSE_BYTES: usize = 16 * 1024;

/// Default per-request HTTP timeout.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default RFC 9421 signature TTL in seconds.
const DEFAULT_SIG_TTL_SECS: u64 = 300;

/// Errors returned by [`RelayHttpClient`].
#[derive(Debug, thiserror::Error)]
pub enum RelayClientError {
    #[error("invalid relay client configuration: {0}")]
    Config(String),

    #[error("RFC 9421 request signing failed: {0}")]
    Signing(String),

    #[error("relay HTTP transport error: {0}")]
    Transport(String),

    #[error("relay returned HTTP {status} ({error}): {message}")]
    HttpStatus {
        status: u16,
        error: String,
        message: String,
    },

    #[error("invalid relay response: {0}")]
    Deserialization(String),
}

/// Response from `GET /health`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct HealthStatus {
    pub status: String,
    pub service: String,
    pub version: String,
}

/// Receipt returned by `POST /v2/send`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct SendReceipt {
    pub ok: bool,
    pub id: i64,
    pub message_id: String,
    pub created_at: u64,
    pub expires_at: u64,
}

/// Page returned by `GET /v2/messages`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct MessagesPage {
    pub messages: Vec<StoredMessage>,
    pub count: usize,
    pub has_more: bool,
}

#[derive(Deserialize)]
struct AckReceipt {
    ok: bool,
    #[allow(dead_code)]
    id: i64,
}

#[derive(Deserialize)]
struct RelayErrorPayload {
    #[serde(default)]
    error: String,
    #[serde(default)]
    message: String,
}

/// Normalize and validate a relay origin URL:
/// - Lowercases scheme and host
/// - Strips default ports (`:443` for `https`, `:80` for `http`)
/// - Rejects non-empty path (other than `/` or empty), query, fragment, and embedded credentials
pub fn normalize_client_origin(
    raw: &str,
    allow_insecure_http: bool,
) -> Result<(String, bool), RelayClientError> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| RelayClientError::Config(format!("invalid relay URL: {e}")))?;

    let is_https = match parsed.scheme() {
        "https" => true,
        "http" if allow_insecure_http => false,
        other => {
            return Err(RelayClientError::Config(format!(
                "refusing non-https relay URL scheme '{other}' without allow_insecure_http(true)"
            )));
        }
    };

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RelayClientError::Config(
            "relay URL must not contain embedded credentials".to_string(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(RelayClientError::Config(
            "relay URL must not contain query or fragment".to_string(),
        ));
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return Err(RelayClientError::Config(
            "relay URL must be a bare origin without a path prefix".to_string(),
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| RelayClientError::Config("relay URL missing host".to_string()))?
        .to_ascii_lowercase();

    // `reqwest::Url::port()` automatically returns `None` for default ports (80/443).
    let normalized = match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    };
    Ok((normalized, is_https))
}

/// Builder for [`RelayHttpClient`].
pub struct RelayHttpClientBuilder {
    base_url: String,
    did: String,
    signer: Arc<dyn MlDsa65Signer>,
    sign_origin: Option<String>,
    allow_insecure_http: bool,
    clock: Arc<dyn Clock>,
    sig_ttl_secs: u64,
}

impl RelayHttpClientBuilder {
    /// Start configuring a [`RelayHttpClient`] for `base_url` and `did`.
    pub fn new(
        base_url: impl Into<String>,
        did: impl Into<String>,
        signer: Arc<dyn MlDsa65Signer>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            did: did.into(),
            signer,
            sign_origin: None,
            allow_insecure_http: false,
            clock: Arc::new(SystemClock),
            sig_ttl_secs: DEFAULT_SIG_TTL_SECS,
        }
    }

    /// Opt in to plaintext `http://` transport (for local development and tests ONLY).
    pub fn allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Override the origin used in `@target-uri` when signing requests (useful when routing
    /// through a reverse proxy or testing `--public-url`).
    pub fn sign_origin(mut self, origin: impl Into<String>) -> Self {
        self.sign_origin = Some(origin.into());
        self
    }

    /// Inject a custom [`Clock`] for deterministic timestamp generation in tests.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Set the RFC 9421 signature TTL in seconds (`1..=300`).
    pub fn sig_ttl_secs(mut self, ttl: u64) -> Self {
        self.sig_ttl_secs = ttl;
        self
    }

    /// Validate settings and build the [`RelayHttpClient`].
    pub fn build(self) -> Result<RelayHttpClient, RelayClientError> {
        validate_did_length_and_syntax(&self.did)
            .map_err(|e| RelayClientError::Config(format!("invalid caller did:webvh: {e}")))?;

        let (base_url, is_https) =
            normalize_client_origin(&self.base_url, self.allow_insecure_http)?;

        let sign_origin = match self.sign_origin {
            Some(raw) => Some(normalize_client_origin(&raw, self.allow_insecure_http)?.0),
            None => None,
        };

        if self.sig_ttl_secs == 0 || self.sig_ttl_secs > DEFAULT_SIG_TTL_SECS {
            return Err(RelayClientError::Config(format!(
                "sig_ttl_secs must be in 1..={DEFAULT_SIG_TTL_SECS}"
            )));
        }

        layr0_sdk::install_pq_tls_provider();
        let mut client_builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CLIENT_TIMEOUT)
            .timeout(CLIENT_TIMEOUT);
        if is_https {
            client_builder = client_builder.min_tls_version(reqwest::tls::Version::TLS_1_3);
        }
        let http = client_builder
            .build()
            .map_err(|e| RelayClientError::Config(format!("build HTTP client: {e}")))?;

        Ok(RelayHttpClient {
            base_url,
            sign_origin,
            did: self.did,
            signer: self.signer,
            http,
            clock: self.clock,
            sig_ttl_secs: self.sig_ttl_secs,
        })
    }
}

/// Reusable async HTTP client for the `layr0-relay` Wire v2 protocol.
#[derive(Clone)]
pub struct RelayHttpClient {
    base_url: String,
    sign_origin: Option<String>,
    did: String,
    signer: Arc<dyn MlDsa65Signer>,
    http: reqwest::Client,
    clock: Arc<dyn Clock>,
    sig_ttl_secs: u64,
}

impl std::fmt::Debug for RelayHttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayHttpClient")
            .field("base_url", &self.base_url)
            .field("did", &self.did)
            .finish_non_exhaustive()
    }
}

impl RelayHttpClient {
    /// Construct a new HTTPS-only [`RelayHttpClient`] with default settings.
    pub fn new(
        base_url: impl Into<String>,
        did: impl Into<String>,
        signer: Arc<dyn MlDsa65Signer>,
    ) -> Result<Self, RelayClientError> {
        RelayHttpClientBuilder::new(base_url, did, signer).build()
    }

    /// Create a [`RelayHttpClientBuilder`] for advanced options (custom clock, loopback dev HTTP, etc.).
    pub fn builder(
        base_url: impl Into<String>,
        did: impl Into<String>,
        signer: Arc<dyn MlDsa65Signer>,
    ) -> RelayHttpClientBuilder {
        RelayHttpClientBuilder::new(base_url, did, signer)
    }

    /// Canonical normalized base URL of this client.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Caller's `did:webvh` identifier.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// Probe `GET /health` (unauthenticated).
    pub async fn health(&self) -> Result<HealthStatus, RelayClientError> {
        let url = format!("{}/health", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| RelayClientError::Transport(e.to_string()))?;
        read_json_or_error(resp, MAX_CONTROL_RESPONSE_BYTES).await
    }

    /// Enqueue an opaque UTF-8 payload (e.g. base64 ciphertext) to `to_did` via `POST /v2/send`.
    pub async fn send(
        &self,
        to_did: &str,
        payload: &str,
        msg_type: &str,
    ) -> Result<SendReceipt, RelayClientError> {
        let body = serde_json::to_vec(&json!({
            "from": self.did,
            "to": to_did,
            "payload": payload,
            "type": msg_type,
        }))
        .map_err(|e| RelayClientError::Config(format!("serialize send body: {e}")))?;

        let resp = self.send_signed("POST", "/v2/send", body).await?;
        let receipt: SendReceipt = read_json_or_error(resp, MAX_CONTROL_RESPONSE_BYTES).await?;
        if !receipt.ok {
            return Err(RelayClientError::Deserialization(
                "relay send returned ok=false".to_string(),
            ));
        }
        Ok(receipt)
    }

    /// Base64-encode raw opaque ciphertext bytes and enqueue via `POST /v2/send`.
    pub async fn send_bytes(
        &self,
        to_did: &str,
        raw_ciphertext: &[u8],
        msg_type: &str,
    ) -> Result<SendReceipt, RelayClientError> {
        let encoded = BASE64_STANDARD.encode(raw_ciphertext);
        self.send(to_did, &encoded, msg_type).await
    }

    /// Enqueue a Wire v2 `session_setup` handshake packet (`0x07`/`0x08`) via `POST /v2/send`.
    pub async fn send_session_setup(
        &self,
        to_did: &str,
        receiver_index: Option<u32>,
        setup_mac: Option<&str>,
        setup_payload: &[u8],
    ) -> Result<SendReceipt, RelayClientError> {
        let mut obj = json!({
            "from": self.did,
            "to": to_did,
            "type": "session_setup",
            "payload": BASE64_STANDARD.encode(setup_payload),
        });
        if let Some(idx) = receiver_index {
            obj["receiver_index"] = json!(idx);
        }
        if let Some(mac) = setup_mac {
            obj["setup_mac"] = json!(mac);
        }
        let body = serde_json::to_vec(&obj)
            .map_err(|e| RelayClientError::Config(format!("serialize session_setup body: {e}")))?;

        let resp = self.send_signed("POST", "/v2/send", body).await?;
        let receipt: SendReceipt = read_json_or_error(resp, MAX_CONTROL_RESPONSE_BYTES).await?;
        if !receipt.ok {
            return Err(RelayClientError::Deserialization(
                "relay session_setup returned ok=false".to_string(),
            ));
        }
        Ok(receipt)
    }

    /// Poll unread messages addressed to this client's DID via `GET /v2/messages`.
    pub async fn poll_messages(
        &self,
        limit: Option<usize>,
    ) -> Result<MessagesPage, RelayClientError> {
        let path_and_query = match limit {
            Some(n) => format!("/v2/messages?limit={n}"),
            None => "/v2/messages".to_string(),
        };
        let resp = self.send_signed("GET", &path_and_query, Vec::new()).await?;
        read_json_or_error(resp, MAX_MESSAGES_RESPONSE_BYTES).await
    }

    /// Acknowledge and delete message `message_id` from this client's inbox via
    /// `POST /v2/messages/{id}/ack`.
    pub async fn ack(&self, message_id: i64) -> Result<(), RelayClientError> {
        let path = format!("/v2/messages/{message_id}/ack");
        let resp = self.send_signed("POST", &path, Vec::new()).await?;
        let receipt: AckReceipt = read_json_or_error(resp, MAX_CONTROL_RESPONSE_BYTES).await?;
        if !receipt.ok {
            return Err(RelayClientError::Deserialization(
                "relay ack returned ok=false".to_string(),
            ));
        }
        Ok(())
    }

    async fn send_signed(
        &self,
        method: &str,
        path_and_query: &str,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, RelayClientError> {
        let request_url = format!("{}{}", self.base_url, path_and_query);
        let sign_target_uri = match &self.sign_origin {
            Some(origin) => format!("{origin}{path_and_query}"),
            None => request_url.clone(),
        };

        let created = self.clock.now_unix_secs();
        let nonce = uuid::Uuid::new_v4().to_string();
        let sig_headers = sign_http_request_with_extra_headers(
            method,
            &sign_target_uri,
            &body,
            created,
            self.sig_ttl_secs,
            &nonce,
            None,
            Some(self.signer.as_ref()),
            None,
            &[(HEADER_LAYR0_DID, self.did.as_str())],
        )
        .map_err(|e| RelayClientError::Signing(e.to_string()))?;

        let req_method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| RelayClientError::Config(format!("invalid HTTP method: {e}")))?;

        let mut builder = self
            .http
            .request(req_method, &request_url)
            .header(HEADER_LAYR0_DID, &self.did)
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

async fn read_json_or_error<T: DeserializeOwned>(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<T, RelayClientError> {
    let status = resp.status();
    if !status.is_success() {
        let bytes = read_bounded_bytes(resp, MAX_ERROR_RESPONSE_BYTES)
            .await
            .unwrap_or_default();
        if let Ok(parsed) = serde_json::from_slice::<RelayErrorPayload>(&bytes) {
            return Err(RelayClientError::HttpStatus {
                status: status.as_u16(),
                error: if parsed.error.is_empty() {
                    "http_error".to_string()
                } else {
                    parsed.error
                },
                message: parsed.message,
            });
        }
        return Err(RelayClientError::HttpStatus {
            status: status.as_u16(),
            error: "http_error".to_string(),
            message: String::from_utf8_lossy(&bytes).into_owned(),
        });
    }

    let bytes = read_bounded_bytes(resp, max_bytes).await?;
    serde_json::from_slice(&bytes)
        .map_err(|e| RelayClientError::Deserialization(format!("invalid JSON response: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;
    use axum::{Json, Router};
    use layr0_core::identity::MlDsa65KeyPair;
    use layr0_sdk::webvh::sha256_multihash_b58;

    #[test]
    fn normalizes_origin_url_and_rejects_paths_queries_and_fragments() {
        let (u, https) = normalize_client_origin("HTTPS://RELAY.Example.COM:443/", false).unwrap();
        assert_eq!(u, "https://relay.example.com");
        assert!(https);

        let (u, https) = normalize_client_origin("HTTP://LOCALHOST:80", true).unwrap();
        assert_eq!(u, "http://localhost");
        assert!(!https);

        let (u, https) = normalize_client_origin("http://LOCALHOST:8787/", true).unwrap();
        assert_eq!(u, "http://localhost:8787");
        assert!(!https);

        // Plaintext HTTP rejected without explicit opt-in
        assert!(normalize_client_origin("http://localhost:8787", false).is_err());
        // Non-empty path, query, fragment, and credentials rejected
        assert!(normalize_client_origin("https://relay.example.com/prefix", false).is_err());
        assert!(normalize_client_origin("https://relay.example.com/?a=1", false).is_err());
        assert!(normalize_client_origin("https://relay.example.com/#frag", false).is_err());
        assert!(normalize_client_origin("https://user:pass@relay.example.com", false).is_err());
    }

    #[tokio::test]
    async fn send_rejects_ok_false_response_from_mock_server() {
        let app = Router::new().route(
            "/v2/send",
            post(|| async {
                Json(json!({
                    "ok": false,
                    "id": 0,
                    "message_id": "0",
                    "created_at": 1,
                    "expires_at": 2
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let scid = sha256_multihash_b58(b"client-ok-false-test");
        let did = format!("did:webvh:{scid}:example.com:agents:alice");
        let signer = Arc::new(MlDsa65KeyPair::generate().unwrap());
        let client =
            RelayHttpClient::builder(format!("HTTP://LOCALHOST:{}/", addr.port()), &did, signer)
                .allow_insecure_http(true)
                .build()
                .unwrap();
        assert_eq!(
            client.base_url(),
            format!("http://localhost:{}", addr.port())
        );

        let err = client.send(&did, "payload", "message").await.unwrap_err();
        assert!(
            matches!(err, RelayClientError::Deserialization(ref m) if m.contains("ok=false")),
            "expected Deserialization(ok=false), got: {err:?}"
        );
    }
}
