//! SSRF-hardened `/v2/blobs/*` HTTP relay client and E2E-encrypted blob upload/fetch
//! orchestration for `layr0-blob-v1`.
//!
//! Security boundaries enforced here:
//! - Every `/v2/blobs/*` request is authenticated with pure ML-DSA-65 RFC 9421 `sig2` covering
//!   `@method`, `@target-uri`, `content-digest`, `date`, and `layr0-did`.
//! - `relay_url` from a received `layr0-blob-v1` pointer is untrusted peer data and is strictly
//!   validated against HTTPS, TLS 1.3, `.no_proxy()`, `redirect::Policy::none()`, and DNS-pinned
//!   SSRF policy reusing [`crate::webvh::fetch::is_globally_routable_ip`],
//!   [`crate::webvh::fetch::is_forbidden_hostname`], and [`crate::egress::EgressPolicy`].
//!   Plaintext `http://` loopback targets are refused unless `allow_insecure_local_relay = true`.
//! - Downloads enforce the receiver's `max_bytes` cap BEFORE opening a network request and
//!   hard-cap streamed response bytes to `pointer.ciphertext_bytes`.
//! - Decrypted bytes are streamed to an exclusive `0600` temporary file inside the receiver's
//!   chosen output directory, verified against `ciphertext_sha256`, per-chunk AEAD + AAD, and
//!   `plaintext_sha256` BEFORE atomic non-clobbering publication (`hard_link` + unlink). Any
//!   verification failure deletes the temporary file immediately.
//! - `DELETE /v2/blobs/<blob_id>` runs ONLY AFTER local disk sync completes.

use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{BufReader, BufWriter, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

pub use layr0_core::crypto::blob::{
    bucketed_ciphertext_bytes, build_chunk_aad, build_chunk_nonce, decrypt_blob_bytes,
    decrypt_blob_stream, encrypt_blob_bytes, encrypt_blob_stream, hash_reader,
    parse_blob_pointer_json, sanitize_outgoing_filename, validate_blob_id, validate_media_type,
    validate_safe_filename, BlobError, BlobPointerV1, EncryptedBlobMeta, ValidatedBlobPointer,
    BLOB_AEAD_CHACHA20_POLY1305, BLOB_CHUNK_LEN_PREFIX, BLOB_CHUNK_OVERHEAD, BLOB_KEY_LEN,
    BLOB_NONCE_PREFIX_LEN, BLOB_POINTER_TYPE_V1, BLOB_SIZE_BUCKETS, BLOB_TAG_LEN,
    DEFAULT_BLOB_CHUNK_BYTES, MAX_BLOB_CHUNK_BYTES, MAX_BLOB_CIPHERTEXT_BYTES,
    MIN_BLOB_CHUNK_BYTES,
};

use crate::egress::{EgressPolicy, PinnedProxy, ProxyResolveError};
use crate::httpsig::{
    sign_http_request_with_content_digest, HEADER_LAYR0_DID, HTTPSIG_MAX_REQUEST_TTL_SECS,
};
use crate::signer::MlDsa65Signer;
use crate::transport::install_pq_tls_provider;
use crate::webvh::fetch::{is_forbidden_hostname, is_globally_routable_ip};

/// Default blob TTL on `POST /v2/blobs/init` (24 hours).
pub const DEFAULT_BLOB_TTL_SECS: u64 = 86_400;

/// Minimum allowed blob TTL (60 seconds).
pub const MIN_BLOB_TTL_SECS: u64 = 60;

/// Maximum allowed blob TTL (72 hours, matching the relay `/v2/blobs/init` cap).
pub const MAX_BLOB_TTL_SECS: u64 = 3 * 86_400;

/// Maximum error response body read to extract a safe short error code.
const MAX_BLOB_ERROR_RESPONSE_BYTES: usize = 4 * 1024;

/// Maximum JSON response body read for blob control endpoints (`init`, `upload`, `delete`).
const MAX_BLOB_CONTROL_RESPONSE_BYTES: usize = 64 * 1024;

/// DNS lookup timeout for blob relay targets.
const BLOB_DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// HTTP connect timeout for blob relay transfers.
const BLOB_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Total HTTP timeout for large blob uploads/downloads (5 minutes).
const BLOB_TRANSFER_TIMEOUT: Duration = Duration::from_secs(300);

/// Errors returned by the `/v2/blobs/*` HTTP client and upload/fetch workflows.
#[derive(Debug, Error)]
pub enum BlobClientError {
    #[error("invalid blob relay URL: {0}")]
    InvalidUrl(String),

    #[error("blob relay URL blocked by SSRF policy: {0}")]
    SsrfBlocked(String),

    #[error("blob crypto or pointer error: {0}")]
    Blob(#[from] BlobError),

    #[error("RFC 9421 signing failed: {0}")]
    Signing(String),

    #[error("blob HTTP transport error: {0}")]
    Transport(String),

    #[error("blob relay returned HTTP {status}{}", reason.as_deref().map(|r| format!(" ({r})")).unwrap_or_default())]
    HttpStatus { status: u16, reason: Option<String> },

    #[error("invalid blob relay response: {0}")]
    Deserialization(String),

    #[error("output file error: {0}")]
    OutputPath(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<ProxyResolveError> for BlobClientError {
    fn from(e: ProxyResolveError) -> Self {
        match e {
            ProxyResolveError::Blocked(m) => Self::SsrfBlocked(m),
            ProxyResolveError::Unavailable(m) => Self::Transport(m),
        }
    }
}

/// Construct the canonical JSON request body for `POST /v2/blobs/init`.
pub fn build_blob_init_body(
    recipient_did: &str,
    ciphertext_bytes: u64,
    ciphertext_sha256: &str,
    ttl_secs: u64,
) -> Result<Vec<u8>, BlobClientError> {
    serde_json::to_vec(&json!({
        "recipient_did": recipient_did,
        "ciphertext_bytes": ciphertext_bytes,
        "ciphertext_sha256": ciphertext_sha256,
        "ttl_secs": ttl_secs,
    }))
    .map_err(|e| BlobClientError::Deserialization(format!("serialize blob init body: {e}")))
}

/// Typed `/v2/blobs/*` HTTP operation signed via [`BlobRequestSigner`].
#[derive(Clone, Debug)]
pub enum BlobHttpOp<'a> {
    Init {
        recipient_did: &'a str,
        ciphertext_bytes: u64,
        ciphertext_sha256: &'a str,
        ttl_secs: u64,
    },
    Upload {
        blob_id: &'a str,
        ciphertext_sha256: [u8; 32],
    },
    Download {
        blob_id: &'a str,
    },
    Delete {
        blob_id: &'a str,
    },
}

impl<'a> BlobHttpOp<'a> {
    /// HTTP method for this blob operation.
    pub const fn method(&self) -> &'static str {
        match self {
            Self::Init { .. } => "POST",
            Self::Upload { .. } => "PUT",
            Self::Download { .. } => "GET",
            Self::Delete { .. } => "DELETE",
        }
    }

    /// Relative path under the relay origin for this blob operation.
    pub fn path(&self) -> Result<String, BlobClientError> {
        match self {
            Self::Init { .. } => Ok("/v2/blobs/init".to_string()),
            Self::Upload { blob_id, .. }
            | Self::Download { blob_id }
            | Self::Delete { blob_id } => {
                validate_blob_id(blob_id)?;
                Ok(format!("/v2/blobs/{blob_id}"))
            }
        }
    }
}

/// RFC 9421 `sig2` HTTP headers returned by a [`BlobRequestSigner`].
#[derive(Clone, Debug)]
pub struct SignedBlobHttpHeaders {
    pub did: String,
    pub content_digest: String,
    pub date: String,
    pub signature_input: String,
    pub signature: String,
    /// For `Init`, the exact canonical JSON body covered by `content_digest`.
    pub canonical_body: Option<Vec<u8>>,
}

/// Async signing abstraction for `/v2/blobs/*` requests.
///
/// Implemented both by [`StandaloneBlobSigner`] (in-process [`MlDsa65Signer`]) and by the
/// `layr0` CLI's daemon IPC signer (where private keys never leave `layr0 agent`).
pub trait BlobRequestSigner: Send + Sync {
    fn sign_blob_request<'a>(
        &'a self,
        relay_origin: &'a str,
        op: BlobHttpOp<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<SignedBlobHttpHeaders, BlobClientError>> + Send + 'a>>;
}

/// In-process standalone signer for SDK / non-daemon callers.
pub struct StandaloneBlobSigner<'a> {
    did: String,
    signer: &'a dyn MlDsa65Signer,
}

impl<'a> StandaloneBlobSigner<'a> {
    pub fn new(did: impl Into<String>, signer: &'a dyn MlDsa65Signer) -> Self {
        Self {
            did: did.into(),
            signer,
        }
    }
}

impl BlobRequestSigner for StandaloneBlobSigner<'_> {
    fn sign_blob_request<'a>(
        &'a self,
        relay_origin: &'a str,
        op: BlobHttpOp<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<SignedBlobHttpHeaders, BlobClientError>> + Send + 'a>>
    {
        Box::pin(async move {
            let path = op.path()?;
            let target_uri = format!("{relay_origin}{path}");
            let created = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let nonce = uuid::Uuid::new_v4().to_string();
            let (canonical_body, body_sha256): (Option<Vec<u8>>, [u8; 32]) = match op {
                BlobHttpOp::Init {
                    recipient_did,
                    ciphertext_bytes,
                    ciphertext_sha256,
                    ttl_secs,
                } => {
                    let body = build_blob_init_body(
                        recipient_did,
                        ciphertext_bytes,
                        ciphertext_sha256,
                        ttl_secs,
                    )?;
                    let digest: [u8; 32] = Sha256::digest(&body).into();
                    (Some(body), digest)
                }
                BlobHttpOp::Upload {
                    ciphertext_sha256, ..
                } => (None, ciphertext_sha256),
                BlobHttpOp::Download { .. } | BlobHttpOp::Delete { .. } => {
                    (None, Sha256::digest(b"").into())
                }
            };
            let headers = sign_http_request_with_content_digest(
                op.method(),
                &target_uri,
                &body_sha256,
                created,
                HTTPSIG_MAX_REQUEST_TTL_SECS,
                &nonce,
                None,
                Some(self.signer),
                None,
                &[(HEADER_LAYR0_DID, self.did.as_str())],
            )
            .map_err(|e| BlobClientError::Signing(e.to_string()))?;
            Ok(SignedBlobHttpHeaders {
                did: self.did.clone(),
                content_digest: headers.content_digest,
                date: headers.date,
                signature_input: headers.signature_input,
                signature: headers.signature,
                canonical_body,
            })
        })
    }
}

/// Response from `POST /v2/blobs/init`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BlobInitResponse {
    pub blob_id: String,
    pub expires_at: String,
    #[serde(default)]
    pub max_bytes: Option<u64>,
}

/// Response from `PUT /v2/blobs/<blob_id>`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BlobUploadResponse {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub blob_id: Option<String>,
    #[serde(default)]
    pub ciphertext_bytes: Option<u64>,
}

/// Outcome of [`fetch_and_decrypt_blob_to_dir`].
#[derive(Clone, Debug, Serialize)]
pub struct FetchedBlobResult {
    pub blob_id: String,
    pub relay_url: String,
    pub output_path: PathBuf,
    pub filename: String,
    pub media_type: String,
    pub plaintext_bytes: u64,
    pub plaintext_sha256: String,
    pub ciphertext_bytes: u64,
    pub ciphertext_sha256: String,
    pub remote_deleted: bool,
    pub remote_delete_error: Option<String>,
    pub caption: Option<String>,
}

/// Normalize a blob relay origin URL (`scheme://host[:port]`), rejecting paths, queries,
/// fragments, credentials, and non-http(s) schemes.
pub fn normalize_blob_relay_origin(raw: &str) -> Result<String, BlobClientError> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| BlobClientError::InvalidUrl(format!("invalid relay URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(BlobClientError::InvalidUrl(format!(
            "relay URL must use https (or http only with explicit loopback test override), got '{}'",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(BlobClientError::InvalidUrl(
            "relay URL must not contain embedded credentials".to_string(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(BlobClientError::InvalidUrl(
            "relay URL must not contain query or fragment".to_string(),
        ));
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return Err(BlobClientError::InvalidUrl(
            "relay URL must be a bare origin without a path prefix".to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| BlobClientError::InvalidUrl("relay URL missing host".to_string()))?
        .to_ascii_lowercase();
    match parsed.port() {
        Some(port) => Ok(format!("{}://{host}:{port}", parsed.scheme())),
        None => Ok(format!("{}://{host}", parsed.scheme())),
    }
}

fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    unbracketed.parse::<IpAddr>().ok()
}

/// Validated, SSRF-checked, DNS-pinned blob relay target.
#[derive(Clone, Debug)]
pub struct ResolvedBlobRelayTarget {
    pub origin: String,
    pub host: String,
    pub port: u16,
    pub is_https: bool,
    pub pinned_hostname_addrs: Option<Vec<SocketAddr>>,
    pub proxy: Option<PinnedProxy>,
}

/// Validate a blob `relay_url` (including peer-supplied `layr0-blob-v1.relay_url`) against
/// HTTPS + SSRF rules, resolving DNS and checking every address against `egress`.
///
/// By default (`allow_insecure_local_relay == false`), only `https://` URLs targeting globally
/// routable public IPs (or operator-listed `EgressPolicy` endpoints) are permitted. Loopback
/// `127.0.0.1` / `[::1]` is rejected unless `allow_insecure_local_relay == true`. Private,
/// link-local, and cloud metadata IPs (`169.254.169.254`, `10.0.0.1`, `192.168.1.1`, `fe80::1`,
/// `fc00::1`, etc.) and local/internal hostnames are always blocked on untrusted targets.
pub async fn validate_and_resolve_blob_relay_url(
    raw_url: &str,
    allow_insecure_local_relay: bool,
    egress: &EgressPolicy,
) -> Result<ResolvedBlobRelayTarget, BlobClientError> {
    validate_and_resolve_blob_relay_url_with_lookup(
        raw_url,
        allow_insecure_local_relay,
        egress,
        |h, p| async move { Ok(tokio::net::lookup_host((h, p)).await?.collect()) },
    )
    .await
}

async fn validate_and_resolve_blob_relay_url_with_lookup<F, Fut>(
    raw_url: &str,
    allow_insecure_local_relay: bool,
    egress: &EgressPolicy,
    lookup: F,
) -> Result<ResolvedBlobRelayTarget, BlobClientError>
where
    F: Fn(String, u16) -> Fut,
    Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    let origin = normalize_blob_relay_origin(raw_url)?;
    let parsed = reqwest::Url::parse(&origin)
        .map_err(|e| BlobClientError::InvalidUrl(format!("invalid normalized relay URL: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| BlobClientError::InvalidUrl("relay URL missing host".to_string()))?
        .to_ascii_lowercase();
    let port = parsed.port_or_known_default().unwrap_or(443);

    match parsed.scheme() {
        "http" => {
            if !allow_insecure_local_relay {
                return Err(BlobClientError::SsrfBlocked(format!(
                    "refusing plaintext http:// blob relay URL '{origin}' without explicit local override"
                )));
            }
            let Some(ip) = parse_ip_literal(&host) else {
                return Err(BlobClientError::SsrfBlocked(format!(
                    "plaintext http:// blob relay URL '{origin}' is restricted strictly to loopback IP literals (127.0.0.1 / [::1])"
                )));
            };
            if !ip.is_loopback() {
                return Err(BlobClientError::SsrfBlocked(format!(
                    "plaintext http:// blob relay URL '{origin}' must target loopback, got {ip}"
                )));
            }
            Ok(ResolvedBlobRelayTarget {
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
                    return Ok(ResolvedBlobRelayTarget {
                        origin,
                        host,
                        port,
                        is_https: true,
                        pinned_hostname_addrs: None,
                        proxy: None,
                    });
                }
                if !is_globally_routable_ip(ip) {
                    return Err(BlobClientError::SsrfBlocked(format!(
                        "refusing non-globally-routable blob relay IP address {ip}"
                    )));
                }
                return Ok(ResolvedBlobRelayTarget {
                    origin,
                    host,
                    port,
                    is_https: true,
                    pinned_hostname_addrs: None,
                    proxy: None,
                });
            }

            if is_forbidden_hostname(&host) {
                return Err(BlobClientError::SsrfBlocked(format!(
                    "refusing local/internal blob relay hostname '{host}'"
                )));
            }

            let trust = egress.trust_for(&host, port);
            if let Some(proxy) = trust.https_proxy() {
                let proxy = proxy
                    .resolve(BLOB_DNS_TIMEOUT, |h, p| lookup(h.to_string(), p))
                    .await?;
                return Ok(ResolvedBlobRelayTarget {
                    origin,
                    host,
                    port,
                    is_https: true,
                    pinned_hostname_addrs: None,
                    proxy: Some(proxy),
                });
            }

            let addrs: Vec<SocketAddr> =
                tokio::time::timeout(BLOB_DNS_TIMEOUT, lookup(host.clone(), port))
                    .await
                    .map_err(|_| {
                        BlobClientError::Transport(format!("DNS resolution timed out for '{host}'"))
                    })?
                    .map_err(|e| {
                        BlobClientError::Transport(format!(
                            "DNS resolution failed for '{host}': {e}"
                        ))
                    })?;
            if addrs.is_empty() {
                return Err(BlobClientError::Transport(format!(
                    "DNS returned no addresses for '{host}'"
                )));
            }
            for addr in &addrs {
                if !trust.permits_ip(addr.ip()) {
                    return Err(BlobClientError::SsrfBlocked(format!(
                        "blob relay host '{host}' resolved to non-public address {}",
                        addr.ip()
                    )));
                }
            }
            Ok(ResolvedBlobRelayTarget {
                origin,
                host,
                port,
                is_https: true,
                pinned_hostname_addrs: Some(addrs),
                proxy: None,
            })
        }
        other => Err(BlobClientError::InvalidUrl(format!(
            "unsupported blob relay scheme '{other}'"
        ))),
    }
}

/// SSRF-hardened HTTP client for `/v2/blobs/*`.
#[derive(Clone, Debug)]
pub struct BlobRelayClient {
    base_url: String,
    http: reqwest::Client,
}

impl BlobRelayClient {
    /// Validate `raw_url` against SSRF/HTTPS rules and construct a DNS-pinned HTTP client.
    pub async fn connect(
        raw_url: &str,
        allow_insecure_local_relay: bool,
        egress: &EgressPolicy,
    ) -> Result<Self, BlobClientError> {
        let target =
            validate_and_resolve_blob_relay_url(raw_url, allow_insecure_local_relay, egress)
                .await?;
        install_pq_tls_provider();
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(BLOB_CONNECT_TIMEOUT)
            .timeout(BLOB_TRANSFER_TIMEOUT);
        if target.is_https {
            builder = builder.min_tls_version(reqwest::tls::Version::TLS_1_3);
        }
        if let Some(ref addrs) = target.pinned_hostname_addrs {
            builder = builder.resolve_to_addrs(&target.host, addrs);
        }
        if let Some(ref proxy) = target.proxy {
            builder = proxy
                .apply(builder)
                .map_err(|e| BlobClientError::Transport(format!("https_proxy: {e}")))?;
        }
        let http = builder
            .build()
            .map_err(|e| BlobClientError::Transport(format!("build HTTP client: {e}")))?;
        Ok(Self {
            base_url: target.origin,
            http,
        })
    }

    /// Canonical normalized relay base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// `POST <relay_url>/v2/blobs/init`
    pub async fn init_blob(
        &self,
        signer: &dyn BlobRequestSigner,
        recipient_did: &str,
        ciphertext_bytes: u64,
        ciphertext_sha256: &str,
        ttl_secs: u64,
    ) -> Result<BlobInitResponse, BlobClientError> {
        let sig = signer
            .sign_blob_request(
                &self.base_url,
                BlobHttpOp::Init {
                    recipient_did,
                    ciphertext_bytes,
                    ciphertext_sha256,
                    ttl_secs,
                },
            )
            .await?;
        let body = sig.canonical_body.ok_or_else(|| {
            BlobClientError::Signing("blob init signer did not return canonical JSON body".into())
        })?;
        let url = format!("{}/v2/blobs/init", self.base_url);
        let resp = self
            .http
            .post(&url)
            .header(HEADER_LAYR0_DID, &sig.did)
            .header("content-digest", &sig.content_digest)
            .header("date", &sig.date)
            .header("signature-input", &sig.signature_input)
            .header("signature", &sig.signature)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| BlobClientError::Transport(e.to_string()))?;

        let init: BlobInitResponse =
            read_json_response(resp, MAX_BLOB_CONTROL_RESPONSE_BYTES).await?;
        validate_blob_id(&init.blob_id)?;
        if init.expires_at.trim().is_empty() {
            return Err(BlobClientError::Deserialization(
                "blob init response missing expires_at".to_string(),
            ));
        }
        if let Some(max) = init.max_bytes {
            if ciphertext_bytes > max {
                return Err(BlobClientError::Blob(BlobError::SizeLimitExceeded {
                    actual: ciphertext_bytes,
                    max,
                }));
            }
        }
        Ok(init)
    }

    /// `PUT <relay_url>/v2/blobs/<blob_id>`
    pub async fn upload_blob_bytes(
        &self,
        signer: &dyn BlobRequestSigner,
        blob_id: &str,
        ciphertext: Vec<u8>,
        ciphertext_sha256: [u8; 32],
    ) -> Result<BlobUploadResponse, BlobClientError> {
        validate_blob_id(blob_id)?;
        let content_len = ciphertext.len();
        let sig = signer
            .sign_blob_request(
                &self.base_url,
                BlobHttpOp::Upload {
                    blob_id,
                    ciphertext_sha256,
                },
            )
            .await?;
        let url = format!("{}/v2/blobs/{blob_id}", self.base_url);
        let resp = self
            .http
            .put(&url)
            .header(HEADER_LAYR0_DID, &sig.did)
            .header("content-digest", &sig.content_digest)
            .header("date", &sig.date)
            .header("signature-input", &sig.signature_input)
            .header("signature", &sig.signature)
            .header("content-type", "application/octet-stream")
            .header("content-length", content_len)
            .body(ciphertext)
            .send()
            .await
            .map_err(|e| BlobClientError::Transport(e.to_string()))?;

        let status = resp.status();
        if status.is_redirection() {
            return Err(BlobClientError::SsrfBlocked(format!(
                "blob upload returned forbidden redirect HTTP {}",
                status.as_u16()
            )));
        }
        if !status.is_success() {
            return Err(read_http_status_error(resp, status).await);
        }
        let bytes = read_bounded_control_bytes(resp, MAX_BLOB_CONTROL_RESPONSE_BYTES).await?;
        if bytes.is_empty() {
            return Ok(BlobUploadResponse {
                status: "uploaded".to_string(),
                blob_id: Some(blob_id.to_string()),
                ciphertext_bytes: Some(content_len as u64),
            });
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| BlobClientError::Deserialization("malformed blob upload JSON".to_string()))
    }

    /// `GET <relay_url>/v2/blobs/<blob_id>`, streaming chunks directly into `dest` while
    /// enforcing an exact hard byte limit (`expected_ciphertext_bytes`) and computing SHA-256.
    pub async fn download_blob_to_writer<W: Write>(
        &self,
        signer: &dyn BlobRequestSigner,
        blob_id: &str,
        expected_ciphertext_bytes: u64,
        dest: &mut W,
    ) -> Result<[u8; 32], BlobClientError> {
        validate_blob_id(blob_id)?;
        let sig = signer
            .sign_blob_request(&self.base_url, BlobHttpOp::Download { blob_id })
            .await?;
        let url = format!("{}/v2/blobs/{blob_id}", self.base_url);
        let mut resp = self
            .http
            .get(&url)
            .header(HEADER_LAYR0_DID, &sig.did)
            .header("content-digest", &sig.content_digest)
            .header("date", &sig.date)
            .header("signature-input", &sig.signature_input)
            .header("signature", &sig.signature)
            .send()
            .await
            .map_err(|e| BlobClientError::Transport(e.to_string()))?;

        let status = resp.status();
        if status.is_redirection() {
            return Err(BlobClientError::SsrfBlocked(format!(
                "blob download returned forbidden redirect HTTP {}",
                status.as_u16()
            )));
        }
        if status != reqwest::StatusCode::OK {
            return Err(read_http_status_error(resp, status).await);
        }
        if resp
            .content_length()
            .is_some_and(|len| len > expected_ciphertext_bytes)
        {
            return Err(BlobClientError::Blob(BlobError::CiphertextLengthMismatch {
                expected: expected_ciphertext_bytes,
                actual: resp.content_length().unwrap_or(0),
            }));
        }

        let mut hasher = Sha256::new();
        let mut received: u64 = 0;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| BlobClientError::Transport(e.to_string()))?
        {
            let next_total = received.saturating_add(chunk.len() as u64);
            if next_total > expected_ciphertext_bytes {
                return Err(BlobClientError::Blob(BlobError::CiphertextLengthMismatch {
                    expected: expected_ciphertext_bytes,
                    actual: next_total,
                }));
            }
            dest.write_all(&chunk)?;
            hasher.update(&chunk);
            received = next_total;
        }
        dest.flush()?;

        if received != expected_ciphertext_bytes {
            return Err(BlobClientError::Blob(BlobError::CiphertextLengthMismatch {
                expected: expected_ciphertext_bytes,
                actual: received,
            }));
        }
        Ok(hasher.finalize().into())
    }

    /// `DELETE <relay_url>/v2/blobs/<blob_id>` (best-effort delete-on-ACK after verified sync).
    pub async fn delete_blob(
        &self,
        signer: &dyn BlobRequestSigner,
        blob_id: &str,
    ) -> Result<bool, BlobClientError> {
        validate_blob_id(blob_id)?;
        let sig = signer
            .sign_blob_request(&self.base_url, BlobHttpOp::Delete { blob_id })
            .await?;
        let url = format!("{}/v2/blobs/{blob_id}", self.base_url);
        let resp = self
            .http
            .delete(&url)
            .header(HEADER_LAYR0_DID, &sig.did)
            .header("content-digest", &sig.content_digest)
            .header("date", &sig.date)
            .header("signature-input", &sig.signature_input)
            .header("signature", &sig.signature)
            .send()
            .await
            .map_err(|e| BlobClientError::Transport(e.to_string()))?;

        let status = resp.status();
        if status.is_redirection() {
            return Err(BlobClientError::SsrfBlocked(format!(
                "blob delete returned forbidden redirect HTTP {}",
                status.as_u16()
            )));
        }
        if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
            Ok(true)
        } else {
            Err(read_http_status_error(resp, status).await)
        }
    }
}

/// Options for [`encrypt_and_upload_blob_file`].
#[derive(Clone, Debug)]
pub struct BlobUploadOptions {
    pub recipient_did: String,
    pub relay_url: String,
    pub filename: Option<String>,
    pub media_type: String,
    pub caption: Option<String>,
    pub ttl_secs: u64,
    pub max_ciphertext_bytes: u64,
    pub allow_insecure_local_relay: bool,
    pub egress: EgressPolicy,
    /// Optional platform `O_NONBLOCK` flag passed to `OpenOptionsExt::custom_flags` on Unix so
    /// opening a FIFO/named pipe cannot hang before `is_file()` verification.
    #[cfg(unix)]
    pub unix_open_flags: i32,
}

/// Encrypt a local file into `layr0-blob-v1` chunks, upload it to `/v2/blobs/init` +
/// `/v2/blobs/<blob_id>`, and return the compact [`BlobPointerV1`] ready to send over Layr0.
pub async fn encrypt_and_upload_blob_file(
    file_path: &Path,
    signer: &dyn BlobRequestSigner,
    opts: &BlobUploadOptions,
) -> Result<BlobPointerV1, BlobClientError> {
    if !(MIN_BLOB_TTL_SECS..=MAX_BLOB_TTL_SECS).contains(&opts.ttl_secs) {
        return Err(BlobClientError::Blob(BlobError::InvalidPointer(format!(
            "ttl_secs {} out of allowed range {}..={}",
            opts.ttl_secs, MIN_BLOB_TTL_SECS, MAX_BLOB_TTL_SECS
        ))));
    }
    validate_media_type(&opts.media_type)?;

    #[cfg(unix)]
    let open_flags = opts.unix_open_flags;
    #[cfg(not(unix))]
    let open_flags = 0i32;

    // Open with O_NONBLOCK before checking is_file() so FIFOs/pipes cannot block indefinitely,
    // and enforce the ciphertext size cap BEFORE hashing the entire file.
    let mut file = open_source_file_nonblocking(file_path, open_flags)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(BlobClientError::OutputPath(format!(
            "'{}' is not a regular file",
            file_path.display()
        )));
    }
    let estimated_ct_bytes = bucketed_ciphertext_bytes(metadata.len(), DEFAULT_BLOB_CHUNK_BYTES)?;
    if estimated_ct_bytes > opts.max_ciphertext_bytes {
        return Err(BlobClientError::Blob(BlobError::SizeLimitExceeded {
            actual: estimated_ct_bytes,
            max: opts.max_ciphertext_bytes,
        }));
    }

    let raw_name = match &opts.filename {
        Some(explicit) => validate_safe_filename(explicit)?,
        None => {
            let base = file_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("blob.bin");
            sanitize_outgoing_filename(base)
        }
    };

    // Pass 1: compute plaintext_bytes & plaintext_sha256 in constant memory from the open handle.
    let (plaintext_bytes, plaintext_sha256) = {
        let mut reader = BufReader::new(&mut file);
        hash_reader(&mut reader)?
    };
    let target_ct_bytes = bucketed_ciphertext_bytes(plaintext_bytes, DEFAULT_BLOB_CHUNK_BYTES)?;
    if target_ct_bytes > opts.max_ciphertext_bytes {
        return Err(BlobClientError::Blob(BlobError::SizeLimitExceeded {
            actual: target_ct_bytes,
            max: opts.max_ciphertext_bytes,
        }));
    }

    // Validate relay URL & connect BEFORE allocating/encrypting ciphertext.
    let client = BlobRelayClient::connect(
        &opts.relay_url,
        opts.allow_insecure_local_relay,
        &opts.egress,
    )
    .await?;

    // Pass 2: rewind the same file descriptor and encrypt into a bounded buffer for upload.
    file.seek(SeekFrom::Start(0))?;
    let cap = usize::try_from(target_ct_bytes).map_err(|_| {
        BlobClientError::Blob(BlobError::SizeLimitExceeded {
            actual: target_ct_bytes,
            max: opts.max_ciphertext_bytes,
        })
    })?;
    let mut ciphertext = Vec::with_capacity(cap);
    let meta = {
        let mut reader = BufReader::new(&mut file);
        encrypt_blob_stream(
            &mut reader,
            &mut ciphertext,
            &opts.recipient_did,
            plaintext_bytes,
            plaintext_sha256,
            DEFAULT_BLOB_CHUNK_BYTES,
            opts.max_ciphertext_bytes,
        )?
    };

    let init = client
        .init_blob(
            signer,
            &opts.recipient_did,
            meta.ciphertext_bytes,
            &meta.ciphertext_sha256_hex(),
            opts.ttl_secs,
        )
        .await?;

    client
        .upload_blob_bytes(signer, &init.blob_id, ciphertext, meta.ciphertext_sha256)
        .await?;

    let pointer = meta.into_pointer(
        init.blob_id,
        client.base_url().to_string(),
        raw_name,
        opts.media_type.clone(),
        init.expires_at,
        opts.caption.clone(),
    )?;
    Ok(pointer)
}

/// Options for [`fetch_and_decrypt_blob_to_dir`].
#[derive(Clone, Debug)]
pub struct BlobFetchOptions {
    pub recipient_did: String,
    pub out_dir: PathBuf,
    pub max_bytes: u64,
    pub delete_after_fetch: bool,
    pub allow_insecure_local_relay: bool,
    pub egress: EgressPolicy,
    /// Optional platform `O_NOFOLLOW` flag passed to `OpenOptionsExt::custom_flags` on Unix.
    #[cfg(unix)]
    pub unix_open_flags: i32,
}

/// RAII cleanup guard ensuring partial temp files are removed on ANY early error return.
struct TempFileCleanup {
    path: PathBuf,
    active: bool,
}

impl TempFileCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Validate a received `layr0-blob-v1` pointer, enforce SSRF & byte-cap checks, download,
/// verify `ciphertext_sha256` + per-chunk AEAD + AAD + `plaintext_sha256`, atomically publish
/// the decrypted file (`0600`, no symlink following, no clobber) into `opts.out_dir`, and
/// best-effort `DELETE /v2/blobs/<blob_id>` ONLY AFTER clean disk sync.
pub async fn fetch_and_decrypt_blob_to_dir(
    pointer: &BlobPointerV1,
    signer: &dyn BlobRequestSigner,
    opts: &BlobFetchOptions,
) -> Result<FetchedBlobResult, BlobClientError> {
    // 1. Validate pointer fields, size cap, and untrusted filename BEFORE any network I/O.
    let validated = pointer.validate(opts.max_bytes)?;

    // 2. Verify receiver-controlled output directory exists and is a directory.
    let dir_meta = fs::metadata(&opts.out_dir).map_err(|e| {
        BlobClientError::OutputPath(format!(
            "output directory '{}' is not accessible: {e}",
            opts.out_dir.display()
        ))
    })?;
    if !dir_meta.is_dir() {
        return Err(BlobClientError::OutputPath(format!(
            "output path '{}' is not a directory",
            opts.out_dir.display()
        )));
    }

    // Never allow the peer-supplied filename to target an existing file or symlink.
    let final_path = opts.out_dir.join(&validated.safe_filename);
    if fs::symlink_metadata(&final_path).is_ok() {
        return Err(BlobClientError::OutputPath(format!(
            "refusing to overwrite existing file or symlink at '{}'",
            final_path.display()
        )));
    }

    // 3. Validate pointer.relay_url against SSRF/HTTPS rules BEFORE dialing.
    let client = BlobRelayClient::connect(
        &validated.pointer.relay_url,
        opts.allow_insecure_local_relay,
        &opts.egress,
    )
    .await?;

    // 4. Create exclusive 0600 temporary ciphertext and plaintext files in out_dir.
    #[cfg(unix)]
    let extra_flags = opts.unix_open_flags;
    #[cfg(not(unix))]
    let extra_flags = 0i32;

    let ct_tmp_path = unique_temp_path(&opts.out_dir, ".layr0-blob-ct");
    let mut ct_guard = TempFileCleanup::new(ct_tmp_path.clone());
    let pt_tmp_path = unique_temp_path(&opts.out_dir, ".layr0-blob-pt");
    let mut pt_guard = TempFileCleanup::new(pt_tmp_path.clone());

    let observed_ct_sha256 = {
        let ct_file = open_exclusive_0600(&ct_tmp_path, extra_flags)?;
        let mut ct_writer = BufWriter::new(ct_file);
        client
            .download_blob_to_writer(
                signer,
                &validated.pointer.blob_id,
                validated.pointer.ciphertext_bytes,
                &mut ct_writer,
            )
            .await?
    };

    // 5. Verify ciphertext_sha256 BEFORE decrypting any bytes!
    if !bool::from(observed_ct_sha256.ct_eq(&validated.ciphertext_sha256)) {
        return Err(BlobClientError::Blob(BlobError::CiphertextDigestMismatch));
    }

    // 6. Stream-decrypt into exclusive 0600 temp file, verifying every chunk AEAD + AAD +
    //    canonical zero padding + plaintext_bytes + plaintext_sha256.
    {
        let mut ct_reader = BufReader::new(File::open(&ct_tmp_path)?);
        let pt_file = open_exclusive_0600(&pt_tmp_path, extra_flags)?;
        let mut pt_writer = BufWriter::new(pt_file);
        decrypt_blob_stream(
            &mut ct_reader,
            &mut pt_writer,
            &validated,
            &opts.recipient_did,
        )?;
        pt_writer.flush()?;
        let pt_file = pt_writer
            .into_inner()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        pt_file.sync_all()?;
    }

    // Ciphertext temp file is no longer needed; remove it immediately.
    let _ = fs::remove_file(&ct_tmp_path);
    ct_guard.disarm();

    // 7. Atomically publish temp plaintext file to final_path without following symlinks or
    //    overwriting any pre-existing path (POSIX `link(2)` fails with EEXIST if target exists
    //    or is a symlink, eliminating TOCTOU clobber races).
    if let Err(e) = fs::hard_link(&pt_tmp_path, &final_path) {
        return Err(BlobClientError::OutputPath(format!(
            "failed to atomically publish '{}' without overwriting: {e}",
            final_path.display()
        )));
    }
    let _ = fs::remove_file(&pt_tmp_path);
    pt_guard.disarm();

    // Durably fsync the parent directory entry before deleting the remote ciphertext so a crash
    // or power loss right after remote DELETE cannot lose the newly linked file.
    #[cfg(unix)]
    {
        let dir = File::open(&opts.out_dir).map_err(|e| {
            BlobClientError::OutputPath(format!(
                "failed to open output directory '{}' for fsync before remote delete: {e}",
                opts.out_dir.display()
            ))
        })?;
        dir.sync_all().map_err(|e| {
            BlobClientError::OutputPath(format!(
                "failed to fsync output directory '{}' before remote delete: {e}",
                opts.out_dir.display()
            ))
        })?;
    }

    // 8. ONLY after verified decryption and clean file + directory sync, attempt delete-on-ACK.
    let (remote_deleted, remote_delete_error) = if opts.delete_after_fetch {
        match client.delete_blob(signer, &validated.pointer.blob_id).await {
            Ok(deleted) => (deleted, None),
            Err(e) => (false, Some(e.to_string())),
        }
    } else {
        (false, None)
    };

    Ok(FetchedBlobResult {
        blob_id: validated.pointer.blob_id,
        relay_url: client.base_url().to_string(),
        output_path: final_path,
        filename: validated.safe_filename,
        media_type: validated.pointer.media_type,
        plaintext_bytes: validated.pointer.plaintext_bytes,
        plaintext_sha256: validated.pointer.plaintext_sha256,
        ciphertext_bytes: validated.pointer.ciphertext_bytes,
        ciphertext_sha256: validated.pointer.ciphertext_sha256,
        remote_deleted,
        remote_delete_error,
        caption: validated.pointer.caption,
    })
}

fn unique_temp_path(dir: &Path, prefix: &str) -> PathBuf {
    let mut rnd = [0u8; 16];
    OsRng.fill_bytes(&mut rnd);
    dir.join(format!("{prefix}-{}.tmp", hex::encode(rnd)))
}

fn open_source_file_nonblocking(
    path: &Path,
    unix_extra_flags: i32,
) -> Result<File, BlobClientError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = if unix_extra_flags != 0 {
            unix_extra_flags
        } else {
            default_unix_nonblock_flag()
        };
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = unix_extra_flags;
    }
    opts.open(path).map_err(BlobClientError::Io)
}

#[cfg(unix)]
const fn default_unix_nonblock_flag() -> i32 {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        0x0004
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        )
    )))]
    {
        0
    }
}

fn open_exclusive_0600(path: &Path, unix_extra_flags: i32) -> Result<File, BlobClientError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        if unix_extra_flags != 0 {
            opts.custom_flags(unix_extra_flags);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = unix_extra_flags;
    }
    opts.open(path).map_err(|e| {
        BlobClientError::OutputPath(format!(
            "failed to create exclusive 0600 temp file '{}': {e}",
            path.display()
        ))
    })
}

async fn read_bounded_control_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BlobClientError> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(BlobClientError::Deserialization(format!(
            "blob control response exceeds {max_bytes}-byte limit"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| BlobClientError::Transport(e.to_string()))?
    {
        if chunk.len() > max_bytes.saturating_sub(out.len()) {
            return Err(BlobClientError::Deserialization(format!(
                "blob control response exceeds {max_bytes}-byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Extract a concise, safe machine error token (e.g. `payload_too_large`) from a non-2xx
/// relay response without leaking paths, URLs, control characters, or bearer tokens.
fn extract_safe_error_reason(bytes: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let raw = val
        .get("error")
        .or_else(|| val.get("code"))
        .and_then(serde_json::Value::as_str)?
        .trim();
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    if raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b' '))
    {
        Some(raw.to_string())
    } else {
        None
    }
}

async fn read_http_status_error(
    resp: reqwest::Response,
    status: reqwest::StatusCode,
) -> BlobClientError {
    let bytes = read_bounded_control_bytes(resp, MAX_BLOB_ERROR_RESPONSE_BYTES)
        .await
        .unwrap_or_default();
    let reason = extract_safe_error_reason(&bytes);
    BlobClientError::HttpStatus {
        status: status.as_u16(),
        reason,
    }
}

async fn read_json_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<T, BlobClientError> {
    let status = resp.status();
    if status.is_redirection() {
        return Err(BlobClientError::SsrfBlocked(format!(
            "blob relay returned forbidden redirect HTTP {}",
            status.as_u16()
        )));
    }
    if !status.is_success() {
        return Err(read_http_status_error(resp, status).await);
    }
    let bytes = read_bounded_control_bytes(resp, max_bytes).await?;
    serde_json::from_slice(&bytes).map_err(|_| {
        BlobClientError::Deserialization("malformed JSON in blob response".to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ssrf_blocks_loopback_private_metadata_and_local_hosts_by_default() {
        let strict = EgressPolicy::default();
        for blocked in [
            "http://127.0.0.1:8787",
            "http://[::1]:8787",
            "https://127.0.0.1:8443",
            "https://[::1]:8443",
            "https://169.254.169.254",
            "http://169.254.169.254",
            "https://10.0.0.1",
            "https://172.16.0.1",
            "https://192.168.1.1",
            "https://100.100.100.200",
            "https://[fe80::1]",
            "https://[fc00::1]",
            "https://localhost:8443",
            "https://foo.localhost",
            "https://metadata.google.internal",
            "https://printer.local",
            "https://intranet",
        ] {
            let err = validate_and_resolve_blob_relay_url(blocked, false, &strict)
                .await
                .unwrap_err();
            assert!(
                matches!(err, BlobClientError::SsrfBlocked(_)),
                "expected SsrfBlocked for '{blocked}', got: {err:?}"
            );
        }

        // Loopback http:// allowed ONLY with explicit allow_insecure_local_relay = true.
        assert!(
            validate_and_resolve_blob_relay_url("http://127.0.0.1:8787", true, &strict)
                .await
                .is_ok()
        );
        assert!(
            validate_and_resolve_blob_relay_url("http://[::1]:8787", true, &strict)
                .await
                .is_ok()
        );

        // Metadata / private / non-loopback HTTP remain blocked even with local override!
        for still_blocked in [
            "http://169.254.169.254",
            "https://169.254.169.254",
            "http://10.0.0.1:8787",
            "https://10.0.0.1",
            "http://relay.layr0.dev",
            "http://localhost:8787",
        ] {
            let err = validate_and_resolve_blob_relay_url(still_blocked, true, &strict)
                .await
                .unwrap_err();
            assert!(
                matches!(err, BlobClientError::SsrfBlocked(_)),
                "expected SsrfBlocked even with local override for '{still_blocked}', got: {err:?}"
            );
        }
    }

    #[test]
    fn pointer_json_parses_both_direct_and_received_message_wrapper() {
        let (_, meta) = encrypt_blob_bytes(
            b"hello",
            "did:webvh:abc:directory.layr0.dev:agents:bob",
            DEFAULT_BLOB_CHUNK_BYTES,
        )
        .unwrap();
        let ptr = meta
            .into_pointer(
                "0123456789abcdef0123456789abcdef".to_string(),
                "https://relay.layr0.dev".to_string(),
                "doc.pdf".to_string(),
                "application/pdf".to_string(),
                "2027-01-01T00:00:00Z".to_string(),
                Some("quarterly report".to_string()),
            )
            .unwrap();
        let direct = serde_json::to_string(&ptr).unwrap();
        let parsed_direct = parse_blob_pointer_json(&direct).unwrap();
        assert_eq!(parsed_direct.blob_id, ptr.blob_id);
        assert_eq!(parsed_direct.caption.as_deref(), Some("quarterly report"));

        let wrapped = json!({
            "from": "did:webvh:abc:directory.layr0.dev:agents:alice",
            "message": {
                "untrusted_peer_data": {
                    "text": direct,
                }
            }
        })
        .to_string();
        let parsed_wrapped = parse_blob_pointer_json(&wrapped).unwrap();
        assert_eq!(parsed_wrapped.blob_id, ptr.blob_id);
        assert_eq!(parsed_wrapped.filename, "doc.pdf");
    }

    #[tokio::test]
    async fn dns_resolution_to_private_or_loopback_ip_is_blocked() {
        let strict = EgressPolicy::default();
        for bad_ips in [
            vec!["127.0.0.1:443"],
            vec!["::1:443"],
            vec!["10.0.0.1:443"],
            vec!["169.254.169.254:443"],
            vec!["192.168.1.5:443"],
            vec!["1.1.1.1:443", "10.0.0.1:443"],
        ] {
            let addrs: Vec<SocketAddr> = bad_ips
                .iter()
                .map(|s| {
                    if *s == "::1:443" {
                        SocketAddr::new("::1".parse().unwrap(), 443)
                    } else {
                        s.parse().unwrap()
                    }
                })
                .collect();
            let err = validate_and_resolve_blob_relay_url_with_lookup(
                "https://relay.example.com",
                false,
                &strict,
                move |_, _| {
                    let addrs = addrs.clone();
                    async move { Ok(addrs) }
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, BlobClientError::SsrfBlocked(_)),
                "expected SsrfBlocked for {bad_ips:?}, got {err:?}"
            );
        }

        // Public IP resolution succeeds and pins the resolved addresses.
        let ok = validate_and_resolve_blob_relay_url_with_lookup(
            "https://relay.example.com",
            false,
            &strict,
            |_, _| async move { Ok(vec!["1.1.1.1:443".parse().unwrap()]) },
        )
        .await
        .unwrap();
        assert_eq!(
            ok.pinned_hostname_addrs,
            Some(vec!["1.1.1.1:443".parse().unwrap()])
        );
    }

    #[test]
    fn extract_safe_error_reason_keeps_short_codes_and_strips_paths_and_tokens() {
        assert_eq!(
            extract_safe_error_reason(br#"{"error":"payload_too_large"}"#).as_deref(),
            Some("payload_too_large")
        );
        assert_eq!(
            extract_safe_error_reason(br#"{"code":"quota_exceeded"}"#).as_deref(),
            Some("quota_exceeded")
        );
        // Reject paths, URLs, secrets/tokens with special chars or > 64 chars.
        assert_eq!(
            extract_safe_error_reason(br#"{"error":"/etc/passwd"}"#),
            None
        );
        assert_eq!(
            extract_safe_error_reason(br#"{"error":"https://internal.local/token=abc"}"#),
            None
        );
    }
}
