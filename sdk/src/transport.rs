//! HTTP transport policy shared by signed SDK clients.

use std::sync::Once;
use std::time::Duration;

use crate::error::{Result, SdkError};

static PQ_TLS_INIT: Once = Once::new();

/// Install the `aws-lc-rs` rustls `CryptoProvider` with `X25519MLKEM768`
/// preferred as the process-wide default (R6, KTD12).
///
/// Safe to call repeatedly; only the first invocation installs the provider
/// (if another provider was already installed by the host binary, this is a no-op).
pub fn install_pq_tls_provider() {
    PQ_TLS_INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Build a rustls `ClientConfig` backed by the `aws-lc-rs` provider with
/// `X25519MLKEM768` as the first (preferred) key-exchange group (R6, KTD12).
pub fn pq_tls_client_config(roots: rustls::RootCertStore) -> rustls::ClientConfig {
    install_pq_tls_provider();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    debug_assert_eq!(
        provider.kx_groups.first().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "aws-lc-rs provider with prefer-post-quantum must list X25519MLKEM768 first"
    );
    rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports safe default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

pub(crate) const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
pub(crate) const MAX_DIRECTORY_CARD_BYTES: usize = 256 * 1024;
pub(crate) const MAX_DIRECTORY_COLLECTION_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_ATTESTATION_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_DIRECTORY_ITEMS: usize = 1000;

/// Typed failure modes when reading a size-bounded HTTP response body.
#[derive(Debug)]
pub(crate) enum BoundedBodyError {
    /// `Content-Length` or streamed bytes exceeded the configured limit.
    Oversized(String),
    /// Mid-body timeout, connection reset, or interrupted stream I/O (transient).
    Transport(String),
}

impl std::fmt::Display for BoundedBodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Oversized(m) | Self::Transport(m) => f.write_str(m),
        }
    }
}

impl From<BoundedBodyError> for SdkError {
    fn from(err: BoundedBodyError) -> Self {
        SdkError::DaemonError(err.to_string())
    }
}

/// Enforce the actual byte count even when Content-Length is absent or false, preserving
/// the distinction between size-limit violations and transient body-read timeouts or
/// interrupted stream I/O (`reqwest::Response::chunk` wraps mid-body timeouts in `Decode`,
/// and `layr0-sdk` disables automatic content-encoding decompression, so chunk-read errors
/// are transport failures while size, UTF-8, JSON, and witness checks remain terminal).
pub(crate) async fn bounded_body_typed(
    mut response: reqwest::Response,
    limit: usize,
    context: &str,
) -> std::result::Result<Vec<u8>, BoundedBodyError> {
    let oversized =
        || BoundedBodyError::Oversized(format!("{context} response exceeds {limit} bytes"));
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(oversized());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| BoundedBodyError::Transport(format!("{context} response read failed: {e}")))?
    {
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err(oversized());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Enforce the actual byte count even when Content-Length is absent or false.
/// Dropping the response on overflow stops retaining the untrusted stream.
pub(crate) async fn bounded_body(
    response: reqwest::Response,
    limit: usize,
    context: &str,
) -> Result<Vec<u8>> {
    bounded_body_typed(response, limit, context)
        .await
        .map_err(Into::into)
}

pub(crate) async fn bounded_json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    limit: usize,
    context: &str,
) -> Result<T> {
    let bytes = bounded_body(response, limit, context).await?;
    serde_json::from_slice(&bytes).map_err(|e| SdkError::Deserialization(format!("{context}: {e}")))
}

pub(crate) async fn error_body(response: reqwest::Response, context: &str) -> Result<String> {
    let bytes = bounded_body(response, MAX_ERROR_BODY_BYTES, context).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) fn http_client() -> Result<reqwest::Client> {
    install_pq_tls_provider();
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        // Signed targets and bearer bodies are bound to the configured service.
        // Even a same-origin redirect changes the signed request target.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| SdkError::DaemonError(format!("http client build: {e}")))
}

fn parse_http_url(raw: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw)
        .map_err(|e| SdkError::DaemonError(format!("invalid service URL: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(SdkError::DaemonError(
            "service URL must use http:// or https:// with a host".to_string(),
        ));
    }
    Ok(url)
}

/// Relay HTTP always needs explicit opt-in, including loopback, as before.
/// Parsing first canonicalizes scheme case and alternate URL spellings.
pub(crate) fn relay_base_url(raw: &str, allow_insecure: bool) -> Result<String> {
    let url = parse_http_url(raw)?;
    if url.scheme() == "http" {
        if !allow_insecure {
            return Err(SdkError::DaemonError(
                "refusing to connect over insecure HTTP — use https:// or set LAYR0_ALLOW_INSECURE=1 (legacy: PROOFNET_ALLOW_INSECURE=1)".to_string(),
            ));
        }
        tracing::warn!("connecting to relay over insecure HTTP (LAYR0_ALLOW_INSECURE=1)");
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// Directory signed writes retain their loopback-only HTTP exception.
/// Invalid URLs and unsupported schemes must also fail closed.
pub(crate) fn directory_signed_url_allowed(raw: &str) -> bool {
    let Ok(url) = parse_http_url(raw) else {
        return false;
    };
    if url.scheme() == "https" {
        return true;
    }
    let host = url.host_str().expect("validated HTTP host");
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) mod test_support;
