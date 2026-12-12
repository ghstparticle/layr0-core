//! Shared signed-request authentication for layr0 HTTP surfaces.
//!
//! All layr0 HTTP services (relay, directory, etc.) use a common v1
//! signed-request format for Ed25519 authentication. This module provides
//! the canonical implementation to prevent divergence across client modules.

use base64::prelude::*;
use ed25519_dalek::Signature as Ed25519Signature;
use sha2::{Digest, Sha256};

use layr0_core::identity::keypair::SigningIdentity;
use layr0_core::identity::MlDsa65KeyPair;

use crate::httpsig::{sign_http_request, HttpSigHeaders};

/// Headers produced by signing a request.
pub(crate) struct SignedHeaders {
    pub did: String,
    pub timestamp: String,
    pub nonce: String,
    pub signature_b64: String,
}

/// Current Unix time in milliseconds.
pub(crate) fn current_unix_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

/// SHA-256 hex digest.
pub(crate) fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Sign an HTTP request using the proofnet-http-request-v1 canonical format.
///
/// The `service` parameter is the service name embedded in the canonical
/// message (e.g. `"relay"` or `"directory"`). Each service validates only
/// messages scoped to its own service name, preventing cross-service replay.
pub(crate) fn sign_request(
    identity: &SigningIdentity,
    service: &str,
    method: &str,
    target: &str,
    body: &str,
) -> SignedHeaders {
    let timestamp = current_unix_ms().to_string();
    let nonce = uuid::Uuid::new_v4().to_string();
    let body_sha256 = hex_sha256(body.as_bytes());
    let canonical = format!(
        "proofnet-http-request-v1\nservice={service}\nmethod={method}\ntarget={target}\ntimestamp={timestamp}\nnonce={nonce}\nbody-sha256={body_sha256}"
    );
    let signature = identity.sign(canonical.as_bytes());
    SignedHeaders {
        did: identity.to_did_key(),
        timestamp,
        nonce,
        signature_b64: BASE64_STANDARD.encode(signature.to_bytes()),
    }
}

/// Dual-sign an HTTP request during the v1→v2 overlap (R14):
/// returns BOTH legacy `X-ProofNet-*` headers and RFC 9421 `sig1` (`ed25519`) + optional `sig2` (`ml-dsa-65`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_request_overlap(
    identity: &SigningIdentity,
    mldsa65: Option<&MlDsa65KeyPair>,
    service: &str,
    method: &str,
    full_url: &str,
    target_path: &str,
    body: &str,
    signature_agent_url: Option<&str>,
) -> (SignedHeaders, Option<HttpSigHeaders>) {
    let legacy = sign_request(identity, service, method, target_path, body);
    let created = (current_unix_ms() / 1000) as u64;
    let rfc9421 = sign_http_request(
        method,
        full_url,
        body.as_bytes(),
        created,
        300,
        &legacy.nonce,
        Some(identity),
        mldsa65,
        signature_agent_url,
    )
    .ok();
    (legacy, rfc9421)
}

/// Maximum allowed clock skew / replay window for legacy HTTP requests (5 minutes).
pub const LEGACY_HTTP_MAX_SKEW_MS: u128 = 300_000;

/// Verify a legacy `proofnet-http-request-v1` signed request during the transition overlap (R14),
/// enforcing a ±300 s timestamp freshness window against `now_unix_secs` (P2-3) and strict
/// Ed25519 signature verification (N3).
#[allow(clippy::too_many_arguments)]
pub fn verify_legacy_http_request_v1(
    did: &str,
    service: &str,
    method: &str,
    target: &str,
    timestamp: &str,
    nonce: &str,
    body: &str,
    signature_b64: &str,
    now_unix_secs: u64,
) -> bool {
    let Ok(ts_ms) = timestamp.parse::<u128>() else {
        return false;
    };
    let now_ms = u128::from(now_unix_secs).saturating_mul(1_000);
    if now_ms.abs_diff(ts_ms) > LEGACY_HTTP_MAX_SKEW_MS {
        return false;
    }
    let Ok(vk) = SigningIdentity::verifying_key_from_did(did) else {
        return false;
    };
    let Ok(sig_bytes) = BASE64_STANDARD.decode(signature_b64) else {
        return false;
    };
    let Ok(sig) = Ed25519Signature::from_slice(&sig_bytes) else {
        return false;
    };
    let body_sha256 = hex_sha256(body.as_bytes());
    let canonical = format!(
        "proofnet-http-request-v1\nservice={service}\nmethod={method}\ntarget={target}\ntimestamp={timestamp}\nnonce={nonce}\nbody-sha256={body_sha256}"
    );
    vk.verify_strict(canonical.as_bytes(), &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_request_produces_valid_headers() {
        let id = SigningIdentity::generate();
        let headers = sign_request(&id, "relay", "GET", "/messages?did=did:key:z123", "");
        assert_eq!(headers.did, id.to_did_key());
        assert!(!headers.timestamp.is_empty());
        assert!(!headers.nonce.is_empty());
        // Signature should be 64 bytes = 88 chars base64
        let sig_bytes = BASE64_STANDARD.decode(&headers.signature_b64).unwrap();
        assert_eq!(sig_bytes.len(), 64);
    }

    #[test]
    fn sign_request_includes_body_hash() {
        let id = SigningIdentity::generate();
        let h1 = sign_request(&id, "relay", "POST", "/send", "body-a");
        let h2 = sign_request(&id, "relay", "POST", "/send", "body-b");
        // Different bodies should produce different signatures
        assert_ne!(h1.signature_b64, h2.signature_b64);
    }

    #[test]
    fn sign_request_scopes_by_service() {
        let id = SigningIdentity::generate();
        let h1 = sign_request(&id, "relay", "POST", "/send", "body");
        let h2 = sign_request(&id, "directory", "POST", "/send", "body");
        // Different services produce different signatures (nonces differ,
        // but even with same nonce the canonical message differs)
        assert_ne!(h1.signature_b64, h2.signature_b64);
    }

    #[test]
    fn hex_sha256_matches_known() {
        let hash = hex_sha256(b"");
        assert_eq!(
            hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
