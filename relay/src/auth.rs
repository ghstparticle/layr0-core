//! Strict RFC 9421 ML-DSA-65 (`sig2`) + `did:webvh` HTTP request authenticator.

use std::sync::Arc;

use http::{HeaderMap, Method, Uri};
use layr0_core::identity::KeyIdMultihash;
use layr0_sdk::cose::IssuerKeySet;
use layr0_sdk::httpsig::{
    parse_signature_input, verify_http_request, HttpRequestComponents, HEADER_LAYR0_DID,
    HTTPSIG_ALG_ML_DSA_65, HTTPSIG_MAX_CLOCK_SKEW_SECS, HTTPSIG_MAX_NONCE_LEN,
    HTTPSIG_MAX_REQUEST_TTL_SECS, HTTPSIG_MIN_NONCE_LEN,
};
use layr0_sdk::webvh::ParsedWebvhDid;

use crate::config::{RelayConfig, MAX_DID_LEN};
use crate::did_resolver::DidResolver;
use crate::error::RelayError;
use crate::store::RelayStore;

/// Authenticated caller identity extracted from a verified RFC 9421 `sig2` request.
#[derive(Clone, Debug)]
pub struct AuthenticatedCaller {
    pub did: String,
    pub mldsa65_kid: KeyIdMultihash,
}

/// Authenticate an inbound HTTP request via RFC 9421 ML-DSA-65 (`sig2`), `did:webvh`
/// log resolution, deactivation check, allowlist enforcement, and atomic nonce replay rejection.
pub async fn authenticate_request(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    raw_body: &[u8],
    config: &RelayConfig,
    did_resolver: &DidResolver,
    store: &RelayStore,
) -> Result<AuthenticatedCaller, RelayError> {
    let caller_did = require_single_header(headers, HEADER_LAYR0_DID)?;
    let sig_input = require_single_header(headers, "signature-input")?;
    let sig_header = require_single_header(headers, "signature")?;
    let _content_digest = require_single_header(headers, "content-digest")?;
    let _date = require_single_header(headers, "date")?;

    // Enforce hard DID length cap BEFORE parsing, allowlist lookup, or storage (R2-P2-E).
    if caller_did.len() > MAX_DID_LEN {
        return Err(RelayError::Unauthorized(
            "layr0-did exceeds maximum allowed length".to_string(),
        ));
    }

    // Validate caller DID syntax before any allowlist or network check.
    ParsedWebvhDid::parse(caller_did)
        .map_err(|_| RelayError::Unauthorized("invalid layr0-did header".to_string()))?;

    // Enforce optional operator allowlist BEFORE any outbound DID resolution or crypto (P1-1).
    if !config.is_did_allowed(caller_did) {
        return Err(RelayError::Forbidden(
            "caller DID is not permitted by relay allowlist".to_string(),
        ));
    }

    let target_uri = reconstruct_target_uri(uri, headers, config.public_url.as_deref())?;

    let parsed_inputs = parse_signature_input(sig_input)
        .map_err(|e| RelayError::Unauthorized(format!("malformed Signature-Input: {e}")))?;

    let sig2 = parsed_inputs
        .get("sig2")
        .ok_or_else(|| RelayError::Unauthorized("missing required RFC 9421 'sig2'".to_string()))?;

    if sig2.alg.as_deref() != Some(HTTPSIG_ALG_ML_DSA_65) {
        return Err(RelayError::Unauthorized(
            "sig2 must specify alg=\"ml-dsa-65\"".to_string(),
        ));
    }

    for required_comp in [
        "@method",
        "@target-uri",
        "content-digest",
        "date",
        HEADER_LAYR0_DID,
    ] {
        if !sig2
            .covered_components
            .iter()
            .any(|c| c.eq_ignore_ascii_case(required_comp))
        {
            return Err(RelayError::Unauthorized(format!(
                "sig2 must cover '{required_comp}'"
            )));
        }
    }

    let now_before_fetch = config.clock.now_unix_secs();
    let created = sig2
        .created
        .ok_or_else(|| RelayError::Unauthorized("sig2 missing created parameter".to_string()))?;
    let expires = sig2
        .expires
        .ok_or_else(|| RelayError::Unauthorized("sig2 missing expires parameter".to_string()))?;
    if expires < created || expires.saturating_sub(created) > HTTPSIG_MAX_REQUEST_TTL_SECS {
        return Err(RelayError::Unauthorized(
            "sig2 validity window exceeds maximum allowed TTL".to_string(),
        ));
    }
    if created > now_before_fetch.saturating_add(HTTPSIG_MAX_CLOCK_SKEW_SECS) {
        return Err(RelayError::Unauthorized(
            "sig2 created timestamp is too far in the future".to_string(),
        ));
    }
    if now_before_fetch > expires {
        return Err(RelayError::Unauthorized("sig2 has expired".to_string()));
    }

    let nonce = sig2
        .nonce
        .as_deref()
        .ok_or_else(|| RelayError::Unauthorized("sig2 missing nonce parameter".to_string()))?;
    if !(HTTPSIG_MIN_NONCE_LEN..=HTTPSIG_MAX_NONCE_LEN).contains(&nonce.len())
        || !nonce.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(RelayError::Unauthorized(
            "sig2 nonce must be 8..=128 visible ASCII characters".to_string(),
        ));
    }

    let keyid_str = sig2
        .keyid
        .as_deref()
        .ok_or_else(|| RelayError::Unauthorized("sig2 missing keyid parameter".to_string()))?;
    let kid = KeyIdMultihash::from_base58(keyid_str)
        .map_err(|_| RelayError::Unauthorized("invalid sig2 keyid multihash".to_string()))?;

    // Resolve caller's `did:webvh` log WITHOUT inserting into cache yet (P1-1).
    let mut resolved = did_resolver.resolve_without_caching(caller_did).await?;
    // The caller may have rotated its keys since its log was cached.
    if resolved.from_cache
        && !resolved.identity.deactivated
        && resolved.identity.find_active_mldsa65(&kid).is_none()
    {
        if let Some(fresh) = did_resolver.refresh_cached(caller_did).await? {
            resolved = fresh;
        }
    }
    if resolved.identity.deactivated {
        return Err(RelayError::Forbidden(
            "caller did:webvh is deactivated".to_string(),
        ));
    }

    let Some(active_pk) = resolved.identity.find_active_mldsa65(&kid).cloned() else {
        return Err(RelayError::Unauthorized(
            "sig2 keyid is not an active key in caller did:webvh".to_string(),
        ));
    };

    let issuer_keys = IssuerKeySet {
        mldsa65: Some(active_pk),
        ed25519: resolved.identity.current_ed25519_key,
    };

    // Build HttpRequestComponents, rejecting duplicate values for any covered HTTP header.
    let mut components = HttpRequestComponents::new(method.as_str(), &target_uri);
    for (name, _) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        let all: Vec<_> = headers.get_all(name).iter().collect();
        if all.len() == 1 {
            if let Ok(val) = all[0].to_str() {
                components = components.with_header(&lower, val);
            }
        }
    }
    for params in parsed_inputs.values() {
        for comp in &params.covered_components {
            if !comp.starts_with('@') {
                let val = require_single_header(headers, comp)?;
                components = components.with_header(comp, val);
            }
        }
    }

    let now_after_fetch = config.clock.now_unix_secs();

    let verified = verify_http_request(
        &components,
        raw_body,
        sig_input,
        sig_header,
        &issuer_keys,
        now_after_fetch,
        true,
    )
    .map_err(|_| RelayError::Unauthorized("RFC 9421 signature verification failed".to_string()))?;

    if !verified.sig2_verified() {
        return Err(RelayError::Unauthorized(
            "RFC 9421 ML-DSA-65 sig2 verification required".to_string(),
        ));
    }

    // Only commit the compact DID identity into the LRU cache AFTER authentication succeeds (P1-1).
    if !resolved.from_cache {
        did_resolver.cache_insert(Arc::clone(&resolved.identity));
    }

    // Atomically re-check `tx_now <= expires` inside SQLite BEGIN IMMEDIATE and record nonce (P2-4).
    store
        .record_nonce(
            caller_did.to_string(),
            nonce.to_string(),
            expires,
            Arc::clone(&config.clock),
        )
        .await?;

    Ok(AuthenticatedCaller {
        did: caller_did.to_string(),
        mldsa65_kid: kid,
    })
}

fn require_single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, RelayError> {
    let mut values = headers.get_all(name).iter();
    let first = values
        .next()
        .ok_or_else(|| RelayError::Unauthorized(format!("missing required header '{name}'")))?;
    if values.next().is_some() {
        return Err(RelayError::Unauthorized(format!(
            "duplicate header '{name}' is forbidden"
        )));
    }
    let val = first
        .to_str()
        .map_err(|_| RelayError::Unauthorized(format!("header '{name}' is not valid UTF-8")))?
        .trim();
    if val.is_empty() {
        return Err(RelayError::Unauthorized(format!(
            "header '{name}' must not be empty"
        )));
    }
    if val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(RelayError::Unauthorized(format!(
            "header '{name}' contains forbidden control characters"
        )));
    }
    Ok(val)
}

fn reconstruct_target_uri(
    uri: &Uri,
    headers: &HeaderMap,
    public_url: Option<&str>,
) -> Result<String, RelayError> {
    let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

    if let Some(origin) = public_url {
        return Ok(format!("{origin}{path_and_query}"));
    }

    let host = require_single_header(headers, "host")?;
    if host.contains('/') || host.contains('@') || host.contains(char::is_whitespace) {
        return Err(RelayError::BadRequest("invalid Host header".to_string()));
    }
    Ok(format!("http://{host}{path_and_query}"))
}
