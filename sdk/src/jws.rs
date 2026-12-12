//! Detached JWS (RFC 7515 Appendix F / RFC 9964 / RFC 9864) for A2A Agent Cards.
//!
//! Supports `alg: "ML-DSA-65"` (FIPS 204, empty context) and overlap `alg: "Ed25519"`
//! (with optional `pq_companion` strip-detection marker). Verification operates over
//! the exact caller-supplied payload bytes (typically RFC 8785 JCS bytes) and the
//! exact received `protected` base64url segment — never re-encoded.

use base64::prelude::*;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use layr0_core::identity::{KeyIdMultihash, MlDsa65KeyPair, MlDsa65PublicKey, SigningIdentity};

use crate::error::{Result, SdkError};
use crate::jcs::parse_json_no_duplicate_keys;
use crate::signer::MlDsa65Signer;

/// JWS `alg` value for pure ML-DSA-65 (RFC 9964).
pub const JWS_ALG_ML_DSA_65: &str = "ML-DSA-65";

/// JWS `alg` value for Ed25519 (RFC 9864; replaces deprecated `EdDSA`).
pub const JWS_ALG_ED25519: &str = "Ed25519";

/// Supported detached JWS algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JwsAlg {
    MlDsa65,
    Ed25519,
}

impl JwsAlg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => JWS_ALG_ML_DSA_65,
            Self::Ed25519 => JWS_ALG_ED25519,
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            JWS_ALG_ML_DSA_65 => Ok(Self::MlDsa65),
            JWS_ALG_ED25519 => Ok(Self::Ed25519),
            "EdDSA" => Err(SdkError::Deserialization(
                "JWS alg 'EdDSA' is deprecated; use 'Ed25519' or 'ML-DSA-65'".into(),
            )),
            other => Err(SdkError::Deserialization(format!(
                "unsupported JWS alg '{other}'"
            ))),
        }
    }
}

/// Decoded JWS protected header.
///
/// `deny_unknown_fields` fails closed on unknown protected header parameters
/// (including unsupported `crit` / `b64` extensions per RFC 7515 §4.1.11).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JwsProtectedHeader {
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    /// Strip-detection marker on Ed25519 overlap signatures naming the companion ML-DSA-65 `kid`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_companion: Option<String>,
}

/// Detached JWS entry matching the A2A `AgentCardSignature` object shape.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
pub struct DetachedJws {
    /// Base64url-encoded (no padding) JSON protected header.
    pub protected: String,
    /// Base64url-encoded (no padding) raw signature bytes.
    pub signature: String,
    /// Optional unprotected header metadata (never trusted for algorithm selection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<serde_json::Value>,
}

impl DetachedJws {
    /// Format as RFC 7515 Appendix F compact detached JWS (`<protected>..<signature>`).
    pub fn to_compact_detached(&self) -> String {
        format!("{}..{}", self.protected, self.signature)
    }

    /// Parse from RFC 7515 Appendix F compact detached JWS (`<protected>..<signature>`).
    pub fn from_compact_detached(compact: &str) -> Result<Self> {
        let mut parts = compact.split('.');
        let protected = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SdkError::Deserialization("missing JWS protected segment".into()))?;
        let empty_payload = parts
            .next()
            .ok_or_else(|| SdkError::Deserialization("missing JWS payload separator".into()))?;
        if !empty_payload.is_empty() {
            return Err(SdkError::Deserialization(
                "detached JWS must have an empty middle payload segment".into(),
            ));
        }
        let signature = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SdkError::Deserialization("missing JWS signature segment".into()))?;
        if parts.next().is_some() {
            return Err(SdkError::Deserialization(
                "detached JWS has extra dot-separated segments".into(),
            ));
        }
        Ok(Self {
            protected: protected.to_string(),
            signature: signature.to_string(),
            header: None,
        })
    }

    /// Decode and parse the protected header JSON, rejecting duplicate keys and
    /// unknown header parameters (fail-closed per RFC 7515 §4.1.11).
    pub fn decode_protected(&self) -> Result<JwsProtectedHeader> {
        let bytes = BASE64_URL_SAFE_NO_PAD
            .decode(&self.protected)
            .map_err(|e| SdkError::Deserialization(format!("invalid JWS protected b64url: {e}")))?;
        let raw_str = std::str::from_utf8(&bytes).map_err(|e| {
            SdkError::Deserialization(format!("JWS protected header not UTF-8: {e}"))
        })?;
        let val = parse_json_no_duplicate_keys(raw_str)?;
        serde_json::from_value(val)
            .map_err(|e| SdkError::Deserialization(format!("invalid JWS protected JSON: {e}")))
    }
}

/// Build the exact RFC 7515 §5.1 JWS signing input `ASCII(protected) || '.' || ASCII(b64url(payload))`.
pub fn jws_signing_input(protected_b64: &str, payload: &[u8]) -> Vec<u8> {
    let payload_b64 = BASE64_URL_SAFE_NO_PAD.encode(payload);
    let mut input = Vec::with_capacity(protected_b64.len() + 1 + payload_b64.len());
    input.extend_from_slice(protected_b64.as_bytes());
    input.push(b'.');
    input.extend_from_slice(payload_b64.as_bytes());
    input
}

/// Sign `payload` bytes with ML-DSA-65 (`alg: "ML-DSA-65"`, `kid: base58(multihash(pk))`).
pub fn sign_detached_mldsa65(
    keypair: &MlDsa65KeyPair,
    payload: &[u8],
    typ: Option<&str>,
) -> Result<DetachedJws> {
    sign_detached_mldsa65_with_signer(keypair, payload, typ)
}

/// Hardware-agnostic variant of [`sign_detached_mldsa65`] taking any [`MlDsa65Signer`].
pub fn sign_detached_mldsa65_with_signer(
    signer: &(impl MlDsa65Signer + ?Sized),
    payload: &[u8],
    typ: Option<&str>,
) -> Result<DetachedJws> {
    let header = JwsProtectedHeader {
        alg: JWS_ALG_ML_DSA_65.to_string(),
        kid: Some(signer.key_id().to_base58()),
        typ: typ.map(str::to_string),
        pq_companion: None,
    };
    let header_json = serde_json::to_vec(&header)
        .map_err(|e| SdkError::Serialization(format!("JWS header serialize failed: {e}")))?;
    let protected = BASE64_URL_SAFE_NO_PAD.encode(&header_json);
    let signing_input = jws_signing_input(&protected, payload);
    let sig = signer.sign(&signing_input)?;
    Ok(DetachedJws {
        protected,
        signature: BASE64_URL_SAFE_NO_PAD.encode(sig.as_bytes()),
        header: None,
    })
}

/// Sign `payload` bytes with Ed25519 (`alg: "Ed25519"`), optionally binding a `pq_companion`
/// ML-DSA-65 `kid` into the protected header for strip-detection during overlap.
pub fn sign_detached_ed25519(
    identity: &SigningIdentity,
    payload: &[u8],
    typ: Option<&str>,
    pq_companion: Option<KeyIdMultihash>,
) -> Result<DetachedJws> {
    let kid = KeyIdMultihash::from_raw_public_key_bytes(identity.verifying_key_bytes()).to_base58();
    let header = JwsProtectedHeader {
        alg: JWS_ALG_ED25519.to_string(),
        kid: Some(kid),
        typ: typ.map(str::to_string),
        pq_companion: pq_companion.map(|k| k.to_base58()),
    };
    let header_json = serde_json::to_vec(&header)
        .map_err(|e| SdkError::Serialization(format!("JWS header serialize failed: {e}")))?;
    let protected = BASE64_URL_SAFE_NO_PAD.encode(&header_json);
    let signing_input = jws_signing_input(&protected, payload);
    let sig = identity.sign(&signing_input);
    Ok(DetachedJws {
        protected,
        signature: BASE64_URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        header: None,
    })
}

/// Verify a single detached ML-DSA-65 JWS over verbatim `payload` bytes.
pub fn verify_detached_mldsa65(
    jws: &DetachedJws,
    payload: &[u8],
    pk: &MlDsa65PublicKey,
) -> Result<KeyIdMultihash> {
    let hdr = jws.decode_protected()?;
    if JwsAlg::parse(&hdr.alg)? != JwsAlg::MlDsa65 {
        return Err(SdkError::SignatureVerificationFailed);
    }
    let derived_kid = pk.key_id();
    if let Some(kid_str) = hdr.kid.as_deref() {
        let parsed = KeyIdMultihash::from_base58(kid_str)
            .map_err(|_| SdkError::SignatureVerificationFailed)?;
        if !parsed.matches_public_key(pk) {
            return Err(SdkError::SignatureVerificationFailed);
        }
    }
    let sig_bytes = BASE64_URL_SAFE_NO_PAD
        .decode(&jws.signature)
        .map_err(|_| SdkError::SignatureVerificationFailed)?;
    let signing_input = jws_signing_input(&jws.protected, payload);
    pk.verify_slice(&signing_input, &sig_bytes)
        .map_err(|_| SdkError::SignatureVerificationFailed)?;
    Ok(derived_kid)
}

/// Verify a single detached Ed25519 JWS over verbatim `payload` bytes.
///
/// Returns `Ok(pq_companion_kid)` if valid; callers performing dual-sign verification
/// MUST enforce that any returned `pq_companion` (or issuer ML-DSA key) has a verified
/// ML-DSA-65 JWS alongside it.
pub fn verify_detached_ed25519(
    jws: &DetachedJws,
    payload: &[u8],
    vk: &VerifyingKey,
) -> Result<Option<KeyIdMultihash>> {
    let hdr = jws.decode_protected()?;
    if JwsAlg::parse(&hdr.alg)? != JwsAlg::Ed25519 {
        return Err(SdkError::SignatureVerificationFailed);
    }
    if let Some(kid_str) = hdr.kid.as_deref() {
        let parsed = KeyIdMultihash::from_base58(kid_str)
            .map_err(|_| SdkError::SignatureVerificationFailed)?;
        if !parsed.matches_raw_bytes(vk.as_bytes()) {
            return Err(SdkError::SignatureVerificationFailed);
        }
    }
    let pq_companion = match hdr.pq_companion.as_deref() {
        Some(s) => Some(
            KeyIdMultihash::from_base58(s).map_err(|_| SdkError::SignatureVerificationFailed)?,
        ),
        None => None,
    };
    let sig_bytes = BASE64_URL_SAFE_NO_PAD
        .decode(&jws.signature)
        .map_err(|_| SdkError::SignatureVerificationFailed)?;
    let sig = Ed25519Signature::from_slice(&sig_bytes)
        .map_err(|_| SdkError::SignatureVerificationFailed)?;
    let signing_input = jws_signing_input(&jws.protected, payload);
    vk.verify_strict(&signing_input, &sig)
        .map_err(|_| SdkError::SignatureVerificationFailed)?;
    Ok(pq_companion)
}
