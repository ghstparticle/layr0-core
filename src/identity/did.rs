//! W3C DID Core v1.1 Document resolution for the `did:key` method.
//!
//! Constructs a conformant DID Document from a `did:key:z6Mk...` string.
//! The document includes:
//! - Ed25519 verificationMethod (Multikey type)
//! - authentication and assertionMethod references
//! - X25519 keyAgreement (derived from Ed25519 public key)
//!
//! @context follows the did:key method spec v0.9 examples:
//! `["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"]`
//!
//! This uses the established DID Core v1.0-era context + Multikey vocabulary,
//! which is what most deployed did:key implementations use today. When DID Core
//! v1.1 finalizes a merged context URL, this can be updated.
//! See: https://w3c-ccg.github.io/did-key-spec/ (Section 3.1)

use curve25519_dalek::edwards::CompressedEdwardsY;
use serde::{Deserialize, Serialize};

use crate::error::{ProofNetError, Result};
use crate::identity::keypair::{decode_did_key, VerifyingKeyAny};

/// W3C DID Document for the did:key method (DID Core v1.1 conformant).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DidDocument {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    pub id: String,
    #[serde(rename = "verificationMethod")]
    pub verification_method: Vec<VerificationMethod>,
    pub authentication: Vec<String>,
    #[serde(rename = "assertionMethod")]
    pub assertion_method: Vec<String>,
    #[serde(rename = "keyAgreement")]
    pub key_agreement: Vec<KeyAgreementMethod>,
}

/// Ed25519 verification method using the Multikey type.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerificationMethod {
    pub id: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub controller: String,
    #[serde(rename = "publicKeyMultibase")]
    pub public_key_multibase: String,
}

/// X25519 key agreement method using the Multikey type.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyAgreementMethod {
    pub id: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub controller: String,
    #[serde(rename = "publicKeyMultibase")]
    pub public_key_multibase: String,
}

/// Resolve a `did:key:z6Mk...` string to a W3C DID Document.
///
/// The DID Document is constructed on-demand (not stored). The `did:key`
/// string remains the identity primitive everywhere in layr0-core.
///
/// Only Ed25519 keys (multicodec prefix 0xed01) are supported. Other key
/// types return an error.
pub fn resolve_did_key(did: &str) -> Result<DidDocument> {
    // Decode and validate the Ed25519 public key
    let ed25519_bytes = decode_did_key(did)?;

    // Extract the multibase-encoded key suffix for fragment construction
    // did:key:z6Mk... → fragment is "z6Mk..." (the part after "did:key:")
    let multibase_key = did
        .strip_prefix("did:key:")
        .ok_or_else(|| ProofNetError::Config(format!("invalid did:key format: {did}")))?;

    // Ed25519 verification method ID: did:key:z...#z...
    let ed25519_vm_id = format!("{}#{}", did, multibase_key);

    // Derive X25519 public key from Ed25519 public key
    // Uses the standard Edwards→Montgomery conversion
    let compressed = CompressedEdwardsY::from_slice(&ed25519_bytes)
        .map_err(|e| ProofNetError::Config(format!("invalid Ed25519 point: {e}")))?;
    let edwards_point = compressed
        .decompress()
        .ok_or_else(|| ProofNetError::Config("Ed25519 point decompression failed".into()))?;
    let montgomery = edwards_point.to_montgomery();
    let x25519_bytes = montgomery.to_bytes();

    // Encode X25519 key as multibase. Multicodec code point for X25519-pub
    // is 0xec (236 decimal), which encodes as unsigned varint bytes [0xec, 0x01].
    let mut x25519_prefixed = Vec::with_capacity(2 + 32);
    x25519_prefixed.push(0xec); // unsigned varint byte 1 (low 7 bits + continuation)
    x25519_prefixed.push(0x01); // unsigned varint byte 2 (high bits)
    x25519_prefixed.extend_from_slice(&x25519_bytes);
    let x25519_multibase = format!("z{}", bs58::encode(&x25519_prefixed).into_string());

    // X25519 key agreement method ID: did:key:z...#<x25519-multibase>
    let x25519_vm_id = format!("{}#{}", did, x25519_multibase);

    // Ed25519 public key multibase — reuse the DID suffix which is already
    // multibase-encoded (z-prefix + base58btc of multicodec-prefixed key bytes)
    let ed25519_multibase = multibase_key.to_string();

    Ok(DidDocument {
        // DID Core v1.0-era context + Multikey vocabulary
        // Matches did:key method spec v0.9 examples
        context: vec![
            "https://www.w3.org/ns/did/v1".to_string(),
            "https://w3id.org/security/multikey/v1".to_string(),
        ],
        id: did.to_string(),
        verification_method: vec![VerificationMethod {
            id: ed25519_vm_id.clone(),
            type_: "Multikey".to_string(),
            controller: did.to_string(),
            public_key_multibase: ed25519_multibase,
        }],
        authentication: vec![ed25519_vm_id.clone()],
        assertion_method: vec![ed25519_vm_id],
        key_agreement: vec![KeyAgreementMethod {
            id: x25519_vm_id,
            type_: "Multikey".to_string(),
            controller: did.to_string(),
            public_key_multibase: x25519_multibase,
        }],
    })
}

/// Resolve a `did:key:z...` string using algorithm-agile multicodec dispatch
/// (`0xed` Ed25519 or `0x1211` ML-DSA-65).
///
/// Rejects P-384 (`0x1201`) and every other multicodec code. For ML-DSA-65
/// keys, no `keyAgreement` key is derived because ML-DSA-65 is signing-only.
pub fn resolve_did_key_any(did: &str) -> Result<DidDocument> {
    let key = VerifyingKeyAny::from_did_key(did)?;
    match key {
        VerifyingKeyAny::Ed25519(_) => resolve_did_key(did),
        VerifyingKeyAny::MlDsa65(_) => {
            let multibase_key = did
                .strip_prefix("did:key:")
                .ok_or_else(|| ProofNetError::Config(format!("invalid did:key format: {did}")))?;
            let vm_id = format!("{did}#{multibase_key}");
            Ok(DidDocument {
                context: vec![
                    "https://www.w3.org/ns/did/v1".to_string(),
                    "https://w3id.org/security/multikey/v1".to_string(),
                ],
                id: did.to_string(),
                verification_method: vec![VerificationMethod {
                    id: vm_id.clone(),
                    type_: "Multikey".to_string(),
                    controller: did.to_string(),
                    public_key_multibase: multibase_key.to_string(),
                }],
                authentication: vec![vm_id.clone()],
                assertion_method: vec![vm_id],
                key_agreement: vec![],
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::keypair::{ed25519_public_to_x25519, SigningIdentity};

    #[test]
    fn resolve_produces_valid_context() {
        let identity = SigningIdentity::generate();
        let did = identity.to_did_key();
        let doc = resolve_did_key(&did).unwrap();

        assert_eq!(doc.context.len(), 2);
        assert_eq!(doc.context[0], "https://www.w3.org/ns/did/v1");
        assert_eq!(doc.context[1], "https://w3id.org/security/multikey/v1");
    }

    #[test]
    fn verification_method_type_is_multikey() {
        let identity = SigningIdentity::generate();
        let did = identity.to_did_key();
        let doc = resolve_did_key(&did).unwrap();

        assert_eq!(doc.verification_method.len(), 1);
        assert_eq!(doc.verification_method[0].type_, "Multikey");
    }

    #[test]
    fn ed25519_key_roundtrip() {
        let identity = SigningIdentity::generate();
        let did = identity.to_did_key();
        let doc = resolve_did_key(&did).unwrap();

        // The publicKeyMultibase is the multibase-encoded Ed25519 key
        let multibase = &doc.verification_method[0].public_key_multibase;
        assert!(multibase.starts_with('z'), "multibase must start with 'z'");

        // Decode and verify it matches the original key
        let decoded = bs58::decode(&multibase[1..]).into_vec().unwrap();
        assert_eq!(decoded.len(), 34); // 2-byte multicodec prefix + 32-byte key
        assert_eq!(decoded[0], 0xed);
        assert_eq!(decoded[1], 0x01);
        assert_eq!(&decoded[2..], identity.verifying_key_bytes());
    }

    #[test]
    fn x25519_derivation_matches() {
        let identity = SigningIdentity::generate();
        let did = identity.to_did_key();
        let doc = resolve_did_key(&did).unwrap();

        // Extract X25519 key from key agreement
        assert_eq!(doc.key_agreement.len(), 1);
        let x25519_multibase = &doc.key_agreement[0].public_key_multibase;
        assert!(x25519_multibase.starts_with('z'));

        let decoded = bs58::decode(&x25519_multibase[1..]).into_vec().unwrap();
        assert_eq!(decoded.len(), 34);
        assert_eq!(decoded[0], 0xec); // X25519 multicodec
        assert_eq!(decoded[1], 0x01);

        // Compare with the standard Ed25519→X25519 conversion
        let expected_x25519 = ed25519_public_to_x25519(identity.verifying_key_bytes())
            .expect("conversion should succeed");
        assert_eq!(&decoded[2..], &expected_x25519);
    }

    #[test]
    fn invalid_did_rejects() {
        let result = resolve_did_key("not-a-did");
        assert!(result.is_err());
    }

    #[test]
    fn non_ed25519_multicodec_rejects() {
        // Construct a did:key with a non-Ed25519 prefix (e.g. 0x1234)
        let mut fake_key = vec![0x12, 0x34];
        fake_key.extend_from_slice(&[0u8; 32]);
        let fake_multibase = format!("z{}", bs58::encode(&fake_key).into_string());
        let fake_did = format!("did:key:{fake_multibase}");
        let result = resolve_did_key(&fake_did);
        assert!(result.is_err());
    }

    #[test]
    fn document_id_matches_did() {
        let identity = SigningIdentity::generate();
        let did = identity.to_did_key();
        let doc = resolve_did_key(&did).unwrap();
        assert_eq!(doc.id, did);
    }

    #[test]
    fn vm_id_uses_did_fragment_convention() {
        let identity = SigningIdentity::generate();
        let did = identity.to_did_key();
        let doc = resolve_did_key(&did).unwrap();

        let multibase_key = did.strip_prefix("did:key:").unwrap();
        let expected_id = format!("{}#{}", did, multibase_key);
        assert_eq!(doc.verification_method[0].id, expected_id);
        assert_eq!(doc.authentication[0], expected_id);
        assert_eq!(doc.assertion_method[0], expected_id);
    }

    #[test]
    fn controller_is_did() {
        let identity = SigningIdentity::generate();
        let did = identity.to_did_key();
        let doc = resolve_did_key(&did).unwrap();

        assert_eq!(doc.verification_method[0].controller, did);
        assert_eq!(doc.key_agreement[0].controller, did);
    }

    #[test]
    fn json_serialization_roundtrip() {
        let identity = SigningIdentity::generate();
        let did = identity.to_did_key();
        let doc = resolve_did_key(&did).unwrap();

        let json = serde_json::to_string_pretty(&doc).unwrap();
        let deserialized: DidDocument = serde_json::from_str(&json).unwrap();
        assert_eq!(doc, deserialized);
    }
}
