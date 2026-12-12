//! Signed attestation primitive — binds an issuer (did:key) to a claim about a subject.
//!
//! Attestations use CBOR as the canonical serialization format (consistent with
//! envelope and UCAN). Signatures are Ed25519 over the CBOR canonical bytes.

pub mod error;
pub mod vc_export;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::identity::keypair::{decode_did_key, SigningIdentity};

pub use error::AttestationError;

/// An attestation binding an issuer to a claim about a subject artifact.
///
/// The `claim_type` field is a free string (not an enum) for extensibility —
/// callers define their own claim vocabulary (e.g. "session-established",
/// "message-delivered", "agent-registered"). Type safety is enforced at the
/// application layer, not the primitive layer.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Attestation {
    /// Attestation format version (currently 1).
    pub version: u8,
    /// Issuer's did:key identifier.
    pub issuer: String,
    /// SHA-256 hash of the subject artifact.
    pub subject_hash: [u8; 32],
    /// Claim type (e.g. "session-established", "message-delivered").
    pub claim_type: String,
    /// Unix timestamp in seconds.
    pub issued_at: u64,
    /// Optional parent attestation hash for chaining.
    pub parent: Option<[u8; 32]>,
    /// Optional structured claim payload (CBOR-encoded by the caller).
    pub payload: Option<Vec<u8>>,
}

impl Attestation {
    /// Deterministic CBOR serialization of this attestation.
    ///
    /// This is the canonical representation used as the signing input.
    /// ciborium produces deterministic output for the same Rust struct
    /// (struct fields serialize in declaration order).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf)
            .expect("CBOR serialization of Attestation should not fail");
        buf
    }

    /// SHA-256 hash of the canonical bytes.
    ///
    /// Used as the `parent` reference in chained attestations and as the
    /// content hash for directory publish/get operations.
    pub fn content_hash(&self) -> [u8; 32] {
        let digest = Sha256::digest(self.canonical_bytes());
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&digest);
        hash
    }
}

/// A signed attestation: attestation data + canonical CBOR bytes + Ed25519 signature.
#[derive(Clone, Debug)]
pub struct SignedAttestation {
    /// The attestation being signed.
    pub attestation: Attestation,
    /// CBOR canonical bytes of the attestation (signing input).
    pub canonical_bytes: Vec<u8>,
    /// Ed25519 signature over `canonical_bytes`.
    pub signature: [u8; 64],
}

impl SignedAttestation {
    /// Sign an attestation with the given identity.
    ///
    /// Serializes to canonical CBOR, signs the bytes, and bundles everything.
    pub fn sign(attestation: Attestation, identity: &SigningIdentity) -> Self {
        let canonical_bytes = attestation.canonical_bytes();
        let sig = identity.sign(&canonical_bytes);
        Self {
            attestation,
            canonical_bytes,
            signature: sig.to_bytes(),
        }
    }

    /// Verify the attestation's signature.
    ///
    /// 1. Re-serializes `attestation` to canonical CBOR
    /// 2. Compares against stored `canonical_bytes` (rejects inconsistency)
    /// 3. Recovers the verifying key from `attestation.issuer` (did:key)
    /// 4. Verifies the Ed25519 signature over the re-computed canonical bytes
    pub fn verify(&self) -> Result<(), AttestationError> {
        // Step 1-2: Recompute and compare canonical bytes
        let recomputed = self.attestation.canonical_bytes();
        if !bool::from(recomputed.ct_eq(&self.canonical_bytes)) {
            return Err(AttestationError::CanonicalMismatch);
        }

        // Step 3: Recover verifying key from issuer DID
        let key_bytes = decode_did_key(&self.attestation.issuer)
            .map_err(|e| AttestationError::InvalidIssuer(e.to_string()))?;
        let verifying_key = VerifyingKey::from_bytes(&key_bytes)
            .map_err(|e| AttestationError::InvalidIssuer(e.to_string()))?;

        // Step 4: Verify signature
        let signature = Signature::from_bytes(&self.signature);
        verifying_key
            .verify(&recomputed, &signature)
            .map_err(|_| AttestationError::SignatureVerificationFailed)
    }

    /// SHA-256 content hash of the attestation (delegates to `Attestation::content_hash()`).
    pub fn content_hash(&self) -> [u8; 32] {
        self.attestation.content_hash()
    }

    /// Serialize to CBOR bytes.
    ///
    /// Format: CBOR map with keys `"canonical_bytes"` (raw CBOR of the
    /// attestation, used as signing input) and `"signature"` (64-byte Ed25519
    /// signature). The canonical bytes are embedded as opaque bytes so
    /// deserialization can verify them without re-serializing.
    pub fn to_cbor(&self) -> Vec<u8> {
        let wire = WireSignedAttestation {
            canonical_bytes: self.canonical_bytes.clone(),
            signature: self.signature.to_vec(),
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&wire, &mut buf)
            .expect("CBOR serialization of SignedAttestation should not fail");
        buf
    }

    /// Deserialize from CBOR bytes.
    ///
    /// **Important:** This does NOT verify the signature. Callers MUST call
    /// [`verify()`](Self::verify) after deserialization to confirm the attestation
    /// is authentic. Skipping verification means accepting unverified data — the
    /// `canonical_bytes` and `signature` are preserved as-is from the wire, which
    /// may be tampered.
    pub fn from_cbor(data: &[u8]) -> Result<Self, AttestationError> {
        let wire: WireSignedAttestation = ciborium::from_reader(data)
            .map_err(|e| AttestationError::DeserializationFailed(e.to_string()))?;

        // Recover attestation from canonical bytes
        let attestation: Attestation = ciborium::from_reader(wire.canonical_bytes.as_slice())
            .map_err(|e| {
                AttestationError::DeserializationFailed(format!(
                    "failed to deserialize attestation from canonical bytes: {e}"
                ))
            })?;

        if wire.signature.len() != 64 {
            return Err(AttestationError::DeserializationFailed(format!(
                "signature must be 64 bytes, got {}",
                wire.signature.len()
            )));
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&wire.signature);

        Ok(Self {
            attestation,
            canonical_bytes: wire.canonical_bytes,
            signature,
        })
    }

    /// Serialize to JSON (base64-encoded signature).
    pub fn to_json(&self) -> String {
        use base64::prelude::*;
        let json = serde_json::json!({
            "attestation": self.attestation,
            "canonical_bytes": BASE64_STANDARD.encode(&self.canonical_bytes),
            "signature": BASE64_STANDARD.encode(self.signature),
        });
        serde_json::to_string(&json).expect("JSON serialization should not fail")
    }

    /// Deserialize from JSON.
    ///
    /// **Important:** This does NOT verify the signature. Callers MUST call
    /// [`verify()`](Self::verify) after deserialization to confirm the attestation
    /// is authentic.
    pub fn from_json(s: &str) -> Result<Self, AttestationError> {
        use base64::prelude::*;
        let value: serde_json::Value = serde_json::from_str(s)
            .map_err(|e| AttestationError::DeserializationFailed(e.to_string()))?;

        let attestation: Attestation = serde_json::from_value(
            value
                .get("attestation")
                .ok_or_else(|| {
                    AttestationError::DeserializationFailed("missing 'attestation' field".into())
                })?
                .clone(),
        )
        .map_err(|e| AttestationError::DeserializationFailed(e.to_string()))?;

        let canonical_b64 = value
            .get("canonical_bytes")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                AttestationError::DeserializationFailed("missing 'canonical_bytes' field".into())
            })?;
        let canonical_bytes = BASE64_STANDARD.decode(canonical_b64).map_err(|e| {
            AttestationError::DeserializationFailed(format!("invalid base64 canonical_bytes: {e}"))
        })?;

        let sig_b64 = value
            .get("signature")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                AttestationError::DeserializationFailed("missing 'signature' field".into())
            })?;
        let sig_bytes = BASE64_STANDARD.decode(sig_b64).map_err(|e| {
            AttestationError::DeserializationFailed(format!("invalid base64 signature: {e}"))
        })?;

        if sig_bytes.len() != 64 {
            return Err(AttestationError::DeserializationFailed(format!(
                "signature must be 64 bytes, got {}",
                sig_bytes.len()
            )));
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&sig_bytes);

        Ok(Self {
            attestation,
            canonical_bytes,
            signature,
        })
    }
}

/// Wire format for CBOR serialization of SignedAttestation.
/// Keeps canonical_bytes as opaque bytes (not re-serialized attestation).
#[derive(Serialize, Deserialize)]
struct WireSignedAttestation {
    canonical_bytes: Vec<u8>,
    signature: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn sample_attestation(identity: &SigningIdentity) -> Attestation {
        Attestation {
            version: 1,
            issuer: identity.to_did_key(),
            subject_hash: [0xAA; 32],
            claim_type: "session-established".to_string(),
            issued_at: now_secs(),
            parent: None,
            payload: None,
        }
    }

    // -- Sign → verify roundtrip --

    #[test]
    fn sign_verify_roundtrip() {
        let identity = SigningIdentity::generate();
        let attestation = sample_attestation(&identity);
        let signed = SignedAttestation::sign(attestation, &identity);
        assert!(signed.verify().is_ok());
    }

    // -- Tampered canonical bytes → verify fails --

    #[test]
    fn tampered_canonical_bytes_rejects() {
        let identity = SigningIdentity::generate();
        let attestation = sample_attestation(&identity);
        let mut signed = SignedAttestation::sign(attestation, &identity);

        // Tamper with canonical bytes
        signed.canonical_bytes[0] ^= 0xFF;
        assert!(matches!(
            signed.verify(),
            Err(AttestationError::CanonicalMismatch)
        ));
    }

    // -- Tampered signature → verify fails --

    #[test]
    fn tampered_signature_rejects() {
        let identity = SigningIdentity::generate();
        let attestation = sample_attestation(&identity);
        let mut signed = SignedAttestation::sign(attestation, &identity);

        // Tamper with signature
        signed.signature[0] ^= 0xFF;
        assert!(matches!(
            signed.verify(),
            Err(AttestationError::SignatureVerificationFailed)
        ));
    }

    // -- Wrong issuer DID → verify fails --

    #[test]
    fn wrong_issuer_rejects() {
        let identity = SigningIdentity::generate();
        let other = SigningIdentity::generate();
        let mut attestation = sample_attestation(&identity);
        // Sign with identity but set issuer to other's DID
        attestation.issuer = other.to_did_key();
        let signed = SignedAttestation::sign(attestation, &identity);

        // Verify will recompute canonical bytes (with other's DID) and try to verify
        // the signature against other's key — should fail because identity signed it
        assert!(signed.verify().is_err());
    }

    // -- CBOR roundtrip --

    #[test]
    fn cbor_roundtrip() {
        let identity = SigningIdentity::generate();
        let attestation = sample_attestation(&identity);
        let signed = SignedAttestation::sign(attestation, &identity);

        let cbor = signed.to_cbor();
        let recovered = SignedAttestation::from_cbor(&cbor).unwrap();

        assert_eq!(recovered.attestation, signed.attestation);
        assert_eq!(recovered.canonical_bytes, signed.canonical_bytes);
        assert_eq!(recovered.signature, signed.signature);
        assert!(recovered.verify().is_ok());
    }

    // -- JSON roundtrip --

    #[test]
    fn json_roundtrip() {
        let identity = SigningIdentity::generate();
        let attestation = sample_attestation(&identity);
        let signed = SignedAttestation::sign(attestation, &identity);

        let json = signed.to_json();
        let recovered = SignedAttestation::from_json(&json).unwrap();

        assert_eq!(recovered.attestation, signed.attestation);
        assert_eq!(recovered.canonical_bytes, signed.canonical_bytes);
        assert_eq!(recovered.signature, signed.signature);
        assert!(recovered.verify().is_ok());
    }

    // -- Parent chaining --

    #[test]
    fn parent_chaining() {
        let identity = SigningIdentity::generate();

        // Create attestation A
        let a = Attestation {
            version: 1,
            issuer: identity.to_did_key(),
            subject_hash: [0x11; 32],
            claim_type: "session-established".to_string(),
            issued_at: now_secs(),
            parent: None,
            payload: None,
        };
        let signed_a = SignedAttestation::sign(a, &identity);
        assert!(signed_a.verify().is_ok());

        // Create attestation B with parent = A's content hash
        let b = Attestation {
            version: 1,
            issuer: identity.to_did_key(),
            subject_hash: [0x22; 32],
            claim_type: "message-delivered".to_string(),
            issued_at: now_secs(),
            parent: Some(signed_a.content_hash()),
            payload: None,
        };
        let signed_b = SignedAttestation::sign(b, &identity);
        assert!(signed_b.verify().is_ok());

        // Verify chain: B's parent matches A's content hash
        assert_eq!(
            signed_b.attestation.parent.unwrap(),
            signed_a.content_hash()
        );
    }

    // -- Empty payload vs populated payload --

    #[test]
    fn empty_payload() {
        let identity = SigningIdentity::generate();
        let attestation = Attestation {
            version: 1,
            issuer: identity.to_did_key(),
            subject_hash: [0; 32],
            claim_type: "test".to_string(),
            issued_at: now_secs(),
            parent: None,
            payload: None,
        };
        let signed = SignedAttestation::sign(attestation, &identity);
        assert!(signed.verify().is_ok());
        assert!(signed.attestation.payload.is_none());
    }

    #[test]
    fn populated_payload() {
        let identity = SigningIdentity::generate();
        let payload_data = b"some structured CBOR payload";
        let attestation = Attestation {
            version: 1,
            issuer: identity.to_did_key(),
            subject_hash: [0; 32],
            claim_type: "test".to_string(),
            issued_at: now_secs(),
            parent: None,
            payload: Some(payload_data.to_vec()),
        };
        let signed = SignedAttestation::sign(attestation, &identity);
        assert!(signed.verify().is_ok());
        assert_eq!(
            signed.attestation.payload.as_deref(),
            Some(payload_data.as_slice())
        );
    }

    // -- Content hash determinism --

    #[test]
    fn content_hash_deterministic() {
        let identity = SigningIdentity::generate();
        let attestation = sample_attestation(&identity);
        let h1 = attestation.content_hash();
        let h2 = attestation.content_hash();
        assert_eq!(h1, h2);
    }

    // -- Different attestations produce different content hashes --

    #[test]
    fn different_attestations_different_hashes() {
        let identity = SigningIdentity::generate();
        let a1 = Attestation {
            version: 1,
            issuer: identity.to_did_key(),
            subject_hash: [0x11; 32],
            claim_type: "type-a".to_string(),
            issued_at: now_secs(),
            parent: None,
            payload: None,
        };
        let a2 = Attestation {
            version: 1,
            issuer: identity.to_did_key(),
            subject_hash: [0x22; 32],
            claim_type: "type-b".to_string(),
            issued_at: now_secs(),
            parent: None,
            payload: None,
        };
        assert_ne!(a1.content_hash(), a2.content_hash());
    }

    // -- Deserialization of garbage --

    #[test]
    fn cbor_garbage_rejects() {
        let result = SignedAttestation::from_cbor(&[0xFF, 0xFE, 0x00]);
        assert!(matches!(
            result,
            Err(AttestationError::DeserializationFailed(_))
        ));
    }

    #[test]
    fn json_garbage_rejects() {
        let result = SignedAttestation::from_json("not json");
        assert!(matches!(
            result,
            Err(AttestationError::DeserializationFailed(_))
        ));
    }

    #[test]
    fn json_missing_fields_rejects() {
        let result = SignedAttestation::from_json("{}");
        assert!(matches!(
            result,
            Err(AttestationError::DeserializationFailed(_))
        ));
    }

    // -- Invalid DID in issuer --

    #[test]
    fn invalid_did_issuer_rejects() {
        let identity = SigningIdentity::generate();
        let mut attestation = sample_attestation(&identity);
        attestation.issuer = "not-a-did".to_string();
        let signed = SignedAttestation::sign(attestation, &identity);
        assert!(matches!(
            signed.verify(),
            Err(AttestationError::InvalidIssuer(_))
        ));
    }
}
