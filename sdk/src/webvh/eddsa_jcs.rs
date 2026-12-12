//! W3C Data Integrity `eddsa-jcs-2022` cryptosuite for `did:webvh` v1.0 log and witness proofs.
//!
//! Per Q1=A and `did:webvh` v1.0:
//! - Log-entry and witness proofs MUST use `type = "DataIntegrityProof"`,
//!   `cryptosuite = "eddsa-jcs-2022"`, and `proofPurpose = "assertionMethod"`.
//! - Any absent, mismatched, or other cryptosuite (e.g. `ecdsa-jcs-2019`) is
//!   rejected even if its signature is structurally valid.
//! - Update keys are wrapped in [`PreRotatedUpdateKey`] whose signing method
//!   consumes `self` by value, making key reuse across log entries impossible.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use layr0_core::identity::keypair::decode_did_key;
use layr0_core::identity::SigningIdentity;

use crate::error::{Result, SdkError};
use crate::jcs::canonicalize_value;
use crate::webvh::scid::compute_next_key_hash;

/// Mandatory Data Integrity proof type.
pub const DI_PROOF_TYPE: &str = "DataIntegrityProof";

/// Mandatory cryptosuite for `did:webvh:1.0` log and witness proofs.
pub const DI_CRYPTOSUITE_EDDSA_JCS_2022: &str = "eddsa-jcs-2022";

/// Mandatory proof purpose for `did:webvh:1.0` log entries.
pub const DI_PROOF_PURPOSE_ASSERTION: &str = "assertionMethod";

/// Hard length bound for a `z`-prefixed base58btc Ed25519 signature (`proofValue`).
///
/// A 64-byte Ed25519 signature encodes to <= 89 multibase characters. Rejecting
/// oversized inputs before `bs58::decode` prevents $O(N^2)$ CPU exhaustion.
pub const MAX_ED25519_PROOF_VALUE_LEN: usize = 128;

/// Single-use pre-rotated Ed25519 update key for `did:webvh` v1.0 (Q1=A).
///
/// Consumed by value when signing a log entry (`consume_to_sign`), preventing
/// accidental reuse of a revealed update key across subsequent log entries.
pub struct PreRotatedUpdateKey {
    identity: SigningIdentity,
}

impl std::fmt::Debug for PreRotatedUpdateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreRotatedUpdateKey")
            .field("multikey", &self.multikey())
            .finish_non_exhaustive()
    }
}

impl PreRotatedUpdateKey {
    /// Generate a fresh single-use Ed25519 update keypair.
    pub fn generate() -> Self {
        Self {
            identity: SigningIdentity::generate(),
        }
    }

    /// Construct from an existing [`SigningIdentity`] (e.g., deterministic tests or restored custody).
    pub fn from_signing_identity(identity: SigningIdentity) -> Self {
        Self { identity }
    }

    /// Return the `z6Mk...` base58btc Ed25519 Multikey string.
    pub fn multikey(&self) -> String {
        let did = self.identity.to_did_key();
        did.strip_prefix("did:key:").unwrap_or(&did).to_string()
    }

    /// Return the `did:key:z6Mk...#z6Mk...` verificationMethod URI.
    pub fn verification_method(&self) -> String {
        let mk = self.multikey();
        format!("did:key:{mk}#{mk}")
    }

    /// Compute the pre-rotation commitment hash (`nextKeyHashes` element) for this key.
    pub fn next_key_hash(&self) -> String {
        compute_next_key_hash(&self.multikey())
    }

    /// Consume this single-use update key to sign a `did:webvh` document with `eddsa-jcs-2022`.
    pub fn consume_to_sign(
        self,
        document_without_proof: &Value,
        created_iso8601: &str,
    ) -> Result<DataIntegrityProof> {
        sign_eddsa_jcs_2022(&self.identity, document_without_proof, created_iso8601)
    }
}

/// W3C Data Integrity Proof JSON object.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataIntegrityProof {
    #[serde(rename = "type")]
    pub type_: String,
    pub cryptosuite: String,
    #[serde(rename = "verificationMethod")]
    pub verification_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(rename = "proofPurpose")]
    pub proof_purpose: String,
    #[serde(rename = "proofValue")]
    pub proof_value: String,
}

/// Compute the 64-byte W3C Data Integrity `eddsa-jcs-2022` hash input:
/// `SHA-256(JCS(proof_options_without_proofValue)) || SHA-256(JCS(document_without_proof))`.
pub fn eddsa_jcs_2022_hash_data(
    document_without_proof: &Value,
    proof_options_without_value: &Value,
) -> Result<[u8; 64]> {
    let proof_jcs = canonicalize_value(proof_options_without_value)?;
    let doc_jcs = canonicalize_value(document_without_proof)?;

    let proof_hash = Sha256::digest(&proof_jcs);
    let doc_hash = Sha256::digest(&doc_jcs);

    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&proof_hash);
    out[32..].copy_from_slice(&doc_hash);
    Ok(out)
}

/// Sign `document_without_proof` using `eddsa-jcs-2022`.
pub fn sign_eddsa_jcs_2022(
    identity: &SigningIdentity,
    document_without_proof: &Value,
    created_iso8601: &str,
) -> Result<DataIntegrityProof> {
    let did = identity.to_did_key();
    let mk = did.strip_prefix("did:key:").unwrap_or(&did);
    let vm = format!("{did}#{mk}");

    let mut opts = Map::new();
    opts.insert("type".into(), Value::String(DI_PROOF_TYPE.into()));
    opts.insert(
        "cryptosuite".into(),
        Value::String(DI_CRYPTOSUITE_EDDSA_JCS_2022.into()),
    );
    opts.insert("verificationMethod".into(), Value::String(vm.clone()));
    opts.insert("created".into(), Value::String(created_iso8601.into()));
    opts.insert(
        "proofPurpose".into(),
        Value::String(DI_PROOF_PURPOSE_ASSERTION.into()),
    );

    let hash_data = eddsa_jcs_2022_hash_data(document_without_proof, &Value::Object(opts))?;
    let sig = identity.sign(&hash_data);
    let proof_value = format!("z{}", bs58::encode(sig.to_bytes()).into_string());

    Ok(DataIntegrityProof {
        type_: DI_PROOF_TYPE.to_string(),
        cryptosuite: DI_CRYPTOSUITE_EDDSA_JCS_2022.to_string(),
        verification_method: vm,
        created: Some(created_iso8601.to_string()),
        proof_purpose: DI_PROOF_PURPOSE_ASSERTION.to_string(),
        proof_value,
    })
}

/// Extract the Ed25519 multikey string (`z6Mk...`) from a `verificationMethod` reference
/// (`did:key:z6Mk...#z6Mk...`, `did:key:z6Mk...`, or bare `z6Mk...`).
pub fn extract_ed25519_multikey(verification_method: &str) -> Result<(String, VerifyingKey)> {
    let multikey = if let Some(rest) = verification_method.strip_prefix("did:key:") {
        match rest.split_once('#') {
            Some((left, right)) => {
                if left != right {
                    return Err(SdkError::Deserialization(format!(
                        "did:key verificationMethod fragment mismatch: {verification_method}"
                    )));
                }
                left
            }
            None => rest,
        }
    } else if verification_method.starts_with('z') {
        verification_method
    } else {
        return Err(SdkError::Deserialization(format!(
            "unsupported did:webvh verificationMethod '{verification_method}'"
        )));
    };

    let did = format!("did:key:{multikey}");
    let raw = decode_did_key(&did)
        .map_err(|e| SdkError::Deserialization(format!("invalid Ed25519 multikey: {e}")))?;
    let vk = VerifyingKey::from_bytes(&raw)
        .map_err(|e| SdkError::Deserialization(format!("invalid Ed25519 key bytes: {e}")))?;
    Ok((multikey.to_string(), vk))
}

/// Verify a raw JSON `proof_val` as an `eddsa-jcs-2022` Data Integrity Proof over
/// `document_without_proof`, returning the verified signer's Ed25519 multikey (`z6Mk...`).
///
/// Strictly enforces:
/// - `type == "DataIntegrityProof"`
/// - `cryptosuite == "eddsa-jcs-2022"` (rejects `ecdsa-jcs-2019` and all other suites)
/// - `proofPurpose == "assertionMethod"`
/// - Valid multibase `z` base58btc 64-byte Ed25519 signature over the JCS hash data.
pub fn verify_eddsa_jcs_2022_proof(
    document_without_proof: &Value,
    proof_val: &Value,
) -> Result<String> {
    let proof_obj = proof_val.as_object().ok_or_else(|| {
        SdkError::Deserialization("Data Integrity proof must be an object".into())
    })?;

    let proof_type = proof_obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| SdkError::Deserialization("proof missing 'type'".into()))?;
    if proof_type != DI_PROOF_TYPE {
        return Err(SdkError::Deserialization(format!(
            "invalid proof type '{proof_type}' (expected '{DI_PROOF_TYPE}')"
        )));
    }

    let cryptosuite = proof_obj
        .get("cryptosuite")
        .and_then(Value::as_str)
        .ok_or_else(|| SdkError::Deserialization("proof missing 'cryptosuite'".into()))?;
    if cryptosuite != DI_CRYPTOSUITE_EDDSA_JCS_2022 {
        return Err(SdkError::Deserialization(format!(
            "rejected non-conformant cryptosuite '{cryptosuite}' (did:webvh:1.0 requires '{DI_CRYPTOSUITE_EDDSA_JCS_2022}')"
        )));
    }

    let purpose = proof_obj
        .get("proofPurpose")
        .and_then(Value::as_str)
        .ok_or_else(|| SdkError::Deserialization("proof missing 'proofPurpose'".into()))?;
    if purpose != DI_PROOF_PURPOSE_ASSERTION {
        return Err(SdkError::Deserialization(format!(
            "invalid proofPurpose '{purpose}' (expected '{DI_PROOF_PURPOSE_ASSERTION}')"
        )));
    }

    let vm = proof_obj
        .get("verificationMethod")
        .and_then(Value::as_str)
        .ok_or_else(|| SdkError::Deserialization("proof missing 'verificationMethod'".into()))?;
    let (multikey, vk) = extract_ed25519_multikey(vm)?;

    let proof_value = proof_obj
        .get("proofValue")
        .and_then(Value::as_str)
        .ok_or_else(|| SdkError::Deserialization("proof missing 'proofValue'".into()))?;
    if proof_value.len() > MAX_ED25519_PROOF_VALUE_LEN {
        return Err(SdkError::Deserialization(format!(
            "proofValue exceeds maximum length of {MAX_ED25519_PROOF_VALUE_LEN} chars (got {})",
            proof_value.len()
        )));
    }
    let sig_b58 = proof_value.strip_prefix('z').ok_or_else(|| {
        SdkError::Deserialization("proofValue must use multibase 'z' (base58btc)".into())
    })?;
    let sig_bytes = bs58::decode(sig_b58)
        .into_vec()
        .map_err(|e| SdkError::Deserialization(format!("invalid base58 in proofValue: {e}")))?;
    let sig =
        Signature::from_slice(&sig_bytes).map_err(|_| SdkError::SignatureVerificationFailed)?;

    // Build proof options by preserving all proof fields except `proofValue`.
    let mut opts = proof_obj.clone();
    opts.remove("proofValue");

    let hash_data = eddsa_jcs_2022_hash_data(document_without_proof, &Value::Object(opts))?;
    vk.verify_strict(&hash_data, &sig)
        .map_err(|_| SdkError::SignatureVerificationFailed)?;

    Ok(multikey)
}
