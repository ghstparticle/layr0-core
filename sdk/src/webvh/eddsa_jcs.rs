//! W3C Data Integrity `eddsa-jcs-2022` and `mldsa65-jcs-2026` cryptosuites for
//! `did:webvh` v1.0 log and witness proofs.
//!
//! Supported cryptosuites:
//! - `eddsa-jcs-2022`: legacy Ed25519 (`multicodec 0xed`, 32-byte pk, 64-byte sig)
//! - `mldsa65-jcs-2026`: post-quantum FIPS 204 ML-DSA-65 (`multicodec 0x1211`,
//!   1,952-byte pk, 3,309-byte sig, empty context `ctx = ""`)
//!
//! Both suites use the exact W3C Data Integrity JCS 64-byte signing input:
//! `SHA-256(JCS(proofOptionsWithoutProofValue)) || SHA-256(JCS(documentWithoutProof))`.
//! Any absent, mismatched, cross-algorithm, or unsupported cryptosuite (e.g.
//! `ecdsa-jcs-2019`) is rejected fail-closed.
//! Update keys are wrapped in [`PreRotatedUpdateKey`] whose signing method
//! consumes `self` by value, making key reuse across log entries impossible.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use layr0_core::identity::keypair::decode_did_key;
use layr0_core::identity::{MlDsa65KeyPair, MlDsa65PublicKey, SigningIdentity, VerifyingKeyAny};

use crate::error::{Result, SdkError};
use crate::jcs::canonicalize_value;
use crate::webvh::scid::compute_next_key_hash;

/// Mandatory Data Integrity proof type.
pub const DI_PROOF_TYPE: &str = "DataIntegrityProof";

/// Legacy Ed25519 cryptosuite for `did:webvh:1.0` log and witness proofs.
pub const DI_CRYPTOSUITE_EDDSA_JCS_2022: &str = "eddsa-jcs-2022";

/// Post-quantum FIPS 204 ML-DSA-65 cryptosuite for `did:webvh:1.0` log and witness proofs.
pub const DI_CRYPTOSUITE_MLDSA65_JCS_2026: &str = "mldsa65-jcs-2026";

/// Mandatory proof purpose for `did:webvh:1.0` log entries.
pub const DI_PROOF_PURPOSE_ASSERTION: &str = "assertionMethod";

/// Hard length bound for a `z`-prefixed base58btc Ed25519 signature (`proofValue`).
///
/// A 64-byte Ed25519 signature encodes to <= 89 multibase characters. Rejecting
/// oversized inputs before `bs58::decode` prevents $O(N^2)$ CPU exhaustion.
pub const MAX_ED25519_PROOF_VALUE_LEN: usize = 128;

/// Hard length bound for a `z`-prefixed base58btc ML-DSA-65 signature (`proofValue`).
///
/// A 3,309-byte FIPS 204 ML-DSA-65 signature encodes to <= 4,521 multibase `z...`
/// characters. Rejecting oversized inputs before `bs58::decode` prevents $O(N^2)$
/// CPU exhaustion while allowing every valid 3,309-byte signature.
pub const MAX_MLDSA65_PROOF_VALUE_LEN: usize = 4_800;

/// Cryptographic algorithm for `did:webvh` pre-rotated update keys and Data Integrity proofs.
///
/// `Default` remains [`Self::Ed25519`] for backwards-compatible deserialization of legacy IPC
/// requests that omit explicit algorithm fields; new identity creation uses
/// [`DEFAULT_INIT_UPDATE_KEY_ALG`] (`MlDsa65`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateKeyAlgorithm {
    /// Legacy Ed25519 (`eddsa-jcs-2022`, multicodec `0xed`).
    #[default]
    Ed25519,
    /// Post-quantum FIPS 204 ML-DSA-65 (`mldsa65-jcs-2026`, multicodec `0x1211`, empty context).
    MlDsa65,
}

/// Default `did:webvh` update-key algorithm for newly initialized identities (`layr0 init`,
/// `CustodyIdentity::create_and_persist`, and `IdentityV2::create`).
pub const DEFAULT_INIT_UPDATE_KEY_ALG: UpdateKeyAlgorithm = UpdateKeyAlgorithm::MlDsa65;

impl UpdateKeyAlgorithm {
    /// Canonical Data Integrity cryptosuite string bound to this algorithm.
    pub const fn cryptosuite(self) -> &'static str {
        match self {
            Self::Ed25519 => DI_CRYPTOSUITE_EDDSA_JCS_2022,
            Self::MlDsa65 => DI_CRYPTOSUITE_MLDSA65_JCS_2026,
        }
    }

    /// Human-readable kebab-case label (`"ed25519"` or `"ml-dsa-65"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa65 => "ml-dsa-65",
        }
    }
}

/// Verified Data Integrity proof signer multikey and bound cryptosuite algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedProof {
    pub multikey: String,
    pub algorithm: UpdateKeyAlgorithm,
}

enum UpdateKeyInner {
    Ed25519(Box<SigningIdentity>),
    MlDsa65(Box<MlDsa65KeyPair>),
}

/// Single-use pre-rotated Ed25519 or ML-DSA-65 update key for `did:webvh` v1.0.
///
/// Consumed by value when signing a log entry (`consume_to_sign`), preventing
/// accidental reuse of a revealed update key across subsequent log entries.
pub struct PreRotatedUpdateKey {
    inner: UpdateKeyInner,
}

impl std::fmt::Debug for PreRotatedUpdateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreRotatedUpdateKey")
            .field("algorithm", &self.algorithm())
            .field("multikey", &self.multikey())
            .finish_non_exhaustive()
    }
}

impl PreRotatedUpdateKey {
    /// Generate a fresh single-use Ed25519 update keypair.
    pub fn generate() -> Self {
        Self {
            inner: UpdateKeyInner::Ed25519(Box::new(SigningIdentity::generate())),
        }
    }

    /// Generate a fresh single-use FIPS 204 ML-DSA-65 update keypair.
    pub fn generate_mldsa65() -> Result<Self> {
        let kp = MlDsa65KeyPair::generate()
            .map_err(|e| SdkError::Serialization(format!("ML-DSA-65 update keygen failed: {e}")))?;
        Ok(Self::from_mldsa65(kp))
    }

    /// Generate a fresh single-use update keypair for `alg`.
    pub fn generate_for(alg: UpdateKeyAlgorithm) -> Result<Self> {
        match alg {
            UpdateKeyAlgorithm::Ed25519 => Ok(Self::generate()),
            UpdateKeyAlgorithm::MlDsa65 => Self::generate_mldsa65(),
        }
    }

    /// Construct from an existing Ed25519 [`SigningIdentity`] (e.g., deterministic tests or restored custody).
    pub fn from_signing_identity(identity: SigningIdentity) -> Self {
        Self {
            inner: UpdateKeyInner::Ed25519(Box::new(identity)),
        }
    }

    /// Construct from an existing [`MlDsa65KeyPair`].
    pub fn from_mldsa65(keypair: MlDsa65KeyPair) -> Self {
        Self {
            inner: UpdateKeyInner::MlDsa65(Box::new(keypair)),
        }
    }

    /// Deterministically derive an ML-DSA-65 update key from a 32-byte FIPS 204 seed.
    pub fn from_mldsa65_seed(seed: &[u8; 32]) -> Result<Self> {
        let kp = MlDsa65KeyPair::from_seed(seed)
            .map_err(|e| SdkError::Serialization(format!("invalid ML-DSA-65 seed: {e}")))?;
        Ok(Self::from_mldsa65(kp))
    }

    /// Return the algorithm (`Ed25519` or `MlDsa65`) of this update key.
    pub fn algorithm(&self) -> UpdateKeyAlgorithm {
        match &self.inner {
            UpdateKeyInner::Ed25519(_) => UpdateKeyAlgorithm::Ed25519,
            UpdateKeyInner::MlDsa65(_) => UpdateKeyAlgorithm::MlDsa65,
        }
    }

    /// Return the bare `z...` base58btc Multikey string (`z6Mk...` for Ed25519, `0x1211` for ML-DSA-65).
    pub fn multikey(&self) -> String {
        match &self.inner {
            UpdateKeyInner::Ed25519(id) => {
                let did = id.to_did_key();
                did.strip_prefix("did:key:").unwrap_or(&did).to_string()
            }
            UpdateKeyInner::MlDsa65(kp) => kp.public_key().to_multibase(),
        }
    }

    /// Return the `did:key:z...#z...` verificationMethod URI.
    pub fn verification_method(&self) -> String {
        let mk = self.multikey();
        format!("did:key:{mk}#{mk}")
    }

    /// Compute the pre-rotation commitment hash (`nextKeyHashes` element) for this key.
    pub fn next_key_hash(&self) -> String {
        compute_next_key_hash(&self.multikey())
    }

    /// Consume this single-use update key to sign a `did:webvh` document using its bound
    /// Data Integrity cryptosuite (`eddsa-jcs-2022` or `mldsa65-jcs-2026`).
    pub fn consume_to_sign(
        self,
        document_without_proof: &Value,
        created_iso8601: &str,
    ) -> Result<DataIntegrityProof> {
        match self.inner {
            UpdateKeyInner::Ed25519(identity) => {
                sign_eddsa_jcs_2022(&identity, document_without_proof, created_iso8601)
            }
            UpdateKeyInner::MlDsa65(keypair) => {
                sign_mldsa65_jcs_2026(&keypair, document_without_proof, created_iso8601)
            }
        }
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

/// Compute the 64-byte W3C Data Integrity JCS hash input shared by `eddsa-jcs-2022` and
/// `mldsa65-jcs-2026`:
/// `SHA-256(JCS(proof_options_without_proofValue)) || SHA-256(JCS(document_without_proof))`.
pub fn data_integrity_jcs_hash_data(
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

/// Compute the 64-byte W3C Data Integrity `eddsa-jcs-2022` hash input:
/// `SHA-256(JCS(proof_options_without_proofValue)) || SHA-256(JCS(document_without_proof))`.
pub fn eddsa_jcs_2022_hash_data(
    document_without_proof: &Value,
    proof_options_without_value: &Value,
) -> Result<[u8; 64]> {
    data_integrity_jcs_hash_data(document_without_proof, proof_options_without_value)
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

    let hash_data = data_integrity_jcs_hash_data(document_without_proof, &Value::Object(opts))?;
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

/// Sign `document_without_proof` using post-quantum `mldsa65-jcs-2026` (pure FIPS 204
/// ML-DSA-65 with empty context `ctx = b""` over the 64-byte Data Integrity JCS hash input).
pub fn sign_mldsa65_jcs_2026(
    keypair: &MlDsa65KeyPair,
    document_without_proof: &Value,
    created_iso8601: &str,
) -> Result<DataIntegrityProof> {
    let mk = keypair.public_key().to_multibase();
    let vm = format!("did:key:{mk}#{mk}");

    let mut opts = Map::new();
    opts.insert("type".into(), Value::String(DI_PROOF_TYPE.into()));
    opts.insert(
        "cryptosuite".into(),
        Value::String(DI_CRYPTOSUITE_MLDSA65_JCS_2026.into()),
    );
    opts.insert("verificationMethod".into(), Value::String(vm.clone()));
    opts.insert("created".into(), Value::String(created_iso8601.into()));
    opts.insert(
        "proofPurpose".into(),
        Value::String(DI_PROOF_PURPOSE_ASSERTION.into()),
    );

    let hash_data = data_integrity_jcs_hash_data(document_without_proof, &Value::Object(opts))?;
    let sig = keypair
        .sign(&hash_data)
        .map_err(|e| SdkError::Serialization(format!("ML-DSA-65 proof signing failed: {e}")))?;
    let proof_value = format!("z{}", bs58::encode(sig.as_bytes()).into_string());

    Ok(DataIntegrityProof {
        type_: DI_PROOF_TYPE.to_string(),
        cryptosuite: DI_CRYPTOSUITE_MLDSA65_JCS_2026.to_string(),
        verification_method: vm,
        created: Some(created_iso8601.to_string()),
        proof_purpose: DI_PROOF_PURPOSE_ASSERTION.to_string(),
        proof_value,
    })
}

fn parse_verification_method_multikey(verification_method: &str) -> Result<&str> {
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
    if !multikey.starts_with('z') {
        return Err(SdkError::Deserialization(format!(
            "did:webvh verificationMethod multikey must start with 'z': '{verification_method}'"
        )));
    }
    Ok(multikey)
}

/// Extract the Ed25519 multikey string (`z6Mk...`) from a `verificationMethod` reference
/// (`did:key:z6Mk...#z6Mk...`, `did:key:z6Mk...`, or bare `z6Mk...`).
pub fn extract_ed25519_multikey(verification_method: &str) -> Result<(String, VerifyingKey)> {
    let multikey = parse_verification_method_multikey(verification_method)?;
    let did = format!("did:key:{multikey}");
    let raw = decode_did_key(&did)
        .map_err(|e| SdkError::Deserialization(format!("invalid Ed25519 multikey: {e}")))?;
    let vk = VerifyingKey::from_bytes(&raw)
        .map_err(|e| SdkError::Deserialization(format!("invalid Ed25519 key bytes: {e}")))?;
    Ok((multikey.to_string(), vk))
}

/// Extract the ML-DSA-65 multikey string (`z...`, multicodec `0x1211`) from a
/// `verificationMethod` reference (`did:key:z...#z...`, `did:key:z...`, or bare `z...`).
///
/// Strictly rejects Ed25519 (`0xed`) and all non-ML-DSA-65 multicodecs.
pub fn extract_mldsa65_multikey(verification_method: &str) -> Result<(String, MlDsa65PublicKey)> {
    let multikey = parse_verification_method_multikey(verification_method)?;
    let key = VerifyingKeyAny::from_multibase(multikey)
        .map_err(|e| SdkError::Deserialization(format!("invalid ML-DSA-65 multikey: {e}")))?;
    match key {
        VerifyingKeyAny::MlDsa65(pk) => Ok((multikey.to_string(), *pk)),
        VerifyingKeyAny::Ed25519(_) => Err(SdkError::Deserialization(
            "algorithm mismatch: mldsa65-jcs-2026 proof requires an ML-DSA-65 (0x1211) key, got Ed25519"
                .into(),
        )),
    }
}

/// Actionable upgrade hint appended when an unrecognized or unsupported
/// `did:webvh` Data Integrity cryptosuite is rejected.
const CRYPTOSUITE_UPGRADE_HINT: &str =
    "(hint: this peer may be using a newer Layr0 cryptosuite; upgrade layr0 to the latest release, e.g. >= 0.6.0 for mldsa65-jcs-2026)";

/// Verify a raw JSON `proof_val` as either an `eddsa-jcs-2022` or `mldsa65-jcs-2026`
/// Data Integrity Proof over `document_without_proof`, enforcing strict cryptosuite-to-key
/// algorithm binding and returning the verified signer multikey and algorithm.
pub fn verify_data_integrity_proof(
    document_without_proof: &Value,
    proof_val: &Value,
) -> Result<VerifiedProof> {
    let proof_obj = proof_val.as_object().ok_or_else(|| {
        SdkError::Deserialization("Data Integrity proof must be an object".into())
    })?;
    let cryptosuite = proof_obj
        .get("cryptosuite")
        .and_then(Value::as_str)
        .ok_or_else(|| SdkError::Deserialization("proof missing 'cryptosuite'".into()))?;
    match cryptosuite {
        DI_CRYPTOSUITE_EDDSA_JCS_2022 => {
            let multikey = verify_eddsa_jcs_2022_proof(document_without_proof, proof_val)?;
            Ok(VerifiedProof {
                multikey,
                algorithm: UpdateKeyAlgorithm::Ed25519,
            })
        }
        DI_CRYPTOSUITE_MLDSA65_JCS_2026 => {
            let multikey = verify_mldsa65_jcs_2026_proof(document_without_proof, proof_val)?;
            Ok(VerifiedProof {
                multikey,
                algorithm: UpdateKeyAlgorithm::MlDsa65,
            })
        }
        other => Err(SdkError::Deserialization(format!(
            "rejected non-conformant cryptosuite '{other}' (did:webvh:1.0 requires '{DI_CRYPTOSUITE_EDDSA_JCS_2022}' or '{DI_CRYPTOSUITE_MLDSA65_JCS_2026}') {CRYPTOSUITE_UPGRADE_HINT}"
        ))),
    }
}

/// Verify a raw JSON `proof_val` as an `eddsa-jcs-2022` Data Integrity Proof over
/// `document_without_proof`, returning the verified signer's Ed25519 multikey (`z6Mk...`).
///
/// Strictly enforces:
/// - `type == "DataIntegrityProof"`
/// - `cryptosuite == "eddsa-jcs-2022"` (rejects `ecdsa-jcs-2019` and all other suites)
/// - `proofPurpose == "assertionMethod"`
/// - `verificationMethod` decodes strictly as Ed25519 (`0xed01`, 32 bytes)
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
            "rejected non-conformant cryptosuite '{cryptosuite}' (expected '{DI_CRYPTOSUITE_EDDSA_JCS_2022}') {CRYPTOSUITE_UPGRADE_HINT}"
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

    let hash_data = data_integrity_jcs_hash_data(document_without_proof, &Value::Object(opts))?;
    vk.verify_strict(&hash_data, &sig)
        .map_err(|_| SdkError::SignatureVerificationFailed)?;

    Ok(multikey)
}

/// Verify a raw JSON `proof_val` as an `mldsa65-jcs-2026` Data Integrity Proof over
/// `document_without_proof`, returning the verified signer's ML-DSA-65 multikey (`z...`).
///
/// Strictly enforces:
/// - `type == "DataIntegrityProof"`
/// - `cryptosuite == "mldsa65-jcs-2026"`
/// - `proofPurpose == "assertionMethod"`
/// - `verificationMethod` decodes strictly as ML-DSA-65 (`0x1211`, 1,952 bytes)
/// - Valid multibase `z` base58btc exact 3,309-byte FIPS 204 ML-DSA-65 signature (empty
///   context `ctx = b""`) over the 64-byte Data Integrity JCS hash data.
pub fn verify_mldsa65_jcs_2026_proof(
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
    if cryptosuite != DI_CRYPTOSUITE_MLDSA65_JCS_2026 {
        return Err(SdkError::Deserialization(format!(
            "rejected non-conformant cryptosuite '{cryptosuite}' (expected '{DI_CRYPTOSUITE_MLDSA65_JCS_2026}') {CRYPTOSUITE_UPGRADE_HINT}"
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
    let (multikey, pk) = extract_mldsa65_multikey(vm)?;

    let proof_value = proof_obj
        .get("proofValue")
        .and_then(Value::as_str)
        .ok_or_else(|| SdkError::Deserialization("proof missing 'proofValue'".into()))?;
    if proof_value.len() > MAX_MLDSA65_PROOF_VALUE_LEN {
        return Err(SdkError::Deserialization(format!(
            "proofValue exceeds maximum length of {MAX_MLDSA65_PROOF_VALUE_LEN} chars (got {})",
            proof_value.len()
        )));
    }
    let sig_b58 = proof_value.strip_prefix('z').ok_or_else(|| {
        SdkError::Deserialization("proofValue must use multibase 'z' (base58btc)".into())
    })?;
    let sig_bytes = bs58::decode(sig_b58)
        .into_vec()
        .map_err(|e| SdkError::Deserialization(format!("invalid base58 in proofValue: {e}")))?;

    // Build proof options by preserving all proof fields except `proofValue`.
    let mut opts = proof_obj.clone();
    opts.remove("proofValue");

    let hash_data = data_integrity_jcs_hash_data(document_without_proof, &Value::Object(opts))?;
    pk.verify_slice(&hash_data, &sig_bytes)
        .map_err(|_| SdkError::SignatureVerificationFailed)?;

    Ok(multikey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_cryptosuite_rejection_includes_upgrade_hint() {
        let doc = json!({ "id": "did:webvh:example:host:agents:alice" });
        let unknown_proof = json!({
            "type": DI_PROOF_TYPE,
            "cryptosuite": "mldsa87-jcs-2028",
            "proofPurpose": DI_PROOF_PURPOSE_ASSERTION,
            "verificationMethod": "did:key:z6Mkexample#z6Mkexample",
            "proofValue": "z1111"
        });

        for err in [
            verify_data_integrity_proof(&doc, &unknown_proof).unwrap_err(),
            verify_eddsa_jcs_2022_proof(&doc, &unknown_proof).unwrap_err(),
            verify_mldsa65_jcs_2026_proof(&doc, &unknown_proof).unwrap_err(),
        ] {
            match err {
                SdkError::Deserialization(msg) => {
                    assert!(
                        msg.contains("rejected non-conformant cryptosuite 'mldsa87-jcs-2028'"),
                        "unexpected message: {msg}"
                    );
                    assert!(
                        msg.contains("upgrade layr0") && msg.contains("mldsa65-jcs-2026"),
                        "expected actionable upgrade hint in error message, got: {msg}"
                    );
                }
                other => panic!("expected SdkError::Deserialization, got {other:?}"),
            }
        }
    }
}
