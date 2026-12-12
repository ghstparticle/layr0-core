use base64::prelude::*;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{ProofNetError, Result};
use crate::identity::mldsa::{
    decode_uvarint, MlDsa65PublicKey, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, MULTICODEC_ED25519_PUB,
    MULTICODEC_MLDSA65_PUB, MULTICODEC_P384_PUB,
};

/// Long-lived identity keypair (X25519). The private key is zeroized on drop.
#[derive(ZeroizeOnDrop)]
pub struct IdentityKeypair {
    #[zeroize(skip)]
    public: PublicKey,
    secret: StaticSecret,
}

impl IdentityKeypair {
    /// Generate a fresh random keypair.
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = PublicKey::from(&secret);
        Self { public, secret }
    }

    /// Reconstruct a keypair from a base64-encoded private key (e.g. from a config file).
    pub fn from_base64(encoded: &str) -> Result<Self> {
        let mut bytes = BASE64_STANDARD
            .decode(encoded.trim())
            .map_err(|e| ProofNetError::Config(format!("invalid base64 private key: {e}")))?;

        if bytes.len() != 32 {
            bytes.zeroize();
            return Err(ProofNetError::Config(format!(
                "private key must be 32 bytes, got {}",
                bytes.len()
            )));
        }

        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        bytes.zeroize();
        let secret = StaticSecret::from(arr);
        arr.zeroize();

        let public = PublicKey::from(&secret);
        Ok(Self { public, secret })
    }

    /// Serialize the private key to base64 (for writing to a config file).
    pub fn private_key_base64(&self) -> String {
        BASE64_STANDARD.encode(self.secret.as_bytes())
    }

    /// Return a reference to the public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Return a reference to the secret key (needed for DH operations).
    pub fn secret(&self) -> &StaticSecret {
        &self.secret
    }

    /// Check config file permissions and warn if they are too open.
    /// Returns `true` if permissions are acceptable (0600 or stricter on the owner bits).
    #[cfg(unix)]
    pub fn check_key_file_permissions(path: &std::path::Path) -> Result<bool> {
        use std::os::unix::fs::PermissionsExt;

        let metadata = std::fs::metadata(path)?;
        let mode = metadata.permissions().mode();
        // Check that group and others have no permissions (i.e. mode & 0o077 == 0).
        let safe = (mode & 0o077) == 0;
        if !safe {
            tracing::warn!(
                path = %path.display(),
                mode = format_args!("{:#o}", mode & 0o777),
                "private key file has overly permissive permissions (expected 0600)"
            );
        }
        Ok(safe)
    }
}

// ---------------------------------------------------------------------------
// Ed25519 signing identity (A2A layer)
// ---------------------------------------------------------------------------

/// Ed25519 signing keypair — the primary identity for A2A communication.
/// X25519 DH keys are derived from this via the birational map (RFC 8032).
#[derive(ZeroizeOnDrop)]
pub struct SigningIdentity {
    #[zeroize(skip)]
    verifying: VerifyingKey,
    signing: SigningKey,
}

impl SigningIdentity {
    /// Generate a fresh random signing identity.
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut rand::rngs::OsRng);
        let verifying = signing.verifying_key();
        Self { verifying, signing }
    }

    /// Reconstruct from a base64-encoded Ed25519 secret key (32 bytes).
    pub fn from_base64(encoded: &str) -> Result<Self> {
        let mut bytes = BASE64_STANDARD
            .decode(encoded.trim())
            .map_err(|e| ProofNetError::Config(format!("invalid base64 signing key: {e}")))?;

        if bytes.len() != 32 {
            bytes.zeroize();
            return Err(ProofNetError::Config(format!(
                "signing key must be 32 bytes, got {}",
                bytes.len()
            )));
        }

        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        bytes.zeroize();
        let signing = SigningKey::from_bytes(&arr);
        arr.zeroize();

        let verifying = signing.verifying_key();
        Ok(Self { verifying, signing })
    }

    /// Serialize the signing (private) key to base64.
    pub fn signing_key_base64(&self) -> String {
        BASE64_STANDARD.encode(self.signing.as_bytes())
    }

    /// Return the Ed25519 verifying (public) key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying
    }

    /// Return the Ed25519 verifying key bytes (32 bytes).
    pub fn verifying_key_bytes(&self) -> &[u8; 32] {
        self.verifying.as_bytes()
    }

    /// Sign a message with the Ed25519 key.
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing.sign(message)
    }

    /// Derive the X25519 DH keypair from this Ed25519 identity.
    /// Uses the standard Ed25519-to-X25519 conversion (clamped SHA-512 of the
    /// Ed25519 secret key seed, same as libp2p and Signal).
    pub fn derive_dh_keypair(&self) -> IdentityKeypair {
        let x25519_secret_bytes = ed25519_to_x25519_secret(self.signing.as_bytes());
        let secret = StaticSecret::from(x25519_secret_bytes);
        let public = PublicKey::from(&secret);
        IdentityKeypair { public, secret }
    }

    /// Encode the verifying key as a `did:key` identifier.
    /// Format: `did:key:z6Mk...` (multicodec 0xed for Ed25519, base58btc multibase `z`).
    pub fn to_did_key(&self) -> String {
        encode_did_key(self.verifying.as_bytes())
    }

    /// Parse a `did:key:z6Mk...` string and extract the Ed25519 verifying key.
    pub fn verifying_key_from_did(did: &str) -> Result<VerifyingKey> {
        let bytes = decode_did_key(did)?;
        VerifyingKey::from_bytes(&bytes)
            .map_err(|e| ProofNetError::Config(format!("invalid Ed25519 key in did:key: {e}")))
    }
}

/// Verify a signature against a verifying key (standalone, no SigningIdentity needed).
pub fn verify_signature(
    verifying_key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> bool {
    verifying_key.verify(message, signature).is_ok()
}

// ---------------------------------------------------------------------------
// Ed25519 → X25519 conversion
// ---------------------------------------------------------------------------

/// Convert an Ed25519 **public** key to its corresponding X25519 public key.
/// Uses the standard Edwards→Montgomery conversion: decompress the compressed
/// Edwards Y point and convert to Montgomery form.
///
/// This is the public-key counterpart of `derive_dh_keypair()` and can be used
/// to verify that an X25519 key in an Agent Card actually corresponds to a DID.
pub fn ed25519_public_to_x25519(ed25519_pub: &[u8; 32]) -> Option<[u8; 32]> {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    let compressed = CompressedEdwardsY::from_slice(ed25519_pub).ok()?;
    let point = compressed.decompress()?;
    let montgomery = point.to_montgomery();
    Some(montgomery.to_bytes())
}

/// Convert an Ed25519 secret key seed (32 bytes) to an X25519 secret key (32 bytes).
/// This mirrors the standard conversion used by libp2p and Signal:
/// 1. SHA-512 hash the seed
/// 2. Take the first 32 bytes
/// 3. Apply clamping (same as what StaticSecret::from does)
fn ed25519_to_x25519_secret(ed25519_seed: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha512};
    let hash = Sha512::digest(ed25519_seed);
    let mut x25519_bytes = [0u8; 32];
    x25519_bytes.copy_from_slice(&hash[..32]);
    // x25519-dalek's StaticSecret::from applies clamping internally,
    // so we don't clamp here.
    x25519_bytes
}

// ---------------------------------------------------------------------------
// did:key encoding/decoding
// ---------------------------------------------------------------------------

/// Encode Ed25519 public key bytes as `did:key:z6Mk...`.
/// Multicodec prefix: 0xed01 (Ed25519 public key, unsigned varint).
/// Multibase: 'z' = base58btc.
pub fn encode_did_key(ed25519_pubkey: &[u8; 32]) -> String {
    let mut prefixed = Vec::with_capacity(2 + 32);
    prefixed.push(0xed); // multicodec Ed25519-pub, byte 1
    prefixed.push(0x01); // multicodec Ed25519-pub, byte 2
    prefixed.extend_from_slice(ed25519_pubkey);
    let encoded = bs58::encode(&prefixed).into_string();
    format!("did:key:z{encoded}")
}

/// Hard length bound for base58btc public key payloads passed to `bs58::decode`.
///
/// The largest supported public key (ML-DSA-65, 1,954 bytes with multicodec prefix)
/// encodes to ~2,669 base58 characters. Rejecting strings above 4,096 characters
/// before decoding prevents $O(N^2)$ `bs58::decode` CPU exhaustion.
pub const MAX_MULTIBASE_KEY_B58_LEN: usize = 4_096;

/// Decode a `did:key:z6Mk...` string to 32-byte Ed25519 public key.
pub fn decode_did_key(did: &str) -> Result<[u8; 32]> {
    let rest = did
        .strip_prefix("did:key:z")
        .ok_or_else(|| ProofNetError::Config(format!("invalid did:key format: {did}")))?;

    if rest.len() > MAX_MULTIBASE_KEY_B58_LEN {
        return Err(ProofNetError::Config(format!(
            "did:key base58 payload exceeds maximum length of {MAX_MULTIBASE_KEY_B58_LEN} chars (got {})",
            rest.len()
        )));
    }

    let decoded = bs58::decode(rest)
        .into_vec()
        .map_err(|e| ProofNetError::Config(format!("invalid base58 in did:key: {e}")))?;

    if decoded.len() != 34 {
        return Err(ProofNetError::Config(format!(
            "did:key decoded length must be 34 (2 prefix + 32 key), got {}",
            decoded.len()
        )));
    }

    if decoded[0] != 0xed || decoded[1] != 0x01 {
        return Err(ProofNetError::Config(format!(
            "did:key multicodec prefix must be 0xed01 (Ed25519), got 0x{:02x}{:02x}",
            decoded[0], decoded[1]
        )));
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded[2..]);
    Ok(key)
}

/// Check if a string looks like a did:key identifier.
pub fn is_did_key(s: &str) -> bool {
    s.starts_with("did:key:z")
}

// ---------------------------------------------------------------------------
// Algorithm-agile verification (R7: multicodec dispatch 0xed / 0x1211 only)
// ---------------------------------------------------------------------------

/// Supported signing key algorithms in `layr0-core`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    /// Ed25519 (`multicodec 0xed`, 32-byte pk, 64-byte signature).
    Ed25519,
    /// ML-DSA-65 (`multicodec 0x1211`, 1,952-byte pk, 3,309-byte signature, empty context).
    MlDsa65,
}

impl KeyAlgorithm {
    /// Multicodec code point for this algorithm's public key.
    pub const fn multicodec_code(self) -> u64 {
        match self {
            Self::Ed25519 => MULTICODEC_ED25519_PUB,
            Self::MlDsa65 => MULTICODEC_MLDSA65_PUB,
        }
    }

    /// Expected raw public key length in bytes.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa65 => ML_DSA_65_PK_LEN,
        }
    }

    /// Expected raw signature length in bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::MlDsa65 => ML_DSA_65_SIG_LEN,
        }
    }
}

/// Algorithm-agile verifying key dispatched strictly by multicodec (`0xed` or `0x1211`).
///
/// Every other multicodec — including NIST P-384 (`0x1201`) — is explicitly rejected
/// per R7 and the Layr0 algorithm policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyingKeyAny {
    Ed25519(VerifyingKey),
    MlDsa65(Box<MlDsa65PublicKey>),
}

impl VerifyingKeyAny {
    /// Construct an ML-DSA-65 verifying key variant.
    pub fn mldsa65(pk: MlDsa65PublicKey) -> Self {
        Self::MlDsa65(Box::new(pk))
    }
    /// Algorithm tag for this verifying key.
    pub const fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::Ed25519(_) => KeyAlgorithm::Ed25519,
            Self::MlDsa65(_) => KeyAlgorithm::MlDsa65,
        }
    }

    /// Expected raw signature length in bytes for this key's algorithm.
    pub const fn signature_len(&self) -> usize {
        self.algorithm().signature_len()
    }

    /// Raw public key bytes (`32 B` for Ed25519, `1,952 B` for ML-DSA-65).
    pub fn public_key_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(vk) => vk.as_bytes(),
            Self::MlDsa65(pk) => pk.as_bytes(),
        }
    }

    /// Parse a `z`-prefixed base58btc Multikey string, dispatching by multicodec varint.
    ///
    /// Accepts only `0xed` (Ed25519, 32 B) and `0x1211` (ML-DSA-65, 1,952 B).
    /// Explicitly rejects `0x1201` (P-384) and every other multicodec code.
    pub fn from_multibase(multibase: &str) -> Result<Self> {
        let rest = multibase.strip_prefix('z').ok_or_else(|| {
            ProofNetError::Config(format!(
                "invalid multibase key (expected 'z' base58btc prefix): {multibase}"
            ))
        })?;
        if rest.len() > MAX_MULTIBASE_KEY_B58_LEN {
            return Err(ProofNetError::Config(format!(
                "multibase key exceeds maximum length of {MAX_MULTIBASE_KEY_B58_LEN} chars (got {})",
                rest.len()
            )));
        }
        let decoded = bs58::decode(rest)
            .into_vec()
            .map_err(|e| ProofNetError::Config(format!("invalid base58 in multibase key: {e}")))?;

        let (code, prefix_len) = decode_uvarint(&decoded)?;
        let key_bytes = &decoded[prefix_len..];

        match code {
            MULTICODEC_ED25519_PUB => {
                let arr: [u8; 32] = key_bytes.try_into().map_err(|_| {
                    ProofNetError::Config(format!(
                        "Ed25519 multikey must be 32 bytes, got {}",
                        key_bytes.len()
                    ))
                })?;
                let vk = VerifyingKey::from_bytes(&arr).map_err(|e| {
                    ProofNetError::Config(format!("invalid Ed25519 public key: {e}"))
                })?;
                Ok(Self::Ed25519(vk))
            }
            MULTICODEC_MLDSA65_PUB => {
                let pk = MlDsa65PublicKey::from_bytes(key_bytes)?;
                Ok(Self::MlDsa65(Box::new(pk)))
            }
            MULTICODEC_P384_PUB => Err(ProofNetError::UnsupportedMulticodec {
                code: MULTICODEC_P384_PUB,
                detail: "P-384 (0x1201) is rejected by Layr0 algorithm policy",
            }),
            other => Err(ProofNetError::UnsupportedMulticodec {
                code: other,
                detail: "only Ed25519 (0xed) and ML-DSA-65 (0x1211) are supported",
            }),
        }
    }

    /// Parse a `did:key:z...` string into a [`VerifyingKeyAny`].
    ///
    /// Supports `0xed` (Ed25519) and `0x1211` (ML-DSA-65 compat decode, e.g. MultiMail
    /// DIDs). Identity v2 never mints ML-DSA `did:key` identifiers.
    pub fn from_did_key(did: &str) -> Result<Self> {
        let multibase = did
            .strip_prefix("did:key:")
            .ok_or_else(|| ProofNetError::Config(format!("invalid did:key format: {did}")))?;
        Self::from_multibase(multibase)
    }

    /// Verify a raw signature over `message`, enforcing exact algorithm-derived
    /// signature length (`64 B` for Ed25519, `3,309 B` for ML-DSA-65) and empty
    /// context for ML-DSA-65.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let expected = self.signature_len();
        if signature.len() != expected {
            return Err(ProofNetError::InvalidSignatureLength {
                expected,
                actual: signature.len(),
            });
        }
        match self {
            Self::Ed25519(vk) => {
                let sig = Signature::from_slice(signature).map_err(|_| {
                    ProofNetError::InvalidSignatureLength {
                        expected: 64,
                        actual: signature.len(),
                    }
                })?;
                vk.verify(message, &sig).map_err(|_| {
                    ProofNetError::Config("Ed25519 signature verification failed".into())
                })
            }
            Self::MlDsa65(pk) => pk.verify_slice(message, signature),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_round_trip() {
        let kp = IdentityKeypair::generate();
        let b64 = kp.private_key_base64();
        let restored = IdentityKeypair::from_base64(&b64).expect("round-trip decode");
        assert_eq!(kp.public_key().as_bytes(), restored.public_key().as_bytes());
    }

    #[test]
    fn rejects_bad_base64() {
        assert!(IdentityKeypair::from_base64("not-valid!!!").is_err());
    }

    #[test]
    fn rejects_wrong_length() {
        let short = BASE64_STANDARD.encode([0u8; 16]);
        assert!(IdentityKeypair::from_base64(&short).is_err());
    }

    #[test]
    fn derive_public_from_private() {
        let kp = IdentityKeypair::generate();
        let b64 = kp.private_key_base64();
        let bytes = BASE64_STANDARD.decode(&b64).unwrap();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        let secret = StaticSecret::from(arr);
        let derived_public = PublicKey::from(&secret);
        assert_eq!(kp.public_key().as_bytes(), derived_public.as_bytes());
    }

    // -- SigningIdentity tests --

    #[test]
    fn signing_identity_round_trip() {
        let si = SigningIdentity::generate();
        let b64 = si.signing_key_base64();
        let restored = SigningIdentity::from_base64(&b64).unwrap();
        assert_eq!(si.verifying_key_bytes(), restored.verifying_key_bytes());
    }

    #[test]
    fn signing_identity_sign_verify() {
        let si = SigningIdentity::generate();
        let msg = b"hello proofnet";
        let sig = si.sign(msg);
        assert!(verify_signature(si.verifying_key(), msg, &sig));

        // Wrong message should fail
        assert!(!verify_signature(si.verifying_key(), b"wrong", &sig));
    }

    #[test]
    fn signing_identity_derive_dh() {
        let si = SigningIdentity::generate();
        let dh = si.derive_dh_keypair();
        // The derived DH keypair should be deterministic
        let dh2 = si.derive_dh_keypair();
        assert_eq!(dh.public_key().as_bytes(), dh2.public_key().as_bytes());
    }

    #[test]
    fn signing_identity_derive_dh_is_functional() {
        // Two signing identities should produce different DH keys
        let si1 = SigningIdentity::generate();
        let si2 = SigningIdentity::generate();
        let dh1 = si1.derive_dh_keypair();
        let dh2 = si2.derive_dh_keypair();
        assert_ne!(dh1.public_key().as_bytes(), dh2.public_key().as_bytes());
    }

    // -- did:key tests --

    #[test]
    fn did_key_round_trip() {
        let si = SigningIdentity::generate();
        let did = si.to_did_key();
        assert!(did.starts_with("did:key:z6Mk"));

        let decoded = SigningIdentity::verifying_key_from_did(&did).unwrap();
        assert_eq!(decoded.as_bytes(), si.verifying_key_bytes());
    }

    #[test]
    fn did_key_deterministic() {
        let si = SigningIdentity::generate();
        assert_eq!(si.to_did_key(), si.to_did_key());
    }

    #[test]
    fn ed25519_public_to_x25519_matches_derive() {
        let si = SigningIdentity::generate();
        let dh = si.derive_dh_keypair();
        let expected = dh.public_key().as_bytes().to_owned();

        let converted = ed25519_public_to_x25519(si.verifying_key().as_bytes())
            .expect("conversion should succeed");
        assert_eq!(
            converted, expected,
            "public-key conversion must match secret-key derivation"
        );
    }

    #[test]
    fn did_key_rejects_invalid() {
        assert!(decode_did_key("not-a-did").is_err());
        assert!(decode_did_key("did:key:z1111").is_err()); // wrong length or prefix
        assert!(decode_did_key("did:key:z").is_err());
    }

    #[test]
    fn is_did_key_check() {
        assert!(is_did_key(
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
        ));
        assert!(!is_did_key("some-base64-string"));
        assert!(!is_did_key("did:web:example.com"));
    }

    #[test]
    fn different_signing_identities_different_dids() {
        let dids: std::collections::HashSet<_> = (0..50)
            .map(|_| SigningIdentity::generate().to_did_key())
            .collect();
        assert_eq!(dids.len(), 50);
    }

    #[test]
    fn oversized_base58_keys_rejected_fast_before_decode() {
        let bomb = "z".repeat(240_000);
        let t = std::time::Instant::now();
        assert!(decode_did_key(&format!("did:key:z{bomb}")).is_err());
        assert!(VerifyingKeyAny::from_multibase(&format!("z{bomb}")).is_err());
        assert!(
            t.elapsed() < std::time::Duration::from_millis(100),
            "oversized base58 key rejection took {:?}",
            t.elapsed()
        );
    }
}
