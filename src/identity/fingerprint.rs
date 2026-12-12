use base64::prelude::*;
use blake2::{Blake2s256, Digest};
use ed25519_dalek::VerifyingKey;
use x25519_dalek::PublicKey;

use crate::identity::keypair::encode_did_key;

/// Human-readable fingerprint of a public key.
///
/// Format: `pn:XXXXXXXXXXX` (11-char base64 of the first 8 bytes of BLAKE2s(pubkey)).
/// Used in logging — never log full public keys.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Fingerprint(String);

impl Fingerprint {
    /// Derive a fingerprint from an X25519 public key.
    pub fn from_public_key(key: &PublicKey) -> Self {
        Self::from_bytes(key.as_bytes())
    }

    /// Derive a fingerprint from an Ed25519 verifying key.
    pub fn from_verifying_key(key: &VerifyingKey) -> Self {
        Self::from_bytes(key.as_bytes())
    }

    /// Derive a fingerprint from raw 32-byte key material.
    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let hash = Blake2s256::digest(bytes);
        let truncated = &hash[..8];
        let encoded = BASE64_STANDARD.encode(truncated);
        // base64 of 8 bytes = 12 chars with padding; strip the trailing '=' padding
        let trimmed = encoded.trim_end_matches('=');
        Self(format!("pn:{trimmed}"))
    }

    /// Return the fingerprint string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Encode an Ed25519 verifying key as a `did:key` string.
/// Convenience wrapper — delegates to `keypair::encode_did_key`.
pub fn verifying_key_to_did(key: &VerifyingKey) -> String {
    encode_did_key(key.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use x25519_dalek::StaticSecret;

    #[test]
    fn fingerprint_deterministic() {
        let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = PublicKey::from(&secret);
        let fp1 = Fingerprint::from_public_key(&public);
        let fp2 = Fingerprint::from_public_key(&public);
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn fingerprint_starts_with_prefix() {
        let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = PublicKey::from(&secret);
        let fp = Fingerprint::from_public_key(&public);
        assert!(fp.as_str().starts_with("pn:"), "got: {fp}");
    }

    #[test]
    fn fingerprint_display() {
        let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = PublicKey::from(&secret);
        let fp = Fingerprint::from_public_key(&public);
        assert_eq!(fp.to_string(), fp.as_str());
    }

    #[test]
    fn different_keys_produce_different_fingerprints() {
        let mut fingerprints = std::collections::HashSet::new();
        for _ in 0..100 {
            let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
            let public = PublicKey::from(&secret);
            let fp = Fingerprint::from_public_key(&public);
            fingerprints.insert(fp);
        }
        assert_eq!(
            fingerprints.len(),
            100,
            "expected 100 unique fingerprints from 100 random keys"
        );
    }

    #[test]
    fn fingerprint_from_ed25519_key() {
        let signing = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let verifying = signing.verifying_key();
        let fp = Fingerprint::from_verifying_key(&verifying);
        assert!(fp.as_str().starts_with("pn:"));
        // Deterministic
        assert_eq!(fp, Fingerprint::from_verifying_key(&verifying));
    }

    #[test]
    fn verifying_key_to_did_works() {
        let signing = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let verifying = signing.verifying_key();
        let did = verifying_key_to_did(&verifying);
        assert!(did.starts_with("did:key:z6Mk"));
    }
}
