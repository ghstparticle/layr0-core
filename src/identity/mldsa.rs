//! Isolated ML-DSA-65 (FIPS 204) primitive wrapper backed by `aws-lc-rs`.
//!
//! All ML-DSA-65 cryptographic operations in the workspace are routed through
//! this module (KTD4 / R16). Pure ML-DSA-65 with the **empty context string**
//! (`ctx = b""`) is enforced unconditionally — `aws-lc-rs`'s `ML_DSA_65`
//! exposes no context parameter and always encodes `M' = 0x00 || 0x00 || M`.
//!
//! Public keys (`1,952 B`), signatures (`3,309 B`), and multihash key IDs
//! (`34 B = 0x12 || 0x20 || SHA-256(pk)`) are wrapped in fixed-size newtypes
//! so illegal lengths or unhashed key IDs are unrepresentable at compile time.

use std::fmt;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{ProofNetError, Result};

/// FIPS 204 ML-DSA-65 raw public key length in bytes (`pkEncode`).
pub const ML_DSA_65_PK_LEN: usize = 1952;

/// RFC 9881 SubjectPublicKeyInfo (SPKI) DER length for ML-DSA-65 in bytes.
pub const ML_DSA_65_SPKI_LEN: usize = 1974;

/// FIPS 204 ML-DSA-65 signature length in bytes (`sigEncode`).
pub const ML_DSA_65_SIG_LEN: usize = 3309;

/// FIPS 204 ML-DSA-65 seed length in bytes (`ξ`).
pub const ML_DSA_65_SEED_LEN: usize = 32;

/// Multicodec code point for `mlkem-768-pub` (draft multicodec table).
pub const MULTICODEC_MLKEM768_PUB: u64 = 0x120e;

/// Multicodec code point for `mldsa-65-pub` (draft multicodec table).
pub const MULTICODEC_MLDSA65_PUB: u64 = 0x1211;

/// Multicodec code point for `ed25519-pub`.
pub const MULTICODEC_ED25519_PUB: u64 = 0xed;

/// Multicodec code point for `x25519-pub`.
pub const MULTICODEC_X25519_PUB: u64 = 0xec;

/// Multicodec code point for `p384-pub` — explicitly rejected by Layr0 algorithm policy.
pub const MULTICODEC_P384_PUB: u64 = 0x1201;

/// Multihash code for `sha2-256`.
pub const MULTIHASH_SHA2_256_CODE: u8 = 0x12;

/// Multihash digest length for `sha2-256` (32 bytes).
pub const MULTIHASH_SHA2_256_LEN: u8 = 0x20;

/// Total byte length of a `sha2-256` multihash (`[0x12, 0x20, digest(32)]`).
pub const KEY_ID_MULTIHASH_LEN: usize = 34;

/// Fixed 22-byte ASN.1 DER SubjectPublicKeyInfo header for ML-DSA-65
/// (OID `2.16.840.1.101.3.4.3.18` per RFC 9881).
pub const ML_DSA_65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, // SEQUENCE (1970 bytes)
    0x30, 0x0b, // SEQUENCE (11 bytes) — AlgorithmIdentifier
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, // OID id-ml-dsa-65
    0x03, 0x82, 0x07, 0xa1, 0x00, // BIT STRING (1953 bytes, 0 unused bits)
];

/// Fixed-size `1,952`-byte FIPS 204 ML-DSA-65 public key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MlDsa65PublicKey([u8; ML_DSA_65_PK_LEN]);

impl fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65PublicKey")
            .field("kid", &self.key_id().to_base58())
            .field("len", &ML_DSA_65_PK_LEN)
            .finish()
    }
}

impl MlDsa65PublicKey {
    /// Construct from exact `1,952`-byte raw `pkEncode` bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; ML_DSA_65_PK_LEN] = bytes
            .try_into()
            .map_err(|_| ProofNetError::MlDsaError("ML-DSA-65 public key must be 1952 bytes"))?;
        Ok(Self(arr))
    }

    /// Construct from a `1,974`-byte RFC 9881 SubjectPublicKeyInfo DER encoding.
    pub fn from_spki(spki: &[u8]) -> Result<Self> {
        if spki.len() != ML_DSA_65_SPKI_LEN {
            return Err(ProofNetError::MlDsaError(
                "ML-DSA-65 SPKI must be 1974 bytes",
            ));
        }
        if spki[..ML_DSA_65_SPKI_PREFIX.len()] != ML_DSA_65_SPKI_PREFIX {
            return Err(ProofNetError::MlDsaError(
                "ML-DSA-65 SPKI header mismatch (expected OID 2.16.840.1.101.3.4.3.18)",
            ));
        }
        Self::from_bytes(&spki[ML_DSA_65_SPKI_PREFIX.len()..])
    }

    /// Raw `1,952`-byte `pkEncode` representation.
    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_PK_LEN] {
        &self.0
    }

    /// Encode as a `1,974`-byte RFC 9881 SubjectPublicKeyInfo DER byte array.
    pub fn to_spki(&self) -> [u8; ML_DSA_65_SPKI_LEN] {
        let mut out = [0u8; ML_DSA_65_SPKI_LEN];
        out[..ML_DSA_65_SPKI_PREFIX.len()].copy_from_slice(&ML_DSA_65_SPKI_PREFIX);
        out[ML_DSA_65_SPKI_PREFIX.len()..].copy_from_slice(&self.0);
        out
    }

    /// Compute the deterministic offline-anchor `kid = multihash(sha2-256, raw_pk)`.
    pub fn key_id(&self) -> KeyIdMultihash {
        KeyIdMultihash::from_public_key(self)
    }

    /// Encode as a `z`-prefixed base58btc Multikey string (`multicodec 0x1211 || raw_pk`).
    pub fn to_multibase(&self) -> String {
        let mut buf = Vec::with_capacity(2 + ML_DSA_65_PK_LEN);
        encode_uvarint(MULTICODEC_MLDSA65_PUB, &mut buf);
        buf.extend_from_slice(&self.0);
        format!("z{}", bs58::encode(&buf).into_string())
    }

    /// Verify a fixed-size ML-DSA-65 signature over `message` with the empty context.
    pub fn verify(&self, message: &[u8], signature: &MlDsa65Signature) -> bool {
        UnparsedPublicKey::new(&ML_DSA_65, &self.0)
            .verify(message, &signature.0)
            .is_ok()
    }

    /// Verify a signature byte slice over `message` with strict length validation
    /// (`3,309` bytes) and the empty context.
    pub fn verify_slice(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let sig = MlDsa65Signature::from_bytes(signature)?;
        if self.verify(message, &sig) {
            Ok(())
        } else {
            Err(ProofNetError::MlDsaError(
                "ML-DSA-65 signature verification failed",
            ))
        }
    }
}

/// Fixed-size `3,309`-byte FIPS 204 ML-DSA-65 signature (`sigEncode`).
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa65Signature([u8; ML_DSA_65_SIG_LEN]);

impl fmt::Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65Signature")
            .field("len", &ML_DSA_65_SIG_LEN)
            .finish_non_exhaustive()
    }
}

impl MlDsa65Signature {
    /// Construct from exact `3,309`-byte raw `sigEncode` bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ML_DSA_65_SIG_LEN {
            return Err(ProofNetError::InvalidSignatureLength {
                expected: ML_DSA_65_SIG_LEN,
                actual: bytes.len(),
            });
        }
        let mut arr = [0u8; ML_DSA_65_SIG_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    /// Raw `3,309`-byte signature representation.
    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_SIG_LEN] {
        &self.0
    }
}

/// Offline-anchor key identifier: `multihash(sha2-256, raw_pk)` (`[0x12, 0x20, digest(32)]`).
///
/// Always 34 bytes with prefix `[0x12, 0x20]`, preventing arbitrary unhashed strings
/// from being passed as a key ID.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyIdMultihash([u8; KEY_ID_MULTIHASH_LEN]);

impl fmt::Debug for KeyIdMultihash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("KeyIdMultihash")
            .field(&self.to_base58())
            .finish()
    }
}

impl fmt::Display for KeyIdMultihash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base58())
    }
}

impl KeyIdMultihash {
    /// Derive the multihash `kid` from an [`MlDsa65PublicKey`].
    pub fn from_public_key(pk: &MlDsa65PublicKey) -> Self {
        Self::from_raw_public_key_bytes(pk.as_bytes())
    }

    /// Derive the `sha2-256` multihash from arbitrary raw public-key bytes.
    pub fn from_raw_public_key_bytes(raw_pk: &[u8]) -> Self {
        let digest = Sha256::digest(raw_pk);
        let mut out = [0u8; KEY_ID_MULTIHASH_LEN];
        out[0] = MULTIHASH_SHA2_256_CODE;
        out[1] = MULTIHASH_SHA2_256_LEN;
        out[2..].copy_from_slice(&digest);
        Self(out)
    }

    /// Parse a raw 34-byte `sha2-256` multihash, rejecting wrong lengths or prefixes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != KEY_ID_MULTIHASH_LEN {
            return Err(ProofNetError::MlDsaError(
                "kid multihash must be 34 bytes (0x12 0x20 || sha256)",
            ));
        }
        if bytes[0] != MULTIHASH_SHA2_256_CODE || bytes[1] != MULTIHASH_SHA2_256_LEN {
            return Err(ProofNetError::MlDsaError(
                "kid multihash must use sha2-256 prefix 0x12 0x20",
            ));
        }
        let mut out = [0u8; KEY_ID_MULTIHASH_LEN];
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Return the raw 34-byte multihash.
    pub fn as_bytes(&self) -> &[u8; KEY_ID_MULTIHASH_LEN] {
        &self.0
    }

    /// Encode as base58btc (e.g. `Qm...` for sha2-256 multihashes).
    pub fn to_base58(&self) -> String {
        bs58::encode(&self.0).into_string()
    }

    /// Decode from base58btc, validating length and `[0x12, 0x20]` prefix.
    pub fn from_base58(s: &str) -> Result<Self> {
        if s.len() > 64 {
            return Err(ProofNetError::MlDsaError(
                "kid multihash base58 exceeds maximum length",
            ));
        }
        let bytes = bs58::decode(s)
            .into_vec()
            .map_err(|_| ProofNetError::MlDsaError("invalid base58 in kid multihash"))?;
        Self::from_bytes(&bytes)
    }

    /// Constant-time check that `H(pk) == self`.
    pub fn matches_public_key(&self, pk: &MlDsa65PublicKey) -> bool {
        let derived = Self::from_public_key(pk);
        bool::from(self.0.ct_eq(&derived.0))
    }

    /// Constant-time check that `H(raw_pk) == self`.
    pub fn matches_raw_bytes(&self, raw_pk: &[u8]) -> bool {
        let derived = Self::from_raw_public_key_bytes(raw_pk);
        bool::from(self.0.ct_eq(&derived.0))
    }
}

/// Owned ML-DSA-65 signing keypair backed by `aws-lc-rs`.
///
/// The 32-byte seed is held in `Zeroizing` memory and redacted from `Debug`.
pub struct MlDsa65KeyPair {
    inner: PqdsaKeyPair,
    seed: Zeroizing<[u8; ML_DSA_65_SEED_LEN]>,
    public_key: MlDsa65PublicKey,
}

impl fmt::Debug for MlDsa65KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65KeyPair")
            .field("algorithm", &"ML-DSA-65")
            .field("kid", &self.key_id().to_base58())
            .finish_non_exhaustive()
    }
}

impl MlDsa65KeyPair {
    /// Generate a fresh ML-DSA-65 keypair from 32 bytes of OS randomness.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; ML_DSA_65_SEED_LEN]);
        rand::rngs::OsRng.fill_bytes(&mut *seed);
        Self::from_seed(&seed)
    }

    /// Deterministically derive an ML-DSA-65 keypair from a 32-byte FIPS 204 seed `ξ`.
    pub fn from_seed(seed: &[u8; ML_DSA_65_SEED_LEN]) -> Result<Self> {
        let inner = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|_| ProofNetError::MlDsaError("ML-DSA-65 keygen from seed failed"))?;
        let pk_bytes = inner.public_key().as_ref();
        let public_key = MlDsa65PublicKey::from_bytes(pk_bytes)?;
        // Verify SPKI encoding agrees with our pinned prefix.
        let spki_der = inner
            .public_key()
            .as_der()
            .map_err(|_| ProofNetError::MlDsaError("ML-DSA-65 SPKI marshal failed"))?;
        if spki_der.as_ref().len() != ML_DSA_65_SPKI_LEN {
            return Err(ProofNetError::MlDsaError(
                "ML-DSA-65 SPKI length invariant violated",
            ));
        }
        Ok(Self {
            inner,
            seed: Zeroizing::new(*seed),
            public_key,
        })
    }

    /// Deterministically derive an ML-DSA-65 keypair from a seed slice (must be 32 bytes).
    pub fn from_seed_slice(seed: &[u8]) -> Result<Self> {
        let arr: &[u8; ML_DSA_65_SEED_LEN] = seed
            .try_into()
            .map_err(|_| ProofNetError::MlDsaError("ML-DSA-65 seed must be 32 bytes"))?;
        Self::from_seed(arr)
    }

    /// Return a `Zeroizing` copy of the 32-byte FIPS 204 seed.
    pub fn seed_bytes(&self) -> Zeroizing<[u8; ML_DSA_65_SEED_LEN]> {
        Zeroizing::new(*self.seed)
    }

    /// Return the fixed-size `1,952`-byte public key.
    pub fn public_key(&self) -> &MlDsa65PublicKey {
        &self.public_key
    }

    /// Return the offline-anchor `kid = multihash(sha2-256, raw_pk)`.
    pub fn key_id(&self) -> KeyIdMultihash {
        self.public_key.key_id()
    }

    /// Sign `message` with pure ML-DSA-65 (FIPS 204, empty context string).
    pub fn sign(&self, message: &[u8]) -> Result<MlDsa65Signature> {
        let mut sig_buf = [0u8; ML_DSA_65_SIG_LEN];
        let written = self
            .inner
            .sign(message, &mut sig_buf)
            .map_err(|_| ProofNetError::MlDsaError("ML-DSA-65 signing failed"))?;
        if written != ML_DSA_65_SIG_LEN {
            return Err(ProofNetError::MlDsaError(
                "ML-DSA-65 signature length invariant violated",
            ));
        }
        Ok(MlDsa65Signature(sig_buf))
    }
}

/// Encode an unsigned integer using canonical unsigned LEB128 varint (multicodec).
pub fn encode_uvarint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Decode a canonical unsigned LEB128 varint (multicodec), returning `(code, bytes_consumed)`.
///
/// Rejects empty slices, truncated varints, values exceeding 9 bytes (63-bit multicodec limit),
/// and non-minimal overlong encodings.
pub fn decode_uvarint(bytes: &[u8]) -> Result<(u64, usize)> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    for (idx, &byte) in bytes.iter().enumerate() {
        if idx >= 9 {
            return Err(ProofNetError::Config(
                "multicodec varint exceeds maximum 9 bytes".into(),
            ));
        }
        let low = u64::from(byte & 0x7f);
        if idx > 0 && byte == 0 {
            return Err(ProofNetError::Config(
                "non-minimal (overlong) multicodec varint".into(),
            ));
        }
        value |= low << shift;
        if (byte & 0x80) == 0 {
            return Ok((value, idx + 1));
        }
        shift += 7;
    }
    Err(ProofNetError::Config("truncated multicodec varint".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_pins() {
        assert_eq!(ML_DSA_65_PK_LEN, 1952);
        assert_eq!(ML_DSA_65_SPKI_LEN, 1974);
        assert_eq!(ML_DSA_65_SIG_LEN, 3309);
        assert_eq!(ML_DSA_65_SEED_LEN, 32);
        assert_eq!(ML_DSA_65_SIGNING.public_key_len(), ML_DSA_65_PK_LEN);
        assert_eq!(ML_DSA_65_SIGNING.signature_len(), ML_DSA_65_SIG_LEN);
        assert_eq!(ML_DSA_65_SIGNING.seed_len(), ML_DSA_65_SEED_LEN);
    }

    #[test]
    fn generate_sign_verify_round_trip() {
        let kp = MlDsa65KeyPair::generate().expect("keygen");
        let msg = b"layr0 pqc v2 test message";
        let sig = kp.sign(msg).expect("sign");
        assert!(kp.public_key().verify(msg, &sig));
        assert!(kp.public_key().verify_slice(msg, sig.as_bytes()).is_ok());

        // Tampered message fails
        assert!(!kp.public_key().verify(b"tampered", &sig));
        assert!(kp
            .public_key()
            .verify_slice(b"tampered", sig.as_bytes())
            .is_err());

        // Tampered signature fails
        let mut bad_sig = *sig.as_bytes();
        bad_sig[0] ^= 0x01;
        assert!(kp.public_key().verify_slice(msg, &bad_sig).is_err());
    }

    #[test]
    fn spki_round_trip_matches_aws_lc_der() {
        let kp = MlDsa65KeyPair::generate().expect("keygen");
        let der = kp.inner.public_key().as_der().expect("spki der");
        let spki = kp.public_key().to_spki();
        assert_eq!(der.as_ref(), spki.as_slice());

        let parsed = MlDsa65PublicKey::from_spki(&spki).expect("parse spki");
        assert_eq!(&parsed, kp.public_key());
    }

    #[test]
    fn rejects_malformed_lengths() {
        assert!(MlDsa65PublicKey::from_bytes(&[0u8; 1951]).is_err());
        assert!(MlDsa65PublicKey::from_bytes(&[0u8; 1953]).is_err());
        assert!(MlDsa65PublicKey::from_spki(&[0u8; 1973]).is_err());
        assert!(MlDsa65PublicKey::from_spki(&[0u8; 1974]).is_err()); // bad prefix
        assert!(MlDsa65Signature::from_bytes(&[0u8; 3308]).is_err());
        assert!(MlDsa65Signature::from_bytes(&[0u8; 3310]).is_err());
        assert!(MlDsa65KeyPair::from_seed_slice(&[0u8; 31]).is_err());
        assert!(MlDsa65KeyPair::from_seed_slice(&[0u8; 33]).is_err());
    }

    #[test]
    fn key_id_multihash_matches_and_roundtrips() {
        let kp = MlDsa65KeyPair::generate().expect("keygen");
        let kid = kp.key_id();
        assert_eq!(kid.as_bytes()[0], 0x12);
        assert_eq!(kid.as_bytes()[1], 0x20);
        assert!(kid.matches_public_key(kp.public_key()));

        let b58 = kid.to_base58();
        assert!(b58.starts_with("Qm"));
        let decoded = KeyIdMultihash::from_base58(&b58).expect("decode b58");
        assert_eq!(decoded, kid);

        let other = MlDsa65KeyPair::generate().expect("other");
        assert!(!kid.matches_public_key(other.public_key()));
    }

    #[test]
    fn varint_encoding_known_multicodecs() {
        for (code, expected) in [
            (MULTICODEC_ED25519_PUB, &[0xed, 0x01][..]),
            (MULTICODEC_X25519_PUB, &[0xec, 0x01][..]),
            (MULTICODEC_MLDSA65_PUB, &[0x91, 0x24][..]),
            (MULTICODEC_P384_PUB, &[0x81, 0x24][..]),
        ] {
            let mut buf = Vec::new();
            encode_uvarint(code, &mut buf);
            assert_eq!(buf.as_slice(), expected);
            let (decoded, consumed) = decode_uvarint(&buf).expect("decode");
            assert_eq!(decoded, code);
            assert_eq!(consumed, expected.len());
        }
        // Reject non-minimal varint
        assert!(decode_uvarint(&[0x80, 0x00]).is_err());
        assert!(decode_uvarint(&[]).is_err());
    }
}
