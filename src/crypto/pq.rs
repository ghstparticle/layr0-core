//! Zeroizing ML-KEM-768 wrapper backed by `aws_lc_rs::kem::ML_KEM_768`.
//!
//! Exposes fixed-size byte arrays for encapsulation keys (`1,184 B`),
//! ciphertexts (`1,088 B`), and zeroizing shared secrets (`32 B`), mapping
//! every underlying error to [`ProofNetError`].

use aws_lc_rs::digest::{self, SHA3_256};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{ProofNetError, Result};

/// FIPS 203 ML-KEM modulus `q = 3329`.
const ML_KEM_Q: u16 = 3329;

/// Byte length of the 3 encoded 12-bit polynomials (`3 * 384 = 1152` bytes).
const ML_KEM_768_POLY_BYTES: usize = 1152;

/// FIPS 203 ML-KEM-768 encapsulation (public) key length in bytes.
pub const ML_KEM_768_EK_LEN: usize = 1184;

/// FIPS 203 ML-KEM-768 ciphertext length in bytes.
pub const ML_KEM_768_CT_LEN: usize = 1088;

/// FIPS 203 ML-KEM-768 decapsulation (private) key length in bytes.
pub const ML_KEM_768_DK_LEN: usize = 2400;

/// FIPS 203 ML-KEM-768 shared secret length in bytes.
pub const ML_KEM_768_SS_LEN: usize = 32;

/// Zeroizing 32-byte ML-KEM-768 shared secret.
pub type MlKem768SharedSecret = Zeroizing<[u8; ML_KEM_768_SS_LEN]>;

/// Owned ML-KEM-768 decapsulation (private) key.
///
/// The underlying AWS-LC `EVP_PKEY` is freed on drop and never exposes raw
/// secret bytes unless explicitly requested via [`Self::key_bytes`], which
/// returns a `Zeroizing` buffer.
pub struct MlKem768DecapsulationKey {
    inner: DecapsulationKey,
    ek: [u8; ML_KEM_768_EK_LEN],
}

impl std::fmt::Debug for MlKem768DecapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKem768DecapsulationKey")
            .field("algorithm", &"ML-KEM-768")
            .finish_non_exhaustive()
    }
}

impl MlKem768DecapsulationKey {
    /// Generate a fresh ephemeral ML-KEM-768 keypair, returning the
    /// decapsulation key and its fixed-size `1,184`-byte encapsulation key.
    pub fn generate() -> Result<(Self, [u8; ML_KEM_768_EK_LEN])> {
        let dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| ProofNetError::KemError("ML-KEM-768 keygen failed"))?;
        let ek = dk
            .encapsulation_key()
            .map_err(|_| ProofNetError::KemError("ML-KEM-768 encapsulation key extract failed"))?;
        let ek_bytes = ek
            .key_bytes()
            .map_err(|_| ProofNetError::KemError("ML-KEM-768 encapsulation key encode failed"))?;
        let ek_arr: [u8; ML_KEM_768_EK_LEN] = ek_bytes
            .as_ref()
            .try_into()
            .map_err(|_| ProofNetError::KemError("ML-KEM-768 encapsulation key length mismatch"))?;
        Ok((
            Self {
                inner: dk,
                ek: ek_arr,
            },
            ek_arr,
        ))
    }

    /// Reconstruct a decapsulation key from its raw `2,400`-byte FIPS 203
    /// expanded encoding (for KAT verification and persisted custody reload).
    ///
    /// Performs full FIPS 203 §7.3 validation:
    /// - Exact `2,400`-byte length (`dk_PKE || ek || H(ek) || z`)
    /// - 12-bit `< q (3329)` modulus check on both `dk_PKE` and `ek`
    /// - Constant-time `SHA3-256(ek) == H(ek)` digest verification
    /// - Pairwise Consistency Test (PCT): `decapsulate(encapsulate(ek)) == ss`
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ML_KEM_768_DK_LEN {
            return Err(ProofNetError::KemError(
                "ML-KEM-768 decapsulation key must be 2400 bytes",
            ));
        }
        // FIPS 203 §7.3: dk = dk_PKE (1152 B) || ek (1184 B) || H(ek) (32 B) || z (32 B).
        validate_12bit_coefficients(&bytes[..ML_KEM_768_POLY_BYTES])?;
        let ek = validate_encapsulation_key(
            &bytes[ML_KEM_768_POLY_BYTES..ML_KEM_768_POLY_BYTES + ML_KEM_768_EK_LEN],
        )?;
        let expected_h = digest::digest(&SHA3_256, &ek);
        let stored_h = &bytes[ML_KEM_768_POLY_BYTES + ML_KEM_768_EK_LEN
            ..ML_KEM_768_POLY_BYTES + ML_KEM_768_EK_LEN + 32];
        if !bool::from(expected_h.as_ref().ct_eq(stored_h)) {
            return Err(ProofNetError::KemError(
                "ML-KEM-768 decapsulation key H(ek) mismatch",
            ));
        }
        let dk = DecapsulationKey::new(&ML_KEM_768, bytes)
            .map_err(|_| ProofNetError::KemError("invalid ML-KEM-768 decapsulation key"))?;
        let key = Self { inner: dk, ek };

        // FIPS 203 pairwise consistency check: verify dk decapsulates a fresh encapsulation to ek.
        let (pct_ct, pct_ss) = encapsulate(&ek)?;
        let dec_ss = key.decapsulate(&pct_ct)?;
        if !bool::from(pct_ss.ct_eq(&*dec_ss)) {
            return Err(ProofNetError::KemError(
                "ML-KEM-768 decapsulation key failed pairwise consistency test",
            ));
        }
        Ok(key)
    }

    /// Export the corresponding `1,184`-byte ML-KEM-768 encapsulation (public) key.
    pub fn encapsulation_key(&self) -> Result<[u8; ML_KEM_768_EK_LEN]> {
        Ok(self.ek)
    }

    /// Export raw expanded decapsulation key bytes in a `Zeroizing` container.
    pub fn key_bytes(&self) -> Result<Zeroizing<[u8; ML_KEM_768_DK_LEN]>> {
        let raw = self
            .inner
            .key_bytes()
            .map_err(|_| ProofNetError::KemError("ML-KEM-768 decapsulation key export failed"))?;
        let arr: [u8; ML_KEM_768_DK_LEN] = raw
            .as_ref()
            .try_into()
            .map_err(|_| ProofNetError::KemError("ML-KEM-768 decapsulation key length mismatch"))?;
        Ok(Zeroizing::new(arr))
    }

    /// Decapsulate a `1,088`-byte ciphertext into a zeroizing `32`-byte shared secret.
    ///
    /// Per FIPS 203, a tampered ciphertext of valid length produces a
    /// pseudorandom implicit-rejection shared secret rather than an error.
    pub fn decapsulate(&self, ct: &[u8; ML_KEM_768_CT_LEN]) -> Result<MlKem768SharedSecret> {
        let ss = self
            .inner
            .decapsulate(Ciphertext::from(ct.as_slice()))
            .map_err(|_| ProofNetError::KemError("ML-KEM-768 decapsulate failed"))?;
        let arr: [u8; ML_KEM_768_SS_LEN] = ss
            .as_ref()
            .try_into()
            .map_err(|_| ProofNetError::KemError("ML-KEM-768 shared secret length mismatch"))?;
        Ok(Zeroizing::new(arr))
    }

    /// Decapsulate a slice after validating it is exactly `1,088` bytes.
    pub fn decapsulate_slice(&self, ct: &[u8]) -> Result<MlKem768SharedSecret> {
        let ct_arr: &[u8; ML_KEM_768_CT_LEN] = ct
            .try_into()
            .map_err(|_| ProofNetError::KemError("ML-KEM-768 ciphertext must be 1088 bytes"))?;
        self.decapsulate(ct_arr)
    }
}

/// FIPS 203 §7.2 modulus check: every 12-bit coefficient in the packed 3-polynomial
/// byte encoding (`3 * 384 = 1,152` bytes -> `768` coefficients) must be strictly `< q = 3329`.
fn validate_12bit_coefficients(poly_bytes: &[u8]) -> Result<()> {
    if poly_bytes.len() != ML_KEM_768_POLY_BYTES {
        return Err(ProofNetError::KemError(
            "ML-KEM-768 polynomial vector must be 1152 bytes",
        ));
    }
    for chunk in poly_bytes.chunks_exact(3) {
        let d0 = u16::from(chunk[0]) | (u16::from(chunk[1] & 0x0f) << 8);
        let d1 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        if d0 >= ML_KEM_Q || d1 >= ML_KEM_Q {
            return Err(ProofNetError::KemError(
                "ML-KEM-768 key contains non-canonical 12-bit coefficient >= 3329",
            ));
        }
    }
    Ok(())
}

/// Validate raw ML-KEM-768 encapsulation key bytes (length, explicit FIPS 203 §7.2
/// `< 3329` modulus encoding check, and AWS-LC key construction) before encapsulation.
pub fn validate_encapsulation_key(ek: &[u8]) -> Result<[u8; ML_KEM_768_EK_LEN]> {
    let ek_arr: [u8; ML_KEM_768_EK_LEN] = ek
        .try_into()
        .map_err(|_| ProofNetError::KemError("ML-KEM-768 encapsulation key must be 1184 bytes"))?;
    validate_12bit_coefficients(&ek_arr[..ML_KEM_768_POLY_BYTES])?;
    EncapsulationKey::new(&ML_KEM_768, &ek_arr)
        .map_err(|_| ProofNetError::KemError("malformed ML-KEM-768 encapsulation key"))?;
    Ok(ek_arr)
}

/// Encapsulate to a `1,184`-byte ML-KEM-768 encapsulation key, returning the
/// `1,088`-byte ciphertext and zeroizing `32`-byte shared secret.
pub fn encapsulate(
    ek: &[u8; ML_KEM_768_EK_LEN],
) -> Result<([u8; ML_KEM_768_CT_LEN], MlKem768SharedSecret)> {
    validate_encapsulation_key(ek)?;
    let parsed = EncapsulationKey::new(&ML_KEM_768, ek)
        .map_err(|_| ProofNetError::KemError("malformed ML-KEM-768 encapsulation key"))?;
    let (ct, ss) = parsed
        .encapsulate()
        .map_err(|_| ProofNetError::KemError("ML-KEM-768 encapsulate failed"))?;
    let ct_arr: [u8; ML_KEM_768_CT_LEN] = ct
        .as_ref()
        .try_into()
        .map_err(|_| ProofNetError::KemError("ML-KEM-768 ciphertext length mismatch"))?;
    let ss_arr: [u8; ML_KEM_768_SS_LEN] = ss
        .as_ref()
        .try_into()
        .map_err(|_| ProofNetError::KemError("ML-KEM-768 shared secret length mismatch"))?;
    Ok((ct_arr, Zeroizing::new(ss_arr)))
}

/// Validate a slice encapsulation key and encapsulate to it.
pub fn encapsulate_slice(ek: &[u8]) -> Result<([u8; ML_KEM_768_CT_LEN], MlKem768SharedSecret)> {
    let ek_arr = validate_encapsulation_key(ek)?;
    encapsulate(&ek_arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_pins() {
        assert_eq!(ML_KEM_768_EK_LEN, 1184);
        assert_eq!(ML_KEM_768_CT_LEN, 1088);
        assert_eq!(ML_KEM_768_DK_LEN, 2400);
        assert_eq!(ML_KEM_768_SS_LEN, 32);
    }

    #[test]
    fn round_trip() {
        let (dk, ek) = MlKem768DecapsulationKey::generate().expect("keygen");
        assert_eq!(ek.len(), ML_KEM_768_EK_LEN);

        let (ct, sender_ss) = encapsulate(&ek).expect("encapsulate");
        assert_eq!(ct.len(), ML_KEM_768_CT_LEN);
        assert_eq!(sender_ss.len(), ML_KEM_768_SS_LEN);

        let receiver_ss = dk.decapsulate(&ct).expect("decapsulate");
        assert_eq!(*sender_ss, *receiver_ss);
    }

    #[test]
    fn malformed_ek_rejected_before_encapsulation() {
        // 1,183 bytes (1 byte short) must be rejected before encapsulation.
        let short_ek = vec![0u8; ML_KEM_768_EK_LEN - 1];
        assert!(matches!(
            validate_encapsulation_key(&short_ek),
            Err(ProofNetError::KemError(_))
        ));
        assert!(matches!(
            encapsulate_slice(&short_ek),
            Err(ProofNetError::KemError(_))
        ));

        // 1,185 bytes (1 byte long) must also be rejected.
        let long_ek = vec![0u8; ML_KEM_768_EK_LEN + 1];
        assert!(matches!(
            encapsulate_slice(&long_ek),
            Err(ProofNetError::KemError(_))
        ));

        // 1,184 bytes with out-of-range 12-bit coefficients (0xFFF = 4095 >= q = 3329)
        // must fail FIPS 203 encapsulation-key modulus validation.
        let invalid_modulus_ek = [0xFFu8; ML_KEM_768_EK_LEN];
        assert!(matches!(
            validate_encapsulation_key(&invalid_modulus_ek),
            Err(ProofNetError::KemError(_))
        ));
        assert!(matches!(
            encapsulate(&invalid_modulus_ek),
            Err(ProofNetError::KemError(_))
        ));

        // Subtle single-coefficient boundary violation: exact q = 3329 (0xD01) in d0 or d1
        // on an otherwise valid key MUST be rejected (FIPS 203 §7.2).
        let (_dk, valid_ek) = MlKem768DecapsulationKey::generate().expect("keygen");
        let mut bad_d0_ek = valid_ek;
        // Pack d0 = 3329 (0x0D01), d1 = 0 -> [0x01, 0x0D, 0x00]
        bad_d0_ek[0] = 0x01;
        bad_d0_ek[1] = 0x0D;
        bad_d0_ek[2] = 0x00;
        assert!(matches!(
            validate_encapsulation_key(&bad_d0_ek),
            Err(ProofNetError::KemError(_))
        ));
        assert!(matches!(
            encapsulate(&bad_d0_ek),
            Err(ProofNetError::KemError(_))
        ));

        let mut bad_d1_ek = valid_ek;
        // Pack d0 = 0, d1 = 3329 (0x0D01) -> [0x00, 0x10, 0xD0]
        bad_d1_ek[3] = 0x00;
        bad_d1_ek[4] = 0x10;
        bad_d1_ek[5] = 0xD0;
        assert!(matches!(
            validate_encapsulation_key(&bad_d1_ek),
            Err(ProofNetError::KemError(_))
        ));
    }

    #[test]
    fn from_bytes_rejects_corrupted_dk_ek_h_ek_and_pct() {
        let (dk, _ek) = MlKem768DecapsulationKey::generate().expect("keygen");
        let raw_dk = dk.key_bytes().expect("export dk");

        // Valid round-trip succeeds.
        assert!(MlKem768DecapsulationKey::from_bytes(raw_dk.as_ref()).is_ok());

        // 1. Corrupted H(ek) (bytes 2336..2368) MUST be rejected.
        let mut bad_h = *raw_dk;
        bad_h[ML_KEM_768_POLY_BYTES + ML_KEM_768_EK_LEN] ^= 0x01;
        assert!(matches!(
            MlKem768DecapsulationKey::from_bytes(&bad_h),
            Err(ProofNetError::KemError(_))
        ));

        // 2. Non-canonical coefficient (>= 3329) in dk_PKE MUST be rejected.
        let mut bad_dk_pke_mod = *raw_dk;
        bad_dk_pke_mod[0] = 0x01;
        bad_dk_pke_mod[1] = 0x0D;
        bad_dk_pke_mod[2] = 0x00;
        assert!(matches!(
            MlKem768DecapsulationKey::from_bytes(&bad_dk_pke_mod),
            Err(ProofNetError::KemError(_))
        ));

        // 3. Mismatched dk_PKE vs ek (with valid modulus and valid H(ek)) MUST fail PCT!
        let (other_dk, _other_ek) = MlKem768DecapsulationKey::generate().expect("other keygen");
        let other_raw = other_dk.key_bytes().expect("export other dk");
        let mut mismatched_pct = *raw_dk;
        mismatched_pct[..ML_KEM_768_POLY_BYTES]
            .copy_from_slice(&other_raw[..ML_KEM_768_POLY_BYTES]);
        assert!(matches!(
            MlKem768DecapsulationKey::from_bytes(&mismatched_pct),
            Err(ProofNetError::KemError(_))
        ));
    }

    #[test]
    fn tampered_ct_triggers_fips203_implicit_rejection() {
        let (dk, ek) = MlKem768DecapsulationKey::generate().expect("keygen");
        let (mut ct, sender_ss) = encapsulate(&ek).expect("encapsulate");

        // Flip a bit in the ciphertext.
        ct[0] ^= 0x01;

        // Per FIPS 203, decapsulation succeeds with a pseudorandom rejection secret
        // that does not equal the encapsulated shared secret.
        let rejected_ss = dk
            .decapsulate(&ct)
            .expect("FIPS 203 implicit rejection returns Ok");
        assert_ne!(*rejected_ss, *sender_ss);

        // Decapsulating the same tampered ct again is deterministic (derived from z || H(ct)).
        let rejected_ss_again = dk.decapsulate(&ct).expect("deterministic implicit reject");
        assert_eq!(*rejected_ss, *rejected_ss_again);
    }

    #[test]
    fn decapsulate_rejects_wrong_ct_length() {
        let (dk, _ek) = MlKem768DecapsulationKey::generate().expect("keygen");
        let short_ct = vec![0u8; ML_KEM_768_CT_LEN - 1];
        assert!(matches!(
            dk.decapsulate_slice(&short_ct),
            Err(ProofNetError::KemError(_))
        ));
    }

    #[test]
    fn kat_decapsulation_vector() {
        #[derive(serde::Deserialize)]
        struct MlKem768Kat {
            algorithm: String,
            dk_hex: String,
            ek_hex: String,
            ct_hex: String,
            ss_hex: String,
        }

        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/mlkem768_kat.json");
        let json = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let kat: MlKem768Kat = serde_json::from_str(&json).expect("valid KAT JSON");
        assert_eq!(kat.algorithm, "ML-KEM-768");

        let dk_bytes = hex::decode(&kat.dk_hex).expect("dk hex");
        let ek_bytes = hex::decode(&kat.ek_hex).expect("ek hex");
        let ct_bytes = hex::decode(&kat.ct_hex).expect("ct hex");
        let expected_ss = hex::decode(&kat.ss_hex).expect("ss hex");

        assert_eq!(dk_bytes.len(), ML_KEM_768_DK_LEN);
        assert_eq!(ek_bytes.len(), ML_KEM_768_EK_LEN);
        assert_eq!(ct_bytes.len(), ML_KEM_768_CT_LEN);
        assert_eq!(expected_ss.len(), ML_KEM_768_SS_LEN);

        // FIPS 203 structural check: dk = dk_PKE (1152 B) || ek (1184 B) || H(ek) (32 B) || z (32 B)
        assert_eq!(
            &dk_bytes[1152..1152 + ML_KEM_768_EK_LEN],
            ek_bytes.as_slice()
        );

        validate_encapsulation_key(&ek_bytes).expect("KAT ek valid");
        let dk = MlKem768DecapsulationKey::from_bytes(&dk_bytes).expect("KAT dk valid");
        let derived_ss = dk.decapsulate_slice(&ct_bytes).expect("KAT decapsulate");
        assert_eq!(derived_ss.as_slice(), expected_ss.as_slice());
    }
}
