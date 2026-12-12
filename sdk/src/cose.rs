//! COSE_Sign1 (tag 18) and COSE_Sign (tag 98) codecs for Layr0 PQC v2.
//!
//! Implements RFC 9052 (COSE), RFC 9964 (ML-DSA-65 `alg = -49`), RFC 9864
//! (Ed25519 `alg = -19`; deprecated `EdDSA = -8` is rejected), and RFC 9596
//! (`typ` header label `16`).
//!
//! # Security Invariants
//! 1. **Verify over received bytes:** `Sig_structure` is always constructed from
//!    the verbatim received `protected` and `payload` byte strings, never by
//!    re-encoding parsed maps.
//! 2. **No silent downgrade / strip-resistance (R10):** When an issuer lists an
//!    ML-DSA-65 key OR any Ed25519 signature carries the protected `pq-companion`
//!    header (`-65537`), verification MUST validate a matching ML-DSA-65 (`-49`)
//!    signature. "Accept if any signature verifies" is forbidden.
//! 3. **Fail-closed critical headers:** Any unknown label in `crit` (label `2`),
//!    any empty `crit` array, or any `crit` label absent from the protected map
//!    is rejected.
//! 4. **Typestate output:** Only verified signatures yield [`VerifiedCose`].

use std::collections::HashSet;
use std::io::Cursor;

use ciborium::Value as CborValue;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use layr0_core::identity::{KeyIdMultihash, MlDsa65KeyPair, MlDsa65PublicKey, SigningIdentity};
use subtle::ConstantTimeEq;

use crate::error::{Result, SdkError};
use crate::signer::MlDsa65Signer;

/// CBOR tag for `COSE_Sign1` (RFC 9052 §4.2).
pub const COSE_TAG_SIGN1: u64 = 18;

/// CBOR tag for `COSE_Sign` (RFC 9052 §4.1).
pub const COSE_TAG_SIGN: u64 = 98;

/// IANA COSE algorithm identifier for pure ML-DSA-65 (RFC 9964, empty context).
pub const COSE_ALG_ML_DSA_65: i64 = -49;

/// IANA COSE algorithm identifier for Ed25519 (RFC 9864; replaces deprecated EdDSA -8).
pub const COSE_ALG_ED25519: i64 = -19;

/// COSE header label `alg` (RFC 9052 §3.1).
pub const COSE_HDR_ALG: i64 = 1;

/// COSE header label `crit` (RFC 9052 §3.1).
pub const COSE_HDR_CRIT: i64 = 2;

/// COSE header label `content type` (RFC 9052 §3.1).
pub const COSE_HDR_CONTENT_TYPE: i64 = 3;

/// COSE header label `kid` (RFC 9052 §3.1).
pub const COSE_HDR_KID: i64 = 4;

/// COSE header label `typ` (RFC 9596).
pub const COSE_HDR_TYP: i64 = 16;

/// Layr0 private-use COSE header label for `pq-companion` (R10, private range `< -65536`).
///
/// Carried in the Ed25519 signer's **protected** header during the dual-sign overlap,
/// holding the 34-byte [`KeyIdMultihash`] of the companion ML-DSA-65 key.
pub const COSE_HDR_PQ_COMPANION: i64 = -65537;

/// COSE `typ` (header 16) for Layr0 v2 capability delegations.
pub const TYP_LAYR0_DELEGATION: &str = "application/layr0-dlg+cbor";

/// COSE `typ` (header 16) for MultiMail v2 service claims.
pub const TYP_LAYR0_MM_SERVICE: &str = "application/layr0-mm-svc+cbor";

/// Maximum accepted COSE message size in bytes (64 KiB).
pub const MAX_COSE_SIZE: usize = 65_536;

/// Supported COSE signing algorithms in Layr0 v2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CoseAlg {
    /// Pure ML-DSA-65 (`-49`, FIPS 204, empty context).
    MlDsa65,
    /// Ed25519 (`-19`, overlap only).
    Ed25519,
}

impl CoseAlg {
    pub const fn as_i64(self) -> i64 {
        match self {
            Self::MlDsa65 => COSE_ALG_ML_DSA_65,
            Self::Ed25519 => COSE_ALG_ED25519,
        }
    }

    pub fn from_i64(v: i64) -> Result<Self> {
        match v {
            COSE_ALG_ML_DSA_65 => Ok(Self::MlDsa65),
            COSE_ALG_ED25519 => Ok(Self::Ed25519),
            -8 => Err(SdkError::Deserialization(
                "COSE alg -8 (deprecated EdDSA) is rejected; use -19 (Ed25519) or -49 (ML-DSA-65)"
                    .into(),
            )),
            other => Err(SdkError::Deserialization(format!(
                "unsupported COSE alg {other}"
            ))),
        }
    }
}

/// Parsed COSE protected header parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedHeader {
    pub alg: Option<CoseAlg>,
    pub kid: Option<Vec<u8>>,
    pub typ: Option<String>,
    pub content_type: Option<String>,
    pub pq_companion: Option<KeyIdMultihash>,
}

/// Unverified parsed `COSE_Sign1` preserving exact received bytes for `Sig_structure`.
#[derive(Clone, Debug)]
pub struct ParsedCoseSign1 {
    pub protected_raw: Vec<u8>,
    pub protected: ProtectedHeader,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

/// One signer entry inside an unverified `COSE_Sign`.
#[derive(Clone, Debug)]
pub struct ParsedCoseSignature {
    pub protected_raw: Vec<u8>,
    pub protected: ProtectedHeader,
    pub signature: Vec<u8>,
}

/// Unverified parsed `COSE_Sign` (multi-signature) preserving exact received bytes.
#[derive(Clone, Debug)]
pub struct ParsedCoseSign {
    pub body_protected_raw: Vec<u8>,
    pub body_protected: ProtectedHeader,
    pub payload: Vec<u8>,
    pub signatures: Vec<ParsedCoseSignature>,
}

/// Unverified parsed COSE message (`COSE_Sign1` or `COSE_Sign`).
#[derive(Clone, Debug)]
pub enum ParsedCose {
    Sign1(ParsedCoseSign1),
    Sign(ParsedCoseSign),
}

/// Issuer verification key set for strip-resistant COSE verification (R10).
#[derive(Clone, Debug, Default)]
pub struct IssuerKeySet {
    /// Issuer's ML-DSA-65 public key, if listed in the issuer's DID document / trust anchor.
    /// Whenever `Some`, verification REQUIRES a valid ML-DSA-65 (`-49`) signature.
    pub mldsa65: Option<MlDsa65PublicKey>,
    /// Issuer's legacy Ed25519 public key (overlap only).
    pub ed25519: Option<VerifyingKey>,
}

/// Typestate proof that a COSE message passed cryptographic verification,
/// `alg`/key agreement, critical-header checks, and PQ strip-resistance.
///
/// Private fields guarantee this struct can only be obtained from a verifying function.
#[derive(Clone, Debug)]
pub struct VerifiedCose {
    payload: Vec<u8>,
    typ: Option<String>,
    mldsa65_kid: Option<KeyIdMultihash>,
    verified_mldsa65: bool,
    verified_ed25519: bool,
}

impl VerifiedCose {
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }

    pub fn mldsa65_kid(&self) -> Option<KeyIdMultihash> {
        self.mldsa65_kid
    }

    pub fn verified_mldsa65(&self) -> bool {
        self.verified_mldsa65
    }

    pub fn verified_ed25519(&self) -> bool {
        self.verified_ed25519
    }
}

/// Build the RFC 9052 §4.4 `Sig_structure` for `COSE_Sign1`:
/// `["Signature1", body_protected, external_aad, payload]`.
pub fn build_sig1_structure(
    body_protected: &[u8],
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    let arr = CborValue::Array(vec![
        CborValue::Text("Signature1".to_string()),
        CborValue::Bytes(body_protected.to_vec()),
        CborValue::Bytes(external_aad.to_vec()),
        CborValue::Bytes(payload.to_vec()),
    ]);
    cbor_encode(&arr)
}

/// Build the RFC 9052 §4.4 `Sig_structure` for a `COSE_Sign` signer:
/// `["Signature", body_protected, sign_protected, external_aad, payload]`.
pub fn build_sig_structure(
    body_protected: &[u8],
    sign_protected: &[u8],
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    let arr = CborValue::Array(vec![
        CborValue::Text("Signature".to_string()),
        CborValue::Bytes(body_protected.to_vec()),
        CborValue::Bytes(sign_protected.to_vec()),
        CborValue::Bytes(external_aad.to_vec()),
        CborValue::Bytes(payload.to_vec()),
    ]);
    cbor_encode(&arr)
}

/// Sign a payload as a tagged `COSE_Sign1` (tag 18) with ML-DSA-65 (`alg = -49`),
/// protected `kid` (`KeyIdMultihash`), and `typ` (header 16).
pub fn sign1_mldsa65(
    keypair: &MlDsa65KeyPair,
    typ: &str,
    payload: &[u8],
    external_aad: &[u8],
) -> Result<Vec<u8>> {
    sign1_mldsa65_with_signer(keypair, typ, payload, external_aad)
}

/// Hardware-agnostic variant of [`sign1_mldsa65`] taking any [`MlDsa65Signer`].
pub fn sign1_mldsa65_with_signer(
    signer: &(impl MlDsa65Signer + ?Sized),
    typ: &str,
    payload: &[u8],
    external_aad: &[u8],
) -> Result<Vec<u8>> {
    let kid = signer.key_id();
    let protected_map = CborValue::Map(vec![
        (
            CborValue::Integer(COSE_HDR_ALG.into()),
            CborValue::Integer(COSE_ALG_ML_DSA_65.into()),
        ),
        (
            CborValue::Integer(COSE_HDR_KID.into()),
            CborValue::Bytes(kid.as_bytes().to_vec()),
        ),
        (
            CborValue::Integer(COSE_HDR_TYP.into()),
            CborValue::Text(typ.to_string()),
        ),
    ]);
    let protected_bytes = cbor_encode(&protected_map)?;
    let sig_structure = build_sig1_structure(&protected_bytes, external_aad, payload)?;
    let sig = signer.sign(&sig_structure)?;

    let cose_arr = CborValue::Array(vec![
        CborValue::Bytes(protected_bytes),
        CborValue::Map(vec![]),
        CborValue::Bytes(payload.to_vec()),
        CborValue::Bytes(sig.as_bytes().to_vec()),
    ]);
    cbor_encode(&CborValue::Tag(COSE_TAG_SIGN1, Box::new(cose_arr)))
}

/// Sign a payload as a tagged `COSE_Sign1` (tag 18) with Ed25519 (`alg = -19`).
///
/// Only intended for legacy/test fixtures; overlap dual-signing MUST use [`sign_dual`].
pub fn sign1_ed25519(
    identity: &SigningIdentity,
    typ: &str,
    payload: &[u8],
    external_aad: &[u8],
) -> Result<Vec<u8>> {
    let kid = KeyIdMultihash::from_raw_public_key_bytes(identity.verifying_key_bytes());
    let protected_map = CborValue::Map(vec![
        (
            CborValue::Integer(COSE_HDR_ALG.into()),
            CborValue::Integer(COSE_ALG_ED25519.into()),
        ),
        (
            CborValue::Integer(COSE_HDR_KID.into()),
            CborValue::Bytes(kid.as_bytes().to_vec()),
        ),
        (
            CborValue::Integer(COSE_HDR_TYP.into()),
            CborValue::Text(typ.to_string()),
        ),
    ]);
    let protected_bytes = cbor_encode(&protected_map)?;
    let sig_structure = build_sig1_structure(&protected_bytes, external_aad, payload)?;
    let sig = identity.sign(&sig_structure);

    let cose_arr = CborValue::Array(vec![
        CborValue::Bytes(protected_bytes),
        CborValue::Map(vec![]),
        CborValue::Bytes(payload.to_vec()),
        CborValue::Bytes(sig.to_bytes().to_vec()),
    ]);
    cbor_encode(&CborValue::Tag(COSE_TAG_SIGN1, Box::new(cose_arr)))
}

/// Dual-sign a single payload as a tagged `COSE_Sign` (tag 98) carrying both
/// ML-DSA-65 (`-49`) and Ed25519 (`-19` with protected `pq-companion` `-65537`
/// naming the ML-DSA-65 `kid`) per R10.
pub fn sign_dual(
    mldsa_keypair: &MlDsa65KeyPair,
    ed25519_identity: &SigningIdentity,
    typ: &str,
    payload: &[u8],
    external_aad: &[u8],
) -> Result<Vec<u8>> {
    sign_dual_with_signer(mldsa_keypair, ed25519_identity, typ, payload, external_aad)
}

/// Hardware-agnostic variant of [`sign_dual`] taking any [`MlDsa65Signer`].
pub fn sign_dual_with_signer(
    mldsa_signer: &(impl MlDsa65Signer + ?Sized),
    ed25519_identity: &SigningIdentity,
    typ: &str,
    payload: &[u8],
    external_aad: &[u8],
) -> Result<Vec<u8>> {
    let body_protected_map = CborValue::Map(vec![(
        CborValue::Integer(COSE_HDR_TYP.into()),
        CborValue::Text(typ.to_string()),
    )]);
    let body_protected_bytes = cbor_encode(&body_protected_map)?;

    // Signer 1: ML-DSA-65 (-49)
    let pq_kid = mldsa_signer.key_id();
    let pq_prot_map = CborValue::Map(vec![
        (
            CborValue::Integer(COSE_HDR_ALG.into()),
            CborValue::Integer(COSE_ALG_ML_DSA_65.into()),
        ),
        (
            CborValue::Integer(COSE_HDR_KID.into()),
            CborValue::Bytes(pq_kid.as_bytes().to_vec()),
        ),
    ]);
    let pq_prot_bytes = cbor_encode(&pq_prot_map)?;
    let pq_sig_struct =
        build_sig_structure(&body_protected_bytes, &pq_prot_bytes, external_aad, payload)?;
    let pq_sig = mldsa_signer.sign(&pq_sig_struct)?;

    // Signer 2: Ed25519 (-19) with protected `pq-companion` (-65537) = ML-DSA-65 kid
    let ed_kid = KeyIdMultihash::from_raw_public_key_bytes(ed25519_identity.verifying_key_bytes());
    let ed_prot_map = CborValue::Map(vec![
        (
            CborValue::Integer(COSE_HDR_ALG.into()),
            CborValue::Integer(COSE_ALG_ED25519.into()),
        ),
        (
            CborValue::Integer(COSE_HDR_KID.into()),
            CborValue::Bytes(ed_kid.as_bytes().to_vec()),
        ),
        (
            CborValue::Integer(COSE_HDR_PQ_COMPANION.into()),
            CborValue::Bytes(pq_kid.as_bytes().to_vec()),
        ),
    ]);
    let ed_prot_bytes = cbor_encode(&ed_prot_map)?;
    let ed_sig_struct =
        build_sig_structure(&body_protected_bytes, &ed_prot_bytes, external_aad, payload)?;
    let ed_sig = ed25519_identity.sign(&ed_sig_struct);

    let signatures = CborValue::Array(vec![
        CborValue::Array(vec![
            CborValue::Bytes(pq_prot_bytes),
            CborValue::Map(vec![]),
            CborValue::Bytes(pq_sig.as_bytes().to_vec()),
        ]),
        CborValue::Array(vec![
            CborValue::Bytes(ed_prot_bytes),
            CborValue::Map(vec![]),
            CborValue::Bytes(ed_sig.to_bytes().to_vec()),
        ]),
    ]);

    let cose_arr = CborValue::Array(vec![
        CborValue::Bytes(body_protected_bytes),
        CborValue::Map(vec![]),
        CborValue::Bytes(payload.to_vec()),
        signatures,
    ]);
    cbor_encode(&CborValue::Tag(COSE_TAG_SIGN, Box::new(cose_arr)))
}

/// Parse an unverified `COSE_Sign1` or `COSE_Sign` from CBOR bytes, rejecting
/// oversized inputs, trailing bytes, unknown tags, duplicate protected keys,
/// and unknown critical headers.
pub fn parse_cose(bytes: &[u8]) -> Result<ParsedCose> {
    if bytes.len() > MAX_COSE_SIZE {
        return Err(SdkError::Deserialization(format!(
            "COSE message exceeds maximum {MAX_COSE_SIZE} bytes (got {})",
            bytes.len()
        )));
    }
    let mut cursor = Cursor::new(bytes);
    let root: CborValue = ciborium::from_reader(&mut cursor)
        .map_err(|e| SdkError::Deserialization(format!("invalid COSE CBOR: {e}")))?;
    if cursor.position() as usize != bytes.len() {
        return Err(SdkError::Deserialization(
            "trailing bytes after COSE CBOR value".into(),
        ));
    }

    let (tag, inner) = match root {
        CborValue::Tag(t, b) => (t, *b),
        _ => {
            return Err(SdkError::Deserialization(
                "COSE message must carry CBOR tag 18 (COSE_Sign1) or 98 (COSE_Sign)".into(),
            ));
        }
    };

    let items = match inner {
        CborValue::Array(arr) if arr.len() == 4 => arr,
        _ => {
            return Err(SdkError::Deserialization(
                "COSE structure must be a 4-element CBOR array".into(),
            ));
        }
    };

    let mut it = items.into_iter();
    let protected_raw = expect_bytes(it.next().unwrap(), "protected header")?;
    let unprotected_map = expect_map(it.next().unwrap(), "unprotected header")?;
    let payload = expect_bytes(it.next().unwrap(), "payload")?;
    let fourth = it.next().unwrap();

    let (protected, protected_labels) = parse_protected_header(&protected_raw)?;
    check_unprotected_no_overlap(&unprotected_map, &protected_labels)?;

    match tag {
        COSE_TAG_SIGN1 => {
            let signature = expect_bytes(fourth, "signature")?;
            Ok(ParsedCose::Sign1(ParsedCoseSign1 {
                protected_raw,
                protected,
                payload,
                signature,
            }))
        }
        COSE_TAG_SIGN => {
            let sig_entries = match fourth {
                CborValue::Array(arr) => arr,
                _ => {
                    return Err(SdkError::Deserialization(
                        "COSE_Sign signatures field must be an array".into(),
                    ));
                }
            };
            if sig_entries.is_empty() {
                return Err(SdkError::Deserialization(
                    "COSE_Sign must contain at least one signature".into(),
                ));
            }
            if sig_entries.len() > 8 {
                return Err(SdkError::Deserialization(
                    "COSE_Sign contains too many signatures".into(),
                ));
            }
            let mut signatures = Vec::with_capacity(sig_entries.len());
            for entry in sig_entries {
                let parts = match entry {
                    CborValue::Array(a) if a.len() == 3 => a,
                    _ => {
                        return Err(SdkError::Deserialization(
                            "COSE_Signature entry must be a 3-element array".into(),
                        ));
                    }
                };
                let mut pit = parts.into_iter();
                let sp_raw = expect_bytes(pit.next().unwrap(), "signer protected header")?;
                let su_map = expect_map(pit.next().unwrap(), "signer unprotected header")?;
                let sig = expect_bytes(pit.next().unwrap(), "signer signature")?;
                let (sp, sp_labels) = parse_protected_header(&sp_raw)?;
                check_unprotected_no_overlap(&su_map, &sp_labels)?;
                signatures.push(ParsedCoseSignature {
                    protected_raw: sp_raw,
                    protected: sp,
                    signature: sig,
                });
            }
            Ok(ParsedCose::Sign(ParsedCoseSign {
                body_protected_raw: protected_raw,
                body_protected: protected,
                payload,
                signatures,
            }))
        }
        other => Err(SdkError::Deserialization(format!(
            "unsupported COSE CBOR tag {other} (expected 18 or 98)"
        ))),
    }
}

/// Verify a `COSE_Sign1` or `COSE_Sign` message against `issuer_keys`, enforcing:
/// - Verification over verbatim received bytes (never re-encoded protected headers).
/// - Strict `alg` vs key type agreement and signature length validation.
/// - Expected `typ` check (if provided).
/// - `H(pk) == kid` check whenever `kid` is present.
/// - **PQ strip-resistance (R10):** whenever `issuer_keys.mldsa65.is_some()` OR any
///   Ed25519 signer carries `pq-companion`, a valid ML-DSA-65 signature is mandatory.
pub fn verify_cose(
    bytes: &[u8],
    issuer_keys: &IssuerKeySet,
    expected_typ: Option<&str>,
    external_aad: &[u8],
) -> Result<VerifiedCose> {
    let parsed = parse_cose(bytes)?;
    match parsed {
        ParsedCose::Sign1(s1) => verify_parsed_sign1(&s1, issuer_keys, expected_typ, external_aad),
        ParsedCose::Sign(ms) => verify_parsed_sign(&ms, issuer_keys, expected_typ, external_aad),
    }
}

/// Convenience helper: verify a `COSE_Sign1` against a single ML-DSA-65 public key.
pub fn verify_sign1_mldsa65(
    bytes: &[u8],
    pk: &MlDsa65PublicKey,
    expected_typ: Option<&str>,
    external_aad: &[u8],
) -> Result<VerifiedCose> {
    let keys = IssuerKeySet {
        mldsa65: Some(pk.clone()),
        ed25519: None,
    };
    verify_cose(bytes, &keys, expected_typ, external_aad)
}

fn verify_parsed_sign1(
    s1: &ParsedCoseSign1,
    issuer_keys: &IssuerKeySet,
    expected_typ: Option<&str>,
    external_aad: &[u8],
) -> Result<VerifiedCose> {
    check_typ(s1.protected.typ.as_deref(), expected_typ)?;

    let alg = s1
        .protected
        .alg
        .ok_or_else(|| SdkError::Deserialization("COSE_Sign1 missing protected alg".into()))?;

    // If the issuer lists an ML-DSA-65 key, a non-ML-DSA COSE_Sign1 MUST be rejected (R10).
    if issuer_keys.mldsa65.is_some() && alg != CoseAlg::MlDsa65 {
        return Err(SdkError::SignatureVerificationFailed);
    }

    // If an Ed25519 COSE_Sign1 carries pq-companion, a lone Ed25519 signature is stripped!
    if s1.protected.pq_companion.is_some() {
        return Err(SdkError::SignatureVerificationFailed);
    }

    // CRITICAL: Sig_structure uses verbatim received `protected_raw` and `payload` bytes.
    let sig_structure = build_sig1_structure(&s1.protected_raw, external_aad, &s1.payload)?;

    match alg {
        CoseAlg::MlDsa65 => {
            let pk = issuer_keys
                .mldsa65
                .as_ref()
                .ok_or(SdkError::SignatureVerificationFailed)?;
            let kid = check_mldsa_kid(s1.protected.kid.as_deref(), pk)?;
            pk.verify_slice(&sig_structure, &s1.signature)
                .map_err(|_| SdkError::SignatureVerificationFailed)?;
            Ok(VerifiedCose {
                payload: s1.payload.clone(),
                typ: s1.protected.typ.clone(),
                mldsa65_kid: Some(kid),
                verified_mldsa65: true,
                verified_ed25519: false,
            })
        }
        CoseAlg::Ed25519 => {
            let vk = issuer_keys
                .ed25519
                .as_ref()
                .ok_or(SdkError::SignatureVerificationFailed)?;
            check_ed25519_kid(s1.protected.kid.as_deref(), vk)?;
            let sig = Ed25519Signature::from_slice(&s1.signature)
                .map_err(|_| SdkError::SignatureVerificationFailed)?;
            vk.verify_strict(&sig_structure, &sig)
                .map_err(|_| SdkError::SignatureVerificationFailed)?;
            Ok(VerifiedCose {
                payload: s1.payload.clone(),
                typ: s1.protected.typ.clone(),
                mldsa65_kid: None,
                verified_mldsa65: false,
                verified_ed25519: true,
            })
        }
    }
}

fn verify_parsed_sign(
    ms: &ParsedCoseSign,
    issuer_keys: &IssuerKeySet,
    expected_typ: Option<&str>,
    external_aad: &[u8],
) -> Result<VerifiedCose> {
    check_typ(ms.body_protected.typ.as_deref(), expected_typ)?;

    let mut seen_algs = HashSet::new();
    let mut verified_pq_kid: Option<KeyIdMultihash> = None;
    let mut verified_ed = false;
    let mut companion_required_kid: Option<KeyIdMultihash> = None;

    for sig_entry in &ms.signatures {
        let alg = sig_entry.protected.alg.ok_or_else(|| {
            SdkError::Deserialization("COSE_Signature missing protected alg".into())
        })?;
        if !seen_algs.insert(alg) {
            return Err(SdkError::Deserialization(
                "COSE_Sign contains duplicate algorithm entries".into(),
            ));
        }

        // Record any pq-companion marker even before verifying, so strip detection is fail-closed.
        if let Some(comp_kid) = sig_entry.protected.pq_companion {
            if alg != CoseAlg::Ed25519 {
                return Err(SdkError::Deserialization(
                    "pq-companion header is only valid on Ed25519 COSE signatures".into(),
                ));
            }
            companion_required_kid = Some(comp_kid);
        }

        // CRITICAL: Sig_structure uses verbatim received body_protected_raw, sign protected_raw, payload.
        let sig_structure = build_sig_structure(
            &ms.body_protected_raw,
            &sig_entry.protected_raw,
            external_aad,
            &ms.payload,
        )?;

        match alg {
            CoseAlg::MlDsa65 => {
                if let Some(pk) = issuer_keys.mldsa65.as_ref() {
                    let kid = check_mldsa_kid(sig_entry.protected.kid.as_deref(), pk)?;
                    pk.verify_slice(&sig_structure, &sig_entry.signature)
                        .map_err(|_| SdkError::SignatureVerificationFailed)?;
                    verified_pq_kid = Some(kid);
                } else {
                    // ML-DSA-65 signature present, but no ML-DSA-65 key provided to verify it.
                    return Err(SdkError::SignatureVerificationFailed);
                }
            }
            CoseAlg::Ed25519 => {
                // Fail closed (N1): reject any Ed25519 signature entry when the issuer
                // has no Ed25519 key rather than silently skipping an unverified entry.
                let vk = issuer_keys
                    .ed25519
                    .as_ref()
                    .ok_or(SdkError::SignatureVerificationFailed)?;
                check_ed25519_kid(sig_entry.protected.kid.as_deref(), vk)?;
                let sig = Ed25519Signature::from_slice(&sig_entry.signature)
                    .map_err(|_| SdkError::SignatureVerificationFailed)?;
                vk.verify_strict(&sig_structure, &sig)
                    .map_err(|_| SdkError::SignatureVerificationFailed)?;
                verified_ed = true;
            }
        }
    }

    // R10 strip-resistance enforcement:
    // 1. If the issuer lists an ML-DSA-65 key, a verified ML-DSA-65 signature is MANDATORY.
    if issuer_keys.mldsa65.is_some() && verified_pq_kid.is_none() {
        return Err(SdkError::SignatureVerificationFailed);
    }

    // 2. If any Ed25519 signature carried a `pq-companion` marker, a verified ML-DSA-65
    //    signature matching that exact `kid` is MANDATORY.
    if let Some(required_kid) = companion_required_kid {
        match verified_pq_kid {
            Some(actual_kid)
                if bool::from(actual_kid.as_bytes().ct_eq(required_kid.as_bytes())) => {}
            _ => return Err(SdkError::SignatureVerificationFailed),
        }
    }

    // 3. At least one signature must have verified.
    if verified_pq_kid.is_none() && !verified_ed {
        return Err(SdkError::SignatureVerificationFailed);
    }

    Ok(VerifiedCose {
        payload: ms.payload.clone(),
        typ: ms.body_protected.typ.clone(),
        mldsa65_kid: verified_pq_kid,
        verified_mldsa65: verified_pq_kid.is_some(),
        verified_ed25519: verified_ed,
    })
}

fn check_typ(actual: Option<&str>, expected: Option<&str>) -> Result<()> {
    if let Some(exp) = expected {
        if actual != Some(exp) {
            return Err(SdkError::Deserialization(format!(
                "COSE typ mismatch: expected '{exp}', got {:?}",
                actual
            )));
        }
    }
    Ok(())
}

fn check_mldsa_kid(kid_bytes: Option<&[u8]>, pk: &MlDsa65PublicKey) -> Result<KeyIdMultihash> {
    let derived = pk.key_id();
    if let Some(raw) = kid_bytes {
        let parsed =
            KeyIdMultihash::from_bytes(raw).map_err(|_| SdkError::SignatureVerificationFailed)?;
        if !parsed.matches_public_key(pk) {
            return Err(SdkError::SignatureVerificationFailed);
        }
    }
    Ok(derived)
}

fn check_ed25519_kid(kid_bytes: Option<&[u8]>, vk: &VerifyingKey) -> Result<()> {
    if let Some(raw) = kid_bytes {
        let parsed =
            KeyIdMultihash::from_bytes(raw).map_err(|_| SdkError::SignatureVerificationFailed)?;
        if !parsed.matches_raw_bytes(vk.as_bytes()) {
            return Err(SdkError::SignatureVerificationFailed);
        }
    }
    Ok(())
}

fn check_unprotected_no_overlap(
    unprotected: &[(CborValue, CborValue)],
    protected_labels: &HashSet<i64>,
) -> Result<()> {
    let mut seen_unprot = HashSet::new();
    for (k, _) in unprotected {
        if let CborValue::Integer(int) = k {
            let label = i64::try_from(i128::from(*int)).map_err(|_| {
                SdkError::Deserialization("COSE unprotected header label out of i64 range".into())
            })?;
            if !seen_unprot.insert(label) {
                return Err(SdkError::Deserialization(format!(
                    "duplicate COSE unprotected header label {label}"
                )));
            }
            // RFC 9052 §3: Header labels MUST NOT appear in both protected and unprotected maps.
            if protected_labels.contains(&label) {
                return Err(SdkError::Deserialization(format!(
                    "COSE header label {label} overlaps between protected and unprotected maps"
                )));
            }
        }
    }
    Ok(())
}

fn parse_protected_header(raw: &[u8]) -> Result<(ProtectedHeader, HashSet<i64>)> {
    if raw.is_empty() {
        return Ok((
            ProtectedHeader {
                alg: None,
                kid: None,
                typ: None,
                content_type: None,
                pq_companion: None,
            },
            HashSet::new(),
        ));
    }
    let mut cursor = Cursor::new(raw);
    let val: CborValue = ciborium::from_reader(&mut cursor)
        .map_err(|e| SdkError::Deserialization(format!("invalid protected header CBOR: {e}")))?;
    if cursor.position() as usize != raw.len() {
        return Err(SdkError::Deserialization(
            "trailing bytes in protected header CBOR".into(),
        ));
    }
    let entries = match val {
        CborValue::Map(m) => m,
        _ => {
            return Err(SdkError::Deserialization(
                "COSE protected header must be a CBOR map".into(),
            ));
        }
    };

    let mut seen_int_keys = HashSet::new();
    let mut alg = None;
    let mut kid = None;
    let mut typ = None;
    let mut content_type = None;
    let mut pq_companion = None;
    let mut crit_labels: Option<Vec<CborValue>> = None;

    for (k, v) in entries {
        let label = match k {
            CborValue::Integer(int) => i128::from(int),
            _ => {
                return Err(SdkError::Deserialization(
                    "COSE protected header keys must be integers".into(),
                ));
            }
        };
        let label_i64 = i64::try_from(label).map_err(|_| {
            SdkError::Deserialization("COSE protected header label out of i64 range".into())
        })?;
        if !seen_int_keys.insert(label_i64) {
            return Err(SdkError::Deserialization(format!(
                "duplicate COSE protected header label {label_i64}"
            )));
        }

        match label_i64 {
            COSE_HDR_ALG => {
                let a = match v {
                    CborValue::Integer(int) => i64::try_from(i128::from(int))
                        .map_err(|_| SdkError::Deserialization("COSE alg out of range".into()))?,
                    _ => {
                        return Err(SdkError::Deserialization(
                            "COSE alg header must be an integer".into(),
                        ));
                    }
                };
                alg = Some(CoseAlg::from_i64(a)?);
            }
            COSE_HDR_CRIT => match v {
                CborValue::Array(arr) if !arr.is_empty() => crit_labels = Some(arr),
                _ => {
                    return Err(SdkError::Deserialization(
                        "COSE crit header must be a non-empty array".into(),
                    ));
                }
            },
            COSE_HDR_CONTENT_TYPE => match v {
                CborValue::Text(s) => content_type = Some(s),
                CborValue::Integer(i) => content_type = Some(i128::from(i).to_string()),
                _ => {
                    return Err(SdkError::Deserialization(
                        "COSE content_type header must be text or uint".into(),
                    ));
                }
            },
            COSE_HDR_KID => {
                let b = expect_bytes(v, "kid")?;
                kid = Some(b);
            }
            COSE_HDR_TYP => match v {
                CborValue::Text(s) => typ = Some(s),
                _ => {
                    return Err(SdkError::Deserialization(
                        "COSE typ header (16) must be a text string".into(),
                    ));
                }
            },
            COSE_HDR_PQ_COMPANION => {
                let b = expect_bytes(v, "pq-companion")?;
                let kh = KeyIdMultihash::from_bytes(&b).map_err(|e| {
                    SdkError::Deserialization(format!("invalid pq-companion kid multihash: {e}"))
                })?;
                pq_companion = Some(kh);
            }
            _ => {
                // Unknown non-critical protected header: ignored unless referenced in `crit`.
            }
        }
    }

    // RFC 9052 §3.1: Validate `crit` header fail-closed.
    if let Some(crits) = crit_labels {
        for item in crits {
            let crit_id = match item {
                CborValue::Integer(int) => i64::try_from(i128::from(int)).map_err(|_| {
                    SdkError::Deserialization("unknown critical COSE header label".into())
                })?,
                _ => {
                    return Err(SdkError::Deserialization(
                        "unknown non-integer critical COSE header label".into(),
                    ));
                }
            };
            let understood = matches!(
                crit_id,
                COSE_HDR_ALG
                    | COSE_HDR_CRIT
                    | COSE_HDR_CONTENT_TYPE
                    | COSE_HDR_KID
                    | COSE_HDR_TYP
                    | COSE_HDR_PQ_COMPANION
            );
            if !understood {
                return Err(SdkError::Deserialization(format!(
                    "unsupported critical COSE header label {crit_id}"
                )));
            }
            if !seen_int_keys.contains(&crit_id) {
                return Err(SdkError::Deserialization(format!(
                    "critical COSE header label {crit_id} is absent from protected headers"
                )));
            }
        }
    }

    Ok((
        ProtectedHeader {
            alg,
            kid,
            typ,
            content_type,
            pq_companion,
        },
        seen_int_keys,
    ))
}

fn expect_bytes(val: CborValue, field: &str) -> Result<Vec<u8>> {
    match val {
        CborValue::Bytes(b) => Ok(b),
        _ => Err(SdkError::Deserialization(format!(
            "COSE {field} must be a byte string"
        ))),
    }
}

fn expect_map(val: CborValue, field: &str) -> Result<Vec<(CborValue, CborValue)>> {
    match val {
        CborValue::Map(m) => Ok(m),
        _ => Err(SdkError::Deserialization(format!(
            "COSE {field} must be a CBOR map"
        ))),
    }
}

fn cbor_encode(val: &CborValue) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::into_writer(val, &mut buf)
        .map_err(|e| SdkError::Serialization(format!("CBOR encode failed: {e}")))?;
    Ok(buf)
}
