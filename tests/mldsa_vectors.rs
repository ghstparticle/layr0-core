//! U6 conformance & adversarial vector tests for ML-DSA-65 and multicodec key agility.
//!
//! Pins:
//! - C2SP `httpsig-pq` v1.0.1 ML-DSA-65 deterministic vector (`from_seed(ξ)` -> exact pk,
//!   deterministic signature verifies with empty context).
//! - All C2SP negative cases (modified component, LF->CRLF, trailing LF, bit flips,
//!   length mismatches, wrong key, non-empty context rejection).
//! - Multicodec dispatch (`0xed` Ed25519, `0x1211` ML-DSA-65; explicit rejection of
//!   P-384 `0x1201` and arbitrary unknown codes).
//! - Proptest randomized roundtrip & tamper-rejection properties.

use base64::prelude::*;
use proptest::prelude::*;
use sha2::{Digest, Sha256};

use layr0_core::error::ProofNetError;
use layr0_core::identity::mldsa::{
    encode_uvarint, KeyIdMultihash, MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature,
    ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, ML_DSA_65_SPKI_LEN, MULTICODEC_MLDSA65_PUB,
    MULTICODEC_P384_PUB,
};
use layr0_core::identity::{resolve_did_key_any, KeyAlgorithm, SigningIdentity, VerifyingKeyAny};

#[derive(serde::Deserialize)]
struct C2spGoldenFile {
    source: String,
    vector: C2spVector,
}

#[derive(serde::Deserialize)]
struct C2spVector {
    id: String,
    algorithm: String,
    private_key_seed_hex: String,
    public_key_base64: String,
    signature_base_base64: String,
    signature_base_length: usize,
    signature_base_sha256: String,
    deterministic_signature_base64: String,
}

fn load_c2sp_vector() -> C2spGoldenFile {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/c2sp_httpsig_pq_mldsa65.json");
    let raw = std::fs::read_to_string(&path).expect("read c2sp_httpsig_pq_mldsa65.json");
    serde_json::from_str(&raw).expect("parse c2sp_httpsig_pq_mldsa65.json")
}

#[test]
fn c2sp_mldsa65_seed_pk_and_deterministic_sig_match() {
    let file = load_c2sp_vector();
    assert_eq!(file.source, "https://c2sp.org/httpsig-pq@v1.0.1");
    let v = &file.vector;
    assert_eq!(v.id, "ml-dsa-65-deterministic");
    assert_eq!(v.algorithm, "ml-dsa-65");

    let seed = hex::decode(&v.private_key_seed_hex).expect("seed hex");
    let expected_pk = BASE64_STANDARD
        .decode(&v.public_key_base64)
        .expect("pk b64");
    let sig_base = BASE64_STANDARD
        .decode(&v.signature_base_base64)
        .expect("sig base b64");
    let det_sig = BASE64_STANDARD
        .decode(&v.deterministic_signature_base64)
        .expect("sig b64");

    assert_eq!(expected_pk.len(), ML_DSA_65_PK_LEN);
    assert_eq!(det_sig.len(), ML_DSA_65_SIG_LEN);
    assert_eq!(sig_base.len(), v.signature_base_length);
    assert_eq!(
        hex::encode(Sha256::digest(&sig_base)),
        v.signature_base_sha256
    );

    // 1. Seed expansion reproduces exact public key byte-for-byte.
    let kp = MlDsa65KeyPair::from_seed_slice(&seed).expect("from_seed");
    assert_eq!(
        kp.public_key().as_bytes().as_slice(),
        expected_pk.as_slice()
    );

    // 2. SPKI roundtrip matches 1,974 bytes.
    let spki = kp.public_key().to_spki();
    assert_eq!(spki.len(), ML_DSA_65_SPKI_LEN);
    let pk_from_spki = MlDsa65PublicKey::from_spki(&spki).expect("from_spki");
    assert_eq!(&pk_from_spki, kp.public_key());

    // 3. Deterministic C2SP signature verifies under pure ML-DSA-65 (empty context).
    let sig = MlDsa65Signature::from_bytes(&det_sig).expect("sig");
    assert!(kp.public_key().verify(&sig_base, &sig));
    assert!(pk_from_spki.verify(&sig_base, &sig));

    // 4. Fresh hedged signature signed by this keypair also verifies.
    let hedged = kp.sign(&sig_base).expect("hedged sign");
    assert!(kp.public_key().verify(&sig_base, &hedged));
}

#[test]
fn c2sp_negative_cases_all_reject() {
    let file = load_c2sp_vector();
    let v = &file.vector;

    let pk_bytes = BASE64_STANDARD.decode(&v.public_key_base64).unwrap();
    let sig_base = BASE64_STANDARD.decode(&v.signature_base_base64).unwrap();
    let det_sig = BASE64_STANDARD
        .decode(&v.deterministic_signature_base64)
        .unwrap();

    let pk = MlDsa65PublicKey::from_bytes(&pk_bytes).unwrap();
    let sig = MlDsa65Signature::from_bytes(&det_sig).unwrap();

    // Negative 1: LF -> CRLF
    let crlf_base = String::from_utf8(sig_base.clone())
        .unwrap()
        .replace('\n', "\r\n");
    assert!(!pk.verify(crlf_base.as_bytes(), &sig));

    // Negative 2: trailing LF appended
    let mut trailing_lf = sig_base.clone();
    trailing_lf.push(b'\n');
    assert!(!pk.verify(&trailing_lf, &sig));

    // Negative 3: substitute another alg value in @signature-params
    let swapped_alg = String::from_utf8(sig_base.clone())
        .unwrap()
        .replace("ml-dsa-65", "ml-dsa-44");
    assert!(!pk.verify(swapped_alg.as_bytes(), &sig));

    // Negative 4: prehashed digest instead of raw signature base
    let digest = Sha256::digest(&sig_base);
    assert!(!pk.verify(&digest, &sig));

    // Negative 5: simulated non-empty context prefix (FIPS 204 M' domain prefix is applied inside
    // ML-DSA.Verify with ctx=""; passing a context-framed buffer MUST fail).
    let mut ctx_framed = vec![0x00, 0x01, b'x'];
    ctx_framed.extend_from_slice(&sig_base);
    assert!(!pk.verify(&ctx_framed, &sig));

    // Negative 6: flipped signature bit, truncated sig, extended sig
    let mut flipped = det_sig.clone();
    flipped[123] ^= 0x80;
    assert!(pk.verify_slice(&sig_base, &flipped).is_err());
    assert!(matches!(
        pk.verify_slice(&sig_base, &det_sig[..ML_DSA_65_SIG_LEN - 1]),
        Err(ProofNetError::InvalidSignatureLength {
            expected: 3309,
            actual: 3308
        })
    ));
    let mut extended = det_sig.clone();
    extended.push(0x00);
    assert!(matches!(
        pk.verify_slice(&sig_base, &extended),
        Err(ProofNetError::InvalidSignatureLength {
            expected: 3309,
            actual: 3310
        })
    ));

    // Negative 7: wrong key of same parameter set
    let other = MlDsa65KeyPair::generate().unwrap();
    assert!(!other.public_key().verify(&sig_base, &sig));

    // Negative 8: 1,951-byte public key rejected
    assert!(MlDsa65PublicKey::from_bytes(&pk_bytes[..ML_DSA_65_PK_LEN - 1]).is_err());
}

#[test]
fn multicodec_dispatch_accepts_ed25519_and_mldsa65_and_rejects_p384() {
    // Ed25519 did:key
    let ed = SigningIdentity::generate();
    let ed_did = ed.to_did_key();
    let ed_any = VerifyingKeyAny::from_did_key(&ed_did).expect("ed25519 decode");
    assert_eq!(ed_any.algorithm(), KeyAlgorithm::Ed25519);
    assert_eq!(ed_any.signature_len(), 64);
    let ed_sig = ed.sign(b"hello");
    ed_any
        .verify(b"hello", &ed_sig.to_bytes())
        .expect("ed verify");

    // ML-DSA-65 did:key (compat decode only; identity v2 never mints did:key)
    let pq = MlDsa65KeyPair::generate().unwrap();
    let pq_mb = pq.public_key().to_multibase();
    let pq_did = format!("did:key:{pq_mb}");
    let pq_any = VerifyingKeyAny::from_did_key(&pq_did).expect("mldsa65 decode");
    assert_eq!(pq_any.algorithm(), KeyAlgorithm::MlDsa65);
    assert_eq!(pq_any.signature_len(), ML_DSA_65_SIG_LEN);
    let pq_sig = pq.sign(b"hello").unwrap();
    pq_any
        .verify(b"hello", pq_sig.as_bytes())
        .expect("pq verify");
    // Wrong signature length for ML-DSA-65 fails with typed error
    assert!(matches!(
        pq_any.verify(b"hello", &ed_sig.to_bytes()),
        Err(ProofNetError::InvalidSignatureLength {
            expected: 3309,
            actual: 64
        })
    ));

    // DID resolution for ML-DSA-65 compat did:key
    let pq_doc = resolve_did_key_any(&pq_did).expect("resolve mldsa65 did:key");
    assert_eq!(pq_doc.id, pq_did);
    assert_eq!(pq_doc.verification_method.len(), 1);
    assert!(pq_doc.key_agreement.is_empty());

    // P-384 did:key (0x1201) MUST be explicitly rejected with UnsupportedMulticodec
    let mut p384_raw = Vec::new();
    encode_uvarint(MULTICODEC_P384_PUB, &mut p384_raw);
    p384_raw.extend_from_slice(&[0x02; 49]); // compressed P-384 point length
    let p384_did = format!("did:key:z{}", bs58::encode(&p384_raw).into_string());
    let err = VerifyingKeyAny::from_did_key(&p384_did).unwrap_err();
    assert!(matches!(
        err,
        ProofNetError::UnsupportedMulticodec {
            code: MULTICODEC_P384_PUB,
            ..
        }
    ));
    assert!(resolve_did_key_any(&p384_did).is_err());

    // Arbitrary unknown multicodec (0x1200 P-256) rejected
    let mut p256_raw = Vec::new();
    encode_uvarint(0x1200, &mut p256_raw);
    p256_raw.extend_from_slice(&[0x02; 33]);
    let p256_did = format!("did:key:z{}", bs58::encode(&p256_raw).into_string());
    assert!(matches!(
        VerifyingKeyAny::from_did_key(&p256_did),
        Err(ProofNetError::UnsupportedMulticodec { code: 0x1200, .. })
    ));

    // Truncated ML-DSA-65 key inside valid 0x1211 prefix rejected
    let mut short_pq = Vec::new();
    encode_uvarint(MULTICODEC_MLDSA65_PUB, &mut short_pq);
    short_pq.extend_from_slice(&[0u8; 1951]);
    let short_pq_did = format!("did:key:z{}", bs58::encode(&short_pq).into_string());
    assert!(VerifyingKeyAny::from_did_key(&short_pq_did).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn prop_mldsa65_sign_verify_and_bitflip_reject(
        seed in prop::array::uniform32(any::<u8>()),
        msg in prop::collection::vec(any::<u8>(), 0..512),
        flip_idx in 0usize..ML_DSA_65_SIG_LEN,
        flip_mask in 1u8..=255u8,
    ) {
        let kp = MlDsa65KeyPair::from_seed(&seed).expect("seed keygen");
        let sig = kp.sign(&msg).expect("sign");
        prop_assert!(kp.public_key().verify(&msg, &sig));

        let kid = kp.key_id();
        prop_assert!(kid.matches_public_key(kp.public_key()));
        let kid_rt = KeyIdMultihash::from_base58(&kid.to_base58()).expect("kid b58");
        prop_assert_eq!(kid_rt, kid);

        let mut tampered = *sig.as_bytes();
        tampered[flip_idx] ^= flip_mask;
        prop_assert!(kp.public_key().verify_slice(&msg, &tampered).is_err());
    }
}
