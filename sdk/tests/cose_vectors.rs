//! U7 conformance, strip-resistance, received-bytes, and property tests for COSE & JWS.

use ciborium::Value as CborValue;
use proptest::prelude::*;

use layr0_core::identity::{MlDsa65KeyPair, SigningIdentity};
use layr0_sdk::cose::{
    build_sig1_structure, parse_cose, sign1_ed25519, sign1_mldsa65, sign_dual, verify_cose,
    verify_sign1_mldsa65, IssuerKeySet, COSE_ALG_ED25519, COSE_ALG_ML_DSA_65, COSE_HDR_ALG,
    COSE_HDR_CRIT, COSE_HDR_KID, COSE_HDR_TYP, COSE_TAG_SIGN, COSE_TAG_SIGN1, TYP_LAYR0_DELEGATION,
};
use layr0_sdk::jcs::to_jcs_bytes;
use layr0_sdk::jws::{
    sign_detached_ed25519, sign_detached_mldsa65, verify_detached_ed25519, verify_detached_mldsa65,
    DetachedJws,
};

#[test]
fn cose_sign1_mldsa65_round_trip_and_typ_check() {
    let kp = MlDsa65KeyPair::generate().unwrap();
    let payload = b"cose delegation payload";
    let token = sign1_mldsa65(&kp, TYP_LAYR0_DELEGATION, payload, b"").unwrap();

    let verified =
        verify_sign1_mldsa65(&token, kp.public_key(), Some(TYP_LAYR0_DELEGATION), b"").unwrap();
    assert_eq!(verified.payload(), payload);
    assert_eq!(verified.typ(), Some(TYP_LAYR0_DELEGATION));
    assert_eq!(verified.mldsa65_kid(), Some(kp.key_id()));
    assert!(verified.verified_mldsa65());
    assert!(!verified.verified_ed25519());

    // Wrong expected typ fails closed
    assert!(verify_sign1_mldsa65(&token, kp.public_key(), Some("application/other"), b"").is_err());

    // Wrong external_aad fails
    assert!(
        verify_sign1_mldsa65(&token, kp.public_key(), Some(TYP_LAYR0_DELEGATION), b"aad").is_err()
    );
}

#[test]
fn cose_sign_dual_verifies_and_rejects_stripped_mldsa_signature() {
    let pq = MlDsa65KeyPair::generate().unwrap();
    let ed = SigningIdentity::generate();
    let payload = b"dual-signed overlap delegation";

    let dual = sign_dual(&pq, &ed, TYP_LAYR0_DELEGATION, payload, b"").unwrap();

    let both_keys = IssuerKeySet {
        mldsa65: Some(pq.public_key().clone()),
        ed25519: Some(*ed.verifying_key()),
    };
    let verified = verify_cose(&dual, &both_keys, Some(TYP_LAYR0_DELEGATION), b"").unwrap();
    assert_eq!(verified.payload(), payload);
    assert!(verified.verified_mldsa65());
    assert!(verified.verified_ed25519());
    assert_eq!(verified.mldsa65_kid(), Some(pq.key_id()));

    // Adversarial R10 strip attack #1: strip the ML-DSA-65 signature from COSE_Sign,
    // leaving only the valid Ed25519 signature (which carries `pq-companion`).
    let root: CborValue = ciborium::from_reader(dual.as_slice()).unwrap();
    let CborValue::Tag(COSE_TAG_SIGN, boxed) = root else {
        panic!("expected COSE_Sign tag 98");
    };
    let CborValue::Array(mut parts) = *boxed else {
        panic!("expected 4-element array");
    };
    let CborValue::Array(sigs) = parts.pop().unwrap() else {
        panic!("expected signatures array");
    };
    assert_eq!(sigs.len(), 2);
    // Keep only the Ed25519 signature (index 1)
    parts.push(CborValue::Array(vec![sigs[1].clone()]));
    let mut stripped = Vec::new();
    ciborium::into_writer(
        &CborValue::Tag(COSE_TAG_SIGN, Box::new(CborValue::Array(parts))),
        &mut stripped,
    )
    .unwrap();

    // Must fail BOTH when verifier has both keys AND even when verifier was only given Ed25519
    // (because the Ed25519 protected header contains `pq-companion`!).
    assert!(verify_cose(&stripped, &both_keys, Some(TYP_LAYR0_DELEGATION), b"").is_err());
    let ed_only_keys = IssuerKeySet {
        mldsa65: None,
        ed25519: Some(*ed.verifying_key()),
    };
    assert!(verify_cose(&stripped, &ed_only_keys, Some(TYP_LAYR0_DELEGATION), b"").is_err());

    // Adversarial R10 strip attack #2: attacker presents a standalone Ed25519 COSE_Sign1
    // (no pq-companion) for an issuer whose DID doc lists an ML-DSA-65 key.
    let ed_sign1 = sign1_ed25519(&ed, TYP_LAYR0_DELEGATION, payload, b"").unwrap();
    assert!(verify_cose(&ed_sign1, &both_keys, Some(TYP_LAYR0_DELEGATION), b"").is_err());
}

#[test]
fn cose_verifies_over_verbatim_received_protected_bytes_not_reencoded() {
    // Construct a COSE_Sign1 whose protected header map uses a non-canonical key order
    // (typ=16, kid=4, alg=-49) and an extra non-critical header (99 = "extra").
    // If the verifier mistakenly re-encoded the parsed ProtectedHeader instead of using
    // the verbatim received `protected_raw` bytes, verification would FAIL.
    let kp = MlDsa65KeyPair::generate().unwrap();
    let payload = b"non-canonical-order-payload";
    let custom_prot = CborValue::Map(vec![
        (
            CborValue::Integer(COSE_HDR_TYP.into()),
            CborValue::Text(TYP_LAYR0_DELEGATION.to_string()),
        ),
        (
            CborValue::Integer(99.into()),
            CborValue::Text("non-critical-metadata".to_string()),
        ),
        (
            CborValue::Integer(COSE_HDR_KID.into()),
            CborValue::Bytes(kp.key_id().as_bytes().to_vec()),
        ),
        (
            CborValue::Integer(COSE_HDR_ALG.into()),
            CborValue::Integer(COSE_ALG_ML_DSA_65.into()),
        ),
    ]);
    let mut prot_bytes = Vec::new();
    ciborium::into_writer(&custom_prot, &mut prot_bytes).unwrap();

    let sig_struct = build_sig1_structure(&prot_bytes, b"", payload).unwrap();
    let sig = kp.sign(&sig_struct).unwrap();

    let cose = CborValue::Tag(
        COSE_TAG_SIGN1,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(prot_bytes),
            CborValue::Map(vec![]),
            CborValue::Bytes(payload.to_vec()),
            CborValue::Bytes(sig.as_bytes().to_vec()),
        ])),
    );
    let mut raw = Vec::new();
    ciborium::into_writer(&cose, &mut raw).unwrap();

    let verified =
        verify_sign1_mldsa65(&raw, kp.public_key(), Some(TYP_LAYR0_DELEGATION), b"").unwrap();
    assert_eq!(verified.payload(), payload);
}

#[test]
fn cose_rejects_unknown_critical_header_and_deprecated_eddsa() {
    let kp = MlDsa65KeyPair::generate().unwrap();
    let payload = b"payload";

    // Unknown critical header 777
    let bad_crit_prot = CborValue::Map(vec![
        (
            CborValue::Integer(COSE_HDR_ALG.into()),
            CborValue::Integer(COSE_ALG_ML_DSA_65.into()),
        ),
        (
            CborValue::Integer(COSE_HDR_CRIT.into()),
            CborValue::Array(vec![CborValue::Integer(777.into())]),
        ),
        (
            CborValue::Integer(777.into()),
            CborValue::Text("must-understand".into()),
        ),
    ]);
    let mut prot_bytes = Vec::new();
    ciborium::into_writer(&bad_crit_prot, &mut prot_bytes).unwrap();
    let sig = kp
        .sign(&build_sig1_structure(&prot_bytes, b"", payload).unwrap())
        .unwrap();
    let cose = CborValue::Tag(
        COSE_TAG_SIGN1,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(prot_bytes),
            CborValue::Map(vec![]),
            CborValue::Bytes(payload.to_vec()),
            CborValue::Bytes(sig.as_bytes().to_vec()),
        ])),
    );
    let mut raw = Vec::new();
    ciborium::into_writer(&cose, &mut raw).unwrap();
    assert!(parse_cose(&raw).is_err());
    assert!(verify_sign1_mldsa65(&raw, kp.public_key(), None, b"").is_err());

    // Deprecated EdDSA (-8) MUST be rejected
    let deprecated_prot = CborValue::Map(vec![(
        CborValue::Integer(COSE_HDR_ALG.into()),
        CborValue::Integer((-8).into()),
    )]);
    let mut dep_bytes = Vec::new();
    ciborium::into_writer(&deprecated_prot, &mut dep_bytes).unwrap();
    let dep_cose = CborValue::Tag(
        COSE_TAG_SIGN1,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(dep_bytes),
            CborValue::Map(vec![]),
            CborValue::Bytes(payload.to_vec()),
            CborValue::Bytes(vec![0u8; 64]),
        ])),
    );
    let mut dep_raw = Vec::new();
    ciborium::into_writer(&dep_cose, &mut dep_raw).unwrap();
    assert!(parse_cose(&dep_raw).is_err());

    // Alg/key mismatch: Ed25519 (-19) signed token verified with ML-DSA key only
    let ed_prot = CborValue::Map(vec![(
        CborValue::Integer(COSE_HDR_ALG.into()),
        CborValue::Integer(COSE_ALG_ED25519.into()),
    )]);
    let mut ed_bytes = Vec::new();
    ciborium::into_writer(&ed_prot, &mut ed_bytes).unwrap();
    let ed_cose = CborValue::Tag(
        COSE_TAG_SIGN1,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(ed_bytes),
            CborValue::Map(vec![]),
            CborValue::Bytes(payload.to_vec()),
            CborValue::Bytes(vec![0u8; 64]),
        ])),
    );
    let mut ed_raw = Vec::new();
    ciborium::into_writer(&ed_cose, &mut ed_raw).unwrap();
    assert!(verify_sign1_mldsa65(&ed_raw, kp.public_key(), None, b"").is_err());
}

#[test]
fn jws_detached_over_jcs_roundtrips_and_rejects_whitespace_tamper() {
    let pq = MlDsa65KeyPair::generate().unwrap();
    let ed = SigningIdentity::generate();

    let card_val = serde_json::json!({
        "name": "alice-agent",
        "version": "2.0.0",
        "wire_versions": [2, 1]
    });
    let jcs_bytes = to_jcs_bytes(&card_val).unwrap();

    let pq_jws = sign_detached_mldsa65(&pq, &jcs_bytes, Some("application/a2a-card+json")).unwrap();
    let ed_jws = sign_detached_ed25519(
        &ed,
        &jcs_bytes,
        Some("application/a2a-card+json"),
        Some(pq.key_id()),
    )
    .unwrap();

    // Compact detached round-trip
    let compact = pq_jws.to_compact_detached();
    assert!(compact.contains(".."));
    let parsed = DetachedJws::from_compact_detached(&compact).unwrap();
    assert_eq!(parsed, pq_jws);

    // Exact JCS bytes verify
    assert_eq!(
        verify_detached_mldsa65(&pq_jws, &jcs_bytes, pq.public_key()).unwrap(),
        pq.key_id()
    );
    assert_eq!(
        verify_detached_ed25519(&ed_jws, &jcs_bytes, ed.verifying_key()).unwrap(),
        Some(pq.key_id())
    );

    // Whitespace-modified raw card bytes MUST fail detached JWS verification
    let mut whitespace_modified = jcs_bytes.clone();
    whitespace_modified.push(b' ');
    assert!(verify_detached_mldsa65(&pq_jws, &whitespace_modified, pq.public_key()).is_err());
    assert!(verify_detached_ed25519(&ed_jws, &whitespace_modified, ed.verifying_key()).is_err());
}

#[test]
fn cose_rejects_unverified_ed25519_when_issuer_lacks_ed25519_and_header_overlap() {
    use base64::prelude::*;

    let pq = MlDsa65KeyPair::generate().unwrap();
    let ed = SigningIdentity::generate();
    let payload = b"overlap-and-unverified-test";

    // N1: Dual-signed COSE_Sign presented to an issuer keyset with ONLY ML-DSA-65 (no Ed25519)
    // MUST fail closed rather than silently ignoring the unverified Ed25519 signature entry.
    let dual = sign_dual(&pq, &ed, TYP_LAYR0_DELEGATION, payload, b"").unwrap();
    let pq_only_keys = IssuerKeySet {
        mldsa65: Some(pq.public_key().clone()),
        ed25519: None,
    };
    assert!(verify_cose(&dual, &pq_only_keys, Some(TYP_LAYR0_DELEGATION), b"").is_err());

    // N2: COSE_Sign1 with protected/unprotected header label overlap (label 1 in both) MUST fail.
    let token = sign1_mldsa65(&pq, TYP_LAYR0_DELEGATION, payload, b"").unwrap();
    let root: CborValue = ciborium::from_reader(token.as_slice()).unwrap();
    let CborValue::Tag(COSE_TAG_SIGN1, boxed) = root else {
        panic!("expected COSE_Sign1");
    };
    let CborValue::Array(mut parts) = *boxed else {
        panic!("expected 4-element array");
    };
    parts[1] = CborValue::Map(vec![(
        CborValue::Integer(COSE_HDR_ALG.into()),
        CborValue::Integer(COSE_ALG_ML_DSA_65.into()),
    )]);
    let mut overlap_raw = Vec::new();
    ciborium::into_writer(
        &CborValue::Tag(COSE_TAG_SIGN1, Box::new(CborValue::Array(parts))),
        &mut overlap_raw,
    )
    .unwrap();
    assert!(parse_cose(&overlap_raw).is_err());
    assert!(verify_sign1_mldsa65(&overlap_raw, pq.public_key(), None, b"").is_err());

    // P2-7: JWS protected header with unknown/critical fields (`crit`, `b64`) MUST fail closed.
    for bad_hdr in [
        format!(
            r#"{{"alg":"ML-DSA-65","kid":"{}","crit":["b64"],"b64":false}}"#,
            pq.key_id().to_base58()
        ),
        format!(
            r#"{{"alg":"ML-DSA-65","kid":"{}","unknown_ext":"x"}}"#,
            pq.key_id().to_base58()
        ),
    ] {
        let prot_b64 = BASE64_URL_SAFE_NO_PAD.encode(bad_hdr.as_bytes());
        let signing_input = format!("{prot_b64}.");
        let sig = pq.sign(signing_input.as_bytes()).unwrap();
        let jws = DetachedJws {
            protected: prot_b64,
            signature: BASE64_URL_SAFE_NO_PAD.encode(sig.as_bytes()),
            header: None,
        };
        assert!(verify_detached_mldsa65(&jws, b"{}", pq.public_key()).is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    #[test]
    fn prop_cose_sign1_roundtrip_and_truncation_reject(
        payload in prop::collection::vec(any::<u8>(), 0..256),
        cut in 1usize..64,
    ) {
        let kp = MlDsa65KeyPair::generate().unwrap();
        let token = sign1_mldsa65(&kp, TYP_LAYR0_DELEGATION, &payload, b"").unwrap();
        let verified = verify_sign1_mldsa65(&token, kp.public_key(), Some(TYP_LAYR0_DELEGATION), b"").unwrap();
        prop_assert_eq!(verified.payload(), payload.as_slice());

        // Arbitrary truncation rejects
        let truncated_len = token.len().saturating_sub(cut);
        prop_assert!(verify_sign1_mldsa65(&token[..truncated_len], kp.public_key(), Some(TYP_LAYR0_DELEGATION), b"").is_err());

        // Trailing garbage byte rejects
        let mut with_trailing = token.clone();
        with_trailing.push(0x00);
        prop_assert!(verify_sign1_mldsa65(&with_trailing, kp.public_key(), Some(TYP_LAYR0_DELEGATION), b"").is_err());
    }
}
