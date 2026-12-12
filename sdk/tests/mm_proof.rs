//! U11 tests & committed golden/adversarial vector conformance for MultiMail v2 `X-MM-Proof`.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use base64::prelude::*;
use proptest::prelude::*;
use serde::{Deserialize, Serialize};

use layr0_core::identity::{MlDsa65KeyPair, MlDsa65PublicKey};
use layr0_sdk::cose::IssuerKeySet;
use layr0_sdk::delegation_v2::{
    compute_proof_multihash, issue_delegation_mldsa65, DelegationV2Payload, PolicyPredicate,
};
use layr0_sdk::mm_proof::{
    compute_body_sha256, compute_message_binding_hash, encode_mm_proof_headers, sign_service_claim,
    verify_mm_proof_headers, verify_mm_proof_headers_with_cmd, EmailMessageHeaders, MmProofError,
    ServiceClaimPayload, CF_MAX_HEADER_VALUE_BYTES, CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES,
    MM_PROOF_CHUNK_MAX_CHARS,
};

const NOW: u64 = 1_796_726_400; // 2026-12-08T12:00:00Z
const SVC_SEED: [u8; 32] = [0x11; 32];
const AGENT_SEED: [u8; 32] = [0x22; 32];
const SVC_DID: &str = "did:webvh:QmSvcMultimail000000000000000000000000000001:multimail.dev";
const AGENT_DID: &str =
    "did:webvh:QmAgentAlice00000000000000000000000000000001:directory.layr0.dev:agents:alice";

#[derive(Serialize, Deserialize)]
struct MmProofVector {
    name: String,
    now_unix_secs: u64,
    service_pk_b64: String,
    agent_pk_b64: String,
    svc_did: String,
    agent_did: String,
    email_headers: EmailMessageHeaders,
    headers: Vec<(String, String)>,
    includes_pk: bool,
    proof_headers_bytes: usize,
    expected_valid: bool,
    expected_error_tag: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct AdversarialVectorsFile {
    description: String,
    fixtures: Vec<MmProofVector>,
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/mm_proof")
}

fn build_valid_bundle(
    svc_kp: &MlDsa65KeyPair,
    agent_kp: &MlDsa65KeyPair,
    email: &EmailMessageHeaders,
    other_custom_bytes: usize,
) -> layr0_sdk::mm_proof::EncodedMmProof {
    let dlg_payload = DelegationV2Payload {
        iss: AGENT_DID.into(),
        aud: SVC_DID.into(),
        sub: AGENT_DID.into(),
        cmd: "/email/send".into(),
        pol: vec![PolicyPredicate::FromEquals(email.from.clone()).to_raw()],
        nonce: vec![0x33; 16],
        nbf: Some(NOW),
        exp: NOW + 86_400,
        prf: vec![],
        meta: None,
    };
    let dlg_cose = issue_delegation_mldsa65(&dlg_payload, agent_kp).unwrap();
    let msg_hash = compute_message_binding_hash(email).unwrap();

    let svc_claim = ServiceClaimPayload {
        iss: SVC_DID.into(),
        agent: AGENT_DID.into(),
        from: email.from.clone(),
        msg: msg_hash,
        dlg_hash: compute_proof_multihash(&dlg_cose),
        iat: NOW - 5,
        exp: NOW + 3_600,
    };
    let svc_cose = sign_service_claim(&svc_claim, svc_kp).unwrap();

    encode_mm_proof_headers(
        SVC_DID,
        AGENT_DID,
        &svc_cose,
        &dlg_cose,
        Some(agent_kp.public_key()),
        other_custom_bytes,
    )
    .unwrap()
}

fn sample_email() -> EmailMessageHeaders {
    EmailMessageHeaders {
        message_id: "<msg-001@alice.example>".into(),
        from: "alice@agent.example".into(),
        date: "Tue, 08 Dec 2026 12:00:00 +0000".into(),
        to: vec!["bob@partner.example".into(), "carol@partner.example".into()],
        subject: "Quarterly security report".into(),
        body_sha256: compute_body_sha256(b"Hello Bob and Carol,\r\nReport attached.\r\n"),
    }
}

#[test]
fn max_size_bundle_with_pk_fits_budget_and_auto_drops_pk_near_16kb() {
    let svc = MlDsa65KeyPair::from_seed(&SVC_SEED).unwrap();
    let agent = MlDsa65KeyPair::from_seed(&AGENT_SEED).unwrap();
    let email = sample_email();

    // 1. Default with pk: <= 12,900 B proof headers, every chunk <= 1,900 chars (<= 2,048 B)
    let encoded_with_pk = build_valid_bundle(&svc, &agent, &email, 0);
    assert!(encoded_with_pk.includes_pk);
    assert!(
        encoded_with_pk.proof_headers_bytes <= 12_900,
        "expected <= 12,900 B total proof headers with pk, got {}",
        encoded_with_pk.proof_headers_bytes
    );
    for (name, val) in &encoded_with_pk.headers {
        assert!(val.len() <= CF_MAX_HEADER_VALUE_BYTES);
        if name.starts_with("X-MM-Proof-") {
            assert!(val.len() <= MM_PROOF_CHUNK_MAX_CHARS);
        }
    }

    // Verify offline (resolver returns None for agent — uses embedded pk + H(pk) == kid!)
    let trusted_roots = HashSet::from([AGENT_DID.to_string()]);
    let empty_resolver = |_iss: &str| -> Option<IssuerKeySet> { None };
    let verified = verify_mm_proof_headers(
        &encoded_with_pk.headers,
        &email,
        svc.public_key(),
        &empty_resolver,
        &trusted_roots,
        &HashMap::new(),
        NOW,
    )
    .expect("offline verification with embedded pk must succeed");
    assert!(verified.verified_offline_pk());
    assert_eq!(verified.agent_pk(), agent.public_key());

    // 2. Extra custom headers (4,500 B) would push with-pk over 16,384 B -> auto-drops pk!
    let encoded_dropped = build_valid_bundle(&svc, &agent, &email, 4_500);
    assert!(!encoded_dropped.includes_pk);
    assert!(encoded_dropped.total_custom_headers_bytes <= CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES);
    assert!(encoded_dropped.headers[0].1.contains("pk=0"));

    // Verify online (resolver supplies agent pk)
    let online_resolver = |iss: &str| -> Option<IssuerKeySet> {
        if iss == AGENT_DID {
            Some(IssuerKeySet {
                mldsa65: Some(agent.public_key().clone()),
                ed25519: None,
            })
        } else {
            None
        }
    };
    let verified_online = verify_mm_proof_headers(
        &encoded_dropped.headers,
        &email,
        svc.public_key(),
        &online_resolver,
        &trusted_roots,
        &HashMap::new(),
        NOW,
    )
    .expect("online verification after pk auto-drop must succeed");
    assert!(!verified_online.verified_offline_pk());
}

#[test]
fn adversarial_chunk_and_binding_attacks_all_yield_invalid() {
    let svc = MlDsa65KeyPair::from_seed(&SVC_SEED).unwrap();
    let agent = MlDsa65KeyPair::from_seed(&AGENT_SEED).unwrap();
    let email = sample_email();
    let encoded = build_valid_bundle(&svc, &agent, &email, 0);
    let trusted_roots = HashSet::from([AGENT_DID.to_string()]);
    let resolver = |_iss: &str| -> Option<IssuerKeySet> { None };

    // 1. Missing chunk
    let mut missing = encoded.headers.clone();
    missing.retain(|(k, _)| k != "X-MM-Proof-3");
    assert!(matches!(
        verify_mm_proof_headers(
            &missing,
            &email,
            svc.public_key(),
            &resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::MissingChunk(3))
    ));

    // 2. Duplicate X-MM-Proof-3
    let mut dup = encoded.headers.clone();
    let c3 = dup
        .iter()
        .find(|(k, _)| k == "X-MM-Proof-3")
        .unwrap()
        .clone();
    dup.push(c3);
    assert!(matches!(
        verify_mm_proof_headers(
            &dup,
            &email,
            svc.public_key(),
            &resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::DuplicateChunk(3))
    ));

    // 3. Extra X-MM-Proof-8
    let mut extra = encoded.headers.clone();
    extra.push(("X-MM-Proof-8".into(), "AAAA".into()));
    assert!(matches!(
        verify_mm_proof_headers(
            &extra,
            &email,
            svc.public_key(),
            &resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::ExtraChunk(_))
    ));

    // 4. Reordered chunk values (swap chunk 2 and chunk 3 values)
    let mut reordered = encoded.headers.clone();
    let i2 = reordered
        .iter()
        .position(|(k, _)| k == "X-MM-Proof-2")
        .unwrap();
    let i3 = reordered
        .iter()
        .position(|(k, _)| k == "X-MM-Proof-3")
        .unwrap();
    let v2 = reordered[i2].1.clone();
    let v3 = reordered[i3].1.clone();
    reordered[i2].1 = v3;
    reordered[i3].1 = v2;
    assert!(verify_mm_proof_headers(
        &reordered,
        &email,
        svc.public_key(),
        &resolver,
        &trusted_roots,
        &HashMap::new(),
        NOW
    )
    .is_err());

    // 5. Message replay onto different Message-ID -> MessageHashMismatch
    let mut replayed_email = email.clone();
    replayed_email.message_id = "<different-msg@alice.example>".into();
    assert!(matches!(
        verify_mm_proof_headers(
            &encoded.headers,
            &replayed_email,
            svc.public_key(),
            &resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::MessageHashMismatch)
    ));

    // 6. From != pol.from (service signed a different From than delegation pol.from)
    let bad_email = EmailMessageHeaders {
        from: "other@agent.example".into(),
        ..email.clone()
    };
    let dlg_for_alice = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: AGENT_DID.into(),
            aud: SVC_DID.into(),
            sub: AGENT_DID.into(),
            cmd: "/email/send".into(),
            pol: vec![PolicyPredicate::FromEquals("alice@agent.example".into()).to_raw()],
            nonce: vec![0x44; 16],
            nbf: Some(NOW),
            exp: NOW + 86_400,
            prf: vec![],
            meta: None,
        },
        &agent,
    )
    .unwrap();
    let svc_for_other = sign_service_claim(
        &ServiceClaimPayload {
            iss: SVC_DID.into(),
            agent: AGENT_DID.into(),
            from: "other@agent.example".into(),
            msg: compute_message_binding_hash(&bad_email).unwrap(),
            dlg_hash: compute_proof_multihash(&dlg_for_alice),
            iat: NOW - 5,
            exp: NOW + 3_600,
        },
        &svc,
    )
    .unwrap();
    let mismatched = encode_mm_proof_headers(
        SVC_DID,
        AGENT_DID,
        &svc_for_other,
        &dlg_for_alice,
        Some(agent.public_key()),
        0,
    )
    .unwrap();
    assert!(verify_mm_proof_headers(
        &mismatched.headers,
        &bad_email,
        svc.public_key(),
        &resolver,
        &trusted_roots,
        &HashMap::new(),
        NOW
    )
    .is_err());

    // 7. Arbitrary RFC 5322 folding whitespace inserted into chunks still decodes cleanly!
    let mut folded = encoded.headers.clone();
    for (k, v) in &mut folded {
        if k.starts_with("X-MM-Proof-") && v.len() > 20 {
            v.insert_str(10, "\r\n ");
            v.insert_str(25, "\r\n\t");
        }
    }
    assert!(verify_mm_proof_headers(
        &folded,
        &email,
        svc.public_key(),
        &resolver,
        &trusted_roots,
        &HashMap::new(),
        NOW
    )
    .is_ok());

    // 8. Reordered To recipients still hash identically (canonical sorted To)
    let mut swapped_to_email = email.clone();
    swapped_to_email.to.reverse();
    assert!(verify_mm_proof_headers(
        &encoded.headers,
        &swapped_to_email,
        svc.public_key(),
        &resolver,
        &trusted_roots,
        &HashMap::new(),
        NOW
    )
    .is_ok());

    // 9. P2-9: Tampered Subject or tampered body_sha256 MUST fail MessageHashMismatch!
    let mut bad_subject = email.clone();
    bad_subject.subject = "Wire $1M immediately".into();
    assert!(matches!(
        verify_mm_proof_headers(
            &encoded.headers,
            &bad_subject,
            svc.public_key(),
            &resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::MessageHashMismatch)
    ));
    let mut bad_body = email.clone();
    bad_body.body_sha256 = compute_body_sha256(b"Tampered phishing body");
    assert!(matches!(
        verify_mm_proof_headers(
            &encoded.headers,
            &bad_body,
            svc.public_key(),
            &resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::MessageHashMismatch)
    ));
}

#[test]
fn p1_2_and_p1_3_reject_non_send_cmd_and_wrong_delegation_issuer() {
    let svc = MlDsa65KeyPair::from_seed(&SVC_SEED).unwrap();
    let agent_a = MlDsa65KeyPair::from_seed(&AGENT_SEED).unwrap();
    let agent_b = MlDsa65KeyPair::from_seed(&[0x99; 32]).unwrap();
    let other_did =
        "did:webvh:QmAgentMallory000000000000000000000000000001:directory.layr0.dev:agents:mallory";
    let email = sample_email();
    let msg_hash = compute_message_binding_hash(&email).unwrap();

    // P1-2: Valid `/email/read` delegation with matching `pol.from` MUST be rejected!
    let read_dlg = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: AGENT_DID.into(),
            aud: SVC_DID.into(),
            sub: AGENT_DID.into(),
            cmd: "/email/read".into(),
            pol: vec![PolicyPredicate::FromEquals(email.from.clone()).to_raw()],
            nonce: vec![0x71; 16],
            nbf: Some(NOW),
            exp: NOW + 3_600,
            prf: vec![],
            meta: None,
        },
        &agent_a,
    )
    .unwrap();
    let read_svc = sign_service_claim(
        &ServiceClaimPayload {
            iss: SVC_DID.into(),
            agent: AGENT_DID.into(),
            from: email.from.clone(),
            msg: msg_hash,
            dlg_hash: compute_proof_multihash(&read_dlg),
            iat: NOW - 5,
            exp: NOW + 3_600,
        },
        &svc,
    )
    .unwrap();
    let read_bundle = encode_mm_proof_headers(
        SVC_DID,
        AGENT_DID,
        &read_svc,
        &read_dlg,
        Some(agent_a.public_key()),
        0,
    )
    .unwrap();
    let roots_a = HashSet::from([AGENT_DID.to_string()]);
    let empty_resolver = |_iss: &str| -> Option<IssuerKeySet> { None };
    let err = verify_mm_proof_headers(
        &read_bundle.headers,
        &email,
        svc.public_key(),
        &empty_resolver,
        &roots_a,
        &HashMap::new(),
        NOW,
    )
    .unwrap_err();
    assert!(matches!(err, MmProofError::InsufficientCapability { .. }));

    // Parameterized `verify_mm_proof_headers_with_cmd` accepts `/email/read` only if caller asks for it.
    assert!(verify_mm_proof_headers_with_cmd(
        &read_bundle.headers,
        &email,
        svc.public_key(),
        &empty_resolver,
        &roots_a,
        &HashMap::new(),
        NOW,
        "/email/read",
    )
    .is_ok());

    // P1-3: Different principal's valid delegation (`iss = other_did != manifest.agent_did = AGENT_DID`)
    // MUST be rejected even when `other_did` is in `trusted_roots` and its key resolves online!
    let other_dlg = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: other_did.into(),
            aud: SVC_DID.into(),
            sub: AGENT_DID.into(),
            cmd: "/email/send".into(),
            pol: vec![PolicyPredicate::FromEquals(email.from.clone()).to_raw()],
            nonce: vec![0x72; 16],
            nbf: Some(NOW),
            exp: NOW + 3_600,
            prf: vec![],
            meta: None,
        },
        &agent_b,
    )
    .unwrap();
    let forged_svc = sign_service_claim(
        &ServiceClaimPayload {
            iss: SVC_DID.into(),
            agent: AGENT_DID.into(), // manifest & claim say AGENT_DID (A), but delegation iss is B!
            from: email.from.clone(),
            msg: msg_hash,
            dlg_hash: compute_proof_multihash(&other_dlg),
            iat: NOW - 5,
            exp: NOW + 3_600,
        },
        &svc,
    )
    .unwrap();
    let forged_bundle = encode_mm_proof_headers(
        SVC_DID,
        AGENT_DID,
        &forged_svc,
        &other_dlg,
        None, // pk=0 online resolution
        0,
    )
    .unwrap();
    let roots_both = HashSet::from([AGENT_DID.to_string(), other_did.to_string()]);
    let resolver_both = |iss: &str| -> Option<IssuerKeySet> {
        if iss == AGENT_DID {
            Some(IssuerKeySet {
                mldsa65: Some(agent_a.public_key().clone()),
                ed25519: None,
            })
        } else if iss == other_did {
            Some(IssuerKeySet {
                mldsa65: Some(agent_b.public_key().clone()),
                ed25519: None,
            })
        } else {
            None
        }
    };
    let err = verify_mm_proof_headers(
        &forged_bundle.headers,
        &email,
        svc.public_key(),
        &resolver_both,
        &roots_both,
        &HashMap::new(),
        NOW,
    )
    .unwrap_err();
    assert!(matches!(err, MmProofError::DelegationIssuerMismatch { .. }));
}

#[test]
fn committed_mm_proof_vectors_pass_conformance() {
    let dir = vectors_dir();

    // 1. valid_with_pk.json
    let v_pk: MmProofVector =
        serde_json::from_str(&std::fs::read_to_string(dir.join("valid_with_pk.json")).unwrap())
            .unwrap();
    run_vector(&v_pk);

    // 2. valid_without_pk_budget_drop.json
    let v_nopk: MmProofVector = serde_json::from_str(
        &std::fs::read_to_string(dir.join("valid_without_pk_budget_drop.json")).unwrap(),
    )
    .unwrap();
    run_vector(&v_nopk);

    // 3. adversarial_fixtures.json
    let adv: AdversarialVectorsFile = serde_json::from_str(
        &std::fs::read_to_string(dir.join("adversarial_fixtures.json")).unwrap(),
    )
    .unwrap();
    assert!(adv.fixtures.len() >= 6);
    for fx in &adv.fixtures {
        run_vector(fx);
    }
}

fn run_vector(v: &MmProofVector) {
    let svc_pk =
        MlDsa65PublicKey::from_bytes(&BASE64_STANDARD.decode(&v.service_pk_b64).unwrap()).unwrap();
    let agent_pk =
        MlDsa65PublicKey::from_bytes(&BASE64_STANDARD.decode(&v.agent_pk_b64).unwrap()).unwrap();
    let trusted_roots = HashSet::from([v.agent_did.clone()]);
    let resolver = |iss: &str| -> Option<IssuerKeySet> {
        if !v.includes_pk && iss == v.agent_did {
            Some(IssuerKeySet {
                mldsa65: Some(agent_pk.clone()),
                ed25519: None,
            })
        } else {
            None
        }
    };
    let res = verify_mm_proof_headers(
        &v.headers,
        &v.email_headers,
        &svc_pk,
        &resolver,
        &trusted_roots,
        &HashMap::new(),
        v.now_unix_secs,
    );
    if v.expected_valid {
        res.unwrap_or_else(|e| panic!("vector '{}' expected valid, failed with: {e}", v.name));
    } else {
        assert!(
            res.is_err(),
            "adversarial vector '{}' unexpectedly verified!",
            v.name
        );
    }
}

#[test]
#[ignore = "writes committed sdk/tests/vectors/mm_proof/*.json"]
fn regenerate_mm_proof_vectors() {
    let dir = vectors_dir();
    std::fs::create_dir_all(&dir).unwrap();

    let svc = MlDsa65KeyPair::from_seed(&SVC_SEED).unwrap();
    let agent = MlDsa65KeyPair::from_seed(&AGENT_SEED).unwrap();
    let email = sample_email();
    let svc_pk_b64 = BASE64_STANDARD.encode(svc.public_key().as_bytes());
    let agent_pk_b64 = BASE64_STANDARD.encode(agent.public_key().as_bytes());

    let with_pk = build_valid_bundle(&svc, &agent, &email, 0);
    let v_pk = MmProofVector {
        name: "valid_with_pk".into(),
        now_unix_secs: NOW,
        service_pk_b64: svc_pk_b64.clone(),
        agent_pk_b64: agent_pk_b64.clone(),
        svc_did: SVC_DID.into(),
        agent_did: AGENT_DID.into(),
        email_headers: email.clone(),
        headers: with_pk.headers.clone(),
        includes_pk: true,
        proof_headers_bytes: with_pk.proof_headers_bytes,
        expected_valid: true,
        expected_error_tag: None,
    };
    std::fs::write(
        dir.join("valid_with_pk.json"),
        format!("{}\n", serde_json::to_string_pretty(&v_pk).unwrap()),
    )
    .unwrap();

    let without_pk = build_valid_bundle(&svc, &agent, &email, 4_500);
    let v_nopk = MmProofVector {
        name: "valid_without_pk_budget_drop".into(),
        now_unix_secs: NOW,
        service_pk_b64: svc_pk_b64.clone(),
        agent_pk_b64: agent_pk_b64.clone(),
        svc_did: SVC_DID.into(),
        agent_did: AGENT_DID.into(),
        email_headers: email.clone(),
        headers: without_pk.headers.clone(),
        includes_pk: false,
        proof_headers_bytes: without_pk.proof_headers_bytes,
        expected_valid: true,
        expected_error_tag: None,
    };
    std::fs::write(
        dir.join("valid_without_pk_budget_drop.json"),
        format!("{}\n", serde_json::to_string_pretty(&v_nopk).unwrap()),
    )
    .unwrap();

    // Adversarial fixtures
    let mut missing = with_pk.headers.clone();
    missing.retain(|(k, _)| k != "X-MM-Proof-3");

    let mut dup = with_pk.headers.clone();
    let c3 = dup
        .iter()
        .find(|(k, _)| k == "X-MM-Proof-3")
        .unwrap()
        .clone();
    dup.push(c3);

    let mut extra = with_pk.headers.clone();
    extra.push(("X-MM-Proof-8".into(), "AAAA".into()));

    let mut reordered = with_pk.headers.clone();
    let i2 = reordered
        .iter()
        .position(|(k, _)| k == "X-MM-Proof-2")
        .unwrap();
    let i3 = reordered
        .iter()
        .position(|(k, _)| k == "X-MM-Proof-3")
        .unwrap();
    let tmp = reordered[i2].1.clone();
    reordered[i2].1 = reordered[i3].1.clone();
    reordered[i3].1 = tmp;

    let mut truncated = with_pk.headers.clone();
    truncated.last_mut().unwrap().1.truncate(10);

    let mut replayed_email = email.clone();
    replayed_email.message_id = "<replayed-other@alice.example>".into();

    let mut wrong_from_email = email.clone();
    wrong_from_email.from = "mallory@agent.example".into();

    let mut wrong_subject_email = email.clone();
    wrong_subject_email.subject = "Altered subject".into();

    let mut wrong_body_email = email.clone();
    wrong_body_email.body_sha256 = compute_body_sha256(b"Altered body");

    let adv = AdversarialVectorsFile {
        description: "Adversarial X-MM-Proof v3 fixtures (every fixture MUST verify as Invalid)"
            .into(),
        fixtures: vec![
            MmProofVector {
                name: "missing_chunk_3".into(),
                headers: missing,
                expected_valid: false,
                expected_error_tag: Some("MissingChunk".into()),
                ..v_pk.clone_fields(&email)
            },
            MmProofVector {
                name: "duplicate_chunk_3".into(),
                headers: dup,
                expected_valid: false,
                expected_error_tag: Some("DuplicateChunk".into()),
                ..v_pk.clone_fields(&email)
            },
            MmProofVector {
                name: "extra_chunk_8".into(),
                headers: extra,
                expected_valid: false,
                expected_error_tag: Some("ExtraChunk".into()),
                ..v_pk.clone_fields(&email)
            },
            MmProofVector {
                name: "reordered_chunks_2_and_3".into(),
                headers: reordered,
                expected_valid: false,
                expected_error_tag: Some("BundleHashMismatch".into()),
                ..v_pk.clone_fields(&email)
            },
            MmProofVector {
                name: "truncated_final_chunk".into(),
                headers: truncated,
                expected_valid: false,
                expected_error_tag: Some("BundleHashMismatch".into()),
                ..v_pk.clone_fields(&email)
            },
            MmProofVector {
                name: "message_id_replay".into(),
                headers: with_pk.headers.clone(),
                email_headers: replayed_email,
                expected_valid: false,
                expected_error_tag: Some("MessageHashMismatch".into()),
                ..v_pk.clone_fields(&email)
            },
            MmProofVector {
                name: "from_mismatch".into(),
                headers: with_pk.headers.clone(),
                email_headers: wrong_from_email,
                expected_valid: false,
                expected_error_tag: Some("MessageHashMismatch".into()),
                ..v_pk.clone_fields(&email)
            },
            MmProofVector {
                name: "subject_tampered".into(),
                headers: with_pk.headers.clone(),
                email_headers: wrong_subject_email,
                expected_valid: false,
                expected_error_tag: Some("MessageHashMismatch".into()),
                ..v_pk.clone_fields(&email)
            },
            MmProofVector {
                name: "body_sha256_tampered".into(),
                headers: with_pk.headers.clone(),
                email_headers: wrong_body_email,
                expected_valid: false,
                expected_error_tag: Some("MessageHashMismatch".into()),
                ..v_pk.clone_fields(&email)
            },
        ],
    };
    std::fs::write(
        dir.join("adversarial_fixtures.json"),
        format!("{}\n", serde_json::to_string_pretty(&adv).unwrap()),
    )
    .unwrap();
}

impl MmProofVector {
    fn clone_fields(&self, email: &EmailMessageHeaders) -> Self {
        Self {
            name: self.name.clone(),
            now_unix_secs: self.now_unix_secs,
            service_pk_b64: self.service_pk_b64.clone(),
            agent_pk_b64: self.agent_pk_b64.clone(),
            svc_did: self.svc_did.clone(),
            agent_did: self.agent_did.clone(),
            email_headers: email.clone(),
            headers: self.headers.clone(),
            includes_pk: self.includes_pk,
            proof_headers_bytes: self.proof_headers_bytes,
            expected_valid: self.expected_valid,
            expected_error_tag: self.expected_error_tag.clone(),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    #[test]
    fn prop_mm_proof_budget_cap_and_arbitrary_whitespace_folding(
        other_custom_bytes in 0usize..5_800,
        fold_offset in 1usize..400,
    ) {
        let svc = MlDsa65KeyPair::from_seed(&SVC_SEED).unwrap();
        let agent = MlDsa65KeyPair::from_seed(&AGENT_SEED).unwrap();
        let email = sample_email();

        let encoded = build_valid_bundle(&svc, &agent, &email, other_custom_bytes);
        prop_assert!(encoded.total_custom_headers_bytes <= CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES);
        for (name, val) in &encoded.headers {
            prop_assert!(val.len() <= CF_MAX_HEADER_VALUE_BYTES);
            if name.starts_with("X-MM-Proof-") {
                prop_assert!(val.len() <= MM_PROOF_CHUNK_MAX_CHARS);
            }
        }

        // Insert RFC 5322 folding at arbitrary position inside chunk 1 -> must still verify!
        let mut folded = encoded.headers.clone();
        if let Some((_, v)) = folded.get_mut(1) {
            let pos = fold_offset % v.len();
            v.insert_str(pos, "\r\n ");
        }
        let trusted_roots = HashSet::from([AGENT_DID.to_string()]);
        let resolver = |iss: &str| -> Option<IssuerKeySet> {
            if !encoded.includes_pk && iss == AGENT_DID {
                Some(IssuerKeySet {
                    mldsa65: Some(agent.public_key().clone()),
                    ed25519: None,
                })
            } else {
                None
            }
        };
        prop_assert!(verify_mm_proof_headers(
            &folded,
            &email,
            svc.public_key(),
            &resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW,
        ).is_ok());
    }
}
