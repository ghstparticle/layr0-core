//! U9 tests for v2 COSE delegations, hash-linked `prf`, `pol` enforcement, and envelope v2.

use std::collections::{HashMap, HashSet};

use layr0_core::auth::ucan::{NonceTracker, UcanToken};
use layr0_core::identity::{MlDsa65KeyPair, SigningIdentity};
use layr0_core::message::envelope::{Envelope, MessageType};
use layr0_sdk::cose::IssuerKeySet;
use layr0_sdk::delegation_v2::{
    compute_proof_multihash, issue_delegation_dual, issue_delegation_mldsa65,
    verify_delegation_chain_v2, DelegationV2Error, DelegationV2Payload, PolicyContext,
    PolicyPredicate, CLOCK_SKEW_SECS,
};
use layr0_sdk::envelope_ucan::{
    build_envelope_for_peer, select_envelope_version_for_peer, validate_envelope_ucan,
    validate_envelope_v2_delegation, EnvelopeProofV2, EnvelopeUcanError,
};

const NOW: u64 = 1_796_726_400; // 2026-12-08T12:00:00Z
const GOLDEN_SEED_ROOT: [u8; 32] = [0x42; 32];

fn issuer_map(entries: Vec<(String, IssuerKeySet)>) -> impl Fn(&str) -> Option<IssuerKeySet> {
    let map: HashMap<String, IssuerKeySet> = entries.into_iter().collect();
    move |iss: &str| map.get(iss).cloned()
}

#[test]
fn single_hop_delegation_size_within_u11_budget_and_verifies() {
    let root = MlDsa65KeyPair::generate().unwrap();
    let root_did = "did:webvh:QmRoot00000000000000000000000000000000000001:example.com";
    let agent_did = "did:webvh:QmAgent0000000000000000000000000000000000001:example.com";

    let live_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = DelegationV2Payload {
        iss: root_did.into(),
        aud: agent_did.into(),
        sub: agent_did.into(),
        cmd: "/email/send".into(),
        pol: vec![PolicyPredicate::FromEquals("alice@example.com".into()).to_raw()],
        nonce: vec![0xAA; 16],
        nbf: Some(live_now - 60),
        exp: live_now + 3600,
        prf: vec![],
        meta: None,
    };

    let cose = issue_delegation_mldsa65(&payload, &root).unwrap();
    // Must fit comfortably inside the U11 delegation budget (~3.83 KB).
    assert!(
        cose.len() <= 3_950,
        "single-hop COSE delegation unexpectedly large: {} B",
        cose.len()
    );

    let resolver = issuer_map(vec![(
        root_did.into(),
        IssuerKeySet {
            mldsa65: Some(root.public_key().clone()),
            ed25519: None,
        },
    )]);
    let roots = HashSet::from([root_did.to_string()]);
    let ctx = PolicyContext {
        from: Some("Alice@Example.com".into()), // case-normalized addr-spec match
    };
    let mut nonces = NonceTracker::default();

    let verified = verify_delegation_chain_v2(
        &cose,
        &HashMap::new(),
        &resolver,
        &roots,
        Some(agent_did),
        Some(agent_did),
        &ctx,
        live_now,
        Some(&mut nonces),
    )
    .unwrap();
    assert_eq!(verified.capability().command(), "/email/send");
    assert_eq!(verified.enforced_from(), Some("alice@example.com"));
    assert_eq!(verified.chain_depth(), 1);
    assert!(verified.verified_mldsa65());

    // Replay with same leaf nonce fails
    let err = verify_delegation_chain_v2(
        &cose,
        &HashMap::new(),
        &resolver,
        &roots,
        Some(agent_did),
        Some(agent_did),
        &ctx,
        live_now,
        Some(&mut nonces),
    )
    .unwrap_err();
    assert_eq!(err, DelegationV2Error::NonceReplay);
}

#[test]
fn two_hop_prf_hash_chain_verifies_and_rejects_swapped_parent() {
    let root = MlDsa65KeyPair::generate().unwrap();
    let mid = MlDsa65KeyPair::generate().unwrap();
    let root_did = "did:webvh:QmRoot00000000000000000000000000000000000002:example.com";
    let mid_did = "did:webvh:QmMid000000000000000000000000000000000000002:example.com";
    let leaf_aud = "did:webvh:QmLeaf00000000000000000000000000000000000002:example.com";

    let parent_payload = DelegationV2Payload {
        iss: root_did.into(),
        aud: mid_did.into(),
        sub: leaf_aud.into(),
        cmd: "/email".into(),
        pol: vec![PolicyPredicate::FromEquals("a@x.example".into()).to_raw()],
        nonce: vec![1; 16],
        nbf: Some(NOW - 60),
        exp: NOW + 7200,
        prf: vec![],
        meta: None,
    };
    let parent_cose = issue_delegation_mldsa65(&parent_payload, &root).unwrap();
    let parent_hash = compute_proof_multihash(&parent_cose);

    // A second valid parent with the SAME cmd/iss/aud/sub/pol but a different nonce -> different hash!
    let mut swapped_parent_payload = parent_payload.clone();
    swapped_parent_payload.nonce = vec![9; 16];
    let swapped_parent_cose = issue_delegation_mldsa65(&swapped_parent_payload, &root).unwrap();
    assert_ne!(compute_proof_multihash(&swapped_parent_cose), parent_hash);

    let leaf_payload = DelegationV2Payload {
        iss: mid_did.into(),
        aud: leaf_aud.into(),
        sub: leaf_aud.into(),
        cmd: "/email/send".into(),
        pol: vec![PolicyPredicate::FromEquals("a@x.example".into()).to_raw()],
        nonce: vec![2; 16],
        nbf: Some(NOW - 10),
        exp: NOW + 3600,
        prf: vec![parent_hash.to_vec()],
        meta: None,
    };
    let leaf_cose = issue_delegation_mldsa65(&leaf_payload, &mid).unwrap();

    let resolver = issuer_map(vec![
        (
            root_did.into(),
            IssuerKeySet {
                mldsa65: Some(root.public_key().clone()),
                ed25519: None,
            },
        ),
        (
            mid_did.into(),
            IssuerKeySet {
                mldsa65: Some(mid.public_key().clone()),
                ed25519: None,
            },
        ),
    ]);
    let roots = HashSet::from([root_did.to_string()]);
    let ctx = PolicyContext {
        from: Some("a@x.example".into()),
    };

    // Valid two-hop store passes
    let mut good_store = HashMap::new();
    good_store.insert(parent_hash, parent_cose);
    let verified = verify_delegation_chain_v2(
        &leaf_cose,
        &good_store,
        &resolver,
        &roots,
        Some(leaf_aud),
        Some(leaf_aud),
        &ctx,
        NOW,
        None,
    )
    .unwrap();
    assert_eq!(verified.chain_depth(), 2);
    assert_eq!(verified.capability().command(), "/email/send");

    // Swapped parent placed under the expected hash key MUST fail ParentHashMismatch
    let mut poisoned_store = HashMap::new();
    poisoned_store.insert(parent_hash, swapped_parent_cose);
    let err = verify_delegation_chain_v2(
        &leaf_cose,
        &poisoned_store,
        &resolver,
        &roots,
        Some(leaf_aud),
        Some(leaf_aud),
        &ctx,
        NOW,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, DelegationV2Error::ParentHashMismatch { .. }));

    // Missing parent fails MissingParentProof
    let err2 = verify_delegation_chain_v2(
        &leaf_cose,
        &HashMap::new(),
        &resolver,
        &roots,
        Some(leaf_aud),
        Some(leaf_aud),
        &ctx,
        NOW,
        None,
    )
    .unwrap_err();
    assert!(matches!(err2, DelegationV2Error::MissingParentProof { .. }));
}

#[test]
fn policy_enforcement_and_time_skew_boundaries() {
    let root = MlDsa65KeyPair::generate().unwrap();
    let root_did = "did:webvh:QmRoot00000000000000000000000000000000000003:example.com";
    let aud_did = "did:webvh:QmAud000000000000000000000000000000000000003:example.com";

    let payload = DelegationV2Payload {
        iss: root_did.into(),
        aud: aud_did.into(),
        sub: aud_did.into(),
        cmd: "/email/send".into(),
        pol: vec![vec!["==".into(), ".from".into(), "a@x".into()]],
        nonce: vec![3; 16],
        nbf: Some(NOW),
        exp: NOW + 1000,
        prf: vec![],
        meta: None,
    };
    let cose = issue_delegation_mldsa65(&payload, &root).unwrap();
    let resolver = issuer_map(vec![(
        root_did.into(),
        IssuerKeySet {
            mldsa65: Some(root.public_key().clone()),
            ed25519: None,
        },
    )]);
    let roots = HashSet::from([root_did.to_string()]);

    // pol.from = a@x presented with From = b@x -> rejected
    let bad_ctx = PolicyContext {
        from: Some("b@x".into()),
    };
    let err = verify_delegation_chain_v2(
        &cose,
        &HashMap::new(),
        &resolver,
        &roots,
        None,
        None,
        &bad_ctx,
        NOW,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, DelegationV2Error::PolicyViolation { .. }));

    let good_ctx = PolicyContext {
        from: Some("a@x".into()),
    };

    // Within -300s nbf skew: passes; beyond -300s: NotYetValid
    assert!(verify_delegation_chain_v2(
        &cose,
        &HashMap::new(),
        &resolver,
        &roots,
        None,
        None,
        &good_ctx,
        NOW - CLOCK_SKEW_SECS,
        None,
    )
    .is_ok());
    assert!(matches!(
        verify_delegation_chain_v2(
            &cose,
            &HashMap::new(),
            &resolver,
            &roots,
            None,
            None,
            &good_ctx,
            NOW - CLOCK_SKEW_SECS - 1,
            None,
        ),
        Err(DelegationV2Error::NotYetValid { .. })
    ));

    // Within +300s exp skew: passes; beyond +300s: Expired
    assert!(verify_delegation_chain_v2(
        &cose,
        &HashMap::new(),
        &resolver,
        &roots,
        None,
        None,
        &good_ctx,
        NOW + 1000 + CLOCK_SKEW_SECS,
        None,
    )
    .is_ok());
    assert!(matches!(
        verify_delegation_chain_v2(
            &cose,
            &HashMap::new(),
            &resolver,
            &roots,
            None,
            None,
            &good_ctx,
            NOW + 1000 + CLOCK_SKEW_SECS + 1,
            None,
        ),
        Err(DelegationV2Error::Expired { .. })
    ));

    // Unknown policy predicate fails closed even if raw COSE was crafted by another signer
    let bad_pol_payload = DelegationV2Payload {
        pol: vec![vec!["!=".into(), ".from".into(), "a@x".into()]],
        ..payload
    };
    let bad_pol_cose = layr0_sdk::cose::sign1_mldsa65(
        &root,
        layr0_sdk::cose::TYP_LAYR0_DELEGATION,
        &bad_pol_payload.to_cbor().unwrap(),
        b"",
    )
    .unwrap();
    assert!(matches!(
        verify_delegation_chain_v2(
            &bad_pol_cose,
            &HashMap::new(),
            &resolver,
            &roots,
            None,
            None,
            &good_ctx,
            NOW,
            None,
        ),
        Err(DelegationV2Error::UnsupportedPolicyPredicate(_))
    ));
}

#[test]
fn envelope_v1_compat_and_v2_peer_version_guard() {
    // 1. Envelope v1 with legacy SignedUcan still verifies on v2 build.
    let ed_root = SigningIdentity::generate();
    let ed_agent = SigningIdentity::generate();
    let ucan_v1 = UcanToken {
        iss: ed_root.to_did_key(),
        aud: ed_agent.to_did_key(),
        sub: ed_agent.to_did_key(),
        cmd: "/agent/invoke".into(),
        pol: vec![],
        exp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600,
        nonce: vec![7; 16],
        prf: vec![],
    }
    .sign(&ed_root)
    .unwrap();
    let mut v1_proof_cbor = Vec::new();
    ciborium::into_writer(&vec![ucan_v1.to_bytes().to_vec()], &mut v1_proof_cbor).unwrap();

    // 2. Dual-signed v2 delegation
    let pq_root = MlDsa65KeyPair::generate().unwrap();
    let root_did = "did:webvh:QmRoot00000000000000000000000000000000000004:example.com";
    let aud_did = "did:webvh:QmAud000000000000000000000000000000000000004:example.com";
    let v2_payload = DelegationV2Payload {
        iss: root_did.into(),
        aud: aud_did.into(),
        sub: aud_did.into(),
        cmd: "/agent/invoke".into(),
        pol: vec![],
        nonce: vec![8; 16],
        nbf: None,
        exp: NOW + 3600,
        prf: vec![],
        meta: None,
    };
    let dual_cose = issue_delegation_dual(&v2_payload, &pq_root, &ed_root).unwrap();
    let proof_v2 = EnvelopeProofV2 {
        leaf: dual_cose,
        parents: vec![],
    };

    // Sending to v1-only peer (`&[1]`) selects v1 (NEVER v2).
    assert_eq!(
        select_envelope_version_for_peer(&[1]),
        Envelope::CURRENT_VERSION
    );
    let env_for_v1 = build_envelope_for_peer(
        &[1],
        MessageType::Invoke,
        [1u8; 16],
        NOW,
        b"hi".to_vec(),
        Some(v1_proof_cbor.clone()),
        Some(&proof_v2),
    )
    .unwrap();
    assert_eq!(env_for_v1.version, 1);

    // v1-only peer with NO v1 fallback refuses to emit envelope v2!
    let err = build_envelope_for_peer(
        &[1],
        MessageType::Invoke,
        [1u8; 16],
        NOW,
        b"hi".to_vec(),
        None,
        Some(&proof_v2),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        EnvelopeUcanError::UnsupportedEnvelopeVersion { version: 2, .. }
    ));

    // Verify v1 envelope passes legacy validator
    let mut tracker = NonceTracker::default();
    let v1_roots = HashSet::from([ed_root.to_did_key()]);
    let cap_v1 = validate_envelope_ucan(&env_for_v1, &v1_roots, &mut tracker, None, None).unwrap();
    assert_eq!(cap_v1.command(), "/agent/invoke");

    // Sending to v2 peer (`&[2, 1]`) selects version 2 and validates dual-signed COSE
    let env_for_v2 = build_envelope_for_peer(
        &[2, 1],
        MessageType::Invoke,
        [2u8; 16],
        NOW,
        b"hi-v2".to_vec(),
        Some(v1_proof_cbor),
        Some(&proof_v2),
    )
    .unwrap();
    assert_eq!(env_for_v2.version, 2);

    let resolver = issuer_map(vec![(
        root_did.into(),
        IssuerKeySet {
            mldsa65: Some(pq_root.public_key().clone()),
            ed25519: Some(*ed_root.verifying_key()),
        },
    )]);
    let v2_roots = HashSet::from([root_did.to_string()]);
    let verified_v2 = validate_envelope_v2_delegation(
        &env_for_v2,
        &resolver,
        &v2_roots,
        Some(aud_did),
        Some(aud_did),
        &PolicyContext::default(),
        NOW,
        &mut tracker,
    )
    .unwrap();
    assert!(verified_v2.verified_mldsa65());
    assert!(verified_v2.verified_ed25519());
}

#[test]
fn golden_envelope_v2_decodes_and_verifies() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("tests/golden/envelope_v2.hex");
    let hex_str = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let bytes = hex::decode(hex_str.trim()).expect("valid hex");

    let env = Envelope::from_cbor(&bytes).expect("decode envelope v2");
    assert_eq!(env.version, Envelope::V2_VERSION);
    assert_eq!(env.msg_type, MessageType::Invoke);
    assert_eq!(env.correlation_id, [0x22; 16]);
    assert_eq!(env.timestamp, NOW);
    assert_eq!(env.payload, b"layr0-v2-golden-envelope");

    let root = MlDsa65KeyPair::from_seed(&GOLDEN_SEED_ROOT).unwrap();
    let root_did = "did:webvh:QmGoldenRoot00000000000000000000000000000001:layr0.dev";
    let aud_did = "did:webvh:QmGoldenAgent0000000000000000000000000000001:layr0.dev";
    let resolver = issuer_map(vec![(
        root_did.into(),
        IssuerKeySet {
            mldsa65: Some(root.public_key().clone()),
            ed25519: None,
        },
    )]);
    let roots = HashSet::from([root_did.to_string()]);
    let ctx = PolicyContext {
        from: Some("agent@layr0.dev".into()),
    };
    let mut tracker = NonceTracker::default();
    let verified = validate_envelope_v2_delegation(
        &env,
        &resolver,
        &roots,
        Some(aud_did),
        Some(aud_did),
        &ctx,
        NOW,
        &mut tracker,
    )
    .expect("golden envelope v2 delegation must verify");
    assert_eq!(verified.capability().command(), "/email/send");
    assert_eq!(verified.enforced_from(), Some("agent@layr0.dev"));
}

#[test]
#[ignore = "writes committed tests/golden/envelope_v2.hex; run only on deliberate v2 format updates"]
fn regenerate_golden_envelope_v2() {
    let root = MlDsa65KeyPair::from_seed(&GOLDEN_SEED_ROOT).unwrap();
    let root_did = "did:webvh:QmGoldenRoot00000000000000000000000000000001:layr0.dev";
    let aud_did = "did:webvh:QmGoldenAgent0000000000000000000000000000001:layr0.dev";
    let payload = DelegationV2Payload {
        iss: root_did.into(),
        aud: aud_did.into(),
        sub: aud_did.into(),
        cmd: "/email/send".into(),
        pol: vec![PolicyPredicate::FromEquals("agent@layr0.dev".into()).to_raw()],
        nonce: vec![0x55; 16],
        nbf: Some(NOW),
        exp: NOW + 86_400,
        prf: vec![],
        meta: None,
    };
    let leaf = issue_delegation_mldsa65(&payload, &root).unwrap();
    let proof_v2 = EnvelopeProofV2 {
        leaf,
        parents: vec![],
    };
    let env = Envelope {
        version: Envelope::V2_VERSION,
        msg_type: MessageType::Invoke,
        ucan_proof: Some(proof_v2.to_cbor().unwrap()),
        correlation_id: [0x22; 16],
        timestamp: NOW,
        payload: b"layr0-v2-golden-envelope".to_vec(),
    };
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("tests/golden/envelope_v2.hex");
    std::fs::write(&path, format!("{}\n", hex::encode(env.to_cbor().unwrap()))).unwrap();
}

#[test]
fn p1_1_prf_dag_duplicate_rejection_fanout_cap_memoization_and_visit_budget() {
    use layr0_sdk::delegation_v2::{MAX_DAG_NODE_VISITS, MAX_PRF_PER_NODE};

    let root = MlDsa65KeyPair::generate().unwrap();
    let mid_a = MlDsa65KeyPair::generate().unwrap();
    let mid_b = MlDsa65KeyPair::generate().unwrap();
    let leaf_kp = MlDsa65KeyPair::generate().unwrap();

    let root_did = "did:webvh:QmDagRoot0000000000000000000000000000000001:example.com";
    let mid_a_did = "did:webvh:QmDagMidA0000000000000000000000000000000001:example.com";
    let mid_b_did = "did:webvh:QmDagMidB0000000000000000000000000000000001:example.com";
    let leaf_did = "did:webvh:QmDagLeaf0000000000000000000000000000000001:example.com";
    let sub_did = "did:webvh:QmDagSub00000000000000000000000000000000001:example.com";

    let resolver = issuer_map(vec![
        (
            root_did.into(),
            IssuerKeySet {
                mldsa65: Some(root.public_key().clone()),
                ed25519: None,
            },
        ),
        (
            mid_a_did.into(),
            IssuerKeySet {
                mldsa65: Some(mid_a.public_key().clone()),
                ed25519: None,
            },
        ),
        (
            mid_b_did.into(),
            IssuerKeySet {
                mldsa65: Some(mid_b.public_key().clone()),
                ed25519: None,
            },
        ),
        (
            leaf_did.into(),
            IssuerKeySet {
                mldsa65: Some(leaf_kp.public_key().clone()),
                ed25519: None,
            },
        ),
    ]);
    let roots = HashSet::from([root_did.to_string()]);

    // Shared root delegation -> mid_a (and root -> mid_b)
    let p_root_a = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: root_did.into(),
            aud: mid_a_did.into(),
            sub: sub_did.into(),
            cmd: "/agent".into(),
            pol: vec![],
            nonce: vec![0x01; 16],
            nbf: Some(NOW),
            exp: NOW + 3600,
            prf: vec![],
            meta: None,
        },
        &root,
    )
    .unwrap();
    let h_root_a = compute_proof_multihash(&p_root_a);

    // 1. Duplicate hash in `prf` MUST be rejected with DuplicateParentProof.
    let dup_child = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: mid_a_did.into(),
            aud: leaf_did.into(),
            sub: sub_did.into(),
            cmd: "/agent/invoke".into(),
            pol: vec![],
            nonce: vec![0x02; 16],
            nbf: Some(NOW),
            exp: NOW + 3600,
            prf: vec![h_root_a.to_vec(), h_root_a.to_vec()],
            meta: None,
        },
        &mid_a,
    )
    .unwrap();
    let mut store = HashMap::new();
    store.insert(h_root_a, p_root_a.clone());
    let err = verify_delegation_chain_v2(
        &dup_child,
        &store,
        &resolver,
        &roots,
        None,
        None,
        &PolicyContext::default(),
        NOW,
        None,
    )
    .unwrap_err();
    assert_eq!(err, DelegationV2Error::DuplicateParentProof);

    // 2. `prf.len() > MAX_PRF_PER_NODE` (9 unique hashes) MUST be rejected with TooManyParentProofs.
    let many_prfs: Vec<Vec<u8>> = (0..=(MAX_PRF_PER_NODE as u8))
        .map(|i| {
            let mut h = [0u8; 34];
            h[0] = 0x12;
            h[1] = 0x20;
            h[2] = i;
            h.to_vec()
        })
        .collect();
    let too_many = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: mid_a_did.into(),
            aud: leaf_did.into(),
            sub: sub_did.into(),
            cmd: "/agent/invoke".into(),
            pol: vec![],
            nonce: vec![0x03; 16],
            nbf: Some(NOW),
            exp: NOW + 3600,
            prf: many_prfs,
            meta: None,
        },
        &mid_a,
    )
    .unwrap();
    let err = verify_delegation_chain_v2(
        &too_many,
        &store,
        &resolver,
        &roots,
        None,
        None,
        &PolicyContext::default(),
        NOW,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, DelegationV2Error::TooManyParentProofs { .. }));

    // 3. Valid diamond DAG: leaf -> {mid_a_1, mid_a_2} -> shared root_a (memoized!)
    let mid_1 = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: mid_a_did.into(),
            aud: leaf_did.into(),
            sub: sub_did.into(),
            cmd: "/agent/invoke".into(),
            pol: vec![],
            nonce: vec![0x11; 16],
            nbf: Some(NOW),
            exp: NOW + 3600,
            prf: vec![h_root_a.to_vec()],
            meta: None,
        },
        &mid_a,
    )
    .unwrap();
    let h_mid_1 = compute_proof_multihash(&mid_1);
    let mid_2 = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: mid_a_did.into(),
            aud: leaf_did.into(),
            sub: sub_did.into(),
            cmd: "/agent/invoke".into(),
            pol: vec![],
            nonce: vec![0x12; 16],
            nbf: Some(NOW),
            exp: NOW + 3600,
            prf: vec![h_root_a.to_vec()],
            meta: None,
        },
        &mid_a,
    )
    .unwrap();
    let h_mid_2 = compute_proof_multihash(&mid_2);
    let diamond_leaf = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: leaf_did.into(),
            aud: mid_b_did.into(),
            sub: sub_did.into(),
            cmd: "/agent/invoke/search".into(),
            pol: vec![],
            nonce: vec![0x13; 16],
            nbf: Some(NOW),
            exp: NOW + 3600,
            prf: vec![h_mid_1.to_vec(), h_mid_2.to_vec()],
            meta: None,
        },
        &leaf_kp,
    )
    .unwrap();
    store.insert(h_mid_1, mid_1);
    store.insert(h_mid_2, mid_2);
    let verified = verify_delegation_chain_v2(
        &diamond_leaf,
        &store,
        &resolver,
        &roots,
        Some(mid_b_did),
        Some(sub_did),
        &PolicyContext::default(),
        NOW,
        None,
    )
    .expect("diamond DAG with memoization must verify");
    assert_eq!(verified.chain_depth(), 3);

    // 4. Wide DAG exceeding MAX_DAG_NODE_VISITS (64): 8 mid_b nodes each referencing 8 unique mid_a
    //    nodes (1 + 8 + 64 = 73 visits > 64) MUST fail closed with NodeVisitBudgetExceeded!
    let mut wide_store = HashMap::new();
    wide_store.insert(h_root_a, p_root_a);
    let mut level2_hashes = Vec::new();
    for i in 0..8u8 {
        let mut level1_hashes = Vec::new();
        for j in 0..8u8 {
            let n = issue_delegation_mldsa65(
                &DelegationV2Payload {
                    iss: mid_a_did.into(),
                    aud: mid_b_did.into(),
                    sub: sub_did.into(),
                    cmd: "/agent/invoke".into(),
                    pol: vec![],
                    nonce: vec![0xA0, i, j, 0x01],
                    nbf: Some(NOW),
                    exp: NOW + 3600,
                    prf: vec![h_root_a.to_vec()],
                    meta: None,
                },
                &mid_a,
            )
            .unwrap();
            let h = compute_proof_multihash(&n);
            wide_store.insert(h, n);
            level1_hashes.push(h.to_vec());
        }
        let m = issue_delegation_mldsa65(
            &DelegationV2Payload {
                iss: mid_b_did.into(),
                aud: leaf_did.into(),
                sub: sub_did.into(),
                cmd: "/agent/invoke".into(),
                pol: vec![],
                nonce: vec![0xB0, i],
                nbf: Some(NOW),
                exp: NOW + 3600,
                prf: level1_hashes,
                meta: None,
            },
            &mid_b,
        )
        .unwrap();
        let h = compute_proof_multihash(&m);
        wide_store.insert(h, m);
        level2_hashes.push(h.to_vec());
    }
    let wide_leaf = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: leaf_did.into(),
            aud: root_did.into(),
            sub: sub_did.into(),
            cmd: "/agent/invoke".into(),
            pol: vec![],
            nonce: vec![0xC0; 16],
            nbf: Some(NOW),
            exp: NOW + 3600,
            prf: level2_hashes,
            meta: None,
        },
        &leaf_kp,
    )
    .unwrap();
    let err = verify_delegation_chain_v2(
        &wide_leaf,
        &wide_store,
        &resolver,
        &roots,
        None,
        None,
        &PolicyContext::default(),
        NOW,
        None,
    )
    .unwrap_err();
    assert_eq!(
        err,
        DelegationV2Error::NodeVisitBudgetExceeded {
            max: MAX_DAG_NODE_VISITS
        }
    );
}

#[test]
fn p2_8_unknown_cbor_field_and_email_ttl_cap_enforced() {
    use ciborium::Value as CborValue;

    let root = MlDsa65KeyPair::generate().unwrap();
    let root_did = "did:webvh:QmTtlRoot0000000000000000000000000000000001:example.com";
    let aud_did = "did:webvh:QmTtlAud00000000000000000000000000000000001:example.com";
    let resolver = issuer_map(vec![(
        root_did.into(),
        IssuerKeySet {
            mldsa65: Some(root.public_key().clone()),
            ed25519: None,
        },
    )]);
    let roots = HashSet::from([root_did.to_string()]);

    // 1. `/email/send` TTL = 86,401 s (> 86,400 s cap) MUST be rejected.
    let long_email_payload = DelegationV2Payload {
        iss: root_did.into(),
        aud: aud_did.into(),
        sub: aud_did.into(),
        cmd: "/email/send".into(),
        pol: vec![],
        nonce: vec![0xE1; 16],
        nbf: Some(NOW),
        exp: NOW + 86_401,
        prf: vec![],
        meta: None,
    };
    let long_cose = layr0_sdk::cose::sign1_mldsa65(
        &root,
        layr0_sdk::cose::TYP_LAYR0_DELEGATION,
        &long_email_payload.to_cbor().unwrap(),
        b"",
    )
    .unwrap();
    let err = verify_delegation_chain_v2(
        &long_cose,
        &HashMap::new(),
        &resolver,
        &roots,
        None,
        None,
        &PolicyContext::default(),
        NOW,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, DelegationV2Error::EmailTtlExceeded { .. }));

    // 2. Unknown CBOR map field on DelegationV2Payload MUST fail closed (`deny_unknown_fields`).
    let map = CborValue::Map(vec![
        (
            CborValue::Text("iss".into()),
            CborValue::Text(root_did.into()),
        ),
        (
            CborValue::Text("aud".into()),
            CborValue::Text(aud_did.into()),
        ),
        (
            CborValue::Text("sub".into()),
            CborValue::Text(aud_did.into()),
        ),
        (
            CborValue::Text("cmd".into()),
            CborValue::Text("/agent/invoke".into()),
        ),
        (CborValue::Text("pol".into()), CborValue::Array(vec![])),
        (
            CborValue::Text("nonce".into()),
            CborValue::Bytes(vec![1; 16]),
        ),
        (
            CborValue::Text("exp".into()),
            CborValue::Integer((NOW + 600).into()),
        ),
        (CborValue::Text("prf".into()), CborValue::Array(vec![])),
        (
            CborValue::Text("smuggled_field".into()),
            CborValue::Bool(true),
        ),
    ]);
    let mut bad_cbor = Vec::new();
    ciborium::into_writer(&map, &mut bad_cbor).unwrap();
    assert!(DelegationV2Payload::from_cbor(&bad_cbor).is_err());
}
