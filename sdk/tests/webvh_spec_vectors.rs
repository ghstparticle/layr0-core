//! U8 `did:webvh` v1.0 spec vector & adversarial verifier tests.

use serde_json::json;

use layr0_core::identity::{MlDsa65KeyPair, SigningIdentity};
use layr0_sdk::identity_v2::IdentityV2;
use layr0_sdk::webvh::{
    compute_jcs_entry_hash, create_initial_entry, create_update_entry, parse_utc_iso8601,
    serialize_did_jsonl, sign_eddsa_jcs_2022, verify_did_log, AliasStatus, KeyResolutionStatus,
    ParsedWebvhDid, PreRotatedUpdateKey, WitnessDescriptor, WitnessFileEntry, WitnessParameter,
};

/// Official `did:webvh` specification §Generate Entry Hash vector.
#[test]
fn did_webvh_spec_entry_hash_example_matches_exact_multihash() {
    let preliminary = json!({
        "versionId": "QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE",
        "versionTime": "2025-04-01T17:39:50Z",
        "parameters": {
            "witness": {
                "threshold": 2,
                "witnesses": [
                    {"id": "did:key:z6Mkkc51mg2vpQzKWAbWQZupeGYhowaBjYkmvcKMTqteqHB4", "weight": 1},
                    {"id": "did:key:z6MkuDdJdKLCgwZuQuEi9xG6LVgJJ9Tebr74CXPYPSumqgJs", "weight": 1},
                    {"id": "did:key:z6MkoSWmQyp4fTk4ZQy4KUsss9dFX51XfEUzKKKj1J1JUsrF", "weight": 1}
                ]
            },
            "updateKeys": ["z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr"],
            "nextKeyHashes": ["QmZreDcjvWEpyRFznQeExWNCsvMLk5i59AcRJJuQC8UodJ"],
            "method": "did:webvh:0.5",
            "scid": "QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE"
        },
        "state": {
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "did:webvh:QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE:domain.example"
        }
    });

    let hash = compute_jcs_entry_hash(&preliminary).unwrap();
    assert_eq!(hash, "QmQ6FJ4fk2xheSSQoEjVpTgx9AQPKhJgtR9hn1nr4EeCrZ");
}

#[test]
fn did_to_https_transformation_and_path_traversal_rejection() {
    let scid = "QmQ6FJ4fk2xheSSQoEjVpTgx9AQPKhJgtR9hn1nr4EeCrZ";

    let root = ParsedWebvhDid::parse(&format!("did:webvh:{scid}:example.com")).unwrap();
    assert_eq!(
        root.to_https_log_url(),
        "https://example.com/.well-known/did.jsonl"
    );
    assert_eq!(
        root.to_https_witness_url(),
        "https://example.com/.well-known/did-witness.json"
    );

    let with_port_and_path =
        ParsedWebvhDid::parse(&format!("did:webvh:{scid}:example.com%3A3000:agents:alice"))
            .unwrap();
    assert_eq!(
        with_port_and_path.to_https_log_url(),
        "https://example.com:3000/agents/alice/did.jsonl"
    );

    // Path traversal and malformed SCID rejected
    assert!(ParsedWebvhDid::parse(&format!("did:webvh:{scid}:example.com:..:secret")).is_err());
    assert!(ParsedWebvhDid::parse("did:webvh:not-a-multihash:example.com").is_err());
}

#[test]
fn identity_v2_create_bind_alias_rotate_mldsa_and_resolve_historical_kid() {
    let legacy = SigningIdentity::generate();
    let legacy_did = legacy.to_did_key();

    let mut id = IdentityV2::create(
        "directory.layr0.dev",
        &["agents", "alice"],
        Some(legacy),
        "2026-12-08T10:00:00Z",
    )
    .unwrap();
    assert!(id.did().starts_with("did:webvh:Qm"));
    assert!(id.did().ends_with(":directory.layr0.dev:agents:alice"));
    assert_eq!(id.verified_log().advertised_wire_versions(), vec![2, 1]);

    // X25519 static key is independent of legacy Ed25519 key (R8)
    let derived_x25519 = id.legacy_ed25519().unwrap().derive_dh_keypair();
    assert_ne!(
        id.x25519().public_key().as_bytes(),
        derived_x25519.public_key().as_bytes()
    );

    let kid_v1 = id.key_id();
    let pk_v1 = id.mldsa65().public_key().clone();

    // Bind reciprocal legacy alias in version 2
    id.bind_legacy_alias("2026-12-08T10:01:00Z").unwrap();
    assert_eq!(id.verified_log().versions().len(), 2);
    let verified_aliases = id.verified_log().verified_legacy_did_keys();
    assert_eq!(verified_aliases.len(), 1);
    assert_eq!(verified_aliases[0].0, legacy_did);

    // Rotate ML-DSA-65 signing key in version 3
    let new_mldsa = MlDsa65KeyPair::generate().unwrap();
    let kid_v3 = new_mldsa.key_id();
    let pk_v3 = new_mldsa.public_key().clone();
    id.rotate_mldsa65_key(new_mldsa, "2026-12-08T10:02:00Z")
        .unwrap();

    // Re-verify the exported `did.jsonl` from scratch
    let jsonl = id.did_jsonl().unwrap();
    let now = parse_utc_iso8601("2026-12-08T10:05:00Z").unwrap();
    let resolved = verify_did_log(id.did(), &jsonl, None, now).unwrap();

    assert_eq!(resolved.versions().len(), 3);
    assert_eq!(
        resolved.resolve_key_status(&kid_v3),
        KeyResolutionStatus::Current(pk_v3)
    );
    assert_eq!(
        resolved.resolve_key_status(&kid_v1),
        KeyResolutionStatus::Historical {
            key: pk_v1,
            last_version: 2,
        }
    );
    let unknown_kp = MlDsa65KeyPair::generate().unwrap();
    assert_eq!(
        resolved.resolve_key_status(&unknown_kp.key_id()),
        KeyResolutionStatus::Unknown
    );
}

#[test]
fn rejects_uncommitted_update_key_omitted_update_keys_wrong_cryptosuite_and_tampered_time() {
    let k1 = PreRotatedUpdateKey::generate();
    let k2 = PreRotatedUpdateKey::generate();
    let k3 = PreRotatedUpdateKey::generate();
    let attacker = PreRotatedUpdateKey::generate();

    let state = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:webvh:{SCID}:example.com"
    });
    let (did, entry1, _scid) =
        create_initial_entry(&state, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
    let now = parse_utc_iso8601("2026-12-08T10:10:00Z").unwrap();

    // Baseline entry 1 passes
    let jsonl1 = serialize_did_jsonl(std::slice::from_ref(&entry1)).unwrap();
    assert!(verify_did_log(&did, &jsonl1, None, now).is_ok());

    // Attack 1: Entry 2 signed with attacker key NOT committed in entry1.nextKeyHashes
    let bad_entry2 = create_update_entry(
        &entry1.version_id,
        &entry1.state,
        attacker,
        &k3,
        "2026-12-08T10:01:00Z",
    )
    .unwrap();
    let bad_jsonl = serialize_did_jsonl(&[entry1.clone(), bad_entry2]).unwrap();
    assert!(verify_did_log(&did, &bad_jsonl, None, now).is_err());

    // Build legitimate entry 2 using k2
    let good_entry2 = create_update_entry(
        &entry1.version_id,
        &entry1.state,
        k2,
        &k3,
        "2026-12-08T10:01:00Z",
    )
    .unwrap();
    let good_jsonl = serialize_did_jsonl(&[entry1.clone(), good_entry2.clone()]).unwrap();
    assert!(verify_did_log(&did, &good_jsonl, None, now).is_ok());

    // Attack 2: Entry 2 omits `updateKeys` while pre-rotation is active
    let mut omitted = good_entry2.clone();
    omitted.parameters.update_keys = None;
    let omitted_jsonl = serialize_did_jsonl(&[entry1.clone(), omitted]).unwrap();
    assert!(verify_did_log(&did, &omitted_jsonl, None, now).is_err());

    // Attack 3: Proof uses `ecdsa-jcs-2019` instead of `eddsa-jcs-2022`
    let mut wrong_suite = entry1.clone();
    wrong_suite.proof[0]["cryptosuite"] = json!("ecdsa-jcs-2019");
    let wrong_suite_jsonl = serialize_did_jsonl(&[wrong_suite]).unwrap();
    assert!(verify_did_log(&did, &wrong_suite_jsonl, None, now).is_err());

    // Attack 4: Tampered `versionTime` breaks entryHash chain
    let mut tampered_time = good_entry2.clone();
    tampered_time.version_time = "2026-12-08T10:02:00Z".into();
    let tampered_jsonl = serialize_did_jsonl(&[entry1.clone(), tampered_time]).unwrap();
    assert!(verify_did_log(&did, &tampered_jsonl, None, now).is_err());

    // Attack 5: Unknown method value rejected
    let mut unknown_method = entry1.clone();
    unknown_method.parameters.method = Some("did:webvh:99.0".into());
    let unknown_jsonl = serialize_did_jsonl(&[unknown_method]).unwrap();
    assert!(verify_did_log(&did, &unknown_jsonl, None, now).is_err());

    // Attack 6: Non-UTC versionTime rejected
    assert!(parse_utc_iso8601("2026-12-08T10:00:00-05:00").is_err());
    assert!(parse_utc_iso8601("2026-12-08T10:00:00").is_err());
}

#[test]
fn unverified_also_known_as_is_never_trusted() {
    let k1 = PreRotatedUpdateKey::generate();
    let k2 = PreRotatedUpdateKey::generate();
    let victim_legacy = SigningIdentity::generate();
    let victim_did = victim_legacy.to_did_key();

    // Attacker claims victim's legacy `did:key` in `alsoKnownAs` without victim's signature.
    let state = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:webvh:{SCID}:attacker.example",
        "alsoKnownAs": [victim_did]
    });
    let (did, entry1, _) =
        create_initial_entry(&state, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
    let jsonl = serialize_did_jsonl(&[entry1]).unwrap();
    let now = parse_utc_iso8601("2026-12-08T10:01:00Z").unwrap();
    let resolved = verify_did_log(&did, &jsonl, None, now).unwrap();

    assert!(resolved.verified_legacy_did_keys().is_empty());
    assert_eq!(
        resolved.aliases(),
        &[AliasStatus::Unverified {
            did_key: victim_did
        }]
    );
}

#[test]
fn witness_threshold_enforced_and_duplicate_witness_rejected() {
    let w1 = SigningIdentity::generate();
    let w2 = SigningIdentity::generate();
    let w3 = SigningIdentity::generate();

    let witness_param = WitnessParameter {
        threshold: 2,
        witnesses: vec![
            WitnessDescriptor {
                id: w1.to_did_key(),
                weight: 1,
            },
            WitnessDescriptor {
                id: w2.to_did_key(),
                weight: 1,
            },
            WitnessDescriptor {
                id: w3.to_did_key(),
                weight: 1,
            },
        ],
    };

    let k1 = PreRotatedUpdateKey::generate();
    let k2 = PreRotatedUpdateKey::generate();
    let state = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:webvh:{SCID}:witnessed.example"
    });
    let (did, entry1, _) = create_initial_entry(
        &state,
        k1,
        &k2,
        "2026-12-08T10:00:00Z",
        false,
        Some(witness_param),
    )
    .unwrap();
    let jsonl = serialize_did_jsonl(std::slice::from_ref(&entry1)).unwrap();
    let now = parse_utc_iso8601("2026-12-08T10:01:00Z").unwrap();

    // Missing witness file fails
    assert!(verify_did_log(&did, &jsonl, None, now).is_err());

    let witness_doc = json!({ "versionId": entry1.version_id });
    let p1 = serde_json::to_value(
        sign_eddsa_jcs_2022(&w1, &witness_doc, "2026-12-08T10:00:01Z").unwrap(),
    )
    .unwrap();
    let p2 = serde_json::to_value(
        sign_eddsa_jcs_2022(&w2, &witness_doc, "2026-12-08T10:00:02Z").unwrap(),
    )
    .unwrap();

    // Only 1 witness proof (< threshold 2) fails
    let under_threshold = serde_json::to_string(&vec![WitnessFileEntry {
        version_id: entry1.version_id.clone(),
        proof: vec![p1.clone()],
    }])
    .unwrap();
    assert!(verify_did_log(&did, &jsonl, Some(&under_threshold), now).is_err());

    // Duplicate witness proof (w1 twice) fails
    let dup_witness = serde_json::to_string(&vec![WitnessFileEntry {
        version_id: entry1.version_id.clone(),
        proof: vec![p1.clone(), p1.clone()],
    }])
    .unwrap();
    assert!(verify_did_log(&did, &jsonl, Some(&dup_witness), now).is_err());

    // Two distinct authorized witnesses meet threshold 2 -> succeeds
    let valid_witness = serde_json::to_string(&vec![WitnessFileEntry {
        version_id: entry1.version_id.clone(),
        proof: vec![p1, p2],
    }])
    .unwrap();
    assert!(verify_did_log(&did, &jsonl, Some(&valid_witness), now).is_ok());
}

#[test]
fn rejects_missing_prerotation_reused_update_key_duplicate_json_keys_and_deactivated_keys() {
    let k1_id = SigningIdentity::generate();
    let k1_id_copy = SigningIdentity::from_base64(&k1_id.signing_key_base64()).unwrap();
    let k1 = PreRotatedUpdateKey::from_signing_identity(k1_id);
    let k1_reused = PreRotatedUpdateKey::from_signing_identity(k1_id_copy);
    let k2 = PreRotatedUpdateKey::generate();
    let k3 = PreRotatedUpdateKey::generate();

    let mldsa = MlDsa65KeyPair::generate().unwrap();
    let state = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:webvh:{SCID}:prerot.example",
        "verificationMethod": [{
            "id": "did:webvh:{SCID}:prerot.example#mldsa-1",
            "type": "Multikey",
            "controller": "did:webvh:{SCID}:prerot.example",
            "publicKeyMultibase": mldsa.public_key().to_multibase()
        }],
        "assertionMethod": ["did:webvh:{SCID}:prerot.example#mldsa-1"]
    });

    // P2-4a: Entry 1 with empty `nextKeyHashes` MUST be rejected even if self-consistent.
    let (did_no_prerot, mut entry1_no_prerot, _) = create_initial_entry(
        &state,
        PreRotatedUpdateKey::generate(),
        &k2,
        "2026-12-08T10:00:00Z",
        false,
        None,
    )
    .unwrap();
    entry1_no_prerot.parameters.next_key_hashes = Some(vec![]);
    let no_prerot_jsonl = serialize_did_jsonl(&[entry1_no_prerot]).unwrap();
    let now = parse_utc_iso8601("2026-12-08T10:10:00Z").unwrap();
    assert!(verify_did_log(&did_no_prerot, &no_prerot_jsonl, None, now).is_err());

    // P2-4b: Entry 1 commits `nextKeyHashes = [H(k1)]` (reusing k1 in entry 2) -> MUST be rejected!
    let (did_reuse, entry1_reuse, _) =
        create_initial_entry(&state, k1, &k1_reused, "2026-12-08T10:00:00Z", false, None).unwrap();
    let entry2_reuse = create_update_entry(
        &entry1_reuse.version_id,
        &entry1_reuse.state,
        k1_reused,
        &k3,
        "2026-12-08T10:01:00Z",
    )
    .unwrap();
    let reuse_jsonl = serialize_did_jsonl(&[entry1_reuse, entry2_reuse]).unwrap();
    assert!(verify_did_log(&did_reuse, &reuse_jsonl, None, now).is_err());

    // P2-4c: Entry 2 that disables pre-rotation by setting `nextKeyHashes = []` without deactivating
    // MUST be rejected (re-signed properly with k2 so only pre-rotation policy fails).
    let k1b = PreRotatedUpdateKey::generate();
    let k2b_id = SigningIdentity::generate();
    let k2b_id_2 = SigningIdentity::from_base64(&k2b_id.signing_key_base64()).unwrap();
    let k2b = PreRotatedUpdateKey::from_signing_identity(k2b_id);
    let (did_ok, entry1_ok, _) =
        create_initial_entry(&state, k1b, &k2b, "2026-12-08T10:00:00Z", false, None).unwrap();
    let mut bad_entry2_prelim = json!({
        "versionId": entry1_ok.version_id,
        "versionTime": "2026-12-08T10:01:00Z",
        "parameters": {
            "updateKeys": [k2b.multikey()],
            "nextKeyHashes": []
        },
        "state": entry1_ok.state
    });
    let eh = compute_jcs_entry_hash(&bad_entry2_prelim).unwrap();
    bad_entry2_prelim["versionId"] = json!(format!("2-{eh}"));
    let proof = k2b
        .consume_to_sign(&bad_entry2_prelim, "2026-12-08T10:01:00Z")
        .unwrap();
    bad_entry2_prelim["proof"] = json!([proof]);
    let disable_jsonl = format!(
        "{}\n{}",
        serde_json::to_string(&entry1_ok).unwrap(),
        serde_json::to_string(&bad_entry2_prelim).unwrap()
    );
    assert!(verify_did_log(&did_ok, &disable_jsonl, None, now).is_err());

    // P2-5: Deactivated DID log returns zero current keys and marks keys Historical.
    let k2b_deact = PreRotatedUpdateKey::from_signing_identity(k2b_id_2);
    let mut deact_prelim = json!({
        "versionId": entry1_ok.version_id,
        "versionTime": "2026-12-08T10:01:00Z",
        "parameters": {
            "updateKeys": [k2b_deact.multikey()],
            "deactivated": true
        },
        "state": entry1_ok.state
    });
    let deact_eh = compute_jcs_entry_hash(&deact_prelim).unwrap();
    deact_prelim["versionId"] = json!(format!("2-{deact_eh}"));
    let deact_proof = k2b_deact
        .consume_to_sign(&deact_prelim, "2026-12-08T10:01:00Z")
        .unwrap();
    deact_prelim["proof"] = json!([deact_proof]);
    let deact_jsonl = format!(
        "{}\n{}",
        serde_json::to_string(&entry1_ok).unwrap(),
        serde_json::to_string(&deact_prelim).unwrap()
    );
    let resolved_deact = verify_did_log(&did_ok, &deact_jsonl, None, now).unwrap();
    assert!(resolved_deact.is_deactivated());
    assert!(resolved_deact.current_mldsa65_keys().is_empty());
    assert!(resolved_deact.current_ed25519_keys().is_empty());
    assert!(matches!(
        resolved_deact.resolve_key_status(&mldsa.key_id()),
        KeyResolutionStatus::Historical { .. }
    ));

    // P2-7: Duplicate JSON keys in a did.jsonl line MUST be rejected.
    let raw_line = serde_json::to_string(&entry1_ok).unwrap();
    let dup_key_line = raw_line.replacen(
        "\"versionTime\":",
        "\"versionTime\":\"2026-12-08T10:00:00Z\",\"versionTime\":",
        1,
    );
    assert!(verify_did_log(&did_ok, &dup_key_line, None, now).is_err());
}

/// The hash and proof cover the received JSON, but the resolved document is decoded from it
/// again. With `serde_json`'s `raw_value` feature on, that second decode would replace this
/// `assertionMethod` with the JSON inside the string, which other resolvers never see.
#[test]
fn rejects_signed_log_whose_state_serde_json_would_rewrite() {
    let k1 = PreRotatedUpdateKey::generate();
    let k2 = PreRotatedUpdateKey::generate();
    let hidden = json!([{
        "id": "#hidden",
        "type": "Multikey",
        "publicKeyMultibase": MlDsa65KeyPair::generate().unwrap().public_key().to_multibase(),
    }]);
    let state = json!({
        "id": "did:webvh:{SCID}:example.com",
        "assertionMethod": { "$serde_json::private::RawValue": hidden.to_string() },
    });
    let (did, entry, _) =
        create_initial_entry(&state, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
    let line = entry.to_json_line().unwrap();
    let now = parse_utc_iso8601("2026-12-08T10:05:00Z").unwrap();
    match verify_did_log(&did, &line, None, now) {
        Ok(log) => panic!("accepted with state {}", log.latest_document()),
        Err(e) => assert!(e.to_string().contains("reserved JSON object key"), "{e}"),
    }
}
