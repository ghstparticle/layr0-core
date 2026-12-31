//! Cross-runtime ML-DSA-65 (`mldsa65-jcs-2026`) `did:webvh` golden test vectors.
//!
//! Validates every positive and negative vector in
//! `test-vectors/webvh-mldsa65-update-proofs.json` (shared byte-for-byte with
//! `layr0-infra/shared/webvh.ts` in Cloudflare Workers WebCrypto).
//!
//! To regenerate the committed golden file deliberately:
//! ```sh
//! cargo test -p layr0-sdk --test webvh_mldsa65_vectors -- --ignored --exact regenerate_webvh_mldsa65_golden_vectors
//! ```

use std::path::PathBuf;

use base64::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use layr0_core::identity::{
    MlDsa65KeyPair, SigningIdentity, VerifyingKeyAny, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN,
    ML_DSA_65_SPKI_LEN,
};
use layr0_sdk::webvh::{
    compute_jcs_entry_hash, compute_next_key_hash, create_deactivation_entry, create_initial_entry,
    create_initial_entry_with_hashes, create_update_entry, create_update_entry_with_hashes,
    data_integrity_jcs_hash_data, parse_utc_iso8601, serialize_did_jsonl, sign_eddsa_jcs_2022,
    sign_mldsa65_jcs_2026, verify_data_integrity_proof, verify_did_log,
    verify_eddsa_jcs_2022_proof, verify_mldsa65_jcs_2026_proof, PreRotatedUpdateKey,
    UpdateKeyAlgorithm, WitnessDescriptor, WitnessFileEntry, WitnessParameter,
    DI_CRYPTOSUITE_EDDSA_JCS_2022, DI_CRYPTOSUITE_MLDSA65_JCS_2026, SCID_PLACEHOLDER,
};

const NOW_ISO: &str = "2026-12-31T12:00:00Z";
const T0: &str = "2026-12-31T10:00:00Z";
const T1: &str = "2026-12-31T10:01:00Z";
const T2: &str = "2026-12-31T10:02:00Z";
const T3: &str = "2026-12-31T10:03:00Z";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GoldenVectorFile {
    schema: String,
    cryptosuite: String,
    legacy_cryptosuite: String,
    mldsa65_multicodec_hex: String,
    mldsa65_public_key_bytes: usize,
    mldsa65_signature_bytes: usize,
    mldsa65_context: String,
    hash_input_formula: String,
    next_key_hash_formula: String,
    now_unix_secs: i64,
    proof_unit_vector: ProofUnitVector,
    positives: Vec<PositiveLogVector>,
    negatives: Vec<NegativeLogVector>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ProofUnitVector {
    description: String,
    did: String,
    update_multibase: String,
    next_commitment: String,
    public_raw_b64: String,
    public_spki_b64: String,
    hash_data_hex: String,
    signature_raw_b64: String,
    entry: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PositiveLogVector {
    name: String,
    description: String,
    did: String,
    scid: String,
    version_ids: Vec<String>,
    deactivated: bool,
    uses_pq_update_keys: bool,
    entry_algorithms: Vec<String>,
    active_mldsa65_kids: Vec<String>,
    entries: Vec<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct NegativeLogVector {
    name: String,
    description: String,
    did: String,
    expected_error_contains: String,
    entries: Vec<Value>,
}

fn jsonl_to_entries(jsonl: &str) -> Vec<Value> {
    jsonl
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid log entry JSON"))
        .collect()
}

fn entries_to_jsonl(entries: &[Value]) -> String {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&serde_json::to_string(entry).expect("serialize entry"));
        out.push('\n');
    }
    out
}

fn golden_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("test-vectors/webvh-mldsa65-update-proofs.json")
}

fn det_mldsa(byte: u8) -> MlDsa65KeyPair {
    MlDsa65KeyPair::from_seed(&[byte; 32]).expect("deterministic ML-DSA-65 keypair")
}

fn det_pq_update(byte: u8) -> PreRotatedUpdateKey {
    PreRotatedUpdateKey::from_mldsa65(det_mldsa(byte))
}

fn det_ed(byte: u8) -> SigningIdentity {
    SigningIdentity::from_base64(&BASE64_STANDARD.encode([byte; 32]))
        .expect("deterministic Ed25519 identity")
}

fn det_ed_update(byte: u8) -> PreRotatedUpdateKey {
    PreRotatedUpdateKey::from_signing_identity(det_ed(byte))
}

fn build_minimal_state(did_id: &str) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did_id,
    })
}

fn build_state(did_id: &str, assertion_kp: &MlDsa65KeyPair) -> Value {
    let kid = assertion_kp.key_id().to_base58();
    let vm_id = format!("{did_id}#pq-{kid}");
    json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1"
        ],
        "id": did_id,
        "verificationMethod": [{
            "id": vm_id,
            "type": "Multikey",
            "controller": did_id,
            "publicKeyMultibase": assertion_kp.public_key().to_multibase(),
        }],
        "authentication": [vm_id],
        "assertionMethod": [vm_id],
        "service": [{
            "id": format!("{did_id}#layr0-transport"),
            "type": "Layr0AgentTransport",
            "wire_versions": [2, 1],
        }],
    })
}

fn build_golden_vectors() -> GoldenVectorFile {
    let now_unix_secs = parse_utc_iso8601(NOW_ISO).unwrap();

    // -----------------------------------------------------------------------
    // Positive 1: Pure ML-DSA-65 full lifecycle (inception -> rotate -> recover -> deactivate)
    // -----------------------------------------------------------------------
    let a1 = det_mldsa(0x11);
    let a2 = det_mldsa(0x14);
    let a3 = det_mldsa(0x13);

    let u1_kp = det_mldsa(0x21);
    let u1 = PreRotatedUpdateKey::from_mldsa65(det_mldsa(0x21));
    let u2 = det_pq_update(0x22);
    let u3 = det_pq_update(0x23);
    let u4 = det_pq_update(0x24);
    let r1 = det_pq_update(0x25);
    let r2 = det_pq_update(0x26);

    let state_placeholder = build_state(
        &format!("did:webvh:{SCID_PLACEHOLDER}:directory.layr0.dev:agents:pq-lifecycle"),
        &a1,
    );
    let (did_pq, e1_pq, scid_pq) = create_initial_entry_with_hashes(
        &state_placeholder,
        u1,
        &[u2.next_key_hash(), r1.next_key_hash()],
        T0,
        true,
        None,
    )
    .unwrap();

    // Compute exact proof_unit_vector values from entry 1.
    let e1_val = serde_json::to_value(&e1_pq).unwrap();
    let mut e1_doc_without_proof = e1_val.as_object().unwrap().clone();
    e1_doc_without_proof.remove("proof");
    let mut e1_proof_opts = e1_pq.proof[0].as_object().unwrap().clone();
    let pv_str = e1_proof_opts.remove("proofValue").unwrap();
    let sig_raw = bs58::decode(pv_str.as_str().unwrap().strip_prefix('z').unwrap())
        .into_vec()
        .unwrap();
    let hash_data = data_integrity_jcs_hash_data(
        &Value::Object(e1_doc_without_proof),
        &Value::Object(e1_proof_opts),
    )
    .unwrap();
    let u1_mk = u1_kp.public_key().to_multibase();
    let proof_unit_vector = ProofUnitVector {
        description: "Entry 1 of pure ML-DSA-65 lifecycle with exact 64-byte Data Integrity JCS hash input and FIPS 204 empty-context signature".into(),
        did: did_pq.clone(),
        update_multibase: u1_mk.clone(),
        next_commitment: compute_next_key_hash(&u1_mk),
        public_raw_b64: BASE64_STANDARD.encode(u1_kp.public_key().as_bytes()),
        public_spki_b64: BASE64_STANDARD.encode(u1_kp.public_key().to_spki()),
        hash_data_hex: hex::encode(hash_data),
        signature_raw_b64: BASE64_STANDARD.encode(&sig_raw),
        entry: e1_val,
    };

    // Entry 2: operational rotation (signed by ML-DSA-65 u2, preserves recovery r1)
    let e2_pq = create_update_entry_with_hashes(
        &e1_pq.version_id,
        &build_state(&did_pq, &a2),
        u2,
        &[u3.next_key_hash(), r1.next_key_hash()],
        T1,
    )
    .unwrap();

    // Entry 3: offline recovery (signed by ML-DSA-65 r1, commits operational u4 + new recovery r2)
    let e3_pq = create_update_entry_with_hashes(
        &e2_pq.version_id,
        &build_state(&did_pq, &a3),
        r1,
        &[u4.next_key_hash(), r2.next_key_hash()],
        T2,
    )
    .unwrap();

    // Entry 4: deactivation (signed by ML-DSA-65 u4)
    let e4_pq = create_deactivation_entry(&e3_pq.version_id, &e3_pq.state, u4, T3).unwrap();

    let pq_lifecycle_jsonl =
        serialize_did_jsonl(&[e1_pq.clone(), e2_pq.clone(), e3_pq.clone(), e4_pq]).unwrap();

    let pos_pq_lifecycle = PositiveLogVector {
        name: "pure_mldsa65_lifecycle".into(),
        description:
            "Pure ML-DSA-65 did:webvh log: inception -> rotation -> recovery -> deactivation".into(),
        did: did_pq.clone(),
        scid: scid_pq,
        version_ids: vec![
            e1_pq.version_id.clone(),
            e2_pq.version_id.clone(),
            e3_pq.version_id.clone(),
            serde_json::from_str::<Value>(pq_lifecycle_jsonl.lines().nth(3).unwrap()).unwrap()
                ["versionId"]
                .as_str()
                .unwrap()
                .to_string(),
        ],
        deactivated: true,
        uses_pq_update_keys: true,
        entry_algorithms: vec![
            "ml-dsa-65".into(),
            "ml-dsa-65".into(),
            "ml-dsa-65".into(),
            "ml-dsa-65".into(),
        ],
        active_mldsa65_kids: vec![],
        entries: jsonl_to_entries(&pq_lifecycle_jsonl),
    };

    // -----------------------------------------------------------------------
    // Positive 3: Seamless Ed25519 -> ML-DSA-65 upgrade rotation
    // -----------------------------------------------------------------------
    let up_a1 = det_mldsa(0x31);
    let up_a2 = det_mldsa(0x32);
    let up_a3 = det_mldsa(0x33);
    let ed1 = det_ed_update(0x41);
    let ed2 = det_ed_update(0x42);
    let pq3 = det_pq_update(0x43);
    let pq4 = det_pq_update(0x44);

    let up_placeholder = build_state(
        &format!("did:webvh:{SCID_PLACEHOLDER}:directory.layr0.dev:agents:ed-to-pq-upgrade"),
        &up_a1,
    );
    let (did_up, up_e1, scid_up) =
        create_initial_entry(&up_placeholder, ed1, &ed2, T0, true, None).unwrap();
    // Entry 2: Ed25519 commits ML-DSA-65 pq3 in nextKeyHashes
    let up_e2 = create_update_entry(
        &up_e1.version_id,
        &build_state(&did_up, &up_a2),
        ed2,
        &pq3,
        T1,
    )
    .unwrap();
    // Entry 3: ML-DSA-65 pq3 signs with mldsa65-jcs-2026 and commits ML-DSA-65 pq4
    let up_e3 = create_update_entry(
        &up_e2.version_id,
        &build_state(&did_up, &up_a3),
        pq3,
        &pq4,
        T2,
    )
    .unwrap();
    let up_jsonl = serialize_did_jsonl(&[up_e1.clone(), up_e2.clone(), up_e3.clone()]).unwrap();

    let pos_upgrade = PositiveLogVector {
        name: "ed25519_to_mldsa65_upgrade".into(),
        description: "Seamless Ed25519 inception -> Ed25519 commits ML-DSA-65 nextKeyHashes -> ML-DSA-65 rotation".into(),
        did: did_up.clone(),
        scid: scid_up.clone(),
        version_ids: vec![
            up_e1.version_id.clone(),
            up_e2.version_id.clone(),
            up_e3.version_id.clone(),
        ],
        deactivated: false,
        uses_pq_update_keys: true,
        entry_algorithms: vec!["ed25519".into(), "ed25519".into(), "ml-dsa-65".into()],
        active_mldsa65_kids: vec![up_a3.key_id().to_base58()],
        entries: jsonl_to_entries(&up_jsonl),
    };

    // -----------------------------------------------------------------------
    // Positive 4: Legacy Ed25519 backwards-compatibility log
    // -----------------------------------------------------------------------
    let leg_a1 = det_mldsa(0x51);
    let leg_a2 = det_mldsa(0x52);
    let leg_ed1 = det_ed_update(0x53);
    let leg_ed2 = det_ed_update(0x54);
    let leg_ed3 = det_ed_update(0x55);
    let leg_placeholder = build_state(
        &format!("did:webvh:{SCID_PLACEHOLDER}:directory.layr0.dev:agents:legacy-ed25519"),
        &leg_a1,
    );
    let (did_leg, leg_e1, scid_leg) =
        create_initial_entry(&leg_placeholder, leg_ed1, &leg_ed2, T0, true, None).unwrap();
    let leg_e2 = create_update_entry(
        &leg_e1.version_id,
        &build_state(&did_leg, &leg_a2),
        leg_ed2,
        &leg_ed3,
        T1,
    )
    .unwrap();
    let pos_legacy = PositiveLogVector {
        name: "legacy_ed25519_backwards_compat".into(),
        description: "Legacy Ed25519 (eddsa-jcs-2022) did:webvh log remains valid for existing live identities".into(),
        did: did_leg,
        scid: scid_leg,
        version_ids: vec![leg_e1.version_id.clone(), leg_e2.version_id.clone()],
        deactivated: false,
        uses_pq_update_keys: false,
        entry_algorithms: vec!["ed25519".into(), "ed25519".into()],
        active_mldsa65_kids: vec![leg_a2.key_id().to_base58()],
        entries: jsonl_to_entries(&serialize_did_jsonl(&[leg_e1, leg_e2]).unwrap()),
    };

    // -----------------------------------------------------------------------
    // Negatives (11 comprehensive adversarial vectors)
    // -----------------------------------------------------------------------
    let mut negatives = Vec::new();

    // Neg 1: Downgrade from ML-DSA-65 inception to Ed25519
    {
        let k1_pq = det_pq_update(0x61);
        let k2_ed = det_ed_update(0x62);
        let k3_ed = det_ed_update(0x63);
        let st = build_minimal_state(&format!(
            "did:webvh:{SCID_PLACEHOLDER}:directory.layr0.dev:agents:neg-downgrade-1"
        ));
        let (did, n_e1, _) = create_initial_entry(&st, k1_pq, &k2_ed, T0, true, None).unwrap();
        let n_e2 = create_update_entry(&n_e1.version_id, &n_e1.state, k2_ed, &k3_ed, T1).unwrap();
        negatives.push(NegativeLogVector {
            name: "downgrade_mldsa65_inception_to_ed25519".into(),
            description: "ML-DSA-65 inception commits Ed25519 nextKeyHashes and entry 2 attempts Ed25519 downgrade".into(),
            did,
            expected_error_contains: "downgrade".into(),
            entries: jsonl_to_entries(&serialize_did_jsonl(&[n_e1, n_e2]).unwrap()),
        });
    }

    // Neg 2: Downgrade after Ed25519 -> ML-DSA-65 upgrade
    {
        let k1_ed = det_ed_update(0x64);
        let k2_pq = det_pq_update(0x65);
        let k3_ed = det_ed_update(0x66);
        let k4_ed = det_ed_update(0x67);
        let st = build_minimal_state(&format!(
            "did:webvh:{SCID_PLACEHOLDER}:directory.layr0.dev:agents:neg-downgrade-2"
        ));
        let (did, n_e1, _) = create_initial_entry(&st, k1_ed, &k2_pq, T0, true, None).unwrap();
        let n_e2 = create_update_entry(&n_e1.version_id, &n_e1.state, k2_pq, &k3_ed, T1).unwrap();
        let n_e3 = create_update_entry(&n_e2.version_id, &n_e2.state, k3_ed, &k4_ed, T2).unwrap();
        negatives.push(NegativeLogVector {
            name: "downgrade_after_ed25519_to_mldsa65_upgrade".into(),
            description:
                "Ed25519 -> ML-DSA-65 upgrade followed by forbidden Ed25519 rollback in entry 3"
                    .into(),
            did,
            expected_error_contains: "downgrade".into(),
            entries: jsonl_to_entries(&serialize_did_jsonl(&[n_e1, n_e2, n_e3]).unwrap()),
        });
    }

    // Neg 3: Mixed Ed25519 and ML-DSA-65 in the same entry's updateKeys
    {
        let k_pq = det_pq_update(0x68);
        let k_ed = det_ed_update(0x69);
        let k_next = det_pq_update(0x6a);
        let st = build_minimal_state(&format!(
            "did:webvh:{SCID_PLACEHOLDER}:directory.layr0.dev:agents:neg-mixed-keys"
        ));
        let prelim = json!({
            "versionId": SCID_PLACEHOLDER,
            "versionTime": T0,
            "parameters": {
                "method": "did:webvh:1.0",
                "scid": SCID_PLACEHOLDER,
                "updateKeys": [k_pq.multikey(), k_ed.multikey()],
                "nextKeyHashes": [k_next.next_key_hash()],
                "portable": true
            },
            "state": st
        });
        let scid = compute_jcs_entry_hash(&prelim).unwrap();
        let resolved_did = format!("did:webvh:{scid}:directory.layr0.dev:agents:neg-mixed-keys");
        let resolved_state = build_minimal_state(&resolved_did);
        let params = json!({
            "method": "did:webvh:1.0",
            "scid": scid,
            "updateKeys": [k_pq.multikey(), k_ed.multikey()],
            "nextKeyHashes": [k_next.next_key_hash()],
            "portable": true
        });
        let for_hash = json!({
            "versionId": scid,
            "versionTime": T0,
            "parameters": params,
            "state": resolved_state
        });
        let eh = compute_jcs_entry_hash(&for_hash).unwrap();
        let mut entry_obj = json!({
            "versionId": format!("1-{eh}"),
            "versionTime": T0,
            "parameters": params,
            "state": resolved_state
        });
        let proof = k_pq.consume_to_sign(&entry_obj, T0).unwrap();
        entry_obj["proof"] = json!([proof]);
        negatives.push(NegativeLogVector {
            name: "mixed_update_keys_mldsa65_and_ed25519".into(),
            description: "Single entry mixes ML-DSA-65 and Ed25519 keys in parameters.updateKeys"
                .into(),
            did: resolved_did,
            expected_error_contains: "mixes".into(),
            entries: vec![entry_obj],
        });
    }

    // Neg 4: Tampered proof byte in ML-DSA-65 signature
    {
        let mut tampered = e1_pq.clone();
        let pv = tampered.proof[0]["proofValue"].as_str().unwrap();
        let mut sig = bs58::decode(pv.strip_prefix('z').unwrap())
            .into_vec()
            .unwrap();
        sig[17] ^= 0x01;
        tampered.proof[0]["proofValue"] = json!(format!("z{}", bs58::encode(&sig).into_string()));
        negatives.push(NegativeLogVector {
            name: "tampered_mldsa65_proof_byte".into(),
            description: "Valid ML-DSA-65 entry with one bit flipped in the 3,309-byte signature"
                .into(),
            did: did_pq.clone(),
            expected_error_contains: "signature verification failed".into(),
            entries: jsonl_to_entries(&serialize_did_jsonl(&[tampered]).unwrap()),
        });
    }

    // Neg 5: Wrong cryptosuite (`ecdsa-jcs-2019`)
    {
        let mut wrong_suite = e1_pq.clone();
        wrong_suite.proof[0]["cryptosuite"] = json!("ecdsa-jcs-2019");
        negatives.push(NegativeLogVector {
            name: "wrong_cryptosuite_ecdsa".into(),
            description: "ML-DSA-65 entry with unsupported cryptosuite ecdsa-jcs-2019".into(),
            did: did_pq.clone(),
            expected_error_contains: "non-conformant cryptosuite".into(),
            entries: jsonl_to_entries(&serialize_did_jsonl(&[wrong_suite]).unwrap()),
        });
    }

    // Neg 6: Cross-algorithm mismatch: Ed25519 key with `mldsa65-jcs-2026` cryptosuite
    {
        let ed_id = det_ed(0x71);
        let k_next = det_ed_update(0x72);
        let st = build_minimal_state(&format!(
            "did:webvh:{SCID_PLACEHOLDER}:directory.layr0.dev:agents:neg-cross-1"
        ));
        let (did, mut entry, _) = create_initial_entry(
            &st,
            PreRotatedUpdateKey::from_signing_identity(det_ed(0x71)),
            &k_next,
            T0,
            true,
            None,
        )
        .unwrap();
        let mut doc_no_proof = serde_json::to_value(&entry).unwrap();
        doc_no_proof.as_object_mut().unwrap().remove("proof");
        let mut fake_proof =
            serde_json::to_value(sign_eddsa_jcs_2022(&ed_id, &doc_no_proof, T0).unwrap()).unwrap();
        fake_proof["cryptosuite"] = json!(DI_CRYPTOSUITE_MLDSA65_JCS_2026);
        entry.proof = vec![fake_proof];
        negatives.push(NegativeLogVector {
            name: "cross_alg_ed25519_key_with_mldsa65_suite".into(),
            description: "Proof declares mldsa65-jcs-2026 but verificationMethod is an Ed25519 key"
                .into(),
            did,
            expected_error_contains: "algorithm mismatch".into(),
            entries: jsonl_to_entries(&serialize_did_jsonl(&[entry]).unwrap()),
        });
    }

    // Neg 7: Cross-algorithm mismatch: ML-DSA-65 key with `eddsa-jcs-2022` cryptosuite
    {
        let mut cross = e1_pq.clone();
        cross.proof[0]["cryptosuite"] = json!(DI_CRYPTOSUITE_EDDSA_JCS_2022);
        negatives.push(NegativeLogVector {
            name: "cross_alg_mldsa65_key_with_eddsa_suite".into(),
            description: "Proof declares eddsa-jcs-2022 but verificationMethod is an ML-DSA-65 key"
                .into(),
            did: did_pq.clone(),
            expected_error_contains: "Ed25519".into(),
            entries: jsonl_to_entries(&serialize_did_jsonl(&[cross]).unwrap()),
        });
    }

    // Neg 8: Mismatched `nextKeyHashes` on ML-DSA-65 rotation
    {
        let rogue_pq = det_pq_update(0x79);
        let next_pq = det_pq_update(0x7a);
        let bad_e2 = create_update_entry(
            &e1_pq.version_id,
            &build_state(&did_pq, &a2),
            rogue_pq,
            &next_pq,
            T1,
        )
        .unwrap();
        negatives.push(NegativeLogVector {
            name: "mismatched_next_key_hash_mldsa65".into(),
            description:
                "Entry 2 signed with valid ML-DSA-65 key not committed in entry 1 nextKeyHashes"
                    .into(),
            did: did_pq.clone(),
            expected_error_contains: "not committed in previous nextKeyHashes".into(),
            entries: jsonl_to_entries(&serialize_did_jsonl(&[e1_pq.clone(), bad_e2]).unwrap()),
        });
    }

    // Neg 9: Truncated ML-DSA-65 signature (3,308 bytes instead of 3,309)
    {
        let mut truncated = e1_pq.clone();
        let pv = truncated.proof[0]["proofValue"].as_str().unwrap();
        let mut sig = bs58::decode(pv.strip_prefix('z').unwrap())
            .into_vec()
            .unwrap();
        sig.pop();
        assert_eq!(sig.len(), ML_DSA_65_SIG_LEN - 1);
        truncated.proof[0]["proofValue"] = json!(format!("z{}", bs58::encode(&sig).into_string()));
        negatives.push(NegativeLogVector {
            name: "truncated_mldsa65_signature".into(),
            description: "ML-DSA-65 proofValue decodes to 3,308 bytes instead of exact 3,309 bytes"
                .into(),
            did: did_pq.clone(),
            expected_error_contains: "signature verification failed".into(),
            entries: jsonl_to_entries(&serialize_did_jsonl(&[truncated]).unwrap()),
        });
    }

    // Neg 10: Wrong proofPurpose (`authentication` instead of `assertionMethod`)
    {
        let mut bad_purpose = e1_pq.clone();
        bad_purpose.proof[0]["proofPurpose"] = json!("authentication");
        negatives.push(NegativeLogVector {
            name: "wrong_proof_purpose".into(),
            description: "ML-DSA-65 proof uses proofPurpose authentication instead of assertionMethod".into(),
            did: did_pq.clone(),
            expected_error_contains: "proofPurpose".into(),
            entries: jsonl_to_entries(&serialize_did_jsonl(&[bad_purpose]).unwrap()),
        });
    }

    // Neg 11: Reused ML-DSA-65 single-use update key across entries
    {
        let k1 = det_pq_update(0x7b);
        let k1_again = det_pq_update(0x7b);
        let k2 = det_pq_update(0x7c);
        let st = build_minimal_state(&format!(
            "did:webvh:{SCID_PLACEHOLDER}:directory.layr0.dev:agents:neg-reuse-pq"
        ));
        let (did, r_e1, _) = create_initial_entry(&st, k1, &k1_again, T0, true, None).unwrap();
        let r_e2 = create_update_entry(&r_e1.version_id, &r_e1.state, k1_again, &k2, T1).unwrap();
        negatives.push(NegativeLogVector {
            name: "reused_mldsa65_update_key".into(),
            description: "Entry 2 reuses single-use ML-DSA-65 update key from entry 1".into(),
            did,
            expected_error_contains: "reuses previously revealed".into(),
            entries: jsonl_to_entries(&serialize_did_jsonl(&[r_e1, r_e2]).unwrap()),
        });
    }

    GoldenVectorFile {
        schema: "layr0-webvh-mldsa65-update-proofs-v1".into(),
        cryptosuite: DI_CRYPTOSUITE_MLDSA65_JCS_2026.into(),
        legacy_cryptosuite: DI_CRYPTOSUITE_EDDSA_JCS_2022.into(),
        mldsa65_multicodec_hex: "9124".into(),
        mldsa65_public_key_bytes: ML_DSA_65_PK_LEN,
        mldsa65_signature_bytes: ML_DSA_65_SIG_LEN,
        mldsa65_context: String::new(),
        hash_input_formula:
            "SHA-256(JCS(proofOptionsWithoutProofValue)) || SHA-256(JCS(documentWithoutProof))"
                .into(),
        next_key_hash_formula: "base58btc(0x12 || 0x20 || SHA-256(utf8(multikey_z_string)))".into(),
        now_unix_secs,
        proof_unit_vector,
        positives: vec![pos_pq_lifecycle, pos_upgrade, pos_legacy],
        negatives,
    }
}

#[test]
#[ignore = "writes committed test-vectors/webvh-mldsa65-update-proofs.json; run only to update golden vectors"]
fn regenerate_webvh_mldsa65_golden_vectors() {
    let vectors = build_golden_vectors();
    let path = golden_path();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let json = serde_json::to_string(&vectors).unwrap() + "\n";
    std::fs::write(&path, json).unwrap();
}

#[test]
fn golden_webvh_mldsa65_unit_and_all_positive_and_negative_vectors_verify() {
    let path = golden_path();
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let file: GoldenVectorFile = serde_json::from_str(&raw).expect("parse golden vectors JSON");

    assert_eq!(file.schema, "layr0-webvh-mldsa65-update-proofs-v1");
    assert_eq!(file.cryptosuite, DI_CRYPTOSUITE_MLDSA65_JCS_2026);
    assert_eq!(file.legacy_cryptosuite, DI_CRYPTOSUITE_EDDSA_JCS_2022);
    assert_eq!(file.mldsa65_public_key_bytes, ML_DSA_65_PK_LEN);
    assert_eq!(file.mldsa65_signature_bytes, ML_DSA_65_SIG_LEN);
    assert_eq!(file.mldsa65_context, "");

    // 1. Validate standalone proof unit vector byte-for-byte
    let uv = &file.proof_unit_vector;
    let pk_raw = BASE64_STANDARD.decode(&uv.public_raw_b64).unwrap();
    let pk_spki = BASE64_STANDARD.decode(&uv.public_spki_b64).unwrap();
    let sig_raw = BASE64_STANDARD.decode(&uv.signature_raw_b64).unwrap();
    assert_eq!(pk_raw.len(), ML_DSA_65_PK_LEN);
    assert_eq!(pk_spki.len(), ML_DSA_65_SPKI_LEN);
    assert_eq!(sig_raw.len(), ML_DSA_65_SIG_LEN);
    assert_eq!(
        compute_next_key_hash(&uv.update_multibase),
        uv.next_commitment
    );

    let decoded_vk = VerifyingKeyAny::from_multibase(&uv.update_multibase).unwrap();
    let VerifyingKeyAny::MlDsa65(pk) = decoded_vk else {
        panic!("expected ML-DSA-65 multikey in unit vector");
    };
    assert_eq!(pk.as_bytes().as_slice(), pk_raw.as_slice());
    assert_eq!(pk.to_spki().as_slice(), pk_spki.as_slice());

    let mut doc_no_proof = uv.entry.as_object().unwrap().clone();
    let proof_val = doc_no_proof.remove("proof").unwrap()[0].clone();
    let doc_val = Value::Object(doc_no_proof);

    let mut proof_opts = proof_val.as_object().unwrap().clone();
    proof_opts.remove("proofValue");
    let computed_hash = data_integrity_jcs_hash_data(&doc_val, &Value::Object(proof_opts)).unwrap();
    assert_eq!(hex::encode(computed_hash), uv.hash_data_hex);

    pk.verify_slice(&computed_hash, &sig_raw)
        .expect("raw FIPS 204 empty-context verification must pass");
    assert_eq!(
        verify_mldsa65_jcs_2026_proof(&doc_val, &proof_val).unwrap(),
        uv.update_multibase
    );
    let verified_proof = verify_data_integrity_proof(&doc_val, &proof_val).unwrap();
    assert_eq!(verified_proof.multikey, uv.update_multibase);
    assert_eq!(verified_proof.algorithm, UpdateKeyAlgorithm::MlDsa65);
    assert!(
        verify_eddsa_jcs_2022_proof(&doc_val, &proof_val).is_err(),
        "eddsa-jcs-2022 verifier must reject mldsa65-jcs-2026 proof"
    );

    // 2. Validate every positive log vector
    assert!(file.positives.len() >= 3);
    for pos in &file.positives {
        let did_jsonl = entries_to_jsonl(&pos.entries);
        let log = verify_did_log(&pos.did, &did_jsonl, None, file.now_unix_secs)
            .unwrap_or_else(|e| panic!("positive vector '{}' failed: {e}", pos.name));
        assert_eq!(log.did(), pos.did, "positive '{}'", pos.name);
        assert_eq!(log.scid(), pos.scid, "positive '{}'", pos.name);
        assert_eq!(
            log.version_ids(),
            pos.version_ids,
            "positive '{}'",
            pos.name
        );
        assert_eq!(
            log.is_deactivated(),
            pos.deactivated,
            "positive '{}'",
            pos.name
        );
        assert_eq!(
            log.uses_pq_update_keys(),
            pos.uses_pq_update_keys,
            "positive '{}'",
            pos.name
        );
        let actual_algs: Vec<&str> = log
            .versions()
            .iter()
            .map(|v| v.update_key_algorithm().as_str())
            .collect();
        assert_eq!(actual_algs, pos.entry_algorithms, "positive '{}'", pos.name);
        let actual_kids: Vec<String> = log
            .current_mldsa65_keys()
            .iter()
            .map(|k| k.key_id().to_base58())
            .collect();
        assert_eq!(
            actual_kids, pos.active_mldsa65_kids,
            "positive '{}'",
            pos.name
        );
        // Also verify active prefix before deactivation on the 4-entry lifecycle vector.
        if pos.name == "pure_mldsa65_lifecycle" {
            let prefix_jsonl = entries_to_jsonl(&pos.entries[..2]);
            let prefix_log =
                verify_did_log(&pos.did, &prefix_jsonl, None, file.now_unix_secs).unwrap();
            assert!(!prefix_log.is_deactivated());
            assert!(prefix_log.uses_pq_update_keys());
            assert_eq!(prefix_log.current_mldsa65_keys().len(), 1);
        }
    }

    // 3. Validate every negative log vector fails closed
    assert!(file.negatives.len() >= 11);
    for neg in &file.negatives {
        let did_jsonl = entries_to_jsonl(&neg.entries);
        let err = verify_did_log(&neg.did, &did_jsonl, None, file.now_unix_secs)
            .expect_err(&format!("negative vector '{}' MUST fail closed", neg.name));
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains(&neg.expected_error_contains.to_ascii_lowercase()),
            "negative '{}' error '{}' did not contain '{}'",
            neg.name,
            err,
            neg.expected_error_contains
        );
    }
}

#[test]
fn mldsa65_jcs_2026_sign_verify_roundtrip_and_oversized_proof_value_rejected_fast() {
    let kp = MlDsa65KeyPair::generate().unwrap();
    let doc = json!({ "versionId": "1-test", "state": { "id": "did:webvh:test:example.com" } });
    let proof = sign_mldsa65_jcs_2026(&kp, &doc, T0).unwrap();
    assert_eq!(proof.cryptosuite, DI_CRYPTOSUITE_MLDSA65_JCS_2026);
    let proof_val = serde_json::to_value(&proof).unwrap();
    let mk = verify_mldsa65_jcs_2026_proof(&doc, &proof_val).unwrap();
    assert_eq!(mk, kp.public_key().to_multibase());

    // Oversized proofValue must reject fast before bs58::decode
    let mut bomb_proof = proof_val;
    bomb_proof["proofValue"] = json!(format!("z{}", "A".repeat(200_000)));
    let started = std::time::Instant::now();
    assert!(verify_mldsa65_jcs_2026_proof(&doc, &bomb_proof).is_err());
    assert!(
        started.elapsed() < std::time::Duration::from_millis(100),
        "oversized ML-DSA-65 proofValue took {:?}",
        started.elapsed()
    );
}

#[test]
fn rejects_extra_proof_with_mismatched_cryptosuite_algorithm_on_ed25519_entry() {
    let ed1 = det_ed_update(0x81);
    let ed2 = det_ed_update(0x82);
    let extra_pq = det_mldsa(0x83);
    let st = build_minimal_state(&format!(
        "did:webvh:{SCID_PLACEHOLDER}:directory.layr0.dev:agents:m3-mixed-proof"
    ));
    let (did, mut entry, _) = create_initial_entry(&st, ed1, &ed2, T0, true, None).unwrap();

    // Attach a valid mldsa65-jcs-2026 proof alongside the valid eddsa-jcs-2022 proof.
    // The entry's updateKeys are Ed25519, so the mismatched-algorithm proof MUST fail closed.
    let mut doc_no_proof = serde_json::to_value(&entry).unwrap();
    doc_no_proof.as_object_mut().unwrap().remove("proof");
    let extra_proof =
        serde_json::to_value(sign_mldsa65_jcs_2026(&extra_pq, &doc_no_proof, T0).unwrap()).unwrap();
    entry.proof.push(extra_proof);

    let jsonl = serialize_did_jsonl(&[entry]).unwrap();
    let now = parse_utc_iso8601(NOW_ISO).unwrap();
    let err = verify_did_log(&did, &jsonl, None, now).expect_err(
        "entry carrying a proof whose algorithm mismatches updateKeys must fail closed",
    );
    assert!(
        err.to_string()
            .contains("does not match updateKeys algorithm"),
        "unexpected error: {err}"
    );
}

#[test]
fn mldsa65_witness_threshold_enforced_and_duplicate_or_tampered_rejected() {
    let w1 = det_mldsa(0x91);
    let w2 = det_mldsa(0x92);
    let w3 = det_mldsa(0x93);

    let witness_param = WitnessParameter {
        threshold: 2,
        witnesses: vec![
            WitnessDescriptor {
                id: format!("did:key:{}", w1.public_key().to_multibase()),
                weight: 1,
            },
            WitnessDescriptor {
                id: format!("did:key:{}", w2.public_key().to_multibase()),
                weight: 1,
            },
            WitnessDescriptor {
                id: format!("did:key:{}", w3.public_key().to_multibase()),
                weight: 1,
            },
        ],
    };

    let k1 = det_pq_update(0x94);
    let k2 = det_pq_update(0x95);
    let st = build_minimal_state(&format!(
        "did:webvh:{SCID_PLACEHOLDER}:directory.layr0.dev:agents:m6-pq-witness"
    ));
    let (did, entry, _) =
        create_initial_entry(&st, k1, &k2, T0, true, Some(witness_param)).unwrap();
    let jsonl = serialize_did_jsonl(std::slice::from_ref(&entry)).unwrap();
    let now = parse_utc_iso8601(NOW_ISO).unwrap();

    let witness_doc = json!({ "versionId": entry.version_id });
    let p1 = serde_json::to_value(sign_mldsa65_jcs_2026(&w1, &witness_doc, T0).unwrap()).unwrap();
    let p2 = serde_json::to_value(sign_mldsa65_jcs_2026(&w2, &witness_doc, T0).unwrap()).unwrap();

    // Valid threshold-2 ML-DSA-65 witness proofs succeed.
    let valid_witness = serde_json::to_string(&vec![WitnessFileEntry {
        version_id: entry.version_id.clone(),
        proof: vec![p1.clone(), p2.clone()],
    }])
    .unwrap();
    let verified = verify_did_log(&did, &jsonl, Some(&valid_witness), now)
        .expect("ML-DSA-65 witness threshold proofs must verify");
    assert!(verified.uses_pq_update_keys());

    // Under-threshold (1 of 2) fails closed.
    let under = serde_json::to_string(&vec![WitnessFileEntry {
        version_id: entry.version_id.clone(),
        proof: vec![p1.clone()],
    }])
    .unwrap();
    assert!(verify_did_log(&did, &jsonl, Some(&under), now).is_err());

    // Duplicate ML-DSA-65 witness proof fails closed.
    let dup = serde_json::to_string(&vec![WitnessFileEntry {
        version_id: entry.version_id.clone(),
        proof: vec![p1.clone(), p1.clone()],
    }])
    .unwrap();
    assert!(verify_did_log(&did, &jsonl, Some(&dup), now).is_err());

    // Tampered ML-DSA-65 witness signature fails closed.
    let mut bad_p2 = p2;
    let pv = bad_p2["proofValue"].as_str().unwrap();
    let mut sig = bs58::decode(pv.strip_prefix('z').unwrap())
        .into_vec()
        .unwrap();
    sig[5] ^= 0x01;
    bad_p2["proofValue"] = json!(format!("z{}", bs58::encode(&sig).into_string()));
    let tampered = serde_json::to_string(&vec![WitnessFileEntry {
        version_id: entry.version_id.clone(),
        proof: vec![p1, bad_p2],
    }])
    .unwrap();
    assert!(verify_did_log(&did, &jsonl, Some(&tampered), now).is_err());
}
