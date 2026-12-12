//! End-to-end `layr0 verify delegation-v1` / `layr0 verify approval-v1` over the
//! cross-language golden vectors (byte-for-byte copy from `multimail-v2@b60028b0`).

use std::path::{Path, PathBuf};
use std::process::Command;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::Value;

use layr0_core::identity::MlDsa65KeyPair;

const LAYR0_BIN: &str = env!("CARGO_BIN_EXE_layr0");

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../sdk/tests/vectors/delegation_approval_v1/delegation-approval-v1.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn pinned_keys(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for actor in v["actors"].as_object().unwrap().values() {
        let seed: [u8; 32] = hex::decode(actor["seed_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let kp = MlDsa65KeyPair::from_seed(&seed).unwrap();
        out.push("--public-key".into());
        out.push(format!(
            "{}={}",
            actor["did"].as_str().unwrap(),
            URL_SAFE_NO_PAD.encode(kp.public_key().as_bytes())
        ));
    }
    out
}

fn write(dir: &Path, name: &str, v: &Value) -> String {
    let p = dir.join(name);
    std::fs::write(&p, serde_json::to_vec(v).unwrap()).unwrap();
    p.to_string_lossy().into_owned()
}

fn chain_args(dir: &Path, case: &Value) -> Vec<String> {
    let mut args = Vec::new();
    for (i, p) in case["parents"].as_array().unwrap().iter().enumerate() {
        args.push("--parent".into());
        args.push(write(dir, &format!("parent{i}.json"), p));
    }
    for r in case["trusted_roots"].as_array().unwrap() {
        args.push("--trusted-root".into());
        args.push(r.as_str().unwrap().into());
    }
    args.push("--now".into());
    args.push(case["now_unix_secs"].to_string());
    args
}

fn run(args: &[String]) -> (i32, String, String) {
    let out = Command::new(LAYR0_BIN).args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_verifies_golden_chains_and_rejects_negative_vectors() {
    let v = vectors();
    let keys = pinned_keys(&v);
    for case in v["valid_delegation_chains"].as_array().unwrap() {
        let dir = tempfile::tempdir().unwrap();
        let mut args = vec!["verify".into(), "delegation-v1".into()];
        args.push(write(dir.path(), "leaf.json", &case["leaf"]));
        args.extend(chain_args(dir.path(), case));
        args.extend(keys.clone());
        let (code, stdout, stderr) = run(&args);
        assert_eq!(code, 0, "{}: {stderr}", case["name"]);
        let out: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(out["valid"], true);
        assert_eq!(out["depth"], case["expected_depth"]);
        assert_eq!(out["leaf_digest"], case["leaf_digest"]);
        assert_eq!(out["root_owner_did"], case["expected_root_owner_did"]);
    }
    for case in v["negative_delegation_cases"].as_array().unwrap() {
        let dir = tempfile::tempdir().unwrap();
        let mut args = vec!["verify".into(), "delegation-v1".into()];
        args.push(write(dir.path(), "leaf.json", &case["leaf"]));
        args.extend(chain_args(dir.path(), case));
        args.extend(keys.clone());
        let (code, stdout, stderr) = run(&args);
        assert_eq!(code, 1, "{}", case["name"]);
        assert!(stdout.is_empty());
        assert!(
            stderr.contains(case["expected_error_code"].as_str().unwrap()),
            "{}: {stderr}",
            case["name"]
        );
    }
}

#[test]
fn cli_verifies_golden_approvals_and_enforces_replay_guard() {
    let v = vectors();
    let keys = pinned_keys(&v);
    for appr in v["valid_approvals"].as_array().unwrap() {
        let chain = v["valid_delegation_chains"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == appr["delegation_chain_name"])
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut args = vec!["verify".into(), "approval-v1".into()];
        args.push(write(dir.path(), "approval.json", &appr["approval"]));
        args.push("--leaf".into());
        args.push(write(dir.path(), "leaf.json", &chain["leaf"]));
        let mut chain_case = chain.clone();
        chain_case["now_unix_secs"] = appr["now_unix_secs"].clone();
        args.extend(chain_args(dir.path(), &chain_case));
        args.extend(keys.clone());
        args.push("--action-kind".into());
        args.push(appr["action_kind"].as_str().unwrap().into());
        // Derive the expected digest from the canonical payload file.
        args.push("--action-payload".into());
        args.push(write(dir.path(), "payload.json", &appr["action_payload"]));
        if let Some(r) = appr.get("action_resource") {
            args.push("--action-resource".into());
            args.push(r.as_str().unwrap().into());
        }
        if let Some(a) = appr.get("action_amount_minor") {
            args.push("--action-amount-minor".into());
            args.push(a.to_string());
            args.push("--action-currency".into());
            args.push(appr["action_currency"].as_str().unwrap().into());
        }
        let (code, stdout, stderr) = run(&args);
        assert_eq!(code, 0, "{}: {stderr}", appr["name"]);
        let out: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(out["valid"], true);
        assert_eq!(out["action_digest"], appr["action_digest"]);
        assert_eq!(out["nonce"], appr["approval"]["nonce"]);

        args.push("--used-nonce".into());
        args.push(appr["approval"]["nonce"].as_str().unwrap().into());
        let (code, _, stderr) = run(&args);
        assert_eq!(code, 1);
        assert!(stderr.contains("REPLAYED_NONCE"), "{stderr}");
    }

    // Golden negative approval (tampered action digest) through the CLI.
    let neg = &v["negative_approval_cases"][1];
    assert_eq!(neg["expected_error_code"], "ACTION_DIGEST_MISMATCH");
    let chain = &v["valid_delegation_chains"][1];
    let dir = tempfile::tempdir().unwrap();
    let mut args = vec!["verify".into(), "approval-v1".into()];
    args.push(write(dir.path(), "approval.json", &neg["approval"]));
    args.push("--leaf".into());
    args.push(write(dir.path(), "leaf.json", &chain["leaf"]));
    let mut chain_case = chain.clone();
    chain_case["now_unix_secs"] = neg["now_unix_secs"].clone();
    args.extend(chain_args(dir.path(), &chain_case));
    args.extend(keys);
    for (flag, key) in [
        ("--action-kind", "expected_action_kind"),
        ("--action-digest", "expected_action_digest"),
        ("--action-currency", "action_currency"),
    ] {
        args.push(flag.into());
        args.push(neg[key].as_str().unwrap().into());
    }
    args.push("--action-amount-minor".into());
    args.push(neg["action_amount_minor"].to_string());
    let (code, _, stderr) = run(&args);
    assert_eq!(code, 1);
    assert!(stderr.contains("ACTION_DIGEST_MISMATCH"), "{stderr}");
}

#[test]
fn cli_requires_explicit_trust_roots_and_keeps_cose_delegation_subcommand() {
    let (code, _, stderr) = run(&["verify".into(), "delegation-v1".into(), "leaf.json".into()]);
    assert_ne!(code, 0);
    assert!(stderr.contains("--trusted-root"), "{stderr}");
    // The existing COSE `layr0 verify delegation` surface is unchanged.
    let (code, stdout, _) = run(&["verify".into(), "delegation".into(), "--help".into()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("COSE"), "{stdout}");
}

// ---------------------------------------------------------------------------
// R1 regressions: did:webvh deactivation precedence, duplicate logs, size caps
// ---------------------------------------------------------------------------

const NOW: u64 = 1_770_000_500;
const AGENT_DID: &str =
    "did:webvh:QmcrgdL6vWPAv8CrjWDm996VezrLJBfGQpRVckF2Aw2bMT:agents.example.com:executor";

struct WebvhOwner {
    did: String,
    kp: MlDsa65KeyPair,
    active_jsonl: String,
    deactivated_jsonl: String,
}

/// One DID with two verifiable logs: entry 1 only (active) and entry 1 + a
/// `deactivated: true` entry 2.
fn webvh_owner() -> WebvhOwner {
    use layr0_core::identity::SigningIdentity;
    use layr0_sdk::webvh::{compute_jcs_entry_hash, create_initial_entry, PreRotatedUpdateKey};
    use serde_json::json;

    let kp = MlDsa65KeyPair::from_seed(&[0x71; 32]).unwrap();
    let state = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:webvh:{SCID}:owner.example.net",
        "verificationMethod": [{
            "id": "did:webvh:{SCID}:owner.example.net#mldsa-1",
            "type": "Multikey",
            "controller": "did:webvh:{SCID}:owner.example.net",
            "publicKeyMultibase": kp.public_key().to_multibase()
        }],
        "assertionMethod": ["did:webvh:{SCID}:owner.example.net#mldsa-1"]
    });
    let k2_id = SigningIdentity::generate();
    let k2_copy = SigningIdentity::from_base64(&k2_id.signing_key_base64()).unwrap();
    let k2 = PreRotatedUpdateKey::from_signing_identity(k2_id);
    let (did, entry1, _) = create_initial_entry(
        &state,
        PreRotatedUpdateKey::generate(),
        &k2,
        "2025-01-01T00:00:00Z",
        false,
        None,
    )
    .unwrap();
    let k2_sign = PreRotatedUpdateKey::from_signing_identity(k2_copy);
    let mut deact = json!({
        "versionId": entry1.version_id,
        "versionTime": "2025-01-01T00:01:00Z",
        "parameters": {"updateKeys": [k2_sign.multikey()], "deactivated": true},
        "state": entry1.state
    });
    let eh = compute_jcs_entry_hash(&deact).unwrap();
    deact["versionId"] = json!(format!("2-{eh}"));
    let proof = k2_sign
        .consume_to_sign(&deact, "2025-01-01T00:01:00Z")
        .unwrap();
    deact["proof"] = json!([proof]);
    let active_jsonl = serde_json::to_string(&entry1).unwrap();
    let deactivated_jsonl = format!("{active_jsonl}\n{}", serde_json::to_string(&deact).unwrap());
    WebvhOwner {
        did,
        kp,
        active_jsonl,
        deactivated_jsonl,
    }
}

fn root_leaf(owner: &WebvhOwner) -> Value {
    use layr0_sdk::delegation_v1::{sign_delegation_v1, DelegationScopeV1, UnsignedDelegationV1};
    sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9X1".into(),
            issuer: owner.did.clone(),
            subject: AGENT_DID.into(),
            scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
            not_before: NOW - 100,
            expires_at: NOW + 100,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value()
}

fn webvh_args(dir: &Path, owner: &WebvhOwner, extra: &[String]) -> Vec<String> {
    let mut args = vec![
        "verify".to_string(),
        "delegation-v1".to_string(),
        write(dir, "leaf.json", &root_leaf(owner)),
        "--trusted-root".into(),
        owner.did.clone(),
        "--now".into(),
        NOW.to_string(),
    ];
    args.extend_from_slice(extra);
    args
}

fn write_text(dir: &Path, name: &str, text: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn cli_did_log_deactivation_wins_over_pinned_keys_and_duplicate_logs_are_rejected() {
    let owner = webvh_owner();
    let dir = tempfile::tempdir().unwrap();
    let active = write_text(dir.path(), "active.jsonl", &owner.active_jsonl);
    let active_copy = write_text(dir.path(), "active-copy.jsonl", &owner.active_jsonl);
    let deact = write_text(dir.path(), "deact.jsonl", &owner.deactivated_jsonl);
    let pin = format!(
        "{}={}",
        owner.did,
        URL_SAFE_NO_PAD.encode(owner.kp.public_key().as_bytes())
    );
    let flag = |f: &str, v: &str| vec![f.to_string(), v.to_string()];

    // Active --did-log: verifies.
    let (code, stdout, stderr) = run(&webvh_args(dir.path(), &owner, &flag("--did-log", &active)));
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap()["root_owner_did"],
        owner.did
    );

    // The pinned key alone is valid ...
    let (code, _, stderr) = run(&webvh_args(dir.path(), &owner, &flag("--public-key", &pin)));
    assert_eq!(code, 0, "{stderr}");

    // ... but a verified deactivated log for the DID fails closed, with or without the pin.
    let (code, _, stderr) = run(&webvh_args(dir.path(), &owner, &flag("--did-log", &deact)));
    assert_eq!(code, 1);
    assert!(stderr.contains("UNKNOWN_ISSUER"), "{stderr}");
    let mut both = flag("--public-key", &pin);
    both.extend(flag("--did-log", &deact));
    let (code, _, stderr) = run(&webvh_args(dir.path(), &owner, &both));
    assert_eq!(
        code, 1,
        "pinned key must not override a deactivated DID log"
    );
    assert!(stderr.contains("UNKNOWN_ISSUER"), "{stderr}");

    // Several logs for one DID are rejected outright (no first-match-wins).
    for (a, b) in [
        (&active, &active_copy),
        (&active, &deact),
        (&deact, &active),
    ] {
        let mut dup = flag("--did-log", a);
        dup.extend(flag("--did-log", b));
        let (code, _, stderr) = run(&webvh_args(dir.path(), &owner, &dup));
        assert_eq!(code, 1);
        assert!(stderr.contains("duplicate --did-log"), "{stderr}");
    }
}

#[test]
fn cli_rejects_oversized_records_and_did_logs_with_bounded_reads() {
    let v = vectors();
    let keys = pinned_keys(&v);
    let dir = tempfile::tempdir().unwrap();
    let case = &v["valid_delegation_chains"][0];
    let leaf = serde_json::to_string(&case["leaf"]).unwrap();
    let big_leaf = write_text(
        dir.path(),
        "big-leaf.json",
        &format!("{}{leaf}", " ".repeat(32_768)),
    );
    let mut args = vec!["verify".into(), "delegation-v1".into(), big_leaf.clone()];
    args.extend(chain_args(dir.path(), case));
    args.extend(keys.clone());
    let (code, _, stderr) = run(&args);
    assert_eq!(code, 1);
    assert!(stderr.contains("RECORD_TOO_LARGE: delegation"), "{stderr}");

    let appr = &v["valid_approvals"][1];
    let big_appr = write_text(
        dir.path(),
        "big-approval.json",
        &format!(
            "{}{}",
            " ".repeat(32_768),
            serde_json::to_string(&appr["approval"]).unwrap()
        ),
    );
    let mut args = vec![
        "verify".into(),
        "approval-v1".into(),
        big_appr,
        "--leaf".into(),
        write(dir.path(), "leaf.json", &case["leaf"]),
        "--action-kind".into(),
        appr["action_kind"].as_str().unwrap().into(),
        "--action-digest".into(),
        appr["action_digest"].as_str().unwrap().into(),
    ];
    args.extend(chain_args(dir.path(), case));
    args.extend(keys.clone());
    let (code, _, stderr) = run(&args);
    assert_eq!(code, 1);
    assert!(stderr.contains("RECORD_TOO_LARGE: approval"), "{stderr}");

    let big_log = write_text(dir.path(), "big.jsonl", &" ".repeat(1024 * 1024 + 1));
    let mut args = vec![
        "verify".into(),
        "delegation-v1".into(),
        write(dir.path(), "ok-leaf.json", &case["leaf"]),
    ];
    args.extend(chain_args(dir.path(), case));
    args.extend(["--did-log".to_string(), big_log]);
    let (code, _, stderr) = run(&args);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("did log") && stderr.contains("exceeds maximum 1048576 bytes"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn cli_fifo_leaf_larger_than_cap_is_read_boundedly_and_rejected() {
    use std::ffi::CString;
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;

    const TOTAL: usize = 64 * 1024 * 1024;
    let v = vectors();
    let case = &v["valid_delegation_chains"][0];
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("leaf.fifo");
    let c_path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

    let mut args = vec![
        "verify".into(),
        "delegation-v1".into(),
        fifo.to_string_lossy().into_owned(),
    ];
    args.extend(chain_args(dir.path(), case));
    args.extend(pinned_keys(&v));
    let child = Command::new(LAYR0_BIN)
        .args(&args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let writer_path = fifo.clone();
    let writer = std::thread::spawn(move || {
        // Blocks until the CLI opens the FIFO for reading.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&writer_path)
            .unwrap();
        let chunk = vec![b' '; 64 * 1024];
        let mut written = 0usize;
        while written < TOTAL {
            match f.write(&chunk) {
                Ok(n) => written += n,
                Err(_) => break, // EPIPE once the bounded reader has closed its end
            }
        }
        written
    });

    let out = child.wait_with_output().unwrap();
    // Unblock the writer if the CLI never opened the FIFO (prevents a hung test).
    drop(
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo),
    );
    let written = writer.join().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("RECORD_TOO_LARGE: delegation"), "{stderr}");
    assert!(
        written < TOTAL,
        "reader consumed the whole {TOTAL}-byte stream (unbounded read): {written}"
    );
}
