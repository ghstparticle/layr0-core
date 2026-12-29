//! Integration & security regression tests for `layr0 verify mm-proof <file.eml>`.

use std::fs;
use std::net::IpAddr;
use std::process::Command;

use base64::prelude::*;
use chrono::{DateTime, Utc};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
use layr0_sdk::agent_card::AgentCard;
use layr0_sdk::delegation_v2::{
    compute_proof_multihash, issue_delegation_mldsa65, DelegationV2Payload, PolicyPredicate,
};
use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys;
use layr0_sdk::mm_proof::{
    canonical_body_hash, compute_message_hash_v4, decode_subject, encode_mm_proof_headers_v4,
    sign_service_claim, CanonicalMimeLeaf, EmailMessageHeadersV4, ServiceClaimPayload,
};
use layr0_sdk::webvh::{
    create_initial_entry, create_update_entry, serialize_did_jsonl, sign_eddsa_jcs_2022,
    verify_did_log, PreRotatedUpdateKey, WitnessDescriptor, WitnessFileEntry, WitnessParameter,
    SCID_PLACEHOLDER,
};

use layr0::verify::{
    derive_live_did_https_url, fetch_did_jsonl_from_url, fetch_did_log_and_witness_from_url,
    is_globally_routable_ip, parse_eml_message, parse_recipient_address_list,
    parse_single_from_mailbox, resolve_live_agent_fetch_result, sanitize_terminal_str,
    LiveFetchError, EXIT_CODE_UNAUTHENTICATED, MAX_LIVE_DID_LOG_BYTES,
    OFFLINE_UNAUTHENTICATED_WARNING,
};

const LAYR0_BIN: &str = env!("CARGO_BIN_EXE_layr0");

struct SignedTestDid {
    did: String,
    mldsa65: MlDsa65KeyPair,
    did_jsonl: String,
}

fn unix_to_iso8601(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .expect("valid unix timestamp")
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

fn create_test_did_at(
    host: &str,
    path_segments: &[&str],
    seed: [u8; 32],
    created_at_unix: i64,
) -> SignedTestDid {
    let mldsa65 = MlDsa65KeyPair::from_seed(&seed).unwrap();
    let x25519 = IdentityKeypair::generate();
    let initial_update = PreRotatedUpdateKey::from_signing_identity(SigningIdentity::generate());
    let next_update = PreRotatedUpdateKey::from_signing_identity(SigningIdentity::generate());

    let did_placeholder = if path_segments.is_empty() {
        format!("did:webvh:{SCID_PLACEHOLDER}:{host}")
    } else {
        format!(
            "did:webvh:{SCID_PLACEHOLDER}:{host}:{}",
            path_segments.join(":")
        )
    };
    let state = build_v2_did_document_from_pubkeys(
        &did_placeholder,
        mldsa65.public_key(),
        x25519.public_key().as_bytes(),
        None,
        None,
        AgentCard::DEFAULT_WIRE_VERSIONS,
    );
    let version_time = unix_to_iso8601(created_at_unix);
    let (resolved_did, entry, _scid) = create_initial_entry(
        &state,
        initial_update,
        &next_update,
        &version_time,
        true,
        None,
    )
    .unwrap();
    let did_jsonl = serialize_did_jsonl(&[entry]).unwrap();
    SignedTestDid {
        did: resolved_did,
        mldsa65,
        did_jsonl,
    }
}

fn create_test_did(host: &str, path_segments: &[&str], seed: [u8; 32]) -> SignedTestDid {
    create_test_did_at(host, path_segments, seed, Utc::now().timestamp() - 60)
}

/// Create a `did:webvh` log with key `k1` active from `v1_ts` until rotated to `k2` at `v2_ts`.
fn create_rotated_test_did(
    host: &str,
    path_segments: &[&str],
    seed1: [u8; 32],
    seed2: [u8; 32],
    v1_ts: i64,
    v2_ts: i64,
) -> (SignedTestDid, MlDsa65KeyPair) {
    let kp1 = MlDsa65KeyPair::from_seed(&seed1).unwrap();
    let kp2 = MlDsa65KeyPair::from_seed(&seed2).unwrap();
    let x25519 = IdentityKeypair::generate();

    let u1_si = SigningIdentity::generate();
    let u2_si = SigningIdentity::generate();
    let u2_b64 = u2_si.signing_key_base64();
    let u3_si = SigningIdentity::generate();

    let u1 = PreRotatedUpdateKey::from_signing_identity(u1_si);
    let u2_ref = PreRotatedUpdateKey::from_signing_identity(u2_si);
    let u2_consume =
        PreRotatedUpdateKey::from_signing_identity(SigningIdentity::from_base64(&u2_b64).unwrap());
    let u3 = PreRotatedUpdateKey::from_signing_identity(u3_si);

    let did_placeholder = if path_segments.is_empty() {
        format!("did:webvh:{SCID_PLACEHOLDER}:{host}")
    } else {
        format!(
            "did:webvh:{SCID_PLACEHOLDER}:{host}:{}",
            path_segments.join(":")
        )
    };
    let state1 = build_v2_did_document_from_pubkeys(
        &did_placeholder,
        kp1.public_key(),
        x25519.public_key().as_bytes(),
        None,
        None,
        AgentCard::DEFAULT_WIRE_VERSIONS,
    );
    let (resolved_did, entry1, _scid) =
        create_initial_entry(&state1, u1, &u2_ref, &unix_to_iso8601(v1_ts), true, None).unwrap();

    let state2 = build_v2_did_document_from_pubkeys(
        &resolved_did,
        kp2.public_key(),
        x25519.public_key().as_bytes(),
        None,
        None,
        AgentCard::DEFAULT_WIRE_VERSIONS,
    );
    let entry2 = create_update_entry(
        &entry1.version_id,
        &state2,
        u2_consume,
        &u3,
        &unix_to_iso8601(v2_ts),
    )
    .unwrap();

    let did_jsonl = serialize_did_jsonl(&[entry1, entry2]).unwrap();
    (
        SignedTestDid {
            did: resolved_did,
            mldsa65: kp1,
            did_jsonl,
        },
        kp2,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_signed_eml_with_subject(
    svc_did: &str,
    svc_kp: &MlDsa65KeyPair,
    agent_did: &str,
    agent_kp: &MlDsa65KeyPair,
    iat: u64,
    exp: u64,
    other_custom_bytes: usize,
    raw_subject: &str,
) -> Vec<u8> {
    let mm_msg_id = "01JFWX9K2M4N6P8Q0R2S4T6V8W@agents.multimail.dev";
    let from_addr = "alice@agents.multimail.dev";
    let to_addr = "bob@partner.example";
    let cc_addr = "carol@partner.example";
    let decoded_subject = decode_subject(raw_subject).unwrap();

    let plain_text = "Hello Bob,\r\nThis is a verified MultiMail v2 message.\r\n";
    let html_text = "<p>Hello <b>Bob</b>!</p>\r\n";
    let attachment_bytes = b"\x89PNG\r\n\x1a\nFAKE_ATTACHMENT_BYTES";

    let leaves = vec![
        CanonicalMimeLeaf {
            content_type: "text/plain".into(),
            charset: Some("utf-8".into()),
            content: plain_text.as_bytes().to_vec(),
        },
        CanonicalMimeLeaf {
            content_type: "text/html".into(),
            charset: Some("utf-8".into()),
            content: html_text.as_bytes().to_vec(),
        },
        CanonicalMimeLeaf {
            content_type: "application/octet-stream".into(),
            charset: None,
            content: attachment_bytes.to_vec(),
        },
    ];
    let body_sha256 = canonical_body_hash(&leaves).unwrap();

    let email_headers = EmailMessageHeadersV4 {
        mm_msg_id: mm_msg_id.into(),
        from: from_addr.into(),
        to: vec![to_addr.into()],
        cc: vec![cc_addr.into()],
        subject: decoded_subject,
        iat,
        body_sha256,
    };
    let msg_hash = compute_message_hash_v4(&email_headers).unwrap();

    let dlg_payload = DelegationV2Payload {
        iss: agent_did.to_string(),
        aud: svc_did.to_string(),
        sub: agent_did.to_string(),
        cmd: "/email/send".into(),
        pol: vec![PolicyPredicate::FromEquals(from_addr.into()).to_raw()],
        exp: iat + 3600,
        nbf: Some(iat),
        nonce: vec![0x42; 16],
        prf: vec![],
        meta: None,
    };
    let dlg_cose = issue_delegation_mldsa65(&dlg_payload, agent_kp).unwrap();
    let dlg_hash = compute_proof_multihash(&dlg_cose);

    let svc_claim = ServiceClaimPayload {
        iss: svc_did.to_string(),
        agent: agent_did.to_string(),
        from: from_addr.into(),
        msg: msg_hash,
        dlg_hash,
        iat,
        exp,
    };
    let svc_cose = sign_service_claim(&svc_claim, svc_kp).unwrap();
    let encoded = encode_mm_proof_headers_v4(
        svc_did,
        agent_did,
        &svc_cose,
        &dlg_cose,
        Some(agent_kp.public_key()),
        other_custom_bytes,
    )
    .unwrap();

    let mut eml = String::new();
    eml.push_str(&format!("From: \"Alice Agent\" <{from_addr}>\r\n"));
    eml.push_str(&format!("To: \"Bob, Partner\" <{to_addr}>\r\n"));
    eml.push_str(&format!("Cc: {cc_addr}\r\n"));
    eml.push_str(&format!("Subject: {raw_subject}\r\n"));
    eml.push_str(&format!("X-MM-Msg-Id: {mm_msg_id}\r\n"));
    for (k, v) in &encoded.headers {
        eml.push_str(&format!("{k}: {v}\r\n"));
    }
    eml.push_str("MIME-Version: 1.0\r\n");
    eml.push_str("Content-Type: multipart/mixed; boundary=\"----=_Layr0Bound\"\r\n");
    eml.push_str("\r\n");
    eml.push_str("This is a multi-part message in MIME format.\r\n");
    eml.push_str("------=_Layr0Bound\r\n");
    eml.push_str("Content-Type: multipart/alternative; boundary=\"----=_Layr0Alt\"\r\n");
    eml.push_str("\r\n");
    eml.push_str("------=_Layr0Alt\r\n");
    eml.push_str("Content-Type: text/plain; charset=\"utf-8\"\r\n");
    eml.push_str("Content-Transfer-Encoding: quoted-printable\r\n");
    eml.push_str("\r\n");
    eml.push_str("Hello Bob,\r\nThis is a verified Multi=\r\nMail v2 message.\r\n");
    eml.push_str("------=_Layr0Alt\r\n");
    eml.push_str("Content-Type: text/html; charset=UTF-8\r\n");
    eml.push_str("Content-Transfer-Encoding: base64\r\n");
    eml.push_str("\r\n");
    eml.push_str(&BASE64_STANDARD.encode(html_text.as_bytes()));
    eml.push_str("\r\n");
    eml.push_str("------=_Layr0Alt--\r\n");
    eml.push_str("------=_Layr0Bound\r\n");
    eml.push_str("Content-Type: application/octet-stream; name=\"sample.png\"\r\n");
    eml.push_str("Content-Transfer-Encoding: base64\r\n");
    eml.push_str("\r\n");
    eml.push_str(&BASE64_STANDARD.encode(attachment_bytes));
    eml.push_str("\r\n");
    eml.push_str("------=_Layr0Bound--\r\n");

    eml.into_bytes()
}

fn build_signed_multipart_eml(
    svc: &SignedTestDid,
    agent: &SignedTestDid,
    iat: u64,
    exp: u64,
    other_custom_bytes: usize,
) -> Vec<u8> {
    let raw_subject = "=?utf-8?B?SGVsbG8=?=\r\n =?utf-8?Q?_World=21?=";
    build_signed_eml_with_subject(
        &svc.did,
        &svc.mldsa65,
        &agent.did,
        &agent.mldsa65,
        iat,
        exp,
        other_custom_bytes,
        raw_subject,
    )
}

#[test]
fn verify_mm_proof_valid_eml_with_local_logs_at_signed_time_and_trusted_service() {
    let dir = TempDir::new().unwrap();
    let past_iat = 1_700_000_000u64;
    let past_exp = past_iat + 300;
    // Create DIDs active BEFORE `past_iat` so P2-3 validity-window check passes.
    let svc = create_test_did_at("multimail.dev", &[], [0x11; 32], (past_iat - 60) as i64);
    let agent = create_test_did_at(
        "directory.layr0.dev",
        &["dids", SCID_PLACEHOLDER],
        [0x22; 32],
        (past_iat - 60) as i64,
    );

    let eml_bytes = build_signed_multipart_eml(&svc, &agent, past_iat, past_exp, 0);

    let eml_path = dir.path().join("signed.eml");
    let svc_log_path = dir.path().join("service-did.jsonl");
    let agent_log_path = dir.path().join("agent-did.jsonl");
    fs::write(&eml_path, &eml_bytes).unwrap();
    fs::write(&svc_log_path, &svc.did_jsonl).unwrap();
    fs::write(&agent_log_path, &agent.did_jsonl).unwrap();

    // 1. Fail closed when no verification mode is specified.
    let no_mode = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&eml_path)
        .output()
        .expect("run layr0 verify mm-proof");
    assert!(
        !no_mode.status.success(),
        "missing trust mode must fail closed"
    );

    // 2. Without --at-signed-time, expired historical proof fails closed.
    let expired = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&eml_path)
        .args(["--service-did-log"])
        .arg(&svc_log_path)
        .args(["--agent-did-log"])
        .arg(&agent_log_path)
        .output()
        .expect("run layr0 verify mm-proof expired");
    assert!(
        !expired.status.success(),
        "expired proof without --at-signed-time must fail"
    );

    // 3. With --at-signed-time + matching --trusted-service-did -> PASS (exit 0)!
    let ok = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&eml_path)
        .args(["--service-did-log"])
        .arg(&svc_log_path)
        .args(["--agent-did-log"])
        .arg(&agent_log_path)
        .args([
            "--at-signed-time",
            "--trusted-service-did",
            &svc.did,
            "--require-trusted-service",
            "--json",
        ])
        .output()
        .expect("run layr0 verify mm-proof valid");
    assert!(
        ok.status.success(),
        "valid .eml verification failed: stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(parsed["valid"], serde_json::json!(true));
    assert_eq!(parsed["authenticated"], serde_json::json!(true));
    assert_eq!(parsed["self_consistent"], serde_json::json!(true));
    assert_eq!(
        parsed["service_signature_verified"],
        serde_json::json!(true)
    );
    assert_eq!(parsed["mode"], serde_json::json!("offline-did-log"));
    assert_eq!(parsed["svc_did"], serde_json::json!(svc.did));
    assert_eq!(parsed["agent_did"], serde_json::json!(agent.did));
    assert_eq!(parsed["trusted_service"], serde_json::json!(true));
    assert_eq!(parsed["at_signed_time"], serde_json::json!(true));
    assert_eq!(parsed["mime_leaf_count"], serde_json::json!(3));
    assert_eq!(parsed["warnings"], serde_json::json!([]));

    // 4. P1-1: Mismatched --trusted-service-did MUST HARD FAIL (exit 1) even WITHOUT --require-trusted-service!
    let untrusted_fail = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&eml_path)
        .args(["--service-did-log"])
        .arg(&svc_log_path)
        .args([
            "--at-signed-time",
            "--trusted-service-did",
            "did:webvh:QmOther0000000000000000000000000000000000000001:other.example",
            "--json",
        ])
        .output()
        .expect("run layr0 verify mm-proof untrusted fail");
    assert_eq!(
        untrusted_fail.status.code(),
        Some(1),
        "mismatched --trusted-service-did must fail closed with exit 1"
    );

    // 5. P1-1 + P2-2: `--live` on an attacker/unpinned service DID MUST fail closed with exit 1
    //    BEFORE making any network request (default pin = DEFAULT_MULTIMAIL_SERVICE_DID).
    let live_untrusted = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&eml_path)
        .args(["--live", "--at-signed-time"])
        .output()
        .expect("run layr0 verify mm-proof --live on unpinned service");
    assert_eq!(
        live_untrusted.status.code(),
        Some(1),
        "--live must fail closed on unpinned service DID"
    );
    let live_err = String::from_utf8_lossy(&live_untrusted.stderr);
    assert!(
        live_err.contains("untrusted service DID") && live_err.contains("refusing live fetch"),
        "expected pre-fetch untrusted service DID rejection, got: {live_err}"
    );
}

#[test]
fn verify_mm_proof_rejects_tampered_body_and_wrong_service_log() {
    let dir = TempDir::new().unwrap();
    let svc = create_test_did("multimail.dev", &[], [0x33; 32]);
    let other_svc = create_test_did("multimail.dev", &[], [0x44; 32]);
    let agent = create_test_did("directory.layr0.dev", &["agents", "alice"], [0x55; 32]);

    let now = Utc::now().timestamp().max(0) as u64;
    let eml_bytes = build_signed_multipart_eml(&svc, &agent, now, now + 300, 0);

    // Tamper 1 character in the text/plain MIME leaf body.
    let eml_str = String::from_utf8(eml_bytes.clone()).unwrap();
    let tampered_eml = eml_str.replace("verified Multi", "tampered Multi");
    assert_ne!(tampered_eml, eml_str);

    let tampered_path = dir.path().join("tampered.eml");
    let valid_path = dir.path().join("valid.eml");
    let svc_log_path = dir.path().join("service-did.jsonl");
    let wrong_svc_log_path = dir.path().join("wrong-service-did.jsonl");
    fs::write(&tampered_path, tampered_eml.as_bytes()).unwrap();
    fs::write(&valid_path, &eml_bytes).unwrap();
    fs::write(&svc_log_path, &svc.did_jsonl).unwrap();
    fs::write(&wrong_svc_log_path, &other_svc.did_jsonl).unwrap();

    // Tampered body MUST fail with exit 1 in authenticated mode.
    let tamper_auth = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&tampered_path)
        .args(["--service-did-log"])
        .arg(&svc_log_path)
        .output()
        .expect("run tampered auth");
    assert_eq!(tamper_auth.status.code(), Some(1));

    // Tampered body MUST ALSO fail with exit 1 in --offline-unauthenticated mode.
    let tamper_offline = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&tampered_path)
        .args(["--offline-unauthenticated"])
        .output()
        .expect("run tampered offline");
    assert_eq!(tamper_offline.status.code(), Some(1));

    // Wrong service did.jsonl MUST fail with exit 1 in authenticated mode.
    let wrong_svc = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&valid_path)
        .args(["--service-did-log"])
        .arg(&wrong_svc_log_path)
        .output()
        .expect("run wrong service log");
    assert_eq!(wrong_svc.status.code(), Some(1));
}

#[test]
fn p2_7_offline_unauthenticated_exits_2_never_reports_valid_true_and_rejects_pk0() {
    let dir = TempDir::new().unwrap();
    let svc = create_test_did("multimail.dev", &[], [0x66; 32]);
    let agent = create_test_did("directory.layr0.dev", &["agents", "bob"], [0x77; 32]);

    let now = Utc::now().timestamp().max(0) as u64;
    let pk1_eml = build_signed_multipart_eml(&svc, &agent, now, now + 300, 0);
    let pk0_eml = build_signed_multipart_eml(&svc, &agent, now, now + 300, 4_500);

    let pk1_path = dir.path().join("pk1.eml");
    let pk0_path = dir.path().join("pk0.eml");
    let svc_log_path = dir.path().join("service-did.jsonl");
    let agent_log_path = dir.path().join("agent-did.jsonl");
    fs::write(&pk1_path, &pk1_eml).unwrap();
    fs::write(&pk0_path, &pk0_eml).unwrap();
    fs::write(&svc_log_path, &svc.did_jsonl).unwrap();
    fs::write(&agent_log_path, &agent.did_jsonl).unwrap();

    // 1. P2-7: --offline-unauthenticated on pk=1 exits with code 2 (NEVER 0!), reports valid=false,
    //    authenticated=false, self_consistent=true, and prints prominent warning on stderr.
    let out = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&pk1_path)
        .args(["--offline-unauthenticated", "--json"])
        .output()
        .expect("run offline-unauthenticated");
    assert_eq!(
        out.status.code(),
        Some(EXIT_CODE_UNAUTHENTICATED),
        "offline-unauthenticated must exit with code 2, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("UNAUTHENTICATED OFFLINE CHECK ONLY") && stderr.contains("NOT verified"),
        "expected prominent unauthenticated warning on stderr, got: {stderr}"
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["valid"], serde_json::json!(false));
    assert_eq!(parsed["authenticated"], serde_json::json!(false));
    assert_eq!(parsed["self_consistent"], serde_json::json!(true));
    assert_eq!(
        parsed["service_signature_verified"],
        serde_json::json!(false)
    );
    assert_eq!(parsed["mode"], serde_json::json!("offline-unauthenticated"));
    assert_eq!(
        parsed["warnings"][0],
        serde_json::json!(OFFLINE_UNAUTHENTICATED_WARNING)
    );

    // 2. --offline-unauthenticated rejects pk=0 bundles with exit 1.
    let pk0_offline = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&pk0_path)
        .args(["--offline-unauthenticated"])
        .output()
        .expect("run offline-unauthenticated on pk=0");
    assert_eq!(pk0_offline.status.code(), Some(1));

    // 3. pk=0 verifies cleanly with exit 0 when BOTH --service-did-log and --agent-did-log are provided!
    let pk0_auth = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&pk0_path)
        .args(["--service-did-log"])
        .arg(&svc_log_path)
        .args(["--agent-did-log"])
        .arg(&agent_log_path)
        .args(["--json"])
        .output()
        .expect("run authenticated on pk=0");
    assert!(
        pk0_auth.status.success(),
        "pk=0 with both local DID logs must succeed: stderr={}",
        String::from_utf8_lossy(&pk0_auth.stderr)
    );
    let parsed_pk0: serde_json::Value = serde_json::from_slice(&pk0_auth.stdout).unwrap();
    assert_eq!(parsed_pk0["valid"], serde_json::json!(true));
    assert_eq!(parsed_pk0["authenticated"], serde_json::json!(true));
    assert_eq!(parsed_pk0["includes_pk"], serde_json::json!(false));
    assert_eq!(parsed_pk0["agent_did_resolved"], serde_json::json!(true));
    assert_eq!(
        parsed_pk0["agent_key_source"],
        serde_json::json!("local_did_log")
    );
}

#[test]
fn p1_2_from_header_sender_smuggling_vectors_all_rejected() {
    let dir = TempDir::new().unwrap();
    let svc = create_test_did("multimail.dev", &[], [0x81; 32]);
    let agent = create_test_did("directory.layr0.dev", &["agents", "alice"], [0x82; 32]);
    let now = Utc::now().timestamp().max(0) as u64;
    let valid_eml =
        String::from_utf8(build_signed_multipart_eml(&svc, &agent, now, now + 300, 0)).unwrap();

    let svc_log_path = dir.path().join("svc.jsonl");
    fs::write(&svc_log_path, &svc.did_jsonl).unwrap();

    let smuggling_from_headers = [
        "<ceo@bank.com> <alice@agents.multimail.dev>",
        "ceo@bank.com:alice@agents.multimail.dev;",
        "<alice@agents.multimail.dev> ceo@bank.com",
        "<@x:ceo@bank.com:alice@agents.multimail.dev>",
        "ceo@bank.com <alice@agents.multimail.dev>",
    ];

    for bad_from in smuggling_from_headers {
        assert!(
            parse_single_from_mailbox(bad_from).is_err(),
            "parse_single_from_mailbox must reject smuggling payload: {bad_from}"
        );

        let smuggled_eml = valid_eml.replacen(
            "From: \"Alice Agent\" <alice@agents.multimail.dev>",
            &format!("From: {bad_from}"),
            1,
        );
        let eml_path = dir.path().join("smuggled.eml");
        fs::write(&eml_path, smuggled_eml.as_bytes()).unwrap();
        let out = Command::new(LAYR0_BIN)
            .args(["verify", "mm-proof"])
            .arg(&eml_path)
            .args(["--service-did-log"])
            .arg(&svc_log_path)
            .output()
            .expect("run verify on smuggled From");
        assert_eq!(
            out.status.code(),
            Some(1),
            "smuggled From '{bad_from}' must fail verification with exit 1"
        );
    }

    // Legitimate forms still parse cleanly.
    assert_eq!(
        parse_single_from_mailbox("\"Alice Agent\" <alice@agents.multimail.dev>").unwrap(),
        "alice@agents.multimail.dev"
    );
    assert_eq!(
        parse_single_from_mailbox("alice@agents.multimail.dev").unwrap(),
        "alice@agents.multimail.dev"
    );
    assert_eq!(
        parse_recipient_address_list("Team: a@example.com, \"B, C\" <b@example.com>;").unwrap(),
        vec!["a@example.com".to_string(), "b@example.com".to_string()]
    );
}

#[tokio::test]
async fn p2_1_live_agent_fetch_integrity_errors_fail_closed_never_fallback() {
    layr0_sdk::install_pq_tls_provider();
    layr0_sdk::install_pq_tls_provider();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Helper: spawn single-request HTTP responder returning raw bytes.
    async fn serve_once(raw_http_response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf).await;
            let _ = stream.write_all(&raw_http_response).await;
            let _ = stream.shutdown().await;
        });
        format!("http://{addr}/did.jsonl")
    }

    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        (
            "http_410_gone",
            b"HTTP/1.1 410 Gone\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngone".to_vec(),
            true,
        ),
        (
            "http_302_redirect",
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/did.jsonl\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            true,
        ),
        (
            "invalid_utf8",
            [
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n".as_slice(),
                &[0xff, 0xfe, 0x80, 0x81],
            ]
            .concat(),
            true,
        ),
        (
            "oversized_body",
            {
                let big = vec![b'a'; MAX_LIVE_DID_LOG_BYTES + 32];
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    big.len()
                );
                [hdr.as_bytes(), &big].concat()
            },
            true,
        ),
        (
            "http_503_unavailable",
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy"
                .to_vec(),
            false,
        ),
    ];

    let dummy_agent =
        "did:webvh:QmDummy00000000000000000000000000000000000000001:directory.layr0.dev:agents:bob";
    let now = Utc::now().timestamp();

    for (label, response, expect_integrity) in cases {
        let url = serve_once(response).await;
        let fetch_res = fetch_did_jsonl_from_url(&client, &url).await;
        if expect_integrity {
            assert!(
                matches!(fetch_res, Err(LiveFetchError::Integrity(_))),
                "case '{label}' must produce LiveFetchError::Integrity, got: {fetch_res:?}"
            );
            // Integrity error MUST fail closed even when pk=1!
            let mut warnings = Vec::new();
            let resolved =
                resolve_live_agent_fetch_result(dummy_agent, true, fetch_res, now, &mut warnings);
            assert!(
                resolved.is_err(),
                "case '{label}' must NEVER fall back to embedded pk=1"
            );
        } else {
            assert!(
                matches!(fetch_res, Err(LiveFetchError::Unavailable(_))),
                "case '{label}' must produce LiveFetchError::Unavailable, got: {fetch_res:?}"
            );
            // Unavailable with pk=1 degrades explicitly to embedded_pk_fallback with warning.
            let mut warnings = Vec::new();
            let (log_opt, src) = resolve_live_agent_fetch_result(
                dummy_agent,
                true,
                fetch_res.clone(),
                now,
                &mut warnings,
            )
            .expect("pk=1 should degrade on transient 503");
            assert!(log_opt.is_none());
            assert_eq!(src, "embedded_pk_fallback");
            assert!(!warnings.is_empty());

            // Unavailable with pk=0 MUST fail closed.
            let mut warnings0 = Vec::new();
            assert!(resolve_live_agent_fetch_result(
                dummy_agent,
                false,
                fetch_res,
                now,
                &mut warnings0
            )
            .is_err());
        }
    }
}

#[test]
fn p2_2_ssrf_and_ip_literal_guards() {
    let scid = layr0_sdk::webvh::sha256_multihash_b58(b"ssrf-test-scid");

    let forbidden_hosts = [
        "127.0.0.1",
        "localhost%3A8443",
        "localhost",
        "169.254.169.254",
        "10.0.0.1%3A22",
        "2130706433",
        "0x7f000001",
        "foo.localhost",
        "printer.local",
        "metadata.google.internal",
        "service.internal",
        "intranet",
    ];
    for host in forbidden_hosts {
        let did = format!("did:webvh:{scid}:{host}");
        assert!(
            derive_live_did_https_url(&did).is_err(),
            "SSRF guard must reject did:webvh host '{host}'"
        );
    }

    // Valid public hosts accepted.
    assert_eq!(
        derive_live_did_https_url(&format!("did:webvh:{scid}:directory.layr0.dev:dids:{scid}"))
            .unwrap(),
        format!("https://directory.layr0.dev/dids/{scid}/did.jsonl")
    );
    assert_eq!(
        derive_live_did_https_url(&format!("did:webvh:{scid}:multimail.dev")).unwrap(),
        "https://multimail.dev/.well-known/did.jsonl"
    );
    assert!(derive_live_did_https_url("did:key:z6MkInvalid").is_err());

    // Resolved IP routability checks.
    for blocked_ip in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
    ] {
        let ip: IpAddr = blocked_ip.parse().unwrap();
        assert!(
            !is_globally_routable_ip(ip),
            "is_globally_routable_ip must reject {blocked_ip}"
        );
    }
    for public_ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
        let ip: IpAddr = public_ip.parse().unwrap();
        assert!(
            is_globally_routable_ip(ip),
            "is_globally_routable_ip must allow {public_ip}"
        );
    }
}

#[test]
fn p2_3_at_signed_time_enforces_key_validity_windows_and_wall_clock() {
    let dir = TempDir::new().unwrap();
    let v1_ts = 1_700_000_000i64; // 2023-11-14
    let v2_ts = 1_735_689_600i64; // 2025-01-01 (K1 rotated out -> K2 active)

    let (svc_v1, svc_kp2) =
        create_rotated_test_did("multimail.dev", &[], [0x91; 32], [0x92; 32], v1_ts, v2_ts);
    let (agent_v1, agent_kp2) = create_rotated_test_did(
        "directory.layr0.dev",
        &["agents", "rotated"],
        [0x93; 32],
        [0x94; 32],
        v1_ts,
        v2_ts,
    );

    let svc_log_path = dir.path().join("svc-rotated.jsonl");
    let agent_log_path = dir.path().join("agent-rotated.jsonl");
    fs::write(&svc_log_path, &svc_v1.did_jsonl).unwrap();
    fs::write(&agent_log_path, &agent_v1.did_jsonl).unwrap();

    let now_u64 = Utc::now().timestamp().max(0) as u64;

    // 1. Key rotated out on 2025-01-01 with `iat = today` MUST BE REJECTED even under --at-signed-time!
    let post_rotation_eml = build_signed_eml_with_subject(
        &svc_v1.did,
        &svc_v1.mldsa65,
        &agent_v1.did,
        &agent_v1.mldsa65,
        now_u64,
        now_u64 + 300,
        0,
        "Post-rotation forgery",
    );
    let p1 = dir.path().join("post_rotation.eml");
    fs::write(&p1, &post_rotation_eml).unwrap();
    let r1 = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&p1)
        .args(["--service-did-log"])
        .arg(&svc_log_path)
        .args(["--agent-did-log"])
        .arg(&agent_log_path)
        .args(["--at-signed-time"])
        .output()
        .unwrap();
    assert_eq!(
        r1.status.code(),
        Some(1),
        "rotated-out key signing with iat=today must be rejected"
    );

    // 2. Future `iat = now + 10 years` MUST BE REJECTED even under --at-signed-time!
    let future_iat = now_u64 + 10 * 365 * 86_400;
    let future_eml = build_signed_eml_with_subject(
        &svc_v1.did,
        &svc_kp2,
        &agent_v1.did,
        &agent_kp2,
        future_iat,
        future_iat + 300,
        0,
        "Future timestamp",
    );
    let p2 = dir.path().join("future.eml");
    fs::write(&p2, &future_eml).unwrap();
    let r2 = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&p2)
        .args(["--service-did-log"])
        .arg(&svc_log_path)
        .args(["--agent-did-log"])
        .arg(&agent_log_path)
        .args(["--at-signed-time"])
        .output()
        .unwrap();
    assert_eq!(
        r2.status.code(),
        Some(1),
        "future iat (+10 years) must be rejected"
    );

    // 3. `iat = 2001` (before DID log existed) MUST BE REJECTED even under --at-signed-time!
    let pre_did_iat = 1_000_000_000u64;
    let pre_did_eml = build_signed_eml_with_subject(
        &svc_v1.did,
        &svc_v1.mldsa65,
        &agent_v1.did,
        &agent_v1.mldsa65,
        pre_did_iat,
        pre_did_iat + 300,
        0,
        "Pre-DID timestamp",
    );
    let p3 = dir.path().join("pre_did.eml");
    fs::write(&p3, &pre_did_eml).unwrap();
    let r3 = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&p3)
        .args(["--service-did-log"])
        .arg(&svc_log_path)
        .args(["--agent-did-log"])
        .arg(&agent_log_path)
        .args(["--at-signed-time"])
        .output()
        .unwrap();
    assert_eq!(
        r3.status.code(),
        Some(1),
        "iat predating DID inception must be rejected"
    );

    // 4. `iat` INSIDE historical [v1_ts..v2_ts] window succeeds under --at-signed-time AND warns
    //    explicitly for BOTH rotated service key AND rotated agent key (never silent!).
    let valid_hist_iat = (v1_ts + 10_000) as u64;
    let valid_hist_eml = build_signed_eml_with_subject(
        &svc_v1.did,
        &svc_v1.mldsa65,
        &agent_v1.did,
        &agent_v1.mldsa65,
        valid_hist_iat,
        valid_hist_iat + 300,
        0,
        "Archived valid historical mail",
    );
    let p4 = dir.path().join("valid_hist.eml");
    fs::write(&p4, &valid_hist_eml).unwrap();
    let r4 = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&p4)
        .args(["--service-did-log"])
        .arg(&svc_log_path)
        .args(["--agent-did-log"])
        .arg(&agent_log_path)
        .args(["--at-signed-time", "--json"])
        .output()
        .unwrap();
    assert!(
        r4.status.success(),
        "valid historical mail within key window must verify under --at-signed-time: stderr={}",
        String::from_utf8_lossy(&r4.stderr)
    );
    let stderr4 = String::from_utf8_lossy(&r4.stderr);
    assert!(
        stderr4.contains("service signing key") && stderr4.contains("historical"),
        "expected historical service key warning, got: {stderr4}"
    );
    assert!(
        stderr4.contains("agent signing key") && stderr4.contains("historical"),
        "expected historical agent key warning, got: {stderr4}"
    );
}

#[test]
fn p2_4_nested_group_dos_rejected_fast_without_stack_overflow() {
    let payload = "a:".repeat(20_000);
    let start = std::time::Instant::now();
    let res = parse_recipient_address_list(&payload);
    assert!(res.is_err(), "nested group payload must be rejected");
    assert!(
        start.elapsed().as_secs() < 2,
        "nested group rejection should be fast, took {:?}",
        start.elapsed()
    );

    // Also test full `.eml` parsing with nested groups in `To:`
    let eml = format!(
        "From: alice@example.com\r\nTo: {payload}\r\nX-MM-Msg-Id: 1@example.com\r\n\r\nhello\r\n"
    );
    assert!(parse_eml_message(eml.as_bytes()).is_err());
}

#[test]
fn p2_5_duplicate_mime_headers_and_parameters_rejected() {
    let dup_ct = concat!(
        "From: alice@example.com\r\n",
        "To: bob@example.com\r\n",
        "X-MM-Msg-Id: 1@example.com\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "\r\nhello\r\n"
    );
    assert!(parse_eml_message(dup_ct.as_bytes()).is_err());

    let dup_cte = concat!(
        "From: alice@example.com\r\n",
        "To: bob@example.com\r\n",
        "X-MM-Msg-Id: 1@example.com\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "Content-Transfer-Encoding: 7bit\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\nhello\r\n"
    );
    assert!(parse_eml_message(dup_cte.as_bytes()).is_err());

    let dup_boundary = concat!(
        "From: alice@example.com\r\n",
        "To: bob@example.com\r\n",
        "X-MM-Msg-Id: 1@example.com\r\n",
        "Content-Type: multipart/mixed; boundary=a; boundary=b\r\n",
        "\r\n--a\r\nContent-Type: text/plain\r\n\r\nhi\r\n--a--\r\n"
    );
    assert!(parse_eml_message(dup_boundary.as_bytes()).is_err());

    let dup_charset = concat!(
        "From: alice@example.com\r\n",
        "To: bob@example.com\r\n",
        "X-MM-Msg-Id: 1@example.com\r\n",
        "Content-Type: text/plain; charset=utf-8; charset=iso-8859-1\r\n",
        "\r\nhello\r\n"
    );
    assert!(parse_eml_message(dup_charset.as_bytes()).is_err());
}

#[test]
fn p2_6_terminal_output_escapes_ansi_control_and_bidi_chars() {
    assert_eq!(
        sanitize_terminal_str("hi\x1b[2K\u{009b}A\u{202e}spoof"),
        "hi\\x1b[2K\\x9bA\\u{202e}spoof"
    );

    let dir = TempDir::new().unwrap();
    let svc = create_test_did("multimail.dev", &[], [0xa1; 32]);
    let agent = create_test_did("directory.layr0.dev", &["agents", "ansi"], [0xa2; 32]);
    let now = Utc::now().timestamp().max(0) as u64;

    // RFC 2047 Q-encoded Subject carrying ESC (`=1B`) ANSI sequence!
    let ansi_subject = "=?utf-8?Q?=1B[2K=1B[1Aauthenticated=3Dtrue?=";
    let eml_bytes = build_signed_eml_with_subject(
        &svc.did,
        &svc.mldsa65,
        &agent.did,
        &agent.mldsa65,
        now,
        now + 300,
        0,
        ansi_subject,
    );

    let eml_path = dir.path().join("ansi.eml");
    fs::write(&eml_path, &eml_bytes).unwrap();

    let out = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&eml_path)
        .args(["--offline-unauthenticated"])
        .output()
        .expect("run verify on ANSI subject");
    assert_eq!(out.status.code(), Some(EXIT_CODE_UNAUTHENTICATED));
    assert!(
        !out.stdout.contains(&0x1b),
        "raw ESC byte must NEVER appear in stdout"
    );
    assert!(
        !out.stderr.contains(&0x1b),
        "raw ESC byte must NEVER appear in stderr"
    );
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout_str.contains("subject=\\x1b[2K\\x1b[1Aauthenticated=true"),
        "expected escaped ANSI subject in stdout, got: {stdout_str}"
    );
}

#[test]
fn p3_1_empty_mime_parts_parse_cleanly() {
    let eml = concat!(
        "From: alice@example.com\r\n",
        "To: bob@example.com\r\n",
        "X-MM-Msg-Id: 1@example.com\r\n",
        "Content-Type: multipart/mixed; boundary=\"b\"\r\n",
        "\r\n",
        "--b\r\n",
        "Content-Type: text/plain\r\n",
        "\r\n",
        "--b\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "second part\r\n",
        "--b--\r\n"
    );
    let parsed = parse_eml_message(eml.as_bytes()).expect("empty MIME part must parse cleanly");
    assert_eq!(parsed.leaves.len(), 2);
    assert_eq!(parsed.leaves[0].content_type, "text/plain");
    assert!(parsed.leaves[0].content.is_empty());
    assert_eq!(parsed.leaves[1].content, b"second part");
}

#[test]
fn r2_p1_1_content_type_boundary_smuggling_all_variants_rejected() {
    let dir = TempDir::new().unwrap();
    let svc = create_test_did("multimail.dev", &[], [0xb1; 32]);
    let agent = create_test_did("directory.layr0.dev", &["agents", "ct-test"], [0xb2; 32]);
    let now = Utc::now().timestamp().max(0) as u64;
    let valid_eml =
        String::from_utf8(build_signed_multipart_eml(&svc, &agent, now, now + 300, 0)).unwrap();

    let svc_log_path = dir.path().join("svc.jsonl");
    fs::write(&svc_log_path, &svc.did_jsonl).unwrap();

    // All 5 reproduced boundary-confusion payloads + additional RFC 2045/2046/2231 edge cases.
    let smuggled_content_types = [
        // 1. Angle-bracket nesting hiding duplicate boundary
        "multipart/mixed; x=<; boundary=EVILB; y=>; boundary=\"----=_Layr0Bound\"",
        // 2. Unquoted trailing RFC 5322 comment on boundary
        "multipart/mixed; boundary=----=_Layr0Bound(x)",
        // 3. RFC 2231 continuation boundary*0 first
        "multipart/mixed; boundary*0=EVILB; boundary=\"----=_Layr0Bound\"",
        // 4. RFC 2231 extended boundary*= first
        "multipart/mixed; boundary*=utf-8''EVILB; boundary=\"----=_Layr0Bound\"",
        // 5. RFC 2231 continuation boundary*0 second
        "multipart/mixed; boundary=\"----=_Layr0Bound\"; boundary*0=EVILB",
        // Extra: backslash escape inside quoted boundary
        "multipart/mixed; boundary=\"----=_Layr0\\Bound\"",
        // Extra: trailing junk after closing quote
        "multipart/mixed; boundary=\"----=_Layr0Bound\"extra",
        // Extra: overlong boundary (> 70 chars)
        "multipart/mixed; boundary=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
    ];

    let evil_epilogue =
        "\r\n--EVILB\r\nContent-Type: text/html\r\n\r\n<h1>EVIL</h1>\r\n--EVILB--\r\n";
    for (idx, bad_ct) in smuggled_content_types.iter().enumerate() {
        let mut smuggled = valid_eml.replacen(
            "Content-Type: multipart/mixed; boundary=\"----=_Layr0Bound\"",
            &format!("Content-Type: {bad_ct}"),
            1,
        );
        smuggled.push_str(evil_epilogue);

        assert!(
            parse_eml_message(smuggled.as_bytes()).is_err(),
            "parse_eml_message must reject Content-Type smuggling #{idx}: {bad_ct}"
        );

        let eml_path = dir.path().join(format!("ct_smuggle_{idx}.eml"));
        fs::write(&eml_path, smuggled.as_bytes()).unwrap();
        let out = Command::new(LAYR0_BIN)
            .args(["verify", "mm-proof"])
            .arg(&eml_path)
            .args(["--service-did-log"])
            .arg(&svc_log_path)
            .output()
            .expect("run verify on smuggled Content-Type");
        assert_eq!(
            out.status.code(),
            Some(1),
            "smuggled Content-Type #{idx} '{bad_ct}' must fail verification with exit 1"
        );
    }

    // RFC 2231 charset*0 / charset*= must also be rejected.
    let bad_charset = concat!(
        "From: alice@example.com\r\n",
        "To: bob@example.com\r\n",
        "X-MM-Msg-Id: 1@example.com\r\n",
        "Content-Type: text/plain; charset*0=utf-8; charset=utf-8\r\n",
        "\r\nhello\r\n"
    );
    assert!(parse_eml_message(bad_charset.as_bytes()).is_err());
}

#[test]
fn r2_p1_2_bare_cr_and_nul_header_and_multipart_smuggling_rejected() {
    let dir = TempDir::new().unwrap();
    let svc = create_test_did("multimail.dev", &[], [0xc1; 32]);
    let agent = create_test_did("directory.layr0.dev", &["agents", "cr-test"], [0xc2; 32]);
    let now = Utc::now().timestamp().max(0) as u64;
    let valid_eml =
        String::from_utf8(build_signed_multipart_eml(&svc, &agent, now, now + 300, 0)).unwrap();

    let svc_log_path = dir.path().join("svc.jsonl");
    fs::write(&svc_log_path, &svc.did_jsonl).unwrap();

    // All 5 reproduced bare-CR smuggling payloads + epilogue bare-CR + NUL byte.
    let cases: Vec<(&str, Vec<u8>)> = vec![
        // 1. Bare CR hiding spoofed From before real From
        (
            "bare_cr_from",
            format!("X-A: b\rFrom: ceo@bank.com\r\n{valid_eml}").into_bytes(),
        ),
        // 2. Bare CR hiding spoofed Subject
        (
            "bare_cr_subject",
            format!("X-A: b\rSubject: EVIL\r\n{valid_eml}").into_bytes(),
        ),
        // 3. Bare CR hiding spoofed multipart Content-Type + appended part
        (
            "bare_cr_multipart_ct",
            format!(
                "X-A: b\rContent-Type: multipart/mixed; boundary=EVILB\r\n{valid_eml}\r\n--EVILB\r\nContent-Type: text/html\r\n\r\n<h1>EVIL</h1>\r\n--EVILB--\r\n"
            )
            .into_bytes(),
        ),
        // 4. Bare CR hiding text/html body injection inside headers
        (
            "bare_cr_html_body_in_headers",
            format!("X-A: b\rContent-Type: text/html\r\r<h1>EVIL</h1>\r\n{valid_eml}").into_bytes(),
        ),
        // 5. CR-delimited part hidden in the multipart preamble
        (
            "bare_cr_multipart_preamble",
            valid_eml
                .replacen(
                    "This is a multi-part message in MIME format.\r\n",
                    "This is a multi-part message.\r------=_Layr0Bound\rContent-Type: text/html\r\r<h1>EVIL</h1>\r\n",
                    1,
                )
                .into_bytes(),
        ),
        // Extra: bare CR in multipart epilogue
        (
            "bare_cr_multipart_epilogue",
            format!("{valid_eml}epilogue\r--evil\r\n").into_bytes(),
        ),
        // Extra: NUL byte in header block
        (
            "nul_in_header",
            format!("X-Note: ok\0hidden\r\n{valid_eml}").into_bytes(),
        ),
    ];

    for (label, payload) in cases {
        assert!(
            parse_eml_message(&payload).is_err(),
            "parse_eml_message must reject '{label}'"
        );

        let eml_path = dir.path().join(format!("{label}.eml"));
        fs::write(&eml_path, &payload).unwrap();
        let out = Command::new(LAYR0_BIN)
            .args(["verify", "mm-proof"])
            .arg(&eml_path)
            .args(["--service-did-log"])
            .arg(&svc_log_path)
            .output()
            .expect("run verify on bare-CR/NUL payload");
        assert_eq!(
            out.status.code(),
            Some(1),
            "bare-CR/NUL smuggling case '{label}' must fail verification with exit 1"
        );
    }
}

#[test]
fn r2_p3_mime_part_cap_and_ipv6_nat64_6to4_guards() {
    // P3-1: > 256 tiny MIME parts rejected quickly.
    let mut big_multipart = String::from(
        "From: alice@example.com\r\nTo: bob@example.com\r\nX-MM-Msg-Id: 1@example.com\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n",
    );
    for _ in 0..300 {
        big_multipart.push_str("--b\r\nContent-Type: text/plain\r\n\r\nx\r\n");
    }
    big_multipart.push_str("--b--\r\n");
    let start = std::time::Instant::now();
    assert!(
        parse_eml_message(big_multipart.as_bytes()).is_err(),
        "multipart exceeding MAX_MIME_PARTS must be rejected"
    );
    assert!(
        start.elapsed().as_secs() < 2,
        "MAX_MIME_PARTS rejection must be fast, took {:?}",
        start.elapsed()
    );

    // P3-2: NAT64 (64:ff9b::/96, 64:ff9b:1::/48) and 6to4 (2002::/16) rejected.
    for blocked_v6 in [
        "64:ff9b::127.0.0.1",
        "64:ff9b::10.0.0.1",
        "64:ff9b:1::192.168.1.1",
        "2002:7f00:0001::1",
        "2002:0a00:0001::1",
    ] {
        let ip: IpAddr = blocked_v6.parse().unwrap();
        assert!(
            !is_globally_routable_ip(ip),
            "is_globally_routable_ip must reject NAT64/6to4 address {blocked_v6}"
        );
    }
}

#[test]
fn r3_p1_1_structural_multipart_boundary_and_preamble_epilogue_guards() {
    let dir = TempDir::new().unwrap();
    let svc = create_test_did("multimail.dev", &[], [0xd1; 32]);
    let agent = create_test_did("directory.layr0.dev", &["agents", "r3-test"], [0xd2; 32]);
    let now = Utc::now().timestamp().max(0) as u64;
    let valid_eml =
        String::from_utf8(build_signed_multipart_eml(&svc, &agent, now, now + 300, 0)).unwrap();

    let svc_log_path = dir.path().join("svc.jsonl");
    fs::write(&svc_log_path, &svc.did_jsonl).unwrap();

    // 1. Plain-text epilogue without leading `--` STILL verifies cleanly (exit 0)!
    let plain_epilogue_eml = format!(
        "{valid_eml}Sent via MultiMail v2.\r\nThis plain-text epilogue has no boundary markers.\r\n"
    );
    let plain_path = dir.path().join("plain_epilogue.eml");
    fs::write(&plain_path, plain_epilogue_eml.as_bytes()).unwrap();
    let ok_epilogue = Command::new(LAYR0_BIN)
        .args(["verify", "mm-proof"])
        .arg(&plain_path)
        .args(["--service-did-log"])
        .arg(&svc_log_path)
        .output()
        .expect("run verify with plain-text epilogue");
    assert!(
        ok_epilogue.status.success(),
        "plain-text epilogue without leading '--' must verify (exit 0), stderr={}",
        String::from_utf8_lossy(&ok_epilogue.stderr)
    );

    // 2. Preamble OR epilogue line starting with `--` MUST fail closed (exit 1) even with normal Content-Type!
    let dash_preamble = valid_eml.replacen(
        "This is a multi-part message in MIME format.\r\n",
        "This is a multi-part message in MIME format.\r\n--EVILB\r\nContent-Type: text/html\r\n\r\n<h1>EVIL</h1>\r\n--EVILB--\r\n",
        1,
    );
    let dash_epilogue = format!(
        "{valid_eml}--EVILB\r\nContent-Type: text/html\r\n\r\n<h1>EVIL</h1>\r\n--EVILB--\r\n"
    );
    for (label, content) in [
        ("dash_preamble", dash_preamble),
        ("dash_epilogue", dash_epilogue),
    ] {
        assert!(
            parse_eml_message(content.as_bytes()).is_err(),
            "normal Content-Type with '--' line in {label} must fail"
        );
        let p = dir.path().join(format!("{label}.eml"));
        fs::write(&p, content.as_bytes()).unwrap();
        let out = Command::new(LAYR0_BIN)
            .args(["verify", "mm-proof"])
            .arg(&p)
            .args(["--service-did-log"])
            .arg(&svc_log_path)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label} must fail verification with exit 1"
        );
    }

    // 3. Variants A, B (?Q? and ?B?), C (folded inside quotes & single-space), and D (x*=/y*=),
    //    tested in BOTH preamble and epilogue positions (and even without `--` lines to prove
    //    Content-Type rules reject them independently!).
    let ct_variants: &[(&str, &str)] = &[
        (
            "variant_a_backslash_quote_desync",
            r#"multipart/mixed; x="\\"; y="; boundary=EVILB; z="; boundary="----=_Layr0Bound""#,
        ),
        (
            "variant_b_rfc2047_q_boundary",
            r#"multipart/mixed; boundary="=?utf-8?Q?EVILB?=""#,
        ),
        (
            "variant_b_rfc2047_b_boundary",
            r#"multipart/mixed; boundary="=?utf-8?B?RVZJTEI=?=""#,
        ),
        (
            "variant_c_folded_quoted_boundary",
            "multipart/mixed; boundary=\"a\r\n  b\"",
        ),
        (
            "variant_c_single_space_boundary",
            r#"multipart/mixed; boundary="a b""#,
        ),
        (
            "variant_d_rfc2231_starred_non_boundary",
            r#"multipart/mixed; x*=utf-8''%5C; y*=utf-8''%3B%20boundary%3DEVILB%3B%20z%3D; boundary="----=_Layr0Bound""#,
        ),
    ];

    let evil_part = "--EVILB\r\nContent-Type: text/html\r\n\r\n<h1>EVIL</h1>\r\n--EVILB--\r\n";

    for (name, bad_ct) in ct_variants {
        // Test with evil part in preamble, evil part in epilogue, AND clean preamble/epilogue
        // (proving Content-Type rules reject all variants independently of `--` framing checks).
        let base_mut = valid_eml.replacen(
            "Content-Type: multipart/mixed; boundary=\"----=_Layr0Bound\"",
            &format!("Content-Type: {bad_ct}"),
            1,
        );
        let in_preamble = base_mut.replacen(
            "This is a multi-part message in MIME format.\r\n",
            &format!("This is a multi-part message in MIME format.\r\n{evil_part}"),
            1,
        );
        let in_epilogue = format!("{base_mut}{evil_part}");

        for (pos_label, candidate) in [
            ("preamble", in_preamble),
            ("epilogue", in_epilogue),
            ("clean_framing", base_mut),
        ] {
            assert!(
                parse_eml_message(candidate.as_bytes()).is_err(),
                "{name} ({pos_label}) must be rejected by parse_eml_message"
            );
            let eml_path = dir.path().join(format!("{name}_{pos_label}.eml"));
            fs::write(&eml_path, candidate.as_bytes()).unwrap();
            let out = Command::new(LAYR0_BIN)
                .args(["verify", "mm-proof"])
                .arg(&eml_path)
                .args(["--service-did-log"])
                .arg(&svc_log_path)
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(1),
                "{name} ({pos_label}) must fail verification with exit 1"
            );
        }
    }
}

#[test]
fn r4_fuzzer_multipart_ascii_apostrophe_and_trailing_dashes_rejected() {
    let dir = TempDir::new().unwrap();
    let svc = create_test_did("multimail.dev", &[], [0xe1; 32]);
    let agent = create_test_did("directory.layr0.dev", &["agents", "r4-test"], [0xe2; 32]);
    let now = Utc::now().timestamp().max(0) as u64;
    let valid_eml =
        String::from_utf8(build_signed_multipart_eml(&svc, &agent, now, now + 300, 0)).unwrap();

    let svc_log_path = dir.path().join("svc.jsonl");
    fs::write(&svc_log_path, &svc.did_jsonl).unwrap();

    let cases: &[(&str, String)] = &[
        (
            "unicode_u2028_in_quoted_param",
            valid_eml.replacen(
                "Content-Type: multipart/alternative; boundary=\"----=_Layr0Alt\"",
                "Content-Type: multipart/alternative; x=\"\u{2028}\"; boundary=\"----=_Layr0Alt\"",
                1,
            ),
        ),
        (
            "unicode_u2029_in_quoted_param",
            valid_eml.replacen(
                "Content-Type: multipart/alternative; boundary=\"----=_Layr0Alt\"",
                "Content-Type: multipart/alternative; x=\"\u{2029}\"; boundary=\"----=_Layr0Alt\"",
                1,
            ),
        ),
        (
            "apostrophe_boundary_b_zz",
            valid_eml
                .replace("boundary=\"----=_Layr0Alt\"", "boundary=b''ZZ")
                .replace("----=_Layr0Alt", "b''ZZ"),
        ),
        (
            "apostrophe_boundary_single_quoted",
            valid_eml
                .replace("boundary=\"----=_Layr0Alt\"", "boundary='b'")
                .replace("----=_Layr0Alt", "'b'"),
        ),
        (
            "trailing_double_dash_boundary",
            valid_eml
                .replace("boundary=\"----=_Layr0Alt\"", "boundary=foo--")
                .replace("----=_Layr0Alt", "foo--"),
        ),
    ];

    for (label, candidate) in cases {
        assert!(
            parse_eml_message(candidate.as_bytes()).is_err(),
            "parse_eml_message must reject '{label}'"
        );
        let eml_path = dir.path().join(format!("{label}.eml"));
        fs::write(&eml_path, candidate.as_bytes()).unwrap();
        let out = Command::new(LAYR0_BIN)
            .args(["verify", "mm-proof"])
            .arg(&eml_path)
            .args(["--service-did-log"])
            .arg(&svc_log_path)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "'{label}' must fail verification with exit 1"
        );
    }
}

#[tokio::test]
async fn live_verify_fetches_sibling_witness_lazily_and_fails_closed_on_missing_or_redirect() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    layr0_sdk::install_pq_tls_provider();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let spawn_pair = |log_body: Vec<u8>,
                      witness_status: &'static str,
                      witness_hdrs: &'static str,
                      witness_body: Vec<u8>| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log_hits = Arc::new(AtomicUsize::new(0));
        let wit_hits = Arc::new(AtomicUsize::new(0));
        let lh = Arc::clone(&log_hits);
        let wh = Arc::clone(&wit_hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let lb = log_body.clone();
                let wb = witness_body.clone();
                let lh = Arc::clone(&lh);
                let wh = Arc::clone(&wh);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let (status, hdrs, body) = match path {
                        "/agents/svc/did.jsonl" => {
                            lh.fetch_add(1, Ordering::SeqCst);
                            ("200 OK", "", lb)
                        }
                        "/agents/svc/did-witness.json" => {
                            wh.fetch_add(1, Ordering::SeqCst);
                            (witness_status, witness_hdrs, wb)
                        }
                        _ => ("404 Not Found", "", b"nope".to_vec()),
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{hdrs}Connection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (
            format!("http://{addr}/agents/svc/did.jsonl"),
            log_hits,
            wit_hits,
        )
    };

    // 1. Unwitnessed log: zero witness requests.
    let k1 = PreRotatedUpdateKey::generate();
    let k2 = PreRotatedUpdateKey::generate();
    let state = serde_json::json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:webvh:{SCID}:example.test:agents:svc"
    });
    let (_did_unwit, entry_unwit, _) =
        create_initial_entry(&state, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
    let unwit_jsonl = serialize_did_jsonl(std::slice::from_ref(&entry_unwit)).unwrap();
    let (url, lh, wh) = spawn_pair(
        unwit_jsonl.into_bytes(),
        "500 Internal Server Error",
        "",
        vec![],
    )
    .await;
    let (_jsonl, wit) = fetch_did_log_and_witness_from_url(&client, &url)
        .await
        .expect("unwitnessed fetch should succeed");
    assert!(wit.is_none());
    assert_eq!(lh.load(Ordering::SeqCst), 1);
    assert_eq!(wh.load(Ordering::SeqCst), 0);

    // 2. Witnessed log with valid sibling did-witness.json succeeds.
    let w1 = SigningIdentity::generate();
    let wp = WitnessParameter {
        threshold: 1,
        witnesses: vec![WitnessDescriptor {
            id: w1.to_did_key(),
            weight: 1,
        }],
    };
    let k1 = PreRotatedUpdateKey::generate();
    let k2 = PreRotatedUpdateKey::generate();
    let (did_wit, entry_wit, _) =
        create_initial_entry(&state, k1, &k2, "2026-12-08T10:00:00Z", false, Some(wp)).unwrap();
    let wit_jsonl = serialize_did_jsonl(std::slice::from_ref(&entry_wit)).unwrap();
    let witness_doc = serde_json::json!({ "versionId": entry_wit.version_id });
    let proof = serde_json::to_value(
        sign_eddsa_jcs_2022(&w1, &witness_doc, "2026-12-08T10:00:01Z").unwrap(),
    )
    .unwrap();
    let witness_json = serde_json::to_string(&vec![WitnessFileEntry {
        version_id: entry_wit.version_id.clone(),
        proof: vec![proof],
    }])
    .unwrap();

    let (url, lh, wh) = spawn_pair(
        wit_jsonl.clone().into_bytes(),
        "200 OK",
        "",
        witness_json.into_bytes(),
    )
    .await;
    let (fetched_jsonl, fetched_wit) = fetch_did_log_and_witness_from_url(&client, &url)
        .await
        .expect("witnessed fetch should succeed");
    assert!(fetched_wit.is_some());
    assert_eq!(lh.load(Ordering::SeqCst), 1);
    assert_eq!(wh.load(Ordering::SeqCst), 1);
    verify_did_log(
        &did_wit,
        &fetched_jsonl,
        fetched_wit.as_deref(),
        Utc::now().timestamp(),
    )
    .expect("verified witnessed log");

    // 3. Witnessed log with 404, 500, 201 (non-200), or 302 on did-witness.json MUST ALL fail
    //    closed as Integrity so `pk=1` NEVER falls back to `embedded_pk_fallback`.
    let (url_404, _, _) =
        spawn_pair(wit_jsonl.clone().into_bytes(), "404 Not Found", "", vec![]).await;
    assert!(matches!(
        fetch_did_log_and_witness_from_url(&client, &url_404).await,
        Err(LiveFetchError::Integrity(_))
    ));

    let (url_500, _, _) = spawn_pair(
        wit_jsonl.clone().into_bytes(),
        "500 Internal Server Error",
        "",
        b"witness down".to_vec(),
    )
    .await;
    let res_500 = fetch_did_log_and_witness_from_url(&client, &url_500).await;
    assert!(
        matches!(res_500, Err(LiveFetchError::Integrity(_))),
        "HTTP 500 on required did-witness.json must classify as Integrity to prohibit pk=1 fallback, got {res_500:?}"
    );
    let mut warnings = Vec::new();
    assert!(
        resolve_live_agent_fetch_result(
            &did_wit,
            true,
            res_500.map(|(j, _)| j),
            Utc::now().timestamp(),
            &mut warnings
        )
        .is_err(),
        "pk=1 agent resolution must fail closed when required did-witness.json returns HTTP 500"
    );

    let (url_201, _, _) = spawn_pair(
        wit_jsonl.clone().into_bytes(),
        "201 Created",
        "",
        b"[]".to_vec(),
    )
    .await;
    assert!(matches!(
        fetch_did_log_and_witness_from_url(&client, &url_201).await,
        Err(LiveFetchError::Integrity(_))
    ));

    let (url_redir, _, _) = spawn_pair(
        wit_jsonl.into_bytes(),
        "302 Found",
        "Location: /other\r\n",
        vec![],
    )
    .await;
    assert!(matches!(
        fetch_did_log_and_witness_from_url(&client, &url_redir).await,
        Err(LiveFetchError::Integrity(_))
    ));
}
