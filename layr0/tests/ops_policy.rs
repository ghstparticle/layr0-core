//! U13 & U14 policy enforcement, approval parking/timeout, audit JSONL,
//! wire-v2 daemon-to-daemon handshake + peers.cbor pin persistence,
//! JCS Agent Card / did:webvh rotation, and RFC 9421 forward proxy tests.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::prelude::*;
use chrono::Utc;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use layr0::agent::audit::AuditLog;
use layr0::agent::ops::{AgentOp, AgentResponse, WebvhUpdateAction};
use layr0::agent::socket::AgentClient;
use layr0::agent::{generate_operator_secret, AgentDaemon, AgentDaemonConfig};
use layr0::custody::{CustodyIdentity, InitIdentityOptions, StateDirLock};
use layr0::proxy::{spawn_proxy, ProxyConfig};

use layr0_core::identity::{MlDsa65PublicKey, SigningIdentity};
use layr0_sdk::agent_card::AgentCard;
use layr0_sdk::cose::IssuerKeySet;
use layr0_sdk::delegation_v2::{verify_delegation_chain_v2, PolicyContext};
use layr0_sdk::httpsig::{verify_http_request, HttpRequestComponents};
use layr0_sdk::webvh::verify_did_log;

const LAYR0_BIN: &str = env!("CARGO_BIN_EXE_layr0");

fn setup_identity_with_policy(dir: &Path, policy_toml: &str) -> CustodyIdentity {
    std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
    let lock = StateDirLock::acquire(dir).expect("acquire lock");
    let opts = InitIdentityOptions {
        host: "example.test".to_string(),
        path_segments: vec!["agents".to_string(), "ops-test".to_string()],
        with_legacy_ed25519: true,
        accept_weak_custody: true,
        force: true,
        allowed_client_uids: Vec::new(),
    };
    let id = CustodyIdentity::create_and_persist(&lock, &opts).expect("create identity");
    fs::write(dir.join("policy.toml"), policy_toml).expect("write policy.toml");
    id
}

#[tokio::test]
async fn headless_same_uid_refuses_operator_ops_and_denies_out_of_policy_without_parking() {
    // Round-2 P0 NEGATIVE test:
    // In default headless same-UID mode (allowed_uids=[], no out-of-band operator_secret),
    // a raw same-UID client connecting DIRECTLY to `operator.sock` MUST be refused with
    // `operator_isolation_required` for Approve and WebvhUpdate, AND out-of-policy
    // IssueDelegation MUST be denied immediately without parking!
    let dir = TempDir::new().unwrap();
    let _id = setup_identity_with_policy(
        dir.path(),
        r#"
allowed_cmd_prefixes = ["/email/"]
allowed_audiences = ["did:webvh:trusted-svc:example.test"]
max_ttl_secs = 86400
approval_timeout_secs = 30
"#,
    );

    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    // Notice: operator_secret == None, interactive_tty_operator == false, allowed_uids == []
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    assert!(!daemon.has_isolated_operator());
    assert!(daemon.operator_secret().is_none());
    let handle = daemon.spawn_serving().await.unwrap();

    let agent_client = AgentClient::new(handle.socket_path());
    let operator_client = AgentClient::new(handle.operator_socket_path());

    // 1. Out-of-policy delegation MUST fail immediately (`policy_denied`) without waiting 30s!
    let start = std::time::Instant::now();
    let resp = agent_client
        .call(&AgentOp::IssueDelegation {
            aud: "did:webvh:unapproved:example.test".into(),
            sub: "did:webvh:mailbox:example.test".into(),
            cmd: "/email/send".into(),
            pol: Vec::new(),
            ttl_secs: 600,
            prf: Vec::new(),
            meta: None,
            dual_sign: false,
        })
        .await
        .unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "headless same-UID must deny immediately without parking"
    );
    assert!(
        matches!(resp, AgentResponse::Error { ref code, .. } if code == "policy_denied"),
        "expected policy_denied in headless same-UID mode, got: {resp:?}"
    );

    // 2. Direct same-UID call to `operator.sock` for Approve MUST fail with `operator_isolation_required`!
    let approve_err = operator_client
        .call(&AgentOp::Approve {
            approval_id: "apr-anything".into(),
            allow: true,
            operator_secret: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(approve_err, AgentResponse::Error { ref code, .. } if code == "operator_isolation_required"),
        "headless same-UID operator.sock Approve must fail with operator_isolation_required, got: {approve_err:?}"
    );

    // 3. Direct same-UID call to `operator.sock` for WebvhUpdate MUST fail with `operator_isolation_required`!
    for action in [
        WebvhUpdateAction::RotateMldsa65,
        WebvhUpdateAction::BindLegacyAlias,
    ] {
        let rot_err = operator_client
            .call(&AgentOp::WebvhUpdate {
                action,
                operator_secret: None,
            })
            .await
            .unwrap();
        assert!(
            matches!(rot_err, AgentResponse::Error { ref code, .. } if code == "operator_isolation_required"),
            "headless same-UID operator.sock WebvhUpdate must fail with operator_isolation_required, got: {rot_err:?}"
        );
    }

    // 4. Audit log MUST record denied_operator_isolation_required.
    let audit = AuditLog::read_all(&dir.path().join("audit.jsonl")).unwrap();
    assert!(
        audit
            .iter()
            .any(|e| e.decision == "denied_operator_isolation_required"),
        "audit.jsonl must record denied_operator_isolation_required: {audit:?}"
    );

    drop(daemon);
    handle.shutdown().await;
}

#[tokio::test]
async fn delegation_policy_enforcement_and_approval_parking() {
    let dir = TempDir::new().unwrap();
    let id = setup_identity_with_policy(
        dir.path(),
        r#"
allowed_cmd_prefixes = ["/email/", "/a2a/"]
allowed_audiences = ["did:webvh:trusted-svc:example.test"]
max_ttl_secs = 86400
bound_from = "agent@example.test"
approval_timeout_secs = 2
"#,
    );

    let op_secret = generate_operator_secret();
    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.operator_secret = Some(op_secret.clone());
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let handle = daemon.spawn_serving().await.unwrap();
    let client = AgentClient::new(handle.socket_path());

    // 1. In-policy delegation returns a valid COSE_Sign1 verified against issuer keys!
    let ok_resp = client
        .call(&AgentOp::IssueDelegation {
            aud: "did:webvh:trusted-svc:example.test".into(),
            sub: "did:webvh:mailbox:example.test".into(),
            cmd: "/email/send".into(),
            pol: vec![vec![
                "==".into(),
                ".from".into(),
                "agent@example.test".into(),
            ]],
            ttl_secs: 3600,
            prf: Vec::new(),
            meta: None,
            dual_sign: false,
        })
        .await
        .unwrap();

    let cose_bytes = match ok_resp {
        AgentResponse::DelegationIssued {
            cose_bytes,
            dual_signed,
        } => {
            assert!(!dual_signed);
            cose_bytes
        }
        other => panic!("expected DelegationIssued, got {other:?}"),
    };

    let issuer_keys = IssuerKeySet {
        mldsa65: Some(id.mldsa65_public_key().clone()),
        ed25519: id
            .legacy_ed25519_public_bytes()
            .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok()),
    };
    let mut trusted_roots = HashSet::new();
    trusted_roots.insert(id.did().to_string());
    let verified = verify_delegation_chain_v2(
        &cose_bytes,
        &HashMap::new(),
        &|_| Some(issuer_keys.clone()),
        &trusted_roots,
        Some("did:webvh:trusted-svc:example.test"),
        Some("did:webvh:mailbox:example.test"),
        &PolicyContext {
            from: Some("agent@example.test".into()),
        },
        Utc::now().timestamp() as u64,
        None,
    )
    .expect("in-policy COSE_Sign1 must verify");
    assert_eq!(verified.enforced_from(), Some("agent@example.test"));

    // 2. Out-of-policy cmd prefix -> denied immediately.
    let bad_cmd = client
        .call(&AgentOp::IssueDelegation {
            aud: "did:webvh:trusted-svc:example.test".into(),
            sub: "did:webvh:mailbox:example.test".into(),
            cmd: "/admin/shell".into(),
            pol: vec![vec![
                "==".into(),
                ".from".into(),
                "agent@example.test".into(),
            ]],
            ttl_secs: 600,
            prf: Vec::new(),
            meta: None,
            dual_sign: false,
        })
        .await
        .unwrap();
    assert!(matches!(
        bad_cmd,
        AgentResponse::Error { ref code, .. } if code == "policy_denied"
    ));

    // 3. TTL > 24h on /email/* -> denied immediately.
    let bad_ttl = client
        .call(&AgentOp::IssueDelegation {
            aud: "did:webvh:trusted-svc:example.test".into(),
            sub: "did:webvh:mailbox:example.test".into(),
            cmd: "/email/send".into(),
            pol: vec![vec![
                "==".into(),
                ".from".into(),
                "agent@example.test".into(),
            ]],
            ttl_secs: 86_401,
            prf: Vec::new(),
            meta: None,
            dual_sign: false,
        })
        .await
        .unwrap();
    assert!(matches!(
        bad_ttl,
        AgentResponse::Error { ref code, .. } if code == "policy_denied"
    ));

    // 4. Mismatched pol.from -> denied immediately.
    let bad_from = client
        .call(&AgentOp::IssueDelegation {
            aud: "did:webvh:trusted-svc:example.test".into(),
            sub: "did:webvh:mailbox:example.test".into(),
            cmd: "/email/send".into(),
            pol: vec![vec![
                "==".into(),
                ".from".into(),
                "spoofed@evil.test".into(),
            ]],
            ttl_secs: 600,
            prf: Vec::new(),
            meta: None,
            dual_sign: false,
        })
        .await
        .unwrap();
    assert!(matches!(
        bad_from,
        AgentResponse::Error { ref code, .. } if code == "policy_denied"
    ));

    // 4b. Duplicate `.from` predicate -> denied immediately (Nit 2).
    let dup_from = client
        .call(&AgentOp::IssueDelegation {
            aud: "did:webvh:trusted-svc:example.test".into(),
            sub: "did:webvh:mailbox:example.test".into(),
            cmd: "/email/send".into(),
            pol: vec![
                vec!["==".into(), ".from".into(), "agent@example.test".into()],
                vec!["==".into(), ".from".into(), "spoofed@evil.test".into()],
            ],
            ttl_secs: 600,
            prf: Vec::new(),
            meta: None,
            dual_sign: false,
        })
        .await
        .unwrap();
    assert!(matches!(
        dup_from,
        AgentResponse::Error { ref code, .. } if code == "policy_denied"
    ));

    // 5. Out-of-policy audience parks and FAILS CLOSED on timeout when not approved!
    let parked_timeout = client
        .call(&AgentOp::IssueDelegation {
            aud: "did:webvh:unapproved-peer:example.test".into(),
            sub: "did:webvh:mailbox:example.test".into(),
            cmd: "/email/send".into(),
            pol: vec![vec![
                "==".into(),
                ".from".into(),
                "agent@example.test".into(),
            ]],
            ttl_secs: 600,
            prf: Vec::new(),
            meta: None,
            dual_sign: false,
        })
        .await
        .unwrap();
    assert!(
        matches!(parked_timeout, AgentResponse::Error { ref code, .. } if code == "approval_timeout"),
        "out-of-policy audience must fail closed on timeout, got: {parked_timeout:?}"
    );

    // 6. P0 #1: Agent on `agent.sock` MUST NOT see pending approval IDs AND MUST be rejected
    //    if it attempts `AgentOp::Approve`; ONLY operator on `operator.sock` can see & approve!
    let operator_client = AgentClient::new(handle.operator_socket_path());
    let client_for_req = client.clone();
    let req_task = tokio::spawn(async move {
        client_for_req
            .call(&AgentOp::IssueDelegation {
                aud: "did:webvh:operator-approved:example.test".into(),
                sub: "did:webvh:mailbox:example.test".into(),
                cmd: "/email/send".into(),
                pol: vec![vec![
                    "==".into(),
                    ".from".into(),
                    "agent@example.test".into(),
                ]],
                ttl_secs: 600,
                prf: Vec::new(),
                meta: None,
                dual_sign: false,
            })
            .await
    });

    // Poll `operator.sock` `Status` until the pending approval ID appears.
    let approval_id = loop {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let Ok(AgentResponse::Status {
            pending_approvals, ..
        }) = operator_client.call(&AgentOp::Status).await
        {
            if let Some(first) = pending_approvals.first() {
                let id_str = first.split(':').next().unwrap().trim().to_string();
                break id_str;
            }
        }
    };

    // NEGATIVE P0 #1a: `agent.sock` `Status` MUST strip `pending_approvals` AND NEVER leak operator_secret!
    let agent_status = client.call(&AgentOp::Status).await.unwrap();
    let agent_status_json = serde_json::to_string(&agent_status).unwrap();
    assert!(
        !agent_status_json.contains(op_secret.as_str()),
        "agent.sock Status must NEVER leak operator_secret"
    );
    match agent_status {
        AgentResponse::Status {
            pending_approvals, ..
        } => {
            assert!(
                pending_approvals.is_empty(),
                "agent.sock Status MUST strip pending_approvals, got: {pending_approvals:?}"
            );
        }
        other => panic!("expected Status on agent.sock, got {other:?}"),
    }
    let op_status_json =
        serde_json::to_string(&operator_client.call(&AgentOp::Status).await.unwrap()).unwrap();
    assert!(
        !op_status_json.contains(op_secret.as_str()),
        "operator.sock Status must NEVER leak operator_secret"
    );

    // NEGATIVE P0 #1b: `agent.sock` MUST reject `AgentOp::Approve` with `operator_channel_required`!
    let self_approve = client
        .call(&AgentOp::Approve {
            approval_id: approval_id.clone(),
            allow: true,
            operator_secret: Some(op_secret.to_string()),
        })
        .await
        .unwrap();
    assert!(
        matches!(self_approve, AgentResponse::Error { ref code, .. } if code == "operator_channel_required"),
        "agent.sock MUST reject Approve with operator_channel_required, got: {self_approve:?}"
    );

    // NEGATIVE Round-2 P0: same-UID client on `operator.sock` WITHOUT secret or with WRONG secret MUST be refused!
    for bad_sec in [None, Some("0".repeat(64))] {
        let bad_op = operator_client
            .call(&AgentOp::Approve {
                approval_id: approval_id.clone(),
                allow: true,
                operator_secret: bad_sec,
            })
            .await
            .unwrap();
        assert!(
            matches!(bad_op, AgentResponse::Error { ref code, .. } if code == "operator_isolation_required"),
            "operator.sock without valid operator_secret must fail with operator_isolation_required, got: {bad_op:?}"
        );
    }

    // NEGATIVE P0 #1c: non-TTY `layr0 approve` CLI MUST refuse even when pointed at `operator.sock`!
    let non_tty = Command::new(LAYR0_BIN)
        .args(["approve", &approval_id, "--operator-socket"])
        .arg(handle.operator_socket_path())
        .stdin(Stdio::null())
        .output()
        .expect("run non-tty layr0 approve");
    assert!(
        !non_tty.status.success(),
        "non-TTY layr0 approve must exit non-zero"
    );
    let non_tty_err = String::from_utf8_lossy(&non_tty.stderr);
    assert!(
        non_tty_err.contains("interactive terminal (TTY)"),
        "non-TTY approve error should explain TTY requirement: {non_tty_err}"
    );

    // POSITIVE P0 #1d: Operator on `operator.sock` with out-of-band `operator_secret` approves!
    let approve_resp = operator_client
        .call(&AgentOp::Approve {
            approval_id: approval_id.clone(),
            allow: true,
            operator_secret: Some(op_secret.to_string()),
        })
        .await
        .unwrap();
    assert!(matches!(
        approve_resp,
        AgentResponse::Approved { allow: true, .. }
    ));

    let unparked = req_task.await.unwrap().unwrap();
    assert!(
        matches!(unparked, AgentResponse::DelegationIssued { .. }),
        "operator approval must release parked delegation, got: {unparked:?}"
    );

    // 7. Verify append-only JSONL audit log recorded every op with pid, uid, op, decision.
    let audit_entries = AuditLog::read_all(&dir.path().join("audit.jsonl")).unwrap();
    assert!(audit_entries.len() >= 8);
    assert!(audit_entries
        .iter()
        .any(|e| e.op == "issue_delegation" && e.decision == "allowed"));
    assert!(audit_entries
        .iter()
        .any(|e| e.op == "issue_delegation" && e.decision == "denied_policy"));
    assert!(audit_entries
        .iter()
        .any(|e| e.op == "issue_delegation" && e.decision == "denied_approval_timeout"));
    assert!(audit_entries
        .iter()
        .any(|e| e.op == "approve" && e.decision == "denied_operator_channel_required"));
    assert!(audit_entries
        .iter()
        .any(|e| e.op == "approve" && e.decision == "approved"));

    handle.shutdown().await;
}

#[tokio::test]
async fn sign_card_and_webvh_key_rotation_roundtrip() {
    let dir = TempDir::new().unwrap();
    let id = setup_identity_with_policy(dir.path(), "");

    let op_secret = generate_operator_secret();
    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.operator_secret = Some(op_secret.clone());
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let handle = daemon.spawn_serving().await.unwrap();
    let client = AgentClient::new(handle.socket_path());

    // Sign JCS A2A Agent Card via daemon and verify against did.jsonl
    let card_resp = client
        .call(&AgentOp::SignCard {
            name: "bot-alpha".into(),
            description: "PQC test agent".into(),
            capabilities: Vec::new(),
            oversight_mode: Some("monitored".into()),
            supported_message_types: vec!["invoke".into()],
            groups: Vec::new(),
            wake_mode: None,
        })
        .await
        .unwrap();
    let card_json = match card_resp {
        AgentResponse::CardSigned { card_json } => card_json,
        other => panic!("expected CardSigned, got {other:?}"),
    };
    let did_jsonl = fs::read_to_string(dir.path().join("did.jsonl")).unwrap();
    let log = verify_did_log(id.did(), &did_jsonl, None, Utc::now().timestamp() + 10).unwrap();
    let verified_card = AgentCard::verify_v2_json_with_did_log(&card_json, &log)
        .expect("daemon-signed JCS card must verify against did.jsonl");
    assert_eq!(verified_card.name, "bot-alpha");
    assert_eq!(verified_card.wire_versions, vec![2, 1]);

    // P1 #2 NEGATIVE: `agent.sock` MUST reject `WebvhUpdate` (RotateMldsa65 & BindLegacyAlias)!
    let denied_rot = client
        .call(&AgentOp::WebvhUpdate {
            action: WebvhUpdateAction::RotateMldsa65,
            operator_secret: Some(op_secret.to_string()),
        })
        .await
        .unwrap();
    assert!(
        matches!(denied_rot, AgentResponse::Error { ref code, .. } if code == "operator_channel_required"),
        "agent.sock MUST reject WebvhUpdate::RotateMldsa65, got: {denied_rot:?}"
    );
    let denied_alias = client
        .call(&AgentOp::WebvhUpdate {
            action: WebvhUpdateAction::BindLegacyAlias,
            operator_secret: Some(op_secret.to_string()),
        })
        .await
        .unwrap();
    assert!(
        matches!(denied_alias, AgentResponse::Error { ref code, .. } if code == "operator_channel_required"),
        "agent.sock MUST reject WebvhUpdate::BindLegacyAlias, got: {denied_alias:?}"
    );

    // Round-2 P0 NEGATIVE: `operator.sock` WITHOUT valid `operator_secret` in same-UID mode MUST reject!
    let operator_client = AgentClient::new(handle.operator_socket_path());
    let no_secret_rot = operator_client
        .call(&AgentOp::WebvhUpdate {
            action: WebvhUpdateAction::RotateMldsa65,
            operator_secret: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(no_secret_rot, AgentResponse::Error { ref code, .. } if code == "operator_isolation_required"),
        "operator.sock without operator_secret must reject WebvhUpdate, got: {no_secret_rot:?}"
    );

    // P1 #2 POSITIVE: Operator channel (`operator.sock`) with out-of-band secret rotates ML-DSA-65 key!
    let old_kid = id.key_id().to_base58();
    let rot_resp = operator_client
        .call(&AgentOp::WebvhUpdate {
            action: WebvhUpdateAction::RotateMldsa65,
            operator_secret: Some(op_secret.to_string()),
        })
        .await
        .unwrap();
    match rot_resp {
        AgentResponse::WebvhUpdated {
            did,
            version_id,
            kid,
            did_jsonl,
        } => {
            assert_eq!(did, id.did());
            assert_ne!(kid, old_kid, "rotated kid must change");
            assert!(
                version_id.starts_with("3-"),
                "expected version 3 (init + alias + rotate), got {version_id}"
            );
            let updated_log = verify_did_log(&did, &did_jsonl, None, Utc::now().timestamp() + 60)
                .expect("rotated did.jsonl must verify full chain");
            assert_eq!(updated_log.versions().len(), 3);
        }
        other => panic!("expected WebvhUpdated, got {other:?}"),
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn two_daemons_wire_v2_handshake_send_recv_and_pin_persistence() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let id_a = setup_identity_with_policy(dir_a.path(), "");
    let id_b = setup_identity_with_policy(dir_b.path(), "");

    let mut cfg_a = AgentDaemonConfig::for_state_dir(dir_a.path().to_path_buf());
    cfg_a.accept_weak_custody = true;
    cfg_a.require_pq = true;
    let mut cfg_b = AgentDaemonConfig::for_state_dir(dir_b.path().to_path_buf());
    cfg_b.accept_weak_custody = true;
    cfg_b.require_pq = true;

    let daemon_a = AgentDaemon::start(cfg_a).await.unwrap();
    let handle_a = daemon_a.spawn_serving().await.unwrap();
    let daemon_b = AgentDaemon::start(cfg_b).await.unwrap();
    let handle_b = daemon_b.spawn_serving().await.unwrap();

    let client_a = AgentClient::new(handle_a.socket_path());
    let client_b = AgentClient::new(handle_b.socket_path());

    // Register A on B so B's V2PeerDirectory can verify A's 0x07 hint MAC.
    let reg_b = client_b
        .call(&AgentOp::Connect {
            peer_did: id_a.did().to_string(),
            peer_x25519_pub_b64: BASE64_STANDARD.encode(id_a.x25519_public_bytes()),
            peer_wire_versions: vec![2, 1],
            peer_addr: None,
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        reg_b,
        AgentResponse::Connected {
            wire_version: 2,
            ..
        }
    ));

    // A connects to B over UDP using wire v2 hybrid X25519+ML-KEM-768 1-RTT handshake!
    let conn_a = client_a
        .call(&AgentOp::Connect {
            peer_did: id_b.did().to_string(),
            peer_x25519_pub_b64: BASE64_STANDARD.encode(id_b.x25519_public_bytes()),
            peer_wire_versions: vec![2, 1],
            peer_addr: Some(handle_b.listen_addr().to_string()),
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: None,
        })
        .await
        .unwrap();
    match conn_a {
        AgentResponse::Connected {
            wire_version,
            session_ready,
            ..
        } => {
            assert_eq!(wire_version, 2);
            assert!(session_ready, "1-RTT v2 handshake must complete");
        }
        other => panic!("expected Connected, got {other:?}"),
    }

    // Send encrypted payload A -> B
    let sent = client_a
        .call(&AgentOp::Send {
            peer_did: id_b.did().to_string(),
            payload: b"quantum-safe hello from A".to_vec(),
            sealed: None,
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    assert!(matches!(
        sent,
        AgentResponse::Sent {
            wire_version: 2,
            ..
        }
    ));

    // Receive decrypted payload on B
    let mut got = None;
    for _ in 0..30 {
        if let AgentResponse::Received { messages } = client_b
            .call(&AgentOp::Recv {
                max_messages: Some(10),
            })
            .await
            .unwrap()
        {
            if let Some(m) = messages.into_iter().next() {
                got = Some(m);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let msg = got.expect("B must receive decrypted message from A");
    assert_eq!(msg.from_did, id_a.did());
    assert_eq!(msg.payload, b"quantum-safe hello from A");
    assert_eq!(msg.wire_version, 2);

    // Verify `pinned_v2_peers` counts distinct peers (1, NOT 2 from Did + PublicKey pin tables)
    // both live AND after restart from `peers.cbor`!
    for (label, client) in [("A", &client_a), ("B", &client_b)] {
        match client.call(&AgentOp::Status).await.unwrap() {
            AgentResponse::Status {
                peer_count,
                pinned_v2_peers,
                ..
            } => {
                assert_eq!(peer_count, 1, "{label} should report 1 peer");
                assert_eq!(
                    pinned_v2_peers, 1,
                    "{label} should report 1 pinned v2 peer (no Did+PublicKey double-count)"
                );
            }
            other => panic!("expected Status for {label}, got {other:?}"),
        }
    }

    // Verify `peers.cbor` persisted version pins & counter on B across restart!
    assert!(dir_b.path().join("peers.cbor").exists());
    drop(daemon_b);
    handle_b.shutdown().await;

    let mut cfg_b2 = AgentDaemonConfig::for_state_dir(dir_b.path().to_path_buf());
    cfg_b2.accept_weak_custody = true;
    let daemon_b2 = AgentDaemon::start(cfg_b2).await.unwrap();
    assert!(
        !daemon_b2.session_manager().export_version_pins().is_empty(),
        "restarted daemon must restore persisted v2 pins from peers.cbor"
    );
    let handle_b2 = daemon_b2.spawn_serving().await.unwrap();
    match AgentClient::new(handle_b2.socket_path())
        .call(&AgentOp::Status)
        .await
        .unwrap()
    {
        AgentResponse::Status {
            pinned_v2_peers, ..
        } => {
            assert_eq!(
                pinned_v2_peers, 1,
                "restarted daemon must still report 1 pinned v2 peer (not 2)"
            );
        }
        other => panic!("expected Status after restart, got {other:?}"),
    }
    handle_b2.shutdown().await;

    handle_a.shutdown().await;
}

#[tokio::test]
async fn proxy_rejects_short_or_invalid_auth_token() {
    let dir = TempDir::new().unwrap();
    let dummy_client = AgentClient::new(dir.path().join("agent.sock"));
    for bad in [
        "".to_string(),
        "weak-token".to_string(),
        "a".repeat(63),
        format!("{} with space", "a".repeat(64)),
        format!("{}:colon", "a".repeat(64)),
    ] {
        let Err(err) = spawn_proxy(ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            client: dummy_client.clone(),
            upgrade_to_https: false,
            signature_agent_url: None,
            auth_token: Some(bad.clone()),
        })
        .await
        else {
            panic!("spawn_proxy MUST reject weak/invalid auth_token '{bad}'");
        };
        assert!(
            err.contains("auth_token"),
            "unexpected error for weak token '{bad}': {err}"
        );
    }
}

#[tokio::test]
async fn http_sign_default_denies_empty_allowed_http_hosts() {
    let dir = TempDir::new().unwrap();
    let _id = setup_identity_with_policy(dir.path(), "");

    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let daemon_handle = daemon.spawn_serving().await.unwrap();
    let client = AgentClient::new(daemon_handle.socket_path());

    // Direct daemon op MUST default-deny when allowed_http_hosts is empty.
    let resp = client
        .call(&AgentOp::SignHttpRequest {
            method: "GET".into(),
            target_uri: "http://127.0.0.1:8080/test".into(),
            body: Vec::new(),
            ttl_secs: Some(60),
            signature_agent_url: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(resp, AgentResponse::Error { ref code, .. } if code == "host_not_allowed"),
        "empty allowed_http_hosts must default-deny SignHttpRequest, got: {resp:?}"
    );

    // And an authenticated proxy request to a non-allowlisted host MUST return 403 Forbidden.
    let proxy = spawn_proxy(ProxyConfig {
        listen_addr: "127.0.0.1:0".into(),
        client,
        upgrade_to_https: false,
        signature_agent_url: None,
        auth_token: None,
    })
    .await
    .unwrap();
    let mut conn = TcpStream::connect(proxy.listen_addr).await.unwrap();
    let req = format!(
        "GET http://127.0.0.1:1/test HTTP/1.1\r\nHost: 127.0.0.1:1\r\nProxy-Authorization: Bearer {}\r\nConnection: close\r\n\r\n",
        proxy.auth_token()
    );
    conn.write_all(req.as_bytes()).await.unwrap();
    let mut resp_bytes = Vec::new();
    conn.read_to_end(&mut resp_bytes).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.starts_with("HTTP/1.1 403 Forbidden"),
        "expected 403 Forbidden for default-denied host, got: {resp_str}"
    );

    proxy.shutdown().await;
    daemon_handle.shutdown().await;
}

#[tokio::test]
async fn rfc9421_forward_proxy_signs_requests_and_passes_connect_unsigned() {
    let dir = TempDir::new().unwrap();
    // Explicit allowlist required (P1 #4 default-deny when empty).
    let id = setup_identity_with_policy(dir.path(), "allowed_http_hosts = [\"127.0.0.1\"]\n");

    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let daemon_handle = daemon.spawn_serving().await.unwrap();

    // Start local target HTTP server that captures headers and verifies sig1 + sig2.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();

    let captured = std::sync::Arc::new(tokio::sync::Mutex::new(None));
    let captured_srv = std::sync::Arc::clone(&captured);
    let server_task = tokio::spawn(async move {
        let (stream, _) = target_listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut req_line = String::new();
        reader.read_line(&mut req_line).await.unwrap();
        let mut hdrs = HashMap::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vv = v.trim().to_string();
                if kl == "content-length" {
                    content_len = vv.parse().unwrap_or(0);
                }
                hdrs.insert(kl, vv);
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body).await.unwrap();
        }
        *captured_srv.lock().await = Some((req_line, hdrs, body));
        let mut s = reader.into_inner();
        let resp = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
        s.write_all(resp).await.unwrap();
        s.flush().await.unwrap();
    });

    // Spawn `layr0 proxy` pointing at the daemon socket (proxy never sees any keys!).
    let proxy = spawn_proxy(ProxyConfig {
        listen_addr: "127.0.0.1:0".into(),
        client: AgentClient::new(daemon_handle.socket_path()),
        upgrade_to_https: false,
        signature_agent_url: Some(
            "https://example.test/.well-known/http-message-signatures-directory".into(),
        ),
        auth_token: None,
    })
    .await
    .unwrap();
    let token = proxy.auth_token().to_string();
    assert_eq!(
        token.len(),
        64,
        "auto-generated proxy token must be 256-bit hex"
    );

    let target_url = format!("http://{target_addr}/v2/resource?q=1");

    // P1 #4 NEGATIVE tests:
    // (a) Unauthenticated request -> 407 Proxy Authentication Required.
    {
        let mut c = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req = format!("GET {target_url} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n");
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(
            s.starts_with("HTTP/1.1 407 Proxy Authentication Required"),
            "missing auth must return 407, got: {s}"
        );
    }

    // (b) Wrong token -> 407 Proxy Authentication Required.
    {
        let mut c = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req = format!(
            "GET {target_url} HTTP/1.1\r\nHost: {target_addr}\r\nProxy-Authorization: Bearer wrongtoken\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(
            s.starts_with("HTTP/1.1 407 Proxy Authentication Required"),
            "wrong auth must return 407, got: {s}"
        );
    }

    // (c) Unauthenticated CONNECT -> 407 Proxy Authentication Required.
    {
        let mut c = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req = format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n");
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(
            s.starts_with("HTTP/1.1 407 Proxy Authentication Required"),
            "unauthenticated CONNECT must return 407, got: {s}"
        );
    }

    // (d) Origin-form request (DNS rebinding guard) -> 400 Bad Request.
    {
        let mut c = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req = format!(
            "GET /v2/resource HTTP/1.1\r\nHost: {target_addr}\r\nProxy-Authorization: Bearer {token}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(
            s.starts_with("HTTP/1.1 400 Bad Request"),
            "origin-form request must return 400, got: {s}"
        );
    }

    // (e) Transfer-Encoding -> 501 Not Implemented.
    {
        let mut c = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req = format!(
            "POST {target_url} HTTP/1.1\r\nHost: {target_addr}\r\nProxy-Authorization: Bearer {token}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(
            s.starts_with("HTTP/1.1 501 Not Implemented"),
            "Transfer-Encoding must return 501, got: {s}"
        );
    }

    // (f) Invalid Content-Length and duplicate Content-Length -> 400 Bad Request.
    for bad_cl in [
        "Content-Length: not-a-number\r\n",
        "Content-Length: 2\r\nContent-Length: 2\r\n",
    ] {
        let mut c = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req = format!(
            "POST {target_url} HTTP/1.1\r\nHost: {target_addr}\r\nProxy-Authorization: Bearer {token}\r\n{bad_cl}\r\nhi"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(
            s.starts_with("HTTP/1.1 400 Bad Request"),
            "malformed/duplicate Content-Length must return 400, got: {s}"
        );
    }

    // POSITIVE: Authenticated proxied GET request with hop-by-hop headers that MUST be stripped!
    let mut proxy_conn = TcpStream::connect(proxy.listen_addr).await.unwrap();
    let raw_req = format!(
        "GET {target_url} HTTP/1.1\r\nHost: {target_addr}\r\nProxy-Authorization: Bearer {token}\r\nConnection: close, X-Custom-Hop\r\nX-Custom-Hop: secret-hop\r\n\r\n"
    );
    proxy_conn.write_all(raw_req.as_bytes()).await.unwrap();
    proxy_conn.flush().await.unwrap();

    let mut resp_bytes = Vec::new();
    proxy_conn.read_to_end(&mut resp_bytes).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.contains("200 OK"),
        "unexpected proxy response: {resp_str}"
    );
    assert!(resp_str.ends_with("ok"));

    server_task.await.unwrap();
    let (_req_line, hdrs, body) = captured
        .lock()
        .await
        .take()
        .expect("server captured request");

    assert!(
        !hdrs.contains_key("proxy-authorization"),
        "Proxy-Authorization MUST be stripped before reaching upstream"
    );
    assert!(
        !hdrs.contains_key("x-custom-hop"),
        "Connection-nominated hop-by-hop header MUST be stripped before reaching upstream"
    );
    assert_eq!(
        hdrs.get("x-layr0-did").map(String::as_str),
        Some(id.did()),
        "proxy must auto-inject X-Layr0-DID with daemon DID when caller omits it"
    );
    let layr0_did = hdrs.get("layr0-did").expect("missing Layr0-DID");
    assert_eq!(layr0_did, id.did());
    let layr0_session = hdrs.get("layr0-session").expect("missing Layr0-Session");
    assert!(
        layr0::agent::is_valid_ulid(layr0_session),
        "Layr0-Session must be a canonical 26-char Crockford Base32 ULID, got: {layr0_session}"
    );

    let sig_input = hdrs
        .get("signature-input")
        .expect("missing Signature-Input");
    let sig_val = hdrs.get("signature").expect("missing Signature");
    let content_digest = hdrs.get("content-digest").expect("missing Content-Digest");
    let date = hdrs.get("date").expect("missing Date");
    assert!(
        sig_input.contains("sig1=") && sig_input.contains("sig2="),
        "expected both sig1 and sig2 in Signature-Input: {sig_input}"
    );
    assert!(
        sig_input.contains("\"layr0-did\"") && sig_input.contains("\"layr0-session\""),
        "Signature-Input must cover layr0-did and layr0-session: {sig_input}"
    );
    assert!(
        sig_val.contains("sig1=:") && sig_val.contains("sig2=:"),
        "expected both sig1 and sig2 in Signature: {sig_val}"
    );

    // Verify RFC 9421 signatures cryptographically via `sdk::httpsig::verify_http_request`!
    let status = AgentClient::new(daemon_handle.socket_path())
        .call(&AgentOp::Status)
        .await
        .unwrap();
    let (pq_pk, ed_vk) = match status {
        AgentResponse::Status {
            mldsa65_pub_b64,
            legacy_ed25519_pub_b64,
            ..
        } => {
            let pq =
                MlDsa65PublicKey::from_bytes(&BASE64_STANDARD.decode(mldsa65_pub_b64).unwrap())
                    .unwrap();
            let ed = legacy_ed25519_pub_b64.map(|b64| {
                let bytes: [u8; 32] = BASE64_STANDARD.decode(b64).unwrap().try_into().unwrap();
                ed25519_dalek::VerifyingKey::from_bytes(&bytes).unwrap()
            });
            (pq, ed)
        }
        other => panic!("expected Status, got {other:?}"),
    };
    let issuer_keys = IssuerKeySet {
        mldsa65: Some(pq_pk),
        ed25519: ed_vk,
    };
    let req_comp = HttpRequestComponents::new("GET", &target_url)
        .with_header("content-digest", content_digest)
        .with_header("date", date)
        .with_header("layr0-did", layr0_did)
        .with_header("layr0-session", layr0_session);
    let verified = verify_http_request(
        &req_comp,
        &body,
        sig_input,
        sig_val,
        &issuer_keys,
        Utc::now().timestamp() as u64,
        true,
    )
    .expect("proxied RFC 9421 sig1 + sig2 MUST verify");
    assert!(verified.sig2_verified());
    assert!(verified.sig1_verified());
    let _ = id;
    let _ = SigningIdentity::generate;

    // Also verify authenticated CONNECT tunnel (using Basic auth) passes raw TCP bytes through unsigned.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo_listener.accept().await.unwrap();
        let mut b = [0u8; 5];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(&b).await.unwrap();
    });

    let basic_auth = BASE64_STANDARD.encode(format!("layr0:{token}"));
    let mut tunnel = TcpStream::connect(proxy.listen_addr).await.unwrap();
    let connect_req = format!(
        "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\nProxy-Authorization: Basic {basic_auth}\r\n\r\n"
    );
    tunnel.write_all(connect_req.as_bytes()).await.unwrap();
    let mut head_buf = [0u8; 39];
    tunnel.read_exact(&mut head_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&head_buf).contains("200 Connection Established"));
    tunnel.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    tunnel.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hello");
    echo_task.await.unwrap();

    proxy.shutdown().await;
    daemon_handle.shutdown().await;
}

#[tokio::test]
async fn proxy_strips_spoofed_caller_did_headers_and_injects_daemon_did() {
    let dir = TempDir::new().unwrap();
    let id = setup_identity_with_policy(dir.path(), "allowed_http_hosts = [\"127.0.0.1\"]\n");

    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let daemon_handle = daemon.spawn_serving().await.unwrap();

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let captured =
        std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<Vec<(String, String)>>::new()));
    let captured_srv = std::sync::Arc::clone(&captured);

    let server_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (stream, _) = target_listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut req_line = String::new();
            reader.read_line(&mut req_line).await.unwrap();
            let mut hdrs = Vec::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    hdrs.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                }
            }
            captured_srv.lock().await.push(hdrs);
            let mut s = reader.into_inner();
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await
                .unwrap();
            s.flush().await.unwrap();
        }
    });

    let proxy = spawn_proxy(ProxyConfig {
        listen_addr: "127.0.0.1:0".into(),
        client: AgentClient::new(daemon_handle.socket_path()),
        upgrade_to_https: false,
        signature_agent_url: None,
        auth_token: None,
    })
    .await
    .unwrap();
    let token = proxy.auth_token().to_string();
    let target_url = format!("http://{target_addr}/check");

    // 1. Caller attempts to spoof X-ProofNet-DID -> MUST be stripped and replaced with daemon DID.
    {
        let mut c = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req = format!(
            "GET {target_url} HTTP/1.1\r\nHost: {target_addr}\r\nProxy-Authorization: Bearer {token}\r\nX-ProofNet-DID: did:key:zSpoofedProofNet\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200 OK"));
    }

    // 2. Caller attempts to spoof X-Layr0-DID -> MUST be stripped and replaced (no duplicate).
    {
        let mut c = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let spoofed = "X-Layr0-DID: did:example:spoofed";
        let req = format!(
            "GET {target_url} HTTP/1.1\r\nHost: {target_addr}\r\nProxy-Authorization: Bearer {token}\r\n{spoofed}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200 OK"));
    }

    // 3. Caller supplies blank X-Layr0-DID -> stripped and replaced with daemon DID.
    {
        let mut c = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req = format!(
            "GET {target_url} HTTP/1.1\r\nHost: {target_addr}\r\nProxy-Authorization: Bearer {token}\r\nX-Layr0-DID:   \r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200 OK"));
    }

    server_task.await.unwrap();
    let all = captured.lock().await;
    assert_eq!(all.len(), 3);
    for (idx, req_hdrs) in all.iter().enumerate() {
        let proofnet_dids: Vec<&str> = req_hdrs
            .iter()
            .filter(|(k, _)| k == "x-proofnet-did")
            .map(|(_, v)| v.as_str())
            .collect();
        assert!(
            proofnet_dids.is_empty(),
            "case {idx}: caller X-ProofNet-DID MUST be stripped, got: {proofnet_dids:?}"
        );
        let layr0_dids: Vec<&str> = req_hdrs
            .iter()
            .filter(|(k, _)| k == "x-layr0-did")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(
            layr0_dids,
            vec![id.did()],
            "case {idx}: proxy must emit exactly one X-Layr0-DID matching daemon DID"
        );
    }

    proxy.shutdown().await;
    daemon_handle.shutdown().await;
}

#[tokio::test]
async fn mcp_honors_layr0_state_dir_without_touching_home_and_reports_clear_daemon_errors() {
    let fake_home = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();
    let _id = setup_identity_with_policy(state_dir.path(), "");

    let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let daemon_handle = daemon.spawn_serving().await.unwrap();

    // Spawn `layr0 mcp` with LAYR0_STATE_DIR set and LAYR0_CONFIG_DIR unset, pointing HOME
    // at an isolated empty directory. Run the blocking subprocess wait inside `spawn_blocking`
    // so `#[tokio::test]`'s current-thread runtime keeps serving `daemon_handle`'s Unix socket!
    let sock_str = daemon_handle.socket_path().to_str().unwrap().to_string();
    let fake_home_path = fake_home.path().to_path_buf();
    let state_dir_path = state_dir.path().to_path_buf();
    let output = tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut child = Command::new(LAYR0_BIN)
            .args(["mcp", "--socket", &sock_str])
            .env("HOME", &fake_home_path)
            .env("LAYR0_STATE_DIR", &state_dir_path)
            .env_remove("LAYR0_CONFIG_DIR")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn layr0 mcp");

        {
            let stdin = child.stdin.as_mut().unwrap();
            let reqs = [
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": { "name": "regression-test", "version": "0.1" }
                    }
                }),
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "layr0_connect_relay",
                        "arguments": { "relay_url": "https://unapproved-relay.example.invalid" }
                    }
                }),
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "layr0_publish",
                        "arguments": {}
                    }
                }),
            ];
            for req in reqs {
                writeln!(stdin, "{req}").unwrap();
            }
            stdin.flush().unwrap();
        }
        drop(child.stdin.take());
        child.wait_with_output().expect("wait for layr0 mcp")
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "layr0 mcp exited non-zero: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    // 1. State-dir isolation: owner.lock MUST live in LAYR0_STATE_DIR, NOT fake_home!
    assert!(
        state_dir.path().join("owner.lock").exists(),
        "layr0 mcp must place owner.lock in LAYR0_STATE_DIR"
    );
    assert!(
        !fake_home.path().join(".config").join("layr0").exists(),
        "layr0 mcp must NEVER touch $HOME/.config/layr0 when LAYR0_STATE_DIR is set"
    );

    // 2. Daemon-backed layr0_connect_relay and layr0_publish must return accurate messages
    //    (never telling the user to call disabled `layr0_create_identity`).
    let stdout = String::from_utf8_lossy(&output.stdout);
    let responses: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line"))
        .collect();
    assert_eq!(
        responses.len(),
        3,
        "expected 3 JSON-RPC responses: {stdout}"
    );

    let relay_text = responses[1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert_eq!(responses[1]["result"]["isError"], serde_json::json!(true));
    assert!(
        relay_text.contains("policy_denied") && !relay_text.contains("layr0_create_identity"),
        "unexpected daemon-backed layr0_connect_relay message: {relay_text}"
    );

    let pub_text = responses[2]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert_eq!(responses[2]["result"]["isError"], serde_json::json!(true));
    assert!(
        pub_text.contains("layr0 publish") && !pub_text.contains("no identity loaded"),
        "unexpected daemon-backed layr0_publish message: {pub_text}"
    );

    daemon_handle.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn agent_sigterm_unlinks_sockets_cleanly() {
    let dir = TempDir::new().unwrap();
    let _id = setup_identity_with_policy(dir.path(), "");

    let mut child = Command::new(LAYR0_BIN)
        .args([
            "agent",
            "--state-dir",
            dir.path().to_str().unwrap(),
            "--accept-weak-custody",
        ])
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn layr0 agent");

    let agent_sock = dir.path().join("agent.sock");
    let operator_sock = dir.path().join("operator.sock");

    // Wait until daemon is serving Status on agent.sock.
    let mut ready = false;
    for _ in 0..80 {
        if agent_sock.exists()
            && operator_sock.exists()
            && AgentClient::new(&agent_sock)
                .call(&AgentOp::Status)
                .await
                .is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "layr0 agent did not become ready in time");

    // Send SIGTERM (standard supervisor/launchd/systemd stop signal).
    let pid = child.id() as libc::pid_t;
    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    assert_eq!(rc, 0, "libc::kill(SIGTERM) failed");

    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .expect("wait for layr0 agent");
    assert!(
        status.success(),
        "layr0 agent must exit 0 on SIGTERM, got: {status}"
    );
    assert!(
        !agent_sock.exists(),
        "SIGTERM shutdown must unlink agent.sock"
    );
    assert!(
        !operator_sock.exists(),
        "SIGTERM shutdown must unlink operator.sock"
    );
}

#[tokio::test]
async fn publish_subcommand_validates_url_and_posts_did_jsonl() {
    use layr0::publish::resolve_publish_url;

    // 1. URL validation unit checks (fail closed on bad path, query, fragment, userinfo,
    //    host mismatch, or non-loopback plaintext http).
    let dir = TempDir::new().unwrap();
    let id = setup_identity_with_policy(dir.path(), "");
    let scid = id.did().split(':').nth(2).unwrap();
    assert_eq!(
        resolve_publish_url(id.did(), None, false).unwrap(),
        "https://example.test/agents/ops-test/did.jsonl"
    );
    assert_eq!(
        resolve_publish_url(id.did(), Some("https://example.test/v1/"), false).unwrap(),
        "https://example.test/v1/agents/ops-test/did.jsonl"
    );
    let bad_path_did = format!("did:webvh:{scid}:example.test:custom:foo");
    assert!(
        resolve_publish_url(&bad_path_did, None, false).is_err(),
        "non-/agents/<name> path must be rejected"
    );
    let userinfo_did = format!("did:webvh:{scid}:user@example.test:agents:ops-test");
    assert!(
        resolve_publish_url(&userinfo_did, None, false).is_err(),
        "derived did:webvh URL with embedded userinfo must be rejected"
    );
    assert!(
        resolve_publish_url(id.did(), Some("https://user:pass@example.test"), false).is_err(),
        "--directory URL with embedded credentials must be rejected"
    );
    assert!(
        resolve_publish_url(id.did(), Some("https://example.test?foo=bar"), false).is_err(),
        "--directory URL with query string must be rejected"
    );
    assert!(
        resolve_publish_url(id.did(), Some("https://example.test#frag"), false).is_err(),
        "--directory URL with fragment must be rejected"
    );
    assert!(
        resolve_publish_url(id.did(), Some("https://other.example"), false).is_err(),
        "--directory host mismatch must be rejected without --allow-directory-mismatch"
    );
    assert!(
        resolve_publish_url(id.did(), Some("http://127.0.0.1:8080"), false).is_err(),
        "loopback --directory host mismatch must be rejected without --allow-directory-mismatch or LAYR0_ALLOW_INSECURE=1"
    );
    assert_eq!(
        resolve_publish_url(id.did(), Some("http://127.0.0.1:8080"), true).unwrap(),
        "http://127.0.0.1:8080/agents/ops-test/did.jsonl"
    );
    assert!(
        resolve_publish_url(id.did(), Some("http://directory.layr0.dev"), true).is_err(),
        "non-loopback plaintext http:// directory override must be rejected"
    );

    // 2. End-to-end `layr0 publish` CLI test against local mock HTTP directory.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_did_jsonl = fs::read_to_string(dir.path().join("did.jsonl")).unwrap();
    let expected_did = id.did().to_string();

    let captured = std::sync::Arc::new(tokio::sync::Mutex::new(None));
    let captured_srv = std::sync::Arc::clone(&captured);
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut req_line = String::new();
        reader.read_line(&mut req_line).await.unwrap();
        let mut hdrs = HashMap::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vv = v.trim().to_string();
                if kl == "content-length" {
                    content_len = vv.parse().unwrap_or(0);
                }
                hdrs.insert(kl, vv);
            }
        }
        let mut body = vec![0u8; content_len];
        reader.read_exact(&mut body).await.unwrap();
        *captured_srv.lock().await = Some((req_line, hdrs, String::from_utf8(body).unwrap()));

        let resp_body = serde_json::json!({
            "ok": true,
            "did": expected_did,
            "latest_seq": 2,
            "version_id": "2-QmMockVersion"
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 201 Created\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        let mut s = reader.into_inner();
        s.write_all(resp.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
    });

    let state_dir_str = dir.path().to_str().unwrap().to_string();
    let dir_url = format!("http://{addr}");
    let out = tokio::task::spawn_blocking(move || {
        Command::new(LAYR0_BIN)
            .args([
                "publish",
                "--state-dir",
                &state_dir_str,
                "--directory",
                &dir_url,
                "--allow-directory-mismatch",
                "--json",
            ])
            .output()
            .expect("run layr0 publish")
    })
    .await
    .unwrap();

    server_task.await.unwrap();
    assert!(
        out.status.success(),
        "layr0 publish failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let json_out: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON output from layr0 publish --json");
    assert_eq!(json_out["ok"], serde_json::json!(true));
    assert_eq!(json_out["did"], serde_json::json!(id.did()));
    assert_eq!(json_out["status"], serde_json::json!(201));
    assert_eq!(json_out["latest_seq"], serde_json::json!(2));

    let (req_line, hdrs, body) = captured.lock().await.take().expect("captured publish POST");
    assert!(
        req_line.starts_with("POST /agents/ops-test/did.jsonl HTTP/1.1"),
        "unexpected request line: {req_line}"
    );
    assert_eq!(
        hdrs.get("content-type").map(String::as_str),
        Some("application/jsonl+json")
    );
    assert_eq!(body, expected_did_jsonl);
}

#[tokio::test]
async fn content_addressed_scid_init_and_publish_subcommands() {
    use layr0::publish::resolve_publish_url;
    use layr0_sdk::webvh::ParsedWebvhDid;

    // 1. `layr0 init --directory https://example.test --scid-path` creates did:webvh:<scid>:example.test:dids:<scid>.
    let dir = TempDir::new().unwrap();
    let state_dir_str = dir.path().to_str().unwrap().to_string();
    let init_out = Command::new(LAYR0_BIN)
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .args([
            "init",
            "--state-dir",
            &state_dir_str,
            "--directory",
            "https://example.test",
            "--scid-path",
            "--accept-weak-custody",
            "--json",
        ])
        .output()
        .expect("run layr0 init --scid-path");
    assert!(
        init_out.status.success(),
        "layr0 init --scid-path failed: stderr={}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init_out.stdout).unwrap();
    let did = init_json["did"].as_str().unwrap().to_string();
    let parsed = ParsedWebvhDid::parse(&did).expect("valid did:webvh");
    assert_eq!(parsed.host_encoded, "example.test");
    assert_eq!(
        parsed.path_segments,
        vec!["dids".to_string(), parsed.scid.clone()]
    );
    assert_eq!(
        resolve_publish_url(&did, None, false).unwrap(),
        format!("https://example.test/dids/{}/did.jsonl", parsed.scid)
    );

    // 2. Omitting --name with --directory also defaults to content-addressed /dids/<scid>.
    let dir2 = TempDir::new().unwrap();
    let init_out2 = Command::new(LAYR0_BIN)
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .args([
            "init",
            "--state-dir",
            dir2.path().to_str().unwrap(),
            "--directory",
            "https://example.test",
            "--accept-weak-custody",
            "--json",
        ])
        .output()
        .expect("run layr0 init --directory");
    assert!(
        init_out2.status.success(),
        "layr0 init --directory failed: stderr={}",
        String::from_utf8_lossy(&init_out2.stderr)
    );
    let init_json2: serde_json::Value = serde_json::from_slice(&init_out2.stdout).unwrap();
    let parsed2 = ParsedWebvhDid::parse(init_json2["did"].as_str().unwrap()).unwrap();
    assert_eq!(
        parsed2.path_segments,
        vec!["dids".to_string(), parsed2.scid.clone()]
    );

    // 3. End-to-end `layr0 publish` posts to `/dids/<scid>/did.jsonl`.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_did_jsonl = fs::read_to_string(dir.path().join("did.jsonl")).unwrap();
    let expected_did = did.clone();

    let captured = std::sync::Arc::new(tokio::sync::Mutex::new(None));
    let captured_srv = std::sync::Arc::clone(&captured);
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut req_line = String::new();
        reader.read_line(&mut req_line).await.unwrap();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let mut body = vec![0u8; content_len];
        reader.read_exact(&mut body).await.unwrap();
        *captured_srv.lock().await = Some((req_line, String::from_utf8(body).unwrap()));

        let resp_body = serde_json::json!({
            "ok": true,
            "did": expected_did,
            "latest_seq": 2,
            "version_id": "2-QmMockScidVersion"
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 201 Created\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        let mut s = reader.into_inner();
        s.write_all(resp.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
    });

    let dir_url = format!("http://{addr}");
    let out = tokio::task::spawn_blocking(move || {
        Command::new(LAYR0_BIN)
            .args([
                "publish",
                "--state-dir",
                &state_dir_str,
                "--directory",
                &dir_url,
                "--allow-directory-mismatch",
                "--json",
            ])
            .output()
            .expect("run layr0 publish for /dids/<scid>")
    })
    .await
    .unwrap();

    server_task.await.unwrap();
    assert!(
        out.status.success(),
        "layr0 publish failed for /dids/<scid>: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (req_line, body) = captured.lock().await.take().expect("captured POST");
    assert!(
        req_line.starts_with(&format!("POST /dids/{}/did.jsonl HTTP/1.1", parsed.scid)),
        "expected POST /dids/<scid>/did.jsonl, got: {req_line}"
    );
    assert_eq!(body, expected_did_jsonl);
}

#[tokio::test]
async fn issue_email_delegation_enforces_bound_mailbox_ttl_and_service_did() {
    use layr0_sdk::cose::{parse_cose, ParsedCose};

    const SVC_DID: &str = "did:webvh:QmMultiMailSvc:agents.multimail.dev";

    // 1. Default-deny when `allowed_mailboxes` is empty (even if service DID is configured).
    {
        let dir = TempDir::new().unwrap();
        let _id = setup_identity_with_policy(
            dir.path(),
            &format!("multimail_service_did = \"{SVC_DID}\"\n"),
        );
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let handle = daemon.spawn_serving().await.unwrap();
        let client = AgentClient::new(handle.socket_path());

        let start = std::time::Instant::now();
        let resp = client
            .call(&AgentOp::IssueEmailDelegation {
                mailbox: "alice@agents.multimail.dev".into(),
                ttl_secs: 300,
                service_did: None,
            })
            .await
            .unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "unbound mailbox in same-UID mode must deny immediately without parking"
        );
        assert!(
            matches!(resp, AgentResponse::Error { ref code, .. } if code == "policy_denied"),
            "empty allowed_mailboxes must default-deny IssueEmailDelegation, got: {resp:?}"
        );

        handle.shutdown().await;
    }

    // 2. Unconfigured `multimail_service_did` must fail closed even for a bound mailbox.
    {
        let dir = TempDir::new().unwrap();
        let _id = setup_identity_with_policy(
            dir.path(),
            "allowed_mailboxes = [\"alice@agents.multimail.dev\"]\n",
        );
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let handle = daemon.spawn_serving().await.unwrap();
        let client = AgentClient::new(handle.socket_path());

        let resp = client
            .call(&AgentOp::IssueEmailDelegation {
                mailbox: "alice@agents.multimail.dev".into(),
                ttl_secs: 300,
                service_did: None,
            })
            .await
            .unwrap();
        assert!(
            matches!(resp, AgentResponse::Error { ref code, .. } if code == "policy_denied"),
            "unconfigured multimail_service_did must deny IssueEmailDelegation, got: {resp:?}"
        );

        handle.shutdown().await;
    }

    // 3. Bound mailbox A allowed; unbound mailbox B, TTL > 86400, TTL == 0, and mismatched service_did denied!
    {
        let dir = TempDir::new().unwrap();
        let id = setup_identity_with_policy(
            dir.path(),
            &format!(
                r#"
allowed_mailboxes = ["alice@agents.multimail.dev"]
multimail_service_did = "{SVC_DID}"
max_ttl_secs = 86400
approval_timeout_secs = 30
"#
            ),
        );
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let handle = daemon.spawn_serving().await.unwrap();
        let client = AgentClient::new(handle.socket_path());

        // 3a. Unbound mailbox B -> denied immediately (no parking in same-UID mode).
        let start = std::time::Instant::now();
        let unbound = client
            .call(&AgentOp::IssueEmailDelegation {
                mailbox: "bob@agents.multimail.dev".into(),
                ttl_secs: 300,
                service_did: None,
            })
            .await
            .unwrap();
        assert!(start.elapsed() < Duration::from_secs(3));
        assert!(
            matches!(unbound, AgentResponse::Error { ref code, .. } if code == "policy_denied"),
            "mailbox B must be denied when only mailbox A is bound: {unbound:?}"
        );

        // 3b. TTL == 0 and TTL > 86_400 -> denied.
        for bad_ttl in [0u64, 86_401u64] {
            let resp = client
                .call(&AgentOp::IssueEmailDelegation {
                    mailbox: "alice@agents.multimail.dev".into(),
                    ttl_secs: bad_ttl,
                    service_did: None,
                })
                .await
                .unwrap();
            assert!(
                matches!(resp, AgentResponse::Error { ref code, .. } if code == "policy_denied"),
                "ttl={bad_ttl} must be denied: {resp:?}"
            );
        }

        // 3c. Mismatched service_did -> denied.
        let bad_aud = client
            .call(&AgentOp::IssueEmailDelegation {
                mailbox: "alice@agents.multimail.dev".into(),
                ttl_secs: 300,
                service_did: Some("did:webvh:QmAttacker:evil.test".into()),
            })
            .await
            .unwrap();
        assert!(
            matches!(bad_aud, AgentResponse::Error { ref code, .. } if code == "policy_denied"),
            "mismatched service_did must be denied: {bad_aud:?}"
        );

        // 3d. Positive: bound mailbox A issues pure ML-DSA-65 COSE_Sign1 -49 delegation!
        let ok_resp = client
            .call(&AgentOp::IssueEmailDelegation {
                mailbox: "ALICE@Agents.MultiMail.Dev".into(),
                ttl_secs: 3600,
                service_did: None,
            })
            .await
            .unwrap();
        let cose_bytes = match ok_resp {
            AgentResponse::DelegationIssued {
                cose_bytes,
                dual_signed,
            } => {
                assert!(
                    !dual_signed,
                    "IssueEmailDelegation MUST issue pure ML-DSA-65 COSE_Sign1 (dual_signed=false)"
                );
                cose_bytes
            }
            other => panic!("expected DelegationIssued, got {other:?}"),
        };

        assert!(
            matches!(parse_cose(&cose_bytes).unwrap(), ParsedCose::Sign1(_)),
            "email delegation must be pure COSE_Sign1 -49 (not COSE_Sign)"
        );

        let issuer_keys = IssuerKeySet {
            mldsa65: Some(id.mldsa65_public_key().clone()),
            ed25519: None,
        };
        let mut trusted_roots = HashSet::new();
        trusted_roots.insert(id.did().to_string());
        let verified = verify_delegation_chain_v2(
            &cose_bytes,
            &HashMap::new(),
            &|_| Some(issuer_keys.clone()),
            &trusted_roots,
            Some(SVC_DID),
            Some(id.did()),
            &PolicyContext {
                from: Some("alice@agents.multimail.dev".into()),
            },
            Utc::now().timestamp() as u64,
            None,
        )
        .expect("pure ML-DSA-65 email delegation must verify via verify_delegation_chain_v2");
        assert!(verified.verified_mldsa65());
        assert!(!verified.verified_ed25519());
        assert_eq!(verified.payload().cmd, "/email/send");
        assert_eq!(verified.payload().aud, SVC_DID);
        assert_eq!(verified.enforced_from(), Some("alice@agents.multimail.dev"));

        // Verify audit.jsonl captured both denied and allowed IssueEmailDelegation attempts!
        let audit = AuditLog::read_all(&dir.path().join("audit.jsonl")).unwrap();
        assert!(audit
            .iter()
            .any(|e| e.op == "issue_email_delegation" && e.decision == "denied_policy"));
        assert!(audit
            .iter()
            .any(|e| e.op == "issue_email_delegation" && e.decision == "allowed"));

        handle.shutdown().await;
    }
}

#[tokio::test]
async fn proxy_strips_caller_layr0_session_and_injects_sticky_covered_ulid() {
    let dir = TempDir::new().unwrap();
    let id = setup_identity_with_policy(dir.path(), "allowed_http_hosts = [\"127.0.0.1\"]\n");

    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let daemon_handle = daemon.spawn_serving().await.unwrap();

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let captured =
        std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<Vec<(String, String)>>::new()));
    let captured_srv = std::sync::Arc::clone(&captured);

    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = target_listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut req_line = String::new();
            reader.read_line(&mut req_line).await.unwrap();
            let mut hdrs = Vec::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    hdrs.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                }
            }
            captured_srv.lock().await.push(hdrs);
            let mut s = reader.into_inner();
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await
                .unwrap();
            s.flush().await.unwrap();
        }
    });

    let proxy = spawn_proxy(ProxyConfig {
        listen_addr: "127.0.0.1:0".into(),
        client: AgentClient::new(daemon_handle.socket_path()),
        upgrade_to_https: false,
        signature_agent_url: None,
        auth_token: None,
    })
    .await
    .unwrap();
    let token = proxy.auth_token().to_string();
    let target_url = format!("http://{target_addr}/v2/mailboxes/alice@example.test/messages");

    // Two separate proxy requests carrying spoofed `Layr0-Session` and `Layr0-DID` headers!
    for spoofed_session in ["01JFORGEDCLEAN000000000001", "01JFORGEDCLEAN000000000002"] {
        let mut c = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req = format!(
            "GET {target_url} HTTP/1.1\r\n\
             Host: {target_addr}\r\n\
             Proxy-Authorization: Bearer {token}\r\n\
             Layr0-Session: {spoofed_session}\r\n\
             Layr0-DID: did:webvh:QmSpoofed:evil.test\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200 OK"));
    }

    server_task.await.unwrap();
    let all = captured.lock().await;
    assert_eq!(all.len(), 2);

    let issuer_keys = IssuerKeySet {
        mldsa65: Some(id.mldsa65_public_key().clone()),
        ed25519: id
            .legacy_ed25519_public_bytes()
            .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok()),
    };

    let mut seen_sessions = Vec::new();
    for (idx, req_hdrs) in all.iter().enumerate() {
        let sessions: Vec<&str> = req_hdrs
            .iter()
            .filter(|(k, _)| k == "layr0-session")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(
            sessions.len(),
            1,
            "case {idx}: must emit exactly one daemon-owned Layr0-Session, got: {sessions:?}"
        );
        let session = sessions[0];
        assert!(
            layr0::agent::is_valid_ulid(session),
            "Layr0-Session must be canonical ULID: {session}"
        );
        assert!(
            !session.contains("FORGED"),
            "caller-supplied Layr0-Session MUST be stripped"
        );
        seen_sessions.push(session.to_string());

        let dids: Vec<&str> = req_hdrs
            .iter()
            .filter(|(k, _)| k == "layr0-did")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(dids, vec![id.did()]);

        let map: HashMap<&str, &str> = req_hdrs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let req_comp = HttpRequestComponents::new("GET", &target_url)
            .with_header("content-digest", map["content-digest"])
            .with_header("date", map["date"])
            .with_header("layr0-did", id.did())
            .with_header("layr0-session", session);
        let verified = verify_http_request(
            &req_comp,
            b"",
            map["signature-input"],
            map["signature"],
            &issuer_keys,
            Utc::now().timestamp() as u64,
            true,
        )
        .expect("daemon-signed request covering layr0-did + layr0-session must verify");
        assert!(verified.sig2_verified());
    }

    // Anti-taint-washing invariant: both requests from the same client UID share the EXACT SAME ULID!
    assert_eq!(
        seen_sessions[0], seen_sessions[1],
        "daemon must keep ULID layr0-session sticky across reconnects to prevent taint washing"
    );

    proxy.shutdown().await;
    daemon_handle.shutdown().await;
}

#[tokio::test]
async fn issue_email_delegation_parks_only_with_isolated_operator_and_rejects_unknown_fields() {
    use layr0::agent::socket::PeerCredentials;
    use layr0::agent::SocketChannel;
    use layr0_sdk::httpsig::{parse_signature_input, HTTPSIG_MAX_REQUEST_TTL_SECS};

    const SVC_DID: &str = "did:webvh:QmMultiMailSvc:agents.multimail.dev";

    let dir = TempDir::new().unwrap();
    #[cfg(unix)]
    let daemon_uid = unsafe { libc::geteuid() };
    #[cfg(not(unix))]
    let daemon_uid = 0u32;
    let client_uid = daemon_uid.saturating_add(1000);

    let _id = setup_identity_with_policy(
        dir.path(),
        &format!(
            r#"
allowed_uids = [{client_uid}]
operator_uids = [{daemon_uid}]
allowed_http_hosts = ["api.agents.multimail.dev"]
allowed_mailboxes = ["alice@agents.multimail.dev"]
multimail_service_did = "{SVC_DID}"
approval_timeout_secs = 5
"#
        ),
    );

    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    assert!(
        daemon.has_isolated_operator(),
        "disjoint allowed_uids and operator_uids must enable isolated operator mode"
    );

    let client_creds = PeerCredentials {
        pid: 4242,
        uid: client_uid,
        gid: client_uid,
    };
    let op_creds = PeerCredentials {
        pid: 9999,
        uid: daemon_uid,
        gid: daemon_uid,
    };

    // 1. Unknown fields on IssueEmailDelegation CBOR fail closed (`deny_unknown_fields`).
    let mut bad_cbor = Vec::new();
    let bad_map = serde_json::json!({
        "op": "issue_email_delegation",
        "mailbox": "alice@agents.multimail.dev",
        "ttl_secs": 300,
        "cmd": "/admin/root"
    });
    ciborium::into_writer(&bad_map, &mut bad_cbor).unwrap();
    assert!(
        ciborium::from_reader::<AgentOp, _>(bad_cbor.as_slice()).is_err(),
        "IssueEmailDelegation must reject unknown smuggled fields"
    );

    // 2. SignHttpRequest clamps excessive ttl_secs to <= 300s (MultiMail v2 R-O1).
    let signed = daemon
        .handle_op_on_channel(
            SocketChannel::Agent,
            client_creds,
            AgentOp::SignHttpRequest {
                method: "GET".into(),
                target_uri: "https://api.agents.multimail.dev/v2/mailboxes/alice@agents.multimail.dev/messages".into(),
                body: Vec::new(),
                ttl_secs: Some(99_999),
                signature_agent_url: None,
            },
        )
        .await;
    match signed {
        AgentResponse::SignedHttpRequest {
            signature_input,
            session_id,
            ..
        } => {
            assert!(layr0::agent::is_valid_ulid(&session_id));
            let parsed = parse_signature_input(&signature_input).unwrap();
            let sig2 = parsed.get("sig2").expect("sig2");
            assert!(
                sig2.expires.unwrap() - sig2.created.unwrap() <= HTTPSIG_MAX_REQUEST_TTL_SECS,
                "SignHttpRequest must clamp TTL to <= 300s"
            );
        }
        other => panic!("expected SignedHttpRequest, got {other:?}"),
    }

    // 3. With isolated operator, unbound mailbox parks and releases ONLY upon operator approval!
    let daemon_req = std::sync::Arc::clone(&daemon);
    let parked_task = tokio::spawn(async move {
        daemon_req
            .handle_op_on_channel(
                SocketChannel::Agent,
                client_creds,
                AgentOp::IssueEmailDelegation {
                    mailbox: "bob@agents.multimail.dev".into(),
                    ttl_secs: 600,
                    service_did: None,
                },
            )
            .await
    });

    let approval_id = loop {
        tokio::time::sleep(Duration::from_millis(25)).await;
        if let AgentResponse::Status {
            pending_approvals, ..
        } = daemon
            .handle_op_on_channel(SocketChannel::Operator, op_creds, AgentOp::Status)
            .await
        {
            if let Some(first) = pending_approvals.first() {
                break first.split(':').next().unwrap().trim().to_string();
            }
        }
    };

    let approve_resp = daemon
        .handle_op_on_channel(
            SocketChannel::Operator,
            op_creds,
            AgentOp::Approve {
                approval_id,
                allow: true,
                operator_secret: None,
            },
        )
        .await;
    assert!(matches!(
        approve_resp,
        AgentResponse::Approved { allow: true, .. }
    ));

    let unparked = parked_task.await.unwrap();
    assert!(
        matches!(
            unparked,
            AgentResponse::DelegationIssued {
                dual_signed: false,
                ..
            }
        ),
        "isolated operator approval must release parked unbound mailbox delegation as pure ML-DSA-65, got: {unparked:?}"
    );
}
