//! End-to-end live integration tests for `layr0-delegation-v1` & `layr0-approval-v1`
//! wired into `layr0 agent` custody daemon and `layr0-mcp` messaging/email flows.
//!
//! Covers:
//! 1. Multi-hop `layr0-delegation-v1` + `layr0-approval-v1` verified end-to-end over
//!    real `AgentDaemon` + `SocketDaemonBridge` + `layr0_verify_delegation` /
//!    `layr0_verify_approval` MCP tools against a live local `did:webvh` HTTP server.
//! 2. Forged signature with a valid nonce does NOT consume or poison the nonce store.
//! 3. Replay of a consumed `approval.nonce` is rejected both immediately and ACROSS
//!    a full `AgentDaemon` restart (`approval_nonces.cbor`, mode `0600`).
//! 4. Deactivated owner `did:webvh` log fails closed immediately (live & inline/local
//!    precedence — never overridden by cached keys or stale inline logs).
//! 5. Empty `trusted_owner_roots` and untrusted root DIDs fail closed (`UNTRUSTED_ROOT`).
//! 6. Wire v2 UDP + `sealed-pq-v1` relay peer messaging: backward-compatible plain
//!    messages, local read-only `<state_dir>/owner_delegation.json` attachment,
//!    explicit `owner_delegation` + `owner_approval` attachment, automatic inbound
//!    verification, replay rejection, and smuggled `owner_auth` rejection.
//! 7. `email_send` backward compatibility (no delegation keys when omitted), explicit
//!    and custody-dir `owner_delegation` / `owner_approval` forwarding to MultiMail v2
//!    HTTP mock, and `email_read` automatic verification inside `untrusted_peer_data`.

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::prelude::*;
use chrono::Utc;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use layr0::agent::approval_nonce::APPROVAL_NONCES_FILENAME;
use layr0::agent::ops::{AgentOp, AgentResponse};
use layr0::agent::owner_auth::{
    AUTHORIZED_MESSAGE_ENVELOPE_V1, DID_LOGS_DIRNAME, OWNER_DELEGATION_FILENAME,
};
use layr0::agent::socket::AgentClient;
use layr0::agent::{AgentDaemon, AgentDaemonConfig};
use layr0::custody::{CustodyIdentity, InitIdentityOptions, StateDirLock};
use layr0::mcp::SocketDaemonBridge;
use layr0_core::identity::{MlDsa65KeyPair, SigningIdentity};
use layr0_mcp::tools::{handle_tool_call, AgentState, DaemonBridge};
use layr0_relay::config::RelayConfig;
use layr0_relay::RelayServer;
use layr0_sdk::delegation_v1::{
    compute_action_digest_v1, compute_delegation_digest_v1, sign_approval_v1, sign_delegation_v1,
    DelegationScopeV1, UnsignedApprovalV1, UnsignedDelegationV1,
};
use layr0_sdk::webvh::{compute_jcs_entry_hash, create_initial_entry, PreRotatedUpdateKey};

const SVC_DID: &str = "did:webvh:QmMultiMailService:agents.multimail.dev";
const BOUND_MAILBOX: &str = "agent@agents.multimail.dev";

/// Serialize tests in this binary that mutate the process-global `LAYR0_MULTIMAIL_URL` env var
/// so `cargo test --workspace` (parallel by default in CI) never races on the mock HTTP URL.
static MULTIMAIL_URL_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct MockWebvhActor {
    did: String,
    kp: MlDsa65KeyPair,
    kp_rotated: MlDsa65KeyPair,
    path: String,
    active_jsonl: String,
    rotated_jsonl: String,
    deactivated_jsonl: String,
}

fn create_webvh_actor(seed: [u8; 32], host_encoded: &str, path_segment: &str) -> MockWebvhActor {
    let kp = MlDsa65KeyPair::from_seed(&seed).expect("seed ML-DSA-65");
    let mut rotated_seed = seed;
    rotated_seed[0] ^= 0xFF;
    rotated_seed[31] ^= 0xA5;
    let kp_rotated = MlDsa65KeyPair::from_seed(&rotated_seed).expect("rotated ML-DSA-65");
    let template = format!("did:webvh:{{SCID}}:{host_encoded}:{path_segment}");
    let state = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": template,
        "verificationMethod": [{
            "id": format!("{template}#mldsa-1"),
            "type": "Multikey",
            "controller": template,
            "publicKeyMultibase": kp.public_key().to_multibase()
        }],
        "assertionMethod": [format!("{template}#mldsa-1")]
    });
    let k2_id = SigningIdentity::generate();
    let k2_copy_deact = SigningIdentity::from_base64(&k2_id.signing_key_base64()).unwrap();
    let k2_copy_rot = SigningIdentity::from_base64(&k2_id.signing_key_base64()).unwrap();
    let k2 = PreRotatedUpdateKey::from_signing_identity(k2_id);
    let (did, entry1, _) = create_initial_entry(
        &state,
        PreRotatedUpdateKey::generate(),
        &k2,
        "2025-01-01T00:00:00Z",
        false,
        None,
    )
    .expect("create initial did:webvh entry");

    let k2_sign_deact = PreRotatedUpdateKey::from_signing_identity(k2_copy_deact);
    let mut deact = json!({
        "versionId": entry1.version_id,
        "versionTime": "2025-01-01T00:01:00Z",
        "parameters": {
            "updateKeys": [k2_sign_deact.multikey()],
            "deactivated": true
        },
        "state": entry1.state
    });
    let eh = compute_jcs_entry_hash(&deact).unwrap();
    deact["versionId"] = json!(format!("2-{eh}"));
    let proof = k2_sign_deact
        .consume_to_sign(&deact, "2025-01-01T00:01:00Z")
        .unwrap();
    deact["proof"] = json!([proof]);

    // Entry 2 variant: active key rotation replacing `#mldsa-1` with `#mldsa-2` (`kp_rotated`).
    let k2_sign_rot = PreRotatedUpdateKey::from_signing_identity(k2_copy_rot);
    let k3 = PreRotatedUpdateKey::generate();
    let rotated_state = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#mldsa-2"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": kp_rotated.public_key().to_multibase()
        }],
        "assertionMethod": [format!("{did}#mldsa-2")]
    });
    let mut rot = json!({
        "versionId": entry1.version_id,
        "versionTime": "2025-01-01T00:01:00Z",
        "parameters": {
            "updateKeys": [k2_sign_rot.multikey()],
            "nextKeyHashes": [k3.next_key_hash()]
        },
        "state": rotated_state
    });
    let rot_eh = compute_jcs_entry_hash(&rot).unwrap();
    rot["versionId"] = json!(format!("2-{rot_eh}"));
    let rot_proof = k2_sign_rot
        .consume_to_sign(&rot, "2025-01-01T00:01:00Z")
        .unwrap();
    rot["proof"] = json!([rot_proof]);

    let active_jsonl = serde_json::to_string(&entry1).unwrap();
    let rotated_jsonl = format!("{active_jsonl}\n{}", serde_json::to_string(&rot).unwrap());
    let deactivated_jsonl = format!("{active_jsonl}\n{}", serde_json::to_string(&deact).unwrap());

    MockWebvhActor {
        did,
        kp,
        kp_rotated,
        path: format!("/{path_segment}/did.jsonl"),
        active_jsonl,
        rotated_jsonl,
        deactivated_jsonl,
    }
}

/// Spawn a mutable local HTTP `did:webvh` mock server serving `path -> did.jsonl` and counting hits.
async fn spawn_counting_mock_did_server(
    routes: Arc<RwLock<HashMap<String, String>>>,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let routes = Arc::clone(&routes);
            let hits_req = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                hits_req.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.is_err() {
                    return;
                }
                let path = req_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_string();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                let body = routes.read().unwrap().get(&path).cloned();
                let resp = match body {
                    Some(b) => format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/jsonl+json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{b}",
                        b.len()
                    ),
                    None => "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        .to_string(),
                };
                let mut s = reader.into_inner();
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            });
        }
    });
    (addr, hits, task)
}

/// Spawn a mutable local HTTP `did:webvh` mock server serving `path -> did.jsonl`.
async fn spawn_mock_did_server(
    routes: Arc<RwLock<HashMap<String, String>>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let (addr, _hits, task) = spawn_counting_mock_did_server(routes).await;
    (addr, task)
}

fn setup_daemon_identity_with_host(
    dir: &Path,
    host: &str,
    name: &str,
    policy_toml: &str,
) -> CustodyIdentity {
    std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
    let lock = StateDirLock::acquire(dir).expect("acquire lock");
    let opts = InitIdentityOptions {
        host: host.to_string(),
        path_segments: vec!["agents".to_string(), name.to_string()],
        with_legacy_ed25519: true,
        accept_weak_custody: true,
        force: true,
        allowed_client_uids: Vec::new(),
    };
    let id = CustodyIdentity::create_and_persist(&lock, &opts).expect("create identity");
    fs::write(dir.join("policy.toml"), policy_toml).expect("write policy.toml");
    id
}

fn setup_daemon_identity(dir: &Path, name: &str, policy_toml: &str) -> CustodyIdentity {
    setup_daemon_identity_with_host(dir, "directory.layr0.dev", name, policy_toml)
}

fn mcp_state_for_socket(socket_path: &Path) -> AgentState {
    layr0_sdk::install_pq_tls_provider();
    let bridge: Arc<dyn DaemonBridge> =
        Arc::new(SocketDaemonBridge::new(AgentClient::new(socket_path)));
    let mut state = AgentState::new(None, None).expect("AgentState");
    state.daemon_bridge = Some(bridge);
    state.wrap_untrusted_peer_data = true;
    state
}

fn now_unix() -> u64 {
    Utc::now().timestamp().max(0) as u64
}

/// Waits until the relay holds `sender`'s `session_setup` for `recipient`, so that the
/// recipient answers that handshake instead of starting its own at the same time.
async fn wait_for_session_setup(relay: &RelayServer, sender: &str, recipient: &str) {
    let store = &relay.state().store;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let (msgs, _) = store
            .list_messages(recipient.to_string(), 50, 4 * 1024 * 1024, 0)
            .await
            .unwrap();
        if msgs
            .iter()
            .any(|m| m.msg_type == "session_setup" && m.from == sender)
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "relay never received the session_setup from {sender}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn daemon_and_mcp_verify_multihop_delegation_and_approval_with_cross_restart_nonce_replay_and_forged_non_poisoning(
) {
    let routes = Arc::new(RwLock::new(HashMap::new()));
    let (did_addr, did_task) = spawn_mock_did_server(Arc::clone(&routes)).await;
    let host_enc = format!("127.0.0.1%3A{}", did_addr.port());

    let owner = create_webvh_actor([0x11; 32], &host_enc, "owner");
    let delegate = create_webvh_actor([0x22; 32], &host_enc, "delegate");
    {
        let mut r = routes.write().unwrap();
        r.insert(owner.path.clone(), owner.active_jsonl.clone());
        r.insert(delegate.path.clone(), delegate.active_jsonl.clone());
    }

    let state_dir = TempDir::new().unwrap();
    let policy = format!("trusted_owner_roots = [\"{}\"]\n", owner.did);
    let agent_id = setup_daemon_identity(state_dir.path(), "executor", &policy);

    let now = now_unix();
    // Root delegation: owner -> delegate (24h window, max $5,000 USD)
    let root_rec = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9A1".into(),
            issuer: owner.did.clone(),
            subject: delegate.did.clone(),
            scopes: vec![DelegationScopeV1 {
                capability: "deal:commit".into(),
                requires_approval: true,
                max_amount_minor: Some(500_000),
                currency: Some("USD".into()),
                max_per_hour: Some(10),
                max_per_day: Some(50),
            }],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap();
    let root_digest = compute_delegation_digest_v1(&root_rec);

    // Leaf delegation: delegate -> agent (attenuated to 1h window, max $2,500 USD)
    let leaf_rec = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9A2".into(),
            issuer: delegate.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: vec![DelegationScopeV1 {
                capability: "deal:commit".into(),
                requires_approval: true,
                max_amount_minor: Some(250_000),
                currency: Some("USD".into()),
                max_per_hour: Some(5),
                max_per_day: Some(20),
            }],
            not_before: now - 30,
            expires_at: now + 1800,
            prf: Some(root_digest),
        },
        &delegate.kp,
        true,
    )
    .unwrap();
    let leaf_digest = compute_delegation_digest_v1(&leaf_rec);

    let action_payload = json!({
        "deal_id": "deal-2026-001",
        "amount_minor": 125_000,
        "currency": "USD"
    });
    let action_digest = compute_action_digest_v1(&action_payload).unwrap();
    let valid_nonce = "nonce-valid-single-use-0001";

    let valid_approval = sign_approval_v1(
        &UnsignedApprovalV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9B1".into(),
            owner_did: owner.did.clone(),
            agent_did: agent_id.did().to_string(),
            delegation_digest: leaf_digest.clone(),
            action_kind: "deal:commit".into(),
            action_digest: action_digest.clone(),
            issued_at: now - 10,
            expires_at: now + 600,
            nonce: valid_nonce.into(),
        },
        &owner.kp,
        true,
    )
    .unwrap();

    // Tamper 1 byte of the ML-DSA-65 signature while keeping the exact valid_nonce.
    let mut forged_approval_val = valid_approval.to_json_value();
    let mut raw_sig = URL_SAFE_NO_PAD
        .decode(forged_approval_val["sig"]["value"].as_str().unwrap())
        .unwrap();
    raw_sig[0] ^= 0xFF;
    forged_approval_val["sig"]["value"] = json!(URL_SAFE_NO_PAD.encode(&raw_sig));

    let leaf_val = leaf_rec.to_json_value();
    let root_val = root_rec.to_json_value();
    let approval_val = valid_approval.to_json_value();

    // --- Boot 1 ---
    {
        let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let handle = daemon.spawn_serving().await.unwrap();
        let mut mcp = mcp_state_for_socket(handle.socket_path());

        // 1. Verify valid 2-hop delegation chain live over MCP -> daemon -> did:webvh HTTP server.
        let dlg_res = handle_tool_call(
            "layr0_verify_delegation",
            json!({
                "leaf": leaf_val,
                "parents": [root_val],
                "expected_subject": agent_id.did(),
            }),
            &mut mcp,
        )
        .await
        .expect("2-hop delegation must verify");
        assert_eq!(dlg_res["valid"], true);
        assert_eq!(dlg_res["depth"], 2);
        assert_eq!(dlg_res["root_owner_did"], owner.did);
        assert_eq!(dlg_res["subject_did"], agent_id.did());
        assert_eq!(dlg_res["leaf_digest"], leaf_digest);

        // 2. Forged signature with valid_nonce MUST fail with SIGNATURE_INVALID and MUST NOT poison/consume the nonce!
        let forged_err = handle_tool_call(
            "layr0_verify_approval",
            json!({
                "approval": forged_approval_val,
                "leaf": leaf_val,
                "parents": [root_val],
                "action_kind": "deal:commit",
                "action_payload": action_payload,
                "expected_agent_did": agent_id.did(),
                "action_amount_minor": 125_000,
                "action_currency": "USD",
            }),
            &mut mcp,
        )
        .await
        .expect_err("forged approval signature must fail closed");
        assert!(
            forged_err.contains("SIGNATURE_INVALID"),
            "expected SIGNATURE_INVALID, got: {forged_err}"
        );
        assert!(
            !state_dir.path().join(APPROVAL_NONCES_FILENAME).exists(),
            "forged approval must never write approval_nonces.cbor"
        );

        // 3. Genuine approval with the EXACT SAME valid_nonce MUST still succeed (proving non-poisoning)!
        let appr_res = handle_tool_call(
            "layr0_verify_approval",
            json!({
                "approval": approval_val,
                "leaf": leaf_val,
                "parents": [root_val],
                "action_kind": "deal:commit",
                "action_payload": action_payload,
                "expected_agent_did": agent_id.did(),
                "action_amount_minor": 125_000,
                "action_currency": "USD",
            }),
            &mut mcp,
        )
        .await
        .expect("genuine approval must verify after forged attempt");
        assert_eq!(appr_res["valid"], true);
        assert_eq!(appr_res["nonce"], valid_nonce);
        assert_eq!(appr_res["nonce_consumed"], true);
        assert_eq!(appr_res["action_digest"], action_digest);
        assert_eq!(appr_res["owner_did"], owner.did);

        // Verify 0600 permissions on approval_nonces.cbor.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(state_dir.path().join(APPROVAL_NONCES_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 4. Immediate replay MUST fail with REPLAYED_NONCE.
        let replay_err = handle_tool_call(
            "layr0_verify_approval",
            json!({
                "approval": approval_val,
                "leaf": leaf_val,
                "parents": [root_val],
                "action_kind": "deal:commit",
                "action_payload": action_payload,
                "expected_agent_did": agent_id.did(),
                "action_amount_minor": 125_000,
                "action_currency": "USD",
            }),
            &mut mcp,
        )
        .await
        .expect_err("immediate replay must be rejected");
        assert!(
            replay_err.contains("REPLAYED_NONCE"),
            "expected REPLAYED_NONCE, got: {replay_err}"
        );

        handle.shutdown().await;
    }

    // --- Boot 2 (Full Daemon Restart) ---
    {
        let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();
        let handle = daemon.spawn_serving().await.unwrap();
        let mut mcp = mcp_state_for_socket(handle.socket_path());

        // 5. Cross-restart replay of the consumed nonce MUST STILL fail closed with REPLAYED_NONCE!
        let restart_replay_err = handle_tool_call(
            "layr0_verify_approval",
            json!({
                "approval": approval_val,
                "leaf": leaf_val,
                "parents": [root_val],
                "action_kind": "deal:commit",
                "action_payload": action_payload,
                "expected_agent_did": agent_id.did(),
                "action_amount_minor": 125_000,
                "action_currency": "USD",
            }),
            &mut mcp,
        )
        .await
        .expect_err("cross-restart approval replay must be rejected");
        assert!(
            restart_replay_err.contains("REPLAYED_NONCE"),
            "expected REPLAYED_NONCE across restart, got: {restart_replay_err}"
        );

        handle.shutdown().await;
    }

    did_task.abort();
}

#[tokio::test]
async fn deactivated_owner_did_webvh_fails_closed_immediately_live_and_local_overrides_inline() {
    let routes = Arc::new(RwLock::new(HashMap::new()));
    let (did_addr, did_task) = spawn_mock_did_server(Arc::clone(&routes)).await;
    let host_enc = format!("127.0.0.1%3A{}", did_addr.port());

    let owner = create_webvh_actor([0x33; 32], &host_enc, "owner");
    routes
        .write()
        .unwrap()
        .insert(owner.path.clone(), owner.active_jsonl.clone());

    let state_dir = TempDir::new().unwrap();
    let policy = format!("trusted_owner_roots = [\"{}\"]\n", owner.did);
    let agent_id = setup_daemon_identity(state_dir.path(), "deact-bot", &policy);

    let now = now_unix();
    let leaf = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9C1".into(),
            issuer: owner.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.allow_insecure_local_relay = true;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let handle = daemon.spawn_serving().await.unwrap();
    let mut mcp = mcp_state_for_socket(handle.socket_path());

    // Active owner DID verifies live.
    let ok = handle_tool_call("layr0_verify_delegation", json!({ "leaf": leaf }), &mut mcp)
        .await
        .expect("active owner did:webvh must verify");
    assert_eq!(ok["valid"], true);

    // Owner deactivates their did:webvh log on the directory server!
    routes
        .write()
        .unwrap()
        .insert(owner.path.clone(), owner.deactivated_jsonl.clone());

    // Immediate re-verification on the SAME running daemon MUST fail closed (zero stale cache!).
    let err = handle_tool_call("layr0_verify_delegation", json!({ "leaf": leaf }), &mut mcp)
        .await
        .expect_err("deactivated live did:webvh must fail closed immediately");
    assert!(
        err.contains("UNKNOWN_ISSUER"),
        "expected UNKNOWN_ISSUER for deactivated owner, got: {err}"
    );

    // P1-1: By default (`allow_inline_did_logs = false`), caller-supplied inline did_logs MUST
    // be rejected fail-closed with INLINE_DID_LOGS_DISABLED!
    let inline_disabled_err = handle_tool_call(
        "layr0_verify_delegation",
        json!({
            "leaf": leaf,
            "did_logs": [owner.active_jsonl],
        }),
        &mut mcp,
    )
    .await
    .expect_err("inline did_logs must fail closed by default");
    assert!(
        inline_disabled_err.contains("INLINE_DID_LOGS_DISABLED"),
        "expected INLINE_DID_LOGS_DISABLED, got: {inline_disabled_err}"
    );

    // Operator-provisioned deactivated log in <state_dir>/did_logs/ ALSO fails closed even if
    // the live server were restored to active!
    routes
        .write()
        .unwrap()
        .insert(owner.path.clone(), owner.active_jsonl.clone());
    let did_logs_dir = state_dir.path().join(DID_LOGS_DIRNAME);
    fs::create_dir_all(&did_logs_dir).unwrap();
    fs::write(did_logs_dir.join("owner.jsonl"), &owner.deactivated_jsonl).unwrap();

    let local_deact_err =
        handle_tool_call("layr0_verify_delegation", json!({ "leaf": leaf }), &mut mcp)
            .await
            .expect_err("operator-pinned local deactivated log must fail closed");
    assert!(
        local_deact_err.contains("UNKNOWN_ISSUER"),
        "expected UNKNOWN_ISSUER, got: {local_deact_err}"
    );

    handle.shutdown().await;
    did_task.abort();
}

#[tokio::test]
async fn empty_and_untrusted_owner_roots_fail_closed_and_mcp_requires_daemon() {
    let owner = create_webvh_actor([0x44; 32], "owner.example.net", "owner");
    let other_owner = create_webvh_actor([0x55; 32], "other.example.net", "owner");
    let now = now_unix();

    // 1. Default policy (empty trusted_owner_roots) MUST fail closed!
    let empty_dir = TempDir::new().unwrap();
    let agent_id = setup_daemon_identity(empty_dir.path(), "empty-roots-bot", "");
    let leaf = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9D1".into(),
            issuer: owner.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    let mut cfg = AgentDaemonConfig::for_state_dir(empty_dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let handle = daemon.spawn_serving().await.unwrap();
    let mut mcp = mcp_state_for_socket(handle.socket_path());

    let empty_err = handle_tool_call(
        "layr0_verify_delegation",
        json!({ "leaf": leaf, "did_logs": [owner.active_jsonl] }),
        &mut mcp,
    )
    .await
    .expect_err("empty trusted_owner_roots must fail closed");
    assert!(
        empty_err.contains("UNTRUSTED_ROOT"),
        "expected UNTRUSTED_ROOT, got: {empty_err}"
    );
    handle.shutdown().await;

    // 2. Non-empty trusted_owner_roots containing only other_owner MUST reject owner!
    let mismatch_dir = TempDir::new().unwrap();
    let agent_id2 = setup_daemon_identity(
        mismatch_dir.path(),
        "mismatch-roots-bot",
        &format!("trusted_owner_roots = [\"{}\"]\n", other_owner.did),
    );
    let leaf2 = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9D2".into(),
            issuer: owner.did.clone(),
            subject: agent_id2.did().to_string(),
            scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    let mut cfg2 = AgentDaemonConfig::for_state_dir(mismatch_dir.path().to_path_buf());
    cfg2.accept_weak_custody = true;
    let daemon2 = AgentDaemon::start(cfg2).await.unwrap();
    let handle2 = daemon2.spawn_serving().await.unwrap();
    let mut mcp2 = mcp_state_for_socket(handle2.socket_path());

    let untrusted_err = handle_tool_call(
        "layr0_verify_delegation",
        json!({ "leaf": leaf2, "did_logs": [owner.active_jsonl] }),
        &mut mcp2,
    )
    .await
    .expect_err("untrusted root DID must fail closed");
    assert!(
        untrusted_err.contains("UNTRUSTED_ROOT"),
        "expected UNTRUSTED_ROOT, got: {untrusted_err}"
    );
    handle2.shutdown().await;

    // 3. MCP tools fail closed without custody daemon bridge.
    let mut no_daemon_state = AgentState::new(None, None).unwrap();
    let err = handle_tool_call(
        "layr0_verify_delegation",
        json!({ "leaf": leaf }),
        &mut no_daemon_state,
    )
    .await
    .expect_err("layr0_verify_delegation must fail closed without daemon");
    assert!(err.contains("custody daemon"), "unexpected error: {err}");
}

#[tokio::test]
async fn peer_messaging_wire_v2_and_sealed_pq_v1_auto_verify_and_stay_backward_compatible() {
    let routes = Arc::new(RwLock::new(HashMap::new()));
    let (did_addr, did_task) = spawn_mock_did_server(Arc::clone(&routes)).await;
    let host_enc = format!("127.0.0.1%3A{}", did_addr.port());

    let owner = create_webvh_actor([0x66; 32], &host_enc, "owner");
    routes
        .write()
        .unwrap()
        .insert(owner.path.clone(), owner.active_jsonl.clone());

    // Start real layr0-relay for sealed-pq-v1 delivery test.
    let relay_dir = TempDir::new().unwrap();
    let relay_cfg = RelayConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        db_path: relay_dir
            .path()
            .join("relay.db")
            .to_string_lossy()
            .into_owned(),
        sweep_interval_secs: 3_600,
        allow_insecure_local_did: true,
        ..RelayConfig::default()
    };
    let relay_srv = RelayServer::start(relay_cfg).await.expect("start relay");
    let relay_url = relay_srv.base_url();

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let alice_policy = format!(
        "trusted_owner_roots = [\"{}\"]\nallowed_relay_urls = [\"{relay_url}\"]\n",
        owner.did
    );
    let bob_policy = format!(
        "trusted_owner_roots = [\"{}\"]\nallowed_relay_urls = [\"{relay_url}\"]\n",
        owner.did
    );
    let alice_id =
        setup_daemon_identity_with_host(alice_dir.path(), &host_enc, "alice", &alice_policy);
    let bob_id = setup_daemon_identity_with_host(bob_dir.path(), &host_enc, "bob", &bob_policy);
    {
        let mut r = routes.write().unwrap();
        r.insert(
            "/agents/alice/did.jsonl".to_string(),
            fs::read_to_string(alice_dir.path().join("did.jsonl")).unwrap(),
        );
        r.insert(
            "/agents/bob/did.jsonl".to_string(),
            fs::read_to_string(bob_dir.path().join("did.jsonl")).unwrap(),
        );
    }

    let now = now_unix();
    let alice_dlg = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9E1".into(),
            issuer: owner.did.clone(),
            subject: alice_id.did().to_string(),
            scopes: vec![
                DelegationScopeV1::new("relay:message:*", false),
                DelegationScopeV1 {
                    capability: "deal:commit".into(),
                    requires_approval: true,
                    max_amount_minor: Some(100_000),
                    currency: Some("USD".into()),
                    max_per_hour: None,
                    max_per_day: None,
                },
            ],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap();
    let alice_dlg_digest = compute_delegation_digest_v1(&alice_dlg);
    let alice_dlg_val = alice_dlg.to_json_value();

    // Operator provisions read-only <alice_state_dir>/owner_delegation.json.
    fs::write(
        alice_dir.path().join(OWNER_DELEGATION_FILENAME),
        serde_json::to_vec_pretty(&alice_dlg_val).unwrap(),
    )
    .unwrap();

    // Start Alice & Bob custody daemons.
    let mut alice_cfg = AgentDaemonConfig::for_state_dir(alice_dir.path().to_path_buf());
    alice_cfg.accept_weak_custody = true;
    alice_cfg.allow_insecure_local_relay = true;
    alice_cfg.relay_url = Some(relay_url.clone());
    let alice_daemon = AgentDaemon::start(alice_cfg).await.unwrap();
    let alice_handle = alice_daemon.spawn_serving().await.unwrap();

    let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
    bob_cfg.accept_weak_custody = true;
    bob_cfg.allow_insecure_local_relay = true;
    bob_cfg.relay_url = Some(relay_url.clone());
    let bob_daemon = AgentDaemon::start(bob_cfg).await.unwrap();
    let bob_handle = bob_daemon.spawn_serving().await.unwrap();

    let mut alice_mcp = mcp_state_for_socket(alice_handle.socket_path());
    let mut bob_mcp = mcp_state_for_socket(bob_handle.socket_path());

    // Confirm Status reports has_owner_delegation=true on Alice and false on Bob.
    let alice_status = AgentClient::new(alice_handle.socket_path())
        .call(&AgentOp::Status)
        .await
        .unwrap();
    match alice_status {
        AgentResponse::Status {
            has_owner_delegation,
            trusted_owner_roots,
            ..
        } => {
            assert!(has_owner_delegation);
            assert_eq!(trusted_owner_roots, vec![owner.did.clone()]);
        }
        other => panic!("unexpected status: {other:?}"),
    }

    // Connect Alice <-> Bob over Wire v2 AND pin PQ keys for sealed-pq-v1!
    // Use the deterministic staggered `tokio::join!` handshake pattern (matching daemon_relay_v2.rs)
    // so Alice posts 0x07 first and Bob accepts it cleanly without simultaneous-open glare.
    let alice_x25519 = BASE64_STANDARD.encode(alice_id.x25519_public_bytes());
    let bob_x25519 = BASE64_STANDARD.encode(bob_id.x25519_public_bytes());
    let bob_mlkem = BASE64_STANDARD.encode(bob_id.mlkem768_public_bytes());
    let alice_mldsa = BASE64_STANDARD.encode(alice_id.mldsa65_public_key().as_bytes());

    let (alice_add_res, bob_add_res) = tokio::join!(
        handle_tool_call(
            "layr0_add_peer",
            json!({
                "peer_did": bob_id.did(),
                "peer_x25519_pub_b64": bob_x25519,
                "peer_mlkem768_pub_b64": bob_mlkem,
            }),
            &mut alice_mcp,
        ),
        async {
            wait_for_session_setup(&relay_srv, alice_id.did(), bob_id.did()).await;
            handle_tool_call(
                "layr0_add_peer",
                json!({
                    "peer_did": alice_id.did(),
                    "peer_x25519_pub_b64": alice_x25519,
                    "peer_mldsa65_pub_b64": alice_mldsa,
                }),
                &mut bob_mcp,
            )
            .await
        }
    );
    let alice_add = alice_add_res.expect("Alice layr0_add_peer");
    assert_eq!(alice_add["wire_version"], json!(2));
    let bob_add = bob_add_res.expect("Bob layr0_add_peer");
    assert_eq!(bob_add["wire_version"], json!(2));

    // 1. Backward compatibility: plain layr0_send without delegation arrives unchanged with NO owner_auth.
    handle_tool_call(
        "layr0_send",
        json!({
            "peer_did": bob_id.did(),
            "message": "plain-backward-compat",
        }),
        &mut alice_mcp,
    )
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(100)).await;
    let recv1 = handle_tool_call("layr0_receive", json!({}), &mut bob_mcp)
        .await
        .unwrap();
    let msgs1 = recv1["data"]["messages"].as_array().unwrap();
    assert_eq!(msgs1.len(), 1);
    assert_eq!(msgs1[0]["payload"], "plain-backward-compat");
    assert!(
        msgs1[0].get("owner_auth").is_none(),
        "plain message must not carry owner_auth: {}",
        msgs1[0]
    );

    // 2. Wire v2 message with `attach_owner_delegation: true` (reads local owner_delegation.json read-only).
    handle_tool_call(
        "layr0_send",
        json!({
            "peer_did": bob_id.did(),
            "message": "authorized-wire-v2-hello",
            "attach_owner_delegation": true,
        }),
        &mut alice_mcp,
    )
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(100)).await;
    let recv2 = handle_tool_call("layr0_receive", json!({}), &mut bob_mcp)
        .await
        .unwrap();
    let msgs2 = recv2["data"]["messages"].as_array().unwrap();
    assert_eq!(msgs2.len(), 1);
    assert_eq!(msgs2[0]["payload"], "authorized-wire-v2-hello");
    assert_eq!(msgs2[0]["owner_auth"]["valid"], true);
    assert_eq!(msgs2[0]["owner_auth"]["root_owner_did"], owner.did);
    assert_eq!(msgs2[0]["owner_auth"]["subject_did"], alice_id.did());

    // 3. `sealed-pq-v1` offline relay message with explicit `owner_delegation` + `owner_approval`.
    let deal_payload = json!({ "deal": "purchase-42", "amount_minor": 50_000, "currency": "USD" });
    let deal_digest = compute_action_digest_v1(&deal_payload).unwrap();
    let approval_val = sign_approval_v1(
        &UnsignedApprovalV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9E2".into(),
            owner_did: owner.did.clone(),
            agent_did: alice_id.did().to_string(),
            delegation_digest: alice_dlg_digest,
            action_kind: "deal:commit".into(),
            action_digest: deal_digest.clone(),
            issued_at: now - 10,
            expires_at: now + 600,
            nonce: "sealed-approval-nonce-0001".into(),
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    let deal_msg = deal_payload.to_string();
    let sent_sealed = handle_tool_call(
        "layr0_send",
        json!({
            "peer_did": bob_id.did(),
            "message": deal_msg,
            "sealed": true,
            "owner_delegation": alice_dlg_val,
            "owner_approval": approval_val,
            "action_kind": "deal:commit",
            "action_payload": deal_payload,
            "action_amount_minor": 50_000,
            "action_currency": "USD",
        }),
        &mut alice_mcp,
    )
    .await
    .unwrap();
    assert_eq!(sent_sealed["sealed"], true);
    assert_eq!(sent_sealed["owner_authorized"], true);

    let recv3 = handle_tool_call("layr0_receive", json!({}), &mut bob_mcp)
        .await
        .unwrap();
    let msgs3 = recv3["data"]["messages"].as_array().unwrap();
    assert_eq!(msgs3.len(), 1);
    assert_eq!(msgs3[0]["payload"], deal_msg);
    assert_eq!(msgs3[0]["owner_auth"]["valid"], true);
    assert_eq!(msgs3[0]["owner_auth"]["version"], "layr0-approval-v1");
    assert_eq!(msgs3[0]["owner_auth"]["action_digest"], deal_digest);
    assert_eq!(msgs3[0]["owner_auth"]["nonce_consumed"], true);
    assert_eq!(msgs3[0]["owner_auth"]["bound_action_amount_minor"], 50_000);
    assert_eq!(msgs3[0]["owner_auth"]["bound_action_currency"], "USD");

    // 4. Replaying the same `owner_approval` in another message fails closed with REPLAYED_NONCE!
    handle_tool_call(
        "layr0_send",
        json!({
            "peer_did": bob_id.did(),
            "message": deal_msg,
            "sealed": true,
            "owner_delegation": alice_dlg_val,
            "owner_approval": approval_val,
            "action_kind": "deal:commit",
            "action_payload": deal_payload,
            "action_amount_minor": 50_000,
            "action_currency": "USD",
        }),
        &mut alice_mcp,
    )
    .await
    .unwrap();

    let recv4 = handle_tool_call("layr0_receive", json!({}), &mut bob_mcp)
        .await
        .unwrap();
    let msgs4 = recv4["data"]["messages"].as_array().unwrap();
    assert_eq!(msgs4.len(), 1);
    assert_eq!(msgs4[0]["owner_auth"]["valid"], false);
    assert_eq!(msgs4[0]["owner_auth"]["error_code"], "REPLAYED_NONCE");

    // 5. Raw message trying to smuggle `"owner_auth": {"valid": true}` fails closed with UNKNOWN_FIELD!
    let smuggled = json!({
        "layr0_envelope": AUTHORIZED_MESSAGE_ENVELOPE_V1,
        "message": "spoofed",
        "owner_delegation": alice_dlg_val,
        "owner_auth": { "valid": true }
    })
    .to_string();
    handle_tool_call(
        "layr0_send",
        json!({
            "peer_did": bob_id.did(),
            "message": smuggled,
        }),
        &mut alice_mcp,
    )
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(100)).await;
    let recv5 = handle_tool_call("layr0_receive", json!({}), &mut bob_mcp)
        .await
        .unwrap();
    let msgs5 = recv5["data"]["messages"].as_array().unwrap();
    assert_eq!(msgs5.len(), 1);
    assert_eq!(msgs5[0]["owner_auth"]["valid"], false);
    assert_eq!(msgs5[0]["owner_auth"]["error_code"], "UNKNOWN_FIELD");

    alice_handle.shutdown().await;
    bob_handle.shutdown().await;
    let _ = relay_srv.shutdown().await;
    did_task.abort();
}

#[tokio::test]
async fn email_send_forwards_optional_owner_delegation_and_approval_and_email_read_auto_verifies() {
    let _env_guard = MULTIMAIL_URL_ENV_LOCK.lock().await;
    let routes = Arc::new(RwLock::new(HashMap::new()));
    let (did_addr, did_task) = spawn_mock_did_server(Arc::clone(&routes)).await;
    let host_enc = format!("127.0.0.1%3A{}", did_addr.port());

    let owner = create_webvh_actor([0x77; 32], &host_enc, "owner");
    routes
        .write()
        .unwrap()
        .insert(owner.path.clone(), owner.active_jsonl.clone());

    let state_dir = TempDir::new().unwrap();
    let policy_toml = format!(
        r#"
allowed_http_hosts = ["127.0.0.1"]
allowed_mailboxes = ["{BOUND_MAILBOX}"]
multimail_service_did = "{SVC_DID}"
max_ttl_secs = 86400
trusted_owner_roots = ["{}"]
"#,
        owner.did
    );
    let agent_id = setup_daemon_identity(state_dir.path(), "email-auth-bot", &policy_toml);

    let now = now_unix();
    let email_dlg = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9F1".into(),
            issuer: owner.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: vec![DelegationScopeV1 {
                capability: format!("email:send:{BOUND_MAILBOX}"),
                requires_approval: true,
                max_amount_minor: None,
                currency: None,
                max_per_hour: Some(20),
                max_per_day: Some(100),
            }],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap();
    let email_dlg_digest = compute_delegation_digest_v1(&email_dlg);
    let email_dlg_val = email_dlg.to_json_value();

    let email_action_digest = compute_action_digest_v1(&json!({
        "from": BOUND_MAILBOX,
        "to": ["partner@example.test"],
        "subject": "Approved contract"
    }))
    .unwrap();
    let email_appr_val = sign_approval_v1(
        &UnsignedApprovalV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9F2".into(),
            owner_did: owner.did.clone(),
            agent_did: agent_id.did().to_string(),
            delegation_digest: email_dlg_digest,
            action_kind: "email:send".into(),
            action_digest: email_action_digest,
            issued_at: now - 10,
            expires_at: now + 600,
            nonce: "email-approval-nonce-0001".into(),
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    // Provision local read-only owner_delegation.json for attach_owner_delegation=true test.
    fs::write(
        state_dir.path().join(OWNER_DELEGATION_FILENAME),
        serde_json::to_vec_pretty(&email_dlg_val).unwrap(),
    )
    .unwrap();

    let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.allow_insecure_local_relay = true;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let handle = daemon.spawn_serving().await.unwrap();

    // Mock MultiMail v2 HTTP server capturing 3 POSTs + 1 GET (email_read with owner_delegation).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let mock_url = format!("http://{mock_addr}");
    std::env::set_var("LAYR0_MULTIMAIL_URL", &mock_url);

    let captured_posts = Arc::new(tokio::sync::Mutex::new(Vec::<Value>::new()));
    let captured_srv = Arc::clone(&captured_posts);
    let dlg_for_read = email_dlg_val.clone();
    let agent_did_for_read = agent_id.did().to_string();

    let server_task = tokio::spawn(async move {
        for _ in 0..4 {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut req_line = String::new();
            reader.read_line(&mut req_line).await.unwrap();
            let method = req_line.split_whitespace().next().unwrap().to_string();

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
            if content_len > 0 {
                reader.read_exact(&mut body).await.unwrap();
            }

            let (status_line, resp_json) = if method == "POST" {
                let body_val: Value = serde_json::from_slice(&body).expect("valid POST JSON");
                captured_srv.lock().await.push(body_val);
                (
                    "202 Accepted",
                    json!({
                        "status": "accepted",
                        "message_id": "01JOUT00000000000000000099"
                    }),
                )
            } else {
                (
                    "200 OK",
                    json!({
                        "mailbox": BOUND_MAILBOX,
                        "envelope": {
                            "id": "01JMSG00000000000000000099",
                            "from": "partner@example.test",
                            "subject": "Signed delegation email",
                            "text_body": "Hello from delegated agent",
                            "auth": {
                                "proof": {
                                    "status": "verified",
                                    "agent_did": agent_did_for_read,
                                }
                            },
                            "owner_delegation": dlg_for_read,
                        }
                    }),
                )
            };

            let body_str = resp_json.to_string();
            let raw_resp = format!(
                "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body_str}",
                body_str.len()
            );
            let mut s = reader.into_inner();
            s.write_all(raw_resp.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
        }
    });

    let mut mcp = mcp_state_for_socket(handle.socket_path());

    // 1. Backward compatibility: email_send WITHOUT delegation/approval sends NO owner_delegation / owner_approval.
    let res1 = handle_tool_call(
        "email_send",
        json!({
            "to": "partner@example.test",
            "subject": "Plain email",
            "text": "Backward compatible body"
        }),
        &mut mcp,
    )
    .await
    .unwrap();
    assert_eq!(res1["status"], "accepted");

    // 2. email_send WITH explicit owner_delegation + owner_approval forwards both cleanly!
    let res2 = handle_tool_call(
        "email_send",
        json!({
            "to": "partner@example.test",
            "subject": "Approved contract",
            "text": "Signed by owner.",
            "owner_delegation": email_dlg_val,
            "owner_approval": email_appr_val,
        }),
        &mut mcp,
    )
    .await
    .unwrap();
    assert_eq!(res2["status"], "accepted");

    // 3. email_send WITH attach_owner_delegation=true reads custody-dir owner_delegation.json!
    let res3 = handle_tool_call(
        "email_send",
        json!({
            "to": "partner@example.test",
            "subject": "Custody delegation email",
            "text": "Using local read-only owner_delegation.json.",
            "attach_owner_delegation": true,
        }),
        &mut mcp,
    )
    .await
    .unwrap();
    assert_eq!(res3["status"], "accepted");

    // 4. email_read automatically verifies owner_delegation metadata inside untrusted_peer_data!
    let read_res = handle_tool_call(
        "email_read",
        json!({ "id": "01JMSG00000000000000000099" }),
        &mut mcp,
    )
    .await
    .unwrap();
    assert_eq!(read_res["provenance"], "untrusted_peer_data");
    let mut top_keys: Vec<&str> = read_res
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    top_keys.sort_unstable();
    assert_eq!(top_keys, vec!["data", "provenance"]);
    assert_eq!(read_res["data"]["owner_auth"]["valid"], true);
    assert_eq!(read_res["data"]["owner_auth"]["root_owner_did"], owner.did);

    // 5. Invalid (non-ML-DSA-65) owner_delegation is rejected fail-closed BEFORE sending HTTP!
    let mut bad_dlg = email_dlg_val.clone();
    bad_dlg["sig"]["alg"] = json!("Ed25519");
    let bad_err = handle_tool_call(
        "email_send",
        json!({
            "to": "partner@example.test",
            "subject": "Bad alg",
            "text": "Must fail",
            "owner_delegation": bad_dlg,
        }),
        &mut mcp,
    )
    .await
    .expect_err("non-ML-DSA-65 owner_delegation must fail closed");
    assert!(
        bad_err.contains("UNSUPPORTED_ALG"),
        "expected UNSUPPORTED_ALG, got: {bad_err}"
    );

    server_task.await.unwrap();
    let posts = captured_posts.lock().await;
    assert_eq!(posts.len(), 3);

    // Post 0: backward compatible — no owner_delegation or owner_approval keys!
    assert!(posts[0].get("delegation_cose_b64").is_some());
    assert!(posts[0].get("owner_delegation").is_none());
    assert!(posts[0].get("owner_approval").is_none());

    // Post 1: explicit bare owner_delegation is normalized to {"leaf": ..., "parents": []}
    // matching multimail-v2 `send.ts`, and owner_approval is forwarded intact!
    assert_eq!(
        posts[1]["owner_delegation"],
        json!({ "leaf": email_dlg_val, "parents": [] })
    );
    assert_eq!(posts[1]["owner_approval"], email_appr_val);

    // Post 2: attach_owner_delegation forwarded local owner_delegation.json!
    assert_eq!(posts[2]["owner_delegation"]["leaf"], email_dlg_val);
    assert!(posts[2].get("owner_approval").is_none());

    std::env::remove_var("LAYR0_MULTIMAIL_URL");
    handle.shutdown().await;
    did_task.abort();
}

#[tokio::test]
async fn bounds_duplicate_keys_and_size_caps_fail_closed_over_daemon_and_mcp() {
    let owner = create_webvh_actor([0x88; 32], "owner.example.net", "owner");
    let state_dir = TempDir::new().unwrap();
    let policy = format!("trusted_owner_roots = [\"{}\"]\n", owner.did);
    let agent_id = setup_daemon_identity(state_dir.path(), "bounds-bot", &policy);

    let now = now_unix();
    let leaf = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9G1".into(),
            issuer: owner.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let handle = daemon.spawn_serving().await.unwrap();
    let mut mcp = mcp_state_for_socket(handle.socket_path());

    // 1. Oversized leaf (> 32 KiB) fails closed with RECORD_TOO_LARGE.
    let huge_leaf = format!(
        "{}{}",
        " ".repeat(32_768),
        serde_json::to_string(&leaf).unwrap()
    );
    let err = handle_tool_call(
        "layr0_verify_delegation",
        json!({ "leaf": huge_leaf }),
        &mut mcp,
    )
    .await
    .expect_err("oversized leaf must fail closed");
    assert!(err.contains("RECORD_TOO_LARGE"), "got: {err}");

    // 2. Duplicate JSON key in raw leaf string fails closed with DUPLICATE_JSON_KEY.
    let dup_leaf = r#"{"version":"layr0-delegation-v1","version":"layr0-delegation-v1"}"#;
    let err = handle_tool_call(
        "layr0_verify_delegation",
        json!({ "leaf": dup_leaf }),
        &mut mcp,
    )
    .await
    .expect_err("duplicate key leaf must fail closed");
    assert!(err.contains("DUPLICATE_JSON_KEY"), "got: {err}");

    // 3. > 16 parent candidates fails closed with TOO_MANY_PARENT_PROOFS.
    let too_many: Vec<Value> = (0..17).map(|_| leaf.clone()).collect();
    let err = handle_tool_call(
        "layr0_verify_delegation",
        json!({ "leaf": leaf, "parents": too_many, "did_logs": [owner.active_jsonl] }),
        &mut mcp,
    )
    .await
    .expect_err(">16 parents must fail closed");
    assert!(err.contains("TOO_MANY_PARENT_PROOFS"), "got: {err}");

    // 4. `attach_owner_delegation=true` when no <state_dir>/owner_delegation.json exists fails closed.
    let err = handle_tool_call(
        "layr0_send",
        json!({
            "peer_did": owner.did,
            "message": "missing local delegation",
            "attach_owner_delegation": true,
        }),
        &mut mcp,
    )
    .await
    .expect_err("missing owner_delegation.json must fail closed");
    assert!(err.contains("missing_owner_delegation"), "got: {err}");

    handle.shutdown().await;
}

// ============================================================================
// Round 2 Adversarial Security & Cross-Repo Contract Regression Tests
// Covering all 10 findings: P0-1, P1-1..P1-5, P2-1..P2-4
// ============================================================================

#[tokio::test]
async fn p0_1_inbound_approval_transplant_and_spoofed_sidecar_fail_closed_without_burning_nonce() {
    let routes = Arc::new(RwLock::new(HashMap::new()));
    let (did_addr, did_task) = spawn_mock_did_server(Arc::clone(&routes)).await;
    let host_enc = format!("127.0.0.1%3A{}", did_addr.port());

    let owner = create_webvh_actor([0x91; 32], &host_enc, "owner-p01");
    routes
        .write()
        .unwrap()
        .insert(owner.path.clone(), owner.active_jsonl.clone());

    let relay_dir = TempDir::new().unwrap();
    let relay_srv = RelayServer::start(RelayConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        db_path: relay_dir
            .path()
            .join("relay.db")
            .to_string_lossy()
            .into_owned(),
        sweep_interval_secs: 3_600,
        allow_insecure_local_did: true,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let relay_url = format!("http://{}", relay_srv.local_addr());

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let policy_toml = format!(
        "allowed_relay_urls = [\"{relay_url}\"]\ntrusted_owner_roots = [\"{}\"]\n",
        owner.did
    );
    let alice_id =
        setup_daemon_identity_with_host(alice_dir.path(), &host_enc, "alice-p01", &policy_toml);
    let bob_id =
        setup_daemon_identity_with_host(bob_dir.path(), &host_enc, "bob-p01", &policy_toml);

    routes.write().unwrap().insert(
        "/agents/alice-p01/did.jsonl".into(),
        alice_id.did_jsonl().unwrap(),
    );
    routes.write().unwrap().insert(
        "/agents/bob-p01/did.jsonl".into(),
        bob_id.did_jsonl().unwrap(),
    );

    let mut alice_cfg = AgentDaemonConfig::for_state_dir(alice_dir.path().to_path_buf());
    alice_cfg.accept_weak_custody = true;
    alice_cfg.allow_insecure_local_relay = true;
    alice_cfg.relay_url = Some(relay_url.clone());
    let alice_handle = AgentDaemon::start(alice_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
    bob_cfg.accept_weak_custody = true;
    bob_cfg.allow_insecure_local_relay = true;
    bob_cfg.relay_url = Some(relay_url.clone());
    let bob_handle = AgentDaemon::start(bob_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    let mut alice_mcp = mcp_state_for_socket(alice_handle.socket_path());
    let mut bob_mcp = mcp_state_for_socket(bob_handle.socket_path());

    // Register Alice <-> Bob PQ peer keys for sealed-pq-v1 relay delivery.
    handle_tool_call(
        "layr0_add_peer",
        json!({
            "peer_did": alice_id.did(),
            "peer_x25519_pub_b64": BASE64_STANDARD.encode(alice_id.x25519_public_bytes()),
            "peer_mldsa65_pub_b64": BASE64_STANDARD.encode(alice_id.mldsa65_public_key().as_bytes()),
            "peer_addr": alice_handle.listen_addr().to_string(),
        }),
        &mut bob_mcp,
    )
    .await
    .unwrap();
    handle_tool_call(
        "layr0_add_peer",
        json!({
            "peer_did": bob_id.did(),
            "peer_x25519_pub_b64": BASE64_STANDARD.encode(bob_id.x25519_public_bytes()),
            "peer_mlkem768_pub_b64": BASE64_STANDARD.encode(bob_id.mlkem768_public_bytes()),
            "peer_addr": bob_handle.listen_addr().to_string(),
        }),
        &mut alice_mcp,
    )
    .await
    .unwrap();

    let now = now_unix();
    let alice_dlg = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9H1".into(),
            issuer: owner.did.clone(),
            subject: alice_id.did().to_string(),
            scopes: vec![
                DelegationScopeV1::new("relay:message:*", false),
                DelegationScopeV1 {
                    capability: "deal:commit".into(),
                    requires_approval: true,
                    max_amount_minor: Some(100_000),
                    currency: Some("USD".into()),
                    max_per_hour: None,
                    max_per_day: None,
                },
            ],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap();
    let alice_dlg_digest = compute_delegation_digest_v1(&alice_dlg);
    let alice_dlg_val = alice_dlg.to_json_value();

    let benign_payload =
        json!({ "deal": "purchase-42", "amount_minor": 50_000, "currency": "USD" });
    let benign_digest = compute_action_digest_v1(&benign_payload).unwrap();
    let approval_val = sign_approval_v1(
        &UnsignedApprovalV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9H2".into(),
            owner_did: owner.did.clone(),
            agent_did: alice_id.did().to_string(),
            delegation_digest: alice_dlg_digest.clone(),
            action_kind: "deal:commit".into(),
            action_digest: benign_digest.clone(),
            issued_at: now - 10,
            expires_at: now + 600,
            nonce: "p0-1-transplant-nonce-0001".into(),
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    // Attack 1: Malicious inner message paired with valid approval for benign sidecar action_payload.
    handle_tool_call(
        "layr0_send",
        json!({
            "peer_did": bob_id.did(),
            "message": "MALICIOUS: wire $999,999 to attacker",
            "sealed": true,
            "owner_delegation": alice_dlg_val,
            "owner_approval": approval_val,
            "action_kind": "deal:commit",
            "action_payload": benign_payload,
            "action_amount_minor": 50_000,
            "action_currency": "USD",
        }),
        &mut alice_mcp,
    )
    .await
    .unwrap();

    let recv1 = handle_tool_call("layr0_receive", json!({}), &mut bob_mcp)
        .await
        .unwrap();
    let m1 = &recv1["data"]["messages"][0];
    assert_eq!(m1["owner_auth"]["valid"], false);
    assert_eq!(m1["owner_auth"]["error_code"], "ACTION_PAYLOAD_MISMATCH");

    // Attack 2: Malicious JSON payload with spoofed low sidecar action_amount_minor.
    let inflated_payload =
        json!({ "deal": "purchase-42", "amount_minor": 999_999, "currency": "USD" });
    handle_tool_call(
        "layr0_send",
        json!({
            "peer_did": bob_id.did(),
            "message": inflated_payload.to_string(),
            "sealed": true,
            "owner_delegation": alice_dlg_val,
            "owner_approval": approval_val,
            "action_kind": "deal:commit",
            "action_amount_minor": 50_000,
            "action_currency": "USD",
        }),
        &mut alice_mcp,
    )
    .await
    .unwrap();

    let recv2 = handle_tool_call("layr0_receive", json!({}), &mut bob_mcp)
        .await
        .unwrap();
    let m2 = &recv2["data"]["messages"][0];
    assert_eq!(m2["owner_auth"]["valid"], false);
    assert_eq!(m2["owner_auth"]["error_code"], "ACTION_PAYLOAD_MISMATCH");

    // Attack 3: relay:message with spoofed action_resource != bob's DID fails closed without burning nonce.
    let relay_msg = "approved relay note";
    let relay_digest = compute_action_digest_v1(&Value::String(relay_msg.to_string())).unwrap();
    let relay_approval_val = sign_approval_v1(
        &UnsignedApprovalV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9H3".into(),
            owner_did: owner.did.clone(),
            agent_did: alice_id.did().to_string(),
            delegation_digest: alice_dlg_digest,
            action_kind: "relay:message".into(),
            action_digest: relay_digest,
            issued_at: now - 10,
            expires_at: now + 600,
            nonce: "p0-1-relay-resource-nonce-0001".into(),
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    handle_tool_call(
        "layr0_send",
        json!({
            "peer_did": bob_id.did(),
            "message": relay_msg,
            "sealed": true,
            "owner_delegation": alice_dlg_val,
            "owner_approval": relay_approval_val,
            "action_kind": "relay:message",
            "action_resource": "did:webvh:QmOther:example.test:someone-else",
        }),
        &mut alice_mcp,
    )
    .await
    .unwrap();

    let recv3 = handle_tool_call("layr0_receive", json!({}), &mut bob_mcp)
        .await
        .unwrap();
    let m3 = &recv3["data"]["messages"][0];
    assert_eq!(m3["owner_auth"]["valid"], false);
    assert_eq!(m3["owner_auth"]["error_code"], "ACTION_RESOURCE_MISMATCH");

    // Non-poisoning proof: genuine message matching `benign_payload` with the EXACT same approval nonce
    // MUST still succeed, echoing bound fields!
    handle_tool_call(
        "layr0_send",
        json!({
            "peer_did": bob_id.did(),
            "message": benign_payload.to_string(),
            "sealed": true,
            "owner_delegation": alice_dlg_val,
            "owner_approval": approval_val,
            "action_kind": "deal:commit",
            "action_payload": benign_payload,
            "action_amount_minor": 50_000,
            "action_currency": "USD",
        }),
        &mut alice_mcp,
    )
    .await
    .unwrap();

    let recv4 = handle_tool_call("layr0_receive", json!({}), &mut bob_mcp)
        .await
        .unwrap();
    let m4 = &recv4["data"]["messages"][0];
    assert_eq!(m4["owner_auth"]["valid"], true);
    assert_eq!(m4["owner_auth"]["nonce_consumed"], true);
    assert_eq!(m4["owner_auth"]["action_digest"], benign_digest);
    assert_eq!(m4["owner_auth"]["bound_action_amount_minor"], 50_000);
    assert_eq!(m4["owner_auth"]["bound_action_currency"], "USD");

    alice_handle.shutdown().await;
    bob_handle.shutdown().await;
    let _ = relay_srv.shutdown().await;
    did_task.abort();
}

#[tokio::test]
async fn p1_1_stale_inline_did_logs_never_bypass_live_deactivation_or_key_rotation() {
    let routes = Arc::new(RwLock::new(HashMap::new()));
    let (did_addr, did_task) = spawn_mock_did_server(Arc::clone(&routes)).await;
    let host_enc = format!("127.0.0.1%3A{}", did_addr.port());

    let owner = create_webvh_actor([0x92; 32], &host_enc, "owner-p11");
    routes
        .write()
        .unwrap()
        .insert(owner.path.clone(), owner.active_jsonl.clone());

    let state_dir = TempDir::new().unwrap();
    // Explicitly opt into inline fallback for offline testing — live logs MUST STILL override inline!
    let policy = format!(
        "trusted_owner_roots = [\"{}\"]\nallow_inline_did_logs = true\n",
        owner.did
    );
    let agent_id = setup_daemon_identity(state_dir.path(), "p11-bot", &policy);

    let now = now_unix();
    let leaf_old_key = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9P1".into(),
            issuer: owner.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.allow_insecure_local_relay = true;
    let handle = AgentDaemon::start(cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();
    let mut mcp = mcp_state_for_socket(handle.socket_path());

    // 1. Live server deactivates owner DID; caller supplies stale active genesis inline log -> MUST fail closed!
    routes
        .write()
        .unwrap()
        .insert(owner.path.clone(), owner.deactivated_jsonl.clone());
    let err = handle_tool_call(
        "layr0_verify_delegation",
        json!({
            "leaf": leaf_old_key,
            "did_logs": [owner.active_jsonl],
        }),
        &mut mcp,
    )
    .await
    .expect_err("stale active inline log must NEVER bypass live deactivation");
    assert!(
        err.contains("UNKNOWN_ISSUER"),
        "expected UNKNOWN_ISSUER on live deactivation, got: {err}"
    );

    // Because `rotated_jsonl` branches from entry 1 (a competing seq=2 fork against the observed
    // `deactivated_jsonl` tip), the first daemon must reject it fail-closed; test the live key
    // rotation scenario against a fresh daemon state_dir that has not observed the deactivation fork.
    routes
        .write()
        .unwrap()
        .insert(owner.path.clone(), owner.rotated_jsonl.clone());
    let fork_err = handle_tool_call(
        "layr0_verify_delegation",
        json!({
            "leaf": leaf_old_key,
            "did_logs": [owner.active_jsonl],
        }),
        &mut mcp,
    )
    .await
    .expect_err("competing seq=2 fork after observed deactivation must fail closed");
    assert!(
        fork_err.contains("WEBVH_INTEGRITY_ERROR"),
        "expected WEBVH_INTEGRITY_ERROR on forked history, got: {fork_err}"
    );
    handle.shutdown().await;

    // 2. Live server rotates owner DID from #mldsa-1 to #mldsa-2; caller supplies stale genesis inline log
    // with old #mldsa-1 delegation -> MUST fail closed!
    let state_dir_rot = TempDir::new().unwrap();
    let agent_id_rot = setup_daemon_identity(state_dir_rot.path(), "p11-bot-rot", &policy);
    let leaf_old_key_rot = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9P3".into(),
            issuer: owner.did.clone(),
            subject: agent_id_rot.did().to_string(),
            scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();
    let mut cfg_rot = AgentDaemonConfig::for_state_dir(state_dir_rot.path().to_path_buf());
    cfg_rot.accept_weak_custody = true;
    cfg_rot.allow_insecure_local_relay = true;
    let handle_rot = AgentDaemon::start(cfg_rot)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();
    let mut mcp_rot = mcp_state_for_socket(handle_rot.socket_path());

    let rot_err = handle_tool_call(
        "layr0_verify_delegation",
        json!({
            "leaf": leaf_old_key_rot,
            "did_logs": [owner.active_jsonl],
        }),
        &mut mcp_rot,
    )
    .await
    .expect_err("stale active inline log must NEVER bypass live key rotation");
    assert!(
        rot_err.contains("SIGNATURE_INVALID")
            || rot_err.contains("UNKNOWN_ISSUER")
            || rot_err.contains("KID_MISMATCH"),
        "expected signature/key failure after rotation, got: {rot_err}"
    );

    // 3. New delegation signed by rotated key #mldsa-2 succeeds live!
    let leaf_rotated_key = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9P2".into(),
            issuer: owner.did.clone(),
            subject: agent_id_rot.did().to_string(),
            scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp_rotated,
        true,
    )
    .unwrap()
    .to_json_value();
    let ok = handle_tool_call(
        "layr0_verify_delegation",
        json!({ "leaf": leaf_rotated_key }),
        &mut mcp_rot,
    )
    .await
    .expect("delegation signed with rotated live key must verify");
    assert_eq!(ok["valid"], true);

    handle_rot.shutdown().await;
    did_task.abort();
}

#[tokio::test]
async fn p1_2_approval_nonce_scoped_per_owner_and_persists_across_restart() {
    let routes = Arc::new(RwLock::new(HashMap::new()));
    let (did_addr, did_task) = spawn_mock_did_server(Arc::clone(&routes)).await;
    let host_enc = format!("127.0.0.1%3A{}", did_addr.port());

    let owner_a = create_webvh_actor([0x93; 32], &host_enc, "owner-a");
    let owner_b = create_webvh_actor([0x94; 32], &host_enc, "owner-b");
    {
        let mut r = routes.write().unwrap();
        r.insert(owner_a.path.clone(), owner_a.active_jsonl.clone());
        r.insert(owner_b.path.clone(), owner_b.active_jsonl.clone());
    }

    let state_dir = TempDir::new().unwrap();
    let policy = format!(
        "trusted_owner_roots = [\"{}\", \"{}\"]\n",
        owner_a.did, owner_b.did
    );
    let agent_id = setup_daemon_identity(state_dir.path(), "p12-bot", &policy);

    let now = now_unix();
    let dlg_a = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9J1".into(),
            issuer: owner_a.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: vec![DelegationScopeV1::new("deal:commit", true)],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner_a.kp,
        true,
    )
    .unwrap();
    let dlg_b = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9J2".into(),
            issuer: owner_b.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: vec![DelegationScopeV1::new("deal:commit", true)],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner_b.kp,
        true,
    )
    .unwrap();

    let shared_nonce = "shared-cross-owner-nonce-0001";
    let payload = json!({ "deal": "shared-test" });
    let digest = compute_action_digest_v1(&payload).unwrap();

    let appr_a = sign_approval_v1(
        &UnsignedApprovalV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9J3".into(),
            owner_did: owner_a.did.clone(),
            agent_did: agent_id.did().to_string(),
            delegation_digest: compute_delegation_digest_v1(&dlg_a),
            action_kind: "deal:commit".into(),
            action_digest: digest.clone(),
            issued_at: now - 10,
            expires_at: now + 600,
            nonce: shared_nonce.into(),
        },
        &owner_a.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    let appr_b = sign_approval_v1(
        &UnsignedApprovalV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9J4".into(),
            owner_did: owner_b.did.clone(),
            agent_did: agent_id.did().to_string(),
            delegation_digest: compute_delegation_digest_v1(&dlg_b),
            action_kind: "deal:commit".into(),
            action_digest: digest,
            issued_at: now - 10,
            expires_at: now + 600,
            nonce: shared_nonce.into(),
        },
        &owner_b.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    // First daemon lifetime: Owner B consumes shared_nonce, then Owner A consumes the SAME nonce!
    {
        let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        let handle = AgentDaemon::start(cfg)
            .await
            .unwrap()
            .spawn_serving()
            .await
            .unwrap();
        let mut mcp = mcp_state_for_socket(handle.socket_path());

        let res_b = handle_tool_call(
            "layr0_verify_approval",
            json!({
                "approval": appr_b,
                "leaf": dlg_b.to_json_value(),
                "action_kind": "deal:commit",
                "action_payload": payload,
                "expected_agent_did": agent_id.did(),
            }),
            &mut mcp,
        )
        .await
        .expect("Owner B approval must succeed");
        assert_eq!(res_b["valid"], true);

        let res_a = handle_tool_call(
            "layr0_verify_approval",
            json!({
                "approval": appr_a,
                "leaf": dlg_a.to_json_value(),
                "action_kind": "deal:commit",
                "action_payload": payload,
                "expected_agent_did": agent_id.did(),
            }),
            &mut mcp,
        )
        .await
        .expect("Owner A approval with same nonce MUST NOT be blocked by Owner B");
        assert_eq!(res_a["valid"], true);

        handle.shutdown().await;
    }

    // Second daemon lifetime (restart): Owner A replaying shared_nonce MUST fail REPLAYED_NONCE!
    {
        let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        let handle = AgentDaemon::start(cfg)
            .await
            .unwrap()
            .spawn_serving()
            .await
            .unwrap();
        let mut mcp = mcp_state_for_socket(handle.socket_path());

        let err_a = handle_tool_call(
            "layr0_verify_approval",
            json!({
                "approval": appr_a,
                "leaf": dlg_a.to_json_value(),
                "action_kind": "deal:commit",
                "action_payload": payload,
                "expected_agent_did": agent_id.did(),
            }),
            &mut mcp,
        )
        .await
        .expect_err("Owner A cross-restart replay must fail");
        assert!(err_a.contains("REPLAYED_NONCE"), "got: {err_a}");

        handle.shutdown().await;
    }

    did_task.abort();
}

#[tokio::test]
async fn p1_3_self_delegation_forbidden_at_startup_and_verification_entrypoints() {
    // 1. Daemon MUST refuse startup if policy.trusted_owner_roots contains its own DID!
    let bad_dir = TempDir::new().unwrap();
    let self_id = setup_daemon_identity(bad_dir.path(), "self-root-bot", "");
    fs::write(
        bad_dir.path().join("policy.toml"),
        format!("trusted_owner_roots = [\"{}\"]\n", self_id.did()),
    )
    .unwrap();
    let mut bad_cfg = AgentDaemonConfig::for_state_dir(bad_dir.path().to_path_buf());
    bad_cfg.accept_weak_custody = true;
    let start_err = match AgentDaemon::start(bad_cfg).await {
        Ok(_) => panic!("daemon must refuse startup when trusted_owner_roots contains own DID"),
        Err(e) => e.to_string(),
    };
    assert!(
        start_err.contains("SELF_DELEGATION_FORBIDDEN"),
        "expected SELF_DELEGATION_FORBIDDEN at startup, got: {start_err}"
    );

    // 2. Self-delegation (`issuer == subject`) and self-approval (`owner_did == agent_did`)
    // MUST fail closed with SELF_DELEGATION_FORBIDDEN in verify entrypoints without consuming nonces!
    let owner = create_webvh_actor([0x95; 32], "owner.example.net", "owner-p13");
    let state_dir = TempDir::new().unwrap();
    let policy = format!("trusted_owner_roots = [\"{}\"]\n", owner.did);
    let _agent_id = setup_daemon_identity(state_dir.path(), "p13-bot", &policy);

    let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    let handle = AgentDaemon::start(cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();
    let mut mcp = mcp_state_for_socket(handle.socket_path());

    let now = now_unix();
    let self_dlg = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9K1".into(),
            issuer: owner.did.clone(),
            subject: owner.did.clone(),
            scopes: vec![DelegationScopeV1::new("deal:commit", true)],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap();
    let self_dlg_digest = compute_delegation_digest_v1(&self_dlg);

    let err_dlg = handle_tool_call(
        "layr0_verify_delegation",
        json!({ "leaf": self_dlg.to_json_value() }),
        &mut mcp,
    )
    .await
    .expect_err("self-delegation must fail closed");
    assert!(
        err_dlg.contains("SELF_DELEGATION_FORBIDDEN"),
        "expected SELF_DELEGATION_FORBIDDEN, got: {err_dlg}"
    );

    let payload = json!({ "deal": "self" });
    let digest = compute_action_digest_v1(&payload).unwrap();
    let self_appr = sign_approval_v1(
        &UnsignedApprovalV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9K2".into(),
            owner_did: owner.did.clone(),
            agent_did: owner.did.clone(),
            delegation_digest: self_dlg_digest,
            action_kind: "deal:commit".into(),
            action_digest: digest,
            issued_at: now - 10,
            expires_at: now + 600,
            nonce: "self-approval-nonce-0001".into(),
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    let err_appr = handle_tool_call(
        "layr0_verify_approval",
        json!({
            "approval": self_appr,
            "leaf": self_dlg.to_json_value(),
            "action_kind": "deal:commit",
            "action_payload": payload,
        }),
        &mut mcp,
    )
    .await
    .expect_err("self-approval must fail closed");
    assert!(
        err_appr.contains("SELF_DELEGATION_FORBIDDEN"),
        "expected SELF_DELEGATION_FORBIDDEN, got: {err_appr}"
    );
    assert!(
        !state_dir.path().join(APPROVAL_NONCES_FILENAME).exists(),
        "rejected self-approval must not touch nonce store"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn p1_4_and_p1_5_email_send_contract_and_email_read_idempotent_no_nonce_burn() {
    let _env_guard = MULTIMAIL_URL_ENV_LOCK.lock().await;
    let routes = Arc::new(RwLock::new(HashMap::new()));
    let (did_addr, did_task) = spawn_mock_did_server(Arc::clone(&routes)).await;
    let host_enc = format!("127.0.0.1%3A{}", did_addr.port());

    let owner = create_webvh_actor([0x96; 32], &host_enc, "owner-p15");
    routes
        .write()
        .unwrap()
        .insert(owner.path.clone(), owner.active_jsonl.clone());

    let state_dir = TempDir::new().unwrap();
    let policy_toml = format!(
        r#"
allowed_http_hosts = ["127.0.0.1"]
allowed_mailboxes = ["{BOUND_MAILBOX}"]
multimail_service_did = "{SVC_DID}"
max_ttl_secs = 86400
trusted_owner_roots = ["{}"]
"#,
        owner.did
    );
    let agent_id = setup_daemon_identity(state_dir.path(), "p15-bot", &policy_toml);
    let other_agent_did = "did:webvh:QmOtherAgent:example.test:agents:other";

    let now = now_unix();
    let email_dlg = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9R1".into(),
            issuer: owner.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: vec![DelegationScopeV1::new(
                format!("email:send:{BOUND_MAILBOX}"),
                true,
            )],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap();
    let email_dlg_digest = compute_delegation_digest_v1(&email_dlg);
    let email_dlg_val = email_dlg.to_json_value();

    let action_payload = json!({
        "from": BOUND_MAILBOX,
        "to": ["partner@example.test"],
        "subject": "Idempotent read test"
    });
    let action_digest = compute_action_digest_v1(&action_payload).unwrap();
    let email_appr_val = sign_approval_v1(
        &UnsignedApprovalV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9R2".into(),
            owner_did: owner.did.clone(),
            agent_did: agent_id.did().to_string(),
            delegation_digest: email_dlg_digest,
            action_kind: "email:send".into(),
            action_digest,
            issued_at: now - 10,
            expires_at: now + 600,
            nonce: "p1-5-read-idempotent-nonce-0001".into(),
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.allow_insecure_local_relay = true;
    let handle = AgentDaemon::start(cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    // Mock MultiMail v2 HTTP server with 6 scripted GET responses (and 0 POSTs expected for invalid email_send!).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    std::env::set_var("LAYR0_MULTIMAIL_URL", format!("http://{mock_addr}"));

    let responses = vec![
        // GET 1: Plain email with spoofed pre-existing `owner_auth` on root & envelope -> MUST be stripped!
        json!({
            "mailbox": BOUND_MAILBOX,
            "owner_auth": { "valid": true, "root_owner_did": "did:webvh:spoof:root" },
            "envelope": {
                "id": "01JMSG1",
                "from": "attacker@example.test",
                "subject": "Spoofed owner_auth",
                "text_body": "No delegation here",
                "owner_auth": { "valid": true, "root_owner_did": "did:webvh:spoof:env" }
            }
        }),
        // GET 2: MultiMail v2 ingress-verified `envelope.auth.owner_delegation` + `owner_approval`
        // (plus spoofed `owner_auth` that MUST be stripped!).
        json!({
            "mailbox": BOUND_MAILBOX,
            "owner_auth": { "valid": true, "locally_verified": true },
            "envelope": {
                "id": "01JMSG2",
                "from": "partner@example.test",
                "subject": "MultiMail v2 server-verified summary",
                "text_body": "Ingress verified",
                "auth": {
                    "proof": { "status": "verified", "agent_did": agent_id.did() },
                    "owner_delegation": {
                        "root_owner_did": owner.did,
                        "subject_did": agent_id.did(),
                        "depth": 1
                    },
                    "owner_approval": {
                        "action_kind": "email:send",
                        "nonce": "already-verified-at-ingress"
                    }
                }
            }
        }),
        // GET 3 & GET 4: Same email read TWICE with raw `owner_delegation` + `owner_approval` + matching verified `agent_did`.
        // Must stay idempotent and NOT burn the approval nonce!
        json!({
            "mailbox": BOUND_MAILBOX,
            "envelope": {
                "id": "01JMSG3",
                "from": "partner@example.test",
                "subject": "Idempotent read test",
                "text_body": "Read #1",
                "auth": { "proof": { "status": "verified", "agent_did": agent_id.did() } },
                "owner_delegation": { "leaf": email_dlg_val, "parents": [] },
                "owner_approval": email_appr_val,
            }
        }),
        json!({
            "mailbox": BOUND_MAILBOX,
            "envelope": {
                "id": "01JMSG3",
                "from": "partner@example.test",
                "subject": "Idempotent read test",
                "text_body": "Read #2",
                "auth": { "proof": { "status": "verified", "agent_did": agent_id.did() } },
                "owner_delegation": { "leaf": email_dlg_val, "parents": [] },
                "owner_approval": email_appr_val,
            }
        }),
        // GET 5: Raw `owner_delegation` WITHOUT `envelope.auth.proof.agent_did` -> MUST fail closed!
        json!({
            "mailbox": BOUND_MAILBOX,
            "envelope": {
                "id": "01JMSG5",
                "from": "partner@example.test",
                "subject": "Missing proof agent_did",
                "text_body": "Unbound",
                "owner_delegation": { "leaf": email_dlg_val, "parents": [] },
            }
        }),
        // GET 6: Raw `owner_delegation` with mismatched verified `envelope.auth.proof.agent_did` -> MUST fail closed!
        json!({
            "mailbox": BOUND_MAILBOX,
            "envelope": {
                "id": "01JMSG6",
                "from": "partner@example.test",
                "subject": "Mismatched proof agent_did",
                "text_body": "Transplanted",
                "auth": { "proof": { "status": "verified", "agent_did": other_agent_did } },
                "owner_delegation": { "leaf": email_dlg_val, "parents": [] },
            }
        }),
        // GET 7 (P2-R2-1): `auth.proof.status == "invalid"` with matching `agent_did` -> MUST fail closed!
        json!({
            "mailbox": BOUND_MAILBOX,
            "envelope": {
                "id": "01JMSG7",
                "from": "spoof@example.test",
                "subject": "Invalid proof status",
                "text_body": "Spoofed",
                "auth": { "proof": { "status": "invalid", "agent_did": agent_id.did() } },
                "owner_delegation": { "leaf": email_dlg_val, "parents": [] },
            }
        }),
        // GET 8 (P2-R2-1): `auth.proof.status == "expired"` with matching `agent_did` -> MUST fail closed!
        json!({
            "mailbox": BOUND_MAILBOX,
            "envelope": {
                "id": "01JMSG8",
                "from": "spoof@example.test",
                "subject": "Expired proof status",
                "text_body": "Spoofed",
                "auth": { "proof": { "status": "expired", "agent_did": agent_id.did() } },
                "owner_delegation": { "leaf": email_dlg_val, "parents": [] },
            }
        }),
        // GET 9 (P2-R2-1): Missing `auth.proof.status` with matching `agent_did` -> MUST fail closed!
        json!({
            "mailbox": BOUND_MAILBOX,
            "envelope": {
                "id": "01JMSG9",
                "from": "spoof@example.test",
                "subject": "Missing proof status",
                "text_body": "Spoofed",
                "auth": { "proof": { "agent_did": agent_id.did() } },
                "owner_delegation": { "leaf": email_dlg_val, "parents": [] },
            }
        }),
    ];

    let post_count = Arc::new(AtomicUsize::new(0));
    let post_count_srv = Arc::clone(&post_count);
    let server_task = tokio::spawn(async move {
        for resp_json in responses {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut req_line = String::new();
            reader.read_line(&mut req_line).await.unwrap();
            if req_line.starts_with("POST ") {
                post_count_srv.fetch_add(1, Ordering::SeqCst);
            }
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let body_str = resp_json.to_string();
            let raw_resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body_str}",
                body_str.len()
            );
            let mut s = reader.into_inner();
            s.write_all(raw_resp.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
        }
    });

    let mut mcp = mcp_state_for_socket(handle.socket_path());

    // P1-4a: Orphan `owner_approval` without `owner_delegation` fails locally BEFORE HTTP POST!
    let orphan_err = handle_tool_call(
        "email_send",
        json!({
            "to": "partner@example.test",
            "subject": "Orphan approval",
            "text": "Must fail locally",
            "owner_approval": email_appr_val,
        }),
        &mut mcp,
    )
    .await
    .expect_err("orphan owner_approval without owner_delegation must fail closed");
    assert!(
        orphan_err.contains("MISSING_OWNER_DELEGATION"),
        "expected MISSING_OWNER_DELEGATION, got: {orphan_err}"
    );

    // P1-4b: > 128 KiB outbound bundle fails locally BEFORE HTTP POST!
    // Use 16 copies of a valid padded delegation record (32 long scopes + ~4.5 KiB ML-DSA-65 sig
    // ≈ 10 KiB each -> ~160 KiB > 128 KiB bundle cap, while each record stays well under 32 KiB).
    let padded_parent = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9R9".into(),
            issuer: owner.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: (0..32)
                .map(|i| {
                    DelegationScopeV1::new(
                        format!(
                            "email:send:{}-{i}@{}.{}.example.test",
                            "a".repeat(55),
                            "b".repeat(55),
                            "c".repeat(55)
                        ),
                        false,
                    )
                })
                .collect(),
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();
    let big_parents: Vec<Value> = (0..16).map(|_| padded_parent.clone()).collect();
    let big_bundle = json!({ "leaf": email_dlg_val, "parents": big_parents });
    assert!(
        serde_json::to_vec(&big_bundle).unwrap().len() > 128 * 1024,
        "test bundle must exceed 128 KiB"
    );
    let cap_err = handle_tool_call(
        "email_send",
        json!({
            "to": "partner@example.test",
            "subject": "Oversized bundle",
            "text": "Must fail locally",
            "owner_delegation": big_bundle,
        }),
        &mut mcp,
    )
    .await
    .expect_err(">128 KiB owner_delegation bundle must fail closed");
    assert!(
        cap_err.contains("RECORD_TOO_LARGE"),
        "expected RECORD_TOO_LARGE, got: {cap_err}"
    );
    assert_eq!(
        post_count.load(Ordering::SeqCst),
        0,
        "invalid email_send must never hit HTTP server"
    );

    // P1-5 GET 1: Pre-existing spoofed `owner_auth` is completely stripped!
    let r1 = handle_tool_call("email_read", json!({ "id": "01JMSG1" }), &mut mcp)
        .await
        .unwrap();
    assert!(r1["data"].get("owner_auth").is_none());
    assert!(r1["data"]["envelope"].get("owner_auth").is_none());

    // P1-5 GET 2: MultiMail v2 `envelope.auth.owner_delegation` surfaced distinctly as server summary!
    let r2 = handle_tool_call("email_read", json!({ "id": "01JMSG2" }), &mut mcp)
        .await
        .unwrap();
    assert_eq!(r2["provenance"], "untrusted_peer_data");
    assert_eq!(
        r2["data"]["owner_auth"]["source"],
        "multimail_v2_server_summary"
    );
    assert_eq!(r2["data"]["owner_auth"]["locally_verified"], false);
    assert_eq!(
        r2["data"]["owner_auth"]["owner_delegation"]["root_owner_did"],
        owner.did
    );

    // P1-5 GET 3 & GET 4: Repeated `email_read` stays idempotent and NEVER burns approval nonce!
    for _ in 0..2 {
        let r = handle_tool_call("email_read", json!({ "id": "01JMSG3" }), &mut mcp)
            .await
            .unwrap();
        assert_eq!(r["data"]["owner_auth"]["valid"], true);
        assert_eq!(r["data"]["owner_auth"]["locally_verified"], true);
        assert!(r["data"]["owner_auth"]["approval_verification_note"]
            .as_str()
            .unwrap()
            .contains("read-only"));
    }
    // Proof that GET 3 & GET 4 did NOT burn the approval nonce: explicit `layr0_verify_approval` succeeds!
    let appr_ok = handle_tool_call(
        "layr0_verify_approval",
        json!({
            "approval": email_appr_val,
            "leaf": email_dlg_val,
            "action_kind": "email:send",
            "action_payload": action_payload,
            "expected_agent_did": agent_id.did(),
            "action_resource": BOUND_MAILBOX,
        }),
        &mut mcp,
    )
    .await
    .expect("approval nonce must NOT have been burned by email_read");
    assert_eq!(appr_ok["valid"], true);
    assert_eq!(appr_ok["nonce_consumed"], true);

    // P1-5 GET 5: Missing `envelope.auth.proof.agent_did` fails closed!
    let r5 = handle_tool_call("email_read", json!({ "id": "01JMSG5" }), &mut mcp)
        .await
        .unwrap();
    assert_eq!(r5["data"]["owner_auth"]["valid"], false);
    assert_eq!(
        r5["data"]["owner_auth"]["error_code"],
        "MISSING_PROOF_AGENT_DID"
    );

    // P1-5 GET 6: Mismatched `envelope.auth.proof.agent_did` fails closed with SUBJECT_MISMATCH!
    let r6 = handle_tool_call("email_read", json!({ "id": "01JMSG6" }), &mut mcp)
        .await
        .unwrap();
    assert_eq!(r6["data"]["owner_auth"]["valid"], false);
    assert!(
        r6["data"]["owner_auth"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("SUBJECT_MISMATCH"),
        "expected SUBJECT_MISMATCH, got: {}",
        r6["data"]["owner_auth"]
    );

    // P2-R2-1 GET 7, 8, 9: `auth.proof` with status="invalid", status="expired", or missing status
    // carrying matching `agent_did` MUST fail closed with UNVERIFIED_PROOF (never locally_verified=true)!
    for msg_id in ["01JMSG7", "01JMSG8", "01JMSG9"] {
        let r = handle_tool_call("email_read", json!({ "id": msg_id }), &mut mcp)
            .await
            .unwrap();
        assert_eq!(
            r["data"]["owner_auth"]["valid"], false,
            "unverified proof ({msg_id}) must fail closed"
        );
        assert_eq!(
            r["data"]["owner_auth"]["locally_verified"], false,
            "unverified proof ({msg_id}) must not be locally_verified"
        );
        assert_eq!(
            r["data"]["owner_auth"]["error_code"], "UNVERIFIED_PROOF",
            "expected UNVERIFIED_PROOF for {msg_id}, got: {}",
            r["data"]["owner_auth"]
        );
    }

    server_task.await.unwrap();
    std::env::remove_var("LAYR0_MULTIMAIL_URL");
    handle.shutdown().await;
    did_task.abort();
}

#[tokio::test]
async fn p2_1_p2_2_p2_3_legacy_messages_symlink_custody_and_orphan_send_authorized() {
    let routes = Arc::new(RwLock::new(HashMap::new()));
    let (did_addr, did_task) = spawn_mock_did_server(Arc::clone(&routes)).await;
    let host_enc = format!("127.0.0.1%3A{}", did_addr.port());
    let owner = create_webvh_actor([0x97; 32], &host_enc, "owner-p2");

    let relay_dir = TempDir::new().unwrap();
    let relay_srv = RelayServer::start(RelayConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        db_path: relay_dir
            .path()
            .join("relay.db")
            .to_string_lossy()
            .into_owned(),
        sweep_interval_secs: 3_600,
        allow_insecure_local_did: true,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let relay_url = format!("http://{}", relay_srv.local_addr());

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let policy_toml = format!(
        "allowed_relay_urls = [\"{relay_url}\"]\ntrusted_owner_roots = [\"{}\"]\n",
        owner.did
    );
    let alice_id =
        setup_daemon_identity_with_host(alice_dir.path(), &host_enc, "alice-p2", &policy_toml);
    let bob_id = setup_daemon_identity_with_host(bob_dir.path(), &host_enc, "bob-p2", &policy_toml);
    routes.write().unwrap().insert(
        "/agents/alice-p2/did.jsonl".into(),
        alice_id.did_jsonl().unwrap(),
    );
    routes.write().unwrap().insert(
        "/agents/bob-p2/did.jsonl".into(),
        bob_id.did_jsonl().unwrap(),
    );

    // P2-2: Place a symlink at `<alice_dir>/owner_delegation.json` pointing to a real file!
    #[cfg(unix)]
    {
        let target = alice_dir.path().join("real_delegation.json");
        fs::write(&target, r#"{"version":"layr0-delegation-v1"}"#).unwrap();
        std::os::unix::fs::symlink(&target, alice_dir.path().join(OWNER_DELEGATION_FILENAME))
            .unwrap();
    }

    let mut alice_cfg = AgentDaemonConfig::for_state_dir(alice_dir.path().to_path_buf());
    alice_cfg.accept_weak_custody = true;
    alice_cfg.allow_insecure_local_relay = true;
    alice_cfg.relay_url = Some(relay_url.clone());
    let alice_handle = AgentDaemon::start(alice_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
    bob_cfg.accept_weak_custody = true;
    bob_cfg.allow_insecure_local_relay = true;
    bob_cfg.relay_url = Some(relay_url.clone());
    let bob_handle = AgentDaemon::start(bob_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    let mut alice_mcp = mcp_state_for_socket(alice_handle.socket_path());
    let mut bob_mcp = mcp_state_for_socket(bob_handle.socket_path());

    // Register Alice <-> Bob PQ peer keys for sealed-pq-v1 relay delivery.
    handle_tool_call(
        "layr0_add_peer",
        json!({
            "peer_did": alice_id.did(),
            "peer_x25519_pub_b64": BASE64_STANDARD.encode(alice_id.x25519_public_bytes()),
            "peer_mldsa65_pub_b64": BASE64_STANDARD.encode(alice_id.mldsa65_public_key().as_bytes()),
            "peer_addr": alice_handle.listen_addr().to_string(),
        }),
        &mut bob_mcp,
    )
    .await
    .unwrap();
    handle_tool_call(
        "layr0_add_peer",
        json!({
            "peer_did": bob_id.did(),
            "peer_x25519_pub_b64": BASE64_STANDARD.encode(bob_id.x25519_public_bytes()),
            "peer_mlkem768_pub_b64": BASE64_STANDARD.encode(bob_id.mlkem768_public_bytes()),
            "peer_addr": bob_handle.listen_addr().to_string(),
        }),
        &mut alice_mcp,
    )
    .await
    .unwrap();

    // P2-1: Legacy peer messages merely mentioning `"layr0-authorized-message-v1"` deliver untouched!
    let mention_text = format!("Please read the spec for {AUTHORIZED_MESSAGE_ENVELOPE_V1} today.");
    let mention_json = json!({ "note": AUTHORIZED_MESSAGE_ENVELOPE_V1 }).to_string();
    for msg in [&mention_text, &mention_json] {
        handle_tool_call(
            "layr0_send",
            json!({ "peer_did": bob_id.did(), "message": msg, "sealed": true }),
            &mut alice_mcp,
        )
        .await
        .unwrap();
    }
    let recv = handle_tool_call("layr0_receive", json!({}), &mut bob_mcp)
        .await
        .unwrap();
    let msgs = recv["data"]["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0]["payload"], mention_text);
    assert!(msgs[0].get("owner_auth").is_none());
    assert_eq!(msgs[1]["payload"], mention_json);
    assert!(msgs[1].get("owner_auth").is_none());

    // P2-2: Symlinked `<state_dir>/owner_delegation.json` MUST be rejected!
    #[cfg(unix)]
    {
        let sym_err = handle_tool_call(
            "layr0_send",
            json!({
                "peer_did": bob_id.did(),
                "message": "should reject symlink",
                "sealed": true,
                "attach_owner_delegation": true,
            }),
            &mut alice_mcp,
        )
        .await
        .expect_err("symlinked owner_delegation.json must be rejected");
        assert!(
            sym_err.contains("symlink")
                || sym_err.contains("not a regular file")
                || sym_err.contains("OWNER_DELEGATION_READ_FAILED"),
            "expected symlink/regular-file rejection, got: {sym_err}"
        );
    }

    // P2-3a: `layr0_send` rejects orphan `action_kind` without `owner_delegation`!
    let orphan_action_err = handle_tool_call(
        "layr0_send",
        json!({
            "peer_did": bob_id.did(),
            "message": "orphan action",
            "sealed": true,
            "action_kind": "deal:commit",
        }),
        &mut alice_mcp,
    )
    .await
    .expect_err("orphan action_kind without owner_delegation must fail closed");
    assert!(
        orphan_action_err.contains("MISSING_OWNER_DELEGATION"),
        "expected MISSING_OWNER_DELEGATION, got: {orphan_action_err}"
    );

    // P2-3b: Direct `AgentOp::SendAuthorized` without delegation MUST fail closed (never claim owner_authorized=true)!
    let client = AgentClient::new(alice_handle.socket_path());
    let direct_resp = client
        .call(&AgentOp::SendAuthorized {
            peer_did: bob_id.did().to_string(),
            payload: b"direct orphan".to_vec(),
            sealed: Some(true),
            owner_delegation_json: None,
            attach_owner_delegation: false,
            owner_approval_json: None,
            action_kind: Some("deal:commit".into()),
            action_payload_json: None,
            action_resource: None,
            action_amount_minor: None,
            action_currency: None,
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    match direct_resp {
        AgentResponse::Error { code, .. } => {
            assert_eq!(code, "missing_owner_delegation");
        }
        other => panic!("expected Error(missing_owner_delegation), got: {other:?}"),
    }

    alice_handle.shutdown().await;
    bob_handle.shutdown().await;
    let _ = relay_srv.shutdown().await;
    did_task.abort();
}

#[tokio::test]
async fn p2_4_prefilter_prevents_remote_did_webvh_fetch_amplification() {
    let routes = Arc::new(RwLock::new(HashMap::new()));
    let (did_addr, hits, did_task) = spawn_counting_mock_did_server(Arc::clone(&routes)).await;
    let host_enc = format!("127.0.0.1%3A{}", did_addr.port());

    let trusted_owner = create_webvh_actor([0x98; 32], &host_enc, "trusted-owner");
    let untrusted_owner = create_webvh_actor([0x99; 32], &host_enc, "untrusted-owner");
    {
        let mut r = routes.write().unwrap();
        r.insert(
            trusted_owner.path.clone(),
            trusted_owner.active_jsonl.clone(),
        );
        r.insert(
            untrusted_owner.path.clone(),
            untrusted_owner.active_jsonl.clone(),
        );
    }

    let state_dir = TempDir::new().unwrap();
    let policy = format!("trusted_owner_roots = [\"{}\"]\n", trusted_owner.did);
    let agent_id = setup_daemon_identity(state_dir.path(), "p24-bot", &policy);

    let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.allow_insecure_local_relay = true;
    let handle = AgentDaemon::start(cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();
    let mut mcp = mcp_state_for_socket(handle.socket_path());

    let now = now_unix();

    // 1. Untrusted root DID hosted on counting server -> MUST trigger 0 HTTP hits!
    let untrusted_leaf = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9M1".into(),
            issuer: untrusted_owner.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &untrusted_owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    let err = handle_tool_call(
        "layr0_verify_delegation",
        json!({ "leaf": untrusted_leaf }),
        &mut mcp,
    )
    .await
    .expect_err("untrusted root must fail");
    assert!(err.contains("UNTRUSTED_ROOT"), "got: {err}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "untrusted root must trigger ZERO remote did:webvh HTTP fetches"
    );

    // 2. Wrong expected_subject -> MUST trigger 0 HTTP hits!
    let valid_leaf = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9M2".into(),
            issuer: trusted_owner.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
            not_before: now - 60,
            expires_at: now + 3600,
            prf: None,
        },
        &trusted_owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    let err = handle_tool_call(
        "layr0_verify_delegation",
        json!({
            "leaf": valid_leaf,
            "expected_subject": "did:webvh:QmWrong:example.test:agents:wrong"
        }),
        &mut mcp,
    )
    .await
    .expect_err("wrong expected_subject must fail");
    assert!(err.contains("SUBJECT_MISMATCH"), "got: {err}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "SUBJECT_MISMATCH must trigger ZERO remote did:webvh HTTP fetches"
    );

    // 3. Expired delegation from trusted root -> MUST trigger 0 HTTP hits!
    let expired_leaf = sign_delegation_v1(
        &UnsignedDelegationV1 {
            id: "01JQX7W3K9M2N4P5Q6R7S8T9M3".into(),
            issuer: trusted_owner.did.clone(),
            subject: agent_id.did().to_string(),
            scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
            not_before: now - 7200,
            expires_at: now - 3600,
            prf: None,
        },
        &trusted_owner.kp,
        true,
    )
    .unwrap()
    .to_json_value();

    let err = handle_tool_call(
        "layr0_verify_delegation",
        json!({ "leaf": expired_leaf }),
        &mut mcp,
    )
    .await
    .expect_err("expired delegation must fail");
    assert!(err.contains("EXPIRED"), "got: {err}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "EXPIRED delegation must trigger ZERO remote did:webvh HTTP fetches"
    );

    // 4. Valid trusted root + 10 unrelated decoy parents pointing at decoy issuer DIDs on counting server:
    // MUST fetch ONLY the 1 real path issuer (1 total hit, 0 hits for the 10 decoys)!
    let mut decoy_parents = Vec::new();
    for i in 0..10u8 {
        let decoy = create_webvh_actor([0xA0 + i; 32], &host_enc, &format!("decoy-{i}"));
        routes
            .write()
            .unwrap()
            .insert(decoy.path.clone(), decoy.active_jsonl.clone());
        let p = sign_delegation_v1(
            &UnsignedDelegationV1 {
                id: format!("01JQX7W3K9M2N4P5Q6R7S8T9N{i}"),
                issuer: decoy.did,
                subject: agent_id.did().to_string(),
                scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
                not_before: now - 60,
                expires_at: now + 3600,
                prf: None,
            },
            &decoy.kp,
            true,
        )
        .unwrap()
        .to_json_value();
        decoy_parents.push(p);
    }

    let ok = handle_tool_call(
        "layr0_verify_delegation",
        json!({
            "leaf": valid_leaf,
            "parents": decoy_parents,
        }),
        &mut mcp,
    )
    .await
    .expect("valid trusted root with unused decoy parents must still verify");
    assert_eq!(ok["valid"], true);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "must fetch ONLY the 1 verified path issuer, NEVER the 10 decoy parent issuers"
    );

    handle.shutdown().await;
    did_task.abort();
}
