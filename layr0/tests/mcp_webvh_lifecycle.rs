//! The full life of a `did:webvh` peer through the MCP tools, with real custody daemons, a real
//! relay, and a loopback host for the directory and did.jsonl logs. Peers are named by DID
//! only: no test here passes a public key to a tool.
//!
//! Kept in its own test binary because the trust tools persist to `LAYR0_STATE_DIR`, which is
//! process-wide.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;

use common::{daemon, relay, Host};
use layr0::agent::socket::AgentClient;
use layr0::mcp::SocketDaemonBridge;
use layr0_mcp::tools::{handle_tool_call, AgentState};

fn mcp_state(host: &Host, socket: &Path, did: &str) -> AgentState {
    let bridge = Arc::new(SocketDaemonBridge::new(AgentClient::new(socket)));
    let mut state =
        AgentState::new_with_options(None, None, true, Some(bridge), Some(did.into())).unwrap();
    state.directory_url = Some(format!("http://127.0.0.1:{}", host.port));
    state.allow_insecure_local_did = true;
    state
}

async fn call(state: &mut AgentState, tool: &str, args: Value) -> Result<Value, String> {
    handle_tool_call(tool, args, state).await
}

async fn receive_one(state: &mut AgentState) -> Value {
    for _ in 0..50 {
        let batch = call(state, "layr0_receive", json!({})).await.unwrap();
        assert_eq!(batch["provenance"], "untrusted_peer_data");
        if batch["data"]["count"] != 0 {
            assert_eq!(batch["data"]["count"], 1);
            return batch["data"].clone();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no message arrived");
}

#[tokio::test(flavor = "multi_thread")]
async fn discover_add_send_receive_trust_and_block_by_did_only() {
    let mcp_dir = TempDir::new().unwrap();
    std::env::set_var("LAYR0_STATE_DIR", mcp_dir.path());

    let host = Host::start().await;
    let (relay, _relay_dir) = relay().await;
    let (alice_dir, bob_dir) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let alice_did = host.create_agent(alice_dir.path(), "alice");
    let bob_did = host.create_agent(bob_dir.path(), "bob");
    let alice_daemon = daemon(alice_dir.path(), &relay.base_url()).await;
    let bob_daemon = daemon(bob_dir.path(), &relay.base_url()).await;
    let mut alice = mcp_state(&host, alice_daemon.socket_path(), &alice_did);
    let mut bob = mcp_state(&host, bob_daemon.socket_path(), &bob_did);
    let (to_alice, to_bob) = (
        json!({ "peer_did": alice_did }),
        json!({ "peer_did": bob_did }),
    );

    // Discover, then add by DID.
    let found = call(&mut alice, "layr0_discover", to_bob.clone())
        .await
        .unwrap();
    assert_eq!(found["data"]["agent_card"]["card"]["identity"], bob_did);
    let added = call(&mut alice, "layr0_add_peer", to_bob.clone())
        .await
        .unwrap();
    let sources = json!({ "x25519": "did_log", "mlkem768": "did_log", "mldsa65": "did_log" });
    assert_eq!(added["peer_keys"], sources);
    call(&mut bob, "layr0_add_peer", to_alice).await.unwrap();

    // Messages in both directions.
    let args = json!({ "peer_did": bob_did, "message": "hello bob" });
    let sent = call(&mut alice, "layr0_send", args).await.unwrap();
    assert_eq!(sent["status"], "sent");
    let got = receive_one(&mut bob).await;
    assert_eq!(got["messages"][0]["from"], alice_did);
    assert_eq!(got["messages"][0]["payload"], "hello bob");
    let args = json!({ "peer_did": alice_did, "message": "hello alice" });
    call(&mut bob, "layr0_send", args).await.unwrap();
    let got = receive_one(&mut alice).await;
    assert_eq!(got["messages"][0]["payload"], "hello alice");
    assert_eq!(got["untrusted_peers"], json!([bob_did]));

    // A sealed message uses the ML-KEM-768 key taken from the log.
    let args = json!({ "peer_did": bob_did, "message": "sealed", "sealed": true });
    let sent = call(&mut alice, "layr0_send", args).await.unwrap();
    assert_eq!(sent["sealed"], true);
    assert_eq!(
        receive_one(&mut bob).await["messages"][0]["payload"],
        "sealed"
    );

    // Trust tiers, including persistence of the allowlist.
    let notice = call(&mut alice, "layr0_request_notice", to_bob.clone())
        .await
        .unwrap();
    assert_eq!(notice["trust_level"], "untrusted");
    let step = call(&mut alice, "layr0_proceed", to_bob.clone())
        .await
        .unwrap();
    assert_eq!(step["status"], "graduated");
    let step = call(&mut alice, "layr0_promote", to_bob.clone())
        .await
        .unwrap();
    assert_eq!(step["status"], "promoted");
    let reloaded = mcp_state(&host, alice_daemon.socket_path(), &alice_did);
    assert!(reloaded.graduated_peers.contains(&bob_did));
    let step = call(&mut alice, "layr0_demote", to_bob.clone())
        .await
        .unwrap();
    assert_eq!(step["status"], "demoted_to_provisional");
    let step = call(&mut alice, "layr0_bail", to_bob.clone())
        .await
        .unwrap();
    assert_eq!(step["status"], "bailed");
    let step = call(&mut alice, "layr0_reject", to_bob.clone())
        .await
        .unwrap();
    assert_eq!(step["status"], "rejected");
    assert_eq!(step["was_allowlisted"], true);

    // The block outlives the process state, and covers messages already on the way.
    drop(alice);
    let mut alice = mcp_state(&host, alice_daemon.socket_path(), &alice_did);
    assert!(alice.is_blocked(&bob_did));
    assert!(alice.allowlist.is_empty() && alice.graduated_peers.is_empty());
    let args = json!({ "peer_did": alice_did, "message": "let me back in" });
    call(&mut bob, "layr0_send", args).await.unwrap();
    for _ in 0..10 {
        let batch = call(&mut alice, "layr0_receive", json!({})).await.unwrap();
        assert_eq!(batch["data"]["count"], 0);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for (tool, args) in [
        ("layr0_add_peer", to_bob.clone()),
        ("layr0_proceed", to_bob.clone()),
        ("layr0_send", json!({ "peer_did": bob_did, "message": "x" })),
    ] {
        let err = call(&mut alice, tool, args).await.unwrap_err();
        assert!(err.contains("blocked"), "{tool}: {err}");
    }
    let step = call(&mut alice, "layr0_reject", to_bob).await.unwrap();
    assert_eq!(step["status"], "already_blocked");

    alice_daemon.shutdown().await;
    bob_daemon.shutdown().await;
    relay.shutdown().await.unwrap();
}

/// P1 #1 Round-4 regression test (MCP): daemon-backed `layr0_add_peer` MUST submit verified
/// v2 deactivation and final X25519 withdrawal to the custody daemon via `ObserveWebvhLog`
/// BEFORE returning the eligibility error so replaying signed v1 fails closed before and
/// after daemon restart.
#[tokio::test(flavor = "multi_thread")]
async fn mcp_add_peer_commits_v2_deactivation_and_x25519_withdrawal_and_blocks_v1_replay() {
    use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
    use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
    use layr0_sdk::webvh::{
        compute_jcs_entry_hash, create_initial_entry, create_update_entry, serialize_did_jsonl,
        PreRotatedUpdateKey, WebvhLogEntry, WebvhParameters,
    };

    let mcp_dir = TempDir::new().unwrap();
    std::env::set_var("LAYR0_STATE_DIR", mcp_dir.path());

    let host = Host::start().await;
    let (relay, _relay_dir) = relay().await;
    let alice_dir = TempDir::new().unwrap();
    let alice_did = host.create_agent(alice_dir.path(), "alice-r4");
    let alice_daemon = daemon(alice_dir.path(), &relay.base_url()).await;
    let mut alice = mcp_state(&host, alice_daemon.socket_path(), &alice_did);

    // Build Peer A (v1 active -> v2 deactivated)
    let xa = *IdentityKeypair::generate().public_key();
    let mldsa_a = MlDsa65KeyPair::generate().unwrap();
    let ka1 = PreRotatedUpdateKey::generate();
    let ka2 = PreRotatedUpdateKey::generate();
    let state_a1 = build_v2_did_document_from_pubkeys_with_mlkem(
        &format!(
            "did:webvh:{{SCID}}:127.0.0.1%3A{}:agents:mcp-deact",
            host.port
        ),
        mldsa_a.public_key(),
        xa.as_bytes(),
        None,
        None,
        None,
        &[2, 1],
    );
    let (did_a, ea1, _) =
        create_initial_entry(&state_a1, ka1, &ka2, "2026-12-08T10:00:00Z", false, None).unwrap();
    let deact_params = WebvhParameters {
        method: None,
        scid: None,
        update_keys: Some(vec![ka2.multikey()]),
        next_key_hashes: Some(vec![]),
        witness: None,
        watchers: None,
        portable: None,
        deactivated: Some(true),
        ttl: None,
    };
    let hash_doc = json!({
        "versionId": ea1.version_id,
        "versionTime": "2026-12-08T10:05:00Z",
        "parameters": deact_params,
        "state": ea1.state,
    });
    let deact_vid = format!("2-{}", compute_jcs_entry_hash(&hash_doc).unwrap());
    let sign_doc = json!({
        "versionId": deact_vid,
        "versionTime": "2026-12-08T10:05:00Z",
        "parameters": deact_params,
        "state": ea1.state,
    });
    let deact_proof = serde_json::to_value(
        ka2.consume_to_sign(&sign_doc, "2026-12-08T10:05:00Z")
            .unwrap(),
    )
    .unwrap();
    let ea2 = WebvhLogEntry {
        version_id: deact_vid,
        version_time: "2026-12-08T10:05:00Z".to_string(),
        parameters: deact_params,
        state: ea1.state.clone(),
        proof: vec![deact_proof],
    };
    let jsonl_a1 = serialize_did_jsonl(std::slice::from_ref(&ea1)).unwrap();
    let jsonl_a2 = serialize_did_jsonl(&[ea1.clone(), ea2]).unwrap();

    // Build Peer B (v1 active -> v2 final X25519 withdrawal)
    let xb = *IdentityKeypair::generate().public_key();
    let mldsa_b = MlDsa65KeyPair::generate().unwrap();
    let kb1 = PreRotatedUpdateKey::generate();
    let kb2 = PreRotatedUpdateKey::generate();
    let kb3 = PreRotatedUpdateKey::generate();
    let state_b1 = build_v2_did_document_from_pubkeys_with_mlkem(
        &format!(
            "did:webvh:{{SCID}}:127.0.0.1%3A{}:agents:mcp-nox",
            host.port
        ),
        mldsa_b.public_key(),
        xb.as_bytes(),
        None,
        None,
        None,
        &[2, 1],
    );
    let (did_b, eb1, _) =
        create_initial_entry(&state_b1, kb1, &kb2, "2026-12-08T10:00:00Z", false, None).unwrap();
    let mut state_b2 = eb1.state.clone();
    if let Some(vms) = state_b2
        .get_mut("verificationMethod")
        .and_then(|v| v.as_array_mut())
    {
        vms.retain(|vm| {
            vm.get("id").and_then(|v| v.as_str()) != Some(&format!("{did_b}#key-x25519"))
        });
    }
    if let Some(obj) = state_b2.as_object_mut() {
        obj.insert("keyAgreement".to_string(), json!([]));
    }
    let eb2 = create_update_entry(
        &eb1.version_id,
        &state_b2,
        kb2,
        &kb3,
        "2026-12-08T10:05:00Z",
    )
    .unwrap();
    let jsonl_b1 = serialize_did_jsonl(std::slice::from_ref(&eb1)).unwrap();
    let jsonl_b2 = serialize_did_jsonl(&[eb1.clone(), eb2]).unwrap();

    // 1. Register signed v1 for both Peer A and Peer B via daemon-backed `layr0_add_peer`.
    host.routes
        .lock()
        .insert("/agents/mcp-deact/did.jsonl".into(), jsonl_a1.clone());
    host.routes
        .lock()
        .insert("/agents/mcp-nox/did.jsonl".into(), jsonl_b1.clone());
    let added_a = call(&mut alice, "layr0_add_peer", json!({ "peer_did": did_a }))
        .await
        .unwrap();
    assert_eq!(added_a["status"], "added");
    let added_b = call(&mut alice, "layr0_add_peer", json!({ "peer_did": did_b }))
        .await
        .unwrap();
    assert_eq!(added_b["status"], "added");

    // 2. Serve v2 deactivation / v2 final X25519 withdrawal -> `layr0_add_peer` MUST fail AND
    //    commit both retirements to the custody daemon.
    host.routes
        .lock()
        .insert("/agents/mcp-deact/did.jsonl".into(), jsonl_a2);
    host.routes
        .lock()
        .insert("/agents/mcp-nox/did.jsonl".into(), jsonl_b2);
    let err_a = call(&mut alice, "layr0_add_peer", json!({ "peer_did": did_a }))
        .await
        .unwrap_err();
    assert!(
        err_a.contains("deactivated"),
        "expected deactivated err, got: {err_a}"
    );
    let err_b = call(&mut alice, "layr0_add_peer", json!({ "peer_did": did_b }))
        .await
        .unwrap_err();
    assert!(
        err_b.contains("no active X25519"),
        "expected no active X25519 err, got: {err_b}"
    );

    // 3. Replay signed v1 both BEFORE and AFTER daemon restart -> MUST fail closed!
    host.routes
        .lock()
        .insert("/agents/mcp-deact/did.jsonl".into(), jsonl_a1.clone());
    host.routes
        .lock()
        .insert("/agents/mcp-nox/did.jsonl".into(), jsonl_b1.clone());
    let replay_a = call(&mut alice, "layr0_add_peer", json!({ "peer_did": did_a }))
        .await
        .unwrap_err();
    assert!(
        replay_a.contains("webvh_pin_violation"),
        "replaying v1 after MCP deactivation must fail with webvh_pin_violation, got: {replay_a}"
    );
    let replay_b = call(&mut alice, "layr0_add_peer", json!({ "peer_did": did_b }))
        .await
        .unwrap_err();
    assert!(
        replay_b.contains("webvh_pin_violation"),
        "replaying v1 after MCP X25519 withdrawal must fail with webvh_pin_violation, got: {replay_b}"
    );

    // Restart daemon and confirm both remain retired and v1 replay still fails!
    alice_daemon.shutdown().await;
    let alice_daemon2 = daemon(alice_dir.path(), &relay.base_url()).await;
    let mut alice2 = mcp_state(&host, alice_daemon2.socket_path(), &alice_did);
    let replay_a2 = call(&mut alice2, "layr0_add_peer", json!({ "peer_did": did_a }))
        .await
        .unwrap_err();
    assert!(replay_a2.contains("webvh_pin_violation"), "{replay_a2}");
    let replay_b2 = call(&mut alice2, "layr0_add_peer", json!({ "peer_did": did_b }))
        .await
        .unwrap_err();
    assert!(replay_b2.contains("webvh_pin_violation"), "{replay_b2}");

    alice_daemon2.shutdown().await;
    relay.shutdown().await.unwrap();
}

/// P1 #1 Round-5 regression test (MCP): when verified v2 keeps X25519 and withdraws the last
/// ML-DSA-65 signing key, daemon-backed `layr0_add_peer` MUST submit v2 via `ObserveWebvhLog`
/// BEFORE returning the missing-signing-key error so the daemon clears the stored ML-DSA-65
/// key, rejects stale v1-signed sealed mail after restart, and recovers cleanly on verified v3.
#[tokio::test(flavor = "multi_thread")]
async fn mcp_add_peer_commits_mldsa_withdrawal_rejects_stale_sealed_mail_and_recovers_on_v3() {
    use base64::prelude::*;
    use layr0_core::crypto::sealed::{
        seal_envelope, SealedRecipient, DEFAULT_SEALED_TTL_SECS, SEALED_PQ_V1_RELAY_TYPE,
    };
    use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair};
    use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
    use layr0_sdk::webvh::{
        create_initial_entry, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
    };

    let mcp_dir = TempDir::new().unwrap();
    std::env::set_var("LAYR0_STATE_DIR", mcp_dir.path());

    let host = Host::start().await;
    let (relay, relay_dir) = relay().await;
    let alice_dir = TempDir::new().unwrap();
    let alice_did = host.create_agent(alice_dir.path(), "alice-mldsa-mcp");
    let alice_daemon = daemon(alice_dir.path(), &relay.base_url()).await;
    let mut alice = mcp_state(&host, alice_daemon.socket_path(), &alice_did);

    let x_peer = *IdentityKeypair::generate().public_key();
    let mldsa_v1 = MlDsa65KeyPair::generate().unwrap();
    let mldsa_v3 = MlDsa65KeyPair::generate().unwrap();
    let k1 = PreRotatedUpdateKey::generate();
    let k2 = PreRotatedUpdateKey::generate();
    let k3 = PreRotatedUpdateKey::generate();
    let k4 = PreRotatedUpdateKey::generate();

    let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
        &format!(
            "did:webvh:{{SCID}}:127.0.0.1%3A{}:agents:mcp-mldsa-w",
            host.port
        ),
        mldsa_v1.public_key(),
        x_peer.as_bytes(),
        None,
        None,
        None,
        &[2, 1],
    );
    let (peer_did, e1, _) =
        create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();

    // v2 keeps X25519 and withdraws the ML-DSA-65 signing key!
    let mut state2 = e1.state.clone();
    if let Some(vms) = state2
        .get_mut("verificationMethod")
        .and_then(|v| v.as_array_mut())
    {
        vms.retain(|vm| {
            !vm.get("id")
                .and_then(|v| v.as_str())
                .is_some_and(|id| id.contains("#key-mldsa"))
        });
    }
    if let Some(obj) = state2.as_object_mut() {
        obj.insert("authentication".to_string(), json!([]));
        obj.insert("assertionMethod".to_string(), json!([]));
    }
    let e2 = create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();

    // v3 restores a fresh ML-DSA-65 signing key alongside X25519.
    let state3 = build_v2_did_document_from_pubkeys_with_mlkem(
        &peer_did,
        mldsa_v3.public_key(),
        x_peer.as_bytes(),
        None,
        None,
        None,
        &[2, 1],
    );
    let e3 = create_update_entry(&e2.version_id, &state3, k3, &k4, "2026-12-08T10:10:00Z").unwrap();

    let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
    let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2.clone()]).unwrap();
    let jsonl_v3 = serialize_did_jsonl(&[e1, e2, e3]).unwrap();

    // 1. Register signed v1 via daemon-backed `layr0_add_peer`.
    host.routes
        .lock()
        .insert("/agents/mcp-mldsa-w/did.jsonl".into(), jsonl_v1);
    let added = call(
        &mut alice,
        "layr0_add_peer",
        json!({ "peer_did": peer_did }),
    )
    .await
    .unwrap();
    assert_eq!(added["status"], "added");

    // 2. Serve v2 (ML-DSA-65 withdrawn, X25519 kept) -> `layr0_add_peer` MUST fail AND submit
    //    v2 via `ObserveWebvhLog` to clear the stored ML-DSA-65 signing key!
    host.routes
        .lock()
        .insert("/agents/mcp-mldsa-w/did.jsonl".into(), jsonl_v2);
    let err = call(
        &mut alice,
        "layr0_add_peer",
        json!({ "peer_did": peer_did }),
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("no active ML-DSA-65"),
        "expected missing ML-DSA-65 error, got: {err}"
    );

    // 3. Restart daemon and inject a fresh sealed message signed by the withdrawn v1 key ->
    //    MUST deliver 0 messages!
    let alice_jsonl = std::fs::read_to_string(alice_dir.path().join("did.jsonl")).unwrap();
    let alice_log = layr0_sdk::webvh::verify_did_log(
        &alice_did,
        &alice_jsonl,
        None,
        chrono::Utc::now().timestamp(),
    )
    .unwrap();
    let alice_x = alice_log.current_x25519_keys()[0];
    let alice_mlkem = alice_log.current_mlkem768_keys()[0];

    alice_daemon.shutdown().await;
    let alice_daemon2 = daemon(alice_dir.path(), &relay.base_url()).await;
    let mut alice2 = mcp_state(&host, alice_daemon2.socket_path(), &alice_did);

    let store =
        layr0_relay::store::RelayStore::open(&relay_dir.path().join("r.db").to_string_lossy())
            .unwrap();
    let limits = layr0_relay::store::StorageLimits {
        max_inbox_depth: 1000,
        max_total_messages: 50_000,
        max_total_bytes: 64 * 1024 * 1024,
        max_sender_bytes: 16 * 1024 * 1024,
    };
    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    let stale_env = seal_envelope(
        &peer_did,
        &mldsa_v1,
        SealedRecipient {
            did: &alice_did,
            x25519_pk: &alice_x,
            mlkem768_pk: &alice_mlkem,
        },
        b"stale-v1-signed-mail",
        now_secs,
        DEFAULT_SEALED_TTL_SECS,
    )
    .unwrap();
    store
        .enqueue_message(
            layr0_relay::store::NewMessage {
                recipient_did: alice_did.clone(),
                sender_did: peer_did.clone(),
                msg_type: SEALED_PQ_V1_RELAY_TYPE.to_string(),
                payload: BASE64_STANDARD.encode(stale_env.to_cbor().unwrap()),
                receiver_index: None,
                setup_mac: None,
                created_at: now_secs,
                expires_at: now_secs + DEFAULT_SEALED_TTL_SECS,
            },
            limits,
            now_secs,
        )
        .await
        .unwrap();

    let batch = call(&mut alice2, "layr0_receive", json!({})).await.unwrap();
    assert_eq!(
        batch["data"]["count"], 0,
        "sealed mail signed by withdrawn v1 key MUST NOT be delivered after restart"
    );

    // 4. Serve v3 restoring a new ML-DSA-65 key -> `layr0_add_peer` succeeds and v3-signed
    //    sealed mail delivers cleanly!
    host.routes
        .lock()
        .insert("/agents/mcp-mldsa-w/did.jsonl".into(), jsonl_v3);
    let recovered = call(
        &mut alice2,
        "layr0_add_peer",
        json!({ "peer_did": peer_did }),
    )
    .await
    .unwrap();
    assert_eq!(recovered["status"], "added");

    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    let fresh_env = seal_envelope(
        &peer_did,
        &mldsa_v3,
        SealedRecipient {
            did: &alice_did,
            x25519_pk: &alice_x,
            mlkem768_pk: &alice_mlkem,
        },
        b"fresh-v3-signed-mail",
        now_secs,
        DEFAULT_SEALED_TTL_SECS,
    )
    .unwrap();
    store
        .enqueue_message(
            layr0_relay::store::NewMessage {
                recipient_did: alice_did.clone(),
                sender_did: peer_did.clone(),
                msg_type: SEALED_PQ_V1_RELAY_TYPE.to_string(),
                payload: BASE64_STANDARD.encode(fresh_env.to_cbor().unwrap()),
                receiver_index: None,
                setup_mac: None,
                created_at: now_secs,
                expires_at: now_secs + DEFAULT_SEALED_TTL_SECS,
            },
            limits,
            now_secs,
        )
        .await
        .unwrap();
    let got = receive_one(&mut alice2).await;
    assert_eq!(got["messages"][0]["payload"], "fresh-v3-signed-mail");

    alice_daemon2.shutdown().await;
    relay.shutdown().await.unwrap();
}
