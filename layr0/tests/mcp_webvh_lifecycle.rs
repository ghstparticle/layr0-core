//! The full life of a `did:webvh` peer through the MCP tools, with real custody daemons, a real
//! relay, and a loopback host for the directory and did.jsonl logs. Peers are named by DID
//! only: no test here passes a public key to a tool.
//!
//! Kept in its own test binary because the trust tools persist to `LAYR0_STATE_DIR`, which is
//! process-wide.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use layr0::agent::socket::AgentClient;
use layr0::agent::{AgentDaemon, AgentDaemonConfig};
use layr0::custody::{CustodyIdentity, InitIdentityOptions, StateDirLock};
use layr0::mcp::SocketDaemonBridge;
use layr0_mcp::tools::{handle_tool_call, AgentState};
use layr0_relay::config::RelayConfig;
use layr0_relay::RelayServer;
use layr0_sdk::AgentCard;

/// Serves fixed bodies by path: `/cards/<did>` and `/agents/<name>/did.jsonl`.
#[derive(Clone)]
struct Host {
    port: u16,
    routes: Arc<Mutex<HashMap<String, String>>>,
}

impl Host {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = Self {
            port: listener.local_addr().unwrap().port(),
            routes: Arc::default(),
        };
        let routes = host.routes.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let routes = routes.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut stream);
                    let mut request = String::new();
                    let _ = reader.read_line(&mut request).await;
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 2 {
                        line.clear();
                    }
                    let path = request.split(' ').nth(1).unwrap_or_default();
                    let found = routes.lock().get(path).cloned();
                    let status = if found.is_some() { 200 } else { 404 };
                    let body = found.unwrap_or_default();
                    let response = format!(
                        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        host
    }

    /// Create a custody identity in `dir`, then publish its log and its signed card.
    fn create_agent(&self, dir: &Path, name: &str) -> String {
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let lock = StateDirLock::acquire(dir).unwrap();
        let options = InitIdentityOptions {
            host: format!("127.0.0.1%3A{}", self.port),
            path_segments: vec!["agents".into(), name.into()],
            with_legacy_ed25519: false,
            accept_weak_custody: true,
            force: true,
            allowed_client_uids: Vec::new(),
        };
        let id = CustodyIdentity::create_and_persist(&lock, &options).unwrap();
        let did = id.did().to_string();
        let mut card = AgentCard {
            version: "1.0".into(),
            identity: did.clone(),
            fingerprint: "pn:test".into(),
            name: name.into(),
            description: "test".into(),
            capabilities: vec![],
            oversight_mode: "autonomous".into(),
            supported_message_types: vec![],
            groups: vec![],
            wire_versions: vec![2, 1],
            signature: None,
            signatures: vec![],
        };
        id.sign_card(&mut card).unwrap();
        let log = std::fs::read_to_string(dir.join("did.jsonl")).unwrap();
        let mut routes = self.routes.lock();
        routes.insert(format!("/agents/{name}/did.jsonl"), log);
        routes.insert(
            format!("/cards/{}", did.replace('%', "%25")),
            json!({ "did": did, "card": card, "badges": [] }).to_string(),
        );
        did
    }

    fn mcp_state(&self, socket: &Path, did: &str) -> AgentState {
        let bridge = Arc::new(SocketDaemonBridge::new(AgentClient::new(socket)));
        let mut state =
            AgentState::new_with_options(None, None, true, Some(bridge), Some(did.into())).unwrap();
        state.directory_url = Some(format!("http://127.0.0.1:{}", self.port));
        state.allow_insecure_local_did = true;
        state
    }
}

async fn daemon(dir: &Path, relay_url: &str) -> layr0::agent::DaemonHandle {
    let mut config = AgentDaemonConfig::for_state_dir(dir.to_path_buf());
    config.accept_weak_custody = true;
    config.allow_insecure_local_relay = true;
    config.relay_url = Some(relay_url.to_string());
    config.relay_poll_interval = Duration::from_millis(100);
    let daemon = AgentDaemon::start(config).await.unwrap();
    daemon.spawn_serving().await.unwrap()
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
    let relay_dir = TempDir::new().unwrap();
    let relay = RelayServer::start(RelayConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        db_path: relay_dir.path().join("r.db").to_string_lossy().into_owned(),
        allow_insecure_local_did: true,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let (alice_dir, bob_dir) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let alice_did = host.create_agent(alice_dir.path(), "alice");
    let bob_did = host.create_agent(bob_dir.path(), "bob");
    let alice_daemon = daemon(alice_dir.path(), &relay.base_url()).await;
    let bob_daemon = daemon(bob_dir.path(), &relay.base_url()).await;
    let mut alice = host.mcp_state(alice_daemon.socket_path(), &alice_did);
    let mut bob = host.mcp_state(bob_daemon.socket_path(), &bob_did);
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
    let reloaded = host.mcp_state(alice_daemon.socket_path(), &alice_did);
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
    let mut alice = host.mcp_state(alice_daemon.socket_path(), &alice_did);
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
