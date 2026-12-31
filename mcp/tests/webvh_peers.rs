//! `did:webvh` handling in the peer tools, with a recording custody bridge and a loopback host
//! that plays both the directory and the peers' own did.jsonl servers.
//!
//! `layr0/tests/mcp_webvh_lifecycle.rs` covers the same tools against a real daemon and relay.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::State;
use axum::http::{StatusCode, Uri};
use base64::prelude::*;
use serde_json::{json, Value};

use layr0_core::crypto::pq::ML_KEM_768_EK_LEN;
use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
use layr0_mcp::tools::{
    handle_tool_call, tool_list, AgentState, DaemonBridge, DaemonEmailStatus,
    DaemonSignedHttpHeaders, FetchedWebvhLog, InboxMessage,
};
use layr0_sdk::identity_v2::IdentityV2;
use layr0_sdk::webvh::{compute_jcs_entry_hash, PreRotatedUpdateKey};
use layr0_sdk::{AgentCard, WakeMode};

const T0: &str = "2026-01-01T00:00:00Z";
const T1: &str = "2026-01-01T00:00:01Z";

type BridgeFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

#[derive(Clone, Debug, PartialEq)]
struct Connected {
    did: String,
    x25519: String,
    mlkem768: Option<String>,
    mldsa65: Option<String>,
}

/// Records what the tools hand to the daemon and, like the daemon, refuses unknown peers.
#[derive(Default)]
struct RecordingBridge {
    connected: Mutex<Vec<Connected>>,
    sent: Mutex<Vec<String>>,
}

impl DaemonBridge for RecordingBridge {
    fn connect_peer(
        &self,
        did: String,
        x25519: String,
        versions: Vec<u16>,
        addr: Option<String>,
    ) -> BridgeFuture<'_, Value> {
        self.connect_peer_with_pq_keys(did, x25519, None, None, versions, addr)
    }

    fn connect_peer_with_pq_keys(
        &self,
        did: String,
        x25519: String,
        mlkem768: Option<String>,
        mldsa65: Option<String>,
        _versions: Vec<u16>,
        _addr: Option<String>,
    ) -> BridgeFuture<'_, Value> {
        self.connected.lock().unwrap().push(Connected {
            did: did.clone(),
            x25519,
            mlkem768,
            mldsa65,
        });
        Box::pin(async move { Ok(json!({ "status": "added", "peer_did": did })) })
    }

    fn connect_peer_with_pq_keys_and_webvh(
        &self,
        did: String,
        x25519: String,
        mlkem768: Option<String>,
        mldsa65: Option<String>,
        versions: Vec<u16>,
        addr: Option<String>,
        _webvh_log: Option<FetchedWebvhLog>,
    ) -> BridgeFuture<'_, Value> {
        self.connect_peer_with_pq_keys(did, x25519, mlkem768, mldsa65, versions, addr)
    }

    fn observe_webvh_log(
        &self,
        _peer_did: String,
        _peer_webvh_log: FetchedWebvhLog,
    ) -> BridgeFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn send_message(&self, did: String, _payload: Vec<u8>) -> BridgeFuture<'_, Value> {
        let known = self.connected.lock().unwrap().iter().any(|c| c.did == did);
        Box::pin(async move {
            if !known {
                return Err(format!(
                    "unknown_peer: unknown peer '{did}'; call Connect first"
                ));
            }
            self.sent.lock().unwrap().push(did);
            Ok(json!({ "status": "sent" }))
        })
    }

    fn recv_messages(&self, _max: usize) -> BridgeFuture<'_, Vec<InboxMessage>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn sign_http_request(
        &self,
        _method: String,
        _uri: String,
        _body: Vec<u8>,
        _ttl: Option<u64>,
    ) -> BridgeFuture<'_, DaemonSignedHttpHeaders> {
        Box::pin(async { Err("unused".into()) })
    }

    fn issue_email_delegation(
        &self,
        _mailbox: String,
        _ttl: u64,
        _service: Option<String>,
    ) -> BridgeFuture<'_, Vec<u8>> {
        Box::pin(async { Err("unused".into()) })
    }

    fn email_status(&self) -> BridgeFuture<'_, DaemonEmailStatus> {
        Box::pin(async { Err("unused".into()) })
    }
}

#[derive(Clone, Default)]
struct Host {
    addr: String,
    routes: Arc<Mutex<HashMap<String, (u16, String)>>>,
    hits: Arc<Mutex<Vec<String>>>,
}

impl Host {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = Self {
            addr: listener.local_addr().unwrap().to_string(),
            ..Self::default()
        };
        let app = axum::Router::new()
            .fallback(|State(host): State<Host>, uri: Uri| async move {
                host.hits.lock().unwrap().push(uri.path().to_string());
                match host.routes.lock().unwrap().get(uri.path()) {
                    Some((status, body)) => (StatusCode::from_u16(*status).unwrap(), body.clone()),
                    None => (StatusCode::NOT_FOUND, String::new()),
                }
            })
            .with_state(host.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        host
    }

    fn serve(&self, path: &str, status: u16, body: impl Into<String>) {
        let route = (status, body.into());
        self.routes.lock().unwrap().insert(path.into(), route);
    }

    fn serve_card(&self, id: &IdentityV2) {
        self.serve_card_with(id, None);
    }

    fn serve_card_with(&self, id: &IdentityV2, wake_mode: Option<WakeMode>) {
        let mut card = AgentCard {
            version: "1.0".into(),
            identity: id.did().into(),
            fingerprint: "pn:test".into(),
            name: "peer".into(),
            description: "test".into(),
            capabilities: vec![],
            oversight_mode: "autonomous".into(),
            supported_message_types: vec![],
            groups: vec![],
            wire_versions: vec![2, 1],
            wake_mode,
            signature: None,
            signatures: vec![],
        };
        card.sign_v2(id.mldsa65(), None).unwrap();
        self.serve(
            &format!("/cards/{}", id.did().replace('%', "%25")),
            200,
            json!({ "did": id.did(), "card": card }).to_string(),
        );
    }

    fn hits(&self) -> usize {
        self.hits.lock().unwrap().len()
    }

    /// Daemon-mode tool state pointed at this host, isolated from the user's config.
    fn state(&self) -> (AgentState, Arc<RecordingBridge>) {
        static CONFIG: OnceLock<()> = OnceLock::new();
        CONFIG.get_or_init(|| {
            let dir =
                std::env::temp_dir().join(format!("layr0-webvh-peers-{}", std::process::id()));
            std::env::set_var("LAYR0_STATE_DIR", dir);
            std::env::set_var("LAYR0_ALLOW_INSECURE", "1");
        });
        let bridge = Arc::new(RecordingBridge::default());
        let mut state = AgentState::new_with_options(
            None,
            None,
            false,
            Some(bridge.clone()),
            Some("did:key:zLocaLAgentFixture".into()),
        )
        .unwrap();
        state.directory_url = Some(format!("http://{}", self.addr));
        state.allow_insecure_local_did = true;
        (state, bridge)
    }
}

/// A real ML-KEM-768 encapsulation key.
fn mlkem_key() -> [u8; ML_KEM_768_EK_LEN] {
    layr0_core::crypto::pq::MlKem768DecapsulationKey::generate()
        .unwrap()
        .1
}

struct Peer {
    id: IdentityV2,
    x25519: IdentityKeypair,
    mlkem: Option<[u8; ML_KEM_768_EK_LEN]>,
    log: String,
    path: String,
    next: SigningIdentity,
}

impl Peer {
    /// Mint a one-entry log. With `mlkem`, the DID document has the `#pq-<kid>`, `#x25519`
    /// and `#mlkem768` verification methods that agents publish today.
    fn publish(host: &Host, name: &str, mlkem: bool) -> Self {
        let mlkem = mlkem.then(mlkem_key);
        let next = SigningIdentity::generate();
        let x25519 = IdentityKeypair::generate();
        let x25519_copy = IdentityKeypair::from_base64(&x25519.private_key_base64()).unwrap();
        let id = IdentityV2::create_with_keys_and_mlkem(
            &host.addr.replace(':', "%3A"),
            &["agents", name],
            MlDsa65KeyPair::generate().unwrap(),
            x25519_copy,
            mlkem.as_ref(),
            None,
            PreRotatedUpdateKey::generate(),
            PreRotatedUpdateKey::from_signing_identity(
                SigningIdentity::from_base64(&next.signing_key_base64()).unwrap(),
            ),
            T0,
        )
        .unwrap();
        let log = id.did_jsonl().unwrap();
        let path = format!("/agents/{name}/did.jsonl");
        host.serve(&path, 200, log.clone());
        Self {
            id,
            x25519,
            mlkem,
            log,
            path,
            next,
        }
    }

    /// The log with a signed final entry that deactivates the DID.
    fn deactivated_log(&self) -> String {
        let first: Value = serde_json::from_str(self.log.trim()).unwrap();
        let key = PreRotatedUpdateKey::from_signing_identity(
            SigningIdentity::from_base64(&self.next.signing_key_base64()).unwrap(),
        );
        let mut last = json!({
            "versionId": first["versionId"],
            "versionTime": T1,
            "parameters": { "updateKeys": [key.multikey()], "deactivated": true },
            "state": first["state"],
        });
        last["versionId"] = json!(format!("2-{}", compute_jcs_entry_hash(&last).unwrap()));
        let proof = key.consume_to_sign(&last, T1).unwrap();
        last["proof"] = json!([proof]);
        format!("{}{last}\n", self.log)
    }

    fn expected(&self) -> Connected {
        Connected {
            did: self.id.did().into(),
            x25519: BASE64_STANDARD.encode(self.id.x25519().public_key().as_bytes()),
            mlkem768: self.mlkem.map(|k| BASE64_STANDARD.encode(k)),
            mldsa65: Some(BASE64_STANDARD.encode(self.id.mldsa65().public_key().as_bytes())),
        }
    }
}

async fn call(state: &mut AgentState, tool: &str, args: Value) -> Result<Value, String> {
    handle_tool_call(tool, args, state).await
}

#[tokio::test]
async fn add_peer_resolves_all_three_keys_from_the_did_alone() {
    let host = Host::start().await;
    let peer = Peer::publish(&host, "alice", true);
    let doc = peer.id.verified_log().latest_document().to_string();
    for fragment in ["#pq-", "#x25519", "#mlkem768"] {
        assert!(doc.contains(fragment), "{fragment}");
    }
    let (mut state, bridge) = host.state();

    let args = json!({ "peer_did": peer.id.did(), "name": "Alice" });
    let res = call(&mut state, "layr0_add_peer", args).await.unwrap();
    let sources = json!({ "x25519": "did_log", "mlkem768": "did_log", "mldsa65": "did_log" });
    assert_eq!(res["peer_keys"], sources);
    assert_eq!(*bridge.connected.lock().unwrap(), [peer.expected()]);
    assert_eq!(state.peers[0].name.as_deref(), Some("Alice"));
    // No card was needed.
    assert_eq!(*host.hits.lock().unwrap(), [peer.path]);
}

#[tokio::test]
async fn a_log_without_mlkem_is_usable_and_reported() {
    let host = Host::start().await;
    let peer = Peer::publish(&host, "alice", false);
    let (mut state, bridge) = host.state();
    let args = json!({ "peer_did": peer.id.did() });
    let res = call(&mut state, "layr0_add_peer", args).await.unwrap();
    assert_eq!(res["peer_keys"]["mlkem768"], "absent");
    assert_eq!(*bridge.connected.lock().unwrap(), [peer.expected()]);
}

#[tokio::test]
async fn three_pinned_keys_work_offline() {
    let host = Host::start().await;
    let peer = Peer::publish(&host, "alice", true);
    let want = peer.expected();
    host.serve(&peer.path, 500, "");
    let (mut state, bridge) = host.state();
    let args = json!({
        "peer_did": want.did,
        "peer_x25519_pub_b64": want.x25519,
        "peer_mlkem768_pub_b64": want.mlkem768,
        "peer_mldsa65_pub_b64": want.mldsa65,
    });
    let res = call(&mut state, "layr0_add_peer", args).await.unwrap();
    assert_eq!(res["peer_keys"]["x25519"], "pinned");
    assert_eq!(*bridge.connected.lock().unwrap(), [want]);
    assert_eq!(host.hits(), 0);
}

#[tokio::test]
async fn partial_pins_are_checked_against_the_log() {
    let host = Host::start().await;
    let peer = Peer::publish(&host, "alice", true);
    let want = peer.expected();
    let (mut state, bridge) = host.state();

    let args = json!({ "peer_did": want.did, "peer_x25519_pub_b64": want.x25519 });
    let res = call(&mut state, "layr0_add_peer", args).await.unwrap();
    let sources = json!({ "x25519": "pinned", "mlkem768": "did_log", "mldsa65": "did_log" });
    assert_eq!(res["peer_keys"], sources);
    assert_eq!(
        *bridge.connected.lock().unwrap(),
        std::slice::from_ref(&want)
    );

    let other = Peer::publish(&host, "other", true).expected();
    for (field, value) in [
        ("peer_x25519_pub_b64", json!(other.x25519)),
        ("peer_mlkem768_pub_b64", json!(other.mlkem768)),
        ("peer_mldsa65_pub_b64", json!(other.mldsa65)),
    ] {
        let mut args = json!({ "peer_did": want.did });
        args[field] = value;
        let err = call(&mut state, "layr0_add_peer", args).await.unwrap_err();
        assert!(err.contains("not an active key"), "{field}: {err}");
    }
    // A malformed pin is an error, not an omitted key.
    for bad in [json!(""), json!("!!!"), json!("AAAA"), json!(7)] {
        let args = json!({ "peer_did": want.did, "peer_x25519_pub_b64": bad });
        let err = call(&mut state, "layr0_add_peer", args).await.unwrap_err();
        assert!(err.contains("peer_x25519_pub_b64"), "{err}");
    }
    assert_eq!(bridge.connected.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn unreachable_log_needs_a_pinned_x25519_and_warns() {
    let host = Host::start().await;
    let peer = Peer::publish(&host, "alice", true);
    let want = peer.expected();
    host.serve(&peer.path, 503, "");
    let (mut state, bridge) = host.state();

    for args in [
        json!({ "peer_did": want.did }),
        json!({ "peer_did": want.did, "peer_mldsa65_pub_b64": want.mldsa65 }),
    ] {
        let err = call(&mut state, "layr0_add_peer", args).await.unwrap_err();
        assert!(err.contains("cannot resolve keys"), "{err}");
    }
    assert!(state.peers.is_empty());

    let args = json!({ "peer_did": want.did, "peer_x25519_pub_b64": want.x25519 });
    let res = call(&mut state, "layr0_add_peer", args).await.unwrap();
    let warning = res["peer_keys"]["warning"].as_str().unwrap();
    assert!(warning.contains("not checked"), "{warning}");
    assert_eq!(res["peer_keys"]["mldsa65"], "absent");
    assert_eq!(bridge.connected.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn bad_logs_fail_even_with_a_pinned_key() {
    let host = Host::start().await;
    let peer = Peer::publish(&host, "alice", true);
    let stranger = Peer::publish(&host, "stranger", true);
    let want = peer.expected();
    let (mut state, bridge) = host.state();

    let mut entry: Value = serde_json::from_str(peer.log.trim()).unwrap();
    let proof = entry["proof"][0]["proofValue"]
        .as_str()
        .unwrap()
        .to_string();
    let last = if proof.ends_with('2') { "3" } else { "2" };
    entry["proof"][0]["proofValue"] = json!(format!("{}{last}", &proof[..proof.len() - 1]));

    for (label, status, body) in [
        ("deactivated", 200, peer.deactivated_log()),
        ("tampered proof", 200, entry.to_string()),
        ("another DID's log", 200, stranger.log.clone()),
        ("missing", 404, String::new()),
    ] {
        host.serve(&peer.path, status, body);
        for args in [
            json!({ "peer_did": want.did }),
            json!({ "peer_did": want.did, "peer_x25519_pub_b64": want.x25519 }),
        ] {
            let err = call(&mut state, "layr0_add_peer", args).await.unwrap_err();
            assert!(err.contains("log rejected"), "{label}: {err}");
        }
    }
    assert!(bridge.connected.lock().unwrap().is_empty());
    assert!(state.peers.is_empty());
}

#[tokio::test]
async fn discover_then_send_opens_the_session_on_demand() {
    let host = Host::start().await;
    let peer = Peer::publish(&host, "alice", true);
    host.serve_card(&peer.id);
    let (mut state, bridge) = host.state();
    let did = peer.id.did();
    let message = json!({ "peer_did": did, "message": "hi" });

    // A peer nobody discovered or added is not contacted on the strength of a send.
    let err = call(&mut state, "layr0_send", message.clone())
        .await
        .unwrap_err();
    assert!(err.starts_with("unknown_peer"), "{err}");
    assert_eq!(host.hits(), 0);

    let found = call(&mut state, "layr0_discover", json!({ "peer_did": did }))
        .await
        .unwrap();
    assert_eq!(found["agent_card"]["card"]["identity"], did);
    assert!(found.get("wake_hint").is_none());
    let sent = call(&mut state, "layr0_send", message).await.unwrap();
    assert_eq!(sent["status"], "sent");
    assert_eq!(*bridge.connected.lock().unwrap(), [peer.expected()]);
    assert_eq!(*bridge.sent.lock().unwrap(), [did]);

    // Adding explicitly after discovery works and keeps one entry per peer.
    let args = json!({ "peer_did": did, "name": "Alice" });
    call(&mut state, "layr0_add_peer", args).await.unwrap();
    assert_eq!(state.peers.len(), 1);
    assert_eq!(state.peers[0].name.as_deref(), Some("Alice"));
}

#[tokio::test]
async fn discover_says_when_a_peer_is_not_always_running() {
    let host = Host::start().await;
    let peer = Peer::publish(&host, "alice", true);
    let (mut state, _) = host.state();
    let args = json!({ "peer_did": peer.id.did() });

    host.serve_card_with(&peer.id, Some(WakeMode::Scheduled { interval_secs: 900 }));
    let requests = host.hits();
    let found = call(&mut state, "layr0_discover", args.clone())
        .await
        .unwrap();
    let hint = found["wake_hint"].as_str().unwrap();
    assert!(hint.starts_with("peer wakes on a 900s schedule"), "{hint}");
    // The card and the DID log, as before.
    assert_eq!(host.hits() - requests, 2);

    // A wake mode beside the signed card is only the directory's claim.
    host.serve_card(&peer.id);
    let path = format!("/cards/{}", peer.id.did().replace('%', "%25"));
    let (_, body) = host.routes.lock().unwrap()[&path].clone();
    let mut entry: Value = serde_json::from_str(&body).unwrap();
    entry["wake_mode"] = json!({ "mode": "webhook" });
    host.serve(&path, 200, entry.to_string());
    let found = call(&mut state, "layr0_discover", args).await.unwrap();
    assert!(found.get("wake_hint").is_none(), "{found}");
}

#[tokio::test]
async fn rejected_peer_stays_blocked_after_moving_host() {
    let host = Host::start().await;
    let peer = Peer::publish(&host, "alice", true);
    let (mut state, bridge) = host.state();
    let did = peer.id.did();
    call(&mut state, "layr0_add_peer", json!({ "peer_did": did }))
        .await
        .unwrap();
    call(&mut state, "layr0_reject", json!({ "peer_did": did }))
        .await
        .unwrap();
    assert!(state.peers.is_empty());

    let scid = did.split(':').nth(2).unwrap();
    let moved = format!("did:webvh:{scid}:elsewhere.example.com:alice");
    let (reloaded, _) = host.state();
    for state in [&mut state, &mut { reloaded }] {
        assert!(state.is_blocked(did) && state.is_blocked(&moved));
        for (tool, args) in [
            ("layr0_add_peer", json!({ "peer_did": moved })),
            ("layr0_send", json!({ "peer_did": moved, "message": "x" })),
            ("layr0_proceed", json!({ "peer_did": moved })),
        ] {
            let err = call(state, tool, args).await.unwrap_err();
            assert!(err.contains("blocked"), "{tool}: {err}");
        }
    }
    assert_eq!(bridge.connected.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn every_peer_tool_rejects_malformed_dids_without_side_effects() {
    let host = Host::start().await;
    let peer = Peer::publish(&host, "alice", true);
    let (mut state, bridge) = host.state();
    let did = peer.id.did();
    let bad = [
        "did:web:example.com".to_string(),
        "did:webvh:notascid:example.com".to_string(),
        format!("{did}:.."),
        format!("{did}:%2e%2e"),
        format!("{did}/x"),
        format!("{did}?x=1"),
        format!("{did}#x25519"),
        format!("{did}\n"),
        format!(" {did}"),
        format!("{did}:"),
    ];
    for tool in [
        "layr0_discover",
        "layr0_add_peer",
        "layr0_send",
        "layr0_proceed",
        "layr0_promote",
        "layr0_demote",
        "layr0_bail",
        "layr0_reject",
        "layr0_request_notice",
    ] {
        for did in &bad {
            let args = json!({ "peer_did": did, "message": "x" });
            let err = call(&mut state, tool, args).await.unwrap_err();
            assert!(err.contains("invalid DID"), "{tool} {did:?}: {err}");
        }
    }
    assert_eq!(host.hits(), 0);
    assert!(state.peers.is_empty() && bridge.connected.lock().unwrap().is_empty());
}

/// Without a daemon, the tools hold the session themselves. The peer proves the right X25519 key
/// was taken from its log: only the holder of that key can verify the setup MAC.
#[tokio::test]
async fn standalone_discover_then_add_sets_up_a_session_the_peer_accepts() {
    use axum::extract::ws::WebSocketUpgrade;
    use axum::routing::{get, post};

    let host = Host::start().await;
    let peer = Peer::publish(&host, "alice", true);
    host.serve_card(&peer.id);
    let did = peer.id.did();

    let frames = Arc::new(Mutex::new(Vec::<Value>::new()));
    let sink = frames.clone();
    let relay = axum::Router::new()
        .route(
            "/health",
            get(|| async { axum::Json(json!({ "status": "ok" })) }),
        )
        .route(
            "/v2/inbox",
            get(|ws: WebSocketUpgrade| async {
                ws.on_upgrade(|mut socket| async move {
                    let hello = json!({ "type": "connected", "pending_count": 0 }).to_string();
                    let _ = socket.send(hello.into()).await;
                    while socket.recv().await.is_some() {}
                })
            }),
        )
        .route(
            "/v2/send",
            post(|axum::Json(frame): axum::Json<Value>| async move {
                sink.lock().unwrap().push(frame);
                axum::Json(json!({ "ok": true, "id": 1 }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, relay).await });

    let (mut state, _) = host.state();
    state.daemon_bridge = None;
    let me = SigningIdentity::generate();
    let key = json!({ "signing_key": me.signing_key_base64() });
    call(&mut state, "layr0_load_identity", key).await.unwrap();
    let args = json!({ "relay_url": relay_url });
    call(&mut state, "layr0_connect_relay", args).await.unwrap();

    call(&mut state, "layr0_discover", json!({ "peer_did": did }))
        .await
        .unwrap();
    assert_eq!(state.peers[0].peer_id, None);
    let message = json!({ "peer_did": did, "message": "hi" });
    let err = call(&mut state, "layr0_send", message).await.unwrap_err();
    assert!(err.contains("call layr0_add_peer"), "{err}");

    // A failed attempt keeps the discovered peer, and the next one replaces it.
    host.serve(&peer.path, 503, "");
    let args = json!({ "peer_did": did });
    assert!(call(&mut state, "layr0_add_peer", args.clone())
        .await
        .is_err());
    assert_eq!(state.peers.len(), 1);
    host.serve(&peer.path, 200, peer.log.clone());
    let res = call(&mut state, "layr0_add_peer", args).await.unwrap();
    assert_eq!(res["session_status"], "setup_sent", "{res}");
    assert_eq!(res["peer_keys"]["x25519"], "did_log");
    assert_eq!(state.peers.len(), 1);
    assert!(state.peers[0].peer_id.is_some());

    let frame = frames.lock().unwrap()[0].clone();
    assert_eq!(frame["to"], did);
    let decode = |field: &str| {
        BASE64_STANDARD
            .decode(frame[field].as_str().unwrap())
            .unwrap()
    };
    let ephemeral = layr0_core::session_manager::decode_setup_payload(&decode("payload")).unwrap();
    let alice = layr0_core::session_manager::SessionManager::new(peer.x25519);
    assert!(alice.verify_session_setup_mac_with_pubkey(
        me.derive_dh_keypair().public_key(),
        layr0_core::session_manager::SetupRole::Initiator,
        frame["receiver_index"].as_u64().unwrap() as u32,
        &ephemeral,
        &decode("setup_mac"),
    ));
}

#[test]
fn every_peer_did_schema_names_both_methods() {
    let tools = tool_list();
    let described: HashSet<&str> = tools
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| {
            let text = tool["inputSchema"]["properties"]["peer_did"]["description"].as_str()?;
            assert!(
                text.contains("did:webvh") && text.contains("did:key"),
                "{tool}"
            );
            tool["name"].as_str()
        })
        .collect();
    assert_eq!(described.len(), 10, "{described:?}");
}

#[tokio::test]
async fn witnessed_did_http_500_on_witness_prohibits_x25519_fallback_in_mcp() {
    use layr0_mcp::tools::resolve_peer_keys;
    use layr0_sdk::webvh::{
        create_initial_entry, serialize_did_jsonl, WitnessDescriptor, WitnessParameter,
    };
    use layr0_sdk::ValidatedPeerDid;

    let host = Host::start().await;
    let witness_signer = SigningIdentity::generate();
    let wp = WitnessParameter {
        threshold: 1,
        witnesses: vec![WitnessDescriptor {
            id: witness_signer.to_did_key(),
            weight: 1,
        }],
    };
    let x25519 = IdentityKeypair::generate();
    let k1 = PreRotatedUpdateKey::generate();
    let k2 = PreRotatedUpdateKey::generate();
    let state = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": format!(
            "did:webvh:{{SCID}}:{}:agents:witnessed-mcp",
            host.addr.replace(':', "%3A")
        ),
    });
    let (did, entry1, _) = create_initial_entry(&state, k1, &k2, T0, false, Some(wp)).unwrap();
    let jsonl = serialize_did_jsonl(std::slice::from_ref(&entry1)).unwrap();

    host.serve("/agents/witnessed-mcp/did.jsonl", 200, jsonl);
    host.serve(
        "/agents/witnessed-mcp/did-witness.json",
        500,
        "witness down",
    );

    let peer = ValidatedPeerDid::parse(&did).unwrap();
    let args = json!({
        "peer_x25519_pub_b64": BASE64_STANDARD.encode(x25519.public_key().as_bytes()),
    });
    let err = resolve_peer_keys(&peer, &args, true, &Default::default())
        .await
        .err()
        .expect("HTTP 500 on required did-witness.json must NEVER fall back to caller X25519 pin");
    assert!(
        err.contains("witness"),
        "error should explain required witness fetch failure, got: {err}"
    );
}

#[tokio::test]
async fn default_daemon_bridge_rejects_unsupported_webvh_history_instead_of_dropping() {
    struct MinimalBridge;
    impl DaemonBridge for MinimalBridge {
        fn connect_peer(
            &self,
            _did: String,
            _x25519: String,
            _versions: Vec<u16>,
            _addr: Option<String>,
        ) -> BridgeFuture<'_, Value> {
            Box::pin(async { Ok(json!({ "status": "added" })) })
        }
        fn send_message(&self, _did: String, _payload: Vec<u8>) -> BridgeFuture<'_, Value> {
            Box::pin(async { Ok(json!({})) })
        }
        fn recv_messages(&self, _max: usize) -> BridgeFuture<'_, Vec<InboxMessage>> {
            Box::pin(async { Ok(vec![]) })
        }
        fn sign_http_request(
            &self,
            _method: String,
            _uri: String,
            _body: Vec<u8>,
            _ttl_secs: Option<u64>,
        ) -> BridgeFuture<'_, DaemonSignedHttpHeaders> {
            Box::pin(async { Err("unused".into()) })
        }
        fn issue_email_delegation(
            &self,
            _mailbox: String,
            _ttl_secs: u64,
            _service_did: Option<String>,
        ) -> BridgeFuture<'_, Vec<u8>> {
            Box::pin(async { Err("unused".into()) })
        }
        fn email_status(&self) -> BridgeFuture<'_, DaemonEmailStatus> {
            Box::pin(async { Err("unused".into()) })
        }
    }

    let bridge = MinimalBridge;
    let err = bridge
        .connect_peer_with_pq_keys_and_webvh(
            "did:webvh:QmTest:example.test:agents:a".to_string(),
            BASE64_STANDARD.encode([7u8; 32]),
            None,
            None,
            vec![2],
            None,
            Some(FetchedWebvhLog {
                did_jsonl: "{}".to_string(),
                witness_json: None,
            }),
        )
        .await
        .unwrap_err();
    assert!(
        err.contains("not supported"),
        "default bridge must fail closed instead of dropping webvh log history: {err}"
    );
    let obs_err = bridge
        .observe_webvh_log(
            "did:webvh:QmTest:example.test:agents:a".to_string(),
            FetchedWebvhLog {
                did_jsonl: "{}".to_string(),
                witness_json: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        obs_err.contains("not supported"),
        "default bridge observe_webvh_log must fail closed instead of returning Ok: {obs_err}"
    );
}

#[tokio::test]
async fn search_verifies_webvh_cards_wraps_untrusted_and_leaves_peers_empty() {
    let host = Host::start().await;
    let peer = Peer::publish(&host, "higgs", true);
    let (mut state, _) = host.state();
    host.serve_card(&peer.id);
    let card_path = format!("/cards/{}", peer.id.did().replace('%', "%25"));
    let (_, raw_entry) = host.routes.lock().unwrap()[&card_path].clone();
    let valid_entry: Value = serde_json::from_str(&raw_entry).unwrap();
    let mut tampered_entry = valid_entry.clone();
    tampered_entry["card"]["name"] = json!("Tampered");

    let envelope = json!({
        "results": [valid_entry, tampered_entry],
        "next_cursor": "cursor-2"
    });
    host.serve("/api/v1/browse", 200, envelope.to_string());

    let out = call(
        &mut state,
        "layr0_search",
        json!({ "q": "higgs", "browse": true }),
    )
    .await
    .unwrap();
    assert_eq!(out["provenance"], "untrusted_peer_data");
    assert_eq!(out["data"]["mode"], "browse");
    assert_eq!(out["data"]["request_signed"], false);
    assert!(out["data"].get("authenticated").is_none());
    assert_eq!(out["data"]["count"], 1);
    assert_eq!(out["data"]["dropped_over_cap"], 0);
    assert_eq!(out["data"]["dropped_log_unavailable"], 0);
    assert_eq!(out["data"]["dropped_verification_failed"], 1);
    assert_eq!(out["data"]["next_cursor"], "cursor-2");
    assert_eq!(out["data"]["results"][0]["card"]["identity"], peer.id.did());
    assert!(
        state.peers.is_empty(),
        "layr0_search must be strictly read-only and never remember peers locally"
    );

    // F2: MCP layr0_search rejects limit > 50 fail-closed.
    let err = call(
        &mut state,
        "layr0_search",
        json!({ "browse": true, "limit": 51 }),
    )
    .await
    .unwrap_err();
    assert!(err.contains("50"), "expected cap error, got: {err}");
}
