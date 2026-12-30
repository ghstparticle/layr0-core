//! Stateless-MCP / stateful-encrypted-agent boundary suite (plan U5,
//! GHST-1156; traceability names `stateless_two_agent_encrypted_staging`
//! (the mocked U5 half of R17 — the live half ships at U7) and the ADR §2
//! state-ownership inventory).
//!
//! Two real `layr0-mcp` binaries (strict `--mcp-protocol stateless`, HTTP
//! transport, modern per-request metadata on every call) talk through a mock
//! relay + directory hosted INSIDE the test process — `/health`, `/v2/send`,
//! `/v2/inbox` (WebSocket), `/cards/{did}` — so no case touches the network.
//! The mock forwards opaque bytes exactly like the production relay; all
//! crypto is the real layr0-core session machinery inside the agents.
//!
//! What this proves, per the ADR state inventory:
//! - identity, peer setup, and encrypted outbound bytes (the relay never
//!   sees plaintext) across independent MCP requests;
//! - in-process replay rejection (2048-bit window, process-local);
//! - single-delivery inbound processing plus the documented response-loss
//!   contract (keyed `layr0_receive` replays the drained batch);
//! - restart: old-session ciphertext is rejected, the process-local inbox is
//!   lost by design, and a fresh authenticated crypto session is established
//!   before messaging resumes.
//!
//! Bounded coverage (named in the ADR): pending-invoke restart loss is
//! covered by the same process-local ownership row as the inbox and by the
//! invoke-correlation unit tests in `mcp/src/tools.rs`; this suite does not
//! drive a live `layr0_invoke` across a restart.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::prelude::*;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::sync::mpsc;

const BIN: &str = env!("CARGO_BIN_EXE_layr0-mcp");
const MODERN: &str = "2026-07-28";
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPS: &str = "io.modelcontextprotocol/clientCapabilities";
const META_IDEMPOTENCY_KEY: &str = "io.layr0/idempotencyKey";

/// One scenario at a time: each owns two server processes and a mock net.
static SERIAL: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// mock relay + directory
// ---------------------------------------------------------------------------

#[derive(Default)]
struct DidInbox {
    next_id: i64,
    /// Every frame ever addressed to this DID (replay source for tests).
    history: Vec<Value>,
    /// Frames not yet pushed over a live WebSocket.
    pending: Vec<Value>,
    tx: Option<mpsc::UnboundedSender<String>>,
}

#[derive(Default)]
struct MockNet {
    inboxes: Mutex<HashMap<String, DidInbox>>,
    /// Agent Cards published via `POST /cards`, served back verbatim by
    /// `GET /cards/{did}` (wrapped like the real directory). The SDK verifies
    /// the self-signature on read, so the mock must return real signed cards.
    cards: Mutex<HashMap<String, Value>>,
}

impl MockNet {
    /// Deliver a frame to `did`: over the live socket when connected,
    /// queued otherwise. Records it in the history either way.
    fn deliver(&self, did: &str, frame: Value) {
        let mut inboxes = self.inboxes.lock().unwrap();
        let inbox = inboxes.entry(did.to_string()).or_default();
        inbox.history.push(frame.clone());
        let sent = inbox
            .tx
            .as_ref()
            .is_some_and(|tx| tx.send(frame.to_string()).is_ok());
        if !sent {
            inbox.pending.push(frame);
        }
    }

    /// Re-push a previously delivered frame verbatim (the replay attack).
    fn replay(&self, did: &str, index: usize) {
        let frame = {
            let inboxes = self.inboxes.lock().unwrap();
            inboxes.get(did).expect("inbox exists").history[index].clone()
        };
        // Bypass history bookkeeping: this is wire-level re-delivery.
        let inboxes = self.inboxes.lock().unwrap();
        let tx = inboxes
            .get(did)
            .and_then(|i| i.tx.as_ref())
            .expect("live socket for replay");
        tx.send(frame.to_string()).expect("replay frame");
    }

    /// The stored `message`-type frames addressed to `did`.
    fn message_frames(&self, did: &str) -> Vec<Value> {
        self.inboxes
            .lock()
            .unwrap()
            .get(did)
            .map(|i| {
                i.history
                    .iter()
                    .filter(|f| f["msg_type"] == "message")
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

async fn mock_publish_card(
    State(net): State<Arc<MockNet>>,
    Json(body): Json<Value>,
) -> Json<Value> {
    if let (Some(did), Some(card)) = (body["did"].as_str(), body.get("card")) {
        net.cards
            .lock()
            .unwrap()
            .insert(did.to_string(), card.clone());
    }
    Json(json!({ "ok": true }))
}

async fn mock_get_card(
    State(net): State<Arc<MockNet>>,
    AxumPath(did): AxumPath<String>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    match net.cards.lock().unwrap().get(&did) {
        Some(card) => Json(json!({ "card": card, "trust_badges": [] })).into_response(),
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(json!({ "error": "not found" })),
        )
            .into_response(),
    }
}

async fn mock_send(State(net): State<Arc<MockNet>>, Json(body): Json<Value>) -> Json<Value> {
    let to = body["to"].as_str().unwrap_or_default().to_string();
    let id = {
        let mut inboxes = net.inboxes.lock().unwrap();
        let inbox = inboxes.entry(to.clone()).or_default();
        inbox.next_id += 1;
        inbox.next_id
    };
    let frame = json!({
        "type": "message",
        "id": id,
        "from": body["from"],
        "payload": body["payload"],
        "msg_type": body["type"],
        "receiver_index": body.get("receiver_index").cloned().unwrap_or(Value::Null),
        "setup_mac": body.get("setup_mac").cloned().unwrap_or(Value::Null),
        "ts": "2026-08-15T00:00:00Z",
    });
    net.deliver(&to, frame);
    Json(json!({ "ok": true, "id": id }))
}

async fn mock_inbox_ws(
    State(net): State<Arc<MockNet>>,
    Query(params): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> axum::response::Response {
    let did = params.get("did").cloned().unwrap_or_default();
    ws.on_upgrade(move |socket| mock_inbox_session(net, did, socket))
}

async fn mock_inbox_session(net: Arc<MockNet>, did: String, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();
    let _ = sink
        .send(Message::Text(
            json!({ "type": "connected", "pending_count": 0 })
                .to_string()
                .into(),
        ))
        .await;
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    {
        let mut inboxes = net.inboxes.lock().unwrap();
        let inbox = inboxes.entry(did.clone()).or_default();
        for frame in inbox.pending.drain(..) {
            let _ = tx.send(frame.to_string());
        }
        inbox.tx = Some(tx);
    }
    loop {
        tokio::select! {
            frame = rx.recv() => match frame {
                Some(frame) => {
                    if sink.send(Message::Text(frame.into())).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
            msg = stream.next() => match msg {
                // Acks and re-auth replies from the client are ignored.
                Some(Ok(_)) => {}
                _ => break,
            },
        }
    }
}

/// Start the mock relay+directory on a loopback port; returns its base URL.
async fn start_mock_net(net: Arc<MockNet>) -> String {
    let app = Router::new()
        .route("/health", get(|| async { Json(json!({ "status": "ok" })) }))
        .route("/v2/send", post(mock_send))
        .route("/v2/inbox", get(mock_inbox_ws))
        .route(
            "/v2/webhooks",
            post(|| async { Json(json!({ "ok": true })) }),
        )
        // Directory: store published cards and serve them back wrapped, like
        // the real service. An unpublished DID is a 404.
        .route("/cards", post(mock_publish_card))
        .route("/cards/{did}", get(mock_get_card))
        .with_state(net);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock net");
    let addr: SocketAddr = listener.local_addr().expect("mock net addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve mock net");
    });
    format!("http://127.0.0.1:{}", addr.port())
}

// ---------------------------------------------------------------------------
// agent harness (real binary, strict stateless mode, isolated state dir)
// ---------------------------------------------------------------------------

struct TempConfigDir(PathBuf);

impl TempConfigDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "layr0-mcp-a2a-{}-{tag}-{nanos}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("create temp config dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempConfigDir {
    fn drop(&mut self) {
        // Debug escape hatch: keep state dirs (and agent logs) for reading.
        if std::env::var("LAYR0_TEST_KEEP").is_err() {
            let _ = std::fs::remove_dir_all(&self.0);
        } else {
            eprintln!("keeping {}", self.0.display());
        }
    }
}

struct Agent {
    child: Child,
    port: u16,
    token: String,
    client: reqwest::Client,
}

impl Agent {
    /// Start a strict-stateless HTTP agent against `dir`, wired to the mock
    /// relay/directory at `net_url`. The mock speaks plain HTTP on loopback,
    /// so the insecure-transport override is required and scoped to the test
    /// process.
    fn start(tag: &str, dir: &Path, net_url: &str) -> Self {
        // Agent logs (stderr) land in the state dir for post-mortem reading.
        let log = std::fs::File::create(dir.join(format!("agent-{tag}.log"))).expect("log file");
        let child = Command::new(BIN)
            .env("RUST_LOG", "info")
            .env("LAYR0_CONFIG_DIR", dir)
            .env("HOME", dir)
            .env("PROOFNET_ALLOW_INSECURE", "1")
            .env("LAYR0_DIRECTORY_URL", net_url)
            .env_remove("LAYR0_MCP_PROTOCOL")
            .env_remove("PROOFNET_SIGNING_KEY")
            .env_remove("PROOFNET_WEBHOOK_URL")
            .env_remove("PROOFNET_WEBHOOK_SECRET")
            .env_remove("CI")
            .args(["--mcp-protocol", "stateless", "--port", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap_or_else(|e| panic!("spawn agent {tag}: {e}"));
        let port: u16 = read_when_ready(&dir.join("port"), |v| v.parse::<u16>().is_ok())
            .parse()
            .expect("port file");
        let token = read_when_ready(&dir.join("api-token"), |v| {
            v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit())
        });
        layr0_sdk::install_pq_tls_provider();
        Self {
            child,
            port,
            token,
            client: reqwest::Client::new(),
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.port)
    }

    /// One modern stateless `tools/call` — full per-request metadata and the
    /// required transport headers, no session identifier anywhere. Returns
    /// the parsed tool-level JSON (or the raw text for non-JSON content).
    async fn call(&self, name: &str, args: Value) -> Value {
        self.call_with_meta(
            name,
            args,
            json!({ META_VERSION: MODERN, META_CLIENT_CAPS: {} }),
        )
        .await
    }

    async fn call_keyed(&self, name: &str, args: Value, key: &str) -> Value {
        self.call_with_meta(
            name,
            args,
            json!({
                META_VERSION: MODERN,
                META_CLIENT_CAPS: {},
                META_IDEMPOTENCY_KEY: key,
            }),
        )
        .await
    }

    async fn call_with_meta(&self, name: &str, args: Value, meta: Value) -> Value {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let response: Value = self
            .client
            .post(self.url())
            .header("authorization", format!("Bearer {}", self.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/call")
            .header("mcp-name", name)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": NEXT_ID.fetch_add(1, Ordering::Relaxed),
                "method": "tools/call",
                "params": { "name": name, "arguments": args, "_meta": meta }
            }))
            .send()
            .await
            .unwrap_or_else(|e| panic!("POST tools/call {name}: {e}"))
            .json()
            .await
            .expect("JSON-RPC body");
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("no tool content in {response}"))
            .to_string();
        let mut content: Value = match serde_json::from_str(&text) {
            Ok(value) => value,
            Err(_) => Value::String(text),
        };
        if response["result"]["isError"] == json!(true) {
            content = json!({ "__tool_error": content });
        }
        content
    }

    async fn status(&self) -> Value {
        self.client
            .get(format!("http://127.0.0.1:{}/status", self.port))
            .send()
            .await
            .expect("GET /status")
            .json()
            .await
            .expect("status JSON")
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_when_ready(path: &Path, valid: fn(&str) -> bool) -> String {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(contents) = std::fs::read_to_string(path) {
            let trimmed = contents.trim().to_string();
            if !trimmed.is_empty() && valid(&trimmed) {
                return trimmed;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Poll `probe` until it returns `Some(T)` or the deadline passes.
async fn wait_for<T, F, Fut>(what: &str, deadline: Duration, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let end = Instant::now() + deadline;
    loop {
        if let Some(value) = probe().await {
            return value;
        }
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Bring an agent online: create identity, connect to the mock relay.
/// Returns the agent's DID.
async fn bring_online(agent: &Agent, net_url: &str) -> String {
    let created = agent.call("layr0_create_identity", json!({})).await;
    let did = created["did"].as_str().expect("did").to_string();
    let connected = agent
        .call("layr0_connect_relay", json!({ "relay_url": net_url }))
        .await;
    assert_eq!(connected["status"], "connected", "{connected}");
    assert_eq!(connected["agent_did"], did.as_str());
    did
}

/// Establish (or re-establish) a ready crypto session from `agent` to `peer`.
async fn establish_session(agent: &Agent, peer_did: &str) {
    wait_for("crypto session ready", Duration::from_secs(30), || async {
        let result = agent
            .call("layr0_add_peer", json!({ "peer_did": peer_did }))
            .await;
        (result["session_status"] == "active" || result["status"] == "already_added").then_some(())
    })
    .await;
}

/// Drain the peer's inbox via an unkeyed modern receive.
async fn receive(agent: &Agent) -> Value {
    agent.call("layr0_receive", json!({})).await
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build test runtime")
}

// ---------------------------------------------------------------------------
// scenarios
// ---------------------------------------------------------------------------

/// R17 (mocked U5 half): two agents over strict stateless MCP — identity,
/// peer setup, encrypted outbound bytes, single-delivery inbound, in-process
/// replay rejection, and the documented response-loss contract, all across
/// independent MCP requests with no MCP session anywhere.
#[test]
fn stateless_two_agent_encrypted_staging() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let runtime = runtime();
    runtime.block_on(async {
        let net = Arc::new(MockNet::default());
        let net_url = start_mock_net(Arc::clone(&net)).await;
        let dir_a = TempConfigDir::new("staging-a");
        let dir_b = TempConfigDir::new("staging-b");
        let agent_a = Agent::start("a", dir_a.path(), &net_url);
        let agent_b = Agent::start("b", dir_b.path(), &net_url);

        let did_a = bring_online(&agent_a, &net_url).await;
        let did_b = bring_online(&agent_b, &net_url).await;
        establish_session(&agent_a, &did_b).await;

        // Encrypted outbound: the relay stores ciphertext, never plaintext.
        let plaintext = "hello encrypted boundary";
        let sent = agent_a
            .call(
                "layr0_send",
                json!({ "peer_did": did_b, "message": plaintext }),
            )
            .await;
        assert_eq!(sent["status"], "sent", "{sent}");
        assert_eq!(sent["encrypted"], true);
        let frames = net.message_frames(&did_b);
        assert!(!frames.is_empty(), "the relay must hold the outbound frame");
        for frame in &frames {
            let bytes = BASE64_STANDARD
                .decode(frame["payload"].as_str().expect("payload"))
                .expect("payload is base64");
            assert!(
                !String::from_utf8_lossy(&bytes).contains(plaintext),
                "relay-visible bytes must be ciphertext"
            );
        }

        // Single-delivery inbound, across independent MCP requests.
        let batch = wait_for("inbound delivery", Duration::from_secs(30), || async {
            let received = receive(&agent_b).await;
            (received["count"] == json!(1)).then_some(received)
        })
        .await;
        assert_eq!(batch["messages"][0]["payload"], plaintext);
        assert_eq!(batch["messages"][0]["from"], did_a.as_str());
        let again = receive(&agent_b).await;
        assert_eq!(again["count"], 0, "a drained message is delivered once");

        // In-process replay rejection: re-deliver the same ciphertext frame
        // verbatim; the replay window drops it before the inbox.
        let data_frame_index = {
            let inboxes = net.inboxes.lock().unwrap();
            inboxes
                .get(&did_b)
                .expect("b inbox")
                .history
                .iter()
                .position(|f| f["msg_type"] == "message")
                .expect("a data frame exists")
        };
        net.replay(&did_b, data_frame_index);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            agent_b.status().await["inbox_depth"],
            0,
            "replayed ciphertext must be rejected by the replay window"
        );
        assert_eq!(receive(&agent_b).await["count"], 0);

        // Documented response-loss contract (AE10): a keyed receive whose
        // response is lost replays the SAME drained batch on retry — from an
        // independent connection.
        let sent = agent_a
            .call(
                "layr0_send",
                json!({ "peer_did": did_b, "message": "second message" }),
            )
            .await;
        assert_eq!(sent["status"], "sent");
        // Wait for delivery FIRST (an early keyed receive would durably store
        // an empty batch under the key — which is the contract, not a bug).
        wait_for(
            "second message delivered",
            Duration::from_secs(30),
            || async { (agent_b.status().await["inbox_depth"] == json!(1)).then_some(()) },
        )
        .await;
        let first = agent_b
            .call_keyed("layr0_receive", json!({}), "rcv-loss-1")
            .await;
        assert_eq!(first["count"], 1, "{first}");
        let retry = agent_b
            .call_keyed("layr0_receive", json!({}), "rcv-loss-1")
            .await;
        assert_eq!(retry, first, "retry under the same key replays the batch");
        let fresh = agent_b
            .call_keyed("layr0_receive", json!({}), "rcv-loss-2")
            .await;
        assert_eq!(fresh["count"], 0, "a new key sees the now-empty inbox");
    });
}

/// AE5 + the ADR state inventory: after a restart with the same durable
/// identity, old-session ciphertext is rejected, the process-local inbox is
/// lost by design, no MCP session is restored, and a FRESH authenticated
/// crypto session carries messages again.
#[test]
fn restart_rejects_old_session_ciphertext_and_recovers() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let runtime = runtime();
    runtime.block_on(async {
        let net = Arc::new(MockNet::default());
        let net_url = start_mock_net(Arc::clone(&net)).await;
        let dir_a = TempConfigDir::new("restart-a");
        let dir_b = TempConfigDir::new("restart-b");
        let agent_a = Agent::start("a", dir_a.path(), &net_url);
        let agent_b = Agent::start("b", dir_b.path(), &net_url);

        let did_a = bring_online(&agent_a, &net_url).await;
        let did_b = bring_online(&agent_b, &net_url).await;
        establish_session(&agent_a, &did_b).await;

        // Park a message in B's process-local inbox (delivered, not drained).
        agent_a
            .call(
                "layr0_send",
                json!({ "peer_did": did_b, "message": "undrained" }),
            )
            .await;
        wait_for(
            "message parked in inbox",
            Duration::from_secs(30),
            || async { (agent_b.status().await["inbox_depth"] == json!(1)).then_some(()) },
        )
        .await;

        // Kill B; restart against the same durable state directory. The port
        // file is per-process (OS-assigned port), so drop the stale one or
        // the harness would poll the dead process's port.
        agent_b.stop();
        std::fs::remove_file(dir_b.path().join("port")).expect("remove stale port file");
        let agent_b = Agent::start("b2", dir_b.path(), &net_url);
        let status = agent_b.status().await;
        assert_eq!(
            status["identity"],
            did_b.as_str(),
            "the durable DID must be reloaded"
        );
        assert_eq!(
            status["inbox_depth"], 0,
            "the process-local inbox is lost on restart by design (ADR §2)"
        );
        // Reconnect the transport under the same identity.
        let reconnected = agent_b
            .call("layr0_connect_relay", json!({ "relay_url": net_url }))
            .await;
        assert_eq!(reconnected["agent_did"], did_b.as_str());

        // Old-session ciphertext arriving after restart is rejected: A still
        // holds its pre-restart outbound session.
        agent_a
            .call(
                "layr0_send",
                json!({ "peer_did": did_b, "message": "old-session" }),
            )
            .await;
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(
            agent_b.status().await["inbox_depth"],
            0,
            "ciphertext from a dead session must not decrypt after restart"
        );
        assert_eq!(receive(&agent_b).await["count"], 0);

        // Fresh authenticated session, then messaging resumes (B → A).
        establish_session(&agent_b, &did_a).await;
        let sent = agent_b
            .call(
                "layr0_send",
                json!({ "peer_did": did_a, "message": "after-restart" }),
            )
            .await;
        assert_eq!(sent["status"], "sent", "{sent}");
        let batch = wait_for("post-restart delivery", Duration::from_secs(30), || async {
            let received = receive(&agent_a).await;
            (received["count"].as_u64().unwrap_or(0) >= 1).then_some(received)
        })
        .await;
        let payloads = batch["messages"]
            .as_array()
            .expect("messages")
            .iter()
            .map(|m| m["payload"].as_str().unwrap_or_default().to_string())
            .collect::<Vec<_>>();
        assert!(
            payloads.iter().any(|p| p == "after-restart"),
            "fresh-session message must arrive: {payloads:?}"
        );
    });
}

/// Reconnecting replaces the agent, whose peer ids restart at 0. The first
/// peer to connect afterwards must not be taken for the trusted peer that held
/// id 0 before: it is attributed to its own DID, gets the sandbox notice, and
/// never receives messages meant for the trusted peer.
#[test]
fn reconnect_never_aliases_a_trusted_peer_to_a_new_one() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let runtime = runtime();
    runtime.block_on(async {
        let net = Arc::new(MockNet::default());
        let net_url = start_mock_net(Arc::clone(&net)).await;
        let dirs = ["local", "trusted", "stranger"]
            .map(|tag| TempConfigDir::new(&format!("reconnect-{tag}")));
        let local = Agent::start("local", dirs[0].path(), &net_url);
        let trusted = Agent::start("trusted", dirs[1].path(), &net_url);
        let stranger = Agent::start("stranger", dirs[2].path(), &net_url);
        let local_did = bring_online(&local, &net_url).await;
        let trusted_did = bring_online(&trusted, &net_url).await;
        let stranger_did = bring_online(&stranger, &net_url).await;

        establish_session(&local, &trusted_did).await;
        for (tool, status) in [
            ("layr0_proceed", "graduated"),
            ("layr0_promote", "promoted"),
        ] {
            let result = local.call(tool, json!({ "peer_did": trusted_did })).await;
            assert_eq!(result["status"], status, "{result}");
        }

        let reconnect = || async {
            let result = local
                .call("layr0_connect_relay", json!({ "relay_url": net_url }))
                .await;
            assert_eq!(result["status"], "connected", "{result}");
        };
        let next_batch = || async {
            // Wait on the depth, not on receive: an empty receive would
            // already spend the once-per-peer notice.
            wait_for("inbound delivery", Duration::from_secs(30), || async {
                (local.status().await["inbox_depth"] == json!(1)).then_some(())
            })
            .await;
            receive(&local).await
        };
        reconnect().await;

        // The stranger is now the new agent's first peer.
        establish_session(&stranger, &local_did).await;
        let to_local = json!({ "peer_did": local_did, "message": "hi" });
        let sent = stranger.call("layr0_send", to_local.clone()).await;
        assert_eq!(sent["status"], "sent", "{sent}");
        let batch = next_batch().await;
        assert_eq!(batch["messages"][0]["from"], stranger_did.as_str());
        assert_eq!(batch["untrusted_peers"], json!([stranger_did]));
        assert!(batch["system_notice"].is_string());

        // Nothing goes to the trusted peer until it has a session of its own.
        let to_trusted = json!({ "peer_did": trusted_did, "message": "secret" });
        let refused = local.call("layr0_send", to_trusted.clone()).await;
        assert!(
            refused["__tool_error"]
                .as_str()
                .is_some_and(|e| e.contains("no crypto session")),
            "{refused}"
        );
        assert!(net.message_frames(&trusted_did).is_empty());

        establish_session(&local, &trusted_did).await;
        let sent = local.call("layr0_send", to_trusted).await;
        assert_eq!(sent["status"], "sent", "{sent}");
        let received = wait_for("trusted delivery", Duration::from_secs(30), || async {
            let received = receive(&trusted).await;
            (received["count"] == json!(1)).then_some(received)
        })
        .await;
        assert_eq!(received["messages"][0]["payload"], "secret");

        // A peer known by DID but without a session can initiate again.
        reconnect().await;
        let bailed = stranger
            .call("layr0_bail", json!({ "peer_did": local_did }))
            .await;
        assert_eq!(bailed["status"], "bailed", "{bailed}");
        establish_session(&stranger, &local_did).await;
        let sent = stranger.call("layr0_send", to_local).await;
        assert_eq!(sent["status"], "sent", "{sent}");
        let batch = next_batch().await;
        assert_eq!(batch["messages"][0]["from"], stranger_did.as_str());
    });
}

/// W2 (GHST-1165 follow-up): a message larger than one relay frame budget
/// (45 KiB of packet bytes) round-trips over the relay path — the sender's
/// `layr0_send` fragments via `prepare_outbound_fragmented`, the mock relay
/// forwards each opaque ciphertext frame, and the receiver's assembling
/// inbound bridge delivers ONE intact message. Before the fix the relay
/// branch used single-packet `prepare_outbound`, so this send either failed
/// or produced an oversized relay frame, and no production sender ever
/// exercised the assembled inbound path.
#[test]
fn relay_path_large_message_fragments_and_reassembles() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let runtime = runtime();
    runtime.block_on(async {
        let net = Arc::new(MockNet::default());
        let net_url = start_mock_net(Arc::clone(&net)).await;
        let dir_a = TempConfigDir::new("frag-a");
        let dir_b = TempConfigDir::new("frag-b");
        let agent_a = Agent::start("a", dir_a.path(), &net_url);
        let agent_b = Agent::start("b", dir_b.path(), &net_url);

        let _did_a = bring_online(&agent_a, &net_url).await;
        let did_b = bring_online(&agent_b, &net_url).await;
        establish_session(&agent_a, &did_b).await;

        // ~600 KB plaintext → 14 fragments at the 45 KiB relay budget.
        // Deterministic non-repeating-block content so a splice/reorder bug
        // cannot produce an accidentally-equal payload.
        let big: String = (0..600_000 / 8)
            .map(|i| format!("{i:07x},"))
            .collect::<String>();
        let sent = agent_a
            .call("layr0_send", json!({ "peer_did": did_b, "message": big }))
            .await;
        assert_eq!(sent["status"], "sent", "{sent}");

        // The relay must have carried MULTIPLE ciphertext frames for this
        // message, none exceeding the frame budget, none containing plaintext.
        let frames = net.message_frames(&did_b);
        assert!(
            frames.len() >= 14,
            "large message must be fragmented into multiple relay frames, got {}",
            frames.len()
        );
        for frame in &frames {
            let bytes = BASE64_STANDARD
                .decode(frame["payload"].as_str().expect("payload"))
                .expect("payload is base64");
            assert!(
                bytes.len() <= layr0_sdk::standalone::RELAY_FRAGMENT_BUDGET,
                "each relay frame must fit the relay budget, got {}",
                bytes.len()
            );
            assert!(
                !String::from_utf8_lossy(&bytes).contains("0000001,"),
                "relay-visible bytes must be ciphertext"
            );
        }

        // The receiver delivers ONE intact reassembled message.
        let batch = wait_for("reassembled delivery", Duration::from_secs(30), || async {
            let received = receive(&agent_b).await;
            (received["count"].as_u64().unwrap_or(0) >= 1).then_some(received)
        })
        .await;
        assert_eq!(batch["count"], 1, "fragments must deliver as one message");
        assert_eq!(
            batch["messages"][0]["payload"].as_str().expect("payload"),
            big,
            "reassembled payload must match byte-for-byte"
        );
    });
}
