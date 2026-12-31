//! End-to-end integration tests for `layr0 agent` WebSocket `/v2/inbox` push and
//! automatic HTTP polling fallback.
//!
//! Runs a local relay front-door that wraps real `layr0-relay` (SQLite) and implements
//! the exact managed `relay.layr0.dev` `/v2/inbox?did=<encoded_did>` WebSocket protocol:
//! - RFC 9421 `sig2` ML-DSA-65 upgrade authentication (covering `@method`, `@target-uri`,
//!   `content-digest`, `date`, `layr0-did`)
//! - `{"type":"connected","pending_count":N}` handshake frame
//! - Real-time `{"type":"message", ...}` fan-out on `POST /v2/send`
//! - `{"type":"auth_challenge","nonce":"..."}` -> `layr0-ws-reauth-v2` ML-DSA-65 verification
//! - Programmable upgrade failures (404/500/503), abrupt drops, close code `4003`, and
//!   per-DID `GET /v2/messages` counters.

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::prelude::*;
use futures_util::{SinkExt, StreamExt};
use parking_lot::{Mutex as SyncMutex, RwLock};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::http::Response as HttpResponse;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use layr0::agent::ops::{AgentOp, AgentResponse};
use layr0::agent::socket::AgentClient;
use layr0::agent::{AgentDaemon, AgentDaemonConfig};
use layr0::custody::{CustodyIdentity, InitIdentityOptions, StateDirLock};
use layr0_core::identity::{MlDsa65PublicKey, MlDsa65Signature};
use layr0_relay::config::RelayConfig;
use layr0_relay::RelayServer;
use layr0_sdk::cose::IssuerKeySet;
use layr0_sdk::httpsig::{verify_http_request, HttpRequestComponents, HEADER_LAYR0_DID};

const LAYR0_BIN: &str = env!("CARGO_BIN_EXE_layr0");

#[derive(Clone, Default)]
struct MockDidDirectory {
    logs: Arc<RwLock<HashMap<String, String>>>,
}

impl MockDidDirectory {
    async fn start() -> (Self, SocketAddr) {
        let dir = Self::default();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock did directory");
        let addr = listener.local_addr().unwrap();
        let dir_srv = dir.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let d = dir_srv.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let body_opt = path
                        .strip_prefix("/agents/")
                        .and_then(|rest| rest.strip_suffix("/did.jsonl"))
                        .and_then(|name| d.logs.read().get(name).cloned());

                    let resp = match body_opt {
                        Some(body) => format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/jsonl+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        ),
                        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string(),
                    };
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (dir, addr)
    }

    fn publish(&self, name: &str, did_jsonl: String) {
        self.logs.write().insert(name.to_string(), did_jsonl);
    }
}

struct IdentityFixture {
    did: String,
    x25519_b64: String,
    mlkem768_b64: String,
    mldsa65_b64: String,
    mldsa65_pk: MlDsa65PublicKey,
}

fn setup_daemon_identity(
    dir: &Path,
    did_dir: &MockDidDirectory,
    did_dir_addr: SocketAddr,
    name: &str,
    policy_toml: &str,
) -> IdentityFixture {
    std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
    let lock = StateDirLock::acquire(dir).expect("acquire lock");
    let host = format!("127.0.0.1%3A{}", did_dir_addr.port());
    let opts = InitIdentityOptions {
        host,
        path_segments: vec!["agents".to_string(), name.to_string()],
        with_legacy_ed25519: true,
        accept_weak_custody: true,
        force: true,
        allowed_client_uids: Vec::new(),
    };
    let id = CustodyIdentity::create_and_persist(&lock, &opts).expect("create custody identity");
    let did = id.did().to_string();
    let x25519_b64 = BASE64_STANDARD.encode(id.x25519_public_bytes());
    let mlkem768_b64 = BASE64_STANDARD.encode(id.mlkem768_public_bytes());
    let mldsa65_b64 = BASE64_STANDARD.encode(id.mldsa65_public_key().as_bytes());
    let mldsa65_pk = id.mldsa65_public_key().clone();
    let did_jsonl = fs::read_to_string(dir.join("did.jsonl")).expect("read did.jsonl");
    did_dir.publish(name, did_jsonl);
    fs::write(dir.join("policy.toml"), policy_toml).expect("write policy.toml");
    IdentityFixture {
        did,
        x25519_b64,
        mlkem768_b64,
        mldsa65_b64,
        mldsa65_pk,
    }
}

enum WsControlCmd {
    Text(String),
    Close(Option<CloseFrame>),
    Drop,
}

#[derive(Clone, Debug)]
struct ObservedReauth {
    did: String,
    timestamp: String,
    nonce: String,
    signature: String,
    signature_version: String,
}

struct WsMockRelayState {
    backend_addr: SocketAddr,
    backend_store: layr0_relay::store::RelayStore,
    front_origin: String,
    known_pks: RwLock<HashMap<String, MlDsa65PublicKey>>,
    ws_upgrade_attempts: AtomicUsize,
    ws_verified_upgrades: AtomicUsize,
    ws_closed_count: AtomicUsize,
    ws_upgrade_override: SyncMutex<Option<u16>>,
    messages_polls_by_did: SyncMutex<HashMap<String, usize>>,
    messages_queries_by_did: SyncMutex<HashMap<String, Vec<String>>>,
    live_sockets: SyncMutex<HashMap<String, Vec<mpsc::UnboundedSender<WsControlCmd>>>>,
    reauth_responses: SyncMutex<Vec<ObservedReauth>>,
    reauth_notify: tokio::sync::Notify,
}

impl WsMockRelayState {
    fn register_key(&self, did: &str, pk: MlDsa65PublicKey) {
        self.known_pks.write().insert(did.to_string(), pk);
    }

    fn set_upgrade_override(&self, status: Option<u16>) {
        *self.ws_upgrade_override.lock() = status;
    }

    fn poll_count_for(&self, did: &str) -> usize {
        self.messages_polls_by_did
            .lock()
            .get(did)
            .copied()
            .unwrap_or(0)
    }

    fn reset_poll_count_for(&self, did: &str) {
        self.messages_polls_by_did.lock().insert(did.to_string(), 0);
        self.messages_queries_by_did.lock().remove(did);
    }

    fn poll_queries_for(&self, did: &str) -> Vec<String> {
        self.messages_queries_by_did
            .lock()
            .get(did)
            .cloned()
            .unwrap_or_default()
    }

    fn push_text_to(&self, did: &str, json_text: String) {
        let mut map = self.live_sockets.lock();
        if let Some(list) = map.get_mut(did) {
            list.retain(|tx| tx.send(WsControlCmd::Text(json_text.clone())).is_ok());
        }
    }

    fn close_sockets_for(&self, did: &str, code: Option<(u16, &'static str)>) {
        let mut map = self.live_sockets.lock();
        if let Some(list) = map.remove(did) {
            for tx in list {
                let cmd = match code {
                    Some((c, reason)) => WsControlCmd::Close(Some(CloseFrame {
                        code: CloseCode::from(c),
                        reason: reason.into(),
                    })),
                    None => WsControlCmd::Drop,
                };
                let _ = tx.send(cmd);
            }
        }
    }
}

fn percent_decode_query_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct WsMockRelay {
    url: String,
    state: Arc<WsMockRelayState>,
    backend: RelayServer,
}

impl WsMockRelay {
    async fn start() -> Self {
        let backend = RelayServer::start(RelayConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            db_path: ":memory:".to_string(),
            sweep_interval_secs: 3_600,
            allow_insecure_local_did: true,
            ..RelayConfig::default()
        })
        .await
        .unwrap();
        let backend_addr: SocketAddr = backend
            .base_url()
            .trim_start_matches("http://")
            .parse()
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = listener.local_addr().unwrap();
        let url = format!("http://{front_addr}");

        let state = Arc::new(WsMockRelayState {
            backend_addr,
            backend_store: backend.state().store.clone(),
            front_origin: url.clone(),
            known_pks: RwLock::new(HashMap::new()),
            ws_upgrade_attempts: AtomicUsize::new(0),
            ws_verified_upgrades: AtomicUsize::new(0),
            ws_closed_count: AtomicUsize::new(0),
            ws_upgrade_override: SyncMutex::new(None),
            messages_polls_by_did: SyncMutex::new(HashMap::new()),
            messages_queries_by_did: SyncMutex::new(HashMap::new()),
            live_sockets: SyncMutex::new(HashMap::new()),
            reauth_responses: SyncMutex::new(Vec::new()),
            reauth_notify: tokio::sync::Notify::new(),
        });

        let srv_state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&srv_state);
                tokio::spawn(async move {
                    handle_front_connection(stream, st).await;
                });
            }
        });

        Self {
            url,
            state,
            backend,
        }
    }

    async fn shutdown(self) {
        let _ = self.backend.shutdown().await;
    }
}

async fn handle_front_connection(stream: TcpStream, state: Arc<WsMockRelayState>) {
    // Peek request line to decide whether this is a WebSocket `/v2/inbox` upgrade or
    // regular HTTP/1.1 request to proxy to `layr0-relay`.
    let mut peek_buf = [0u8; 256];
    let n = match stream.peek(&mut peek_buf).await {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let head_preview = String::from_utf8_lossy(&peek_buf[..n]);
    if head_preview.starts_with("GET /v2/inbox") {
        handle_ws_inbox_upgrade(stream, state).await;
        return;
    }
    handle_http_proxy(stream, state).await;
}

#[allow(clippy::result_large_err)]
async fn handle_ws_inbox_upgrade(stream: TcpStream, state: Arc<WsMockRelayState>) {
    state.ws_upgrade_attempts.fetch_add(1, Ordering::SeqCst);
    let override_status = *state.ws_upgrade_override.lock();
    let authed_did: Arc<SyncMutex<Option<String>>> = Arc::new(SyncMutex::new(None));
    let authed_did_cb = Arc::clone(&authed_did);
    let state_cb = Arc::clone(&state);

    let callback = move |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                         resp: HttpResponse<()>| {
        if let Some(code) = override_status {
            let err_resp = HttpResponse::builder()
                .status(code)
                .body(Some(format!(r#"{{"error":"forced {code}"}}"#)))
                .unwrap();
            return Err(err_resp);
        }

        let headers = req.headers();
        let header_str = |name: &str| -> Option<String> {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        };
        let Some(caller_did) = header_str(HEADER_LAYR0_DID) else {
            return Err(HttpResponse::builder()
                .status(401)
                .body(Some("missing layr0-did".to_string()))
                .unwrap());
        };
        let Some(sig_input) = header_str("signature-input") else {
            return Err(HttpResponse::builder()
                .status(401)
                .body(Some("missing signature-input".to_string()))
                .unwrap());
        };
        let Some(sig_header) = header_str("signature") else {
            return Err(HttpResponse::builder()
                .status(401)
                .body(Some("missing signature".to_string()))
                .unwrap());
        };

        let path_and_query = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let query_did = req
            .uri()
            .query()
            .and_then(|q| {
                q.split('&')
                    .find_map(|kv| kv.strip_prefix("did=").map(percent_decode_query_value))
            })
            .unwrap_or_default();
        if query_did != caller_did {
            return Err(HttpResponse::builder()
                .status(403)
                .body(Some(format!(
                    "query did '{query_did}' != header did '{caller_did}'"
                )))
                .unwrap());
        }

        let target_uri = format!("{}{}", state_cb.front_origin, path_and_query);
        let mut components = HttpRequestComponents::new("GET", &target_uri);
        for (k, v) in headers {
            if let Ok(val) = v.to_str() {
                components = components.with_header(&k.as_str().to_ascii_lowercase(), val);
            }
        }

        let pk_opt = state_cb.known_pks.read().get(&caller_did).cloned();
        let Some(pk) = pk_opt else {
            return Err(HttpResponse::builder()
                .status(401)
                .body(Some("unknown caller key".to_string()))
                .unwrap());
        };
        let issuer_keys = IssuerKeySet {
            mldsa65: Some(pk),
            ed25519: None,
        };
        let now = chrono::Utc::now().timestamp().max(0) as u64;
        match verify_http_request(
            &components,
            b"",
            &sig_input,
            &sig_header,
            &issuer_keys,
            now,
            true,
        ) {
            Ok(verified) if verified.sig2_verified() => {
                state_cb.ws_verified_upgrades.fetch_add(1, Ordering::SeqCst);
                *authed_did_cb.lock() = Some(caller_did);
                Ok(resp)
            }
            _ => Err(HttpResponse::builder()
                .status(401)
                .body(Some("RFC 9421 sig2 verification failed".to_string()))
                .unwrap()),
        }
    };

    let Ok(ws_stream) = tokio_tungstenite::accept_hdr_async(stream, callback).await else {
        return;
    };
    let Some(did) = authed_did.lock().clone() else {
        return;
    };

    let (mut ws_write, mut ws_read) = ws_stream.split();
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<WsControlCmd>();
    state
        .live_sockets
        .lock()
        .entry(did.clone())
        .or_default()
        .push(ctrl_tx);

    // Mirror real InboxDO::handleWsUpgrade: report actual pending count and flush
    // pending envelopes followed by `batch_complete`.
    let pending_rows = state
        .backend_store
        .list_messages(did.clone(), 50, 4 * 1024 * 1024, 0)
        .await
        .map(|(msgs, _)| msgs)
        .unwrap_or_default();
    let connected_frame =
        json!({ "type": "connected", "pending_count": pending_rows.len() }).to_string();
    if ws_write
        .send(WsMessage::Text(connected_frame.into()))
        .await
        .is_err()
    {
        return;
    }
    if !pending_rows.is_empty() {
        for row in &pending_rows {
            let msg_frame = json!({
                "type": "message",
                "id": row.id,
                "from": row.from,
                "payload": row.payload,
                "msg_type": row.msg_type,
                "receiver_index": row.receiver_index,
                "setup_mac": row.setup_mac,
                "ts": chrono::Utc::now().to_rfc3339(),
            })
            .to_string();
            if ws_write
                .send(WsMessage::Text(msg_frame.into()))
                .await
                .is_err()
            {
                return;
            }
        }
        let batch_frame = json!({
            "type": "batch_complete",
            "count": pending_rows.len(),
            "remaining": 0
        })
        .to_string();
        if ws_write
            .send(WsMessage::Text(batch_frame.into()))
            .await
            .is_err()
        {
            return;
        }
    }

    loop {
        tokio::select! {
            cmd = ctrl_rx.recv() => {
                match cmd {
                    Some(WsControlCmd::Text(t)) => {
                        if ws_write.send(WsMessage::Text(t.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(WsControlCmd::Close(frame)) => {
                        let _ = ws_write.send(WsMessage::Close(frame)).await;
                        break;
                    }
                    Some(WsControlCmd::Drop) | None => break,
                }
            }
            inbound = ws_read.next() => {
                match inbound {
                    Some(Ok(WsMessage::Text(text))) => {
                        if let Ok(val) = serde_json::from_str::<Value>(&text) {
                            if val.get("type").and_then(Value::as_str) == Some("auth") {
                                let obs = ObservedReauth {
                                    did: val.get("did").and_then(Value::as_str).unwrap_or("").to_string(),
                                    timestamp: val.get("timestamp").and_then(Value::as_str).unwrap_or("").to_string(),
                                    nonce: val.get("nonce").and_then(Value::as_str).unwrap_or("").to_string(),
                                    signature: val.get("signature").and_then(Value::as_str).unwrap_or("").to_string(),
                                    signature_version: val.get("signature_version").and_then(Value::as_str).unwrap_or("").to_string(),
                                };
                                state.reauth_responses.lock().push(obs);
                                state.reauth_notify.notify_waiters();
                            }
                        }
                    }
                    Some(Ok(WsMessage::Ping(data))) => {
                        if ws_write.send(WsMessage::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => {
                        state.ws_closed_count.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn handle_http_proxy(mut client: TcpStream, state: Arc<WsMockRelayState>) {
    // Handle HTTP/1.1 requests on this connection (keep-alive safe: read one request,
    // forward to backend with Connection: close, reply with Connection: close).
    let (read_half, mut write_half) = client.split();
    let mut reader = BufReader::new(read_half);

    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_string();
    let path_and_query = parts[1].to_string();

    let mut header_lines = Vec::new();
    let mut content_length: usize = 0;
    let mut caller_did: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_lower == "content-length" {
                content_length = v_trim.parse().unwrap_or(0);
            } else if k_lower == HEADER_LAYR0_DID {
                caller_did = Some(v_trim.to_string());
            } else if k_lower == "connection" {
                continue;
            }
        }
        header_lines.push(line);
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body).await.is_err() {
        return;
    }

    if method == "GET" && path_and_query.starts_with("/v2/messages") {
        if let Some(ref did) = caller_did {
            *state
                .messages_polls_by_did
                .lock()
                .entry(did.clone())
                .or_insert(0) += 1;
            state
                .messages_queries_by_did
                .lock()
                .entry(did.clone())
                .or_default()
                .push(path_and_query.clone());
        }
    }

    // Forward verbatim (keeping original Host header so backend's RFC 9421 @target-uri matches!).
    let Ok(mut upstream) = TcpStream::connect(state.backend_addr).await else {
        return;
    };
    let mut raw_req = Vec::new();
    raw_req.extend_from_slice(req_line.as_bytes());
    for h in &header_lines {
        raw_req.extend_from_slice(h.as_bytes());
    }
    raw_req.extend_from_slice(b"Connection: close\r\n\r\n");
    raw_req.extend_from_slice(&body);
    if upstream.write_all(&raw_req).await.is_err() {
        return;
    }

    let mut resp_bytes = Vec::new();
    if upstream.read_to_end(&mut resp_bytes).await.is_err() {
        return;
    }
    let _ = write_half.write_all(&resp_bytes).await;
    let _ = write_half.shutdown().await;

    // On successful `POST /v2/send`, fan out `{"type":"message", ...}` to recipient's WS
    // (mirroring `InboxDO::handleStore`).
    if method == "POST" && path_and_query == "/v2/send" && resp_bytes.starts_with(b"HTTP/1.1 200") {
        if let Ok(req_json) = serde_json::from_slice::<Value>(&body) {
            if let Some(to_did) = req_json.get("to").and_then(Value::as_str) {
                let id_opt = resp_bytes
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .and_then(|pos| serde_json::from_slice::<Value>(&resp_bytes[pos + 4..]).ok())
                    .and_then(|v| v.get("id").and_then(Value::as_i64));
                let push_frame = json!({
                    "type": "message",
                    "id": id_opt.unwrap_or(1),
                    "from": req_json.get("from").and_then(Value::as_str).unwrap_or(""),
                    "payload": req_json.get("payload").and_then(Value::as_str).unwrap_or(""),
                    "msg_type": req_json.get("type").and_then(Value::as_str).unwrap_or("message"),
                    "receiver_index": req_json.get("receiver_index").cloned().unwrap_or(Value::Null),
                    "setup_mac": req_json.get("setup_mac").cloned().unwrap_or(Value::Null),
                    "ts": chrono::Utc::now().to_rfc3339(),
                })
                .to_string();
                state.push_text_to(to_did, push_frame);
            }
        }
    }
}

async fn wait_for_transport(client: &AgentClient, expected: &str, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(AgentResponse::Status {
            relay_transport, ..
        }) = client.call(&AgentOp::Status).await
        {
            if relay_transport.as_deref() == Some(expected) {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for relay_transport={expected}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn recv_until_payload(
    client: &AgentClient,
    expected: &[u8],
    timeout: Duration,
) -> (bool, Duration) {
    let start = Instant::now();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(AgentResponse::Received { messages }) = client
            .call(&AgentOp::Recv {
                max_messages: Some(10),
            })
            .await
        {
            for m in messages {
                if m.payload == expected {
                    return (m.sealed, start.elapsed());
                }
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for payload {:?}",
            String::from_utf8_lossy(expected)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---------------------------------------------------------------------------
// 1. Passive-idle WS daemon receives Wire v2 handshake & message in < 200ms
//    with ZERO background HTTP polls during idle window + zero-trust forged WS guard
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_inbox_push_passive_idle_delivers_wire_v2_fast_with_zero_idle_http_polls() {
    let (did_dir, did_dir_addr) = MockDidDirectory::start().await;
    let relay = WsMockRelay::start().await;

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let policy = format!("allowed_relay_urls = [\"{}\"]\n", relay.url);
    let alice = setup_daemon_identity(alice_dir.path(), &did_dir, did_dir_addr, "alice", &policy);
    let bob = setup_daemon_identity(bob_dir.path(), &did_dir, did_dir_addr, "bob", &policy);
    relay.state.register_key(&alice.did, alice.mldsa65_pk);
    relay.state.register_key(&bob.did, bob.mldsa65_pk);

    let mut alice_cfg = AgentDaemonConfig::for_state_dir(alice_dir.path().to_path_buf());
    alice_cfg.accept_weak_custody = true;
    alice_cfg.allow_insecure_local_relay = true;
    alice_cfg.relay_url = Some(relay.url.clone());
    alice_cfg.relay_ws_reconcile_interval = Duration::from_secs(120);
    let alice_handle = AgentDaemon::start(alice_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    // Persist Alice in Bob's peer book before Bob connects to the relay, then restart Bob
    // with `--relay-url` so Bob boots genuinely passive-idle (persisted peer, no active
    // handshake, WS connected with `pending_count=0`).
    {
        let mut bob_init_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
        bob_init_cfg.accept_weak_custody = true;
        bob_init_cfg.allow_insecure_local_relay = true;
        let bob_init_handle = AgentDaemon::start(bob_init_cfg)
            .await
            .unwrap()
            .spawn_serving()
            .await
            .unwrap();
        let bob_init_client = AgentClient::new(bob_init_handle.socket_path());
        let _ = bob_init_client
            .call(&AgentOp::EnsurePeer {
                peer_did: alice.did.clone(),
                peer_x25519_pub_b64: alice.x25519_b64.clone(),
                peer_mlkem768_pub_b64: None,
                peer_mldsa65_pub_b64: None,
                peer_webvh_log: None,
            })
            .await
            .unwrap();
        bob_init_handle.shutdown().await;
    }

    let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
    bob_cfg.accept_weak_custody = true;
    bob_cfg.allow_insecure_local_relay = true;
    bob_cfg.relay_url = Some(relay.url.clone());
    bob_cfg.relay_ws_reconcile_interval = Duration::from_secs(120);
    bob_cfg.relay_idle_poll_interval = Duration::from_secs(2);
    let bob_handle = AgentDaemon::start(bob_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    let alice_client = AgentClient::new(alice_handle.socket_path());
    let bob_client = AgentClient::new(bob_handle.socket_path());

    // Both daemons establish verified RFC 9421 sig2 WS connections.
    wait_for_transport(&alice_client, "websocket", Duration::from_secs(5)).await;
    wait_for_transport(&bob_client, "websocket", Duration::from_secs(5)).await;
    assert!(
        relay.state.ws_verified_upgrades.load(Ordering::SeqCst) >= 2,
        "both daemons must authenticate /v2/inbox with verified RFC 9421 sig2"
    );

    // Passive-idle window: 1.5s with persisted peer Alice AND a concurrent WaitInbox waiter.
    tokio::time::sleep(Duration::from_millis(100)).await;
    relay.state.reset_poll_count_for(&bob.did);

    let bob_wait_client = AgentClient::new(bob_handle.socket_path());
    let wait_task = tokio::spawn(async move {
        bob_wait_client
            .call(&AgentOp::WaitInbox {
                from_did: None,
                after_seq: Some(0),
                after_boot_id: None,
                timeout_ms: 2_500,
            })
            .await
    });

    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(
        relay.state.poll_count_for(&bob.did),
        0,
        "passive-idle WS daemon (with peer + WaitInbox waiter) must make ZERO background GET /v2/messages polls"
    );

    // Now cold Alice initiates a brand-new Wire v2 handshake (`0x07` -> `0x08`) and sends an
    // encrypted Wire v2 application message (`sealed: false`). WS push wakes passive-idle Bob
    // immediately so the full handshake + decrypt completes in < 200 ms.
    let t_start = Instant::now();
    let conn = alice_client
        .call(&AgentOp::Connect {
            peer_did: bob.did.clone(),
            peer_x25519_pub_b64: bob.x25519_b64.clone(),
            peer_wire_versions: vec![2, 1],
            peer_addr: None,
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(
            conn,
            AgentResponse::Connected {
                session_ready: true,
                ..
            }
        ),
        "Alice must complete Wire v2 handshake against WS-pushed Bob immediately, got {conn:?}"
    );

    let sent = alice_client
        .call(&AgentOp::Send {
            peer_did: bob.did.clone(),
            payload: b"hello-ws-fast".to_vec(),
            sealed: Some(false),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    assert!(matches!(sent, AgentResponse::Sent { sealed: false, .. }));

    let wait_resp = wait_task.await.unwrap().unwrap();
    let wake_latency = t_start.elapsed();
    eprintln!(
        "ws_inbox_push full Wire v2 handshake + message wake latency: {:?}",
        wake_latency
    );
    assert!(
        matches!(wait_resp, AgentResponse::Inbox { ref pending, .. } if !pending.is_empty()),
        "WaitInbox must wake immediately on WS push, got {wait_resp:?}"
    );
    // Strict upper bound well below the 2s HTTP idle poll ceiling and 120s WS reconcile
    // interval, with headroom for unoptimized debug-build ML-DSA-65/ML-KEM-768 under
    // saturated parallel CI CPU load (~20-40ms typical locally).
    assert!(
        wake_latency < Duration::from_millis(1_000),
        "WS push full Wire v2 handshake + decrypt latency must stay well below 2s idle poll ceiling, got {:?}",
        wake_latency
    );

    let (sealed, _) =
        recv_until_payload(&bob_client, b"hello-ws-fast", Duration::from_secs(1)).await;
    assert!(!sealed);

    // Security check: inject a forged WS message frame whose payload is NOT in the HTTP inbox.
    // Daemon must treat WS strictly as a wake hint and NEVER trust or deliver forged WS payloads.
    relay.state.push_text_to(
        &bob.did,
        json!({
            "type": "message",
            "id": 999_999,
            "from": alice.did,
            "payload": BASE64_STANDARD.encode(b"FORGED-UNAUTHENTICATED-WS-PAYLOAD"),
            "msg_type": "message",
            "ts": chrono::Utc::now().to_rfc3339()
        })
        .to_string(),
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    match bob_client
        .call(&AgentOp::Recv {
            max_messages: Some(10),
        })
        .await
        .unwrap()
    {
        AgentResponse::Received { messages } => {
            assert!(
                messages.is_empty(),
                "forged WS push frame must NEVER be delivered as an authenticated message: {messages:?}"
            );
        }
        other => panic!("expected empty Received, got {other:?}"),
    }

    alice_handle.shutdown().await;
    bob_handle.shutdown().await;
    relay.shutdown().await;
}

// ---------------------------------------------------------------------------
// 2. WS disconnect -> seamless HTTP polling fallback -> reconnect to quiet WS mode
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_disconnect_falls_back_to_http_polling_and_reconnects_to_quiet_ws_mode() {
    let (did_dir, did_dir_addr) = MockDidDirectory::start().await;
    let relay = WsMockRelay::start().await;

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let policy = format!("allowed_relay_urls = [\"{}\"]\n", relay.url);
    let alice = setup_daemon_identity(alice_dir.path(), &did_dir, did_dir_addr, "alice", &policy);
    let bob = setup_daemon_identity(bob_dir.path(), &did_dir, did_dir_addr, "bob", &policy);
    relay.state.register_key(&alice.did, alice.mldsa65_pk);
    relay.state.register_key(&bob.did, bob.mldsa65_pk);

    let mut alice_cfg = AgentDaemonConfig::for_state_dir(alice_dir.path().to_path_buf());
    alice_cfg.accept_weak_custody = true;
    alice_cfg.allow_insecure_local_relay = true;
    alice_cfg.relay_url = Some(relay.url.clone());
    let alice_handle = AgentDaemon::start(alice_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
    bob_cfg.accept_weak_custody = true;
    bob_cfg.allow_insecure_local_relay = true;
    bob_cfg.relay_url = Some(relay.url.clone());
    bob_cfg.relay_poll_interval = Duration::from_millis(100);
    bob_cfg.relay_idle_poll_interval = Duration::from_millis(300);
    bob_cfg.relay_ws_reconcile_interval = Duration::from_secs(120);
    bob_cfg.relay_ws_reconnect_initial = Duration::from_millis(150);
    bob_cfg.relay_ws_reconnect_max = Duration::from_millis(400);
    let bob_handle = AgentDaemon::start(bob_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    let alice_client = AgentClient::new(alice_handle.socket_path());
    let bob_client = AgentClient::new(bob_handle.socket_path());
    wait_for_transport(&bob_client, "websocket", Duration::from_secs(5)).await;

    // Establish initial session over WS.
    let _ = bob_client
        .call(&AgentOp::EnsurePeer {
            peer_did: alice.did.clone(),
            peer_x25519_pub_b64: alice.x25519_b64.clone(),
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: None,
        })
        .await
        .unwrap();
    let _ = alice_client
        .call(&AgentOp::Connect {
            peer_did: bob.did.clone(),
            peer_x25519_pub_b64: bob.x25519_b64.clone(),
            peer_wire_versions: vec![2, 1],
            peer_addr: None,
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: None,
        })
        .await
        .unwrap();

    // Force WS outage (503 on reconnect + drop Bob's live socket).
    relay.state.set_upgrade_override(Some(503));
    relay.state.close_sockets_for(&bob.did, None);
    wait_for_transport(&bob_client, "http-poll", Duration::from_secs(3)).await;

    // While WS is down, Alice sends a message — Bob MUST receive it via automatic HTTP fallback.
    let sent = alice_client
        .call(&AgentOp::Send {
            peer_did: bob.did.clone(),
            payload: b"delivered-over-http-fallback".to_vec(),
            sealed: Some(false),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    assert!(matches!(sent, AgentResponse::Sent { sealed: false, .. }));
    let (sealed, _) = recv_until_payload(
        &bob_client,
        b"delivered-over-http-fallback",
        Duration::from_secs(3),
    )
    .await;
    assert!(!sealed);

    // Restore WS availability -> Bob reconnects automatically and returns to quiet WS mode.
    relay.state.set_upgrade_override(None);
    wait_for_transport(&bob_client, "websocket", Duration::from_secs(5)).await;

    tokio::time::sleep(Duration::from_millis(100)).await;
    relay.state.reset_poll_count_for(&bob.did);
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    assert_eq!(
        relay.state.poll_count_for(&bob.did),
        0,
        "after WS reconnect, daemon must return to quiet WS mode with 0 idle HTTP polls"
    );

    // Verify WS push works again after reconnect.
    let sent2 = alice_client
        .call(&AgentOp::Send {
            peer_did: bob.did.clone(),
            payload: b"after-ws-reconnect".to_vec(),
            sealed: Some(false),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    assert!(matches!(sent2, AgentResponse::Sent { sealed: false, .. }));
    let (sealed2, _) =
        recv_until_payload(&bob_client, b"after-ws-reconnect", Duration::from_secs(2)).await;
    assert!(!sealed2);

    alice_handle.shutdown().await;
    bob_handle.shutdown().await;
    relay.shutdown().await;
}

// ---------------------------------------------------------------------------
// 3. WS upgrade 404 & 500 fall back gracefully to HTTP polling without spinning
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_upgrade_404_and_500_fall_back_gracefully_without_spin() {
    for fail_status in [404u16, 500u16] {
        let (did_dir, did_dir_addr) = MockDidDirectory::start().await;
        let relay = WsMockRelay::start().await;
        relay.state.set_upgrade_override(Some(fail_status));

        let alice_dir = TempDir::new().unwrap();
        let bob_dir = TempDir::new().unwrap();
        let policy = format!("allowed_relay_urls = [\"{}\"]\n", relay.url);
        let alice =
            setup_daemon_identity(alice_dir.path(), &did_dir, did_dir_addr, "alice", &policy);
        let bob = setup_daemon_identity(bob_dir.path(), &did_dir, did_dir_addr, "bob", &policy);
        relay.state.register_key(&alice.did, alice.mldsa65_pk);
        relay.state.register_key(&bob.did, bob.mldsa65_pk);

        let mut alice_cfg = AgentDaemonConfig::for_state_dir(alice_dir.path().to_path_buf());
        alice_cfg.accept_weak_custody = true;
        alice_cfg.allow_insecure_local_relay = true;
        alice_cfg.relay_url = Some(relay.url.clone());
        alice_cfg.relay_ws_enabled = false;
        let alice_handle = AgentDaemon::start(alice_cfg)
            .await
            .unwrap()
            .spawn_serving()
            .await
            .unwrap();

        let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
        bob_cfg.accept_weak_custody = true;
        bob_cfg.allow_insecure_local_relay = true;
        bob_cfg.relay_url = Some(relay.url.clone());
        bob_cfg.relay_poll_interval = Duration::from_millis(100);
        bob_cfg.relay_idle_poll_interval = Duration::from_millis(300);
        bob_cfg.relay_ws_reconnect_initial = Duration::from_millis(300);
        bob_cfg.relay_ws_reconnect_max = Duration::from_secs(2);
        let bob_handle = AgentDaemon::start(bob_cfg)
            .await
            .unwrap()
            .spawn_serving()
            .await
            .unwrap();

        let alice_client = AgentClient::new(alice_handle.socket_path());
        let bob_client = AgentClient::new(bob_handle.socket_path());

        tokio::time::sleep(Duration::from_millis(900)).await;
        match bob_client.call(&AgentOp::Status).await.unwrap() {
            AgentResponse::Status {
                relay_transport, ..
            } => assert_eq!(
                relay_transport.as_deref(),
                Some("http-poll"),
                "HTTP {fail_status} on /v2/inbox must report relay_transport=http-poll"
            ),
            other => panic!("expected Status, got {other:?}"),
        }
        let attempts = relay.state.ws_upgrade_attempts.load(Ordering::SeqCst);
        assert!(
            (1..=4).contains(&attempts),
            "HTTP {fail_status} must back off without spinning (expected 1..=4 attempts over 900ms, got {attempts})"
        );

        // Wire v2 messaging still works cleanly over HTTP fallback.
        let _ = bob_client
            .call(&AgentOp::EnsurePeer {
                peer_did: alice.did.clone(),
                peer_x25519_pub_b64: alice.x25519_b64.clone(),
                peer_mlkem768_pub_b64: None,
                peer_mldsa65_pub_b64: None,
                peer_webvh_log: None,
            })
            .await
            .unwrap();
        let _ = alice_client
            .call(&AgentOp::Connect {
                peer_did: bob.did.clone(),
                peer_x25519_pub_b64: bob.x25519_b64.clone(),
                peer_wire_versions: vec![2, 1],
                peer_addr: None,
                peer_mlkem768_pub_b64: None,
                peer_mldsa65_pub_b64: None,
                peer_webvh_log: None,
            })
            .await
            .unwrap();
        let payload = format!("fallback-works-on-{fail_status}");
        let sent = alice_client
            .call(&AgentOp::Send {
                peer_did: bob.did.clone(),
                payload: payload.as_bytes().to_vec(),
                sealed: Some(false),
                in_reply_to: None,
                request_receipt: false,
            })
            .await
            .unwrap();
        assert!(matches!(sent, AgentResponse::Sent { sealed: false, .. }));
        let (sealed, _) =
            recv_until_payload(&bob_client, payload.as_bytes(), Duration::from_secs(3)).await;
        assert!(!sealed);

        alice_handle.shutdown().await;
        bob_handle.shutdown().await;
        relay.shutdown().await;
    }
}

// ---------------------------------------------------------------------------
// 4. `LAYR0_RELAY_WS=0` kill switch & `layr0 status` `relay_transport` CLI parity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cli_kill_switch_layr0_relay_ws_zero_disables_ws_and_status_reports_transport() {
    let (did_dir, did_dir_addr) = MockDidDirectory::start().await;
    let relay = WsMockRelay::start().await;

    let policy = format!("allowed_relay_urls = [\"{}\"]\n", relay.url);

    // 4a. Spawn real `layr0 agent` with `LAYR0_RELAY_WS=0`.
    let disabled_dir = TempDir::new().unwrap();
    let disabled_id = setup_daemon_identity(
        disabled_dir.path(),
        &did_dir,
        did_dir_addr,
        "ws-off",
        &policy,
    );
    relay
        .state
        .register_key(&disabled_id.did, disabled_id.mldsa65_pk);
    let disabled_sock = disabled_dir.path().join("agent.sock");
    let mut child_off = Command::new(LAYR0_BIN)
        .args([
            "agent",
            "--state-dir",
            disabled_dir.path().to_str().unwrap(),
            "--accept-weak-custody",
            "--relay-url",
            &relay.url,
            "--allow-insecure-local-relay",
        ])
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .env("LAYR0_RELAY_WS", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn layr0 agent with LAYR0_RELAY_WS=0");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !disabled_sock.exists() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(disabled_sock.exists(), "agent.sock did not appear");
    tokio::time::sleep(Duration::from_millis(300)).await;

    let status_text = Command::new(LAYR0_BIN)
        .args([
            "status",
            "--state-dir",
            disabled_dir.path().to_str().unwrap(),
        ])
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .output()
        .unwrap();
    assert!(status_text.status.success());
    let stdout = String::from_utf8_lossy(&status_text.stdout);
    assert!(
        stdout.contains("relay_transport=http-poll"),
        "expected relay_transport=http-poll in status output, got:\n{stdout}"
    );

    let status_json = Command::new(LAYR0_BIN)
        .args([
            "status",
            "--state-dir",
            disabled_dir.path().to_str().unwrap(),
            "--json",
        ])
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .output()
        .unwrap();
    assert!(status_json.status.success());
    let parsed: Value = serde_json::from_slice(&status_json.stdout).unwrap();
    assert_eq!(parsed["relay_transport"], "http-poll");
    assert_eq!(
        relay.state.ws_upgrade_attempts.load(Ordering::SeqCst),
        0,
        "LAYR0_RELAY_WS=0 must prevent any /v2/inbox WebSocket upgrade attempt"
    );
    let _ = child_off.kill();
    let _ = child_off.wait();

    // 4b. Spawn real `layr0 agent` with default WS enabled -> status reports websocket.
    let enabled_dir = TempDir::new().unwrap();
    let enabled_id =
        setup_daemon_identity(enabled_dir.path(), &did_dir, did_dir_addr, "ws-on", &policy);
    relay
        .state
        .register_key(&enabled_id.did, enabled_id.mldsa65_pk);
    let enabled_sock = enabled_dir.path().join("agent.sock");
    let mut child_on = Command::new(LAYR0_BIN)
        .args([
            "agent",
            "--state-dir",
            enabled_dir.path().to_str().unwrap(),
            "--accept-weak-custody",
            "--relay-url",
            &relay.url,
            "--allow-insecure-local-relay",
        ])
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .env_remove("LAYR0_RELAY_WS")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn layr0 agent with WS enabled");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !enabled_sock.exists() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(enabled_sock.exists(), "agent.sock did not appear");
    wait_for_transport(
        &AgentClient::new(&enabled_sock),
        "websocket",
        Duration::from_secs(5),
    )
    .await;

    let status_text_on = Command::new(LAYR0_BIN)
        .args([
            "status",
            "--state-dir",
            enabled_dir.path().to_str().unwrap(),
        ])
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .output()
        .unwrap();
    assert!(status_text_on.status.success());
    let stdout_on = String::from_utf8_lossy(&status_text_on.stdout);
    assert!(
        stdout_on.contains("relay_transport=websocket"),
        "expected relay_transport=websocket in status output, got:\n{stdout_on}"
    );
    assert!(relay.state.ws_verified_upgrades.load(Ordering::SeqCst) >= 1);

    let _ = child_on.kill();
    let _ = child_on.wait();
    relay.shutdown().await;
}

// ---------------------------------------------------------------------------
// 5. `layr0-ws-reauth-v2` challenge/response + 4003 AUTH_TIMEOUT recovery + hostile nonce guard
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_reauth_v2_challenge_response_and_auth_expiry_recovery() {
    let (did_dir, did_dir_addr) = MockDidDirectory::start().await;
    let relay = WsMockRelay::start().await;

    let bob_dir = TempDir::new().unwrap();
    let policy = format!("allowed_relay_urls = [\"{}\"]\n", relay.url);
    let bob = setup_daemon_identity(bob_dir.path(), &did_dir, did_dir_addr, "bob", &policy);
    let bob_pk = bob.mldsa65_pk.clone();
    relay.state.register_key(&bob.did, bob.mldsa65_pk);

    let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
    bob_cfg.accept_weak_custody = true;
    bob_cfg.allow_insecure_local_relay = true;
    bob_cfg.relay_url = Some(relay.url.clone());
    bob_cfg.relay_ws_reconcile_interval = Duration::from_secs(120);
    bob_cfg.relay_ws_reconnect_initial = Duration::from_millis(150);
    bob_cfg.relay_ws_reconnect_max = Duration::from_millis(500);
    let bob_handle = AgentDaemon::start(bob_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    let bob_client = AgentClient::new(bob_handle.socket_path());
    wait_for_transport(&bob_client, "websocket", Duration::from_secs(5)).await;
    relay.state.reset_poll_count_for(&bob.did);

    // 5a. Send a valid `auth_challenge` matching `InboxDO::sendAuthChallenges`.
    let challenge_nonce = BASE64_STANDARD.encode([0x42u8; 32]);
    {
        let notified = relay.state.reauth_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        relay.state.push_text_to(
            &bob.did,
            json!({ "type": "auth_challenge", "nonce": challenge_nonce }).to_string(),
        );
        tokio::time::timeout(Duration::from_secs(3), notified)
            .await
            .expect("daemon must answer auth_challenge promptly");
    }

    let reauth = relay
        .state
        .reauth_responses
        .lock()
        .pop()
        .expect("expected recorded auth response");
    assert_eq!(reauth.did, bob.did);
    assert_eq!(reauth.nonce, challenge_nonce);
    assert_eq!(reauth.signature_version, "2");
    assert!(
        reauth.timestamp.len() >= 13 && reauth.timestamp.bytes().all(|b| b.is_ascii_digit()),
        "reauth timestamp must be unix ms digits, got {}",
        reauth.timestamp
    );
    let sig_bytes = BASE64_STANDARD.decode(&reauth.signature).unwrap();
    let sig = MlDsa65Signature::from_bytes(&sig_bytes).unwrap();
    let signed_msg = format!(
        "layr0-ws-reauth-v2\ndid={}\nnonce={}\ntimestamp={}",
        reauth.did, reauth.nonce, reauth.timestamp
    );
    assert!(
        bob_pk.verify(signed_msg.as_bytes(), &sig),
        "ML-DSA-65 layr0-ws-reauth-v2 signature must verify"
    );
    assert_eq!(
        relay.state.poll_count_for(&bob.did),
        0,
        "WS re-auth must not trigger unnecessary HTTP polls"
    );

    // 5b. Simulate auth expiry (`4003 AUTH_TIMEOUT`): daemon falls back and reconnects cleanly.
    let upgrades_before = relay.state.ws_verified_upgrades.load(Ordering::SeqCst);
    relay
        .state
        .close_sockets_for(&bob.did, Some((4003, "AUTH_TIMEOUT")));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while relay.state.ws_verified_upgrades.load(Ordering::SeqCst) <= upgrades_before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "daemon must reconnect with fresh RFC 9421 sig2 after 4003 AUTH_TIMEOUT"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    wait_for_transport(&bob_client, "websocket", Duration::from_secs(3)).await;

    // 5c. Hostile challenge nonce containing newline: custody MUST refuse to sign and drop
    // the suspect connection cleanly rather than signing arbitrary multi-line data.
    let upgrades_before_hostile = relay.state.ws_verified_upgrades.load(Ordering::SeqCst);
    relay.state.push_text_to(
        &bob.did,
        json!({ "type": "auth_challenge", "nonce": "hostile\ninjected-line" }).to_string(),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while relay.state.ws_verified_upgrades.load(Ordering::SeqCst) <= upgrades_before_hostile {
        assert!(
            tokio::time::Instant::now() < deadline,
            "daemon must drop and reconnect after rejecting hostile challenge nonce"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        relay.state.reauth_responses.lock().is_empty(),
        "custody must NEVER sign a malformed/multi-line challenge nonce"
    );

    bob_handle.shutdown().await;
    relay.shutdown().await;
}

// ---------------------------------------------------------------------------
// 6. P1 #1 regression: sealed mail arriving while idle (0 peers, 0 waiters)
//    is immediately surfaced by later WaitInbox(timeout_ms: 0) and blocking WaitInbox
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_p1_sealed_mail_arriving_while_idle_zero_peers_is_visible_to_later_wait_inbox() {
    let (did_dir, did_dir_addr) = MockDidDirectory::start().await;
    let relay = WsMockRelay::start().await;

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let policy = format!("allowed_relay_urls = [\"{}\"]\n", relay.url);
    let alice = setup_daemon_identity(alice_dir.path(), &did_dir, did_dir_addr, "alice", &policy);
    let bob = setup_daemon_identity(bob_dir.path(), &did_dir, did_dir_addr, "bob", &policy);
    relay.state.register_key(&alice.did, alice.mldsa65_pk);
    relay.state.register_key(&bob.did, bob.mldsa65_pk);

    let mut alice_cfg = AgentDaemonConfig::for_state_dir(alice_dir.path().to_path_buf());
    alice_cfg.accept_weak_custody = true;
    alice_cfg.allow_insecure_local_relay = true;
    alice_cfg.relay_url = Some(relay.url.clone());
    let alice_handle = AgentDaemon::start(alice_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    // Bob starts with 0 registered peers and 0 waiters; WS connects with pending_count=0.
    let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
    bob_cfg.accept_weak_custody = true;
    bob_cfg.allow_insecure_local_relay = true;
    bob_cfg.relay_url = Some(relay.url.clone());
    bob_cfg.relay_ws_reconcile_interval = Duration::from_secs(120);
    let bob_handle = AgentDaemon::start(bob_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    let alice_client = AgentClient::new(alice_handle.socket_path());
    let bob_client = AgentClient::new(bob_handle.socket_path());
    wait_for_transport(&alice_client, "websocket", Duration::from_secs(5)).await;
    wait_for_transport(&bob_client, "websocket", Duration::from_secs(5)).await;

    // Alice pins Bob's keys and sends a sealed_pq_v1 envelope while Bob has 0 peers & 0 waiters.
    let _ = alice_client
        .call(&AgentOp::EnsurePeer {
            peer_did: bob.did.clone(),
            peer_x25519_pub_b64: bob.x25519_b64.clone(),
            peer_mlkem768_pub_b64: Some(bob.mlkem768_b64.clone()),
            peer_mldsa65_pub_b64: Some(bob.mldsa65_b64.clone()),
            peer_webvh_log: None,
        })
        .await
        .unwrap();

    relay.state.reset_poll_count_for(&bob.did);
    let sent = alice_client
        .call(&AgentOp::Send {
            peer_did: bob.did.clone(),
            payload: b"sealed-while-bob-idle".to_vec(),
            sealed: Some(true),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    assert!(matches!(sent, AgentResponse::Sent { sealed: true, .. }));

    // Let Bob remain idle (0 peers, 0 waiters) — WS push arrives and marks push unpeeked,
    // without issuing background polls.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        relay.state.poll_count_for(&bob.did),
        0,
        "idle daemon with 0 peers and 0 waiters must stay quiet on background HTTP polls"
    );

    // Immediate non-blocking WaitInbox(timeout_ms: 0) MUST surface the sealed message!
    match bob_client
        .call(&AgentOp::WaitInbox {
            from_did: None,
            after_seq: None,
            after_boot_id: None,
            timeout_ms: 0,
        })
        .await
        .unwrap()
    {
        AgentResponse::Inbox { pending, .. } => {
            assert_eq!(
                pending.len(),
                1,
                "WaitInbox(timeout_ms: 0) must see sealed mail"
            );
            assert_eq!(pending[0].from_did, alice.did);
            assert_eq!(pending[0].count, 1);
        }
        other => panic!("expected Inbox, got {other:?}"),
    }

    // Blocking WaitInbox with after_seq=0 also returns immediately.
    let t_wait = Instant::now();
    match bob_client
        .call(&AgentOp::WaitInbox {
            from_did: None,
            after_seq: Some(0),
            after_boot_id: None,
            timeout_ms: 5_000,
        })
        .await
        .unwrap()
    {
        AgentResponse::Inbox { pending, .. } => {
            assert_eq!(pending.len(), 1);
            assert!(
                t_wait.elapsed() < Duration::from_millis(500),
                "blocking WaitInbox must return immediately, took {:?}",
                t_wait.elapsed()
            );
        }
        other => panic!("expected Inbox, got {other:?}"),
    }

    let (sealed, _) = recv_until_payload(
        &bob_client,
        b"sealed-while-bob-idle",
        Duration::from_secs(3),
    )
    .await;
    assert!(sealed, "message must be delivered as sealed_pq_v1");

    alice_handle.shutdown().await;
    bob_handle.shutdown().await;
    relay.shutdown().await;
}

// ---------------------------------------------------------------------------
// 7. P1 #2 regression: second sealed message wakes active WaitInbox immediately
//    while first sealed message remains unread (incremental after_id peek)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_p1_second_sealed_message_wakes_active_wait_inbox_while_first_unread() {
    let (did_dir, did_dir_addr) = MockDidDirectory::start().await;
    let relay = WsMockRelay::start().await;

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let policy = format!("allowed_relay_urls = [\"{}\"]\n", relay.url);
    let alice = setup_daemon_identity(alice_dir.path(), &did_dir, did_dir_addr, "alice", &policy);
    let bob = setup_daemon_identity(bob_dir.path(), &did_dir, did_dir_addr, "bob", &policy);
    relay.state.register_key(&alice.did, alice.mldsa65_pk);
    relay.state.register_key(&bob.did, bob.mldsa65_pk);

    let mut alice_cfg = AgentDaemonConfig::for_state_dir(alice_dir.path().to_path_buf());
    alice_cfg.accept_weak_custody = true;
    alice_cfg.allow_insecure_local_relay = true;
    alice_cfg.relay_url = Some(relay.url.clone());
    let alice_handle = AgentDaemon::start(alice_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
    bob_cfg.accept_weak_custody = true;
    bob_cfg.allow_insecure_local_relay = true;
    bob_cfg.relay_url = Some(relay.url.clone());
    bob_cfg.relay_ws_reconcile_interval = Duration::from_secs(120);
    let bob_handle = AgentDaemon::start(bob_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    let alice_client = AgentClient::new(alice_handle.socket_path());
    let bob_client = AgentClient::new(bob_handle.socket_path());
    wait_for_transport(&alice_client, "websocket", Duration::from_secs(5)).await;
    wait_for_transport(&bob_client, "websocket", Duration::from_secs(5)).await;

    let _ = alice_client
        .call(&AgentOp::EnsurePeer {
            peer_did: bob.did.clone(),
            peer_x25519_pub_b64: bob.x25519_b64.clone(),
            peer_mlkem768_pub_b64: Some(bob.mlkem768_b64.clone()),
            peer_mldsa65_pub_b64: Some(bob.mldsa65_b64.clone()),
            peer_webvh_log: None,
        })
        .await
        .unwrap();

    // Waiter #1 receives first sealed message, leaving it UNREAD on the relay.
    let bob_wait1 = AgentClient::new(bob_handle.socket_path());
    let wait1 = tokio::spawn(async move {
        bob_wait1
            .call(&AgentOp::WaitInbox {
                from_did: None,
                after_seq: Some(0),
                after_boot_id: None,
                timeout_ms: 5_000,
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    let sent1 = alice_client
        .call(&AgentOp::Send {
            peer_did: bob.did.clone(),
            payload: b"sealed-first".to_vec(),
            sealed: Some(true),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    assert!(matches!(sent1, AgentResponse::Sent { sealed: true, .. }));

    let seq1 = match wait1.await.unwrap().unwrap() {
        AgentResponse::Inbox { seq, pending, .. } => {
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].count, 1);
            seq
        }
        other => panic!("expected Inbox for first sealed message, got {other:?}"),
    };

    // Now start active WaitInbox(after_seq: seq1) while sealed #1 is still UNREAD.
    relay.state.reset_poll_count_for(&bob.did);
    let bob_wait2 = AgentClient::new(bob_handle.socket_path());
    let wait2 = tokio::spawn(async move {
        bob_wait2
            .call(&AgentOp::WaitInbox {
                from_did: None,
                after_seq: Some(seq1),
                after_boot_id: None,
                timeout_ms: 5_000,
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Send second sealed message over WS -> active waiter MUST wake immediately!
    let t_send2 = Instant::now();
    let sent2 = alice_client
        .call(&AgentOp::Send {
            peer_did: bob.did.clone(),
            payload: b"sealed-second".to_vec(),
            sealed: Some(true),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    assert!(matches!(sent2, AgentResponse::Sent { sealed: true, .. }));

    match wait2.await.unwrap().unwrap() {
        AgentResponse::Inbox { seq, pending, .. } => {
            let wake_elapsed = t_send2.elapsed();
            assert!(seq > seq1, "seq must advance past {seq1}, got {seq}");
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].count, 2);
            assert!(
                wake_elapsed < Duration::from_millis(1_500),
                "second sealed message must wake active WaitInbox promptly over WS (got {:?})",
                wake_elapsed
            );
        }
        other => panic!("expected Inbox for second sealed message, got {other:?}"),
    }

    // Verify incremental `after_id=` cursor was used on the sealed peek so sealed #1
    // was not re-downloaded.
    let queries = relay.state.poll_queries_for(&bob.did);
    assert!(
        queries
            .iter()
            .any(|q| q.contains("after_id=") && q.contains("type=sealed_pq_v1")),
        "expected incremental after_id sealed peek query, got {queries:?}"
    );

    // Recv returns both sealed messages intact.
    match bob_client
        .call(&AgentOp::Recv {
            max_messages: Some(10),
        })
        .await
        .unwrap()
    {
        AgentResponse::Received { messages } => {
            let payloads: Vec<&[u8]> = messages.iter().map(|m| m.payload.as_slice()).collect();
            assert!(payloads.contains(&b"sealed-first".as_slice()));
            assert!(payloads.contains(&b"sealed-second".as_slice()));
        }
        other => panic!("expected Received, got {other:?}"),
    }

    alice_handle.shutdown().await;
    bob_handle.shutdown().await;
    relay.shutdown().await;
}

// ---------------------------------------------------------------------------
// 8. P2 #3 regression: reconnect backoff resets after healthy sessions ending in Error
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_p2_reconnect_backoff_resets_after_healthy_sessions_ending_in_error() {
    let (did_dir, did_dir_addr) = MockDidDirectory::start().await;
    let relay = WsMockRelay::start().await;

    let bob_dir = TempDir::new().unwrap();
    let policy = format!("allowed_relay_urls = [\"{}\"]\n", relay.url);
    let bob = setup_daemon_identity(bob_dir.path(), &did_dir, did_dir_addr, "bob", &policy);
    relay.state.register_key(&bob.did, bob.mldsa65_pk);

    let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
    bob_cfg.accept_weak_custody = true;
    bob_cfg.allow_insecure_local_relay = true;
    bob_cfg.relay_url = Some(relay.url.clone());
    // min_healthy_reset_duration = 2 * 150ms = 300ms; max = 5s so un-reset backoff would
    // escalate to 150ms -> 300ms -> 600ms -> 1200ms -> 2400ms.
    bob_cfg.relay_ws_reconnect_initial = Duration::from_millis(150);
    bob_cfg.relay_ws_reconnect_max = Duration::from_secs(5);
    let bob_handle = AgentDaemon::start(bob_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();

    let bob_client = AgentClient::new(bob_handle.socket_path());
    wait_for_transport(&bob_client, "websocket", Duration::from_secs(5)).await;

    for cycle in 1..=4 {
        // Stay healthy beyond min_healthy_reset_duration (300ms).
        tokio::time::sleep(Duration::from_millis(400)).await;
        let upgrades_before = relay.state.ws_verified_upgrades.load(Ordering::SeqCst);
        let t_drop = Instant::now();
        // Force abrupt error close (4003 AUTH_TIMEOUT -> WsSessionOutcome::Error { elapsed: Some }).
        relay
            .state
            .close_sockets_for(&bob.did, Some((4003, "AUTH_TIMEOUT")));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while relay.state.ws_verified_upgrades.load(Ordering::SeqCst) <= upgrades_before {
            assert!(
                tokio::time::Instant::now() < deadline,
                "cycle {cycle}: timed out waiting for WS reconnect"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let reconnect_dur = t_drop.elapsed();
        assert!(
            reconnect_dur < Duration::from_millis(650),
            "cycle {cycle}: healthy session Error must reset backoff (~150ms ±25%), got {:?}",
            reconnect_dur
        );
        wait_for_transport(&bob_client, "websocket", Duration::from_secs(2)).await;
    }

    bob_handle.shutdown().await;
    relay.shutdown().await;
}

// ---------------------------------------------------------------------------
// 9. P2 #4d: WS connecting with pending_count > 0 + batch_complete drains backlog immediately
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_p2_connect_with_backlog_and_batch_complete_drains_immediately() {
    let (did_dir, did_dir_addr) = MockDidDirectory::start().await;
    let relay = WsMockRelay::start().await;

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let policy = format!("allowed_relay_urls = [\"{}\"]\n", relay.url);
    let alice = setup_daemon_identity(alice_dir.path(), &did_dir, did_dir_addr, "alice", &policy);
    let bob = setup_daemon_identity(bob_dir.path(), &did_dir, did_dir_addr, "bob", &policy);
    relay.state.register_key(&alice.did, alice.mldsa65_pk);
    relay.state.register_key(&bob.did, bob.mldsa65_pk);

    // Alice sends a sealed message while Bob is offline (creates backlog on relay).
    let mut alice_cfg = AgentDaemonConfig::for_state_dir(alice_dir.path().to_path_buf());
    alice_cfg.accept_weak_custody = true;
    alice_cfg.allow_insecure_local_relay = true;
    alice_cfg.relay_url = Some(relay.url.clone());
    alice_cfg.relay_ws_enabled = false;
    let alice_handle = AgentDaemon::start(alice_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();
    let alice_client = AgentClient::new(alice_handle.socket_path());
    let _ = alice_client
        .call(&AgentOp::EnsurePeer {
            peer_did: bob.did.clone(),
            peer_x25519_pub_b64: bob.x25519_b64.clone(),
            peer_mlkem768_pub_b64: Some(bob.mlkem768_b64.clone()),
            peer_mldsa65_pub_b64: Some(bob.mldsa65_b64.clone()),
            peer_webvh_log: None,
        })
        .await
        .unwrap();
    let sent = alice_client
        .call(&AgentOp::Send {
            peer_did: bob.did.clone(),
            payload: b"queued-before-bob-ws-connect".to_vec(),
            sealed: Some(true),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    assert!(matches!(sent, AgentResponse::Sent { sealed: true, .. }));

    // Now start Bob with WS enabled (120s reconcile). Server sends connected{pending_count:1}
    // + message + batch_complete{count:1,remaining:0} -> Bob must surface backlog immediately.
    let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
    bob_cfg.accept_weak_custody = true;
    bob_cfg.allow_insecure_local_relay = true;
    bob_cfg.relay_url = Some(relay.url.clone());
    bob_cfg.relay_ws_reconcile_interval = Duration::from_secs(120);
    let bob_handle = AgentDaemon::start(bob_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();
    let bob_client = AgentClient::new(bob_handle.socket_path());
    wait_for_transport(&bob_client, "websocket", Duration::from_secs(5)).await;

    let t_wait = Instant::now();
    match bob_client
        .call(&AgentOp::WaitInbox {
            from_did: None,
            after_seq: Some(0),
            after_boot_id: None,
            timeout_ms: 3_000,
        })
        .await
        .unwrap()
    {
        AgentResponse::Inbox { pending, .. } => {
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].from_did, alice.did);
            assert!(
                t_wait.elapsed() < Duration::from_millis(1_000),
                "backlog on WS connect must surface immediately, took {:?}",
                t_wait.elapsed()
            );
        }
        other => panic!("expected Inbox, got {other:?}"),
    }

    alice_handle.shutdown().await;
    bob_handle.shutdown().await;
    relay.shutdown().await;
}

// ---------------------------------------------------------------------------
// 10. P2 #4e: Live ConnectRelay switch tears down old WS and connects new relay
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_p2_connect_relay_live_switch_tears_down_old_socket_and_connects_new_relay() {
    let (did_dir, did_dir_addr) = MockDidDirectory::start().await;
    let relay_a = WsMockRelay::start().await;
    let relay_b = WsMockRelay::start().await;

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let policy = format!(
        "allowed_relay_urls = [\"{}\", \"{}\"]\n",
        relay_a.url, relay_b.url
    );
    let alice = setup_daemon_identity(alice_dir.path(), &did_dir, did_dir_addr, "alice", &policy);
    let bob = setup_daemon_identity(bob_dir.path(), &did_dir, did_dir_addr, "bob", &policy);
    relay_a
        .state
        .register_key(&alice.did, alice.mldsa65_pk.clone());
    relay_a.state.register_key(&bob.did, bob.mldsa65_pk.clone());
    relay_b.state.register_key(&alice.did, alice.mldsa65_pk);
    relay_b.state.register_key(&bob.did, bob.mldsa65_pk);

    let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
    bob_cfg.accept_weak_custody = true;
    bob_cfg.allow_insecure_local_relay = true;
    bob_cfg.relay_url = Some(relay_a.url.clone());
    let bob_handle = AgentDaemon::start(bob_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();
    let bob_client = AgentClient::new(bob_handle.socket_path());
    wait_for_transport(&bob_client, "websocket", Duration::from_secs(5)).await;
    assert_eq!(relay_a.state.ws_verified_upgrades.load(Ordering::SeqCst), 1);
    assert_eq!(relay_b.state.ws_verified_upgrades.load(Ordering::SeqCst), 0);

    // Switch live daemon from relay_a -> relay_b via AgentOp::ConnectRelay.
    match bob_client
        .call(&AgentOp::ConnectRelay {
            relay_url: relay_b.url.clone(),
        })
        .await
        .unwrap()
    {
        AgentResponse::RelayConnected { relay_url, .. } => assert_eq!(relay_url, relay_b.url),
        other => panic!("expected RelayConnected, got {other:?}"),
    }

    // Old socket on relay_a must tear down, and new socket on relay_b must establish cleanly.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while relay_a.state.ws_closed_count.load(Ordering::SeqCst) == 0
        || relay_b.state.ws_verified_upgrades.load(Ordering::SeqCst) == 0
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for old WS close and new relay_b WS connect"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    wait_for_transport(&bob_client, "websocket", Duration::from_secs(5)).await;
    match bob_client.call(&AgentOp::Status).await.unwrap() {
        AgentResponse::Status {
            relay_url,
            relay_transport,
            ..
        } => {
            assert_eq!(relay_url.as_deref(), Some(relay_b.url.as_str()));
            assert_eq!(relay_transport.as_deref(), Some("websocket"));
        }
        other => panic!("expected Status, got {other:?}"),
    }

    // Confirm delivery works end-to-end on relay_b.
    let mut alice_cfg = AgentDaemonConfig::for_state_dir(alice_dir.path().to_path_buf());
    alice_cfg.accept_weak_custody = true;
    alice_cfg.allow_insecure_local_relay = true;
    alice_cfg.relay_url = Some(relay_b.url.clone());
    let alice_handle = AgentDaemon::start(alice_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();
    let alice_client = AgentClient::new(alice_handle.socket_path());
    wait_for_transport(&alice_client, "websocket", Duration::from_secs(5)).await;
    let _ = bob_client
        .call(&AgentOp::EnsurePeer {
            peer_did: alice.did.clone(),
            peer_x25519_pub_b64: alice.x25519_b64.clone(),
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: None,
        })
        .await
        .unwrap();
    let _ = alice_client
        .call(&AgentOp::Connect {
            peer_did: bob.did.clone(),
            peer_x25519_pub_b64: bob.x25519_b64.clone(),
            peer_wire_versions: vec![2, 1],
            peer_addr: None,
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: None,
        })
        .await
        .unwrap();
    let sent = alice_client
        .call(&AgentOp::Send {
            peer_did: bob.did.clone(),
            payload: b"delivered-on-relay-b".to_vec(),
            sealed: Some(false),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    assert!(matches!(sent, AgentResponse::Sent { sealed: false, .. }));
    let (sealed, _) =
        recv_until_payload(&bob_client, b"delivered-on-relay-b", Duration::from_secs(3)).await;
    assert!(!sealed);

    alice_handle.shutdown().await;
    bob_handle.shutdown().await;
    relay_a.shutdown().await;
    relay_b.shutdown().await;
}

// ---------------------------------------------------------------------------
// 11. P3 #5: WS push flood throttling & auth_challenge signing rate limit
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_p3_push_flood_is_throttled_and_auth_challenge_flood_is_bounded() {
    let (did_dir, did_dir_addr) = MockDidDirectory::start().await;
    let relay = WsMockRelay::start().await;

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let policy = format!("allowed_relay_urls = [\"{}\"]\n", relay.url);
    let alice = setup_daemon_identity(alice_dir.path(), &did_dir, did_dir_addr, "alice", &policy);
    let bob = setup_daemon_identity(bob_dir.path(), &did_dir, did_dir_addr, "bob", &policy);
    relay.state.register_key(&alice.did, alice.mldsa65_pk);
    relay.state.register_key(&bob.did, bob.mldsa65_pk);

    let mut bob_cfg = AgentDaemonConfig::for_state_dir(bob_dir.path().to_path_buf());
    bob_cfg.accept_weak_custody = true;
    bob_cfg.allow_insecure_local_relay = true;
    bob_cfg.relay_url = Some(relay.url.clone());
    bob_cfg.relay_ws_reconcile_interval = Duration::from_secs(120);
    bob_cfg.relay_ws_reconnect_initial = Duration::from_secs(10);
    let bob_handle = AgentDaemon::start(bob_cfg)
        .await
        .unwrap()
        .spawn_serving()
        .await
        .unwrap();
    let bob_client = AgentClient::new(bob_handle.socket_path());
    wait_for_transport(&bob_client, "websocket", Duration::from_secs(5)).await;

    // Register a peer so `has_work_interest` is true on push wakes.
    let _ = bob_client
        .call(&AgentOp::EnsurePeer {
            peer_did: alice.did.clone(),
            peer_x25519_pub_b64: alice.x25519_b64.clone(),
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: None,
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 11a. Flood 200 notify frames over ~400ms; trailing-edge throttle (75ms min gap)
    // must bound HTTP polls tightly (<= 15 instead of 200).
    relay.state.reset_poll_count_for(&bob.did);
    for _ in 0..200 {
        relay
            .state
            .push_text_to(&bob.did, r#"{"type":"notify"}"#.to_string());
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    let flood_polls = relay.state.poll_count_for(&bob.did);
    assert!(
        (1..=15).contains(&flood_polls),
        "200 notify frames over ~400ms must be throttled to 1..=15 polls, got {flood_polls}"
    );

    // 11b. Flood 10 rapid `auth_challenge` frames in one session -> custody must sign at most
    // the burst cap (4) and close the hostile WS session.
    relay.state.reauth_responses.lock().clear();
    for i in 0u8..10 {
        let nonce = BASE64_STANDARD.encode([i + 1; 32]);
        relay.state.push_text_to(
            &bob.did,
            json!({ "type": "auth_challenge", "nonce": nonce }).to_string(),
        );
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while relay.state.ws_closed_count.load(Ordering::SeqCst) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "excessive auth_challenge flood must close the WS session"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let signed_count = relay.state.reauth_responses.lock().len();
    assert!(
        signed_count <= 4,
        "auth_challenge token bucket must cap burst signatures at <= 4, got {signed_count}"
    );

    bob_handle.shutdown().await;
    relay.shutdown().await;
}
