//! End-to-end and adversarial security tests for `layr0-blob-v1` E2E-encrypted blob pointers.
//!
//! Spins up a real loopback mock relay implementing both `/v2/blobs/*` (`init`, `PUT`, `GET`,
//! `DELETE`) and `/v2/send` + `/v2/messages` + `/v2/messages/:id/ack` with strict RFC 9421
//! ML-DSA-65 `sig2` verification, then exercises:
//! - Real `layr0` CLI (`layr0 send --file`, `layr0 receive --json`, `layr0 blob fetch`, `layr0 blob send`)
//!   backed by real `layr0 agent` custody daemons (zero private keys in CLI)
//! - Standalone SDK (`StandaloneBlobSigner`) upload/fetch
//! - Bit-flip tamper detection, symlink-trap rejection, path-traversal rejection, SSRF rejection,
//!   `--max-bytes` enforcement, and `SignBlobRequest` daemon policy boundaries.

#[allow(dead_code)]
mod common;

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::prelude::*;
use chrono::Utc;
use parking_lot::Mutex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;

use common::{daemon, Host};
use layr0::agent::audit::AuditLog;
use layr0::agent::ops::{AgentOp, AgentResponse, BlobRequestKind};
use layr0::agent::socket::AgentClient;
use layr0::agent::{AgentDaemon, AgentDaemonConfig};
use layr0::blob::UNTRUSTED_BLOB_NOTICE;
use layr0::custody::CustodyIdentity;
use layr0_core::identity::{MlDsa65KeyPair, MlDsa65PublicKey};
use layr0_sdk::blob::{
    encrypt_and_upload_blob_file, fetch_and_decrypt_blob_to_dir, BlobClientError, BlobError,
    BlobFetchOptions, BlobPointerV1, BlobRelayClient, BlobUploadOptions, StandaloneBlobSigner,
    DEFAULT_BLOB_TTL_SECS, MAX_BLOB_CIPHERTEXT_BYTES,
};
use layr0_sdk::cose::IssuerKeySet;
use layr0_sdk::egress::EgressPolicy;
use layr0_sdk::httpsig::{verify_http_request, HttpRequestComponents, HEADER_LAYR0_DID};
use layr0_sdk::webvh::sha256_multihash_b58;

#[derive(Clone)]
struct StoredBlob {
    sender_did: String,
    recipient_did: String,
    expected_bytes: u64,
    expected_sha256: String,
    data: Option<Vec<u8>>,
}

#[derive(Clone)]
struct QueuedMessage {
    id: u64,
    from: String,
    to: String,
    msg_type: String,
    payload: String,
}

#[derive(Clone)]
struct MockRelayState {
    origin: String,
    keys: Arc<Mutex<HashMap<String, MlDsa65PublicKey>>>,
    blobs: Arc<Mutex<HashMap<String, StoredBlob>>>,
    inbox: Arc<Mutex<Vec<QueuedMessage>>>,
    next_msg_id: Arc<AtomicUsize>,
    next_blob_seq: Arc<AtomicUsize>,
    delete_calls: Arc<AtomicUsize>,
    get_calls: Arc<AtomicUsize>,
    corrupt_next_download: Arc<AtomicBool>,
    fail_send: Arc<AtomicBool>,
}

impl MockRelayState {
    fn register_key(&self, did: &str, pk: MlDsa65PublicKey) {
        self.keys.lock().insert(did.to_string(), pk);
    }

    fn verify_sig2(
        &self,
        method: &Method,
        path_and_query: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<String, StatusCode> {
        let did = headers
            .get(HEADER_LAYR0_DID)
            .and_then(|v| v.to_str().ok())
            .ok_or(StatusCode::UNAUTHORIZED)?
            .to_string();
        let pk = self
            .keys
            .lock()
            .get(&did)
            .cloned()
            .ok_or(StatusCode::UNAUTHORIZED)?;

        let sig_input = headers
            .get("signature-input")
            .and_then(|v| v.to_str().ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let sig = headers
            .get("signature")
            .and_then(|v| v.to_str().ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let content_digest = headers
            .get("content-digest")
            .and_then(|v| v.to_str().ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let date = headers
            .get("date")
            .and_then(|v| v.to_str().ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;

        let target_uri = format!("{}{}", self.origin, path_and_query);
        let req = HttpRequestComponents::new(method.as_str(), &target_uri)
            .with_header("content-digest", content_digest)
            .with_header("date", date)
            .with_header(HEADER_LAYR0_DID, &did);

        let now = Utc::now().timestamp().max(0) as u64;
        let issuer = IssuerKeySet {
            mldsa65: Some(pk),
            ed25519: None,
        };
        let verified = verify_http_request(&req, body, sig_input, sig, &issuer, now, true)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        if !verified.sig2_verified() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(did)
    }
}

async fn mock_health() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "mock-layr0-relay", "version": "test" }))
}

async fn mock_send(
    State(state): State<MockRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, StatusCode> {
    let caller = state.verify_sig2(&Method::POST, "/v2/send", &headers, &body)?;
    let parsed: Value = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let from = parsed["from"].as_str().ok_or(StatusCode::BAD_REQUEST)?;
    if from != caller {
        return Err(StatusCode::FORBIDDEN);
    }
    let to = parsed["to"].as_str().ok_or(StatusCode::BAD_REQUEST)?;
    let payload = parsed["payload"].as_str().ok_or(StatusCode::BAD_REQUEST)?;
    let msg_type = parsed["type"].as_str().unwrap_or("message");
    if state.fail_send.load(Ordering::SeqCst) && msg_type != "session_setup" {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let id = state.next_msg_id.fetch_add(1, Ordering::SeqCst) as u64 + 1;
    state.inbox.lock().push(QueuedMessage {
        id,
        from: from.to_string(),
        to: to.to_string(),
        msg_type: msg_type.to_string(),
        payload: payload.to_string(),
    });
    Ok(Json(json!({ "ok": true, "id": id })))
}

async fn mock_poll_messages(
    State(state): State<MockRelayState>,
    headers: HeaderMap,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Query(_params): Query<HashMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    let path_and_query = uri
        .path_and_query()
        .map_or("/v2/messages", |pq| pq.as_str());
    let caller = state.verify_sig2(&Method::GET, path_and_query, &headers, b"")?;
    let msgs: Vec<Value> = state
        .inbox
        .lock()
        .iter()
        .filter(|m| m.to == caller)
        .map(|m| {
            json!({
                "id": m.id,
                "from": m.from,
                "to": m.to,
                "type": m.msg_type,
                "payload": m.payload,
            })
        })
        .collect();
    let count = msgs.len();
    Ok(Json(json!({
        "messages": msgs,
        "count": count,
        "has_more": false,
    })))
}

async fn mock_ack_message(
    State(state): State<MockRelayState>,
    AxumPath(id): AxumPath<u64>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    let path = format!("/v2/messages/{id}/ack");
    let caller = state.verify_sig2(&Method::POST, &path, &headers, b"")?;
    state
        .inbox
        .lock()
        .retain(|m| !(m.id == id && m.to == caller));
    Ok(Json(json!({ "ok": true })))
}

async fn mock_blob_init(
    State(state): State<MockRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    let sender = state.verify_sig2(&Method::POST, "/v2/blobs/init", &headers, &body)?;
    let parsed: Value = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let recipient_did = parsed["recipient_did"]
        .as_str()
        .ok_or(StatusCode::BAD_REQUEST)?
        .to_string();
    let ciphertext_bytes = parsed["ciphertext_bytes"]
        .as_u64()
        .ok_or(StatusCode::BAD_REQUEST)?;
    let ciphertext_sha256 = parsed["ciphertext_sha256"]
        .as_str()
        .ok_or(StatusCode::BAD_REQUEST)?
        .to_string();
    if ciphertext_bytes == 0 || ciphertext_bytes > MAX_BLOB_CIPHERTEXT_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }

    let seq = state.next_blob_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let blob_id = format!("{seq:032x}");
    state.blobs.lock().insert(
        blob_id.clone(),
        StoredBlob {
            sender_did: sender,
            recipient_did,
            expected_bytes: ciphertext_bytes,
            expected_sha256: ciphertext_sha256,
            data: None,
        },
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "blob_id": blob_id,
            "expires_at": "2027-01-02T00:00:00Z",
            "max_bytes": MAX_BLOB_CIPHERTEXT_BYTES,
        })),
    ))
}

async fn mock_blob_upload(
    State(state): State<MockRelayState>,
    AxumPath(blob_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, StatusCode> {
    let path = format!("/v2/blobs/{blob_id}");
    let caller = state.verify_sig2(&Method::PUT, &path, &headers, &body)?;
    let ct_header = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if ct_header != "application/octet-stream" {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let mut blobs = state.blobs.lock();
    let entry = blobs.get_mut(&blob_id).ok_or(StatusCode::NOT_FOUND)?;
    if entry.sender_did != caller {
        return Err(StatusCode::FORBIDDEN);
    }
    if body.len() as u64 != entry.expected_bytes {
        return Err(StatusCode::BAD_REQUEST);
    }
    let actual_sha = hex::encode(Sha256::digest(&body));
    if actual_sha != entry.expected_sha256 {
        return Err(StatusCode::BAD_REQUEST);
    }
    entry.data = Some(body.to_vec());
    Ok(Json(json!({
        "status": "uploaded",
        "blob_id": blob_id,
        "ciphertext_bytes": entry.expected_bytes,
    })))
}

async fn mock_blob_download(
    State(state): State<MockRelayState>,
    AxumPath(blob_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Bytes, StatusCode> {
    state.get_calls.fetch_add(1, Ordering::SeqCst);
    let path = format!("/v2/blobs/{blob_id}");
    let caller = state.verify_sig2(&Method::GET, &path, &headers, b"")?;
    let blobs = state.blobs.lock();
    let entry = blobs.get(&blob_id).ok_or(StatusCode::NOT_FOUND)?;
    if entry.recipient_did != caller {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut data = entry.data.clone().ok_or(StatusCode::NOT_FOUND)?;
    if state.corrupt_next_download.swap(false, Ordering::SeqCst) && !data.is_empty() {
        data[77] ^= 0x80;
    }
    Ok(Bytes::from(data))
}

async fn mock_blob_delete(
    State(state): State<MockRelayState>,
    AxumPath(blob_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    state.delete_calls.fetch_add(1, Ordering::SeqCst);
    let path = format!("/v2/blobs/{blob_id}");
    let caller = state.verify_sig2(&Method::DELETE, &path, &headers, b"")?;
    let mut blobs = state.blobs.lock();
    let entry = blobs.get(&blob_id).ok_or(StatusCode::NOT_FOUND)?;
    if entry.recipient_did != caller && entry.sender_did != caller {
        return Err(StatusCode::FORBIDDEN);
    }
    blobs.remove(&blob_id);
    Ok(Json(json!({ "ok": true, "deleted": true })))
}

async fn start_mock_blob_relay() -> MockRelayState {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let state = MockRelayState {
        origin,
        keys: Arc::default(),
        blobs: Arc::default(),
        inbox: Arc::default(),
        next_msg_id: Arc::default(),
        next_blob_seq: Arc::default(),
        delete_calls: Arc::default(),
        get_calls: Arc::default(),
        corrupt_next_download: Arc::default(),
        fail_send: Arc::default(),
    };
    let app = Router::new()
        .route("/health", get(mock_health))
        .route("/v2/send", post(mock_send))
        .route("/v2/messages", get(mock_poll_messages))
        .route("/v2/messages/{id}/ack", post(mock_ack_message))
        .route("/v2/blobs/init", post(mock_blob_init))
        .route(
            "/v2/blobs/{id}",
            put(mock_blob_upload)
                .get(mock_blob_download)
                .delete(mock_blob_delete),
        )
        .with_state(state.clone());

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    state
}

fn synthetic_971kb_firmware() -> Vec<u8> {
    let mut data = vec![0u8; 994_304]; // 971 KiB -> pads to exact 1 MiB (1_048_576 B)
    for (i, b) in data.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(251) ^ (i >> 7)) & 0xff) as u8;
    }
    let marker = b"LAYR0_PLAINTEXT_SENTINEL_MUST_NEVER_APPEAR_ON_RELAY";
    data[..marker.len()].copy_from_slice(marker);
    data
}

fn layr0_cmd(state_dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_layr0"));
    cmd.args(args)
        .env("LAYR0_STATE_DIR", state_dir)
        .env("HOME", state_dir)
        .env_remove("LAYR0_CONFIG_DIR")
        .env_remove("LAYR0_AGENT_SOCKET")
        .env("LAYR0_DIRECTORY_URL", "http://127.0.0.1:9")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

fn register_custody_key(state_dir: &Path, relay: &MockRelayState) {
    let record = CustodyIdentity::read_public_record(state_dir).unwrap();
    let pk_bytes = BASE64_STANDARD.decode(&record.mldsa65_pub_b64).unwrap();
    let pk = MlDsa65PublicKey::from_bytes(&pk_bytes).unwrap();
    relay.register_key(&record.did, pk);
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[tokio::test]
async fn e2e_971kb_blob_cli_send_receive_fetch_and_delete_on_ack() {
    let relay = start_mock_blob_relay().await;
    let host = Host::start().await;

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let _alice_did = host.create_agent(alice_dir.path(), "alice");
    let bob_did = host.create_agent(bob_dir.path(), "bob");
    register_custody_key(alice_dir.path(), &relay);
    register_custody_key(bob_dir.path(), &relay);

    let alice_daemon = daemon(alice_dir.path(), &relay.origin).await;
    let bob_daemon = daemon(bob_dir.path(), &relay.origin).await;

    // Create 971 KiB synthetic binary fixture.
    let work = TempDir::new().unwrap();
    let firmware_bytes = synthetic_971kb_firmware();
    let firmware_path = work.path().join("firmware.bin");
    fs::write(&firmware_path, &firmware_bytes).unwrap();

    // 1. Alice sends 971 KiB firmware.bin via `layr0 send --file --sealed --json`.
    let send_out = layr0_cmd(
        alice_dir.path(),
        &[
            "send",
            &bob_did,
            "--file",
            firmware_path.to_str().unwrap(),
            "--caption",
            "v2.1.0 release",
            "--sealed",
            "--allow-insecure-local-relay",
            "--allow-insecure-local-did",
            "--json",
        ],
    )
    .output()
    .await
    .unwrap();
    assert!(
        send_out.status.success(),
        "layr0 send --file failed: {}",
        stderr_str(&send_out)
    );
    let send_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    assert_eq!(send_json["status"], "sent");
    assert_eq!(send_json["kind"], "layr0-blob-v1");
    assert_eq!(send_json["plaintext_bytes"], 994_304);
    assert_eq!(send_json["ciphertext_bytes"], 1_048_576);
    assert!(
        send_json.get("key_b64").is_none(),
        "receipt must never leak symmetric key_b64"
    );
    let blob_id = send_json["blob_id"].as_str().unwrap().to_string();

    // Verify zero plaintext appears in the ciphertext stored on the mock relay.
    {
        let blobs = relay.blobs.lock();
        let stored = blobs.get(&blob_id).expect("blob must be uploaded to relay");
        let ct = stored.data.as_ref().expect("ciphertext uploaded");
        assert_eq!(ct.len(), 1_048_576);
        let sentinel = b"LAYR0_PLAINTEXT_SENTINEL";
        assert!(
            !ct.windows(sentinel.len()).any(|w| w == sentinel),
            "relay ciphertext must never contain plaintext"
        );
    }

    // 2. Bob receives the compact layr0-blob-v1 pointer message via `layr0 receive --json`.
    let mut recv_stdout = Vec::new();
    for _ in 0..30 {
        let out = layr0_cmd(bob_dir.path(), &["receive", "--json"])
            .output()
            .await
            .unwrap();
        if out.status.success() && !out.stdout.is_empty() {
            recv_stdout = out.stdout;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        !recv_stdout.is_empty(),
        "Bob did not receive the layr0-blob-v1 pointer message"
    );
    let msg_json_path = work.path().join("received_message.json");
    fs::write(&msg_json_path, &recv_stdout).unwrap();

    // 3. Bob fetches, verifies SHA-256, decrypts, writes 0600, and triggers DELETE on ACK.
    let quarantine = TempDir::new().unwrap();
    let fetch_out = layr0_cmd(
        bob_dir.path(),
        &[
            "blob",
            "fetch",
            "--pointer-file",
            msg_json_path.to_str().unwrap(),
            "--out-dir",
            quarantine.path().to_str().unwrap(),
            "--allow-insecure-local-relay",
            "--json",
        ],
    )
    .output()
    .await
    .unwrap();
    assert!(
        fetch_out.status.success(),
        "layr0 blob fetch failed: {}",
        stderr_str(&fetch_out)
    );
    let fetch_json: Value = serde_json::from_slice(&fetch_out.stdout).unwrap();
    assert_eq!(fetch_json["status"], "fetched");
    assert_eq!(fetch_json["blob_id"], blob_id);
    assert_eq!(fetch_json["plaintext_bytes"], 994_304);
    assert_eq!(fetch_json["remote_deleted"], true);
    assert_eq!(fetch_json["notice"], UNTRUSTED_BLOB_NOTICE);

    let out_file = quarantine.path().join("firmware.bin");
    let recovered = fs::read(&out_file).unwrap();
    assert_eq!(
        recovered, firmware_bytes,
        "decrypted file must be bit-identical"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&out_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "downloaded blob file must have 0600 mode");
    }

    // Verify DELETE /v2/blobs/:id fired and removed the blob on the mock relay.
    assert_eq!(relay.delete_calls.load(Ordering::SeqCst), 1);
    assert!(
        !relay.blobs.lock().contains_key(&blob_id),
        "blob should be deleted from relay after verified disk sync"
    );

    // 4. Verify `layr0 blob send` subcommand + `--no-delete` also work cleanly.
    let small_path = work.path().join("notes.txt");
    fs::write(&small_path, b"hello blob subcommand").unwrap();
    let blob_send_out = layr0_cmd(
        alice_dir.path(),
        &[
            "blob",
            "send",
            &bob_did,
            "--file",
            small_path.to_str().unwrap(),
            "--sealed",
            "--allow-insecure-local-relay",
            "--allow-insecure-local-did",
            "--json",
        ],
    )
    .output()
    .await
    .unwrap();
    assert!(
        blob_send_out.status.success(),
        "layr0 blob send failed: {}",
        stderr_str(&blob_send_out)
    );
    let blob_send_json: Value = serde_json::from_slice(&blob_send_out.stdout).unwrap();
    let blob_id_2 = blob_send_json["blob_id"].as_str().unwrap().to_string();

    let mut recv2 = Vec::new();
    for _ in 0..30 {
        let out = layr0_cmd(bob_dir.path(), &["receive", "--json"])
            .output()
            .await
            .unwrap();
        if out.status.success() && !out.stdout.is_empty() {
            recv2 = out.stdout;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let msg2_path = work.path().join("received2.json");
    fs::write(&msg2_path, &recv2).unwrap();
    let fetch2 = layr0_cmd(
        bob_dir.path(),
        &[
            "blob",
            "fetch",
            "--pointer-file",
            msg2_path.to_str().unwrap(),
            "--out-dir",
            quarantine.path().to_str().unwrap(),
            "--no-delete",
            "--allow-insecure-local-relay",
        ],
    )
    .output()
    .await
    .unwrap();
    assert!(
        fetch2.status.success(),
        "layr0 blob fetch --no-delete failed: {}",
        stderr_str(&fetch2)
    );
    assert!(
        stderr_str(&fetch2).contains("UNTRUSTED_PEER_DATA"),
        "human output must print UNTRUSTED_PEER_DATA notice on stderr"
    );
    assert_eq!(
        fs::read(quarantine.path().join("notes.txt")).unwrap(),
        b"hello blob subcommand"
    );
    // Remote blob retained because `--no-delete` was set.
    assert!(relay.blobs.lock().contains_key(&blob_id_2));

    alice_daemon.shutdown().await;
    bob_daemon.shutdown().await;
}

#[tokio::test]
async fn standalone_sdk_971kb_round_trip_and_security_boundaries() {
    let relay = start_mock_blob_relay().await;
    let alice_kp = MlDsa65KeyPair::generate().unwrap();
    let bob_kp = MlDsa65KeyPair::generate().unwrap();
    let alice_did = "did:webvh:QmAliceStandalone:directory.layr0.dev:agents:alice";
    let bob_did = "did:webvh:QmBobStandalone:directory.layr0.dev:agents:bob";
    relay.register_key(alice_did, alice_kp.public_key().clone());
    relay.register_key(bob_did, bob_kp.public_key().clone());

    let alice_signer = StandaloneBlobSigner::new(alice_did, &alice_kp);
    let bob_signer = StandaloneBlobSigner::new(bob_did, &bob_kp);

    let work = TempDir::new().unwrap();
    let firmware = synthetic_971kb_firmware();
    let src_path = work.path().join("firmware.bin");
    fs::write(&src_path, &firmware).unwrap();

    let pointer = encrypt_and_upload_blob_file(
        &src_path,
        &alice_signer,
        &BlobUploadOptions {
            recipient_did: bob_did.to_string(),
            relay_url: relay.origin.clone(),
            filename: None,
            media_type: "application/octet-stream".to_string(),
            caption: Some("standalone upload".to_string()),
            ttl_secs: DEFAULT_BLOB_TTL_SECS,
            max_ciphertext_bytes: MAX_BLOB_CIPHERTEXT_BYTES,
            allow_insecure_local_relay: true,
            egress: EgressPolicy::default(),
            #[cfg(unix)]
            unix_open_flags: libc::O_NONBLOCK,
        },
    )
    .await
    .unwrap();
    assert_eq!(pointer.ciphertext_bytes, 1_048_576);
    assert_eq!(pointer.plaintext_bytes, 994_304);

    // 1. SSRF default-deny: fetching pointer with loopback relay_url WITHOUT allow_insecure_local_relay
    //    must fail closed BEFORE making any HTTP request.
    let ssrf_dir = TempDir::new().unwrap();
    let gets_before = relay.get_calls.load(Ordering::SeqCst);
    for bad_relay in [
        relay.origin.as_str(),
        "http://127.0.0.1:8787",
        "https://169.254.169.254",
        "https://10.0.0.1",
        "https://localhost:8443",
    ] {
        let mut p = pointer.clone();
        p.relay_url = bad_relay.to_string();
        let err = fetch_and_decrypt_blob_to_dir(
            &p,
            &bob_signer,
            &BlobFetchOptions {
                recipient_did: bob_did.to_string(),
                out_dir: ssrf_dir.path().to_path_buf(),
                max_bytes: MAX_BLOB_CIPHERTEXT_BYTES,
                delete_after_fetch: true,
                allow_insecure_local_relay: false,
                egress: EgressPolicy::default(),
                #[cfg(unix)]
                unix_open_flags: libc::O_NOFOLLOW,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, BlobClientError::SsrfBlocked(_)),
            "expected SsrfBlocked for '{bad_relay}', got: {err:?}"
        );
    }
    assert_eq!(
        relay.get_calls.load(Ordering::SeqCst),
        gets_before,
        "SSRF check must block BEFORE any HTTP request"
    );

    // 2. Path traversal / unsafe filename rejected BEFORE any HTTP request.
    for bad_name in ["../../etc/passwd", "/abs/path", "a\\b", "foo\0bar", ".ssh"] {
        let mut p = pointer.clone();
        p.filename = bad_name.to_string();
        let err = fetch_and_decrypt_blob_to_dir(
            &p,
            &bob_signer,
            &BlobFetchOptions {
                recipient_did: bob_did.to_string(),
                out_dir: ssrf_dir.path().to_path_buf(),
                max_bytes: MAX_BLOB_CIPHERTEXT_BYTES,
                delete_after_fetch: true,
                allow_insecure_local_relay: true,
                egress: EgressPolicy::default(),
                #[cfg(unix)]
                unix_open_flags: libc::O_NOFOLLOW,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, BlobClientError::Blob(BlobError::UnsafeFilename(_))),
            "expected UnsafeFilename for {bad_name:?}, got: {err:?}"
        );
    }
    assert_eq!(
        relay.get_calls.load(Ordering::SeqCst),
        gets_before,
        "unsafe filename must block BEFORE any HTTP request"
    );

    // 3. --max-bytes cap rejected BEFORE downloading.
    let err = fetch_and_decrypt_blob_to_dir(
        &pointer,
        &bob_signer,
        &BlobFetchOptions {
            recipient_did: bob_did.to_string(),
            out_dir: ssrf_dir.path().to_path_buf(),
            max_bytes: 512 * 1024, // 512 KiB < 1 MiB
            delete_after_fetch: true,
            allow_insecure_local_relay: true,
            egress: EgressPolicy::default(),
            #[cfg(unix)]
            unix_open_flags: libc::O_NOFOLLOW,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            BlobClientError::Blob(BlobError::SizeLimitExceeded { .. })
        ),
        "expected SizeLimitExceeded, got: {err:?}"
    );
    assert_eq!(relay.get_calls.load(Ordering::SeqCst), gets_before);

    // 4. Symlink trap in out_dir rejected fail-closed; victim file untouched!
    #[cfg(unix)]
    {
        let victim_dir = TempDir::new().unwrap();
        let victim = victim_dir.path().join("victim.txt");
        fs::write(&victim, b"DO_NOT_OVERWRITE").unwrap();
        let sym_out_dir = TempDir::new().unwrap();
        std::os::unix::fs::symlink(&victim, sym_out_dir.path().join("firmware.bin")).unwrap();

        let err = fetch_and_decrypt_blob_to_dir(
            &pointer,
            &bob_signer,
            &BlobFetchOptions {
                recipient_did: bob_did.to_string(),
                out_dir: sym_out_dir.path().to_path_buf(),
                max_bytes: MAX_BLOB_CIPHERTEXT_BYTES,
                delete_after_fetch: true,
                allow_insecure_local_relay: true,
                egress: EgressPolicy::default(),
                unix_open_flags: libc::O_NOFOLLOW,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, BlobClientError::OutputPath(_)),
            "expected symlink trap rejection, got: {err:?}"
        );
        assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_OVERWRITE");
    }

    // 5. Corrupted ciphertext in transit fails closed, deletes all temp files, and does NOT delete remote blob!
    let tamper_dir = TempDir::new().unwrap();
    relay.corrupt_next_download.store(true, Ordering::SeqCst);
    let err = fetch_and_decrypt_blob_to_dir(
        &pointer,
        &bob_signer,
        &BlobFetchOptions {
            recipient_did: bob_did.to_string(),
            out_dir: tamper_dir.path().to_path_buf(),
            max_bytes: MAX_BLOB_CIPHERTEXT_BYTES,
            delete_after_fetch: true,
            allow_insecure_local_relay: true,
            egress: EgressPolicy::default(),
            #[cfg(unix)]
            unix_open_flags: libc::O_NOFOLLOW,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            BlobClientError::Blob(BlobError::CiphertextDigestMismatch)
        ),
        "expected CiphertextDigestMismatch, got: {err:?}"
    );
    assert_eq!(
        fs::read_dir(tamper_dir.path()).unwrap().count(),
        0,
        "failed verification must leave ZERO temp or partial files in out_dir"
    );
    assert_eq!(
        relay.delete_calls.load(Ordering::SeqCst),
        0,
        "must NEVER delete remote blob when verification fails"
    );

    // 6. Tampered plaintext_sha256 in pointer fails closed and leaves ZERO files!
    let mut bad_pt_ptr: BlobPointerV1 = pointer.clone();
    bad_pt_ptr.plaintext_sha256 = "f".repeat(64);
    let err = fetch_and_decrypt_blob_to_dir(
        &bad_pt_ptr,
        &bob_signer,
        &BlobFetchOptions {
            recipient_did: bob_did.to_string(),
            out_dir: tamper_dir.path().to_path_buf(),
            max_bytes: MAX_BLOB_CIPHERTEXT_BYTES,
            delete_after_fetch: true,
            allow_insecure_local_relay: true,
            egress: EgressPolicy::default(),
            #[cfg(unix)]
            unix_open_flags: libc::O_NOFOLLOW,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            BlobClientError::Blob(
                BlobError::ChunkAuthenticationFailed { .. } | BlobError::PlaintextDigestMismatch
            )
        ),
        "expected chunk/plaintext tamper rejection, got: {err:?}"
    );
    assert_eq!(fs::read_dir(tamper_dir.path()).unwrap().count(), 0);
    assert_eq!(relay.delete_calls.load(Ordering::SeqCst), 0);

    // 7. Clean fetch succeeds bit-identically and deletes remote blob!
    let clean_dir = TempDir::new().unwrap();
    let res = fetch_and_decrypt_blob_to_dir(
        &pointer,
        &bob_signer,
        &BlobFetchOptions {
            recipient_did: bob_did.to_string(),
            out_dir: clean_dir.path().to_path_buf(),
            max_bytes: MAX_BLOB_CIPHERTEXT_BYTES,
            delete_after_fetch: true,
            allow_insecure_local_relay: true,
            egress: EgressPolicy::default(),
            #[cfg(unix)]
            unix_open_flags: libc::O_NOFOLLOW,
        },
    )
    .await
    .unwrap();
    assert!(res.remote_deleted);
    assert_eq!(fs::read(&res.output_path).unwrap(), firmware);
    assert_eq!(relay.delete_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn daemon_sign_blob_request_enforces_strict_policy_and_path_bounds() {
    let relay = start_mock_blob_relay().await;
    let host = Host::start().await;
    let dir = TempDir::new().unwrap();
    let _did = host.create_agent(dir.path(), "alice");
    register_custody_key(dir.path(), &relay);
    let handle = daemon(dir.path(), &relay.origin).await;
    let client = AgentClient::new(handle.socket_path());

    // 1. Arbitrary unlisted relay origin must be denied fail-closed.
    let resp = client
        .call(&AgentOp::SignBlobRequest {
            relay_url: "https://evil.example".to_string(),
            kind: BlobRequestKind::Download {
                blob_id: "0123456789abcdef0123456789abcdef".to_string(),
            },
            body_sha256_hex: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(resp, AgentResponse::Error { ref code, .. } if code == "relay_not_allowed"),
        "expected relay_not_allowed, got {resp:?}"
    );

    // 2. Traversal / non-hex blob_id must be denied fail-closed.
    let resp = client
        .call(&AgentOp::SignBlobRequest {
            relay_url: relay.origin.clone(),
            kind: BlobRequestKind::Download {
                blob_id: "../send".to_string(),
            },
            body_sha256_hex: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(resp, AgentResponse::Error { ref code, .. } if code == "invalid_blob_id"),
        "expected invalid_blob_id, got {resp:?}"
    );

    // 3. Passing body_sha256_hex on GET/DELETE must be denied fail-closed.
    let resp = client
        .call(&AgentOp::SignBlobRequest {
            relay_url: relay.origin.clone(),
            kind: BlobRequestKind::Download {
                blob_id: "0123456789abcdef0123456789abcdef".to_string(),
            },
            body_sha256_hex: Some("a".repeat(64)),
        })
        .await
        .unwrap();
    assert!(
        matches!(resp, AgentResponse::Error { ref code, .. } if code == "invalid_request"),
        "expected invalid_request, got {resp:?}"
    );

    // 4. Omitting body_sha256_hex on Upload must be denied fail-closed.
    let resp = client
        .call(&AgentOp::SignBlobRequest {
            relay_url: relay.origin.clone(),
            kind: BlobRequestKind::Upload {
                blob_id: "0123456789abcdef0123456789abcdef".to_string(),
            },
            body_sha256_hex: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(resp, AgentResponse::Error { ref code, .. } if code == "invalid_request"),
        "expected invalid_request, got {resp:?}"
    );

    // 5. Passing opaque body_sha256_hex on typed Init must be denied fail-closed.
    let resp = client
        .call(&AgentOp::SignBlobRequest {
            relay_url: relay.origin.clone(),
            kind: BlobRequestKind::Init {
                recipient_did: "did:webvh:QmTestPeer:directory.layr0.dev:agents:bob".to_string(),
                ciphertext_bytes: 65_536,
                ciphertext_sha256: "a".repeat(64),
                ttl_secs: DEFAULT_BLOB_TTL_SECS,
            },
            body_sha256_hex: Some("a".repeat(64)),
        })
        .await
        .unwrap();
    assert!(
        matches!(resp, AgentResponse::Error { ref code, .. } if code == "invalid_request"),
        "expected invalid_request, got {resp:?}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn daemon_sign_blob_request_init_enforces_peer_allowlist_and_deny_leases() {
    let relay = start_mock_blob_relay().await;
    let host = Host::start().await;
    let dir = TempDir::new().unwrap();
    let _alice_did = host.create_agent(dir.path(), "alice");
    let allowed_peer = format!(
        "did:webvh:{}:directory.layr0.dev:agents:allowed",
        sha256_multihash_b58(b"allowed-peer")
    );
    let unlisted_peer = format!(
        "did:webvh:{}:directory.layr0.dev:agents:unlisted",
        sha256_multihash_b58(b"unlisted-peer")
    );
    let expired_peer = format!(
        "did:webvh:{}:directory.layr0.dev:agents:expired",
        sha256_multihash_b58(b"expired-peer")
    );

    // Write policy.toml with strict allowlist + an already-expired deny lease.
    let policy_toml = format!(
        "peer_mode = \"allowlist\"\n\
         allowed_peers = [\"{allowed_peer}\", \"{expired_peer}\"]\n\
         allowed_relay_urls = [\"{origin}\"]\n\n\
         [peer_leases.\"{expired_peer}\"]\n\
         expires_at = \"2020-01-01T00:00:00Z\"\n\
         on_expiry = \"deny\"\n",
        origin = relay.origin
    );
    fs::write(dir.path().join("policy.toml"), policy_toml).unwrap();

    let handle = daemon(dir.path(), &relay.origin).await;
    let client = AgentClient::new(handle.socket_path());

    // 1. Unlisted peer must be denied by evaluate_peer.
    let resp = client
        .call(&AgentOp::SignBlobRequest {
            relay_url: relay.origin.clone(),
            kind: BlobRequestKind::Init {
                recipient_did: unlisted_peer.to_string(),
                ciphertext_bytes: 65_536,
                ciphertext_sha256: "b".repeat(64),
                ttl_secs: DEFAULT_BLOB_TTL_SECS,
            },
            body_sha256_hex: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(resp, AgentResponse::Error { ref code, .. } if code == "peer_not_allowed"),
        "expected peer_not_allowed for unlisted peer, got {resp:?}"
    );

    // 2. Peer with expired deny lease must be denied by evaluate_peer.
    let resp = client
        .call(&AgentOp::SignBlobRequest {
            relay_url: relay.origin.clone(),
            kind: BlobRequestKind::Init {
                recipient_did: expired_peer.to_string(),
                ciphertext_bytes: 65_536,
                ciphertext_sha256: "b".repeat(64),
                ttl_secs: DEFAULT_BLOB_TTL_SECS,
            },
            body_sha256_hex: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(resp, AgentResponse::Error { ref code, .. } if code == "peer_not_allowed"),
        "expected peer_not_allowed for expired lease peer, got {resp:?}"
    );

    // 3. Allowed peer succeeds, returns canonical JSON body, and audits recipient_did.
    let resp = client
        .call(&AgentOp::SignBlobRequest {
            relay_url: relay.origin.clone(),
            kind: BlobRequestKind::Init {
                recipient_did: allowed_peer.to_string(),
                ciphertext_bytes: 65_536,
                ciphertext_sha256: "c".repeat(64),
                ttl_secs: DEFAULT_BLOB_TTL_SECS,
            },
            body_sha256_hex: None,
        })
        .await
        .unwrap();
    match resp {
        AgentResponse::SignedHttpRequest {
            canonical_body_json: Some(body_json),
            ..
        } => {
            let parsed: Value = serde_json::from_str(&body_json).unwrap();
            assert_eq!(parsed["recipient_did"], allowed_peer);
            assert_eq!(parsed["ciphertext_bytes"], 65_536);
            assert_eq!(parsed["ciphertext_sha256"], "c".repeat(64));
            assert_eq!(parsed["ttl_secs"], DEFAULT_BLOB_TTL_SECS);
        }
        other => panic!("expected SignedHttpRequest with canonical_body_json, got {other:?}"),
    }

    let entries = AuditLog::read_all(&dir.path().join("audit.jsonl")).unwrap();
    assert!(
        entries.iter().any(|e| {
            e.op == "sign_blob_request"
                && e.decision == "allowed"
                && e.detail
                    .as_deref()
                    .is_some_and(|d| d.contains(&format!("recipient={allowed_peer}")))
        }),
        "audit log must record recipient_did on allowed Init"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn daemon_sign_blob_request_refuses_http_without_local_relay_flag() {
    let host = Host::start().await;
    let dir = TempDir::new().unwrap();
    let _did = host.create_agent(dir.path(), "alice");
    // Even if policy.toml explicitly lists a plaintext http:// loopback URL, a daemon started
    // with `allow_insecure_local_relay = false` MUST refuse signing it!
    fs::write(
        dir.path().join("policy.toml"),
        "peer_mode = \"open\"\nallowed_relay_urls = [\"http://127.0.0.1:8787\"]\n",
    )
    .unwrap();

    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.allow_insecure_local_relay = false;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let handle = daemon.spawn_serving().await.unwrap();
    let client = AgentClient::new(handle.socket_path());

    let resp = client
        .call(&AgentOp::SignBlobRequest {
            relay_url: "http://127.0.0.1:8787".to_string(),
            kind: BlobRequestKind::Download {
                blob_id: "0123456789abcdef0123456789abcdef".to_string(),
            },
            body_sha256_hex: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(resp, AgentResponse::Error { ref code, .. } if code == "host_not_allowed"),
        "expected host_not_allowed when allow_insecure_local_relay=false, got {resp:?}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn blob_relay_client_refuses_302_redirects_fail_closed() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let hits_for_route = target_hits.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let redirect_location = format!("{origin}/redirect-target");

    let loc1 = redirect_location.clone();
    let loc2 = redirect_location.clone();
    let app = Router::new()
        .route(
            "/v2/blobs/init",
            post(move || {
                let loc = loc1.clone();
                async move { (StatusCode::FOUND, [(header::LOCATION, loc)]) }
            }),
        )
        .route(
            "/v2/blobs/{id}",
            put({
                let loc = loc2.clone();
                move || {
                    let loc = loc.clone();
                    async move { (StatusCode::FOUND, [(header::LOCATION, loc)]) }
                }
            })
            .get({
                let loc = redirect_location.clone();
                move || {
                    let loc = loc.clone();
                    async move { (StatusCode::FOUND, [(header::LOCATION, loc)]) }
                }
            })
            .delete({
                let loc = redirect_location.clone();
                move || {
                    let loc = loc.clone();
                    async move { (StatusCode::FOUND, [(header::LOCATION, loc)]) }
                }
            }),
        )
        .route(
            "/redirect-target",
            get(move || {
                let hits = hits_for_route.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, Json(json!({ "ok": true })))
                }
            })
            .post({
                let hits = target_hits.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "blob_id": "0123456789abcdef0123456789abcdef",
                                "expires_at": "2027-01-02T00:00:00Z"
                            })),
                        )
                    }
                }
            }),
        );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let kp = MlDsa65KeyPair::generate().unwrap();
    let signer = StandaloneBlobSigner::new("did:webvh:QmRedir:directory.layr0.dev:agents:a", &kp);
    let client = BlobRelayClient::connect(&origin, true, &EgressPolicy::default())
        .await
        .unwrap();
    let blob_id = "0123456789abcdef0123456789abcdef";

    let err = client
        .init_blob(
            &signer,
            "did:webvh:QmBob:directory.layr0.dev:agents:bob",
            65_536,
            &"a".repeat(64),
            DEFAULT_BLOB_TTL_SECS,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BlobClientError::SsrfBlocked(_)), "{err:?}");

    let err = client
        .upload_blob_bytes(&signer, blob_id, vec![0u8; 64], [0u8; 32])
        .await
        .unwrap_err();
    assert!(matches!(err, BlobClientError::SsrfBlocked(_)), "{err:?}");

    let mut sink = Vec::new();
    let err = client
        .download_blob_to_writer(&signer, blob_id, 64, &mut sink)
        .await
        .unwrap_err();
    assert!(matches!(err, BlobClientError::SsrfBlocked(_)), "{err:?}");

    let err = client.delete_blob(&signer, blob_id).await.unwrap_err();
    assert!(matches!(err, BlobClientError::SsrfBlocked(_)), "{err:?}");

    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "client must NEVER follow HTTP redirects"
    );
}

#[tokio::test]
async fn blob_download_aborts_on_oversized_chunked_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");

    // Stream chunked response with NO Content-Length header that exceeds expected_ciphertext_bytes.
    let app = Router::new().route(
        "/v2/blobs/{id}",
        get(|| async move {
            let chunks = vec![
                Ok::<Bytes, std::io::Error>(Bytes::from(vec![0xAAu8; 32_768])),
                Ok::<Bytes, std::io::Error>(Bytes::from(vec![0xBBu8; 32_768])),
                Ok::<Bytes, std::io::Error>(Bytes::from(vec![0xCCu8; 4_096])),
            ];
            let stream = futures_util::stream::iter(chunks);
            (StatusCode::OK, Body::from_stream(stream)).into_response()
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let kp = MlDsa65KeyPair::generate().unwrap();
    let signer = StandaloneBlobSigner::new("did:webvh:QmStream:directory.layr0.dev:agents:b", &kp);
    let client = BlobRelayClient::connect(&origin, true, &EgressPolicy::default())
        .await
        .unwrap();
    let mut sink = Vec::new();
    let err = client
        .download_blob_to_writer(
            &signer,
            "0123456789abcdef0123456789abcdef",
            65_536,
            &mut sink,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            BlobClientError::Blob(BlobError::CiphertextLengthMismatch {
                expected: 65_536,
                ..
            })
        ),
        "expected mid-stream CiphertextLengthMismatch, got {err:?}"
    );
    assert!(
        sink.len() <= 65_536,
        "download must abort before writing bytes past expected_ciphertext_bytes"
    );
}

#[tokio::test]
async fn failed_send_after_blob_upload_deletes_orphan_blob() {
    let relay = start_mock_blob_relay().await;
    let host = Host::start().await;

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let _alice_did = host.create_agent(alice_dir.path(), "alice");
    let bob_did = host.create_agent(bob_dir.path(), "bob");
    register_custody_key(alice_dir.path(), &relay);
    register_custody_key(bob_dir.path(), &relay);

    let alice_daemon = daemon(alice_dir.path(), &relay.origin).await;
    // Force POST /v2/send to fail AFTER /v2/blobs/init and PUT /v2/blobs/:id succeed.
    relay.fail_send.store(true, Ordering::SeqCst);

    let work = TempDir::new().unwrap();
    let file_path = work.path().join("orphan.bin");
    fs::write(&file_path, b"should not stay orphaned on relay").unwrap();

    let out = layr0_cmd(
        alice_dir.path(),
        &[
            "send",
            &bob_did,
            "--file",
            file_path.to_str().unwrap(),
            "--sealed",
            "--allow-insecure-local-relay",
            "--allow-insecure-local-did",
        ],
    )
    .output()
    .await
    .unwrap();
    assert!(
        !out.status.success(),
        "send must fail when POST /v2/send returns 500"
    );
    assert_eq!(
        relay.delete_calls.load(Ordering::SeqCst),
        1,
        "failed send after PUT must issue best-effort DELETE /v2/blobs/:id"
    );
    assert!(
        relay.blobs.lock().is_empty(),
        "orphaned blob must be removed from relay"
    );

    alice_daemon.shutdown().await;
}
