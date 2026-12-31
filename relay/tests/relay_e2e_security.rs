//! End-to-end Wire v2 and adversarial security test suite for `layr0-relay`.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::Router;
use base64::prelude::*;
use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
use layr0_core::protocol::wire::WIRE_VERSION_2;
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::SessionManager;
use layr0_core::types::OversightMode;
use layr0_relay::client::{RelayClientError, RelayHttpClient};
use layr0_relay::config::{
    load_allowlist_file, Clock, RelayConfig, DEFAULT_MAX_MESSAGES_PAGE_BYTES,
};
use layr0_relay::did_resolver::{DidResolver, MAX_DID_LOG_BYTES};
use layr0_relay::RelayServer;
use layr0_sdk::httpsig::{sign_http_request_with_extra_headers, HEADER_LAYR0_DID};
use layr0_sdk::identity_v2::{build_v2_did_document_from_pubkeys, IdentityV2};
use layr0_sdk::webvh::{
    compute_jcs_entry_hash, create_initial_entry, serialize_did_jsonl, PreRotatedUpdateKey,
    SCID_PLACEHOLDER,
};
use parking_lot::RwLock;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// ---------------------------------------------------------------------------
// Deterministic clock & local mock did:webvh directory
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(ts: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(ts)))
    }

    fn advance(&self, secs: u64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_unix_secs(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// A valid `did:key` for the fake proofs in malformed logs.
fn fresh_did_key() -> String {
    SigningIdentity::generate().to_did_key()
}

type ClockAdvanceMap = HashMap<String, (Arc<ManualClock>, u64)>;

#[derive(Clone, Default)]
struct MockDidDirectory {
    logs: Arc<RwLock<HashMap<String, MockEntry>>>,
    hits: Arc<RwLock<HashMap<String, Arc<AtomicUsize>>>>,
    clock_advance_on_hit: Arc<RwLock<ClockAdvanceMap>>,
    delay_on_hit: Arc<RwLock<HashMap<String, Duration>>>,
}

#[derive(Clone)]
enum MockEntry {
    Jsonl(String),
    Redirect(String),
    Oversized,
}

impl MockDidDirectory {
    async fn start() -> (Self, SocketAddr) {
        let dir = Self::default();
        let app = Router::new()
            .route("/agents/{name}/did.jsonl", get(serve_agent_did))
            .with_state(dir.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock did directory");
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (dir, addr)
    }

    fn publish(&self, name: &str, jsonl: String) {
        self.logs
            .write()
            .insert(name.to_string(), MockEntry::Jsonl(jsonl));
    }

    fn publish_redirect(&self, name: &str, location: String) {
        self.logs
            .write()
            .insert(name.to_string(), MockEntry::Redirect(location));
    }

    fn publish_oversized(&self, name: &str) {
        self.logs
            .write()
            .insert(name.to_string(), MockEntry::Oversized);
    }

    fn hit_count(&self, name: &str) -> usize {
        self.hits
            .read()
            .get(name)
            .map_or(0, |c| c.load(Ordering::SeqCst))
    }

    fn advance_clock_on_fetch(&self, name: &str, clock: Arc<ManualClock>, secs: u64) {
        self.clock_advance_on_hit
            .write()
            .insert(name.to_string(), (clock, secs));
    }

    fn set_fetch_delay(&self, name: &str, delay: Duration) {
        self.delay_on_hit.write().insert(name.to_string(), delay);
    }
}

async fn serve_agent_did(
    State(dir): State<MockDidDirectory>,
    Path(name): Path<String>,
) -> Response {
    {
        let mut hits = dir.hits.write();
        hits.entry(name.clone())
            .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
            .fetch_add(1, Ordering::SeqCst);
    }
    let delay = dir.delay_on_hit.read().get(&name).copied();
    if let Some(delay) = delay {
        tokio::time::sleep(delay).await;
    }
    if let Some((clock, secs)) = dir.clock_advance_on_hit.write().remove(&name) {
        clock.advance(secs);
    }
    let entry = dir.logs.read().get(&name).cloned();
    match entry {
        Some(MockEntry::Jsonl(body)) => (
            StatusCode::OK,
            [("content-type", "application/jsonl+json")],
            body,
        )
            .into_response(),
        Some(MockEntry::Redirect(loc)) => Redirect::temporary(&loc).into_response(),
        Some(MockEntry::Oversized) => {
            // > MAX_DID_LOG_BYTES (1 MiB + 128 B)
            let big = "a".repeat(MAX_DID_LOG_BYTES + 128);
            (StatusCode::OK, big).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Fixed test epoch: `2026-12-09T12:00:00Z`.
const BASE_TS_ISO: &str = "2026-12-09T12:00:00Z";
const BASE_TS_UNIX: u64 = 1_796_817_600;

fn create_test_agent(dir: &MockDidDirectory, dir_addr: SocketAddr, name: &str) -> IdentityV2 {
    let host = format!("127.0.0.1%3A{}", dir_addr.port());
    let id =
        IdentityV2::create(&host, &["agents", name], None, BASE_TS_ISO).expect("create IdentityV2");
    dir.publish(name, id.did_jsonl().expect("serialize did.jsonl"));
    id
}

/// Create a `did:webvh` agent whose log has been cryptographically deactivated at v2.
fn create_deactivated_agent(
    dir: &MockDidDirectory,
    dir_addr: SocketAddr,
    name: &str,
) -> (String, MlDsa65KeyPair) {
    let host = format!("127.0.0.1%3A{}", dir_addr.port());
    let mldsa = MlDsa65KeyPair::generate().unwrap();
    let x25519 = IdentityKeypair::generate();

    let k1 = PreRotatedUpdateKey::generate();
    let k2_sign = SigningIdentity::generate();
    let k2_copy = SigningIdentity::from_base64(&k2_sign.signing_key_base64()).unwrap();
    let k2 = PreRotatedUpdateKey::from_signing_identity(k2_sign);
    let k2_deact = PreRotatedUpdateKey::from_signing_identity(k2_copy);

    let placeholder_did = format!("did:webvh:{SCID_PLACEHOLDER}:{host}:agents:{name}");
    let doc = build_v2_did_document_from_pubkeys(
        &placeholder_did,
        mldsa.public_key(),
        x25519.public_key().as_bytes(),
        None,
        None,
        &[2, 1],
    );

    let (did, entry1, _scid) =
        create_initial_entry(&doc, k1, &k2, BASE_TS_ISO, true, None).unwrap();

    let mut deact_prelim = json!({
        "versionId": entry1.version_id,
        "versionTime": "2026-12-09T12:00:01Z",
        "parameters": {
            "updateKeys": [k2_deact.multikey()],
            "deactivated": true
        },
        "state": entry1.state
    });
    let eh = compute_jcs_entry_hash(&deact_prelim).unwrap();
    deact_prelim["versionId"] = json!(format!("2-{eh}"));
    let proof = k2_deact
        .consume_to_sign(&deact_prelim, "2026-12-09T12:00:01Z")
        .unwrap();
    deact_prelim["proof"] = json!([proof]);

    let jsonl = format!(
        "{}{}\n",
        serialize_did_jsonl(&[entry1]).unwrap(),
        serde_json::to_string(&deact_prelim).unwrap()
    );
    dir.publish(name, jsonl);
    (did, mldsa)
}

fn test_http_client() -> reqwest::Client {
    layr0_sdk::install_pq_tls_provider();
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn build_relay_client(base_url: &str, id: &IdentityV2, clock: Arc<dyn Clock>) -> RelayHttpClient {
    let signer = Arc::new(MlDsa65KeyPair::from_seed(&id.mldsa65().seed_bytes()).unwrap());
    RelayHttpClient::builder(base_url, id.did(), signer)
        .allow_insecure_http(true)
        .clock(clock)
        .build()
        .expect("build RelayHttpClient")
}

#[allow(clippy::too_many_arguments)]
async fn send_signed(
    client: &reqwest::Client,
    method: &str,
    url: &str,
    sign_target_uri: Option<&str>,
    body: &[u8],
    did: &str,
    mldsa: &MlDsa65KeyPair,
    created: u64,
    ttl_secs: u64,
    nonce: &str,
) -> reqwest::Response {
    let target = sign_target_uri.unwrap_or(url);
    let headers = sign_http_request_with_extra_headers(
        method,
        target,
        body,
        created,
        ttl_secs,
        nonce,
        None,
        Some(mldsa),
        None,
        &[(HEADER_LAYR0_DID, did)],
    )
    .expect("sign RFC 9421 request");

    let req_method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
    let mut builder = client
        .request(req_method, url)
        .header(HEADER_LAYR0_DID, did)
        .header("content-digest", &headers.content_digest)
        .header("date", &headers.date)
        .header("signature-input", &headers.signature_input)
        .header("signature", &headers.signature);
    if !body.is_empty() {
        builder = builder
            .header("content-type", "application/json")
            .body(body.to_vec());
    }
    builder.send().await.expect("HTTP request to relay")
}

fn relay_config(clock: Arc<dyn Clock>, allow_insecure_local_did: bool) -> RelayConfig {
    RelayConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        db_path: ":memory:".to_string(),
        sweep_interval_secs: 3_600,
        allow_insecure_local_did,
        clock,
        ..RelayConfig::default()
    }
}

// ---------------------------------------------------------------------------
// 1. Real Alice <-> Bob Wire v2 ML-DSA-65 + ML-KEM-768/X25519 E2E via RelayHttpClient (P1-3)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn alice_bob_wire_v2_e2e_via_relay_http_client_including_256k_fragment() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "alice");
    let bob = create_test_agent(&dir, dir_addr, "bob");

    let tmp_dir = tempfile::tempdir().unwrap();
    let db_path = tmp_dir.path().join("relay.db");

    let clock = ManualClock::new(BASE_TS_UNIX + 10);
    let mut cfg = relay_config(clock.clone(), true);
    cfg.db_path = db_path.to_string_lossy().into_owned();
    let server = RelayServer::start(cfg).await.unwrap();
    let base = server.base_url();

    let alice_client = build_relay_client(&base, &alice, clock.clone());
    let bob_client = build_relay_client(&base, &bob, clock.clone());

    // 1. Unauthenticated GET /health via RelayHttpClient
    let health = alice_client.health().await.unwrap();
    assert_eq!(health.status, "ok");
    assert_eq!(health.service, "layr0-relay");
    assert_eq!(health.version, env!("CARGO_PKG_VERSION"));

    // 2. Establish real Wire v2 PQ session (ML-KEM-768 + X25519) routed through RelayHttpClient
    let alice_sm = SessionManager::new(
        IdentityKeypair::from_base64(&alice.x25519().private_key_base64()).unwrap(),
    );
    let bob_sm = SessionManager::new(
        IdentityKeypair::from_base64(&bob.x25519().private_key_base64()).unwrap(),
    );

    let alice_peer_bob = PeerId(1);
    let bob_peer_alice = PeerId(2);

    // Alice initiates 0x07 HandshakeInitPQ and sends via RelayHttpClient::send_session_setup
    let init_pkt = alice_sm
        .initiate_v2_handshake(
            bob.x25519().public_key(),
            alice_peer_bob,
            OversightMode::Autonomous,
            WIRE_VERSION_2,
            None,
        )
        .expect("Alice initiate_v2_handshake");

    let init_receipt = alice_client
        .send_session_setup(bob.did(), None, None, &init_pkt)
        .await
        .expect("Alice send_session_setup");
    assert!(init_receipt.ok);

    // Bob polls via RelayHttpClient::poll_messages
    let bob_page1 = bob_client.poll_messages(None).await.unwrap();
    assert_eq!(bob_page1.count, 1);
    assert!(!bob_page1.has_more);
    assert_eq!(bob_page1.messages[0].id, init_receipt.id);
    assert_eq!(bob_page1.messages[0].from, alice.did());
    assert_eq!(bob_page1.messages[0].msg_type, "session_setup");

    let received_init = BASE64_STANDARD
        .decode(&bob_page1.messages[0].payload)
        .unwrap();
    let resp_pkt = bob_sm
        .accept_v2_handshake_init(
            &received_init,
            alice.x25519().public_key(),
            bob_peer_alice,
            Some(alice.did()),
            OversightMode::Autonomous,
            None,
        )
        .expect("Bob accept_v2_handshake_init");

    bob_client.ack(init_receipt.id).await.unwrap();

    // Bob sends 0x08 HandshakeRespPQ back to Alice
    let resp_receipt = bob_client
        .send_session_setup(alice.did(), None, None, &resp_pkt)
        .await
        .unwrap();
    assert!(resp_receipt.ok);

    // Alice polls & completes handshake
    let alice_page = alice_client.poll_messages(None).await.unwrap();
    assert_eq!(alice_page.count, 1);
    let received_resp = BASE64_STANDARD
        .decode(&alice_page.messages[0].payload)
        .unwrap();
    let completed_peer = alice_sm
        .complete_v2_handshake_resp(&received_resp, Some(bob.did()))
        .expect("Alice complete_v2_handshake_resp");
    assert_eq!(completed_peer, alice_peer_bob);
    alice_client.ack(resp_receipt.id).await.unwrap();

    // 3. Alice encrypts Wire v2 AEAD payload and sends via RelayHttpClient::send_bytes
    let secret_plaintext = b"top-secret-wire-v2-payload-ml-kem-768-ml-dsa-65";
    let encrypted = alice_sm
        .prepare_outbound(alice_peer_bob, secret_plaintext)
        .expect("Alice prepare_outbound");
    let data_receipt = alice_client
        .send_bytes(bob.did(), encrypted.as_bytes(), "message")
        .await
        .unwrap();

    // Also verify a 256 KiB opaque fragment (~350 KiB base64) fits cleanly under the default
    // 384 KiB payload cap (P1-3).
    let large_fragment = vec![0xA5u8; 256 * 1024];
    let large_receipt = alice_client
        .send_bytes(bob.did(), &large_fragment, "message")
        .await
        .expect("256 KiB fragment (~350 KiB base64) must fit under default 384 KiB limit");
    assert!(large_receipt.ok);

    // Verify zero-knowledge property: plaintext never appears in SQLite file on disk.
    let raw_db_bytes = std::fs::read(&db_path).unwrap();
    assert!(
        !raw_db_bytes
            .windows(secret_plaintext.len())
            .any(|w| w == secret_plaintext),
        "relay database must never contain plaintext!"
    );

    // 4. Restart relay against the same SQLite DB to verify durability across restarts
    server.shutdown().await.unwrap();
    let mut cfg2 = relay_config(clock.clone(), true);
    cfg2.db_path = db_path.to_string_lossy().into_owned();
    let server2 = RelayServer::start(cfg2).await.unwrap();
    let base2 = server2.base_url();
    let bob_client2 = build_relay_client(&base2, &bob, clock.clone());

    // Bob polls, decrypts exact plaintext, verifies 256 KiB fragment, and ACKs both
    let bob_page2 = bob_client2.poll_messages(None).await.unwrap();
    assert_eq!(bob_page2.count, 2);
    assert_eq!(bob_page2.messages[0].id, data_receipt.id);
    assert_eq!(bob_page2.messages[1].id, large_receipt.id);

    let ciphertext_bytes = BASE64_STANDARD
        .decode(&bob_page2.messages[0].payload)
        .unwrap();
    let (peer_id, decrypted, _oversight) = bob_sm
        .process_inbound(&ciphertext_bytes)
        .expect("Bob Wire v2 decrypt");
    assert_eq!(peer_id, bob_peer_alice);
    assert_eq!(decrypted, secret_plaintext);

    let decoded_large = BASE64_STANDARD
        .decode(&bob_page2.messages[1].payload)
        .unwrap();
    assert_eq!(decoded_large, large_fragment);

    bob_client2.ack(data_receipt.id).await.unwrap();
    bob_client2.ack(large_receipt.id).await.unwrap();

    let bob_page3 = bob_client2.poll_messages(None).await.unwrap();
    assert_eq!(bob_page3.count, 0);

    server2.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// 2. P1-1: Unauthenticated requests cause ZERO cache growth; allowlist skips DID fetch
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unauthenticated_requests_never_populate_did_cache_and_allowlist_skips_fetch() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let base = server.base_url();
    let client = test_http_client();
    let rogue_key = MlDsa65KeyPair::generate().unwrap();

    // 50 distinct valid did:webvh DIDs presenting forged/unauthenticated requests (401)
    // MUST leave DID cache completely empty (P1-1).
    for i in 0..50 {
        let name = format!("unauth-{i}");
        let agent = create_test_agent(&dir, dir_addr, &name);
        let resp = send_signed(
            &client,
            "GET",
            &format!("{base}/v2/messages"),
            None,
            b"",
            agent.did(),
            &rogue_key,
            clock.now_unix_secs(),
            300,
            &format!("nonce-forged-{i:02}"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    assert_eq!(
        server.state().did_resolver.cache_len(),
        0,
        "50 rejected 401 requests must leave DID cache size == 0"
    );
    assert_eq!(server.state().did_resolver.cache_bytes(), 0);

    // One genuinely authenticated request DOES populate compact cache (~2 KiB, not raw JSONL).
    let legit = create_test_agent(&dir, dir_addr, "legit-cached");
    let resp = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        legit.did(),
        legit.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-legit-cache-01",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(server.state().did_resolver.cache_len(), 1);
    assert!(server.state().did_resolver.cache_bytes() < 8_192);

    server.shutdown().await.unwrap();

    // Allowlist pre-check: unlisted caller AND unlisted recipient trigger ZERO outbound DID fetches!
    let alice = create_test_agent(&dir, dir_addr, "allow-alice");
    let bob = create_test_agent(&dir, dir_addr, "allow-bob");
    let unlisted_caller = create_test_agent(&dir, dir_addr, "unlisted-caller");
    let unlisted_recipient = create_test_agent(&dir, dir_addr, "unlisted-recipient");

    let mut cfg = relay_config(clock.clone(), true);
    cfg.allowlist.insert(alice.did().to_string());
    cfg.allowlist.insert(bob.did().to_string());
    let allow_server = RelayServer::start(cfg).await.unwrap();
    let allow_base = allow_server.base_url();

    // Unlisted caller rejected with 403 and ZERO outbound DID fetches (P1-1).
    let r = send_signed(
        &client,
        "GET",
        &format!("{allow_base}/v2/messages"),
        None,
        b"",
        unlisted_caller.did(),
        unlisted_caller.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-unlisted-caller-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        dir.hit_count("unlisted-caller"),
        0,
        "unlisted caller must cause zero outbound DID fetches"
    );

    // Allowlisted Alice sending to unlisted recipient rejected with 403 and ZERO recipient DID fetches (P2-7).
    let send_body = serde_json::to_vec(&json!({
        "from": alice.did(),
        "to": unlisted_recipient.did(),
        "payload": "blocked-recipient",
    }))
    .unwrap();
    let r = send_signed(
        &client,
        "POST",
        &format!("{allow_base}/v2/send"),
        None,
        &send_body,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-unlisted-recip-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        dir.hit_count("unlisted-recipient"),
        0,
        "unlisted recipient must cause zero outbound DID fetches"
    );

    allow_server.shutdown().await.unwrap();
}

/// Sends one rejected signed request from an unrelated agent, so that first-use
/// setup in this process is not counted by the timed request that follows.
async fn warm_up_did_rejection(
    dir: &MockDidDirectory,
    dir_addr: SocketAddr,
    client: &reqwest::Client,
    base: &str,
    now: u64,
) {
    let agent = create_test_agent(dir, dir_addr, "warm-up");
    dir.publish("warm-up", "{}\n".to_string());
    let resp = send_signed(
        client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        agent.did(),
        agent.mldsa65(),
        now,
        300,
        "nonce-warm-up-01",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// 3. P1-2: 500-proof CPU DoS log rejected in < 50ms without stalling /health
// ---------------------------------------------------------------------------

#[tokio::test]
async fn malicious_500_proof_did_log_rejected_fast_without_stalling_health() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let attacker = create_test_agent(&dir, dir_addr, "dos-attacker");

    // Overwrite attacker's did.jsonl with 500 repeated proof entries.
    let signer = fresh_did_key();
    let mut proofs = Vec::with_capacity(500);
    for _ in 0..500 {
        proofs.push(json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": signer,
            "proofPurpose": "assertionMethod",
            "proofValue": "zRepeatedFakeProofValueForCpuDosTest"
        }));
    }
    let evil_line = json!({
        "versionId": "1-fake",
        "versionTime": BASE_TS_ISO,
        "parameters": { "method": "did:webvh:1.0" },
        "state": { "id": attacker.did() },
        "proof": proofs
    })
    .to_string();
    dir.publish("dos-attacker", format!("{evil_line}\n"));

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let base = server.base_url();
    let client = test_http_client();

    warm_up_did_rejection(&dir, dir_addr, &client, &base, clock.now_unix_secs()).await;

    let start = Instant::now();
    let resp = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        attacker.did(),
        attacker.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-500-proof-dos-01",
    )
    .await;
    let elapsed = start.elapsed();

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(
        elapsed < Duration::from_millis(50),
        "500-proof malicious DID log must be rejected in < 50ms, took {elapsed:?}"
    );
    assert_eq!(server.state().did_resolver.cache_len(), 0);

    // /health remains immediately responsive
    let health_start = Instant::now();
    let health = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert!(health_start.elapsed() < Duration::from_millis(50));

    server.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// 4. P2-4: Nonce expiry race during slow DID resolution
// ---------------------------------------------------------------------------

#[tokio::test]
async fn request_expiring_during_did_fetch_is_rejected_and_cannot_replay() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "slow-alice");

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    // Advance clock by 301s while the relay fetches Alice's did.jsonl so sig2 expires mid-flight!
    dir.advance_clock_on_fetch("slow-alice", clock.clone(), 301);

    let server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let base = server.base_url();
    let client = test_http_client();

    let created = clock.now_unix_secs();
    let resp = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        alice.did(),
        alice.mldsa65(),
        created,
        300,
        "nonce-expiry-race-01",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "request whose signature expired during DID fetch MUST be rejected with 401"
    );

    // Replaying the exact same request immediately after also fails with 401.
    let replay = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        alice.did(),
        alice.mldsa65(),
        created,
        300,
        "nonce-expiry-race-01",
    )
    .await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

    server.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// 5. P2-8: Slowloris partial header timeout, stalled body timeout, bounded shutdown
// ---------------------------------------------------------------------------

#[tokio::test]
async fn enforces_slowloris_header_body_and_shutdown_timeouts() {
    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let mut cfg = relay_config(clock, true);
    cfg.http_header_timeout = Duration::from_millis(250);
    cfg.http_body_timeout = Duration::from_millis(250);
    cfg.shutdown_drain_timeout = Duration::from_millis(300);

    let server = RelayServer::start(cfg).await.unwrap();
    let addr = server.local_addr();

    // (a) Slowloris partial header stall -> server closes TCP connection promptly!
    let mut slow_hdr = TcpStream::connect(addr).await.unwrap();
    slow_hdr
        .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        .await
        .unwrap();
    let start = Instant::now();
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(2), slow_hdr.read(&mut buf))
        .await
        .expect("server must close Slowloris header socket within 2s")
        .unwrap();
    assert_eq!(n, 0, "expected EOF on Slowloris partial header timeout");
    assert!(start.elapsed() < Duration::from_secs(2));

    // (b) Stalled request body -> server returns 408 Request Timeout promptly!
    let mut slow_body = TcpStream::connect(addr).await.unwrap();
    slow_body
        .write_all(
            b"POST /v2/send HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1024\r\n\r\nhello",
        )
        .await
        .unwrap();
    let start = Instant::now();
    let mut resp_buf = Vec::new();
    let mut chunk = [0u8; 512];
    let read_res = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let n = slow_body.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            resp_buf.extend_from_slice(&chunk[..n]);
            if resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
    })
    .await;
    assert!(read_res.is_ok(), "stalled body must receive 408 within 2s");
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(
        resp_str.contains("408 Request Timeout"),
        "expected 408 Request Timeout, got: {resp_str}"
    );
    assert!(start.elapsed() < Duration::from_secs(2));

    // (c) Graceful shutdown completes promptly even with an open idle client socket!
    let _idle_socket = TcpStream::connect(addr).await.unwrap();
    let shutdown_start = Instant::now();
    tokio::time::timeout(Duration::from_secs(2), server.shutdown())
        .await
        .expect("bounded graceful shutdown must complete promptly")
        .unwrap();
    assert!(shutdown_start.elapsed() < Duration::from_secs(2));
}

// ---------------------------------------------------------------------------
// 6. P2-9: Global storage caps (messages & bytes) + per-sender 429 rate limit
// ---------------------------------------------------------------------------

#[tokio::test]
async fn enforces_global_storage_caps_and_per_sender_rate_limit() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "rl-alice");
    let bob = create_test_agent(&dir, dir_addr, "rl-bob");
    let carol = create_test_agent(&dir, dir_addr, "rl-carol");

    let row_overhead = 32 + alice.did().len() + bob.did().len() + "message".len();
    let three_small_rows = (row_overhead + 15) * 3;
    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let mut cfg = relay_config(clock.clone(), true);
    cfg.max_inbox_depth = 10;
    cfg.max_total_messages = 3;
    cfg.max_total_bytes = three_small_rows + 15;
    cfg.max_sender_bytes = three_small_rows + 15;
    cfg.max_sends_per_minute = 3;
    let server = RelayServer::start(cfg).await.unwrap();
    let base = server.base_url();

    let alice_client = build_relay_client(&base, &alice, clock.clone());
    let bob_client = build_relay_client(&base, &bob, clock.clone());

    // Alice sends 3 messages (3/3 global messages, 3/3 Alice rate limit)
    let r1 = alice_client
        .send(bob.did(), "0123456789abcde", "message")
        .await
        .unwrap();
    let _r2 = alice_client
        .send(carol.did(), "0123456789abcde", "message")
        .await
        .unwrap();
    let _r3 = alice_client
        .send(carol.did(), "0123456789abcde", "message")
        .await
        .unwrap();

    // 4th send from Alice within 60s hits per-sender rate limit -> 429 Too Many Requests!
    let err = alice_client
        .send(bob.did(), "extra", "message")
        .await
        .unwrap_err();
    assert!(
        matches!(err, RelayClientError::HttpStatus { status: 429, .. }),
        "expected 429 rate limit for Alice, got: {err:?}"
    );

    // Bob is NOT rate-limited, so his send hits global max_total_messages (3/3) -> 507!
    let err = bob_client
        .send(alice.did(), "hi", "message")
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            RelayClientError::HttpStatus {
                status: 507,
                ref error,
                ..
            } if error == "storage_limit_exceeded"
        ),
        "expected 507 storage_limit_exceeded, got: {err:?}"
    );

    // Bob ACKs r1 (frees 1 message slot and 1 full row -> 2 messages used; ~1 row + 15 bytes free).
    bob_client.ack(r1.id).await.unwrap();

    // Bob tries to send a payload that pushes full-row bytes over max_total_bytes -> 507!
    let err = bob_client
        .send(alice.did(), &"z".repeat(40), "message")
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            RelayClientError::HttpStatus {
                status: 507,
                ref error,
                ..
            } if error == "storage_limit_exceeded"
        ),
        "expected 507 global byte cap, got: {err:?}"
    );

    // Advance clock 61s: Alice's sliding-window rate limit resets and small payload succeeds (200)!
    clock.advance(61);
    let r_ok = alice_client
        .send(bob.did(), "ok-now", "message")
        .await
        .unwrap();
    assert!(r_ok.ok);

    server.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// 7. Round-2 Audit Regression Tests (R2-P1-A/B, R2-P2-C/D/E/F)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r2_p1_a_rejects_1000_duplicate_assertion_methods_under_50ms() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let attacker = create_test_agent(&dir, dir_addr, "dup-assert");

    let dup_refs: Vec<String> = vec![format!("{}#pq-dup", attacker.did()); 1_000];
    let evil_line = json!({
        "versionId": "1-fake",
        "versionTime": BASE_TS_ISO,
        "parameters": { "method": "did:webvh:1.0" },
        "state": {
            "id": attacker.did(),
            "assertionMethod": dup_refs
        },
        "proof": [{
            "verificationMethod": fresh_did_key(),
            "proofValue": "zSingleProofValue"
        }]
    })
    .to_string();
    dir.publish("dup-assert", format!("{evil_line}\n"));

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let base = server.base_url();
    let client = test_http_client();

    warm_up_did_rejection(&dir, dir_addr, &client, &base, clock.now_unix_secs()).await;

    let start = Instant::now();
    let resp = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        attacker.did(),
        attacker.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-1000-assert-01",
    )
    .await;
    let elapsed = start.elapsed();

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(
        elapsed < Duration::from_millis(50),
        "1,000 duplicate assertionMethod refs must be rejected in < 50ms, took {elapsed:?}"
    );
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn r2_p1_b_page_byte_cap_concurrent_poll_limit_and_stalled_reader_eviction() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "p1b-alice");
    let bob = create_test_agent(&dir, dir_addr, "p1b-bob");

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let mut cfg = relay_config(clock.clone(), true);
    cfg.max_messages_page_bytes = 900; // small page byte cap to verify byte-splitting
    cfg.max_concurrent_polls_per_did = 4;
    let server = RelayServer::start(cfg).await.unwrap();
    let base = server.base_url();

    let alice_client = build_relay_client(&base, &alice, clock.clone());
    let bob_client = build_relay_client(&base, &bob, clock.clone());

    // Enqueue 3 messages of 500 bytes each -> each serialized message is ~750 bytes.
    for i in 0..3 {
        alice_client
            .send(bob.did(), &format!("{i:0>500}"), "message")
            .await
            .unwrap();
    }

    // Byte cap splits page cleanly: 1 message with has_more=true.
    let p1 = bob_client.poll_messages(Some(100)).await.unwrap();
    assert_eq!(p1.count, 1);
    assert!(p1.has_more);
    bob_client.ack(p1.messages[0].id).await.unwrap();

    let p2 = bob_client.poll_messages(Some(100)).await.unwrap();
    assert_eq!(p2.count, 1);
    assert!(p2.has_more);
    bob_client.ack(p2.messages[0].id).await.unwrap();

    let p3 = bob_client.poll_messages(Some(100)).await.unwrap();
    assert_eq!(p3.count, 1);
    assert!(!p3.has_more);
    bob_client.ack(p3.messages[0].id).await.unwrap();

    // Concurrent poll cap: hold 4 permits for Bob -> 5th poll returns 429 Too Many Requests!
    let held_permits: Vec<_> = (0..4)
        .map(|_| server.state().poll_limiter.try_acquire(bob.did()).unwrap())
        .collect();
    let err = bob_client.poll_messages(None).await.unwrap_err();
    assert!(
        matches!(err, RelayClientError::HttpStatus { status: 429, .. }),
        "5th concurrent poll for Bob must return 429, got: {err:?}"
    );
    drop(held_permits);

    // Once permits release, Bob can poll normally again.
    let ok_page = bob_client.poll_messages(None).await.unwrap();
    assert_eq!(ok_page.count, 0);

    server.shutdown().await.unwrap();

    // Stalled/idle connection evicted promptly by http_io_timeout (250ms). This needs its own
    // server: the same timeout would also close the pooled connections the clients above reuse.
    let mut stall_cfg = relay_config(clock.clone(), true);
    stall_cfg.http_io_timeout = Duration::from_millis(250);
    let stall_server = RelayServer::start(stall_cfg).await.unwrap();
    let mut stalled = TcpStream::connect(stall_server.local_addr()).await.unwrap();
    stalled
        .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    // Drain the /health response, then sit idle without reading/writing -> TimeoutIo closes socket!
    let mut buf = [0u8; 512];
    let first = stalled.read(&mut buf).await.unwrap();
    assert!(first > 0);
    let closed_start = Instant::now();
    let eof = tokio::time::timeout(Duration::from_secs(2), stalled.read(&mut buf))
        .await
        .expect("stalled/idle TCP socket must be closed by http_io_timeout within 2s")
        .unwrap();
    assert_eq!(eof, 0, "expected EOF from TimeoutIo eviction");
    assert!(closed_start.elapsed() < Duration::from_secs(2));

    stall_server.shutdown().await.unwrap();
}

#[tokio::test]
async fn r2_p2_c_single_flight_follower_succeeds_when_leader_disconnects() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "sf-alice");
    dir.set_fetch_delay("sf-alice", Duration::from_millis(200));

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let base = server.base_url();
    let client = test_http_client();

    let c1 = client.clone();
    let url1 = format!("{base}/v2/messages");
    let did1 = alice.did().to_string();
    let key1 = MlDsa65KeyPair::from_seed(&alice.mldsa65().seed_bytes()).unwrap();
    let now = clock.now_unix_secs();

    // Start leader request #1, wait 30ms so it enters single-flight fetch, then abort/disconnect it.
    let leader_task = tokio::spawn(async move {
        send_signed(
            &c1,
            "GET",
            &url1,
            None,
            b"",
            &did1,
            &key1,
            now,
            300,
            "nonce-sf-leader-01",
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Start follower request #2 on the same DID.
    let c2 = client.clone();
    let url2 = format!("{base}/v2/messages");
    let did2 = alice.did().to_string();
    let key2 = MlDsa65KeyPair::from_seed(&alice.mldsa65().seed_bytes()).unwrap();
    let follower_task = tokio::spawn(async move {
        send_signed(
            &c2,
            "GET",
            &url2,
            None,
            b"",
            &did2,
            &key2,
            now,
            300,
            "nonce-sf-follower-01",
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(30)).await;
    leader_task.abort();

    // Follower MUST still succeed with 200 OK (never 502) and only 1 DID fetch occurred!
    let follower_resp = follower_task.await.unwrap();
    assert_eq!(follower_resp.status(), StatusCode::OK);
    assert_eq!(
        dir.hit_count("sf-alice"),
        1,
        "single-flight must deduplicate leader + follower to 1 fetch"
    );

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn r2_p2_d_saturated_did_semaphores_fail_fast_with_503() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "sat-alice");

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let mut cfg = relay_config(clock.clone(), true);
    cfg.did_semaphore_timeout = Duration::from_millis(100);
    let server = RelayServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let client = test_http_client();

    // Saturate ALL permits on fetch_semaphore
    let fetch_sem = Arc::clone(server.state().did_resolver.fetch_semaphore());
    let fetch_n = fetch_sem.available_permits() as u32;
    let held = fetch_sem.acquire_many_owned(fetch_n).await.unwrap();

    let start = Instant::now();
    let resp = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-sat-fetch-01",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(start.elapsed() < Duration::from_millis(500));
    drop(held);

    // Now saturate ALL permits on verify_semaphore
    let verify_sem = Arc::clone(server.state().did_resolver.verify_semaphore());
    let verify_n = verify_sem.available_permits() as u32;
    let held_v = verify_sem.acquire_many_owned(verify_n).await.unwrap();

    let start = Instant::now();
    let resp = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-sat-verify-01",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(start.elapsed() < Duration::from_millis(500));
    drop(held_v);

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn r2_p2_e_f_enforces_did_length_cap_read_ack_rate_limit_and_per_sender_byte_quota() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "ef-alice");
    let bob = create_test_agent(&dir, dir_addr, "ef-bob");
    let carol = create_test_agent(&dir, dir_addr, "ef-carol");

    let row_overhead = 32 + alice.did().len() + bob.did().len() + "message".len();
    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let mut cfg = relay_config(clock.clone(), true);
    cfg.max_reads_per_minute = 3;
    cfg.max_acks_per_minute = 2;
    cfg.max_sender_bytes = (row_overhead + 50) * 2 + 10; // Alice can hold 2 rows, not 3
    cfg.max_total_bytes = cfg.max_sender_bytes * 5; // plenty of global space for Carol
    let server = RelayServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let client = test_http_client();

    // 1. Oversized caller DID (> 1,024 bytes) -> 401 fail-closed (R2-P2-E)
    let oversized_did = format!("{}:{}", alice.did(), "x".repeat(1_025));
    let r = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        &oversized_did,
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-huge-did-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Oversized recipient DID (> 1,024 bytes) -> 400 fail-closed (R2-P2-E)
    let huge_to_body = serde_json::to_vec(&json!({
        "from": alice.did(),
        "to": oversized_did,
        "payload": "hi",
    }))
    .unwrap();
    let r = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &huge_to_body,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-huge-to-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // 2. Per-sender live stored-byte quota (R2-P2-F):
    // Alice fills her quota with 2 messages -> 3rd returns 507 sender_quota_exceeded!
    let alice_client = build_relay_client(&base, &alice, clock.clone());
    let bob_client = build_relay_client(&base, &bob, clock.clone());
    let carol_client = build_relay_client(&base, &carol, clock.clone());

    let m1 = alice_client
        .send(bob.did(), &"a".repeat(50), "message")
        .await
        .unwrap();
    let m2 = alice_client
        .send(bob.did(), &"b".repeat(50), "message")
        .await
        .unwrap();
    let err = alice_client
        .send(bob.did(), &"c".repeat(50), "message")
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            RelayClientError::HttpStatus {
                status: 507,
                ref error,
                ..
            } if error == "sender_quota_exceeded"
        ),
        "Alice must hit per-sender byte quota (507 sender_quota_exceeded), got: {err:?}"
    );

    // Carol (independent sender) CAN still send to Bob (global fairness preserved!).
    let c_ok = carol_client
        .send(bob.did(), &"d".repeat(50), "message")
        .await
        .unwrap();
    assert!(c_ok.ok);

    // 3. Decoupled poll (`max_reads_per_minute = 3`) & ACK (`max_acks_per_minute = 2`) limits:
    //    ACKs MUST NOT consume Bob's read quota, and polls MUST NOT consume Bob's ACK quota.
    let _p1 = bob_client.poll_messages(None).await.unwrap(); // read 1/3
    let _p2 = bob_client.poll_messages(None).await.unwrap(); // read 2/3
    bob_client.ack(m1.id).await.unwrap(); // ack 1/2 (0 read tokens consumed!)
    let _p3 = bob_client.poll_messages(None).await.unwrap(); // read 3/3 (succeeds!)
    let err = bob_client.poll_messages(None).await.unwrap_err(); // read 4/3 -> 429!
    assert!(
        matches!(err, RelayClientError::HttpStatus { status: 429, .. }),
        "4th read in 60s must return 429, got: {err:?}"
    );
    // Even after read quota is exhausted, ACK still uses its own independent ack_rate_limiter!
    bob_client.ack(c_ok.id).await.unwrap(); // ack 2/2 (succeeds!)
    let err_ack = bob_client.ack(c_ok.id).await.unwrap_err(); // ack 3/2 -> 429!
    assert!(
        matches!(err_ack, RelayClientError::HttpStatus { status: 429, .. }),
        "3rd ACK over max_acks_per_minute=2 must return 429, got: {err_ack:?}"
    );

    // Advancing clock 61s resets both Bob's read and ACK windows.
    clock.advance(61);
    let _p4 = bob_client.poll_messages(None).await.unwrap();
    bob_client.ack(m2.id).await.unwrap();

    server.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// 7. Existing Adversarial Security Tests (RFC 9421, Deactivation, Isolation, Concurrency, TTL, SSRF, Allowlist, Rotation)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rejects_unsigned_malformed_tampered_replayed_and_expired_requests() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "alice");
    let bob = create_test_agent(&dir, dir_addr, "bob");

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let base = server.base_url();
    let client = test_http_client();

    let body = serde_json::to_vec(&json!({
        "from": alice.did(),
        "to": bob.did(),
        "payload": "ciphertext-1",
    }))
    .unwrap();

    // (a) Completely unsigned request -> 401
    let r = client
        .post(format!("{base}/v2/send"))
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // (b) Malformed Signature-Input -> 401
    let r = client
        .post(format!("{base}/v2/send"))
        .header(HEADER_LAYR0_DID, alice.did())
        .header("content-digest", "sha-256=:AAAA:")
        .header("date", "Wed, 09 Dec 2026 12:01:00 GMT")
        .header("signature-input", "not-valid-sf")
        .header("signature", "sig2=:AAAA:")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // (c) Wrong ML-DSA-65 key (unknown kid) -> 401
    let rogue_key = MlDsa65KeyPair::generate().unwrap();
    let r = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &body,
        alice.did(),
        &rogue_key,
        clock.now_unix_secs(),
        300,
        "nonce-rogue-key-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // (d) Tampered body (Content-Digest mismatch) -> 401
    let good_hdrs = sign_http_request_with_extra_headers(
        "POST",
        &format!("{base}/v2/send"),
        &body,
        clock.now_unix_secs(),
        300,
        "nonce-tamper-01",
        None,
        Some(alice.mldsa65()),
        None,
        &[(HEADER_LAYR0_DID, alice.did())],
    )
    .unwrap();
    let tampered_body = serde_json::to_vec(&json!({
        "from": alice.did(),
        "to": bob.did(),
        "payload": "TAMPERED-ciphertext",
    }))
    .unwrap();
    let r = client
        .post(format!("{base}/v2/send"))
        .header(HEADER_LAYR0_DID, alice.did())
        .header("content-digest", &good_hdrs.content_digest)
        .header("date", &good_hdrs.date)
        .header("signature-input", &good_hdrs.signature_input)
        .header("signature", &good_hdrs.signature)
        .header("content-type", "application/json")
        .body(tampered_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // (e) Exact nonce replay -> first succeeds (200), second fails (401)
    let r1 = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &body,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-exact-replay-01",
    )
    .await;
    assert_eq!(r1.status(), StatusCode::OK);

    let r2 = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &body,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-exact-replay-01",
    )
    .await;
    assert_eq!(r2.status(), StatusCode::UNAUTHORIZED);

    // (f) Expired signature timestamp -> 401
    let r = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &body,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs() - 400,
        300,
        "nonce-expired-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // (g) Far-future created timestamp (> 300s skew) -> 401
    let r = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &body,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs() + 301,
        300,
        "nonce-future-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // (h) TTL window exceeding 300s -> 401
    let r = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &body,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        301,
        "nonce-long-ttl-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // (i) Sender DID mismatch (signed by Alice, body claims from=Bob) -> 403
    let spoofed_from = serde_json::to_vec(&json!({
        "from": bob.did(),
        "to": bob.did(),
        "payload": "spoofed",
    }))
    .unwrap();
    let r = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &spoofed_from,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-spoof-from-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn rejects_deactivated_sender_and_deactivated_recipient() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "alice");
    let (deact_did, deact_key) = create_deactivated_agent(&dir, dir_addr, "deactivated");

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let base = server.base_url();
    let client = test_http_client();

    // Deactivated sender -> 403
    let body_from_deact = serde_json::to_vec(&json!({
        "from": deact_did,
        "to": alice.did(),
        "payload": "from-deactivated",
    }))
    .unwrap();
    let r = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &body_from_deact,
        &deact_did,
        &deact_key,
        clock.now_unix_secs(),
        300,
        "nonce-deact-sender-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // Active sender -> deactivated recipient -> 403
    let body_to_deact = serde_json::to_vec(&json!({
        "from": alice.did(),
        "to": deact_did,
        "payload": "to-deactivated",
    }))
    .unwrap();
    let r = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &body_to_deact,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-deact-recip-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn prevents_cross_recipient_read_and_ack() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "alice");
    let bob = create_test_agent(&dir, dir_addr, "bob");
    let mallory = create_test_agent(&dir, dir_addr, "mallory");

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let base = server.base_url();
    let client = test_http_client();

    let body = serde_json::to_vec(&json!({
        "from": alice.did(),
        "to": bob.did(),
        "payload": "for-bob-only",
    }))
    .unwrap();
    let send_resp = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &body,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-alice-bob-01",
    )
    .await;
    assert_eq!(send_resp.status(), StatusCode::OK);
    let bob_msg_id = send_resp.json::<Value>().await.unwrap()["id"]
        .as_i64()
        .unwrap();

    // Mallory polling her own inbox gets 0 messages
    let m_poll = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        mallory.did(),
        mallory.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-mallory-poll-01",
    )
    .await;
    assert_eq!(m_poll.status(), StatusCode::OK);
    assert_eq!(m_poll.json::<Value>().await.unwrap()["count"], 0);

    // Mallory passing ?did=<bob> is rejected with 403
    let m_cross_query = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages?did={}", bob.did()),
        None,
        b"",
        mallory.did(),
        mallory.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-mallory-query-01",
    )
    .await;
    assert_eq!(m_cross_query.status(), StatusCode::FORBIDDEN);

    // Mallory trying to ACK Bob's message ID gets 404 and does NOT delete Bob's message
    let m_ack = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/messages/{bob_msg_id}/ack"),
        None,
        b"",
        mallory.did(),
        mallory.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-mallory-ack-01",
    )
    .await;
    assert_eq!(m_ack.status(), StatusCode::NOT_FOUND);

    // Bob still receives his intact message
    let b_poll = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-bob-read-01",
    )
    .await;
    assert_eq!(b_poll.status(), StatusCode::OK);
    let b_json: Value = b_poll.json().await.unwrap();
    assert_eq!(b_json["count"], 1);
    assert_eq!(b_json["messages"][0]["payload"], "for-bob-only");

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn enforces_payload_size_limit_and_atomic_concurrent_inbox_depth() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "alice");
    let bob = create_test_agent(&dir, dir_addr, "bob");

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let mut cfg = relay_config(clock.clone(), true);
    cfg.max_payload_bytes = 256;
    cfg.max_inbox_depth = 5;
    let server = RelayServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let client = test_http_client();

    // Oversized payload (257 UTF-8 bytes > 256) -> 413
    let oversized_body = serde_json::to_vec(&json!({
        "from": alice.did(),
        "to": bob.did(),
        "payload": "x".repeat(257),
    }))
    .unwrap();
    let r = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &oversized_body,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-oversized-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Way oversized HTTP body (exceeds even framing headroom) -> 413
    let huge_body = vec![b'a'; 32 * 1024];
    let r = client
        .post(format!("{base}/v2/send"))
        .body(huge_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Concurrent inbox depth enforcement: fire 20 concurrent valid sends for max_inbox_depth = 5
    let mut handles = Vec::new();
    let alice_did = alice.did().to_string();
    let bob_did = bob.did().to_string();
    let now = clock.now_unix_secs();

    let mut pre_signed = Vec::new();
    for i in 0..20 {
        let body = serde_json::to_vec(&json!({
            "from": &alice_did,
            "to": &bob_did,
            "payload": format!("concurrent-msg-{i}"),
        }))
        .unwrap();
        let hdrs = sign_http_request_with_extra_headers(
            "POST",
            &format!("{base}/v2/send"),
            &body,
            now,
            300,
            &format!("nonce-concurrent-{i:02}"),
            None,
            Some(alice.mldsa65()),
            None,
            &[(HEADER_LAYR0_DID, alice_did.as_str())],
        )
        .unwrap();
        pre_signed.push((body, hdrs));
    }

    for (body, hdrs) in pre_signed {
        let c = client.clone();
        let url = format!("{base}/v2/send");
        let did = alice_did.clone();
        handles.push(tokio::spawn(async move {
            c.post(&url)
                .header(HEADER_LAYR0_DID, &did)
                .header("content-digest", &hdrs.content_digest)
                .header("date", &hdrs.date)
                .header("signature-input", &hdrs.signature_input)
                .header("signature", &hdrs.signature)
                .header("content-type", "application/json")
                .body(body)
                .send()
                .await
                .unwrap()
                .status()
        }));
    }

    let mut ok_count = 0usize;
    let mut full_count = 0usize;
    for h in handles {
        match h.await.unwrap() {
            StatusCode::OK => ok_count += 1,
            StatusCode::INSUFFICIENT_STORAGE => full_count += 1,
            other => panic!("unexpected concurrent status: {other}"),
        }
    }
    assert_eq!(ok_count, 5, "exactly max_inbox_depth messages must succeed");
    assert_eq!(full_count, 15, "remaining concurrent sends must return 507");

    // Verify Bob's inbox has exactly 5 messages
    let poll = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-bob-depth-check",
    )
    .await;
    assert_eq!(poll.status(), StatusCode::OK);
    assert_eq!(poll.json::<Value>().await.unwrap()["count"], 5);

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn expired_ttl_messages_are_purged_and_never_returned() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "alice");
    let bob = create_test_agent(&dir, dir_addr, "bob");

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let mut cfg = relay_config(clock.clone(), true);
    cfg.message_ttl_secs = 120;
    let server = RelayServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let client = test_http_client();

    let body = serde_json::to_vec(&json!({
        "from": alice.did(),
        "to": bob.did(),
        "payload": "ephemeral-secret",
    }))
    .unwrap();
    let send_resp = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &body,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-ttl-send-01",
    )
    .await;
    assert_eq!(send_resp.status(), StatusCode::OK);
    let msg_id = send_resp.json::<Value>().await.unwrap()["id"]
        .as_i64()
        .unwrap();

    // Advance clock past TTL (120s)
    clock.advance(121);

    let poll = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        None,
        b"",
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-ttl-poll-01",
    )
    .await;
    assert_eq!(poll.status(), StatusCode::OK);
    assert_eq!(poll.json::<Value>().await.unwrap()["count"], 0);

    let ack = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/messages/{msg_id}/ack"),
        None,
        b"",
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-ttl-ack-01",
    )
    .await;
    assert_eq!(ack.status(), StatusCode::NOT_FOUND);

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn ssrf_blocks_loopback_private_ip_redirect_oversized_without_leaking_ips() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice_loopback = create_test_agent(&dir, dir_addr, "alice");
    let redirect_agent = create_test_agent(&dir, dir_addr, "redir");
    dir.publish_redirect("redir", format!("http://{dir_addr}/agents/alice/did.jsonl"));
    let oversized_agent = create_test_agent(&dir, dir_addr, "oversized");
    dir.publish_oversized("oversized");

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let client = test_http_client();

    // 1. Default SECURE mode (allow_insecure_local_did = false): loopback & IP-literal DIDs rejected
    // AND response bodies MUST NOT leak internal IP literals or hostnames (P2-6)!
    let secure_server = RelayServer::start(relay_config(clock.clone(), false))
        .await
        .unwrap();
    let secure_base = secure_server.base_url();

    let r = send_signed(
        &client,
        "GET",
        &format!("{secure_base}/v2/messages"),
        None,
        b"",
        alice_loopback.did(),
        alice_loopback.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-ssrf-loopback-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let body_text = r.text().await.unwrap();
    assert!(
        !body_text.contains("127.0.0.1"),
        "error response must not leak IP literal: {body_text}"
    );

    let private_agent =
        IdentityV2::create("10.0.0.1", &["agents", "priv"], None, BASE_TS_ISO).unwrap();
    let r = send_signed(
        &client,
        "GET",
        &format!("{secure_base}/v2/messages"),
        None,
        b"",
        private_agent.did(),
        private_agent.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-ssrf-private-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let body_text = r.text().await.unwrap();
    assert!(
        !body_text.contains("10.0.0.1"),
        "error response must not leak private IP literal: {body_text}"
    );

    let localhost_agent =
        IdentityV2::create("localhost", &["agents", "loc"], None, BASE_TS_ISO).unwrap();
    let r = send_signed(
        &client,
        "GET",
        &format!("{secure_base}/v2/messages"),
        None,
        b"",
        localhost_agent.did(),
        localhost_agent.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-ssrf-localhost-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let body_text = r.text().await.unwrap();
    assert!(
        !body_text.contains("localhost"),
        "error response must not leak hostname: {body_text}"
    );

    secure_server.shutdown().await.unwrap();

    // 2. Even with allow_insecure_local_did = true, redirects, >1 MiB did.jsonl, and private IPs MUST fail!
    let local_server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let local_base = local_server.base_url();

    let r = send_signed(
        &client,
        "GET",
        &format!("{local_base}/v2/messages"),
        None,
        b"",
        redirect_agent.did(),
        redirect_agent.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-ssrf-redir-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let r = send_signed(
        &client,
        "GET",
        &format!("{local_base}/v2/messages"),
        None,
        b"",
        oversized_agent.did(),
        oversized_agent.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-ssrf-oversized-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let r = send_signed(
        &client,
        "GET",
        &format!("{local_base}/v2/messages"),
        None,
        b"",
        private_agent.did(),
        private_agent.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-ssrf-private-02",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    local_server.shutdown().await.unwrap();
}

#[tokio::test]
async fn enforces_operator_did_allowlist_and_public_url_origin() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "alice");
    let bob = create_test_agent(&dir, dir_addr, "bob");
    let mallory = create_test_agent(&dir, dir_addr, "mallory");

    let tmp = tempfile::tempdir().unwrap();
    let allowlist_path = tmp.path().join("allowlist.txt");
    std::fs::write(
        &allowlist_path,
        format!(
            "# private team allowlist\n\n{}\n{}\n",
            alice.did(),
            bob.did()
        ),
    )
    .unwrap();
    let mut allowlist = HashSet::new();
    load_allowlist_file(&allowlist_path, &mut allowlist).unwrap();

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let mut cfg = relay_config(clock.clone(), true);
    cfg.allowlist = allowlist;
    cfg.public_url = Some("https://relay.example.com".to_string());
    let server = RelayServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let client = test_http_client();

    let body = serde_json::to_vec(&json!({
        "from": alice.did(),
        "to": bob.did(),
        "payload": "team-only-secret",
    }))
    .unwrap();

    // Signing for loopback URL instead of configured public_url fails with 401
    let r = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &body,
        alice.did(),
        alice.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-wrong-origin-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Allowlisted Alice signing for configured public_url succeeds via RelayHttpClient::sign_origin!
    let alice_signer = Arc::new(MlDsa65KeyPair::from_seed(&alice.mldsa65().seed_bytes()).unwrap());
    let alice_proxy_client = RelayHttpClient::builder(&base, alice.did(), alice_signer)
        .allow_insecure_http(true)
        .sign_origin("https://relay.example.com")
        .clock(clock.clone())
        .build()
        .unwrap();
    let receipt = alice_proxy_client
        .send(bob.did(), "team-only-secret", "message")
        .await
        .unwrap();
    assert!(receipt.ok);

    // Non-allowlisted Mallory is rejected (403) before DID fetch
    let mallory_body = serde_json::to_vec(&json!({
        "from": mallory.did(),
        "to": bob.did(),
        "payload": "unauthorized-sender",
    }))
    .unwrap();
    let r = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        Some("https://relay.example.com/v2/send"),
        &mallory_body,
        mallory.did(),
        mallory.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-deny-mallory-01",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let r = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages"),
        Some("https://relay.example.com/v2/messages"),
        b"",
        mallory.did(),
        mallory.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-deny-mallory-02",
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn rejects_sig1_strip_duplicate_headers_rotated_keys_and_paginates_deterministically() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let host = format!("127.0.0.1%3A{}", dir_addr.port());
    let legacy_ed = SigningIdentity::generate();
    let mut alice = IdentityV2::create(
        &host,
        &["agents", "alice"],
        Some(SigningIdentity::from_base64(&legacy_ed.signing_key_base64()).unwrap()),
        BASE_TS_ISO,
    )
    .unwrap();
    dir.publish("alice", alice.did_jsonl().unwrap());
    let bob = create_test_agent(&dir, dir_addr, "bob");

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let mut cfg = relay_config(clock.clone(), true);
    cfg.did_cache_ttl_secs = 0; // disable cache to verify immediate key rotation enforcement
    let server = RelayServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let client = test_http_client();

    let body = serde_json::to_vec(&json!({
        "from": alice.did(),
        "to": bob.did(),
        "payload": "msg-a",
    }))
    .unwrap();

    // 1. sig1-only strip attack (Ed25519 without ML-DSA-65 sig2) -> 401
    let sig1_only = sign_http_request_with_extra_headers(
        "POST",
        &format!("{base}/v2/send"),
        &body,
        clock.now_unix_secs(),
        300,
        "nonce-strip-sig1-01",
        Some(&legacy_ed),
        None,
        None,
        &[(HEADER_LAYR0_DID, alice.did())],
    )
    .unwrap();
    let r = client
        .post(format!("{base}/v2/send"))
        .header(HEADER_LAYR0_DID, alice.did())
        .header("content-digest", &sig1_only.content_digest)
        .header("date", &sig1_only.date)
        .header("signature-input", &sig1_only.signature_input)
        .header("signature", &sig1_only.signature)
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 2. Duplicate layr0-did header smuggling -> 401
    let good = sign_http_request_with_extra_headers(
        "POST",
        &format!("{base}/v2/send"),
        &body,
        clock.now_unix_secs(),
        300,
        "nonce-dup-hdr-01",
        None,
        Some(alice.mldsa65()),
        None,
        &[(HEADER_LAYR0_DID, alice.did())],
    )
    .unwrap();
    let r = client
        .post(format!("{base}/v2/send"))
        .header(HEADER_LAYR0_DID, alice.did())
        .header(HEADER_LAYR0_DID, bob.did())
        .header("content-digest", &good.content_digest)
        .header("date", &good.date)
        .header("signature-input", &good.signature_input)
        .header("signature", &good.signature)
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 3. Key rotation: old ML-DSA-65 key becomes historical and MUST fail closed (401),
    // while new active key succeeds (200).
    let old_key = MlDsa65KeyPair::from_seed(&alice.mldsa65().seed_bytes()).unwrap();
    let new_key = MlDsa65KeyPair::generate().unwrap();
    alice
        .rotate_mldsa65_key(new_key, "2026-12-09T12:00:05Z")
        .unwrap();
    dir.publish("alice", alice.did_jsonl().unwrap());

    let r_old = send_signed(
        &client,
        "POST",
        &format!("{base}/v2/send"),
        None,
        &body,
        alice.did(),
        &old_key,
        clock.now_unix_secs(),
        300,
        "nonce-rotated-old-01",
    )
    .await;
    assert_eq!(r_old.status(), StatusCode::UNAUTHORIZED);

    // Send 3 messages with new key and verify deterministic pagination (?limit=2)
    for (idx, payload) in ["msg-1", "msg-2", "msg-3"].iter().enumerate() {
        let b = serde_json::to_vec(&json!({
            "from": alice.did(),
            "to": bob.did(),
            "payload": payload,
        }))
        .unwrap();
        let r = send_signed(
            &client,
            "POST",
            &format!("{base}/v2/send"),
            None,
            &b,
            alice.did(),
            alice.mldsa65(),
            clock.now_unix_secs(),
            300,
            &format!("nonce-rotated-new-{idx:02}"),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    // limit=0 rejected with 400
    let r_zero = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages?limit=0"),
        None,
        b"",
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-page-zero-01",
    )
    .await;
    assert_eq!(r_zero.status(), StatusCode::BAD_REQUEST);

    // Page 1 (?limit=2): returns msg-1, msg-2 with has_more=true
    let p1 = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages?limit=2"),
        None,
        b"",
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-page-01",
    )
    .await;
    assert_eq!(p1.status(), StatusCode::OK);
    let p1_json: Value = p1.json().await.unwrap();
    assert_eq!(p1_json["count"], 2);
    assert_eq!(p1_json["has_more"], true);
    assert_eq!(p1_json["messages"][0]["payload"], "msg-1");
    assert_eq!(p1_json["messages"][1]["payload"], "msg-2");

    // ACK first two messages, then page 2 returns msg-3 with has_more=false
    for i in 0..2 {
        let id = p1_json["messages"][i]["id"].as_i64().unwrap();
        let ack = send_signed(
            &client,
            "POST",
            &format!("{base}/v2/messages/{id}/ack"),
            None,
            b"",
            bob.did(),
            bob.mldsa65(),
            clock.now_unix_secs(),
            300,
            &format!("nonce-page-ack-{i:02}"),
        )
        .await;
        assert_eq!(ack.status(), StatusCode::OK);
    }

    let p2 = send_signed(
        &client,
        "GET",
        &format!("{base}/v2/messages?limit=2"),
        None,
        b"",
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-page-02",
    )
    .await;
    assert_eq!(p2.status(), StatusCode::OK);
    let p2_json: Value = p2.json().await.unwrap();
    assert_eq!(p2_json["count"], 1);
    assert_eq!(p2_json["has_more"], false);
    assert_eq!(p2_json["messages"][0]["payload"], "msg-3");

    server.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// 8. Round-3 Audit Regression Tests (R3-P1-A quadratic bs58 bomb & R3-P2-B 6x JSON stretch)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn oversized_base58_did_fields_rejected_fast_end_to_end() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let base = server.base_url();
    let client = test_http_client();
    let rogue_key = MlDsa65KeyPair::generate().unwrap();
    let host_enc = format!("127.0.0.1%3A{}", dir_addr.port());
    let bomb = "z".repeat(240_000);

    let cases: [(&str, Value); 5] = [
        (
            "versionId",
            json!({
                "versionId": format!("1-{bomb}"),
                "versionTime": "2026-12-09T12:00:00Z",
                "parameters": {},
                "state": { "id": "did:webvh:test:example.com" },
                "proof": [{
                    "type": "DataIntegrityProof",
                    "cryptosuite": "eddsa-jcs-2022",
                    "proofPurpose": "assertionMethod",
                    "verificationMethod": fresh_did_key(),
                    "proofValue": "zValidLookingSingleProof"
                }]
            }),
        ),
        (
            "state_id_scid",
            json!({
                "versionId": "1-abc",
                "versionTime": "2026-12-09T12:00:00Z",
                "parameters": {},
                "state": { "id": format!("did:webvh:{bomb}:example.com") },
                "proof": [{
                    "type": "DataIntegrityProof",
                    "cryptosuite": "eddsa-jcs-2022",
                    "proofPurpose": "assertionMethod",
                    "verificationMethod": fresh_did_key(),
                    "proofValue": "zValidLookingSingleProof"
                }]
            }),
        ),
        (
            "proofValue",
            json!({
                "versionId": "1-abc",
                "versionTime": "2026-12-09T12:00:00Z",
                "parameters": {},
                "state": { "id": "did:webvh:test:example.com" },
                "proof": [{
                    "type": "DataIntegrityProof",
                    "cryptosuite": "eddsa-jcs-2022",
                    "proofPurpose": "assertionMethod",
                    "verificationMethod": fresh_did_key(),
                    "proofValue": format!("z{bomb}")
                }]
            }),
        ),
        (
            "publicKeyMultibase",
            json!({
                "versionId": "1-abc",
                "versionTime": "2026-12-09T12:00:00Z",
                "parameters": {},
                "state": {
                    "id": "did:webvh:test:example.com",
                    "verificationMethod": [{
                        "id": "did:webvh:test:example.com#pq-1",
                        "type": "Multikey",
                        "publicKeyMultibase": format!("z{bomb}")
                    }]
                },
                "proof": [{
                    "type": "DataIntegrityProof",
                    "cryptosuite": "eddsa-jcs-2022",
                    "proofPurpose": "assertionMethod",
                    "verificationMethod": fresh_did_key(),
                    "proofValue": "zValidLookingSingleProof"
                }]
            }),
        ),
        (
            "proof_verificationMethod",
            json!({
                "versionId": "1-abc",
                "versionTime": "2026-12-09T12:00:00Z",
                "parameters": {},
                "state": { "id": "did:webvh:test:example.com" },
                "proof": [{
                    "type": "DataIntegrityProof",
                    "cryptosuite": "eddsa-jcs-2022",
                    "proofPurpose": "assertionMethod",
                    "verificationMethod": format!("did:key:z{bomb}"),
                    "proofValue": "zValidLookingSingleProof"
                }]
            }),
        ),
    ];

    warm_up_did_rejection(&dir, dir_addr, &client, &base, clock.now_unix_secs()).await;

    for (idx, (label, entry_json)) in cases.iter().enumerate() {
        let scid = layr0_sdk::webvh::sha256_multihash_b58(format!("bs58-bomb-{idx}").as_bytes());
        let did = format!("did:webvh:{scid}:{host_enc}:agents:bomb-{idx}");
        let log = format!("{}\n", entry_json);
        assert!(
            log.len() <= MAX_DID_LOG_BYTES,
            "{label} payload must fit inside MAX_DID_LOG_BYTES to test post-fetch precheck"
        );
        dir.publish(&format!("bomb-{idx}"), log);

        let started = Instant::now();
        let resp = send_signed(
            &client,
            "GET",
            &format!("{base}/v2/messages"),
            None,
            b"",
            &did,
            &rogue_key,
            clock.now_unix_secs(),
            300,
            &format!("nonce-bs58-bomb-{idx:02}"),
        )
        .await;
        let elapsed = started.elapsed();

        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{label} bomb must fail closed with 403"
        );
        assert!(
            elapsed < Duration::from_millis(100),
            "{label} base58 bomb must be rejected in < 100ms, took {elapsed:?}"
        );
    }

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn json_escaped_control_chars_respect_serialized_messages_page_byte_cap() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "alice-escape");
    let bob = create_test_agent(&dir, dir_addr, "bob-escape");

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let base = server.base_url();
    let alice_client = build_relay_client(&base, &alice, clock.clone());
    let http = test_http_client();

    // Each payload is 65,000 `\u{0001}` control chars (65 KB raw UTF-8, ~390 KB JSON-escaped — 6x stretch).
    // 15 messages = ~975 KB raw payload, but ~5.85 MB serialized JSON (> 4 MiB DEFAULT_MAX_MESSAGES_PAGE_BYTES).
    let escaped_payload = "\u{0001}".repeat(65_000);
    let total_sent = 15usize;
    for _ in 0..total_sent {
        let receipt = alice_client
            .send(bob.did(), &escaped_payload, "message")
            .await
            .unwrap();
        assert!(receipt.ok);
    }

    let resp = send_signed(
        &http,
        "GET",
        &format!("{base}/v2/messages?limit=100"),
        None,
        b"",
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-escape-page-01",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let raw_body = resp.bytes().await.unwrap();
    assert!(
        raw_body.len() <= DEFAULT_MAX_MESSAGES_PAGE_BYTES + 4_096,
        "serialized GET /v2/messages HTTP response ({} bytes) exceeded 4 MiB cap + 4 KiB margin",
        raw_body.len()
    );

    let parsed: Value = serde_json::from_slice(&raw_body).unwrap();
    let count = parsed["count"].as_u64().unwrap() as usize;
    assert!(
        count >= 1 && count < total_sent,
        "expected partial page due to 6x JSON escaping cap, got count={count} of {total_sent}"
    );
    assert_eq!(parsed["has_more"], true);
    assert_eq!(parsed["messages"][0]["payload"], escaped_payload);

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn list_messages_supports_after_id_cursor_and_type_filter() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "alice-cursor");
    let bob = create_test_agent(&dir, dir_addr, "bob-cursor");

    let clock = ManualClock::new(BASE_TS_UNIX + 70);
    let server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let base = server.base_url();
    let alice_client = build_relay_client(&base, &alice, clock.clone());
    let http = test_http_client();

    let m1 = alice_client
        .send(bob.did(), "msg-1", "message")
        .await
        .unwrap();
    let m2 = alice_client
        .send(bob.did(), "msg-2", "message")
        .await
        .unwrap();
    let s1 = alice_client
        .send_session_setup(bob.did(), None, None, b"setup-1")
        .await
        .unwrap();
    let m3 = alice_client
        .send(bob.did(), "msg-3", "message")
        .await
        .unwrap();

    // 1. `?type=session_setup` returns ONLY the session_setup envelope immediately.
    let resp = send_signed(
        &http,
        "GET",
        &format!("{base}/v2/messages?limit=10&type=session_setup"),
        None,
        b"",
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-filter-setup-01",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 1);
    assert_eq!(body["has_more"], false);
    assert_eq!(body["messages"][0]["id"], s1.id);
    assert_eq!(body["messages"][0]["type"], "session_setup");

    // 2. `?after_id=<m1.id>&limit=2` returns [m2, s1] with has_more=true, then `?after_id=<s1.id>` returns [m3] with has_more=false.
    let resp_p1 = send_signed(
        &http,
        "GET",
        &format!("{base}/v2/messages?limit=2&after_id={}", m1.id),
        None,
        b"",
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-cursor-p1-01",
    )
    .await;
    assert_eq!(resp_p1.status(), StatusCode::OK);
    let p1: Value = resp_p1.json().await.unwrap();
    assert_eq!(p1["count"], 2);
    assert_eq!(p1["has_more"], true);
    assert_eq!(p1["messages"][0]["id"], m2.id);
    assert_eq!(p1["messages"][1]["id"], s1.id);

    let resp_p2 = send_signed(
        &http,
        "GET",
        &format!("{base}/v2/messages?limit=2&after_id={}", s1.id),
        None,
        b"",
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-cursor-p2-01",
    )
    .await;
    assert_eq!(resp_p2.status(), StatusCode::OK);
    let p2: Value = resp_p2.json().await.unwrap();
    assert_eq!(p2["count"], 1);
    assert_eq!(p2["has_more"], false);
    assert_eq!(p2["messages"][0]["id"], m3.id);

    // 3. Negative `after_id` and invalid `type` fail closed with 400 Bad Request.
    for (idx, query) in ["after_id=-1", "type=bad%20type"].iter().enumerate() {
        let bad = send_signed(
            &http,
            "GET",
            &format!("{base}/v2/messages?{query}"),
            None,
            b"",
            bob.did(),
            bob.mldsa65(),
            clock.now_unix_secs(),
            300,
            &format!("nonce-bad-query-{idx:02}"),
        )
        .await;
        assert_eq!(
            bad.status(),
            StatusCode::BAD_REQUEST,
            "query '{query}' must return 400 Bad Request"
        );
    }

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn r2_ack_batch_deletes_own_messages_enforces_isolation_validates_inputs_and_preserves_read_quota(
) {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "ab-alice");
    let bob = create_test_agent(&dir, dir_addr, "ab-bob");
    let carol = create_test_agent(&dir, dir_addr, "ab-carol");

    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let mut cfg = relay_config(clock.clone(), true);
    cfg.max_reads_per_minute = 2; // Tight read limit to prove ack-batch consumes 0 read tokens!
    cfg.max_acks_per_minute = 20;
    let server = RelayServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let http = test_http_client();

    let alice_client = build_relay_client(&base, &alice, clock.clone());
    let bob_client = build_relay_client(&base, &bob, clock.clone());
    let carol_client = build_relay_client(&base, &carol, clock.clone());

    let b1 = alice_client.send(bob.did(), "b1", "message").await.unwrap();
    let b2 = alice_client.send(bob.did(), "b2", "message").await.unwrap();
    let b3 = alice_client.send(bob.did(), "b3", "message").await.unwrap();
    let c1 = alice_client
        .send(carol.did(), "c1", "message")
        .await
        .unwrap();

    // 1. Validation failures must return 400 Bad Request:
    //    empty list, > 100 IDs, non-numeric, negative, zero, unknown field.
    let over_100: Vec<String> = (1..=101).map(|i| i.to_string()).collect();
    let bad_bodies = [
        json!({ "ids": [] }),
        json!({ "ids": over_100 }),
        json!({ "ids": ["not-a-number"] }),
        json!({ "ids": ["-5"] }),
        json!({ "ids": ["0"] }),
        json!({ "ids": [b1.id.to_string()], "extra": true }),
    ];
    for (idx, body_val) in bad_bodies.iter().enumerate() {
        let body = serde_json::to_vec(body_val).unwrap();
        let resp = send_signed(
            &http,
            "POST",
            &format!("{base}/v2/messages/ack-batch"),
            None,
            &body,
            bob.did(),
            bob.mldsa65(),
            clock.now_unix_secs(),
            300,
            &format!("nonce-ab-bad-{idx:02}"),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "invalid ack-batch payload #{idx} ({body_val}) must return 400 Bad Request"
        );
    }

    // 2. Bob batch-ACKs [b1, b2, b1 (duplicate), c1 (Carol's message!)]:
    //    - Deletes b1 and b2 (acked == 2).
    //    - Deduplicates b1 cleanly.
    //    - CANNOT delete Carol's message c1!
    let batch_body = serde_json::to_vec(&json!({
        "ids": [
            b1.id.to_string(),
            b2.id.to_string(),
            b1.id.to_string(),
            c1.id.to_string(),
        ]
    }))
    .unwrap();
    let resp = send_signed(
        &http,
        "POST",
        &format!("{base}/v2/messages/ack-batch"),
        None,
        &batch_body,
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-ab-ok-01",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_json: Value = resp.json().await.unwrap();
    assert_eq!(resp_json["ok"], true);
    assert_eq!(resp_json["acked"], 2);

    // 3. Batch ACK did NOT consume Bob's read quota (2/2 polls still succeed!)
    //    and only b3 remains in Bob's inbox; Carol still has c1 intact!
    let bob_p1 = bob_client.poll_messages(None).await.unwrap(); // read 1/2
    assert_eq!(bob_p1.messages.len(), 1);
    assert_eq!(bob_p1.messages[0].id, b3.id);

    let bob_p2 = bob_client.poll_messages(None).await.unwrap(); // read 2/2
    assert_eq!(bob_p2.messages.len(), 1);

    let carol_p1 = carol_client.poll_messages(None).await.unwrap();
    assert_eq!(carol_p1.messages.len(), 1);
    assert_eq!(carol_p1.messages[0].id, c1.id);

    // 4. Bob batch-ACKs b3 even while Bob's read_rate_limiter is at 2/2 (0 read budget left!).
    let batch_body2 = serde_json::to_vec(&json!({ "ids": [b3.id.to_string()] })).unwrap();
    let resp2 = send_signed(
        &http,
        "POST",
        &format!("{base}/v2/messages/ack-batch"),
        None,
        &batch_body2,
        bob.did(),
        bob.mldsa65(),
        clock.now_unix_secs(),
        300,
        "nonce-ab-ok-02",
    )
    .await;
    assert_eq!(resp2.status(), StatusCode::OK);
    let resp2_json: Value = resp2.json().await.unwrap();
    assert_eq!(resp2_json["acked"], 1);

    server.shutdown().await.unwrap();
}

/// A rotated key is accepted before the cached log expires, and naming unknown keys cannot make
/// the relay fetch a log more than once per cooldown.
#[tokio::test]
async fn rotated_key_refreshes_the_cached_log_with_a_cooldown() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let mut alice = create_test_agent(&dir, dir_addr, "alice");
    let bob = create_test_agent(&dir, dir_addr, "bob");
    let clock = ManualClock::new(BASE_TS_UNIX + 60);
    let server = RelayServer::start(relay_config(clock.clone(), true))
        .await
        .unwrap();
    let url = format!("{}/v2/send", server.base_url());
    let client = test_http_client();
    let did = alice.did().to_string();
    let body = serde_json::to_vec(&json!({
        "from": did, "to": bob.did(), "payload": "hello",
    }))
    .unwrap();
    let send = |key: MlDsa65KeyPair, nonce: &'static str| {
        let (client, url, body, did, now) = (&client, &url, &body, &did, clock.now_unix_secs());
        async move {
            send_signed(client, "POST", url, None, body, did, &key, now, 300, nonce)
                .await
                .status()
        }
    };
    let copy = |id: &IdentityV2| MlDsa65KeyPair::from_seed(&id.mldsa65().seed_bytes()).unwrap();

    let old = copy(&alice);
    assert_eq!(send(copy(&alice), "nonce-refresh-01").await, StatusCode::OK);
    alice
        .rotate_mldsa65_key(MlDsa65KeyPair::generate().unwrap(), "2026-12-09T12:00:05Z")
        .unwrap();
    dir.publish("alice", alice.did_jsonl().unwrap());
    assert_eq!(dir.hit_count("alice"), 1);

    assert_eq!(send(copy(&alice), "nonce-refresh-02").await, StatusCode::OK);
    assert_eq!(dir.hit_count("alice"), 2);
    assert_eq!(
        send(old, "nonce-refresh-03").await,
        StatusCode::UNAUTHORIZED
    );
    // That one asked for no fetch: the cooldown runs.
    assert_eq!(dir.hit_count("alice"), 2);
    alice
        .rotate_mldsa65_key(MlDsa65KeyPair::generate().unwrap(), "2026-12-09T12:00:06Z")
        .unwrap();
    dir.publish("alice", alice.did_jsonl().unwrap());
    clock.advance(5);
    assert_eq!(send(copy(&alice), "nonce-refresh-04").await, StatusCode::OK);

    clock.advance(5);
    for nonce in ["nonce-refresh-05", "nonce-refresh-06", "nonce-refresh-07"] {
        let stranger = MlDsa65KeyPair::generate().unwrap();
        assert_eq!(send(stranger, nonce).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(dir.hit_count("alice"), 4);
    server.shutdown().await.unwrap();
}

fn test_resolver(clock: Arc<ManualClock>) -> DidResolver {
    DidResolver::new(64, 1 << 20, 300, Duration::from_secs(2), true, clock)
}

/// During the cooldown a refresh can share a fetch that is under way, and never starts one.
#[tokio::test]
async fn a_refresh_without_a_claim_never_starts_a_fetch() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "alice");
    let resolver = test_resolver(ManualClock::new(BASE_TS_UNIX + 60));
    let first = resolver.resolve_without_caching(alice.did()).await.unwrap();
    // Not cached yet: nothing to refresh.
    assert!(resolver
        .refresh_cached(alice.did())
        .await
        .unwrap()
        .is_none());
    resolver.cache_insert(first.identity);
    assert_eq!(dir.hit_count("alice"), 1);

    dir.set_fetch_delay("alice", Duration::from_millis(500));
    let refresh_all = || async {
        let calls = (0..16).map(|_| {
            let (resolver, did) = (resolver.clone(), alice.did().to_string());
            tokio::spawn(async move { resolver.refresh_cached(&did).await.unwrap().is_some() })
        });
        let mut shared = 0;
        for call in calls.collect::<Vec<_>>() {
            shared += usize::from(call.await.unwrap());
        }
        shared
    };
    assert_eq!(refresh_all().await, 16);
    assert_eq!(dir.hit_count("alice"), 2);
    assert_eq!(refresh_all().await, 0);
    assert_eq!(dir.hit_count("alice"), 2);
}

/// The DID leaves the cache while an unauthenticated request has its log fetched. Only a
/// deactivated one may come back.
#[tokio::test]
async fn an_unauthenticated_refresh_adds_no_active_did_to_the_cache() {
    let (dir, dir_addr) = MockDidDirectory::start().await;
    let alice = create_test_agent(&dir, dir_addr, "alice");
    let resolver = test_resolver(ManualClock::new(BASE_TS_UNIX + 60));
    let evicted_during_refresh = |did: String, name: &'static str, during: Option<String>| {
        let (resolver, dir) = (resolver.clone(), dir.clone());
        async move {
            let first = resolver.resolve_without_caching(&did).await.unwrap();
            resolver.cache_insert(first.identity);
            if let Some(log) = during {
                dir.publish(name, log);
            }
            let hits = dir.hit_count(name);
            dir.set_fetch_delay(name, Duration::from_millis(200));
            let refresh = tokio::spawn({
                let (resolver, did) = (resolver.clone(), did.clone());
                async move { resolver.refresh_cached(&did).await.unwrap() }
            });
            while dir.hit_count(name) == hits {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            resolver.invalidate(&did);
            refresh.await.unwrap().unwrap().identity.deactivated
        }
    };
    assert!(!evicted_during_refresh(alice.did().to_string(), "alice", None).await);
    assert_eq!(resolver.cache_len(), 0);

    let (did, _) = create_deactivated_agent(&dir, dir_addr, "carol");
    let ended = match dir.logs.read().get("carol") {
        Some(MockEntry::Jsonl(log)) => log.clone(),
        _ => unreachable!(),
    };
    let active = format!("{}\n", ended.lines().next().unwrap());
    dir.publish("carol", active);
    assert!(evicted_during_refresh(did, "carol", Some(ended)).await);
    assert_eq!(resolver.cache_len(), 1);
}
