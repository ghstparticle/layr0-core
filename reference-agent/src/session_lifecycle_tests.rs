//! Session key freshness and lifetime enforcement in server mode.

use super::*;
use std::sync::{Arc, Mutex};

use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use layr0_core::crypto::session::{SessionClock, SessionConfig};
use serde_json::{json, Value};
use tokio::sync::mpsc;

const PAST_LIFETIME: Duration = Duration::from_secs(181);
const PLAINTEXT: &[u8] = b"identical plaintext";
/// Type 0x06 header length: everything after it is ciphertext and tag.
const HEADER: usize = layr0_core::protocol::wire::TYPE_SIX_HEADER_SIZE;

struct ManualClock {
    start: Instant,
    offset: Mutex<Duration>,
}

impl ManualClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            offset: Mutex::new(Duration::ZERO),
        })
    }

    fn advance(&self, by: Duration) {
        *self.offset.lock().unwrap() += by;
    }
}

impl SessionClock for ManualClock {
    fn monotonic_now(&self) -> Instant {
        self.start + *self.offset.lock().unwrap()
    }

    fn unix_micros(&self) -> u64 {
        1
    }
}

fn server_with_clock(id: &SigningIdentity) -> (SessionManager, Arc<ManualClock>) {
    let clock = ManualClock::new();
    let session = SessionManager::new_with_clock(
        id.derive_dh_keypair(),
        SessionConfig::default(),
        false,
        clock.clone(),
    );
    (session, clock)
}

/// A client that, like an MCP peer, never ticks its own session.
struct Client {
    did: String,
    session: SessionManager,
}

const SERVER: PeerId = PeerId(0);

impl Client {
    fn new(id: &SigningIdentity, server: &SigningIdentity) -> Self {
        let session = SessionManager::new(id.derive_dh_keypair());
        let server_pk = *server.derive_dh_keypair().public_key();
        session
            .add_peer(&server_pk, SERVER, OversightMode::Autonomous)
            .unwrap();
        Self {
            did: id.to_did_key(),
            session,
        }
    }

    fn setup(&self, role: SetupRole) -> (u32, String, Vec<u8>) {
        setup_of(&self.session, SERVER, role)
    }

    fn accept(&self, role: SetupRole, (recv, mac, payload): (u32, String, Vec<u8>)) {
        self.session
            .accept_peer_setup(
                SERVER,
                role,
                decode_setup_payload(&payload).unwrap(),
                ReceiverIndex(recv),
                &BASE64_STANDARD.decode(mac).unwrap(),
            )
            .unwrap();
    }

    fn encrypt(&self) -> Vec<u8> {
        self.session
            .prepare_outbound(SERVER, PLAINTEXT)
            .unwrap()
            .as_bytes()
            .to_vec()
    }
}

fn setup_of(session: &SessionManager, peer: PeerId, role: SetupRole) -> (u32, String, Vec<u8>) {
    let recv = session.receiver_index_for_peer(peer).unwrap().0;
    let mac = session.session_setup_mac(peer, role, recv).unwrap();
    (
        recv,
        BASE64_STANDARD.encode(mac),
        session.session_setup_payload(peer).unwrap(),
    )
}

/// Full v1 handshake against the server's admission path.
fn connect(server: &SessionManager, slots: &mut ServerPeerSlots, client: &Client) -> PeerId {
    let (recv, mac, payload) = client.setup(SetupRole::Initiator);
    let SetupAdmission::Admitted(id) = admit_session_setup(
        server,
        slots,
        &client.did,
        recv,
        Some(&mac),
        &payload,
        &OversightConfig::default(),
    ) else {
        panic!("setup must be admitted");
    };
    client.accept(
        SetupRole::Responder,
        setup_of(server, id, SetupRole::Responder),
    );
    id
}

fn server_encrypt(server: &SessionManager, id: PeerId) -> Vec<u8> {
    server
        .prepare_outbound(id, PLAINTEXT)
        .unwrap()
        .as_bytes()
        .to_vec()
}

#[test]
fn repeated_runs_and_readmission_never_reuse_a_keystream() {
    let server_id = SigningIdentity::generate();
    let client_id = SigningIdentity::generate();
    let server = SessionManager::new(server_id.derive_dh_keypair());
    let mut slots = ServerPeerSlots::default();

    // Same two persistent identities, first packet of each session, identical
    // plaintext: a repeated (key, nonce) would repeat the ciphertext.
    let mut to_server = HashSet::new();
    let mut to_client = HashSet::new();
    for run in 0..4 {
        let client = Client::new(&client_id, &server_id);
        let id = connect(&server, &mut slots, &client);
        assert!(to_server.insert(client.encrypt()[HEADER..].to_vec()));
        assert!(to_client.insert(server_encrypt(&server, id)[HEADER..].to_vec()));
        // Alternate a restart against a live slot with re-admission after a reap.
        if run % 2 == 1 {
            server.remove_peer(id).unwrap();
            slots.peers.remove(&client.did);
            slots.peer_activity.remove(&id);
        }
    }
}

#[test]
fn no_application_data_before_the_ephemeral_exchange() {
    let client = Client::new(&SigningIdentity::generate(), &SigningIdentity::generate());
    assert!(client.session.prepare_outbound(SERVER, PLAINTEXT).is_err());
}

#[test]
fn tick_expires_the_session_then_renews_it_on_demand() {
    let server_id = SigningIdentity::generate();
    let (server, clock) = server_with_clock(&server_id);
    let mut slots = ServerPeerSlots::default();
    let client = Client::new(&SigningIdentity::generate(), &server_id);
    let oversight = OversightConfig::default();
    let first = connect(&server, &mut slots, &client);

    tick_server_sessions(&server, &mut slots);
    assert_eq!(server.peer_count(), 1, "a live session survives a tick");

    clock.advance(PAST_LIFETIME);
    tick_server_sessions(&server, &mut slots);
    assert_eq!(server.peer_count(), 0);
    assert!(slots.peers.is_empty() && slots.peer_activity.is_empty());
    assert!(matches!(
        process_server_message(
            &server,
            &mut slots,
            &client.encrypt(),
            &DefaultOversightHandler
        ),
        Err(layr0_core::error::ProofNetError::PeerNotFound(_))
    ));

    // Unknown senders get nothing; the lapsed peer gets exactly one offer.
    let stranger = SigningIdentity::generate().to_did_key();
    assert!(begin_renewal(&server, &mut slots, &stranger, &oversight).is_none());
    let renewed = begin_renewal(&server, &mut slots, &client.did, &oversight).unwrap();
    assert_ne!(renewed, first);
    assert!(begin_renewal(&server, &mut slots, &client.did, &oversight).is_none());
    assert!(
        server.prepare_outbound(renewed, PLAINTEXT).is_err(),
        "no traffic until the peer answers"
    );

    client.accept(
        SetupRole::Initiator,
        setup_of(&server, renewed, SetupRole::Initiator),
    );
    let (recv, mac, payload) = client.setup(SetupRole::Responder);
    let forged = BASE64_STANDARD.encode([0u8; 32]);
    assert!(!complete_renewal(
        &server,
        &mut slots,
        &client.did,
        recv,
        Some(&forged),
        &payload
    ));
    assert!(complete_renewal(
        &server,
        &mut slots,
        &client.did,
        recv,
        Some(&mac),
        &payload
    ));
    let inbound = process_server_message(
        &server,
        &mut slots,
        &client.encrypt(),
        &DefaultOversightHandler,
    )
    .unwrap()
    .unwrap();
    assert_eq!(inbound.sender_did, client.did);
    assert_eq!(inbound.plaintext, PLAINTEXT);
}

#[test]
fn unanswered_renewal_and_blocked_peer_hold_no_slot() {
    let server_id = SigningIdentity::generate();
    let (server, clock) = server_with_clock(&server_id);
    let mut slots = ServerPeerSlots::default();
    let client = Client::new(&SigningIdentity::generate(), &server_id);
    connect(&server, &mut slots, &client);
    clock.advance(PAST_LIFETIME);
    tick_server_sessions(&server, &mut slots);

    begin_renewal(
        &server,
        &mut slots,
        &client.did,
        &OversightConfig::default(),
    )
    .unwrap();
    clock.advance(Duration::from_secs(11));
    tick_server_sessions(&server, &mut slots);
    assert_eq!(server.peer_count(), 0);
    assert!(slots.peers.is_empty());

    let blocked = OversightConfig {
        default_mode: OversightMode::Blocked,
        per_peer: HashMap::new(),
    };
    assert!(begin_renewal(&server, &mut slots, &client.did, &blocked).is_none());
    assert_eq!(server.peer_count(), 0);
}

/// The v2 initiator re-handshakes just before the server's copy of the old
/// session expires; the server's tick must not discard the replacement.
#[test]
fn tick_keeps_v2_replacement_pending_at_expiry() {
    let server_id = SigningIdentity::generate();
    let server_pk = *server_id.derive_dh_keypair().public_key();
    let (server, clock) = server_with_clock(&server_id);
    let mut slots = ServerPeerSlots::default();
    let client_id = SigningIdentity::generate();
    let did = client_id.to_did_key();
    let client = SessionManager::new(client_id.derive_dh_keypair());

    let handshake = |slots: &mut ServerPeerSlots| {
        let _ = client.remove_peer(SERVER);
        let init = client
            .initiate_v2_handshake(
                &server_pk,
                SERVER,
                OversightMode::Autonomous,
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap();
        let (id, resp) =
            admit_v2_session_setup(&server, slots, &did, &init, &OversightConfig::default())
                .unwrap();
        client.complete_v2_handshake_resp(&resp, None).unwrap();
        id
    };
    let seal = || {
        let packet = client.prepare_outbound(SERVER, PLAINTEXT).unwrap();
        packet.as_bytes().to_vec()
    };
    let deliver = |slots: &mut ServerPeerSlots, packet: &[u8]| {
        process_server_message(&server, slots, packet, &DefaultOversightHandler)
    };

    let id = handshake(&mut slots);
    deliver(&mut slots, &seal()).unwrap().unwrap();
    let old_session = seal();

    clock.advance(Duration::from_secs(175));
    assert_eq!(handshake(&mut slots), id);
    clock.advance(Duration::from_secs(6));
    tick_server_sessions(&server, &mut slots);

    assert!(deliver(&mut slots, &old_session).is_err());
    let inbound = deliver(&mut slots, &seal()).unwrap().unwrap();
    assert_eq!(inbound.sender_did, did);
    assert_eq!(inbound.plaintext, PLAINTEXT);

    // A replacement that is never confirmed holds no slot past its deadline.
    clock.advance(Duration::from_secs(170));
    handshake(&mut slots);
    clock.advance(Duration::from_secs(6));
    tick_server_sessions(&server, &mut slots);
    assert_eq!(server.peer_count(), 1);
    clock.advance(Duration::from_secs(5));
    tick_server_sessions(&server, &mut slots);
    assert_eq!(server.peer_count(), 0);
    assert!(slots.peers.is_empty() && slots.peer_activity.is_empty());
}

// ── The real server loop against an in-process relay ─────────────────────

struct MockRelay {
    to_server: mpsc::UnboundedSender<String>,
    server_rx: Mutex<Option<mpsc::UnboundedReceiver<String>>>,
    from_server: mpsc::UnboundedSender<Value>,
}

async fn start_relay() -> (String, Arc<MockRelay>, mpsc::UnboundedReceiver<Value>) {
    let (to_server, server_rx) = mpsc::unbounded_channel();
    let (from_server, sent) = mpsc::unbounded_channel();
    let relay = Arc::new(MockRelay {
        to_server,
        server_rx: Mutex::new(Some(server_rx)),
        from_server,
    });
    let app = Router::new()
        .route("/health", get(|| async { Json(json!({ "status": "ok" })) }))
        .route(
            "/v2/send",
            post(
                |State(relay): State<Arc<MockRelay>>, Json(body): Json<Value>| async move {
                    let _ = relay.from_server.send(body);
                    Json(json!({ "ok": true, "id": 1 }))
                },
            ),
        )
        .route(
            "/v2/inbox",
            get(
                |State(relay): State<Arc<MockRelay>>,
                 Query(_): Query<HashMap<String, String>>,
                 ws: WebSocketUpgrade| async move {
                    ws.on_upgrade(move |mut socket| async move {
                        let Some(mut rx) = relay.server_rx.lock().unwrap().take() else {
                            return;
                        };
                        let hello = json!({ "type": "connected", "pending_count": 0 });
                        let _ = socket.send(Message::Text(hello.to_string().into())).await;
                        while let Some(frame) = rx.recv().await {
                            if socket.send(Message::Text(frame.into())).await.is_err() {
                                return;
                            }
                        }
                    })
                },
            ),
        )
        .with_state(relay.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, relay, sent)
}

impl MockRelay {
    fn push(&self, id: i64, from: &str, msg_type: &str, body: (Option<u32>, Option<&str>, &[u8])) {
        let (receiver_index, setup_mac, payload) = body;
        let frame = json!({
            "type": "message",
            "id": id,
            "from": from,
            "payload": BASE64_STANDARD.encode(payload),
            "msg_type": msg_type,
            "receiver_index": receiver_index,
            "setup_mac": setup_mac,
            "ts": "2026-01-01T00:00:00Z",
        });
        self.to_server.send(frame.to_string()).unwrap();
    }
}

async fn next_sent(sent: &mut mpsc::UnboundedReceiver<Value>, msg_type: &str) -> Value {
    let body = tokio::time::timeout(Duration::from_secs(10), sent.recv())
        .await
        .expect("server must send within the deadline")
        .unwrap();
    assert_eq!(body["type"], msg_type, "{body}");
    body
}

fn setup_from(body: &Value) -> (u32, String, Vec<u8>) {
    (
        body["receiver_index"].as_u64().unwrap() as u32,
        body["setup_mac"].as_str().unwrap().to_string(),
        BASE64_STANDARD
            .decode(body["payload"].as_str().unwrap())
            .unwrap(),
    )
}

#[tokio::test]
async fn server_loop_ticks_expires_and_renews() {
    layr0_sdk::install_pq_tls_provider();
    std::env::set_var("LAYR0_ALLOW_INSECURE", "1");
    let (url, relay, mut sent) = start_relay().await;
    let server_id = SigningIdentity::generate();
    let (server, clock) = server_with_clock(&server_id);
    let client = Client::new(&SigningIdentity::generate(), &server_id);
    let did = client.did.clone();
    let mut ws = WsRelayClient::connect(&url, &server_id).await.unwrap();
    let my_did = server_id.to_did_key();
    let (roots, oversight) = (HashSet::new(), OversightConfig::default());

    let exchange = async {
        let (recv, mac, payload) = client.setup(SetupRole::Initiator);
        relay.push(1, &did, "session_setup", (Some(recv), Some(&mac), &payload));
        client.accept(
            SetupRole::Responder,
            setup_from(&next_sent(&mut sent, "session_setup").await),
        );
        relay.push(2, &did, "message", (None, None, &client.encrypt()));
        next_sent(&mut sent, "message").await;

        // Only the loop's own ticker can remove the session.
        clock.advance(PAST_LIFETIME);
        tokio::time::timeout(Duration::from_secs(10), async {
            while server.peer_count() != 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("server loop must expire the session");

        // The client still believes in its session; its next message is lost
        // but earns a fresh setup, and traffic resumes.
        relay.push(3, &did, "message", (None, None, &client.encrypt()));
        client.accept(
            SetupRole::Initiator,
            setup_from(&next_sent(&mut sent, "session_setup").await),
        );
        let (recv, mac, payload) = client.setup(SetupRole::Responder);
        relay.push(4, &did, "session_setup", (Some(recv), Some(&mac), &payload));
        relay.push(5, &did, "message", (None, None, &client.encrypt()));
        let echo = next_sent(&mut sent, "message").await;
        let raw = BASE64_STANDARD
            .decode(echo["payload"].as_str().unwrap())
            .unwrap();
        let (_, plaintext, _) = process_inbound_message(&client.session, &raw)
            .unwrap()
            .unwrap();
        assert_eq!(plaintext, PLAINTEXT);
    };
    tokio::select! {
        _ = exchange => {}
        _ = run_server(&my_did, &mut ws, &server, &roots, &oversight, &DefaultOversightHandler) => {
            panic!("server loop exited");
        }
    }
}
