//! Two agents that open a Wire v2 session with each other over the relay at the same time.
//!
//! The daemons here run no background tasks. Each test decides when a daemon reads its relay
//! inbox, so the crossing `0x07` packets and the delivery order are exact on any machine.

use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::AtomicU64;

use layr0_relay::{config::RelayConfig, RelayServer};

use super::*;

/// Serves `did.jsonl` logs from memory, so the relay can verify request signatures.
pub(super) fn serve_did_logs() -> (u16, Arc<Mutex<HashMap<String, String>>>) {
    let logs: Arc<Mutex<HashMap<String, String>>> = Arc::default();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = Arc::clone(&logs);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let lines = BufReader::new(stream.try_clone().unwrap()).lines();
            let request: Vec<String> = lines
                .map_while(Result::ok)
                .take_while(|line| !line.is_empty())
                .collect();
            let path = request.first().and_then(|line| line.split(' ').nth(1));
            let body = path
                .and_then(|p| served.lock().get(p).cloned())
                .unwrap_or_default();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (port, logs)
}

pub(super) struct Agent {
    pub(super) daemon: Arc<AgentDaemon>,
    pub(super) did: String,
    pub(super) public: x25519_dalek::PublicKey,
    pub(super) dir: tempfile::TempDir,
    /// Seconds by which the daemon's clock is ahead.
    pub(super) ahead: Arc<AtomicU64>,
}

impl Agent {
    pub(super) async fn start(
        name: &str,
        did_port: u16,
        logs: &Mutex<HashMap<String, String>>,
    ) -> Self {
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        let identity = CustodyIdentity::create_and_persist(
            &lock,
            &crate::custody::InitIdentityOptions {
                host: format!("127.0.0.1%3A{did_port}"),
                path_segments: vec!["agents".to_string(), name.to_string()],
                with_legacy_ed25519: true,
                accept_weak_custody: true,
                force: true,
                allowed_client_uids: Vec::new(),
            },
        )
        .unwrap();
        drop(lock);
        logs.lock().insert(
            format!("/agents/{name}/did.jsonl"),
            fs::read_to_string(dir.path().join("did.jsonl")).unwrap(),
        );
        let ahead = Arc::default();
        Self {
            did: identity.did().to_string(),
            public: x25519_dalek::PublicKey::from(identity.x25519_public_bytes()),
            daemon: Self::start_daemon(dir.path(), &ahead).await,
            dir,
            ahead,
        }
    }

    pub(super) async fn start_daemon(dir: &Path, ahead: &Arc<AtomicU64>) -> Arc<AgentDaemon> {
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        let ahead = Arc::clone(ahead);
        cfg.clock =
            Clock::new(move || Utc::now().timestamp() + ahead.load(Ordering::SeqCst) as i64);
        AgentDaemon::start(cfg).await.unwrap()
    }

    pub(super) async fn op(&self, op: AgentOp) -> AgentResponse {
        let creds = PeerCredentials {
            pid: 0,
            uid: self.daemon.daemon_uid,
            gid: 0,
        };
        self.daemon.handle_op_with_creds(creds, op).await
    }

    /// Adds `peer`. With no relay connected yet, this sends nothing.
    pub(super) async fn add(&self, peer: &Agent) -> bool {
        let op = AgentOp::Connect {
            peer_did: peer.did.clone(),
            peer_x25519_pub_b64: BASE64_STANDARD.encode(peer.public.as_bytes()),
            peer_wire_versions: vec![2, 1],
            peer_addr: None,
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: None,
        };
        match self.op(op).await {
            AgentResponse::Connected { session_ready, .. } => session_ready,
            other => panic!("expected Connected, got {other:?}"),
        }
    }

    pub(super) async fn use_relay(&self, url: &str) {
        let (client, _) = DaemonRelayClient::connect(url, true, &EgressPolicy::default())
            .await
            .unwrap();
        *self.daemon.relay_client.write() = Some(client);
    }

    pub(super) fn peer_id(&self, peer: &Agent) -> PeerId {
        self.daemon.peers_by_did.lock()[&peer.did].peer_id
    }

    /// Posts a `0x07` to `peer` without reading the inbox first.
    pub(super) async fn initiate(&self, peer: &Agent) {
        let init = self
            .daemon
            .initiate_peer_handshake(&peer.did, &peer.public, self.peer_id(peer))
            .unwrap();
        let relay = self.daemon.current_relay_client().unwrap();
        relay
            .send_session_setup(&self.daemon.identity, &peer.did, None, None, &init)
            .await
            .unwrap();
    }

    /// Reads the inbox once, as the background poller does.
    pub(super) async fn poll(&self) {
        self.daemon
            .poll_relay_inbox(true, None, None)
            .await
            .unwrap();
    }

    pub(super) fn state(&self, peer: &Agent) -> Option<SessionState> {
        self.daemon
            .session_manager
            .peer_session_state(self.peer_id(peer))
    }

    pub(super) fn session_index(&self, peer: &Agent) -> Option<u32> {
        self.daemon
            .session_manager
            .receiver_index_for_peer(self.peer_id(peer))
            .map(|index| index.0)
    }

    /// Audit entries for packets that were dropped as hostile or broken.
    pub(super) fn poison_count(&self) -> usize {
        fs::read_to_string(self.dir.path().join("audit.jsonl"))
            .unwrap_or_default()
            .matches("relay_poison_dropped")
            .count()
    }

    /// Sends over the forward-secret session only.
    pub(super) async fn send(&self, peer: &Agent, text: &str) -> AgentResponse {
        self.op(AgentOp::Send {
            peer_did: peer.did.clone(),
            payload: text.as_bytes().to_vec(),
            sealed: Some(false),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
    }

    pub(super) async fn receive(&self) -> Vec<String> {
        match self.op(AgentOp::Recv { max_messages: None }).await {
            AgentResponse::Received { messages } => messages
                .into_iter()
                .map(|m| String::from_utf8(m.payload).unwrap())
                .collect(),
            other => panic!("expected Received, got {other:?}"),
        }
    }
}

pub(super) fn assert_sent(response: AgentResponse) {
    assert!(
        matches!(response, AgentResponse::Sent { sealed: false, .. }),
        "expected Sent, got {response:?}"
    );
}

/// Two agents and a relay. `winner` has the lower X25519 key, so it stays the initiator when
/// both initiate. No agent uses the relay yet.
pub(super) struct Pair {
    pub(super) winner: Agent,
    pub(super) loser: Agent,
    pub(super) relay: RelayServer,
    pub(super) did_port: u16,
    pub(super) logs: Arc<Mutex<HashMap<String, String>>>,
}

impl Pair {
    pub(super) async fn new() -> Self {
        let (did_port, logs) = serve_did_logs();
        let relay = RelayServer::start(RelayConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            db_path: ":memory:".to_string(),
            allow_insecure_local_did: true,
            ..RelayConfig::default()
        })
        .await
        .unwrap();
        let a = Agent::start("a", did_port, &logs).await;
        let b = Agent::start("b", did_port, &logs).await;
        let (winner, loser) = if a.public.as_bytes() < b.public.as_bytes() {
            (a, b)
        } else {
            (b, a)
        };
        Self {
            winner,
            loser,
            relay,
            did_port,
            logs,
        }
    }

    pub(super) async fn use_relay(&self) {
        self.winner.use_relay(&self.relay.base_url()).await;
        self.loser.use_relay(&self.relay.base_url()).await;
    }

    /// Both sides have added each other and posted a `0x07` before either reads its inbox.
    pub(super) async fn crossed() -> Self {
        let pair = Self::new().await;
        pair.winner.add(&pair.loser).await;
        pair.loser.add(&pair.winner).await;
        pair.use_relay().await;
        pair.winner.initiate(&pair.loser).await;
        pair.loser.initiate(&pair.winner).await;
        pair
    }

    /// Both directions work, and nothing but the two messages is delivered.
    pub(super) async fn assert_both_can_send(&self, first: &Agent, second: &Agent) {
        assert_sent(first.send(second, "first").await);
        assert_eq!(second.receive().await, ["first"]);
        assert_sent(second.send(first, "second").await);
        assert_eq!(first.receive().await, ["second"]);
    }
}

#[tokio::test]
async fn crossed_setups_let_the_yielding_side_send_first() {
    for winner_reads_first in [false, true] {
        let pair = Pair::crossed().await;
        let (winner, loser) = (&pair.winner, &pair.loser);
        if winner_reads_first {
            winner.poll().await;
        }
        loser.poll().await;
        assert_eq!(
            loser.state(winner),
            Some(SessionState::ResponderUnconfirmed)
        );
        winner.poll().await;
        assert_eq!(winner.state(loser), Some(SessionState::Upgraded));

        // The winner now has nothing to say and does not read its inbox again.
        pair.assert_both_can_send(loser, winner).await;
        // The repeated 0x07 of an honest peer is no alarm.
        assert_eq!((winner.poison_count(), loser.poison_count()), (0, 0));
    }
}

#[tokio::test]
async fn crossed_setups_let_the_winning_side_send_first() {
    let pair = Pair::crossed().await;
    pair.loser.poll().await;
    pair.winner.poll().await;
    pair.assert_both_can_send(&pair.winner, &pair.loser).await;
}

/// The yielding side sends while the winner has yet to read the `0x08`. It must keep the
/// session it just accepted, or whatever the winner encrypts under it is lost.
#[tokio::test]
async fn sending_before_confirmation_keeps_the_accepted_session() {
    let pair = Pair::crossed().await;
    let (winner, loser) = (&pair.winner, &pair.loser);
    loser.poll().await;
    let accepted = loser.session_index(winner);

    let (sent, ()) = tokio::join!(loser.send(winner, "early"), async {
        winner.poll().await;
        assert_sent(winner.send(loser, "in flight").await);
    });
    assert_sent(sent);
    assert_eq!(loser.session_index(winner), accepted);
    assert_eq!(winner.receive().await, ["early"]);
    assert_eq!(loser.receive().await, ["in flight"]);
}

/// The yielding side dropped the winner's `0x07` because it had not added the winner yet. The
/// winner then ignores the other `0x07`, so it must offer its own again.
#[tokio::test]
async fn winner_repeats_a_setup_the_peer_dropped_before_adding_it() {
    let pair = Pair::new().await;
    let (winner, loser) = (&pair.winner, &pair.loser);
    winner.add(loser).await;
    pair.use_relay().await;
    winner.initiate(loser).await;
    for _ in 0..UNREGISTERED_SETUP_DROP_THRESHOLD {
        loser.poll().await;
    }

    *loser.daemon.relay_client.write() = None;
    loser.add(winner).await;
    pair.use_relay().await;
    loser.initiate(winner).await;

    winner.poll().await;
    loser.poll().await;
    winner.poll().await;
    assert_eq!(winner.state(loser), Some(SessionState::Upgraded));
    pair.assert_both_can_send(loser, winner).await;
}

/// Answers handshakes and reads messages as `examples/webhook-bot` and other responder-only
/// peers do: it never sends a `0x07`, and refuses any `0x06` that is not fragment 0 of 1.
struct ResponderOnly<'a> {
    agent: &'a Agent,
    peer: &'a Agent,
    refused: usize,
    received: Vec<String>,
}

impl ResponderOnly<'_> {
    async fn read_inbox(&mut self) {
        const PEER: PeerId = PeerId(900);
        let relay = self.agent.daemon.current_relay_client().unwrap();
        let identity = &self.agent.daemon.identity;
        let sm = &self.agent.daemon.session_manager;
        let page = relay
            .poll_messages_page(identity, 50, None, None)
            .await
            .unwrap();
        for envelope in page.messages {
            let raw = BASE64_STANDARD.decode(&envelope.payload).unwrap();
            match raw[0] {
                0x07 => {
                    let resp = sm
                        .accept_v2_handshake_init(
                            &raw,
                            &self.peer.public,
                            PEER,
                            None,
                            OversightMode::Autonomous,
                            None,
                        )
                        .unwrap();
                    relay
                        .send_session_setup(identity, &self.peer.did, None, None, &resp)
                        .await
                        .unwrap();
                }
                0x06 if raw[22..26] == [0, 0, 0, 1] => {
                    let (_, payload, _) = sm.process_inbound(&raw).unwrap();
                    self.received.push(String::from_utf8(payload).unwrap());
                }
                _ => self.refused += 1,
            }
            relay.ack(identity, &envelope.id).await.unwrap();
        }
    }
}

/// Five refused packets are enough for a strict peer to block the sender for good, so connect
/// more often than that.
#[tokio::test]
async fn responder_only_peer_never_gets_a_fragment() {
    for bot_has_higher_key in [true, false] {
        let pair = Pair::new().await;
        pair.use_relay().await;
        let (user, bot) = if bot_has_higher_key {
            (&pair.winner, &pair.loser)
        } else {
            (&pair.loser, &pair.winner)
        };
        bot.daemon.session_manager.set_message_contract(false);
        let mut bot = ResponderOnly {
            agent: bot,
            peer: user,
            refused: 0,
            received: Vec::new(),
        };
        for round in 0..6 {
            let connect = user.add(bot.agent);
            tokio::pin!(connect);
            let ready = loop {
                tokio::select! {
                    ready = &mut connect => break ready,
                    () = tokio::time::sleep(Duration::from_millis(20)) => bot.read_inbox().await,
                }
            };
            assert!(ready, "round {round}");
            bot.read_inbox().await;
            assert_sent(user.send(bot.agent, "hello").await);
            bot.read_inbox().await;
            assert_eq!(bot.received.len(), round + 1);
        }
        assert_eq!(bot.refused, 0);
    }
}

/// `first` adds `second`, which answers and has not sent a `0x07` of its own.
async fn answered(first: &Agent, second: &Agent) {
    first.initiate(second).await;
    second.poll().await;
    first.poll().await;
    assert_eq!(first.state(second), Some(SessionState::Upgraded));
    assert_eq!(
        second.state(first),
        Some(SessionState::ResponderUnconfirmed)
    );
}

/// Polls `agent` as its background task would, until `work` is done.
async fn while_polling<T>(agent: &Agent, work: impl std::future::Future<Output = T>) -> T {
    tokio::pin!(work);
    loop {
        tokio::select! {
            done = &mut work => return done,
            () = tokio::time::sleep(Duration::from_millis(20)) => agent.poll().await,
        }
    }
}

/// One side adds the other, which only answers and later sends first. This holds whichever
/// side has the lower key.
#[tokio::test]
async fn answering_side_can_send_first() {
    for winner_adds in [true, false] {
        let pair = Pair::new().await;
        pair.winner.add(&pair.loser).await;
        pair.loser.add(&pair.winner).await;
        pair.use_relay().await;
        let (first, second) = if winner_adds {
            (&pair.winner, &pair.loser)
        } else {
            (&pair.loser, &pair.winner)
        };
        answered(first, second).await;

        assert_sent(while_polling(first, second.send(first, "from second")).await);
        assert_eq!(first.receive().await, ["from second"]);
        assert_sent(first.send(second, "from first").await);
        assert_eq!(second.receive().await, ["from first"]);
    }
}

/// Both send at the same moment, so the answering side starts its own handshake while a
/// message under the accepted session is on its way. Neither message is lost.
#[tokio::test]
async fn answering_side_keeps_messages_already_on_their_way() {
    let pair = Pair::new().await;
    pair.winner.add(&pair.loser).await;
    pair.loser.add(&pair.winner).await;
    pair.use_relay().await;
    let (first, second) = (&pair.winner, &pair.loser);
    answered(first, second).await;

    let send_both =
        async { tokio::join!(first.send(second, "in flight"), second.send(first, "reply")) };
    let (sent, reply) = while_polling(first, send_both).await;
    assert_sent(sent);
    assert_sent(reply);
    assert_eq!(first.receive().await, ["reply"]);
    assert_eq!(second.receive().await, ["in flight"]);
}

/// The answering side adds the first one later. That replaces the session, and the first side
/// must not send under the old one.
#[tokio::test]
async fn adding_the_peer_after_answering_it_converges() {
    for added_side_sends_first in [true, false] {
        let pair = Pair::new().await;
        pair.winner.add(&pair.loser).await;
        pair.loser.add(&pair.winner).await;
        pair.use_relay().await;
        let (first, second) = (&pair.winner, &pair.loser);
        answered(first, second).await;

        assert!(while_polling(first, second.add(first)).await);
        if added_side_sends_first {
            pair.assert_both_can_send(first, second).await;
        } else {
            pair.assert_both_can_send(second, first).await;
        }
    }
}

/// Only the one repeat an honest peer makes is dropped quietly. Any further copy is audited.
#[tokio::test]
async fn replayed_setup_is_still_audited() {
    let pair = Pair::crossed().await;
    let (winner, loser) = (&pair.winner, &pair.loser);
    let init = winner.daemon.peers_by_did.lock()[&loser.did]
        .repeatable_init
        .clone()
        .unwrap();
    loser.poll().await;
    let relay = winner.daemon.current_relay_client().unwrap();
    for expected_alarms in [0, 1, 2] {
        relay
            .send_session_setup(&winner.daemon.identity, &loser.did, None, None, &init)
            .await
            .unwrap();
        loser.poll().await;
        assert_eq!(loser.poison_count(), expected_alarms);
    }
}

/// Both sides run the wait that `Connect` ends with at the same time, with nobody polling in
/// the background. Both see a session they can send on.
#[tokio::test]
async fn both_sides_waiting_at_once_become_ready() {
    let pair = Pair::crossed().await;
    let (winner, loser) = (&pair.winner, &pair.loser);
    let timeout = Duration::from_secs(20);
    let (winner_ready, loser_ready) = tokio::join!(
        winner
            .daemon
            .wait_for_relay_handshake(winner.peer_id(loser), timeout),
        loser
            .daemon
            .wait_for_relay_handshake(loser.peer_id(winner), timeout),
    );
    assert!(winner_ready && loser_ready);
    pair.assert_both_can_send(loser, winner).await;
}

/// Minimal HTTP stub that answers `/health` and empty `/v2/messages`, and fails every
/// `POST /v2/send` carrying a `session_setup` payload with `fail_status`.
fn serve_failing_setup_relay(fail_status: u16) -> (String, Arc<AtomicU32>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let setup_posts = Arc::new(AtomicU32::new(0));
    let counter = Arc::clone(&setup_posts);
    std::thread::spawn(move || {
        use std::io::Read;
        for mut stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
                continue;
            }
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body);
            }
            let path = request_line.split_whitespace().nth(1).unwrap_or("");
            let response = if request_line.starts_with("GET /health") {
                let payload = r#"{"status":"ok"}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                )
            } else if request_line.starts_with("GET /v2/messages") {
                let payload = r#"{"messages":[]}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                )
            } else if request_line.starts_with("POST ") && path.starts_with("/v2/send") {
                if String::from_utf8_lossy(&body).contains("\"session_setup\"") {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                let reason = match fail_status {
                    429 => "Too Many Requests",
                    _ => "Internal Server Error",
                };
                format!(
                    "HTTP/1.1 {fail_status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            };
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (format!("http://127.0.0.1:{port}"), setup_posts)
}

/// If the answering side tries to re-initiate so it can send, and the relay rejects that
/// `session_setup` POST (500 or 429), the previously accepted session must stay intact so
/// messages the peer already queued under it still decrypt without poison drops, and the
/// answering side can send back once the session confirms.
#[tokio::test]
async fn failed_reinit_post_preserves_accepted_session() {
    for fail_status in [500u16, 429u16] {
        let pair = Pair::new().await;
        pair.winner.add(&pair.loser).await;
        pair.loser.add(&pair.winner).await;
        pair.use_relay().await;
        let (first, second) = (&pair.winner, &pair.loser);
        answered(first, second).await;
        let accepted = second.session_index(first);
        assert!(accepted.is_some());

        // Peer A queues a data message encrypted under the session B accepted.
        assert_sent(first.send(second, "in flight").await);

        // Point B at a relay that rejects the re-initiated `session_setup` POST.
        let (bad_relay_url, setup_posts) = serve_failing_setup_relay(fail_status);
        second.use_relay(&bad_relay_url).await;

        let err = second.send(first, "early").await;
        assert!(
            matches!(err, AgentResponse::Error { ref code, .. } if code == "relay_send_failed"),
            "status {fail_status}: expected relay_send_failed, got {err:?}"
        );
        assert_eq!(
            setup_posts.load(Ordering::SeqCst),
            1,
            "status {fail_status}: expected one failed session_setup POST"
        );
        assert_eq!(
            second.session_index(first),
            accepted,
            "status {fail_status}: accepted session index must be restored after failed re-init"
        );
        assert_eq!(
            second.state(first),
            Some(SessionState::ResponderUnconfirmed),
            "status {fail_status}: accepted session must remain ResponderUnconfirmed"
        );
        assert!(
            !second
                .daemon
                .session_manager
                .has_replacement_candidate(second.peer_id(first)),
            "status {fail_status}: parked candidate map must be cleared on rollback"
        );
        {
            let book = second.daemon.peers_by_did.lock();
            let entry = &book[&first.did];
            assert!(!entry.awaiting_confirm);
            assert!(entry.repeatable_init.is_none());
        }

        // Reconnect B to the real relay and drain A's queued message.
        second.use_relay(&pair.relay.base_url()).await;
        assert_eq!(
            second.receive().await,
            ["in flight"],
            "status {fail_status}: queued message under accepted session must decrypt cleanly"
        );
        assert_eq!(
            second.poison_count(),
            0,
            "status {fail_status}: no poison drops allowed"
        );
        assert_eq!(second.state(first), Some(SessionState::Upgraded));
        assert_eq!(second.session_index(first), accepted);

        // B can now send back over the confirmed session.
        assert_sent(second.send(first, "reply after recovery").await);
        assert_eq!(first.receive().await, ["reply after recovery"]);
    }
}

/// Retrying an unanswered pending replacement must replace only the pending `AwaitingConfirm`
/// attempt while keeping the parked accepted session intact — both when the second POST fails
/// and when the second POST succeeds and delayed mail arrives under the parked session.
#[tokio::test]
async fn retrying_pending_replacement_preserves_queued_mail() {
    for second_post_fails in [true, false] {
        let pair = Pair::new().await;
        pair.winner.add(&pair.loser).await;
        pair.loser.add(&pair.winner).await;
        pair.use_relay().await;
        let (first, second) = (&pair.winner, &pair.loser);
        answered(first, second).await;
        let accepted = second.session_index(first);
        assert!(accepted.is_some());

        // First replacement attempt: B posts `0x07` to the real relay, A does not poll, so
        // B's send returns an error leaving `AwaitingConfirm` active with `accepted` parked.
        let first_attempt_pkt = second
            .daemon
            .reinitiate_peer_handshake(&first.did, second.peer_id(first))
            .unwrap();
        let attempt1 = second.session_index(first);
        assert_ne!(attempt1, accepted);
        assert_eq!(second.state(first), Some(SessionState::AwaitingConfirm));
        assert!(second
            .daemon
            .session_manager
            .has_replacement_candidate(second.peer_id(first)));
        second
            .daemon
            .current_relay_client()
            .unwrap()
            .send_session_setup(
                &second.daemon.identity,
                &first.did,
                attempt1,
                None,
                &first_attempt_pkt,
            )
            .await
            .unwrap();

        // Make B immediately eligible for a retry while still well within the 10s deadline.
        if let Some(entry) = second.daemon.peers_by_did.lock().get_mut(&first.did) {
            entry.last_handshake_init_at =
                Some(Instant::now() - HANDSHAKE_REINIT_COOLDOWN - Duration::from_secs(1));
        }

        if second_post_fails {
            // A queues a message under the parked accepted session before B retries.
            assert_sent(first.send(second, "in flight").await);

            let (bad_relay_url, setup_posts) = serve_failing_setup_relay(500);
            second.use_relay(&bad_relay_url).await;

            let err = second.send(first, "second try").await;
            assert!(
                matches!(err, AgentResponse::Error { ref code, .. } if code == "relay_send_failed"),
                "expected relay_send_failed on failed retry POST, got {err:?}"
            );
            assert_eq!(setup_posts.load(Ordering::SeqCst), 1);
            assert_eq!(second.session_index(first), accepted);
            assert_eq!(
                second.state(first),
                Some(SessionState::ResponderUnconfirmed)
            );
            assert!(!second
                .daemon
                .session_manager
                .has_replacement_candidate(second.peer_id(first)));

            // Reconnect to the real relay: queued message decrypts cleanly with zero poison drops.
            second.use_relay(&pair.relay.base_url()).await;
            assert_eq!(second.receive().await, ["in flight"]);
            assert_eq!(second.poison_count(), 0);
            assert_eq!(second.state(first), Some(SessionState::Upgraded));
            assert_sent(second.send(first, "reply").await);
            assert_eq!(first.receive().await, ["reply"]);
        } else {
            // Encrypt A's message under the original accepted session now, but hold it outside
            // the relay inbox until B's distinct second replacement attempt has completed so B
            // cannot skip the second POST by promoting `accepted` during its pre-retry poll.
            let delayed_pkt = first
                .daemon
                .session_manager
                .prepare_outbound(first.peer_id(second), b"in flight")
                .unwrap();

            let (sent, attempt2) = tokio::join!(second.send(first, "second try"), async {
                let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                let attempt2 = loop {
                    let cur = second.session_index(first);
                    if let Some(idx) = cur {
                        if Some(idx) != attempt1 && Some(idx) != accepted {
                            break idx;
                        }
                    }
                    assert!(
                        tokio::time::Instant::now() < wait_deadline,
                        "timed out waiting for a distinct second replacement attempt (current={cur:?}, attempt1={attempt1:?}, accepted={accepted:?})"
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                };
                assert_ne!(Some(attempt2), attempt1);
                assert_ne!(Some(attempt2), accepted);

                let upgrade_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                loop {
                    first.poll().await;
                    if second.state(first) == Some(SessionState::Upgraded) {
                        break;
                    }
                    assert!(
                        tokio::time::Instant::now() < upgrade_deadline,
                        "timed out waiting for second replacement attempt {attempt2} to upgrade"
                    );
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                attempt2
            });

            assert_sent(sent);
            assert_eq!(
                second.session_index(first),
                Some(attempt2),
                "session must upgrade on the distinct second replacement attempt, not by promoting accepted"
            );
            assert_eq!(first.receive().await, ["second try"]);

            // Separate stale 0x08 handling for retired `attempt1` from delayed data delivery.
            let poisons_before_delayed = second.poison_count();
            let audit_before =
                fs::read_to_string(second.dir.path().join("audit.jsonl")).unwrap_or_default();
            assert!(
                !audit_before.contains("decrypt failed"),
                "unexpected decrypt failure before delayed delivery:\n{audit_before}"
            );

            // Now deliver A's delayed message encrypted under the original accepted session.
            first
                .daemon
                .current_relay_client()
                .unwrap()
                .send_encrypted_message(&first.daemon.identity, &second.did, &delayed_pkt)
                .await
                .unwrap();
            assert_eq!(second.receive().await, ["in flight"]);
            assert_eq!(
                second.poison_count(),
                poisons_before_delayed,
                "delayed data delivery under superseded accepted session must cause zero new poison drops"
            );
            assert_eq!(second.session_index(first), Some(attempt2));
            pair.assert_both_can_send(first, second).await;
        }
    }
}

/// Stub relay that pauses a `POST /v2/send` carrying `session_setup` on a channel before
/// returning HTTP 500, so tests can inject a concurrent UDP acceptance mid-POST.
fn serve_gated_failing_setup_relay() -> (
    String,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut started_tx = Some(started_tx);
        let mut release_rx = Some(release_rx);
        for mut stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
                continue;
            }
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body);
            }
            let path = request_line.split_whitespace().nth(1).unwrap_or("");
            let response = if request_line.starts_with("GET /health") {
                let payload = r#"{"status":"ok"}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                )
            } else if request_line.starts_with("GET /v2/messages") {
                let payload = r#"{"messages":[]}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                )
            } else if request_line.starts_with("POST ") && path.starts_with("/v2/send") {
                if String::from_utf8_lossy(&body).contains("\"session_setup\"") {
                    if let Some(tx) = started_tx.take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = release_rx.take() {
                        let _ = rx.blocking_recv();
                    }
                }
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            };
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (format!("http://127.0.0.1:{port}"), started_rx, release_tx)
}

/// A fresh relay `session_setup` POST failure (in either `op_send` or `op_connect`) must NOT
/// wipe a newer UDP `ResponderUnconfirmed` session accepted while the POST was in flight.
#[tokio::test]
async fn fresh_post_failure_preserves_concurrent_udp_acceptance() {
    for via_connect in [false, true] {
        let pair = Pair::new().await;
        let (winner, loser) = (&pair.winner, &pair.loser);
        winner.add(loser).await;
        if !via_connect {
            loser.add(winner).await;
        }

        let (gated_url, started_rx, release_tx) = serve_gated_failing_setup_relay();
        loser.use_relay(&gated_url).await;

        let winner_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let winner_udp_addr = winner_udp.local_addr().unwrap();

        let (op_resp, accepted_udp_idx) = tokio::join!(
            async {
                if via_connect {
                    loser
                        .op(AgentOp::Connect {
                            peer_did: winner.did.clone(),
                            peer_x25519_pub_b64: BASE64_STANDARD.encode(winner.public.as_bytes()),
                            peer_wire_versions: vec![2, 1],
                            peer_addr: None,
                            peer_mlkem768_pub_b64: None,
                            peer_mldsa65_pub_b64: None,
                            peer_webvh_log: None,
                        })
                        .await
                } else {
                    loser.send(winner, "fresh relay send").await
                }
            },
            async {
                started_rx.await.unwrap();
                // While loser's fresh relay POST is paused, winner sends a UDP 0x07 that
                // wins glare (winner has the lower static key) and installs ResponderUnconfirmed.
                let init_pkt = winner
                    .daemon
                    .initiate_peer_handshake(&loser.did, &loser.public, winner.peer_id(loser))
                    .unwrap();
                loser
                    .daemon
                    .handle_udp_packet(&init_pkt, winner_udp_addr)
                    .await;

                // Read the UDP 0x08 reply so winner can complete the session.
                let mut resp_buf = [0u8; 4096];
                let (n, _) = tokio::time::timeout(
                    Duration::from_secs(2),
                    winner_udp.recv_from(&mut resp_buf),
                )
                .await
                .unwrap()
                .unwrap();
                winner
                    .daemon
                    .session_manager
                    .complete_v2_handshake_resp(&resp_buf[..n], Some(&loser.did))
                    .unwrap();
                let udp_idx = loser.session_index(winner).unwrap();
                assert_eq!(
                    loser.state(winner),
                    Some(SessionState::ResponderUnconfirmed)
                );

                // Release the paused relay POST so it fails with HTTP 500.
                let _ = release_tx.send(());
                udp_idx
            }
        );

        assert!(
            matches!(op_resp, AgentResponse::Error { ref code, .. } if code == "relay_send_failed"),
            "via_connect={via_connect}: expected relay_send_failed, got {op_resp:?}"
        );
        assert_eq!(
            loser.session_index(winner),
            Some(accepted_udp_idx),
            "via_connect={via_connect}: concurrent UDP acceptance must survive fresh POST failure"
        );
        assert_eq!(
            loser.state(winner),
            Some(SessionState::ResponderUnconfirmed)
        );

        // Winner can immediately send over that preserved UDP-accepted session.
        let pkt = winner
            .daemon
            .session_manager
            .prepare_outbound(winner.peer_id(loser), b"after udp glare")
            .unwrap();
        let (_, payload, _) = loser
            .daemon
            .session_manager
            .process_inbound(pkt.as_bytes())
            .unwrap();
        assert_eq!(payload, b"after udp glare");
        assert_eq!(loser.state(winner), Some(SessionState::Upgraded));
    }
}

struct RelayTestClock {
    base: Instant,
    offset_secs: AtomicU64,
    unix_us: AtomicU64,
}

impl RelayTestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            base: Instant::now(),
            offset_secs: AtomicU64::new(0),
            unix_us: AtomicU64::new(1_700_000_000_000_000),
        })
    }

    fn advance_secs(&self, secs: u64) {
        self.offset_secs.fetch_add(secs, Ordering::AcqRel);
        self.unix_us
            .fetch_add(secs.saturating_mul(1_000_000), Ordering::AcqRel);
    }
}

impl layr0_core::crypto::session::SessionClock for RelayTestClock {
    fn monotonic_now(&self) -> Instant {
        self.base + Duration::from_secs(self.offset_secs.load(Ordering::Acquire))
    }

    fn unix_micros(&self) -> u64 {
        self.unix_us.fetch_add(1, Ordering::AcqRel)
    }
}

fn install_clock(agent: &mut Agent, clock: Arc<RelayTestClock>) {
    let inner = Arc::get_mut(&mut agent.daemon).expect("exclusive daemon handle in test setup");
    inner.session_manager = SessionManager::new_with_clock(
        layr0_core::identity::IdentityKeypair::from_base64(
            &BASE64_STANDARD.encode(**inner.x25519_secret_bytes.read()),
        )
        .unwrap(),
        layr0_core::crypto::session::SessionConfig::default(),
        false,
        clock,
    );
}

#[tokio::test]
async fn simultaneous_relay_rekey_glare_has_zero_poison_and_no_stale_rekey_loop() {
    let clock = RelayTestClock::new();
    let mut pair = Pair::new().await;
    install_clock(&mut pair.winner, Arc::clone(&clock));
    install_clock(&mut pair.loser, Arc::clone(&clock));
    pair.winner.add(&pair.loser).await;
    pair.loser.add(&pair.winner).await;
    pair.use_relay().await;
    let (winner, loser) = (&pair.winner, &pair.loser);

    // T=0s: Winner opens initial Wire v2 session; T=1s: Winner sends first message.
    winner.initiate(loser).await;
    loser.poll().await;
    winner.poll().await;
    clock.advance_secs(1);
    assert_sent(winner.send(loser, "hello-before-rekey").await);
    loser.poll().await;
    assert_eq!(loser.receive().await, ["hello-before-rekey"]);
    assert_eq!(winner.state(loser), Some(SessionState::Upgraded));
    assert_eq!(loser.state(winner), Some(SessionState::Upgraded));

    let winner_epoch0_idx = winner.session_index(loser).unwrap();

    // T=121s: both idle daemons run_session_tick() and simultaneously emit ForceRekey 0x07.
    clock.advance_secs(120);
    winner.daemon.run_session_tick().await;
    loser.daemon.run_session_tick().await;
    assert_eq!(winner.state(loser), Some(SessionState::Rekeying));
    assert_eq!(loser.state(winner), Some(SessionState::Rekeying));

    // Loser polls Winner's 0x07 first -> yields (`lost_glare = true`) and posts 0x08.
    loser.poll().await;
    assert_eq!(loser.state(winner), Some(SessionState::Upgraded));

    // Loser runs subsequent session ticks BEFORE Winner sends any app data:
    // Loser MUST NOT post a spurious 0x07 targeting Winner's epoch-0 index.
    clock.advance_secs(1);
    loser.daemon.run_session_tick().await;
    assert_eq!(loser.state(winner), Some(SessionState::Upgraded));

    // Winner polls relay batch containing Loser's glare 0x07 followed by Loser's 0x08.
    winner.poll().await;
    assert_eq!(winner.state(loser), Some(SessionState::Upgraded));
    assert_ne!(winner.session_index(loser).unwrap(), winner_epoch0_idx);

    // Advance through what used to be the 10s/20s/30s stale-rekey retry storm:
    // zero poison drops on either daemon and both sessions remain Upgraded.
    for _ in 0..3 {
        clock.advance_secs(11);
        loser.daemon.run_session_tick().await;
        winner.daemon.run_session_tick().await;
        winner.poll().await;
        loser.poll().await;
    }

    assert_eq!(
        winner.poison_count(),
        0,
        "simultaneous rekey glare must not audit relay_poison_dropped on winner"
    );
    assert_eq!(
        loser.poison_count(),
        0,
        "simultaneous rekey glare must not audit relay_poison_dropped on loser"
    );
    assert_eq!(winner.state(loser), Some(SessionState::Upgraded));
    assert_eq!(loser.state(winner), Some(SessionState::Upgraded));

    // Both directions continue exchanging forward-secret messages cleanly.
    pair.assert_both_can_send(loser, winner).await;
    assert_eq!(winner.poison_count(), 0);
    assert_eq!(loser.poison_count(), 0);
}

async fn take_poll_notification(notify: &tokio::sync::Notify) -> bool {
    tokio::select! {
        biased;
        _ = notify.notified() => true,
        _ = tokio::task::yield_now() => false,
    }
}

async fn unread_setup_count(agent: &Agent) -> usize {
    agent
        .daemon
        .current_relay_client()
        .unwrap()
        .poll_messages_page(&agent.daemon.identity, 50, None, Some("session_setup"))
        .await
        .unwrap()
        .messages
        .len()
}

#[tokio::test]
async fn rekey_retry_exhaustion_removes_expired_session_on_tick() {
    let clock = RelayTestClock::new();
    let mut pair = Pair::new().await;
    install_clock(&mut pair.winner, Arc::clone(&clock));
    install_clock(&mut pair.loser, Arc::clone(&clock));
    pair.winner.add(&pair.loser).await;
    pair.loser.add(&pair.winner).await;
    pair.use_relay().await;
    let (winner, loser) = (&pair.winner, &pair.loser);

    winner.initiate(loser).await;
    loser.poll().await;
    winner.poll().await;
    assert_sent(winner.send(loser, "initial").await);
    loser.poll().await;
    assert_eq!(loser.receive().await, ["initial"]);
    assert_eq!(unread_setup_count(loser).await, 0);

    // Drain any notification permit stored during initial setup.
    let _ = take_poll_notification(&winner.daemon.relay_poll_notify).await;

    // T=120s: initial ForceRekey; T=130s, 140s, 150s: all 3 rekey retries;
    // T=160s: terminal SessionExpired removes the session with no 5th send.
    let schedule: [(u64, usize, bool, Option<SessionState>); 5] = [
        (120, 1, true, Some(SessionState::Rekeying)),
        (10, 2, true, Some(SessionState::Rekeying)),
        (10, 3, true, Some(SessionState::Rekeying)),
        (10, 4, true, Some(SessionState::Rekeying)),
        (10, 4, false, None),
    ];

    let mut observed_counts = Vec::with_capacity(schedule.len());
    let mut observed_notifies = Vec::with_capacity(schedule.len());
    let mut observed_states = Vec::with_capacity(schedule.len());

    for (advance_secs, _, _, _) in schedule {
        clock.advance_secs(advance_secs);
        winner.daemon.run_session_tick().await;
        observed_counts.push(unread_setup_count(loser).await);
        observed_notifies.push(take_poll_notification(&winner.daemon.relay_poll_notify).await);
        observed_states.push(winner.state(loser));
    }

    assert_eq!(
        observed_counts,
        vec![1, 2, 3, 4, 4],
        "expected initial rekey plus all 3 retries (4 setup envelopes) and no send on terminal expiry"
    );
    assert_eq!(
        observed_notifies,
        vec![true, true, true, true, false],
        "expected relay_poll_notify wakeup on each rekey send and none on terminal expiry"
    );
    assert_eq!(
        observed_states,
        vec![
            Some(SessionState::Rekeying),
            Some(SessionState::Rekeying),
            Some(SessionState::Rekeying),
            Some(SessionState::Rekeying),
            None,
        ],
        "expected Rekeying across all 3 retries and removal on terminal expiry at 160s"
    );
}

/// Alice, and Bob who pinned her keys from her DID log.
struct Pinned {
    alice: Agent,
    bob: Agent,
    relay: RelayServer,
    logs: Arc<Mutex<HashMap<String, String>>>,
}

impl Pinned {
    async fn new() -> Self {
        let (did_port, logs) = serve_did_logs();
        let relay = RelayServer::start(RelayConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            db_path: ":memory:".to_string(),
            allow_insecure_local_did: true,
            ..RelayConfig::default()
        })
        .await
        .unwrap();
        let alice = Agent::start("alice", did_port, &logs).await;
        let bob = Agent::start("bob", did_port, &logs).await;
        let log = |a: &Agent| fs::read_to_string(a.dir.path().join("did.jsonl")).unwrap();
        let connect = AgentOp::Connect {
            peer_did: alice.did.clone(),
            peer_x25519_pub_b64: BASE64_STANDARD.encode(alice.public.as_bytes()),
            peer_wire_versions: vec![2, 1],
            peer_addr: None,
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: Some(WebvhLogBundle {
                did_jsonl: log(&alice),
                witness_json: None,
            }),
        };
        assert!(matches!(
            bob.op(connect).await,
            AgentResponse::Connected { .. }
        ));
        assert!(bob.daemon.pinned_signing_key(&alice.did).is_some());
        bob.use_relay(&relay.base_url()).await;
        Self {
            alice,
            bob,
            relay,
            logs,
        }
    }

    /// Alice revokes her DID, and Bob's last look at her log is long ago.
    async fn revoke(&self) {
        let id = self.alice.daemon.identity.read().await;
        let staged = id.stage_revocation(&self.alice.daemon.lock).unwrap();
        self.logs
            .lock()
            .insert("/agents/alice/did.jsonl".to_string(), staged.did_jsonl);
        let long_ago = Instant::now().checked_sub(SENDER_KEY_CACHE_TTL).unwrap();
        self.bob
            .daemon
            .pinned_refreshes
            .lock()
            .insert(self.alice.did.clone(), (long_ago, PeerRefresh::Later));
    }
}

#[tokio::test]
async fn the_live_session_of_a_revoked_peer_is_closed() {
    let net = Pinned::new().await;
    let (alice, bob) = (&net.alice, &net.bob);
    alice.add(bob).await;
    alice.use_relay(&net.relay.base_url()).await;
    alice.initiate(bob).await;
    bob.poll().await;
    alice.poll().await;
    assert_sent(alice.send(bob, "live").await);
    assert_eq!(bob.receive().await, ["live"]);

    bob.daemon.refresh_live_peers().await;
    assert!(bob.state(alice).is_some());
    let late = alice
        .daemon
        .session_manager
        .prepare_outbound(alice.peer_id(bob), b"late")
        .unwrap();
    let id = bob.peer_id(alice);
    net.revoke().await;
    bob.daemon.refresh_live_peers().await;
    assert_eq!(bob.daemon.session_manager.peer_session_state(id), None);
    assert!(bob
        .daemon
        .session_manager
        .process_inbound(late.as_bytes())
        .is_err());
    assert!(bob.daemon.pinned_signing_key(&alice.did).is_none());
}

/// Bob pins Alice's key, so a message signed with a stolen copy of it matches. He has to notice by
/// himself that she revoked it.
#[tokio::test]
async fn pins_of_a_revoked_peer_do_not_outlive_the_freshness_window() {
    let net = Pinned::new().await;
    let (alice, bob, relay) = (&net.alice, &net.bob, &net.relay);
    let now = Utc::now().timestamp() as u64;
    let seal = |text: &'static str| async move {
        let to = bob.daemon.identity.read().await;
        let recipient = SealedRecipient {
            did: &bob.did,
            x25519_pk: &to.x25519_public_bytes(),
            mlkem768_pk: &to.mlkem768_public_bytes(),
        };
        let from = alice.daemon.identity.read().await;
        let sealed = from
            .seal_pq_v1_envelope(recipient, text.as_bytes(), now, 3600)
            .unwrap();
        BASE64_STANDARD.encode(sealed.to_cbor().unwrap())
    };
    let post = |payload: String| {
        let store = relay.state().store.clone();
        let message = layr0_relay::store::NewMessage {
            recipient_did: bob.did.clone(),
            sender_did: alice.did.clone(),
            msg_type: SEALED_PQ_V1_RELAY_TYPE.to_string(),
            payload,
            receiver_index: None,
            setup_mac: None,
            created_at: now,
            expires_at: now + 3600,
        };
        let limits = layr0_relay::store::StorageLimits {
            max_inbox_depth: 100,
            max_total_messages: 100,
            max_total_bytes: 1 << 20,
            max_sender_bytes: 1 << 20,
        };
        async move { store.enqueue_message(message, limits, now).await.unwrap() }
    };
    let (before, after) = (seal("before").await, seal("after").await);
    post(before).await;
    assert_eq!(bob.receive().await, ["before"]);

    net.revoke().await;
    post(after).await;
    assert!(bob.receive().await.is_empty());
    assert_eq!(bob.poison_count(), 1);
    assert!(bob.daemon.pinned_signing_key(&alice.did).is_none());
}

/// A new pin was read a moment ago. After a restart nobody knows how old a pin is.
#[tokio::test]
async fn only_a_pin_made_by_this_process_counts_as_fresh() {
    let net = Pinned::new().await;
    let (alice, bob) = (&net.alice, &net.bob);
    assert!(!bob.daemon.pinned_peer_is_stale(&alice.did));
    // The same log again, long after: it may hide newer entries.
    net.revoke().await;
    assert!(bob.daemon.pinned_peer_is_stale(&alice.did));
    let log = fs::read_to_string(alice.dir.path().join("did.jsonl")).unwrap();
    let connect = AgentOp::Connect {
        peer_did: alice.did.clone(),
        peer_x25519_pub_b64: BASE64_STANDARD.encode(alice.public.as_bytes()),
        peer_wire_versions: vec![2, 1],
        peer_addr: None,
        peer_mlkem768_pub_b64: None,
        peer_mldsa65_pub_b64: None,
        peer_webvh_log: Some(WebvhLogBundle {
            did_jsonl: log,
            witness_json: None,
        }),
    };
    bob.op(connect).await;
    assert!(bob.daemon.pinned_peer_is_stale(&alice.did));

    // What a restart leaves of it.
    bob.daemon.pinned_refreshes.lock().clear();
    assert!(bob.daemon.pinned_peer_is_stale(&alice.did));
}

/// The owner pinned Alice's key by hand. A `0x07` made with another key is dropped, and the DID
/// log is not asked.
#[tokio::test]
async fn a_key_pinned_by_hand_never_causes_a_log_request() {
    let net = Pinned::new().await;
    let (alice, bob) = (&net.alice, &net.bob);
    alice.add(bob).await;
    alice.use_relay(&net.relay.base_url()).await;
    {
        let mut book = bob.daemon.peers_by_did.lock();
        let entry = book.get_mut(&alice.did).unwrap();
        entry.key_source = PeerKeySource::Manual;
        entry.x25519_pub = bob.public;
    }
    bob.daemon.pinned_refreshes.lock().clear();
    alice.initiate(bob).await;
    // A log that cannot be read would defer the packet instead.
    net.logs.lock().remove("/agents/alice/did.jsonl");
    bob.poll().await;
    assert_eq!(bob.poison_count(), 1);
    assert!(bob.daemon.pinned_refreshes.lock().is_empty());
    assert!(!bob.daemon.pinned_peer_is_stale(&alice.did));
}

/// Our X25519 key changes while a handshake is under way.
#[tokio::test]
async fn a_new_key_forgets_the_handshakes_made_with_the_old_one() {
    let net = Pinned::new().await;
    let (alice, bob) = (&net.alice, &net.bob);
    bob.initiate(alice).await;
    {
        let mut book = bob.daemon.peers_by_did.lock();
        let entry = book.get_mut(&alice.did).unwrap();
        assert!(entry.awaiting_confirm && entry.repeatable_init.is_some());
        entry.answered_init = Some(vec![7]);
    }
    let key = layr0_core::identity::IdentityKeypair::generate();
    bob.daemon.adopt_x25519(key, false);
    assert_eq!(bob.state(alice), None);
    let book = bob.daemon.peers_by_did.lock();
    let entry = &book[&alice.did];
    assert!(!entry.awaiting_confirm);
    assert!(entry.last_handshake_init_at.is_none());
    assert!(entry.repeatable_init.is_none() && entry.answered_init.is_none());
}
