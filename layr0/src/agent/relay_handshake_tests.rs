//! Two agents that open a Wire v2 session with each other over the relay at the same time.
//!
//! The daemons here run no background tasks. Each test decides when a daemon reads its relay
//! inbox, so the crossing `0x07` packets and the delivery order are exact on any machine.

use std::io::{BufRead, BufReader, Write};

use layr0_relay::{config::RelayConfig, RelayServer};

use super::*;

/// Serves `did.jsonl` logs from memory, so the relay can verify request signatures.
fn serve_did_logs() -> (u16, Arc<Mutex<HashMap<String, String>>>) {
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

struct Agent {
    daemon: Arc<AgentDaemon>,
    did: String,
    public: x25519_dalek::PublicKey,
    dir: tempfile::TempDir,
}

impl Agent {
    async fn start(name: &str, did_port: u16, logs: &Mutex<HashMap<String, String>>) -> Self {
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
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        cfg.allow_insecure_local_relay = true;
        Self {
            did: identity.did().to_string(),
            public: x25519_dalek::PublicKey::from(identity.x25519_public_bytes()),
            daemon: AgentDaemon::start(cfg).await.unwrap(),
            dir,
        }
    }

    async fn op(&self, op: AgentOp) -> AgentResponse {
        let creds = PeerCredentials {
            pid: 0,
            uid: self.daemon.daemon_uid,
            gid: 0,
        };
        self.daemon.handle_op_with_creds(creds, op).await
    }

    /// Adds `peer`. With no relay connected yet, this sends nothing.
    async fn add(&self, peer: &Agent) -> bool {
        let op = AgentOp::Connect {
            peer_did: peer.did.clone(),
            peer_x25519_pub_b64: BASE64_STANDARD.encode(peer.public.as_bytes()),
            peer_wire_versions: vec![2, 1],
            peer_addr: None,
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
        };
        match self.op(op).await {
            AgentResponse::Connected { session_ready, .. } => session_ready,
            other => panic!("expected Connected, got {other:?}"),
        }
    }

    async fn use_relay(&self, url: &str) {
        let (client, _) = DaemonRelayClient::connect(url, true).await.unwrap();
        *self.daemon.relay_client.write() = Some(client);
    }

    fn peer_id(&self, peer: &Agent) -> PeerId {
        self.daemon.peers_by_did.lock()[&peer.did].peer_id
    }

    /// Posts a `0x07` to `peer` without reading the inbox first.
    async fn initiate(&self, peer: &Agent) {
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
    async fn poll(&self) {
        self.daemon
            .poll_relay_inbox(true, None, None)
            .await
            .unwrap();
    }

    fn state(&self, peer: &Agent) -> Option<SessionState> {
        self.daemon
            .session_manager
            .peer_session_state(self.peer_id(peer))
    }

    fn session_index(&self, peer: &Agent) -> Option<u32> {
        self.daemon
            .session_manager
            .receiver_index_for_peer(self.peer_id(peer))
            .map(|index| index.0)
    }

    /// Audit entries for packets that were dropped as hostile or broken.
    fn poison_count(&self) -> usize {
        fs::read_to_string(self.dir.path().join("audit.jsonl"))
            .unwrap_or_default()
            .matches("relay_poison_dropped")
            .count()
    }

    /// Sends over the forward-secret session only.
    async fn send(&self, peer: &Agent, text: &str) -> AgentResponse {
        self.op(AgentOp::Send {
            peer_did: peer.did.clone(),
            payload: text.as_bytes().to_vec(),
            sealed: Some(false),
        })
        .await
    }

    async fn receive(&self) -> Vec<String> {
        match self.op(AgentOp::Recv { max_messages: None }).await {
            AgentResponse::Received { messages } => messages
                .into_iter()
                .map(|m| String::from_utf8(m.payload).unwrap())
                .collect(),
            other => panic!("expected Received, got {other:?}"),
        }
    }
}

fn assert_sent(response: AgentResponse) {
    assert!(
        matches!(response, AgentResponse::Sent { sealed: false, .. }),
        "expected Sent, got {response:?}"
    );
}

/// Two agents and a relay. `winner` has the lower X25519 key, so it stays the initiator when
/// both initiate. No agent uses the relay yet.
struct Pair {
    winner: Agent,
    loser: Agent,
    relay: RelayServer,
}

impl Pair {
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
        }
    }

    async fn use_relay(&self) {
        self.winner.use_relay(&self.relay.base_url()).await;
        self.loser.use_relay(&self.relay.base_url()).await;
    }

    /// Both sides have added each other and posted a `0x07` before either reads its inbox.
    async fn crossed() -> Self {
        let pair = Self::new().await;
        pair.winner.add(&pair.loser).await;
        pair.loser.add(&pair.winner).await;
        pair.use_relay().await;
        pair.winner.initiate(&pair.loser).await;
        pair.loser.initiate(&pair.winner).await;
        pair
    }

    /// Both directions work, and nothing but the two messages is delivered.
    async fn assert_both_can_send(&self, first: &Agent, second: &Agent) {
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
