//! The message contract between two daemons that talk over a relay. See `docs/message-contract.md`.
//!
//! As in [`super::relay_handshake_tests`], the daemons run no background tasks. A test decides
//! when a daemon reads its relay inbox, looks at receipts, or sees time pass.

use layr0_core::message::contract::{Frame, MessageId};
use layr0_sdk::receipt::ReceiptStatus;

use super::contract::{Outbound, MAX_UNVERIFIED_PER_PEER};
use super::inbox_store::MAX_DELIVERIES;
use super::message_ledger::PendingReceipt;
use super::ops::{IdOrigin, Outcome, ReceiptAction, SentMessage, SentReceipt};
use super::relay_handshake_tests::{Agent, Pair};
use super::*;

const LEASE_SECS: u64 = 60;

/// What `Sent` says about the contract.
struct SentAs {
    id: MessageId,
    peer_has_contract: Option<bool>,
}

struct Text<'a> {
    text: &'a str,
    sealed: bool,
    in_reply_to: Option<MessageId>,
    request_receipt: bool,
}

/// A message over the forward-secret session.
fn wire(text: &str) -> Text<'_> {
    Text {
        text,
        sealed: false,
        in_reply_to: None,
        request_receipt: false,
    }
}

/// A message in a `sealed-pq-v1` envelope.
fn sealed(text: &str) -> Text<'_> {
    Text {
        sealed: true,
        ..wire(text)
    }
}

impl Text<'_> {
    fn answering(self, id: MessageId) -> Self {
        Self {
            in_reply_to: Some(id),
            ..self
        }
    }

    fn with_receipt(self) -> Self {
        Self {
            request_receipt: true,
            ..self
        }
    }
}

impl Agent {
    async fn try_send_text(&self, peer: &Agent, text: Text<'_>) -> AgentResponse {
        self.op(AgentOp::Send {
            peer_did: peer.did.clone(),
            payload: text.text.as_bytes().to_vec(),
            sealed: Some(text.sealed),
            in_reply_to: text.in_reply_to,
            request_receipt: text.request_receipt,
        })
        .await
    }

    async fn send_text(&self, peer: &Agent, text: Text<'_>) -> SentAs {
        let is_sealed = text.sealed;
        match self.try_send_text(peer, text).await {
            AgentResponse::Sent {
                message_id: Some(id),
                peer_has_contract,
                sealed,
                ..
            } if sealed == is_sealed => SentAs {
                id,
                peer_has_contract,
            },
            other => panic!("expected Sent, got {other:?}"),
        }
    }

    async fn messages(&self, op: AgentOp) -> Vec<DaemonInboxMessage> {
        match self.op(op).await {
            AgentResponse::Received { messages } => messages,
            other => panic!("expected Received, got {other:?}"),
        }
    }

    async fn take(&self) -> Vec<DaemonInboxMessage> {
        self.messages(AgentOp::Recv { max_messages: None }).await
    }

    async fn take_one(&self) -> DaemonInboxMessage {
        let mut messages = self.take().await;
        assert_eq!(messages.len(), 1, "{messages:?}");
        messages.remove(0)
    }

    async fn lease(&self) -> Vec<DaemonInboxMessage> {
        self.messages(AgentOp::LeaseInbox {
            from_did: None,
            max_messages: None,
            lease_secs: LEASE_SECS,
        })
        .await
    }

    /// Leases the only waiting message. Returns its id, its token and the delivery count.
    async fn lease_one(&self) -> (MessageId, String, u32) {
        let mut messages = self.lease().await;
        assert_eq!(messages.len(), 1, "{messages:?}");
        let contract = messages.remove(0).contract;
        (
            contract.message_id.unwrap(),
            contract.lease.unwrap().token,
            contract.delivery_count,
        )
    }

    async fn peek(&self, dead_letters: bool) -> Vec<DaemonInboxMessage> {
        self.messages(AgentOp::PeekInbox {
            from_did: None,
            max_messages: None,
            dead_letters,
        })
        .await
    }

    async fn settle(&self, id: MessageId, token: Option<&str>, outcome: Outcome) -> AgentResponse {
        self.op(AgentOp::CompleteMessage {
            message_id: id,
            lease_token: token.map(str::to_string),
            outcome,
            receipt: None,
        })
        .await
    }

    /// Completes a message. Returns whether it was completed before, and what became of a receipt.
    async fn complete(&self, id: MessageId, token: Option<&str>) -> (bool, ReceiptAction) {
        match self.settle(id, token, Outcome::Completed).await {
            AgentResponse::Completed {
                message_id,
                already_completed,
                receipt,
            } if message_id == id => (already_completed, receipt),
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    async fn nack(&self, id: MessageId, token: Option<&str>) -> AgentResponse {
        self.op(AgentOp::NackMessage {
            message_id: id,
            lease_token: token.map(str::to_string),
        })
        .await
    }

    async fn sent_message(&self, id: MessageId) -> SentMessage {
        let op = AgentOp::MessageStatus {
            message_id: Some(id),
        };
        match self.op(op).await {
            AgentResponse::MessageStatus { mut messages } if messages.len() == 1 => {
                messages.remove(0)
            }
            other => panic!("expected the status of one message, got {other:?}"),
        }
    }

    async fn receipt_status(&self, id: MessageId) -> Option<ReceiptStatus> {
        let receipt = self.sent_message(id).await.receipt;
        receipt.map(|SentReceipt { status, .. }| status)
    }

    /// Runs the receipt task once while `peer` reads its relay inbox, as a live peer does.
    async fn send_receipts_to(&self, peer: &Agent) {
        let run = self.daemon.run_receipts();
        tokio::pin!(run);
        loop {
            tokio::select! {
                () = &mut run => break,
                // Poll on the same 150ms cadence as `wait_for_relay_handshake` so multi-second
                // offline-peer timeouts never exhaust the relay's 300 reads/minute limit.
                () = tokio::time::sleep(Duration::from_millis(150)) => peer.poll().await,
            }
        }
        let final_poll = peer
            .daemon
            .poll_relay_inbox(true, None, None)
            .await
            .unwrap();
        assert!(
            !final_poll.rate_limited,
            "peer final receipt poll hit relay HTTP 429 rate limit"
        );
    }

    /// Sends a receipt record as it is, valid or not.
    async fn send_record(&self, peer: &Agent, record: &str) {
        let creds = PeerCredentials {
            pid: 0,
            uid: self.daemon.daemon_uid,
            gid: 0,
        };
        let receipt = Outbound::Receipt(record);
        let sent = self
            .daemon
            .op_send(creds, peer.did.clone(), receipt, Some(false))
            .await;
        assert!(matches!(sent, AgentResponse::Sent { .. }), "{sent:?}");
        peer.poll().await;
    }

    async fn signed_receipt(&self, id: MessageId, sender: &Agent) -> String {
        let now = self.daemon.now_unix();
        let identity = self.daemon.identity.read().await;
        identity
            .sign_receipt(id, ReceiptStatus::Completed, now, &sender.did)
            .unwrap()
    }

    /// Takes in a receipt record as if the session with `from` had decrypted it.
    fn take_in_record(&self, from: &Agent, record: &str) {
        let frame = Frame::Receipt(record.as_bytes()).encode();
        let taken = self
            .daemon
            .unframe(&from.did, &self.did, frame, None, b"packet");
        assert!(matches!(taken, Ok(None)));
    }

    fn unverified_receipts(&self) -> usize {
        self.daemon.received_receipts.lock().len()
    }

    /// Makes writing to the inbox directory fail, or work again.
    fn break_inbox(&self, is_broken: bool) {
        let (dir, aside) = (self.dir.path().join("inbox"), self.dir.path().join("aside"));
        if is_broken {
            let _ = fs::rename(&dir, &aside);
            fs::write(&dir, b"").unwrap();
        } else {
            fs::remove_file(&dir).unwrap();
            let _ = fs::rename(&aside, &dir);
        }
    }

    /// Envelopes that the relay still holds for this agent.
    async fn on_relay(&self) -> usize {
        let relay = self.daemon.current_relay_client().unwrap();
        let page = relay.poll_messages_page(&self.daemon.identity, 100, None, None);
        page.await.unwrap().messages.len()
    }

    fn audit_count(&self, needle: &str) -> usize {
        fs::read_to_string(self.dir.path().join("audit.jsonl"))
            .unwrap_or_default()
            .matches(needle)
            .count()
    }

    fn pass_time(&self, secs: u64) {
        self.ahead.fetch_add(secs, Ordering::SeqCst);
    }

    /// Kills the daemon and starts a new one on the same directory, with no relay.
    async fn crash(self) -> Self {
        let Self {
            daemon,
            did,
            public,
            dir,
            ahead,
        } = self;
        drop(daemon);
        Self {
            daemon: Self::start_daemon(dir.path(), &ahead).await,
            did,
            public,
            dir,
            ahead,
        }
    }

    /// Adds `peer` with the keys in its DID log, which sealed envelopes need.
    async fn add_with_log(&self, peer: &Agent) {
        let log = fs::read_to_string(peer.dir.path().join("did.jsonl")).unwrap();
        let op = AgentOp::Connect {
            peer_did: peer.did.clone(),
            peer_x25519_pub_b64: BASE64_STANDARD.encode(peer.public.as_bytes()),
            peer_wire_versions: vec![2, 1],
            peer_addr: None,
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: Some(WebvhLogBundle {
                did_jsonl: log,
                witness_json: None,
            }),
        };
        let response = self.op(op).await;
        assert!(
            matches!(response, AgentResponse::Connected { .. }),
            "{response:?}"
        );
    }
}

/// Lets `second` open a session with `first`.
async fn open_session(first: &Agent, second: &Agent) {
    second.initiate(first).await;
    first.poll().await;
    second.poll().await;
    // The confirmation.
    first.poll().await;
}

/// Two agents that know each other's keys and have a session. `legacy` stands for a release
/// without the message contract.
async fn connected(legacy: Option<fn(&Pair) -> &Agent>) -> Pair {
    let pair = Pair::new().await;
    pair.winner.add_with_log(&pair.loser).await;
    pair.loser.add_with_log(&pair.winner).await;
    if let Some(legacy) = legacy {
        let daemon = &legacy(&pair).daemon;
        daemon.session_manager.set_message_contract(false);
    }
    pair.use_relay().await;
    open_session(&pair.loser, &pair.winner).await;
    pair
}

/// A third agent that has a session with `pair.winner`.
async fn connected_mallory(pair: &Pair) -> Agent {
    let alice = &pair.winner;
    let mallory = Agent::start("mallory", pair.did_port, &pair.logs).await;
    let relay = alice.daemon.relay_client.write().take();
    alice.add_with_log(&mallory).await;
    *alice.daemon.relay_client.write() = relay;
    mallory.add_with_log(alice).await;
    mallory.use_relay(&pair.relay.base_url()).await;
    open_session(alice, &mallory).await;
    // Alice sent no 0x07, so nothing confirms the session until Mallory's first message.
    mallory.send_text(alice, wire("hello")).await;
    alice.take_one().await;
    mallory
}

#[tokio::test]
async fn ids_and_replies_reach_the_peer_on_both_paths() {
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    for path in [wire, sealed] {
        let asked = alice.send_text(bob, path("question").with_receipt()).await;
        assert_eq!(asked.peer_has_contract, Some(true));

        let question = bob.take_one().await;
        assert_eq!(question.payload, b"question");
        assert_eq!(question.contract.message_id, Some(asked.id));
        assert_eq!(question.contract.id_origin, IdOrigin::Sender);
        assert!(question.contract.receipt_requested);
        assert_eq!(question.contract.in_reply_to, None);

        let answered = bob
            .send_text(alice, path("answer").answering(asked.id))
            .await;
        assert_ne!(answered.id, asked.id);
        let answer = alice.take_one().await;
        assert_eq!(answer.payload, b"answer");
        assert_eq!(answer.contract.message_id, Some(answered.id));
        assert_eq!(answer.contract.in_reply_to, Some(asked.id));
        assert!(!answer.contract.receipt_requested);
    }
}

#[tokio::test]
async fn peers_without_the_contract_exchange_bare_payloads() {
    let sides: [fn(&Pair) -> &Agent; 2] = [|p| &p.winner, |p| &p.loser];
    for legacy in sides {
        let pair = connected(Some(legacy)).await;
        let (alice, bob) = (&pair.winner, &pair.loser);

        let sent = alice.send_text(bob, wire("hi").with_receipt()).await;
        assert_eq!(sent.peer_has_contract, Some(false));
        let got = bob.take_one().await;
        assert_eq!(got.payload, b"hi", "no frame may reach an old peer");
        assert_eq!(got.contract.id_origin, IdOrigin::Local);
        assert_ne!(got.contract.message_id, Some(sent.id));
        assert!(!got.contract.receipt_requested);

        bob.send_text(alice, wire("again")).await;
        let (id, token, count) = alice.lease_one().await;
        assert_eq!(count, 1);
        assert_eq!(
            alice.complete(id, Some(&token)).await,
            (false, ReceiptAction::NotSent)
        );
        // Even on demand there is no receipt that the peer could not read.
        bob.send_text(alice, wire("once more")).await;
        let (id, _, _) = alice.lease_one().await;
        let forced = AgentOp::CompleteMessage {
            message_id: id,
            lease_token: None,
            outcome: Outcome::Completed,
            receipt: Some(true),
        };
        assert!(matches!(
            alice.op(forced).await,
            AgentResponse::Completed {
                receipt: ReceiptAction::UnsupportedByPeer,
                ..
            }
        ));
    }
}

/// An envelope from an older release has a random `msg_id` that says nothing about receipts.
#[tokio::test]
async fn sealed_mail_from_an_older_release_keeps_its_signed_id() {
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    let mlkem = bob.daemon.identity.read().await.mlkem768_public_bytes();
    let envelope = alice
        .daemon
        .identity
        .read()
        .await
        .seal_pq_v1_envelope(
            SealedRecipient {
                did: &bob.did,
                x25519_pk: bob.public.as_bytes(),
                mlkem768_pk: &mlkem,
            },
            b"old mail",
            Utc::now().timestamp() as u64,
            3600,
        )
        .unwrap();
    let relay = alice.daemon.current_relay_client().unwrap();
    relay
        .send_sealed_envelope(&alice.daemon.identity, &bob.did, &envelope)
        .await
        .unwrap();

    let got = bob.take_one().await;
    assert_eq!(got.payload, b"old mail");
    assert!(got.contract.message_id.is_some());
    assert!(!got.contract.receipt_requested);
    // The mail showed that this release reads no frames, so a sealed answer carries none.
    let answer = sealed("sure").answering(got.contract.message_id.unwrap());
    let sent = bob.send_text(alice, answer).await;
    assert_ne!(sent.peer_has_contract, Some(true));
    let answer = alice.take_one().await;
    assert_eq!(answer.payload, b"sure");
    assert_eq!(answer.contract.in_reply_to, None);
}

/// Lease, crash, redelivery, completion, repeated completion, receipt.
#[tokio::test]
async fn a_crashed_consumer_gets_the_message_again_and_the_sender_one_receipt() {
    let mut pair = connected(None).await;
    let sent = pair
        .winner
        .send_text(&pair.loser, wire("work").with_receipt())
        .await;
    let (id, first_token, count) = pair.loser.lease_one().await;
    assert_eq!((id, count), (sent.id, 1));
    assert!(pair.loser.lease().await.is_empty(), "leased means hidden");

    pair.loser = pair.loser.crash().await;
    assert!(pair.loser.lease().await.is_empty(), "the lease survives");
    pair.loser.pass_time(LEASE_SECS);
    let (id, second_token, count) = pair.loser.lease_one().await;
    assert_eq!((id, count), (sent.id, 2));
    assert_ne!(first_token, second_token);

    let late = pair
        .loser
        .settle(id, Some(&first_token), Outcome::Completed)
        .await;
    assert!(matches!(late, AgentResponse::Error { ref code, .. } if code == "lease_lost"));
    assert_eq!(
        pair.loser.complete(id, Some(&second_token)).await,
        (false, ReceiptAction::Queued)
    );
    for token in [Some(second_token.as_str()), Some(&first_token), None] {
        assert_eq!(
            pair.loser.complete(id, token).await,
            (true, ReceiptAction::NotSent)
        );
    }

    // The receipt waits on disk until there is a relay again.
    pair.loser = pair.loser.crash().await;
    pair.use_relay().await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    assert_eq!(alice.receipt_status(id).await, None);
    bob.send_receipts_to(alice).await;
    assert_eq!(
        alice.receipt_status(id).await,
        Some(ReceiptStatus::Completed)
    );
    assert_eq!(alice.audit_count("receipt_verified"), 1);

    // It is no message, and causes nothing further.
    assert!(alice.take().await.is_empty());
    for _ in 0..3 {
        alice.send_receipts_to(bob).await;
        bob.send_receipts_to(alice).await;
    }
    assert!(bob.take().await.is_empty());
    assert_eq!(alice.audit_count("send_receipt"), 0);
    assert_eq!(bob.audit_count("send_receipt"), 1);
    assert_eq!(bob.audit_count("receipt_verified"), 0);
}

/// A crash after the ledger was written and before the file was deleted.
#[tokio::test]
async fn a_completed_message_stays_completed_if_its_file_is_left_behind() {
    let mut pair = connected(None).await;
    pair.winner.send_text(&pair.loser, wire("once")).await;
    let (id, _, _) = pair.loser.lease_one().await;
    let file = pair.loser.dir.path().join(format!("inbox/{id}.cbor"));
    let content = fs::read(&file).unwrap();
    pair.loser.complete(id, None).await;
    assert!(!file.exists());

    fs::write(&file, content).unwrap();
    pair.loser = pair.loser.crash().await;
    pair.loser.pass_time(LEASE_SECS);
    assert!(pair.loser.lease().await.is_empty());
    assert!(!file.exists());
}

#[tokio::test]
async fn receiving_for_good_reports_delivery_if_asked() {
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    for path in [wire, sealed] {
        let plain = alice.send_text(bob, path("no receipt")).await.id;
        let wanted = alice
            .send_text(bob, path("receipt").with_receipt())
            .await
            .id;
        assert_eq!(bob.take().await.len(), 2);
        assert!(bob.take().await.is_empty());
        bob.send_receipts_to(alice).await;
        assert_eq!(alice.receipt_status(plain).await, None);
        assert_eq!(
            alice.receipt_status(wanted).await,
            Some(ReceiptStatus::Delivered)
        );
    }
}

#[tokio::test]
async fn a_rejected_message_is_reported_as_rejected() {
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    let id = alice.send_text(bob, wire("no").with_receipt()).await.id;
    let (_, token, _) = bob.lease_one().await;
    bob.settle(id, Some(&token), Outcome::Rejected).await;
    bob.send_receipts_to(alice).await;
    assert_eq!(
        alice.receipt_status(id).await,
        Some(ReceiptStatus::Rejected)
    );
}

#[tokio::test]
async fn forged_and_misdirected_receipts_change_nothing() {
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    let mallory = connected_mallory(&pair).await;

    let id = alice.send_text(bob, wire("pay me").with_receipt()).await.id;
    let genuine = bob.signed_receipt(id, alice).await;

    let refused = || alice.audit_count("receipt_rejected");
    let tampered = genuine.replace("\"completed\"", "\"rejected\"");
    assert_ne!(tampered, genuine);
    // Bob's own session, but a signature by another key.
    let mut by_mallory: serde_json::Value =
        serde_json::from_str(&mallory.signed_receipt(id, alice).await).unwrap();
    by_mallory["recipient_did"] = bob.did.clone().into();
    for record in [
        tampered,
        by_mallory.to_string(),
        bob.signed_receipt(id, &mallory).await,
        bob.signed_receipt(MessageId::generate(true), alice).await,
        "{}".to_string(),
    ] {
        let before = refused();
        bob.send_record(alice, &record).await;
        assert_eq!(alice.receipt_status(id).await, None, "{record}");
        assert_eq!(refused(), before + 1, "{record}");
    }
    // Mallory received nothing from Alice: neither her own receipt nor Bob's genuine one counts.
    for record in [mallory.signed_receipt(id, alice).await, genuine.clone()] {
        let before = refused();
        mallory.send_record(alice, &record).await;
        assert_eq!(alice.receipt_status(id).await, None, "{record}");
        assert_eq!(refused(), before + 1, "{record}");
    }

    assert_eq!(alice.audit_count("receipt_verified"), 0);
    bob.send_record(alice, &genuine).await;
    assert_eq!(
        alice.receipt_status(id).await,
        Some(ReceiptStatus::Completed)
    );
    assert!(alice.take().await.is_empty());
}

/// Mallory got a message from Alice, so Alice listens to receipts from her. She floods Alice with
/// forged ones, first while Alice can read her DID log and then while she cannot.
#[tokio::test]
async fn a_flood_of_forged_receipts_does_not_hold_up_honest_ones() {
    const FLOOD: usize = 300;
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    let mallory = connected_mallory(&pair).await;
    let bait = alice.send_text(&mallory, wire("bait")).await.id;
    let forged = mallory
        .signed_receipt(bait, alice)
        .await
        .replace("\"completed\"", "\"rejected\"");

    // What cannot count is refused before it is copied into the queue.
    let oversized = " ".repeat(1 << 20) + &mallory.signed_receipt(bait, alice).await;
    let unsolicited = mallory
        .signed_receipt(MessageId::generate(true), alice)
        .await;
    for (at, record) in [&oversized, &unsolicited, "{}"].into_iter().enumerate() {
        alice.take_in_record(&mallory, record);
        assert_eq!(alice.unverified_receipts(), 0);
        assert_eq!(alice.audit_count("receipt_rejected"), at + 1);
    }

    for is_log_readable in [true, false] {
        if !is_log_readable {
            // As after a network error.
            alice.daemon.pinned_refreshes.lock().clear();
            alice
                .daemon
                .insert_sender_key_cache(&mallory.did, SenderKeyCacheEntry::Negative);
        }
        let id = alice.send_text(bob, wire("work")).await.id;
        let before = alice.audit_count("receipt_rejected");
        for _ in 0..FLOOD {
            alice.take_in_record(&mallory, &forged);
        }
        assert_eq!(alice.unverified_receipts(), MAX_UNVERIFIED_PER_PEER);
        alice.take_in_record(bob, &bob.signed_receipt(id, alice).await);

        assert_eq!(
            alice.receipt_status(id).await,
            Some(ReceiptStatus::Completed),
            "log readable: {is_log_readable}"
        );
        assert_eq!(alice.receipt_status(bait).await, None);
        // With a current key at hand a forgery is refused at once. Without one it waits, and the
        // rest of the flood finds no room.
        let waiting = if is_log_readable {
            0
        } else {
            MAX_UNVERIFIED_PER_PEER
        };
        assert_eq!(alice.unverified_receipts(), waiting);
        let rejected = alice.audit_count("receipt_rejected") - before;
        assert_eq!(rejected, FLOOD - waiting);
    }

    // Those that wait take the room of nobody but Mallory.
    alice.take_in_record(&mallory, &forged);
    assert_eq!(alice.unverified_receipts(), MAX_UNVERIFIED_PER_PEER);
    let id = alice.send_text(bob, wire("more work")).await.id;
    bob.send_record(alice, &bob.signed_receipt(id, alice).await)
        .await;
    assert_eq!(
        alice.receipt_status(id).await,
        Some(ReceiptStatus::Completed)
    );
}

/// The pinned key would verify the receipt, but the log it came from is no longer valid.
#[tokio::test]
async fn a_receipt_does_not_count_if_the_signers_log_is_rejected() {
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    let id = alice.send_text(bob, wire("work")).await.id;
    let genuine = bob.signed_receipt(id, alice).await;
    for log in pair.logs.lock().values_mut() {
        *log = "no log".into();
    }
    let long_ago = Instant::now().checked_sub(SENDER_KEY_CACHE_TTL).unwrap();
    let seen_long_ago = (long_ago, PeerRefresh::Later);
    let refreshes = &alice.daemon.pinned_refreshes;
    refreshes.lock().insert(bob.did.clone(), seen_long_ago);
    // The first one reads the log, the second one relies on that.
    for count in 1..=2 {
        alice.take_in_record(bob, &genuine);
        assert_eq!(alice.receipt_status(id).await, None);
        assert_eq!(alice.audit_count("receipt_rejected"), count);
        let outcome = refreshes.lock()[&bob.did].1.clone();
        assert!(matches!(outcome, PeerRefresh::Rejected(_)));
    }
}

#[tokio::test]
async fn a_receipt_in_a_sealed_envelope_is_refused() {
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    let id = alice.send_text(bob, wire("work")).await.id;
    bob.take_one().await;
    let genuine = bob.signed_receipt(id, alice).await;
    let creds = PeerCredentials {
        pid: 0,
        uid: bob.daemon.daemon_uid,
        gid: 0,
    };
    let receipt = Outbound::Receipt(&genuine);
    let sent = bob
        .daemon
        .op_send(creds, alice.did.clone(), receipt, Some(true))
        .await;
    assert!(
        matches!(sent, AgentResponse::Sent { sealed: true, .. }),
        "{sent:?}"
    );
    assert!(alice.take().await.is_empty());
    assert_eq!(alice.audit_count("receipt in a sealed envelope"), 1);
    assert_eq!(alice.receipt_status(id).await, None);
    assert_eq!(alice.on_relay().await, 0);
}

/// Bob pinned Alice's keys by hand. Her DID log is there and valid, but a receipt is no reason to
/// follow it.
#[tokio::test]
async fn sending_a_receipt_leaves_keys_pinned_by_hand_alone() {
    let mut pair = Pair::new().await;
    pair.winner.add(&pair.loser).await;
    pair.loser.add(&pair.winner).await;
    pair.use_relay().await;
    open_session(&pair.loser, &pair.winner).await;
    let sent = pair
        .winner
        .send_text(&pair.loser, wire("work").with_receipt())
        .await;
    let (id, token, _) = pair.loser.lease_one().await;
    assert_eq!(id, sent.id);
    pair.loser.complete(id, Some(&token)).await;

    // The session ends with the process, so the receipt needs a new one.
    pair.loser = pair.loser.crash().await;
    pair.use_relay().await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    assert!(!bob.daemon.has_fresh_session(&alice.did));
    let pin = || {
        let book = bob.daemon.peers_by_did.lock();
        let entry = &book[&alice.did];
        assert_eq!(entry.key_source, PeerKeySource::Manual);
        (
            entry.x25519_pub,
            entry.mlkem768_pub,
            entry.mldsa65_pub.clone(),
            entry.last_webvh_seq,
        )
    };
    let before = pin();
    bob.send_receipts_to(alice).await;
    assert!(pin() == before);
    assert_eq!(bob.audit_count("\"send_receipt\""), 1);
    assert_eq!(bob.audit_count("ensure_peer"), 0);
}

/// Mallory is offline. Her receipts cost one attempt together, and Alice gets hers.
#[tokio::test]
async fn an_offline_peer_does_not_hold_up_the_receipts_of_others() {
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    let mallory = Agent::start("mallory", pair.did_port, &pair.logs).await;
    let relay = bob.daemon.relay_client.write().take();
    bob.add_with_log(&mallory).await;
    *bob.daemon.relay_client.write() = relay;

    let id = alice.send_text(bob, wire("work").with_receipt()).await.id;
    let now = bob.daemon.now_unix();
    let to_mallory = || {
        let id = MessageId::generate(true);
        PendingReceipt::new(id, &mallory.did, ReceiptStatus::Completed, now)
    };
    let receipts = std::iter::repeat_with(to_mallory).take(3).collect();
    bob.daemon.message_ledger.lock().add_receipts(receipts);
    bob.lease_one().await;
    bob.complete(id, None).await;

    bob.send_receipts_to(alice).await;
    assert_eq!(
        alice.receipt_status(id).await,
        Some(ReceiptStatus::Completed)
    );
    assert_eq!(bob.audit_count("\"send_receipt\""), 2);
    // None of them is due again at once.
    let mut ledger = bob.daemon.message_ledger.lock();
    assert!(ledger.due_receipts(bob.daemon.now_unix()).is_empty());
    assert_eq!(ledger.due_receipts(now + 3600).len(), 3);
}

/// The disk is full for a while. What Bob cannot store stays on the relay, and he gets all of it,
/// once and in order, as soon as he can.
#[tokio::test]
async fn mail_that_cannot_be_written_stays_on_the_relay() {
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    // The first one arrives in fragments.
    let long = "long ".repeat(2000);
    let texts = [long.as_str(), "second", "third"];
    for path in [wire, sealed] {
        assert_eq!(bob.on_relay().await, 0);
        for text in texts {
            alice.send_text(bob, path(text)).await;
        }
        let envelopes = bob.on_relay().await;
        bob.break_inbox(true);
        for _ in 0..3 {
            assert!(bob.take().await.is_empty());
            assert_eq!(bob.daemon.inbound_queue.lock().len(), 0);
            assert_eq!(bob.on_relay().await, envelopes);
        }
        bob.break_inbox(false);
        let got = bob.take().await;
        let got: Vec<_> = got.iter().map(|m| m.payload.as_slice()).collect();
        assert_eq!(got, texts.map(str::as_bytes));
        assert_eq!(bob.on_relay().await, 0);
        assert!(bob.take().await.is_empty());
        assert_eq!((bob.poison_count(), bob.audit_count("replay")), (0, 0));
    }
}

#[tokio::test]
async fn a_message_nobody_completes_becomes_a_dead_letter() {
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    let sent = alice.send_text(bob, wire("poison")).await.id;
    for delivery in 1..=MAX_DELIVERIES {
        let (id, _, count) = bob.lease_one().await;
        assert_eq!((id, count), (sent, delivery));
        bob.pass_time(LEASE_SECS);
    }
    assert!(bob.lease().await.is_empty());
    assert!(bob.peek(false).await.is_empty());
    assert!(bob.take().await.is_empty());
    assert_eq!(bob.audit_count("dead_letter"), 1);
    let dead = bob.peek(true).await;
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].contract.delivery_count, MAX_DELIVERIES);

    // Somebody repeats a call that ended the last lease.
    let repeated = bob.nack(sent, Some("its token")).await;
    assert!(matches!(
        repeated,
        AgentResponse::Nacked {
            dead_letter: true,
            ..
        }
    ));
    let nacked = bob.nack(sent, None).await;
    assert!(matches!(
        nacked,
        AgentResponse::Nacked {
            dead_letter: false,
            ..
        }
    ));
    let (_, token, count) = bob.lease_one().await;
    assert_eq!(count, 1);
    // Giving it back makes it available at once.
    bob.nack(sent, Some(&token)).await;
    assert_eq!(bob.lease_one().await.2, 2);
}

#[tokio::test]
async fn peeking_changes_nothing() {
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    let id = alice.send_text(bob, wire("look").with_receipt()).await.id;
    for _ in 0..2 {
        let peeked = bob.peek(false).await;
        assert_eq!(peeked.len(), 1);
        assert_eq!(peeked[0].contract.message_id, Some(id));
        assert_eq!(peeked[0].contract.delivery_count, 0);
        assert_eq!(peeked[0].contract.lease, None);
    }
    bob.send_receipts_to(alice).await;
    assert_eq!(alice.receipt_status(id).await, None);
    assert_eq!(bob.take_one().await.payload, b"look");
}

#[tokio::test]
async fn a_message_sent_twice_under_one_id_is_delivered_once() {
    let pair = connected(None).await;
    let (alice, bob) = (&pair.winner, &pair.loser);
    let id = MessageId::generate(false);
    let creds = PeerCredentials {
        pid: 0,
        uid: alice.daemon.daemon_uid,
        gid: 0,
    };
    let again = || async {
        let payload = Outbound::plain(b"twice");
        let did = bob.did.clone();
        let sent = alice
            .daemon
            .transmit(creds, did, id, payload, Some(false))
            .await;
        assert!(matches!(sent, AgentResponse::Sent { .. }), "{sent:?}");
        bob.poll().await;
    };
    again().await;
    again().await;
    let (leased, _, _) = bob.lease_one().await;
    assert_eq!(leased, id);
    bob.complete(id, None).await;
    again().await;
    assert!(bob.lease().await.is_empty());
    assert_eq!(bob.audit_count("\"duplicate\""), 2);
}

#[tokio::test]
async fn unknown_messages_cannot_be_settled() {
    let pair = connected(None).await;
    let id = MessageId::generate(false);
    let refused = |response| matches!(response, AgentResponse::Error { ref code, .. } if code == "unknown_message");
    assert!(refused(
        pair.loser.settle(id, None, Outcome::Completed).await
    ));
    assert!(refused(pair.loser.nack(id, None).await));
    let status = AgentOp::MessageStatus {
        message_id: Some(id),
    };
    assert!(refused(pair.loser.op(status).await));
}
