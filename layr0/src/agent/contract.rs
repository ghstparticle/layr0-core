//! The message contract in the daemon: framing, leases, completion and signed receipts.
//!
//! `docs/message-contract.md` describes the protocol. Two rules keep receipts from multiplying:
//! a [`Frame::Receipt`] never enters the inbox, and only a message in the inbox can cause one.

use std::borrow::Cow;
use std::collections::{HashSet, VecDeque};
use std::fmt::Display;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use base64::prelude::*;
use chrono::Utc;
use layr0_core::identity::MlDsa65PublicKey;
use layr0_core::message::contract::{Frame, MessageId, FRAME_MAGIC};
use layr0_core::protocol::wire::WIRE_VERSION_2;
use layr0_core::routing::allowed_ips::PeerId;
use layr0_mcp::tools::resolve_peer_keys_with_evidence;
use layr0_sdk::peer_did::ValidatedPeerDid;
use layr0_sdk::receipt::{ReceiptError, ReceiptStatus, UnverifiedReceipt, VerifiedReceipt};

use super::inbox_store::{InboxStore, Refusal, StoredMessage};
use super::message_ledger::PendingReceipt;
use super::ops::{
    AgentResponse, DaemonInboxMessage, IdOrigin, InboxContract, Outcome, ReceiptAction,
    SentMessage, WebvhLogBundle,
};
use super::owner_auth::try_decode_authorized_message_v1;
use super::policy::PolicyDecision;
use super::socket::PeerCredentials;
use super::{
    sanitize_audit_token, AgentDaemon, PeerKeySource, PeerRefresh, PollDidFetchState,
    SenderKeyResolution,
};
use crate::custody::CustodyError;

/// How often the daemon looks for receipts to send when nothing wakes it.
pub(super) const RECEIPT_INTERVAL: Duration = Duration::from_secs(5);
/// Received receipts that wait for verification, from all peers and from one. Further ones are
/// dropped. Each was parsed from at most [`layr0_sdk::receipt::MAX_RECEIPT_JSON_BYTES`].
const MAX_UNVERIFIED: usize = 256;
pub(super) const MAX_UNVERIFIED_PER_PEER: usize = 64;
/// Wait before the keys of a signer are looked up again, and how often that is tried.
const KEY_RETRY: Duration = Duration::from_secs(30);
const MAX_KEY_TRIES: u32 = 10;
const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1000;

/// What `op_send` transmits.
#[derive(Clone, Copy)]
pub(super) enum Outbound<'a> {
    Message {
        payload: &'a [u8],
        in_reply_to: Option<MessageId>,
        request_receipt: bool,
    },
    /// A signed record. It cannot ask for a receipt.
    Receipt(&'a str),
}

impl<'a> Outbound<'a> {
    pub(super) fn plain(payload: &'a [u8]) -> Self {
        Self::Message {
            payload,
            in_reply_to: None,
            request_receipt: false,
        }
    }

    /// Bytes given by the caller, without the frame.
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Message { payload, .. } => payload.len(),
            Self::Receipt(record) => record.len(),
        }
    }

    fn requests_receipt(&self) -> bool {
        matches!(self, Self::Message { request_receipt, .. } if *request_receipt)
    }
}

/// A receipt for a message we did send to `from_did`. Nobody has checked its signature yet.
pub(super) struct ReceivedReceipt {
    from_did: String,
    receipt: UnverifiedReceipt,
    tries: u32,
    not_before: Instant,
}

pub(super) type ReceivedReceipts = VecDeque<ReceivedReceipt>;

/// A decrypted payload, taken out of its frame.
pub(super) struct Unframed {
    pub(super) id: MessageId,
    pub(super) takes_receipts: bool,
    pub(super) message: DaemonInboxMessage,
}

/// A message that a Wire v2 session decrypted, whose file could not be written. The session does
/// not decrypt it twice, so it waits here until the file can be written.
pub(super) struct UnstoredMessage {
    unframed: Unframed,
    /// The envelopes it came in. They stay on the relay as long as it waits.
    envelope_ids: Vec<String>,
}

/// Why a decrypted message did not reach the inbox.
pub(super) enum NotReceived {
    Refused(&'static str),
    /// Its file could not be written. Only for a message from the relay.
    Unstored(Box<Unframed>),
}

fn refused(code: &str, message: impl Into<String>) -> AgentResponse {
    AgentResponse::Error {
        code: code.to_string(),
        message: message.into(),
    }
}

impl AgentDaemon {
    pub(super) fn now_unix(&self) -> u64 {
        self.clock.now().max(0) as u64
    }

    // --- Sending ---------------------------------------------------------------------------

    /// Send, and remember the message so that a receipt for it is recognized.
    pub(super) async fn op_send(
        &self,
        creds: PeerCredentials,
        peer_did: String,
        outbound: Outbound<'_>,
        sealed: Option<bool>,
    ) -> AgentResponse {
        let id = MessageId::generate(outbound.requests_receipt());
        let is_message = matches!(outbound, Outbound::Message { .. });
        if is_message {
            // Before sending, so that the receipt cannot be faster than this note.
            self.message_ledger.lock().add_sent(SentMessage {
                message_id: id,
                peer_did: peer_did.clone(),
                sent_at: self.now_unix(),
                receipt_requested: outbound.requests_receipt(),
                receipt: None,
            });
        }
        let response = self.transmit(creds, peer_did, id, outbound, sealed).await;
        if is_message && !matches!(response, AgentResponse::Sent { .. }) {
            self.message_ledger.lock().forget_sent(id);
        }
        response
    }

    /// Whether the session with a peer negotiated the contract. Remembered for sealed mail.
    pub(super) fn session_contract(&self, did: &str, peer_id: PeerId) -> bool {
        let has_contract = self.session_manager.session_has_message_contract(peer_id);
        self.message_ledger.lock().set_contract(did, has_contract);
        has_contract
    }

    /// The bytes to encrypt for a Wire v2 session.
    pub(super) fn wire_plaintext<'a>(
        id: MessageId,
        outbound: Outbound<'a>,
        has_contract: bool,
    ) -> Result<Cow<'a, [u8]>, Box<AgentResponse>> {
        match outbound {
            Outbound::Receipt(record) if has_contract => {
                Ok(Frame::Receipt(record.as_bytes()).encode().into())
            }
            Outbound::Receipt(_) => Err(Box::new(refused(
                "receipt_unsupported",
                "the peer does not understand receipts",
            ))),
            Outbound::Message {
                payload,
                in_reply_to,
                ..
            } if has_contract => {
                let frame = Frame::Message {
                    id,
                    in_reply_to,
                    payload,
                };
                Ok(frame.encode().into())
            }
            Outbound::Message { payload, .. } => bare_plaintext(payload),
        }
    }

    /// The bytes to encrypt in a sealed envelope with `msg_id` = `id`. The envelope carries the
    /// id and the wish for a receipt itself, so only a reply to a peer that can read it needs a
    /// frame.
    pub(super) fn sealed_plaintext<'a>(
        id: MessageId,
        outbound: Outbound<'a>,
        has_contract: bool,
    ) -> Result<Cow<'a, [u8]>, Box<AgentResponse>> {
        match outbound {
            Outbound::Message {
                payload,
                in_reply_to: None,
                ..
            } => bare_plaintext(payload),
            _ => Self::wire_plaintext(id, outbound, has_contract),
        }
    }

    // --- Receiving -------------------------------------------------------------------------

    /// Take a decrypted payload out of its frame. `None` if it was a receipt, which is kept for
    /// verification or rejected, and never reaches the inbox.
    ///
    /// `sealed_id` is the signed `msg_id` of an envelope. `packet` is the last packet of a Wire v2
    /// message, which gives a message without an id one.
    pub(super) fn unframe(
        &self,
        from_did: &str,
        self_did: &str,
        plaintext: Vec<u8>,
        sealed_id: Option<MessageId>,
        packet: &[u8],
    ) -> Result<Option<Unframed>, &'static str> {
        let frame = Frame::decode(&plaintext).map_err(|_| "malformed message frame")?;
        let contract = |id_origin, in_reply_to, receipt_requested| InboxContract {
            id_origin,
            in_reply_to,
            receipt_requested,
            ..InboxContract::default()
        };
        let wants_receipt =
            |id: MessageId| id.sender_contract().is_some_and(|c| c.receipt_requested);
        let (id, takes_receipts, contract, payload) = match frame {
            Some(Frame::Receipt(_)) if sealed_id.is_some() => {
                return Err("receipt in a sealed envelope");
            }
            Some(Frame::Receipt(record)) => {
                self.keep_unverified(from_did, record);
                return Ok(None);
            }
            Some(Frame::Message { id, .. }) if sealed_id.is_some_and(|signed| signed != id) => {
                return Err("message frame does not belong to its envelope");
            }
            Some(Frame::Message {
                id,
                in_reply_to,
                payload,
            }) => {
                let contract = contract(IdOrigin::Sender, in_reply_to, wants_receipt(id));
                (id, true, contract, payload.to_vec())
            }
            None => match sealed_id {
                Some(id) => {
                    let contract = contract(IdOrigin::Sender, None, wants_receipt(id));
                    (id, id.sender_contract().is_some(), contract, plaintext)
                }
                None => {
                    let id = MessageId::local(from_did, self_did, packet);
                    (id, false, contract(IdOrigin::Local, None, false), plaintext)
                }
            },
        };
        self.message_ledger
            .lock()
            .set_contract(from_did, takes_receipts);
        Ok(Some(Unframed {
            id,
            takes_receipts,
            message: DaemonInboxMessage {
                from_did: from_did.to_string(),
                payload,
                received_at: Utc::now().to_rfc3339(),
                wire_version: WIRE_VERSION_2,
                sealed: sealed_id.is_some(),
                owner_auth_json: None,
                contract,
            },
        }))
    }

    /// Put a message into the inbox. `None` if it is there already or was completed before. An
    /// error if its file could not be written and it may not stay in memory without one.
    pub(super) fn store_message(
        &self,
        inbox: &mut InboxStore,
        unframed: &Unframed,
        may_stay_in_memory: bool,
    ) -> Result<Option<MessageId>, CustodyError> {
        let (id, message) = (unframed.id, &unframed.message);
        let from_did = message.from_did.as_str();
        let is_done = self.message_ledger.lock().is_done(id, Some(from_did));
        let stored = if is_done {
            None
        } else {
            let takes_receipts = unframed.takes_receipts;
            inbox.push(id, message.clone(), takes_receipts, may_stay_in_memory)?
        };
        if stored.is_none() {
            let from = sanitize_audit_token(from_did, 160);
            let _ = self.audit.record(
                0,
                self.daemon_uid,
                "receive",
                "duplicate",
                Some(&format!("from={from} message_id={id}")),
            );
        }
        Ok(stored)
    }

    /// Queue a message that a Wire v2 session decrypted. One from direct UDP has no other copy, so
    /// it replaces an old message if the inbox is full, and stays in memory if it cannot be written.
    pub(super) async fn receive_wire_message(
        &self,
        from_did: &str,
        peer_id: PeerId,
        plaintext: Vec<u8>,
        packet: &[u8],
        is_relayed: bool,
    ) -> Result<(), NotReceived> {
        let self_did = self.did().await;
        let unframed = self
            .unframe(from_did, &self_did, plaintext, None, packet)
            .map_err(NotReceived::Refused)?;
        let Some(mut unframed) = unframed else {
            // It proves that the peer is alive, like a confirmation.
            self.note_session_confirmed(from_did);
            return Ok(());
        };
        unframed.message.wire_version = self
            .session_manager
            .session_wire_version(peer_id)
            .unwrap_or(WIRE_VERSION_2);
        let stored = {
            let mut inbox = self.inbound_queue.lock();
            if !is_relayed && !inbox.make_room() {
                return Err(NotReceived::Refused(
                    "the inbox is full of leased messages and dead letters",
                ));
            }
            self.store_message(&mut inbox, &unframed, !is_relayed)
        };
        match stored {
            Ok(Some(_)) => self.note_wire_arrival(from_did),
            Ok(None) => {}
            Err(e) => {
                tracing::error!(error = %e, "cannot store a message; it stays on the relay");
                return Err(NotReceived::Unstored(Box::new(unframed)));
            }
        }
        Ok(())
    }

    /// Keep a message whose file could not be written. There is never more than one: no further
    /// message is read before [`Self::store_held_message`] succeeds, and `relay_poll_lock` allows
    /// one reader.
    pub(super) fn hold_message(&self, unframed: Unframed, envelope_ids: Vec<String>) {
        *self.unstored_message.lock() = Some(UnstoredMessage {
            unframed,
            envelope_ids,
        });
    }

    /// Try again to write the message that waits for its file, and acknowledge its envelopes.
    /// `false` if it still waits, so that no further message may be read.
    pub(super) fn store_held_message(&self, pending_acks: &mut Vec<String>) -> bool {
        let mut slot = self.unstored_message.lock();
        let Some(held) = slot.take() else {
            return true;
        };
        let stored = {
            let mut inbox = self.inbound_queue.lock();
            self.store_message(&mut inbox, &held.unframed, false)
        };
        match stored {
            Ok(stored) => {
                drop(slot);
                if stored.is_some() {
                    self.note_wire_arrival(&held.unframed.message.from_did);
                }
                for id in held.envelope_ids {
                    Self::push_pending_ack(pending_acks, id);
                }
                true
            }
            Err(e) => {
                tracing::error!(error = %e, "still cannot store a message; it stays on the relay");
                *slot = Some(held);
                false
            }
        }
    }

    /// End leases that ran out and announce the messages that wait again.
    pub(super) fn expire_message_leases(&self) {
        let expired = self.inbound_queue.lock().expire(self.now_unix());
        for id in expired.dead {
            let _ = self.audit.record(
                0,
                self.daemon_uid,
                "lease_inbox",
                "dead_letter",
                Some(&format!("message_id={id}")),
            );
        }
        for did in expired.requeued_from {
            self.note_redelivery(&did);
        }
    }

    /// Fetch what the relay holds, and drop messages from peers the policy denies by now.
    /// An error only if there is nothing to hand out either.
    pub(super) async fn refill_inbox(
        &self,
        creds: PeerCredentials,
        op_name: &str,
        from_did: Option<&str>,
        limit: usize,
    ) -> Result<(), Box<AgentResponse>> {
        self.expire_message_leases();
        if self.current_relay_client().is_some() {
            let polled = self.poll_relay_inbox(true, Some(limit), from_did).await;
            self.invalidate_sealed_peek();
            if let Err(e) = polled {
                if self.inbound_queue.lock().waiting_from(from_did) == 0 {
                    let message = e.to_string();
                    self.audit_op(&creds, op_name, "error", &message);
                    return Err(Box::new(refused("relay_recv_failed", message)));
                }
                tracing::warn!(error = %e, "relay poll failed; draining already-buffered messages");
            }
        }
        let denied = self
            .inbound_queue
            .lock()
            .drop_denied(|did| matches!(self.evaluate_peer(did), PolicyDecision::Allowed));
        for did in denied {
            let detail = format!(
                "from={} reason=sender denied by allowed_peers",
                sanitize_audit_token(&did, 160)
            );
            self.audit_op(&creds, op_name, "denied_policy", &detail);
        }
        Ok(())
    }

    fn audit_op(&self, creds: &PeerCredentials, op: &str, decision: &str, detail: &str) {
        let _ = self
            .audit
            .record(creds.pid, creds.uid, op, decision, Some(detail));
    }

    fn received(
        &self,
        creds: &PeerCredentials,
        op: &str,
        messages: Vec<DaemonInboxMessage>,
    ) -> AgentResponse {
        self.audit_op(creds, op, "allowed", &format!("count={}", messages.len()));
        AgentResponse::Received { messages }
    }

    /// Hand out messages for good, all of them or only those sent by `from_did`.
    pub(super) async fn op_recv(
        &self,
        creds: PeerCredentials,
        from_did: Option<&str>,
        max_messages: Option<usize>,
    ) -> AgentResponse {
        let op = if from_did.is_some() {
            "recv_from"
        } else {
            "recv"
        };
        let limit = max_messages.unwrap_or(DEFAULT_LIMIT).min(MAX_LIMIT);
        if let Err(response) = self.refill_inbox(creds, op, from_did, limit).await {
            return *response;
        }
        let taken = self.inbound_queue.lock().take(from_did, limit);
        if !self.revoked.load(Ordering::SeqCst) {
            let now = self.now_unix();
            let receipts: Vec<_> = taken
                .iter()
                .filter(|m| m.wants_receipt())
                .map(|m| PendingReceipt::new(m.id(), m.sender(), ReceiptStatus::Delivered, now))
                .collect();
            if !receipts.is_empty() {
                self.message_ledger.lock().add_receipts(receipts);
                self.receipt_notify.notify_one();
            }
        }
        let mut messages = Vec::with_capacity(taken.len());
        for message in taken {
            messages.push(self.check_owner(message).await);
        }
        self.received(&creds, op, messages)
    }

    async fn check_owner(&self, message: StoredMessage) -> DaemonInboxMessage {
        if message.owner_checked {
            message.into_message()
        } else {
            self.verify_inbound_owner_auth(message.into_message()).await
        }
    }

    pub(super) async fn op_lease_inbox(
        &self,
        creds: PeerCredentials,
        from_did: Option<&str>,
        max_messages: Option<usize>,
        lease_secs: u64,
    ) -> AgentResponse {
        const OP: &str = "lease_inbox";
        let limit = max_messages.unwrap_or(DEFAULT_LIMIT).min(MAX_LIMIT);
        if let Err(response) = self.refill_inbox(creds, OP, from_did, limit).await {
            return *response;
        }
        // The lease comes first: while the owner check waits for the network, nobody else can
        // get the message and check its single-use approval a second time.
        let now = self.now_unix();
        let leased = self
            .inbound_queue
            .lock()
            .lease(from_did, limit, lease_secs, now);
        let mut messages = Vec::with_capacity(leased.len());
        for message in leased {
            let (id, is_checked) = (message.id(), message.owner_checked);
            let checked = self.check_owner(message).await;
            if !is_checked && checked.owner_auth_json.is_some() {
                self.inbound_queue.lock().keep_owner_check(id, &checked);
            }
            messages.push(checked);
        }
        self.received(&creds, OP, messages)
    }

    pub(super) async fn op_peek_inbox(
        &self,
        creds: PeerCredentials,
        from_did: Option<&str>,
        max_messages: Option<usize>,
        dead_letters: bool,
    ) -> AgentResponse {
        const OP: &str = "peek_inbox";
        let limit = max_messages.unwrap_or(DEFAULT_LIMIT).min(MAX_LIMIT);
        if let Err(response) = self.refill_inbox(creds, OP, from_did, limit).await {
            return *response;
        }
        let peeked = self
            .inbound_queue
            .lock()
            .peek(from_did, limit, dead_letters);
        let messages = peeked
            .into_iter()
            .map(|message| {
                let is_checked = message.owner_checked;
                let mut message = message.into_message();
                if !is_checked {
                    mark_owner_unchecked(&mut message);
                }
                message
            })
            .collect();
        self.received(&creds, OP, messages)
    }

    fn refuse_settling(
        &self,
        creds: &PeerCredentials,
        op: &str,
        id: MessageId,
        refusal: Refusal,
    ) -> AgentResponse {
        let (code, message) = match refusal {
            Refusal::Unknown => (
                "unknown_message",
                format!("no message {id} is waiting or leased"),
            ),
            Refusal::LeaseLost => (
                "lease_lost",
                format!("the lease on {id} ran out and somebody else holds the message now"),
            ),
        };
        self.audit_op(creds, op, code, &format!("message_id={id}"));
        refused(code, message)
    }

    pub(super) fn op_complete_message(
        &self,
        creds: PeerCredentials,
        id: MessageId,
        lease_token: Option<&str>,
        outcome: Outcome,
        receipt: Option<bool>,
    ) -> AgentResponse {
        const OP: &str = "complete_message";
        self.expire_message_leases();
        let completed = |already_completed, receipt| {
            self.audit_op(
                &creds,
                OP,
                "allowed",
                &format!("message_id={id} repeated={already_completed}"),
            );
            AgentResponse::Completed {
                message_id: id,
                already_completed,
                receipt,
            }
        };
        // Held to the end: of two callers, the second finds the message completed.
        let mut inbox = self.inbound_queue.lock();
        let message = match inbox.check(id, lease_token) {
            Ok(message) => message,
            Err(Refusal::Unknown) if self.message_ledger.lock().is_done(id, None) => {
                return completed(true, ReceiptAction::NotSent);
            }
            Err(refusal) => return self.refuse_settling(&creds, OP, id, refusal),
        };
        let action = if !receipt.unwrap_or(message.wants_receipt()) {
            ReceiptAction::NotSent
        } else if message.takes_receipts && !self.revoked.load(Ordering::SeqCst) {
            ReceiptAction::Queued
        } else {
            ReceiptAction::UnsupportedByPeer
        };
        let now = self.now_unix();
        let pending = (action == ReceiptAction::Queued)
            .then(|| PendingReceipt::new(id, message.sender(), outcome.into(), now));
        // The ledger goes first. After a crash in between, the message is found completed below
        // when it is loaded, not delivered again.
        let recorded = self
            .message_ledger
            .lock()
            .complete(id, message.sender(), pending, now);
        if let Err(e) = recorded {
            self.audit_op(&creds, OP, "error", &e.to_string());
            return refused(
                "persistence_failed",
                format!("the message was not completed: {e}"),
            );
        }
        inbox.remove(id);
        drop(inbox);
        if action == ReceiptAction::Queued {
            self.receipt_notify.notify_one();
        }
        completed(false, action)
    }

    pub(super) fn op_nack_message(
        &self,
        creds: PeerCredentials,
        id: MessageId,
        lease_token: Option<&str>,
    ) -> AgentResponse {
        const OP: &str = "nack_message";
        self.expire_message_leases();
        let nacked = self.inbound_queue.lock().nack(id, lease_token);
        let requeued_from = match nacked {
            Ok(from) => from,
            Err(refusal) => return self.refuse_settling(&creds, OP, id, refusal),
        };
        self.audit_op(&creds, OP, "allowed", &format!("message_id={id}"));
        if let Some(did) = &requeued_from {
            self.note_redelivery(did);
        }
        AgentResponse::Nacked {
            message_id: id,
            dead_letter: requeued_from.is_none(),
        }
    }

    pub(super) async fn op_message_status(
        &self,
        creds: PeerCredentials,
        id: Option<MessageId>,
    ) -> AgentResponse {
        const OP: &str = "message_status";
        self.verify_received_receipts().await;
        let mut messages = self.message_ledger.lock().sent(id);
        messages.truncate(DEFAULT_LIMIT);
        if let (Some(id), true) = (id, messages.is_empty()) {
            self.audit_op(&creds, OP, "unknown_message", &format!("message_id={id}"));
            return refused(
                "unknown_message",
                format!("this daemon has no record of sending {id}"),
            );
        }
        self.audit_op(&creds, OP, "allowed", &format!("count={}", messages.len()));
        AgentResponse::MessageStatus { messages }
    }

    // --- Receipts --------------------------------------------------------------------------

    fn audit_received_receipt(&self, from_did: &str, decision: &str) {
        let from = sanitize_audit_token(from_did, 160);
        let _ = self.audit.record(
            0,
            self.daemon_uid,
            "receive",
            decision,
            Some(&format!("from={from}")),
        );
    }

    fn reject_receipt(&self, from_did: &str, reason: &dyn Display) {
        tracing::warn!(%reason, "rejected a receipt");
        self.audit_received_receipt(from_did, "receipt_rejected");
    }

    /// Queue a receipt for verification, if it is well-formed and about a message that we sent to
    /// this peer. The size limit is checked before anything is copied.
    fn keep_unverified(&self, from_did: &str, record: &[u8]) {
        let receipt = match UnverifiedReceipt::parse(record) {
            Ok(receipt) => receipt,
            Err(e) => return self.reject_receipt(from_did, &e),
        };
        let is_ours = self
            .message_ledger
            .lock()
            .is_sent_to(receipt.claimed_message(), from_did);
        if !is_ours {
            return self.reject_receipt(from_did, &ReceiptError::WrongSender);
        }
        self.enqueue_receipt(ReceivedReceipt {
            from_did: from_did.to_string(),
            receipt,
            tries: 0,
            not_before: Instant::now(),
        });
        self.receipt_notify.notify_one();
    }

    /// The only way into the queue, for new receipts and for those that are tried again.
    fn enqueue_receipt(&self, received: ReceivedReceipt) {
        let mut waiting = self.received_receipts.lock();
        let is_same_peer = |r: &&ReceivedReceipt| r.from_did == received.from_did;
        if waiting.len() < MAX_UNVERIFIED
            && waiting.iter().filter(is_same_peer).count() < MAX_UNVERIFIED_PER_PEER
        {
            waiting.push_back(received);
            return;
        }
        drop(waiting);
        self.reject_receipt(
            &received.from_did,
            &"too many receipts wait for verification",
        );
    }

    /// One pass of the background task: check receipts that came in, send those that are due.
    pub(super) async fn run_receipts(&self) {
        self.verify_received_receipts().await;
        self.send_due_receipts().await;
    }

    async fn verify_received_receipts(&self) {
        let now = Instant::now();
        let ready = {
            let mut waiting = self.received_receipts.lock();
            let (ready, later): (ReceivedReceipts, _) =
                waiting.drain(..).partition(|r| r.not_before <= now);
            *waiting = later;
            ready
        };
        for mut received in ready {
            match self.verify_receipt(&received).await {
                Ok(verified) => {
                    let is_news = self.message_ledger.lock().apply_receipt(&verified);
                    let decision = if is_news {
                        "receipt_verified"
                    } else {
                        "receipt_repeated"
                    };
                    self.audit_received_receipt(&received.from_did, decision);
                }
                Err(None) if received.tries < MAX_KEY_TRIES => {
                    received.tries += 1;
                    received.not_before = now + KEY_RETRY;
                    self.enqueue_receipt(received);
                }
                Err(None) => self.reject_receipt(
                    &received.from_did,
                    &"no current key of the signer is available",
                ),
                Err(Some(e)) => self.reject_receipt(&received.from_did, &e),
            }
        }
    }

    /// Verify a receipt against the current ML-DSA-65 key of the peer that sent it. `Err(None)`
    /// if the key cannot be determined now.
    async fn verify_receipt(
        &self,
        received: &ReceivedReceipt,
    ) -> Result<VerifiedReceipt, Option<ReceiptError>> {
        let did = received.from_did.as_str();
        let self_did = self.did().await;
        let now = self.now_unix();
        let check = |keys: &[MlDsa65PublicKey]| {
            let keys: Vec<_> = keys.iter().map(|k| *k.as_bytes()).collect();
            received.receipt.verify(did, &keys, &self_did, now)
        };
        let refused = |reason: &str| Err(Some(ReceiptError::BadSignature(reason.into())));

        let mut fetches = PollDidFetchState::default();
        // One look at the DID log is enough, now or a moment ago.
        let mut refresh = self.recent_refresh(did);
        if refresh.is_none() && self.pinned_peer_is_stale(did) {
            // Notices a revoked key. If the log cannot be read, the pin still counts.
            refresh = Some(self.refresh_pinned_peer(did, &mut fetches).await);
        }
        if let Some(PeerRefresh::Rejected(reason)) = refresh {
            return refused(reason);
        }
        let Some(pinned) = self.pinned_signing_key(did) else {
            return match self.resolve_sender_mldsa65_keys(did, &mut fetches).await {
                SenderKeyResolution::Keys { keys, .. } => check(&keys).map_err(Some),
                SenderKeyResolution::UntrustedOrInvalid(reason) => refused(reason),
                _ => Err(None),
            };
        };
        match check(&[pinned]) {
            Err(ReceiptError::BadSignature(_)) if self.follows_did_log(did) => {
                // The peer may have rotated its key since we pinned it.
                let refresh = match refresh {
                    Some(known) => known,
                    None => self.refresh_pinned_peer(did, &mut fetches).await,
                };
                match refresh {
                    PeerRefresh::Current(keys) => check(&keys).map_err(Some),
                    PeerRefresh::Rejected(reason) => refused(reason),
                    PeerRefresh::Later => Err(None),
                }
            }
            verdict => verdict.map_err(Some),
        }
    }

    async fn send_due_receipts(&self) {
        if self.revoked.load(Ordering::SeqCst) {
            return;
        }
        let due = self.message_ledger.lock().due_receipts(self.now_unix());
        // A peer that cannot be reached costs one attempt, not one for each of its receipts.
        let mut unreachable = HashSet::new();
        for receipt in due {
            let is_settled =
                !unreachable.contains(&receipt.to_did) && self.send_receipt(&receipt).await;
            if !is_settled {
                unreachable.insert(receipt.to_did.clone());
            }
            let mut ledger = self.message_ledger.lock();
            if is_settled {
                ledger.drop_receipt(&receipt);
            } else {
                ledger.retry_receipt(&receipt, self.now_unix());
            }
        }
    }

    /// Sign a receipt and send it. `false` if it should be tried again.
    ///
    /// It goes over a Wire v2 session only. In a sealed envelope it would look like mail to the
    /// peer until somebody opens it, and wake its agent for nothing.
    async fn send_receipt(&self, receipt: &PendingReceipt) -> bool {
        let creds = PeerCredentials {
            pid: std::process::id() as i32,
            uid: self.daemon_uid,
            gid: 0,
        };
        let did = &receipt.to_did;
        let detail = format!(
            "peer={} message_id={} status={}",
            sanitize_audit_token(did, 160),
            receipt.id,
            receipt.status
        );
        let audit = |decision: &str| self.audit_op(&creds, "send_receipt", decision, &detail);
        if self.is_blocklisted(did) || !matches!(self.evaluate_peer(did), PolicyDecision::Allowed) {
            audit("denied_policy");
            return true;
        }
        let signed = self.identity.read().await.sign_receipt(
            receipt.id,
            receipt.status,
            receipt.timestamp,
            did,
        );
        let record = match signed {
            Ok(record) => record,
            Err(e) => {
                tracing::error!(error = %e, "cannot sign a receipt");
                audit("error");
                return true;
            }
        };
        if !self.has_fresh_session(did) {
            self.reach_peer(creds, did).await;
        }
        let sent = self
            .op_send(creds, did.clone(), Outbound::Receipt(&record), Some(false))
            .await;
        match sent {
            AgentResponse::Sent { .. } => {
                audit("allowed");
                true
            }
            AgentResponse::Error { code, .. } if code == "receipt_unsupported" => {
                audit("unsupported_by_peer");
                true
            }
            _ => {
                audit("deferred");
                false
            }
        }
    }

    /// Register a peer under the keys in its DID log, as `layr0 send` does before each message.
    /// On failure the keys we already have are used, and so are keys that the owner pinned by hand.
    async fn reach_peer(&self, creds: PeerCredentials, did: &str) {
        let is_pinned_by_hand = self
            .peers_by_did
            .lock()
            .get(did)
            .is_some_and(|e| e.key_source == PeerKeySource::Manual);
        if is_pinned_by_hand {
            return;
        }
        let Ok(peer) = ValidatedPeerDid::parse(did) else {
            return;
        };
        let no_pins = serde_json::json!({});
        let insecure = self.allow_insecure_local_relay;
        let bundle = |log: layr0_mcp::tools::FetchedWebvhLog| WebvhLogBundle {
            did_jsonl: log.did_jsonl,
            witness_json: log.witness_json,
        };
        match resolve_peer_keys_with_evidence(&peer, &no_pins, insecure, &self.egress).await {
            Ok(keys) => {
                self.op_ensure_peer(
                    creds,
                    did.to_string(),
                    BASE64_STANDARD.encode(keys.x25519),
                    keys.mlkem768_b64,
                    keys.mldsa65_b64,
                    keys.webvh_log.map(bundle),
                )
                .await;
            }
            Err(e) => {
                if let Some(log) = e.disabling_webvh_log {
                    self.op_observe_webvh_log(creds, did.to_string(), bundle(log))
                        .await;
                }
            }
        }
    }
}

/// A payload for a peer that knows no frames. It must not be mistaken for one.
fn bare_plaintext(payload: &[u8]) -> Result<Cow<'_, [u8]>, Box<AgentResponse>> {
    if payload.starts_with(FRAME_MAGIC) {
        return Err(Box::new(refused(
            "invalid_payload",
            "the payload starts with bytes that are reserved for message frames",
        )));
    }
    Ok(payload.into())
}

/// Show an owner-authorized message without consuming its single-use approval.
fn mark_owner_unchecked(message: &mut DaemonInboxMessage) {
    let (code, error) = match try_decode_authorized_message_v1(&message.payload) {
        Ok(None) => return,
        Ok(Some(decoded)) => {
            message.payload = decoded.inner_payload;
            (
                "NOT_CHECKED".to_string(),
                "a peek does not check owner records; receive or lease the message".to_string(),
            )
        }
        Err((code, reason)) => (code.to_string(), sanitize_audit_token(&reason, 256)),
    };
    let result = serde_json::json!({ "valid": false, "error_code": code, "error": error });
    message.owner_auth_json = Some(result.to_string());
}
