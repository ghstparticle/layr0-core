//! Per-peer receive, non-destructive inbox waiting, and session-preserving peer setup.
//!
//! These ops back `layr0 send`, `layr0 ask`, `layr0 wait`, and the MCP inbox watcher. A blocking
//! wait is kept separate from the destructive receive on purpose: [`AgentDaemon::op_wait_inbox`]
//! reports only who has mail, so a client killed while waiting never takes a message with it.
//!
//! The blocking-wait design follows `tincan wait` in Matt Van Horn's
//! [`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan).

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use base64::prelude::*;
use tokio::time::Instant as TokioInstant;

use layr0_core::crypto::sealed::SEALED_PQ_V1_RELAY_TYPE;
use layr0_core::protocol::wire::WIRE_VERSION_2;

use super::{AgentDaemon, PeerBookEntry};
use crate::agent::ops::{AgentResponse, PendingSender};
use crate::agent::policy::PolicyDecision;
use crate::agent::relay_http::RelayInboxEnvelope;
use crate::agent::socket::PeerCredentials;

/// Longest single `WaitInbox` call; clients loop for longer waits.
pub const MAX_WAIT_INBOX: Duration = Duration::from_secs(30);
/// How long a peek at the relay's sealed envelopes is reused.
const SEALED_PEEK_TTL: Duration = Duration::from_secs(3);
/// Sealed envelopes listed per peek. Payloads can be large, so this stays small.
const SEALED_PEEK_LIMIT: usize = 20;
/// Bound on senders tracked for arrival ordering.
const MAX_TRACKED_SENDERS: usize = 4096;
/// A session that carried inbound traffic this recently is reused as is. Past it, `EnsurePeer`
/// handshakes again, because a peer that restarted has lost its half of the session.
const SESSION_REUSE_WINDOW: Duration = Duration::from_secs(30);

struct Arrival {
    seq: u64,
    /// Last proof that the peer holds the current Wire v2 session.
    session_confirmed: Option<Instant>,
}

/// Arrival order of inbound messages, plus the last peek at undelivered sealed envelopes.
#[derive(Default)]
pub(super) struct InboxTracker {
    seq: u64,
    senders: HashMap<String, Arrival>,
    /// Senders of sealed envelopes still on the relay, one entry per envelope.
    sealed_waiting: Vec<String>,
    sealed_seen_ids: HashSet<String>,
    sealed_peeked_at: Option<Instant>,
}

impl InboxTracker {
    fn bump(&mut self, from_did: &str) {
        self.seq += 1;
        let seq = self.seq;
        if let Some(arrival) = self.senders.get_mut(from_did) {
            arrival.seq = seq;
            return;
        }
        if self.senders.len() >= MAX_TRACKED_SENDERS {
            let oldest = self
                .senders
                .iter()
                .min_by_key(|(_, a)| a.seq)
                .map(|(did, _)| did.clone());
            if let Some(did) = oldest {
                self.senders.remove(&did);
            }
        }
        self.senders.insert(
            from_did.to_string(),
            Arrival {
                seq,
                session_confirmed: None,
            },
        );
    }

    fn confirm_session(&mut self, from_did: &str) {
        if !self.senders.contains_key(from_did) {
            self.bump(from_did);
        }
        if let Some(arrival) = self.senders.get_mut(from_did) {
            arrival.session_confirmed = Some(Instant::now());
        }
    }

    fn session_is_fresh(&self, did: &str) -> bool {
        self.senders
            .get(did)
            .and_then(|a| a.session_confirmed)
            .is_some_and(|t| t.elapsed() < SESSION_REUSE_WINDOW)
    }

    /// Replace the peek with a fresh relay listing. Returns `true` if it held a new envelope.
    fn record_sealed_peek(&mut self, envelopes: Vec<RelayInboxEnvelope>) -> bool {
        let mut any_new = false;
        let mut ids = HashSet::with_capacity(envelopes.len());
        self.sealed_waiting.clear();
        for env in envelopes {
            if !self.sealed_seen_ids.contains(&env.id) {
                self.bump(&env.from);
                any_new = true;
            }
            ids.insert(env.id);
            self.sealed_waiting.push(env.from);
        }
        self.sealed_seen_ids = ids;
        self.sealed_peeked_at = Some(Instant::now());
        any_new
    }

    /// A receive may have consumed peeked envelopes: list again before reporting any.
    fn invalidate_sealed_peek(&mut self) {
        self.sealed_waiting.clear();
        self.sealed_peeked_at = None;
    }
}

impl AgentDaemon {
    /// Note a decrypted Wire v2 message that was just queued.
    pub(super) fn note_wire_arrival(&self, from_did: &str) {
        {
            let mut tracker = self.inbox_tracker.lock();
            tracker.bump(from_did);
            tracker.confirm_session(from_did);
        }
        self.inbox_notify.notify_waiters();
    }

    pub(super) fn invalidate_sealed_peek(&self) {
        self.inbox_tracker.lock().invalidate_sealed_peek();
    }

    /// Register `peer_did`, keeping a session that is known to be alive.
    ///
    /// `Connect` always replaces the session. That is wrong for a CLI that runs it before every
    /// message: anything the peer already encrypted under the old session would be lost.
    pub(super) async fn op_ensure_peer(
        &self,
        creds: PeerCredentials,
        peer_did: String,
        x25519_b64: String,
        mlkem768_b64: Option<String>,
        mldsa65_b64: Option<String>,
    ) -> AgentResponse {
        if let PolicyDecision::Denied(reason) | PolicyDecision::PendingApproval { reason, .. } =
            self.policy.evaluate_peer(&peer_did)
        {
            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                "ensure_peer",
                "denied_policy",
                Some(&reason),
            );
            return AgentResponse::Error {
                code: "policy_denied".to_string(),
                message: reason,
            };
        }

        let (known, peer_addr) = {
            let book = self.peers_by_did.lock();
            let entry = book.get(&peer_did);
            let known = entry
                .filter(|e| {
                    e.wire_version == WIRE_VERSION_2
                        && has_pins(
                            e,
                            &x25519_b64,
                            mlkem768_b64.as_deref(),
                            mldsa65_b64.as_deref(),
                        )
                })
                .map(|e| (e.peer_id, e.wire_version));
            (known, entry.and_then(|e| e.addr))
        };
        if let Some((peer_id, wire_version)) = known {
            if self.session_manager.is_session_upgraded(peer_id)
                && self.inbox_tracker.lock().session_is_fresh(&peer_did)
            {
                let _ = self.audit.record(
                    creds.pid,
                    creds.uid,
                    "ensure_peer",
                    "allowed",
                    Some(&format!("peer={peer_did} session=reused")),
                );
                return AgentResponse::Connected {
                    peer_did,
                    peer_id: peer_id.0,
                    wire_version,
                    session_ready: true,
                };
            }
            // Decrypt what the relay already holds before the old session goes away.
            let _ = self.poll_relay_inbox(true, None, None).await;
        }

        let resp = self
            .op_connect(
                creds,
                peer_did,
                x25519_b64,
                Vec::new(),
                peer_addr.map(|a| a.to_string()),
                mlkem768_b64,
                mldsa65_b64,
            )
            .await;
        if let AgentResponse::Connected {
            peer_did,
            session_ready: true,
            ..
        } = &resp
        {
            self.inbox_tracker.lock().confirm_session(peer_did);
        }
        resp
    }

    /// Wait until a sender has a message newer than `after_seq`, or until `timeout`.
    ///
    /// Nothing is consumed and no payload is returned. Senders denied by policy are left out.
    pub(super) async fn op_wait_inbox(
        &self,
        creds: PeerCredentials,
        from_did: Option<String>,
        after_seq: Option<u64>,
        timeout: Duration,
    ) -> AgentResponse {
        let _ = self
            .audit
            .record(creds.pid, creds.uid, "wait_inbox", "allowed", None);
        let deadline = TokioInstant::now() + timeout.min(MAX_WAIT_INBOX);
        loop {
            // Register for wakeups before looking, so an arrival in between is not missed.
            let arrived = self.inbox_notify.notified();
            tokio::pin!(arrived);
            arrived.as_mut().enable();

            self.peek_sealed_inbox().await;
            let (seq, pending) = self.pending_senders(from_did.as_deref());
            let ready = pending.iter().any(|p| p.last_seq > after_seq.unwrap_or(0));
            let now = TokioInstant::now();
            if ready || now >= deadline {
                return AgentResponse::Inbox { seq, pending };
            }
            let next_look = deadline.min(now + SEALED_PEEK_TTL);
            let _ = tokio::time::timeout_at(next_look, arrived).await;
        }
    }

    fn pending_senders(&self, from_did: Option<&str>) -> (u64, Vec<PendingSender>) {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for msg in self.inbound_queue.lock().iter() {
            *counts.entry(msg.from_did.clone()).or_default() += 1;
        }
        let mut tracker = self.inbox_tracker.lock();
        for from in &tracker.sealed_waiting {
            *counts.entry(from.clone()).or_default() += 1;
        }
        counts.retain(|did, _| {
            from_did.is_none_or(|want| want == did)
                && matches!(self.policy.evaluate_peer(did), PolicyDecision::Allowed)
        });
        let mut pending: Vec<PendingSender> = counts
            .into_iter()
            .map(|(from_did, count)| {
                // A sealed envelope received by another client reaches the queue without a peek.
                if !tracker.senders.contains_key(&from_did) {
                    tracker.bump(&from_did);
                }
                let last_seq = tracker.senders.get(&from_did).map_or(0, |a| a.seq);
                PendingSender {
                    from_did,
                    count,
                    last_seq,
                }
            })
            .collect();
        pending.sort_by_key(|p| p.last_seq);
        (tracker.seq, pending)
    }

    /// List sealed envelopes waiting on the relay without decrypting or acknowledging them.
    async fn peek_sealed_inbox(&self) {
        let is_fresh = |tracker: &InboxTracker| {
            tracker
                .sealed_peeked_at
                .is_some_and(|t| t.elapsed() < SEALED_PEEK_TTL)
        };
        if is_fresh(&self.inbox_tracker.lock()) {
            return;
        }
        // Serialized with receives, so a listing never reports envelopes consumed meanwhile.
        let _poll_guard = self.relay_poll_lock.lock().await;
        if is_fresh(&self.inbox_tracker.lock()) {
            return;
        }
        let Some(relay) = self.current_relay_client() else {
            return;
        };
        let page = relay
            .poll_messages_page(
                &self.identity,
                SEALED_PEEK_LIMIT,
                None,
                Some(SEALED_PQ_V1_RELAY_TYPE),
            )
            .await;
        let any_new = {
            let mut tracker = self.inbox_tracker.lock();
            match page {
                Ok(page) => {
                    let mut envelopes = page.messages;
                    envelopes.retain(|e| e.msg_type == SEALED_PQ_V1_RELAY_TYPE);
                    tracker.record_sealed_peek(envelopes)
                }
                Err(e) => {
                    tracing::debug!(error = %e, "sealed inbox peek failed");
                    tracker.sealed_peeked_at = Some(Instant::now());
                    false
                }
            }
        };
        if any_new {
            self.inbox_notify.notify_waiters();
        }
    }
}

/// `true` when `entry` already holds every key the caller supplied. Public keys only.
fn has_pins(
    entry: &PeerBookEntry,
    x25519_b64: &str,
    mlkem768_b64: Option<&str>,
    mldsa65_b64: Option<&str>,
) -> bool {
    let holds = |b64: &str, stored: Option<&[u8]>| {
        BASE64_STANDARD
            .decode(b64.trim())
            .is_ok_and(|raw| stored == Some(raw.as_slice()))
    };
    holds(x25519_b64, Some(entry.x25519_pub.as_bytes().as_slice()))
        && mlkem768_b64.is_none_or(|b| holds(b, entry.mlkem768_pub.as_ref().map(|k| k.as_slice())))
        && mldsa65_b64
            .is_none_or(|b| holds(b, entry.mldsa65_pub.as_ref().map(|k| k.as_bytes().as_ref())))
}
