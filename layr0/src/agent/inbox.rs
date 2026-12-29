//! Per-peer receive, non-destructive inbox waiting, and session-preserving peer setup.
//!
//! These ops back `layr0 send`, `layr0 ask`, `layr0 wait`, and the MCP inbox watcher. A blocking
//! wait is kept separate from the destructive receive on purpose: [`AgentDaemon::op_wait_inbox`]
//! reports only who has mail, so a client killed while waiting never takes a message with it.
//!
//! The blocking-wait design follows `tincan wait` in Matt Van Horn's
//! [`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use base64::prelude::*;
use tokio::time::Instant as TokioInstant;

use layr0_core::crypto::pq::validate_encapsulation_key;
use layr0_core::crypto::sealed::SEALED_PQ_V1_RELAY_TYPE;
use layr0_core::identity::MlDsa65PublicKey;
use layr0_core::protocol::wire::WIRE_VERSION_2;
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::types::SessionState;
use layr0_sdk::peer_did::ValidatedPeerDid;

use super::webvh_tips::{TipUpdateOptions, WebvhTipError};
use super::{
    resolve_next_webvh_pin, AgentDaemon, PeerBookEntry, PeerKeySource, PersistedPeerBookEntry,
};
use crate::agent::ops::{AgentResponse, PendingSender, WebvhLogBundle};
use crate::agent::policy::PolicyDecision;
use crate::agent::relay_http::{RelayMessagesPage, MAX_RELAY_POLL_BATCH};
use crate::agent::socket::PeerCredentials;
use crate::custody::AtomicWriteError;

/// Longest single `WaitInbox` call; clients loop for longer waits.
pub const MAX_WAIT_INBOX: Duration = Duration::from_secs(30);
/// How long a peek at the relay's sealed envelopes is reused.
const SEALED_PEEK_TTL: Duration = Duration::from_secs(3);
/// Relay pages read per peek. The next peek goes on from there, so mail behind more pages than
/// this is reported late, not never.
const SEALED_PEEK_MAX_PAGES: usize = 10;
/// No further page is requested once a peek has taken this long, because receives wait for it.
const SEALED_PEEK_BUDGET: Duration = Duration::from_secs(5);
/// How often a finished listing starts over, to drop expired envelopes and to recover from a
/// relay that lost its database and numbers messages from the start again.
const SEALED_RELIST_INTERVAL: Duration = Duration::from_secs(300);
/// Bound on sealed envelopes remembered, four times the relay's default inbox depth.
const MAX_TRACKED_ENVELOPES: usize = 4096;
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

/// Arrival order of inbound messages, plus the undelivered sealed envelopes on the relay.
#[derive(Default)]
pub(super) struct InboxTracker {
    seq: u64,
    senders: HashMap<String, Arrival>,
    sealed: SealedListing,
}

/// A listing of the relay's sealed envelopes, built up page by page over several peeks.
///
/// Envelopes of senders the policy denies are paged past and not remembered. The local blocklist
/// belongs to the clients, which apply it to the answer. So that a blocked sender cannot crowd
/// others out of that answer, there is no limit on it below `MAX_TRACKED_ENVELOPES`.
#[derive(Default)]
struct SealedListing {
    relay_url: String,
    /// Envelopes by relay message id.
    envelopes: HashMap<String, SealedEnvelope>,
    /// Last envelope id read. The next page starts after it.
    after_id: Option<String>,
    /// Number of the current pass over the relay's inbox.
    pass: u64,
    pass_started_at: Option<Instant>,
    /// The current pass has reached the end of the inbox.
    complete: bool,
    peeked_at: Option<Instant>,
}

struct SealedEnvelope {
    from: String,
    /// Last pass that listed this envelope.
    pass: u64,
    /// Cleared by a receive, which may have consumed it, until it is listed again.
    waiting: bool,
}

impl SealedListing {
    fn restart(&mut self) {
        self.after_id = None;
        self.pass += 1;
        self.pass_started_at = None;
        self.complete = false;
    }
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

    /// Where the next page of the relay's sealed envelopes starts.
    fn next_sealed_page(&mut self, relay_url: &str) -> Option<String> {
        let sealed = &mut self.sealed;
        if sealed.relay_url != relay_url {
            *sealed = SealedListing {
                relay_url: relay_url.to_string(),
                ..SealedListing::default()
            };
        } else if sealed.complete
            && sealed
                .pass_started_at
                .is_some_and(|t| t.elapsed() >= SEALED_RELIST_INTERVAL)
        {
            sealed.restart();
        }
        sealed.pass_started_at.get_or_insert_with(Instant::now);
        sealed.after_id.clone()
    }

    /// Add one relay page. Returns `true` if it held a new envelope from an allowed sender.
    fn record_sealed_page(
        &mut self,
        page: RelayMessagesPage,
        is_allowed: impl Fn(&str) -> bool,
    ) -> bool {
        let last_id = page.messages.last().map(|e| e.id.clone());
        let mut any_new = false;
        for env in page.messages {
            if env.msg_type != SEALED_PQ_V1_RELAY_TYPE || !is_allowed(&env.from) {
                continue;
            }
            let pass = self.sealed.pass;
            if let Some(known) = self.sealed.envelopes.get_mut(&env.id) {
                known.pass = pass;
                known.waiting = true;
            } else if self.sealed.envelopes.len() < MAX_TRACKED_ENVELOPES {
                self.bump(&env.from);
                any_new = true;
                let envelope = SealedEnvelope {
                    from: env.from,
                    pass,
                    waiting: true,
                };
                self.sealed.envelopes.insert(env.id, envelope);
            }
        }
        let sealed = &mut self.sealed;
        // A relay that repeats the cursor would otherwise be asked for the same page again.
        sealed.complete = !page.has_more || last_id.is_none() || last_id == sealed.after_id;
        if last_id.is_some() {
            sealed.after_id = last_id;
        }
        if sealed.complete {
            let pass = sealed.pass;
            sealed.envelopes.retain(|_, e| e.pass == pass);
        }
        any_new
    }

    /// A receive may have consumed peeked envelopes: list again before reporting any.
    fn invalidate_sealed_peek(&mut self) {
        for envelope in self.sealed.envelopes.values_mut() {
            envelope.waiting = false;
        }
        self.sealed.restart();
        self.sealed.peeked_at = None;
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

    /// Note a session confirmation. It proves the peer is alive and carries no message.
    pub(super) fn note_session_confirmed(&self, from_did: &str) {
        self.inbox_tracker.lock().confirm_session(from_did);
        self.handshake_notify.notify_waiters();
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
        peer_webvh_log: Option<WebvhLogBundle>,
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

        if self.persistence_quarantined.load(Ordering::SeqCst) {
            return AgentResponse::Error {
                code: "persistence_failed".to_string(),
                message: "daemon persistence state is quarantined after a post-rename sync failure; restart daemon to reconcile".to_string(),
            };
        }

        // If a `did:webvh` log bundle was supplied, verify it independently inside the daemon
        // and derive the exact authoritative key set BEFORE checking whether an existing session
        // can be reused (so withdrawn keys, rotated keys, rollbacks, and forks are never hidden).
        let bound_webvh = if let Some(ref bundle) = peer_webvh_log {
            let pk_bytes = match BASE64_STANDARD.decode(x25519_b64.trim()) {
                Ok(b) if b.len() == 32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&b);
                    arr
                }
                _ => {
                    return AgentResponse::Error {
                        code: "invalid_pubkey".to_string(),
                        message: "peer_x25519_pub_b64 must decode to 32 bytes".to_string(),
                    };
                }
            };
            let peer_pub = x25519_dalek::PublicKey::from(pk_bytes);
            let supplied_mlkem = match mlkem768_b64 {
                Some(ref b64) => match BASE64_STANDARD
                    .decode(b64.trim())
                    .ok()
                    .and_then(|raw| validate_encapsulation_key(&raw).ok())
                {
                    Some(ek) => Some(ek),
                    None => {
                        return AgentResponse::Error {
                            code: "invalid_pubkey".to_string(),
                            message: "peer_mlkem768_pub_b64 must decode to a valid 1,184-byte ML-KEM-768 encapsulation key".to_string(),
                        };
                    }
                },
                None => None,
            };
            let supplied_mldsa = match mldsa65_b64 {
                Some(ref b64) => match BASE64_STANDARD
                    .decode(b64.trim())
                    .ok()
                    .and_then(|raw| MlDsa65PublicKey::from_bytes(&raw).ok())
                {
                    Some(pk) => Some(pk),
                    None => {
                        return AgentResponse::Error {
                            code: "invalid_pubkey".to_string(),
                            message:
                                "peer_mldsa65_pub_b64 must decode to a 1,952-byte ML-DSA-65 public key"
                                    .to_string(),
                        };
                    }
                },
                None => None,
            };
            match self
                .verify_and_bind_rpc_webvh(
                    &peer_did,
                    bundle,
                    peer_pub,
                    supplied_mlkem,
                    supplied_mldsa.as_ref(),
                )
                .await
            {
                Ok(bound) => Some(bound),
                Err((code, message)) => {
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        "ensure_peer",
                        "denied_webvh_log",
                        Some(&message),
                    );
                    return AgentResponse::Error { code, message };
                }
            }
        } else {
            None
        };

        let (known, peer_addr) = {
            let book = self.peers_by_did.lock();
            let entry = book.get(&peer_did);
            if let Some(ref bound) = bound_webvh {
                let existing_pin =
                    entry.map(|e| (e.last_webvh_seq, e.last_webvh_version_id.as_deref()));
                if let Err(reason) =
                    resolve_next_webvh_pin(&peer_did, existing_pin, Some(&bound.version_ids))
                        .and_then(|_| self.webvh_tips.check_only(&peer_did, &bound.version_ids))
                {
                    drop(book);
                    let _ = self.audit.record(
                        creds.pid,
                        creds.uid,
                        "ensure_peer",
                        "denied_webvh_pin",
                        Some(&reason),
                    );
                    return AgentResponse::Error {
                        code: "webvh_pin_violation".to_string(),
                        message: reason,
                    };
                }
                // Compare the FULL key set so withdrawing ML-KEM or ML-DSA-65 forces a full
                // peer update instead of reusing an entry carrying stale withdrawn keys.
                let known = entry
                    .filter(|e| {
                        e.wire_version == WIRE_VERSION_2
                            && e.key_source == PeerKeySource::VerifiedWebvhLog
                            && e.x25519_pub == bound.x25519_pub
                            && e.mlkem768_pub == bound.mlkem768_pub
                            && e.mldsa65_pub == bound.mldsa65_pub
                    })
                    .map(|e| (e.peer_id, e.wire_version));
                (known, entry.and_then(|e| e.addr))
            } else {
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
            }
        };
        if let Some((peer_id, wire_version)) = known {
            let is_alive = || {
                self.session_manager.is_session_upgraded(peer_id)
                    && self.inbox_tracker.lock().session_is_fresh(&peer_did)
            };
            let mut alive = is_alive();
            if !alive {
                // Decrypt what the relay already holds before the old session goes away. That
                // may include the packet that confirms it.
                let _ = self.poll_relay_inbox(true, None, None).await;
                alive = is_alive();
            }
            // We answered the peer and it has not sent anything yet. `Send` opens the way from
            // here, and replacing the session would lose what the peer may already have sent.
            let accepted = self.session_manager.peer_session_state(peer_id)
                == Some(SessionState::ResponderUnconfirmed);
            if alive || accepted {
                enum EnsureReuseOutcome {
                    StillCurrent,
                    PeerChanged,
                    PinViolation(String),
                    PersistenceFailed(String),
                }

                let reuse_outcome = {
                    let _persist_guard = self.peers_persist_lock.lock();
                    if self.persistence_quarantined.load(Ordering::SeqCst) {
                        EnsureReuseOutcome::PersistenceFailed(
                            "daemon persistence state is quarantined after post-rename sync failure"
                                .to_string(),
                        )
                    } else {
                        let mut book = self.peers_by_did.lock();
                        match book.get(&peer_did) {
                            Some(entry) if entry.peer_id == peer_id => {
                                if let Some(ref bound) = bound_webvh {
                                    // Re-verify key set and monotonic pin atomically under lock
                                    // after awaiting `poll_relay_inbox`.
                                    if entry.x25519_pub != bound.x25519_pub
                                        || entry.mlkem768_pub != bound.mlkem768_pub
                                        || entry.mldsa65_pub != bound.mldsa65_pub
                                    {
                                        EnsureReuseOutcome::PeerChanged
                                    } else {
                                        match resolve_next_webvh_pin(
                                            &peer_did,
                                            Some((
                                                entry.last_webvh_seq,
                                                entry.last_webvh_version_id.as_deref(),
                                            )),
                                            Some(&bound.version_ids),
                                        ) {
                                            Err(reason) => EnsureReuseOutcome::PinViolation(reason),
                                            Ok(next_pin) => {
                                                let protected_dids: HashSet<String> =
                                                    book.keys().cloned().collect();
                                                match self.webvh_tips.check_and_persist(
                                                    self.state_dir(),
                                                    &peer_did,
                                                    &bound.version_ids,
                                                    TipUpdateOptions {
                                                        peer_verified: true,
                                                        ..Default::default()
                                                    },
                                                    &protected_dids,
                                                ) {
                                                    Err(WebvhTipError::PinViolation(reason)) => {
                                                        EnsureReuseOutcome::PinViolation(reason)
                                                    }
                                                    Err(WebvhTipError::PersistenceFailed(e)) => {
                                                        EnsureReuseOutcome::PersistenceFailed(e)
                                                    }
                                                    Err(WebvhTipError::PostRenameSyncFailed(e)) => {
                                                        self.persistence_quarantined
                                                            .store(true, Ordering::SeqCst);
                                                        self.quarantine_peer_in_ram_locked(
                                                            &mut book, &peer_did,
                                                        );
                                                        EnsureReuseOutcome::PersistenceFailed(e)
                                                    }
                                                    Ok(_) => {
                                                        let changed = entry.last_webvh_seq
                                                            != next_pin.0
                                                            || entry.last_webvh_version_id
                                                                != next_pin.1;
                                                        if changed {
                                                            let updated = PeerBookEntry {
                                                                peer_id: entry.peer_id,
                                                                did: entry.did.clone(),
                                                                x25519_pub: entry.x25519_pub,
                                                                mlkem768_pub: entry.mlkem768_pub,
                                                                mldsa65_pub: entry
                                                                    .mldsa65_pub
                                                                    .clone(),
                                                                addr: entry.addr,
                                                                wire_version: entry.wire_version,
                                                                key_source:
                                                                    PeerKeySource::VerifiedWebvhLog,
                                                                last_webvh_seq: next_pin.0,
                                                                last_webvh_version_id: next_pin.1,
                                                                awaiting_confirm: entry
                                                                    .awaiting_confirm,
                                                                last_handshake_init_at: entry
                                                                    .last_handshake_init_at,
                                                                repeatable_init: entry
                                                                    .repeatable_init
                                                                    .clone(),
                                                                answered_init: entry
                                                                    .answered_init
                                                                    .clone(),
                                                            };
                                                            let mut staged_peers: Vec<
                                                                PersistedPeerBookEntry,
                                                            > = book
                                                                .values()
                                                                .filter(|e| e.did != peer_did)
                                                                .map(Self::peer_entry_to_persisted)
                                                                .collect();
                                                            staged_peers.push(
                                                                Self::peer_entry_to_persisted(
                                                                    &updated,
                                                                ),
                                                            );
                                                            match self.write_persisted_peers_locked(
                                                            staged_peers,
                                                        ) {
                                                            Err(
                                                                AtomicWriteError::BeforeRename(e),
                                                            ) => {
                                                                self.quarantine_peer_in_ram_locked(
                                                                    &mut book, &peer_did,
                                                                );
                                                                EnsureReuseOutcome::PersistenceFailed(
                                                                    e.to_string(),
                                                                )
                                                            }
                                                            Err(
                                                                AtomicWriteError::AfterRenameSync(
                                                                    e,
                                                                ),
                                                            ) => {
                                                                self.persistence_quarantined
                                                                    .store(true, Ordering::SeqCst);
                                                                self.quarantine_peer_in_ram_locked(
                                                                    &mut book, &peer_did,
                                                                );
                                                                EnsureReuseOutcome::PersistenceFailed(
                                                                    e.to_string(),
                                                                )
                                                            }
                                                            Ok(()) => {
                                                                book.insert(
                                                                    peer_did.clone(),
                                                                    updated,
                                                                );
                                                                self.sender_key_cache
                                                                    .lock()
                                                                    .remove(&peer_did);
                                                                EnsureReuseOutcome::StillCurrent
                                                            }
                                                        }
                                                        } else {
                                                            EnsureReuseOutcome::StillCurrent
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    EnsureReuseOutcome::StillCurrent
                                }
                            }
                            // Peer was replaced or removed concurrently during `poll_relay_inbox`:
                            // never return `Connected` for the obsolete `peer_id`.
                            _ => EnsureReuseOutcome::PeerChanged,
                        }
                    }
                };
                match reuse_outcome {
                    EnsureReuseOutcome::StillCurrent => {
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
                            session_ready: alive,
                        };
                    }
                    EnsureReuseOutcome::PeerChanged => {
                        // Fall through to full `op_connect` against current peer state.
                    }
                    EnsureReuseOutcome::PinViolation(reason) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            "ensure_peer",
                            "denied_webvh_pin",
                            Some(&reason),
                        );
                        return AgentResponse::Error {
                            code: "webvh_pin_violation".to_string(),
                            message: reason,
                        };
                    }
                    EnsureReuseOutcome::PersistenceFailed(reason) => {
                        let _ = self.audit.record(
                            creds.pid,
                            creds.uid,
                            "ensure_peer",
                            "error_persistence",
                            Some(&reason),
                        );
                        return AgentResponse::Error {
                            code: "persistence_failed".to_string(),
                            message: format!("failed to persist peer state: {reason}"),
                        };
                    }
                }
            }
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
                peer_webvh_log,
            )
            .await;
        if let AgentResponse::Connected {
            peer_did,
            peer_id,
            session_ready,
            ..
        } = &resp
        {
            if !self.is_current_peer_id(peer_did, PeerId(*peer_id)) {
                return AgentResponse::Error {
                    code: "peer_replaced".to_string(),
                    message: format!(
                        "peer '{peer_did}' registration was superseded while connecting"
                    ),
                };
            }
            if *session_ready {
                self.inbox_tracker.lock().confirm_session(peer_did);
            }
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
        for envelope in tracker.sealed.envelopes.values().filter(|e| e.waiting) {
            *counts.entry(envelope.from.clone()).or_default() += 1;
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
    ///
    /// Goes on from the end of the last peek unless the listing restarted, and reads at most
    /// `SEALED_PEEK_MAX_PAGES` pages.
    async fn peek_sealed_inbox(&self) {
        let is_fresh = |tracker: &InboxTracker| {
            tracker
                .sealed
                .peeked_at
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
        // The clients drop senders whose name is not a DID, so such names need no tracking.
        let is_allowed = |did: &str| {
            matches!(self.policy.evaluate_peer(did), PolicyDecision::Allowed)
                && ValidatedPeerDid::parse(did).is_ok()
        };
        let started = Instant::now();
        let mut any_new = false;
        for _ in 0..SEALED_PEEK_MAX_PAGES {
            let after_id = self.inbox_tracker.lock().next_sealed_page(relay.base_url());
            let page = relay
                .poll_messages_page(
                    &self.identity,
                    MAX_RELAY_POLL_BATCH,
                    after_id.as_deref(),
                    Some(SEALED_PQ_V1_RELAY_TYPE),
                )
                .await;
            match page {
                Ok(page) => {
                    let mut tracker = self.inbox_tracker.lock();
                    any_new |= tracker.record_sealed_page(page, is_allowed);
                    if tracker.sealed.complete {
                        break;
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, "sealed inbox peek failed");
                    break;
                }
            }
            if started.elapsed() >= SEALED_PEEK_BUDGET {
                break;
            }
        }
        self.inbox_tracker.lock().sealed.peeked_at = Some(Instant::now());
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::extract::{Query, State};
    use axum::routing::get;
    use axum::{Json, Router};
    use parking_lot::Mutex;
    use serde_json::{json, Value};

    use super::*;
    use crate::agent::ops::AgentOp;
    use crate::agent::AgentDaemonConfig;
    use crate::custody::{CustodyIdentity, InitIdentityOptions, StateDirLock};

    const ALLOWED: &str = "did:key:z6MkAAAAAAAAAAAAAAAA";
    const OTHER: &str = "did:key:z6MkBBBBBBBBBBBBBBBB";
    const DENIED: &str = "did:key:z6MkCCCCCCCCCCCCCCCC";

    /// A relay inbox of sealed envelopes that returns at most `page_size` of them at a time.
    #[derive(Clone)]
    struct MockRelay {
        page_size: usize,
        inbox: Arc<Mutex<Vec<(u64, String)>>>,
        /// The `after_id` of every listing.
        listings: Arc<Mutex<Vec<u64>>>,
    }

    impl MockRelay {
        fn deposit(&self, from: &str, count: usize) {
            let mut inbox = self.inbox.lock();
            for _ in 0..count {
                let id = inbox.last().map_or(1, |(id, _)| id + 1);
                inbox.push((id, from.to_string()));
            }
        }

        fn take_listings(&self) -> Vec<u64> {
            std::mem::take(&mut *self.listings.lock())
        }
    }

    async fn list(
        State(relay): State<MockRelay>,
        Query(query): Query<HashMap<String, String>>,
    ) -> Json<Value> {
        if query.get("type").map(String::as_str) != Some(SEALED_PQ_V1_RELAY_TYPE) {
            return Json(json!({ "messages": [] }));
        }
        let after = query.get("after_id").map_or(0, |id| id.parse().unwrap());
        relay.listings.lock().push(after);
        let inbox = relay.inbox.lock();
        let rest: Vec<_> = inbox.iter().filter(|(id, _)| *id > after).collect();
        let messages: Vec<Value> = rest
            .iter()
            .take(relay.page_size)
            .map(|(id, from)| json!({ "id": id, "from": from, "payload": "", "type": SEALED_PQ_V1_RELAY_TYPE }))
            .collect();
        Json(json!({ "messages": messages, "has_more": rest.len() > relay.page_size }))
    }

    /// A daemon that only peeks: nothing here starts its background relay poller.
    async fn daemon(page_size: usize) -> (tempfile::TempDir, Arc<AgentDaemon>, MockRelay) {
        let relay = MockRelay {
            page_size,
            inbox: Arc::default(),
            listings: Arc::default(),
        };
        let app = Router::new()
            .route("/health", get(|| async { Json(json!({ "status": "ok" })) }))
            .route("/v2/messages", get(list))
            .with_state(relay.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        let options = InitIdentityOptions {
            host: "example.test".to_string(),
            path_segments: vec!["agents".to_string(), "daemon".to_string()],
            with_legacy_ed25519: false,
            accept_weak_custody: true,
            force: true,
            allowed_client_uids: Vec::new(),
        };
        CustodyIdentity::create_and_persist(&lock, &options).unwrap();
        drop(lock);
        let policy = format!("allowed_peers = [\"{ALLOWED}\", \"{OTHER}\"]\n");
        std::fs::write(dir.path().join("policy.toml"), policy).unwrap();
        let mut config = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        config.accept_weak_custody = true;
        config.allow_insecure_local_relay = true;
        config.relay_url = Some(relay_url);
        let daemon = AgentDaemon::start(config).await.unwrap();
        (dir, daemon, relay)
    }

    /// Peek now, whatever the age of the last one. Returns `seq` and each sender's count.
    async fn peek(daemon: &AgentDaemon) -> (u64, Vec<(String, usize)>) {
        daemon.inbox_tracker.lock().sealed.peeked_at = None;
        let creds = PeerCredentials {
            pid: 0,
            uid: daemon.daemon_uid,
            gid: 0,
        };
        let op = AgentOp::WaitInbox {
            from_did: None,
            after_seq: None,
            timeout_ms: 0,
        };
        match daemon.handle_op_with_creds(creds, op).await {
            AgentResponse::Inbox { seq, pending } => {
                let counts = pending.into_iter().map(|p| (p.from_did, p.count));
                (seq, counts.collect())
            }
            other => panic!("expected Inbox, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn peek_pages_past_denied_senders() {
        let (_dir, daemon, relay) = daemon(20).await;
        relay.deposit(DENIED, 25);
        relay.deposit(ALLOWED, 1);

        assert_eq!(peek(&daemon).await, (1, vec![(ALLOWED.to_string(), 1)]));
        assert_eq!(relay.take_listings(), [0, 20]);
    }

    /// The daemon does not know the blocklist, so no sender may crowd another out of its answer.
    #[tokio::test]
    async fn peek_reports_every_allowed_sender() {
        let (_dir, daemon, relay) = daemon(20).await;
        relay.deposit(OTHER, 25);
        relay.deposit(ALLOWED, 1);

        let expected = vec![(OTHER.to_string(), 25), (ALLOWED.to_string(), 1)];
        assert_eq!(peek(&daemon).await, (26, expected));
    }

    #[tokio::test]
    async fn peek_stops_at_the_page_cap_and_goes_on_next_time() {
        let page_size = 2;
        let (_dir, daemon, relay) = daemon(page_size).await;
        let per_peek = SEALED_PEEK_MAX_PAGES * page_size;
        relay.deposit(DENIED, per_peek + 5);
        relay.deposit(ALLOWED, 1);

        assert_eq!(peek(&daemon).await, (0, vec![]));
        assert_eq!(relay.take_listings().len(), SEALED_PEEK_MAX_PAGES);

        assert_eq!(peek(&daemon).await, (1, vec![(ALLOWED.to_string(), 1)]));
        assert_eq!(relay.take_listings()[0], per_peek as u64);

        // Once caught up, a peek costs one request and lists nothing twice.
        assert_eq!(peek(&daemon).await, (1, vec![(ALLOWED.to_string(), 1)]));
        assert_eq!(relay.take_listings(), [per_peek as u64 + 6]);
    }

    #[tokio::test]
    async fn relisting_drops_consumed_mail_and_announces_nothing_twice() {
        let (_dir, daemon, relay) = daemon(2).await;
        relay.deposit(ALLOWED, 3);
        assert_eq!(peek(&daemon).await, (3, vec![(ALLOWED.to_string(), 3)]));

        // A receive took the first envelope.
        relay.inbox.lock().remove(0);
        daemon.invalidate_sealed_peek();
        assert!(daemon.pending_senders(None).1.is_empty());
        assert_eq!(peek(&daemon).await, (3, vec![(ALLOWED.to_string(), 2)]));

        // The rest expired on the relay, and its message ids started over.
        *relay.inbox.lock() = vec![(1, OTHER.to_string())];
        assert_eq!(peek(&daemon).await, (3, vec![(ALLOWED.to_string(), 2)]));
        let long_ago = Instant::now().checked_sub(SEALED_RELIST_INTERVAL);
        daemon.inbox_tracker.lock().sealed.pass_started_at = Some(long_ago.unwrap());
        assert_eq!(peek(&daemon).await, (4, vec![(OTHER.to_string(), 1)]));
    }
}
