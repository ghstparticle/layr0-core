//! Per-peer receive, non-destructive inbox waiting, and session-preserving peer setup.
//!
//! These ops back `layr0 send`, `layr0 ask`, `layr0 wait`, and the MCP inbox watcher. A blocking
//! wait is kept separate from the destructive receive on purpose: [`AgentDaemon::op_wait_inbox`]
//! reports only who has mail, so a client killed while waiting never takes a message with it.
//!
//! The blocking-wait design follows `tincan wait` in Matt Van Horn's
//! [`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};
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
use crate::agent::relay_http::DaemonRelayClient;
use crate::agent::relay_http::{RelayInboxEnvelope, RelayMessagesPage, MAX_RELAY_POLL_BATCH};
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
    /// Set ONLY when a combined unfiltered background poll succeeded with `!has_more` and
    /// left the daemon in combined-poll mode (cleared on `has_more`, unread sealed mail,
    /// invalidation, relay switch, or poll error/429).
    last_complete_combined_poll: Option<Instant>,
    /// Whether any `sealed_pq_v1` envelope (allowed or denied) was observed during the
    /// current listing pass.
    saw_sealed_in_pass: bool,
    /// `true` while unread `sealed_pq_v1` envelopes are known to sit on the relay so
    /// background polls avoid re-downloading their full payloads on every tick.
    has_unread_sealed: bool,
    /// `true` while unread unknown-`msg_type` envelopes (left un-ACKed for forward
    /// compatibility) are known to sit on the relay so background polls and `Recv` avoid
    /// re-downloading them on every tick.
    has_unread_unknown: bool,
    /// Timestamp of the most recent unfiltered (`type=` omitted) `GET /v2/messages` poll
    /// on `relay_url`. Updated on EVERY untyped poll (complete or truncated) so periodic
    /// refreshes remain bounded by `SEALED_RELIST_INTERVAL` even when page 1 is full.
    last_untyped_poll_at: Option<Instant>,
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
        self.last_complete_combined_poll = None;
        self.saw_sealed_in_pass = false;
        self.has_unread_sealed = false;
        // Intentionally preserve `has_unread_unknown` and `last_untyped_poll_at`: `Recv`
        // never consumes unknown `msg_type` envelopes, so `invalidate_sealed_peek()` must
        // not reset them; only an untyped poll observing 0 unknown rows (or a relay URL
        // switch) clears `has_unread_unknown`.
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

    pub(super) fn confirm_session(&mut self, from_did: &str) {
        if !self.senders.contains_key(from_did) {
            self.bump(from_did);
        }
        if let Some(arrival) = self.senders.get_mut(from_did) {
            arrival.session_confirmed = Some(Instant::now());
        }
    }

    pub(super) fn clear_session_confirmed(&mut self, from_did: &str) {
        if let Some(arrival) = self.senders.get_mut(from_did) {
            arrival.session_confirmed = None;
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
            if env.msg_type != SEALED_PQ_V1_RELAY_TYPE {
                continue;
            }
            self.sealed.saw_sealed_in_pass = true;
            self.sealed.has_unread_sealed = true;
            if !is_allowed(&env.from) {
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
            sealed.has_unread_sealed = sealed.saw_sealed_in_pass;
        }
        any_new
    }

    /// Update the sealed-envelope listing from a combined `GET /v2/messages` page (no `type=`).
    ///
    /// - When `complete` is `true` (`!page.has_more`), `envelopes` contains every sealed envelope
    ///   currently on the relay, so the listing is replaced atomically and marked fresh/complete.
    ///   If any sealed envelopes are present, `has_unread_sealed` is set and
    ///   `last_complete_combined_poll` is cleared so subsequent background polls switch to
    ///   type-filtered `session_setup`/`message` reads (avoiding payload re-downloads) while
    ///   `WaitInbox` tracks new sealed arrivals via cursor `after_id`.
    /// - When `complete` is `false` (`page.has_more`), newly observed sealed envelopes from page 1
    ///   are recorded without pruning existing entries or clobbering an in-progress multi-page
    ///   `after_id` cursor, and `last_complete_combined_poll` is cleared so `WaitInbox` keeps its
    ///   3s `SEALED_PEEK_TTL` to paginate past page 1.
    ///
    /// Returns `true` if any previously unseen envelope from an allowed sender was discovered.
    fn record_combined_sealed(
        &mut self,
        relay_url: &str,
        envelopes: &[RelayInboxEnvelope],
        complete: bool,
        saw_unknown: bool,
        is_allowed: impl Fn(&str) -> bool,
    ) -> bool {
        if self.sealed.relay_url != relay_url {
            self.sealed = SealedListing {
                relay_url: relay_url.to_string(),
                ..SealedListing::default()
            };
        }
        let mut any_new = false;
        let now = Instant::now();
        self.sealed.last_untyped_poll_at = Some(now);
        if complete {
            self.sealed.pass = self.sealed.pass.saturating_add(1);
            let pass = self.sealed.pass;
            self.sealed.pass_started_at = Some(now);
            let mut last_sealed_id: Option<String> = None;
            let mut saw_any_sealed = false;
            for env in envelopes {
                if env.msg_type != SEALED_PQ_V1_RELAY_TYPE {
                    continue;
                }
                saw_any_sealed = true;
                last_sealed_id = Some(env.id.clone());
                if !is_allowed(&env.from) {
                    continue;
                }
                if let Some(known) = self.sealed.envelopes.get_mut(&env.id) {
                    known.pass = pass;
                    known.waiting = true;
                } else if self.sealed.envelopes.len() < MAX_TRACKED_ENVELOPES {
                    self.bump(&env.from);
                    any_new = true;
                    let envelope = SealedEnvelope {
                        from: env.from.clone(),
                        pass,
                        waiting: true,
                    };
                    self.sealed.envelopes.insert(env.id.clone(), envelope);
                }
            }
            let sealed = &mut self.sealed;
            sealed.envelopes.retain(|_, e| e.pass == pass);
            sealed.after_id = last_sealed_id;
            sealed.complete = true;
            sealed.peeked_at = Some(now);
            sealed.saw_sealed_in_pass = saw_any_sealed;
            sealed.has_unread_sealed = saw_any_sealed;
            sealed.has_unread_unknown = saw_unknown;
            // Only mark combined background polls as authoritative for `WaitInbox` when neither
            // unread sealed mail nor unread unknown-type envelopes are forcing background polls
            // onto type-filtered reads.
            sealed.last_complete_combined_poll = (!saw_any_sealed && !saw_unknown).then_some(now);
        } else {
            self.sealed.last_complete_combined_poll = None;
            if saw_unknown {
                self.sealed.has_unread_unknown = true;
                self.sealed.pass_started_at.get_or_insert(now);
            }
            let pass = self.sealed.pass;
            for env in envelopes {
                if env.msg_type != SEALED_PQ_V1_RELAY_TYPE {
                    continue;
                }
                self.sealed.saw_sealed_in_pass = true;
                self.sealed.has_unread_sealed = true;
                self.sealed.pass_started_at.get_or_insert(now);
                if !is_allowed(&env.from) {
                    continue;
                }
                if let Some(known) = self.sealed.envelopes.get_mut(&env.id) {
                    known.waiting = true;
                } else if self.sealed.envelopes.len() < MAX_TRACKED_ENVELOPES {
                    self.bump(&env.from);
                    any_new = true;
                    let envelope = SealedEnvelope {
                        from: env.from.clone(),
                        pass,
                        waiting: true,
                    };
                    self.sealed.envelopes.insert(env.id.clone(), envelope);
                }
            }
        }
        any_new
    }

    fn record_untyped_unknown(&mut self, relay_url: &str, complete: bool, saw_unknown: bool) {
        if self.sealed.relay_url != relay_url {
            self.sealed = SealedListing {
                relay_url: relay_url.to_string(),
                ..SealedListing::default()
            };
        }
        let now = Instant::now();
        self.sealed.last_untyped_poll_at = Some(now);
        if saw_unknown {
            self.sealed.has_unread_unknown = true;
            self.sealed.last_complete_combined_poll = None;
        } else if complete {
            self.sealed.has_unread_unknown = false;
        }
    }

    fn clear_complete_combined_poll(&mut self) {
        self.sealed.last_complete_combined_poll = None;
    }

    fn clear_peeked_at(&mut self) {
        self.sealed.peeked_at = None;
    }

    /// Record that the relay WebSocket `connected` ack confirmed `pending_count == 0`.
    /// When no unread sealed/unknown envelopes are tracked locally, this refreshes the
    /// combined-poll/peek freshness timestamps so `WaitInbox` stays quiet while WS is live.
    fn record_ws_connected_empty(&mut self, relay_url: &str) -> bool {
        if self.sealed.relay_url != relay_url {
            self.sealed = SealedListing {
                relay_url: relay_url.to_string(),
                ..SealedListing::default()
            };
        }
        if !self.sealed.has_unread_sealed
            && !self.sealed.has_unread_unknown
            && self.sealed.envelopes.values().all(|e| !e.waiting)
        {
            let now = Instant::now();
            self.sealed.complete = true;
            self.sealed.peeked_at = Some(now);
            self.sealed.last_complete_combined_poll = Some(now);
            return true;
        }
        false
    }

    /// `true` while unread `sealed_pq_v1` or unread unknown-`msg_type` envelopes are known
    /// to be sitting on `relay_url` and the periodic `SEALED_RELIST_INTERVAL` untyped refresh
    /// has not yet elapsed since `last_untyped_poll_at`.
    fn has_unread_unconsumed_for_relay(&self, relay_url: &str) -> bool {
        self.sealed.relay_url == relay_url
            && (self.sealed.has_unread_sealed || self.sealed.has_unread_unknown)
            && !self
                .sealed
                .last_untyped_poll_at
                .is_some_and(|t| t.elapsed() >= SEALED_RELIST_INTERVAL)
    }

    /// `true` while unread unknown-`msg_type` envelopes are known to be sitting on `relay_url`
    /// and the periodic `SEALED_RELIST_INTERVAL` untyped refresh has not yet elapsed.
    fn has_unread_unknown_for_relay(&self, relay_url: &str) -> bool {
        self.sealed.relay_url == relay_url
            && self.sealed.has_unread_unknown
            && !self
                .sealed
                .last_untyped_poll_at
                .is_some_and(|t| t.elapsed() >= SEALED_RELIST_INTERVAL)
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

struct WaitInboxGuard<'a>(&'a AtomicU32);

impl Drop for WaitInboxGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl AgentDaemon {
    /// Record sealed-envelope and unknown-type metadata observed during a combined background
    /// relay poll. Returns `true` when any new allowed sealed envelope was discovered.
    pub(super) fn record_combined_poll_sealed(
        &self,
        relay_url: &str,
        envelopes: &[RelayInboxEnvelope],
        complete: bool,
        saw_unknown: bool,
    ) -> bool {
        let is_allowed = |did: &str| {
            matches!(self.evaluate_peer(did), PolicyDecision::Allowed)
                && ValidatedPeerDid::parse(did).is_ok()
        };
        let any_new = self.inbox_tracker.lock().record_combined_sealed(
            relay_url,
            envelopes,
            complete,
            saw_unknown,
            is_allowed,
        );
        if any_new {
            self.inbox_notify.notify_waiters();
        }
        any_new
    }

    /// Record unknown-`msg_type` observation from an untyped `Recv` poll without disturbing
    /// sealed-peek state (which `op_recv` invalidates immediately afterward).
    pub(super) fn record_untyped_unknown_observation(
        &self,
        relay_url: &str,
        complete: bool,
        saw_unknown: bool,
    ) {
        self.inbox_tracker
            .lock()
            .record_untyped_unknown(relay_url, complete, saw_unknown);
    }

    /// Clear `last_complete_combined_poll` (e.g. on poll error, 429, or mode switch) so
    /// `WaitInbox` does not rely on a stale combined poll TTL.
    pub(super) fn clear_complete_combined_poll(&self) {
        self.inbox_tracker.lock().clear_complete_combined_poll();
    }

    pub(super) fn mark_ws_push_unpeeked(&self) {
        self.ws_push_seq.fetch_add(1, Ordering::AcqRel);
        let mut tracker = self.inbox_tracker.lock();
        tracker.clear_complete_combined_poll();
        tracker.clear_peeked_at();
    }

    pub(super) fn record_ws_connected_empty(&self, relay_url: &str) {
        let seen_push_seq = self.ws_push_seq.load(Ordering::Acquire);
        if self
            .inbox_tracker
            .lock()
            .record_ws_connected_empty(relay_url)
        {
            self.mark_ws_push_seq_peeked(seen_push_seq);
        }
    }

    /// Returns `true` when unread `sealed_pq_v1` or unknown-`msg_type` envelopes are already
    /// known on `relay_url`, signalling background polls to use type-filtered `session_setup` /
    /// `message` reads so unconsumed payloads are not re-downloaded on every tick.
    pub(super) fn has_unread_unconsumed_on_relay(&self, relay_url: &str) -> bool {
        self.inbox_tracker
            .lock()
            .has_unread_unconsumed_for_relay(relay_url)
    }

    /// Returns `true` when unread unknown-`msg_type` envelopes are known on `relay_url`,
    /// signalling `Recv` to use typed reads (`session_setup`, `message`, `sealed_pq_v1`)
    /// instead of an unfiltered `GET /v2/messages` that would re-download unknown payloads.
    pub(super) fn has_unread_unknown_on_relay(&self, relay_url: &str) -> bool {
        self.inbox_tracker
            .lock()
            .has_unread_unknown_for_relay(relay_url)
    }

    /// Effective TTL before `WaitInbox` triggers its own `peek_sealed_inbox()` HTTP poll.
    ///
    /// Extended beyond `SEALED_PEEK_TTL` (3s) ONLY when the background relay poller is running,
    /// the sealed listing is complete, AND a recent complete combined background poll succeeded
    /// within `2 * effective_relay_idle_poll_interval()`. When `has_more` was set, unread sealed
    /// mail switched background polling to type-filtered mode, no peers triggered a combined poll,
    /// or the poller errored, `SEALED_PEEK_TTL` (3s) applies so new sealed mail is discovered promptly.
    fn sealed_peek_ttl(&self, tracker: &InboxTracker) -> Duration {
        if self.has_unpeeked_ws_push() {
            return SEALED_PEEK_TTL;
        }
        let extended = self
            .effective_relay_background_poll_interval()
            .saturating_mul(2)
            .max(SEALED_PEEK_TTL);
        let combined_fresh = tracker
            .sealed
            .last_complete_combined_poll
            .is_some_and(|t| t.elapsed() < extended);
        let ws_peek_fresh = self.is_relay_ws_connected()
            && tracker
                .sealed
                .peeked_at
                .is_some_and(|t| t.elapsed() < extended);
        if self.background_relay_poller_running.load(Ordering::Acquire)
            && tracker.sealed.complete
            && (combined_fresh || ws_peek_fresh)
        {
            extended
        } else {
            SEALED_PEEK_TTL
        }
    }
    /// Note a decrypted Wire v2 message that was just queued.
    pub(super) fn note_wire_arrival(&self, from_did: &str) {
        {
            let mut tracker = self.inbox_tracker.lock();
            tracker.bump(from_did);
            tracker.confirm_session(from_did);
        }
        self.inbox_notify.notify_waiters();
    }

    /// Note a message that waits again after its lease ended.
    pub(super) fn note_redelivery(&self, from_did: &str) {
        self.inbox_tracker.lock().bump(from_did);
        self.inbox_notify.notify_waiters();
    }

    /// Whether the peer proved a moment ago that it holds our current session.
    pub(super) fn has_fresh_session(&self, did: &str) -> bool {
        self.inbox_tracker.lock().session_is_fresh(did)
    }

    /// Note a session confirmation. It proves the peer is alive and carries no message.
    pub(super) fn note_session_confirmed(&self, from_did: &str) {
        self.inbox_tracker.lock().confirm_session(from_did);
        self.handshake_notify.notify_waiters();
    }

    pub(super) fn invalidate_sealed_peek(&self) {
        self.inbox_tracker.lock().invalidate_sealed_peek();
    }

    /// Quiet peer registration for invite pairing: always verifies `peer_webvh_log` and
    /// persists/advances monotonic tips in `peers_by_did` + `peers.cbor` without touching
    /// `relay_poll_lock` or sending `0x07`. Unchanged verified peers keep their existing
    /// `peer_id` and session atomically inside `commit_peer_registration`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn op_ensure_peer_quiet(
        &self,
        creds: PeerCredentials,
        peer_did: String,
        x25519_b64: String,
        mlkem768_b64: Option<String>,
        mldsa65_b64: Option<String>,
        peer_webvh_log: Option<WebvhLogBundle>,
    ) -> AgentResponse {
        self.op_connect_quiet(
            creds,
            peer_did,
            x25519_b64,
            Vec::new(),
            None,
            mlkem768_b64,
            mldsa65_b64,
            peer_webvh_log,
        )
        .await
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
            self.evaluate_peer(&peer_did)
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
                                                                answered_init_repeats_left: entry
                                                                    .answered_init_repeats_left,
                                                                post_invite_repeat_budget: entry
                                                                    .post_invite_repeat_budget,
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
        after_boot_id: Option<String>,
        timeout: Duration,
    ) -> AgentResponse {
        let _ = self
            .audit
            .record(creds.pid, creds.uid, "wait_inbox", "allowed", None);
        let effective_after_seq = if after_boot_id
            .as_deref()
            .is_some_and(|want| want != self.boot_id)
        {
            0
        } else {
            after_seq.unwrap_or(0)
        };
        self.wait_inbox_waiters.fetch_add(1, Ordering::AcqRel);
        let _wait_guard = WaitInboxGuard(&self.wait_inbox_waiters);
        // When a blocking waiter attaches without a recent complete combined poll (for example,
        // 0 registered peers where the background poller was idle-skipping), wake the poller
        // once so it can begin driving combined updates without waiting a full idle interval.
        if !timeout.is_zero()
            && self.background_relay_poller_running.load(Ordering::Acquire)
            && self.current_relay_client().is_some()
            && !self.is_relay_ws_connected()
        {
            let needs_wake = {
                let tracker = self.inbox_tracker.lock();
                let extended = self
                    .effective_relay_background_poll_interval()
                    .saturating_mul(2)
                    .max(SEALED_PEEK_TTL);
                !tracker
                    .sealed
                    .last_complete_combined_poll
                    .is_some_and(|t| t.elapsed() < extended)
            };
            if needs_wake {
                self.wake_relay_poller_urgent();
            }
        }
        let deadline = TokioInstant::now() + timeout.min(MAX_WAIT_INBOX);
        loop {
            // Register for wakeups before looking, so an arrival in between is not missed.
            let arrived = self.inbox_notify.notified();
            tokio::pin!(arrived);
            arrived.as_mut().enable();

            self.peek_sealed_inbox().await;
            let (seq, pending) = self.pending_senders(from_did.as_deref());
            let ready = pending.iter().any(|p| p.last_seq > effective_after_seq);
            let now = TokioInstant::now();
            if ready || now >= deadline {
                return AgentResponse::Inbox {
                    seq,
                    daemon_boot_id: Some(self.boot_id.clone()),
                    pending,
                };
            }
            let ttl = {
                let tracker = self.inbox_tracker.lock();
                self.sealed_peek_ttl(&tracker)
            };
            let next_look = deadline.min(now + ttl);
            let _ = tokio::time::timeout_at(next_look, arrived).await;
        }
    }

    pub(super) fn pending_senders(&self, from_did: Option<&str>) -> (u64, Vec<PendingSender>) {
        self.expire_message_leases();
        let mut counts: HashMap<String, usize> = HashMap::new();
        for from_did in self.inbound_queue.lock().waiting() {
            *counts.entry(from_did.to_string()).or_default() += 1;
        }
        let mut tracker = self.inbox_tracker.lock();
        for envelope in tracker.sealed.envelopes.values().filter(|e| e.waiting) {
            *counts.entry(envelope.from.clone()).or_default() += 1;
        }
        counts.retain(|did, _| {
            from_did.is_none_or(|want| want == did)
                && matches!(self.evaluate_peer(did), PolicyDecision::Allowed)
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

    /// Returns `true` when an incremental `type=sealed_pq_v1` peek is due (either a WS push
    /// arrived since the last complete peek, or the sealed peek TTL has elapsed).
    pub(super) fn sealed_peek_is_due(&self) -> bool {
        if self.has_unpeeked_ws_push() {
            return true;
        }
        let tracker = self.inbox_tracker.lock();
        let ttl = self.sealed_peek_ttl(&tracker);
        !tracker.sealed.peeked_at.is_some_and(|t| t.elapsed() < ttl)
    }

    /// List sealed envelopes waiting on the relay without decrypting or acknowledging them.
    ///
    /// Goes on from the end of the last peek unless the listing restarted, and reads at most
    /// `SEALED_PEEK_MAX_PAGES` pages.
    async fn peek_sealed_inbox(&self) {
        let is_fresh = |tracker: &InboxTracker| {
            if self.has_unpeeked_ws_push() {
                return false;
            }
            let ttl = self.sealed_peek_ttl(tracker);
            tracker.sealed.peeked_at.is_some_and(|t| t.elapsed() < ttl)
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
        let _ = self.peek_sealed_inbox_locked(&relay).await;
    }

    /// Incremental `type=sealed_pq_v1` peek from the stored `after_id` cursor.
    /// Caller MUST hold `relay_poll_lock`. Returns `true` when any new allowed sealed
    /// envelope was discovered (and wakes `inbox_notify` waiters).
    pub(super) async fn peek_sealed_inbox_locked(&self, relay: &DaemonRelayClient) -> bool {
        let seen_push_seq = self.ws_push_seq.load(Ordering::Acquire);
        // The clients drop senders whose name is not a DID, so such names need no tracking.
        let is_allowed = |did: &str| {
            matches!(self.evaluate_peer(did), PolicyDecision::Allowed)
                && ValidatedPeerDid::parse(did).is_ok()
        };
        let started = Instant::now();
        let mut any_new = false;
        let mut reached_end = false;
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
                        reached_end = true;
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
        if reached_end {
            self.mark_ws_push_seq_peeked(seen_push_seq);
        }
        if any_new {
            self.inbox_notify.notify_waiters();
        }
        any_new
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
            after_boot_id: None,
            timeout_ms: 0,
        };
        match daemon.handle_op_with_creds(creds, op).await {
            AgentResponse::Inbox { seq, pending, .. } => {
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

    #[tokio::test]
    async fn wait_inbox_emits_boot_id_and_resets_after_seq_on_boot_mismatch() {
        let (_dir, daemon1, relay1) = daemon(20).await;
        let (_dir2, daemon2, relay2) = daemon(20).await;
        assert_eq!(daemon1.boot_id().len(), 32);
        assert!(daemon1
            .boot_id()
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_ne!(daemon1.boot_id(), daemon2.boot_id());

        relay1.deposit(ALLOWED, 1);
        let creds1 = PeerCredentials {
            pid: 0,
            uid: daemon1.daemon_uid,
            gid: 0,
        };
        let resp1 = daemon1
            .handle_op_with_creds(
                creds1,
                AgentOp::WaitInbox {
                    from_did: None,
                    after_seq: Some(0),
                    after_boot_id: None,
                    timeout_ms: 0,
                },
            )
            .await;
        let (seq1, boot1) = match resp1 {
            AgentResponse::Inbox {
                seq,
                daemon_boot_id,
                pending,
            } => {
                assert_eq!(seq, 1);
                assert_eq!(pending.len(), 1);
                (seq, daemon_boot_id.expect("daemon_boot_id must be set"))
            }
            other => panic!("expected Inbox, got {other:?}"),
        };

        // Simulate daemon restart: new daemon (boot2) has a brand-new message at seq=1.
        // Passing old after_seq=1 + old after_boot_id=boot1 must immediately return seq=1
        // without blocking for timeout_ms!
        relay2.deposit(ALLOWED, 1);
        let creds2 = PeerCredentials {
            pid: 0,
            uid: daemon2.daemon_uid,
            gid: 0,
        };
        let started = Instant::now();
        let resp2 = daemon2
            .handle_op_with_creds(
                creds2,
                AgentOp::WaitInbox {
                    from_did: None,
                    after_seq: Some(seq1),
                    after_boot_id: Some(boot1),
                    timeout_ms: 5_000,
                },
            )
            .await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "mismatched after_boot_id must wake immediately instead of blocking"
        );
        match resp2 {
            AgentResponse::Inbox {
                seq,
                daemon_boot_id,
                pending,
            } => {
                assert_eq!(seq, 1);
                assert_eq!(daemon_boot_id.as_deref(), Some(daemon2.boot_id()));
                assert_eq!(pending.len(), 1);
                assert_eq!(pending[0].from_did, ALLOWED);
            }
            other => panic!("expected Inbox, got {other:?}"),
        }
    }

    /// Peek at an inbox holding two messages from `DENIED` under `policy`.
    async fn peek_with_policy(policy: &str) -> (u64, Vec<(String, usize)>) {
        let relay = MockRelay {
            page_size: 20,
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
            path_segments: vec!["agents".to_string(), "bootstrap".to_string()],
            with_legacy_ed25519: false,
            accept_weak_custody: true,
            force: true,
            allowed_client_uids: Vec::new(),
        };
        CustodyIdentity::create_and_persist(&lock, &options).unwrap();
        drop(lock);
        std::fs::write(dir.path().join("policy.toml"), policy).unwrap();
        let mut config = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        config.accept_weak_custody = true;
        config.allow_insecure_local_relay = true;
        config.relay_url = Some(relay_url);
        let d = AgentDaemon::start(config).await.unwrap();

        relay.deposit(DENIED, 2);
        peek(&d).await
    }

    #[tokio::test]
    async fn empty_allowed_peers_is_open_only_without_an_explicit_allowlist() {
        let everyone = (2, vec![(DENIED.to_string(), 2)]);
        for open in ["allowed_peers = []\n", "peer_mode = \"open\"\n"] {
            assert_eq!(peek_with_policy(open).await, everyone, "{open}");
        }
        let closed = "peer_mode = \"allowlist\"\nallowed_peers = []\n";
        assert_eq!(peek_with_policy(closed).await.1, vec![]);
    }

    #[tokio::test]
    async fn non_empty_allowed_peers_drops_unpinned_inbound_relay_envelopes_and_audits() {
        let (_dir, daemon, _relay) = daemon(20).await;
        let mut acks = Vec::new();
        let mut staged = Vec::new();
        let mut did_fetch_state = crate::agent::PollDidFetchState::default();
        let relay_client = daemon.current_relay_client().unwrap();

        let denied_setup = crate::agent::relay_http::RelayInboxEnvelope {
            id: "env-setup-1".to_string(),
            from: DENIED.to_string(),
            to: String::new(),
            payload: BASE64_STANDARD.encode([0x07u8; 4]),
            msg_type: "session_setup".to_string(),
            receiver_index: None,
            setup_mac: None,
            created_at: None,
        };
        assert!(
            !daemon
                .process_relay_session_setup(
                    &relay_client,
                    &denied_setup,
                    &mut acks,
                    &mut crate::agent::PollDidFetchState::default(),
                )
                .await
        );

        let denied_msg = crate::agent::relay_http::RelayInboxEnvelope {
            id: "env-msg-1".to_string(),
            from: DENIED.to_string(),
            to: String::new(),
            payload: BASE64_STANDARD.encode([0x04u8; 4]),
            msg_type: "message".to_string(),
            receiver_index: None,
            setup_mac: None,
            created_at: None,
        };
        assert!(
            !daemon
                .process_relay_data_message(&denied_msg, &mut acks)
                .await
        );

        let denied_sealed = crate::agent::relay_http::RelayInboxEnvelope {
            id: "env-sealed-1".to_string(),
            from: DENIED.to_string(),
            to: String::new(),
            payload: BASE64_STANDARD.encode(b"not-even-decoded"),
            msg_type: SEALED_PQ_V1_RELAY_TYPE.to_string(),
            receiver_index: None,
            setup_mac: None,
            created_at: None,
        };
        daemon
            .process_relay_sealed_envelope(
                &denied_sealed,
                &mut acks,
                &mut staged,
                &mut did_fetch_state,
                crate::agent::SealedPurpose::Deliver,
            )
            .await;

        assert_eq!(acks, vec!["env-setup-1", "env-msg-1", "env-sealed-1"]);
        assert!(staged.is_empty());
        assert_eq!(did_fetch_state.fetches_used, 0);
        assert!(daemon.inbound_queue.lock().len() == 0);
        assert!(daemon.pending_senders(None).1.is_empty());

        let audit = std::fs::read_to_string(_dir.path().join("audit.jsonl")).unwrap();
        assert_eq!(audit.matches("sender denied by allowed_peers").count(), 3);
    }

    /// Regression test (Round 3): on a truncated first page (`has_more == true`) containing
    /// unread `sealed_pq_v1` OR unread unknown `msg_type` envelopes, once >300s have elapsed
    /// (`SEALED_RELIST_INTERVAL`), exactly ONE untyped refresh poll runs and updates
    /// `last_untyped_poll_at`; subsequent background ticks MUST NOT repeat untyped downloads.
    #[tokio::test]
    async fn truncated_combined_poll_does_not_repeat_untyped_after_relist_interval() {
        #[derive(Clone)]
        struct TruncatedRelay {
            page_size: usize,
            msg_type: String,
            envelopes: Arc<Mutex<Vec<(u64, String)>>>,
            untyped_polls: Arc<Mutex<usize>>,
        }

        async fn list_truncated(
            State(relay): State<TruncatedRelay>,
            Query(query): Query<HashMap<String, String>>,
        ) -> Json<Value> {
            let filter_type = query.get("type").map(String::as_str);
            if filter_type.is_none() {
                *relay.untyped_polls.lock() += 1;
            }
            if let Some(ft) = filter_type {
                if ft != relay.msg_type {
                    return Json(json!({ "messages": [], "count": 0, "has_more": false }));
                }
            }
            let after: u64 = query.get("after_id").map_or(0, |id| id.parse().unwrap());
            let inbox = relay.envelopes.lock();
            let rest: Vec<_> = inbox.iter().filter(|(id, _)| *id > after).collect();
            let messages: Vec<Value> = rest
                .iter()
                .take(relay.page_size)
                .map(|(id, from)| {
                    json!({
                        "id": id,
                        "from": from,
                        "payload": "",
                        "type": relay.msg_type,
                    })
                })
                .collect();
            Json(json!({
                "messages": messages,
                "count": messages.len(),
                "has_more": rest.len() > relay.page_size,
            }))
        }

        for msg_type in [SEALED_PQ_V1_RELAY_TYPE, "sealed_pq_v2"] {
            let envelopes: Vec<(u64, String)> =
                (1..=6u64).map(|id| (id, ALLOWED.to_string())).collect();
            let relay = TruncatedRelay {
                page_size: 4,
                msg_type: msg_type.to_string(),
                envelopes: Arc::new(Mutex::new(envelopes)),
                untyped_polls: Arc::new(Mutex::new(0)),
            };
            let app = Router::new()
                .route("/health", get(|| async { Json(json!({ "status": "ok" })) }))
                .route("/v2/messages", get(list_truncated))
                .with_state(relay.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay_url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await });

            std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
            let dir = tempfile::TempDir::new().unwrap();
            let lock = StateDirLock::acquire(dir.path()).unwrap();
            let options = InitIdentityOptions {
                host: "example.test".to_string(),
                path_segments: vec!["agents".to_string(), "trunc-test".to_string()],
                with_legacy_ed25519: false,
                accept_weak_custody: true,
                force: true,
                allowed_client_uids: Vec::new(),
            };
            CustodyIdentity::create_and_persist(&lock, &options).unwrap();
            drop(lock);
            std::fs::write(
                dir.path().join("policy.toml"),
                format!("allowed_peers = [\"{ALLOWED}\"]\n"),
            )
            .unwrap();
            let mut config = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
            config.accept_weak_custody = true;
            config.allow_insecure_local_relay = true;
            config.relay_url = Some(relay_url);
            let daemon = AgentDaemon::start(config).await.unwrap();

            // 1. Initial background poll performs 1 untyped truncated GET (`has_more == true`).
            daemon.poll_relay_inbox(true, None, None).await.unwrap();
            assert_eq!(
                *relay.untyped_polls.lock(),
                1,
                "msg_type={msg_type}: initial poll should issue 1 untyped GET"
            );

            // 2. Subsequent polls before 300s issue 0 untyped GETs.
            for _ in 0..3 {
                daemon.poll_relay_inbox(true, None, None).await.unwrap();
            }
            assert_eq!(
                *relay.untyped_polls.lock(),
                1,
                "msg_type={msg_type}: polls within 300s must stay typed"
            );

            // 3. Simulate >300s elapsed (`pass_started_at` AND `last_untyped_poll_at` aged past
            //    `SEALED_RELIST_INTERVAL`). Running 5 consecutive polls must trigger EXACTLY ONE
            //    periodic untyped refresh (updating `last_untyped_poll_at`), NOT 5!
            let expired = Instant::now()
                .checked_sub(SEALED_RELIST_INTERVAL + Duration::from_secs(1))
                .unwrap();
            {
                let mut tracker = daemon.inbox_tracker.lock();
                tracker.sealed.pass_started_at = Some(expired);
                tracker.sealed.last_untyped_poll_at = Some(expired);
            }
            *relay.untyped_polls.lock() = 0;
            for _ in 0..5 {
                daemon.poll_relay_inbox(true, None, None).await.unwrap();
            }
            assert_eq!(
                *relay.untyped_polls.lock(),
                1,
                "msg_type={msg_type}: after >300s on a truncated first page, only ONE untyped refresh may run across 5 polls"
            );
        }
    }
}
