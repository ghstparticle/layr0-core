//! Background relay message processor.
//!
//! Reads from `WsRelayClient::try_recv()` and routes messages through
//! session_setup handling or AEAD decryption into the agent's inbox.
//! Replaces the 823-line `background.rs` that polled dead v1 endpoints.

use std::sync::Arc;
use std::time::Duration;

use base64::prelude::*;
use tracing::{debug, info, warn};

use layr0_core::auth::oversight::OversightAction;
use layr0_core::identity::keypair::ed25519_public_to_x25519;
use layr0_core::identity::keypair::SigningIdentity;
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{EphemeralOutcome, InboundOutcome, SessionManager, SetupRole};
use layr0_sdk::directory::DirectoryClient;
use layr0_sdk::ws_relay::RelayMessage;

use crate::tools::{invoke_message_request_id, AppState, InboxMessage, PeerEntry};

/// Spawn the background bridge task that reads from WsRelayClient and
/// processes messages into the agent's inbox.
pub fn spawn_relay_bridge(state: Arc<AppState>) {
    tokio::spawn(async move {
        // Wait for initial connection to be established
        tokio::time::sleep(Duration::from_secs(2)).await;

        loop {
            let msg = {
                let mut agent_state = state.agent_state.lock().await;
                match agent_state.relay.as_mut().map(|r| r.try_recv()) {
                    Some(Ok(Some(msg))) => msg,
                    Some(Ok(None)) | None => {
                        // Empty queue (reader alive) or no relay configured.
                        drop(agent_state);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    Some(Err(e)) => {
                        // Round-2 review I2: a dead WS reader must not be
                        // mistaken for an idle queue. Drop the dead client so
                        // status/readiness paths see "no relay" instead of a
                        // phantom-connected one; the webhook path (if
                        // registered) keeps delivering.
                        warn!(error = %e, "relay WebSocket reader dead — dropping relay client");
                        agent_state.relay = None;
                        drop(agent_state);
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        continue;
                    }
                }
            };

            // Skip self-echo
            {
                let agent_state = state.agent_state.lock().await;
                if let Some(my_did) = agent_state.identity_did.as_deref() {
                    if msg.from == my_did {
                        debug!(from = %msg.from, "skipping self-echo");
                        continue;
                    }
                }
            }

            process_relay_message(&msg, &state).await;
        }
    });
}

async fn process_relay_message(msg: &RelayMessage, state: &Arc<AppState>) {
    // Drop messages from blocked DIDs before any processing (session_setup or
    // message). This covers both the WS bridge loop and the webhook path.
    // Do not log content — avoid storing attacker payloads.
    {
        let agent_state = state.agent_state.lock().await;
        if agent_state.is_blocked(&msg.from) {
            info!(from = %msg.from, "blocked_message_dropped");
            return;
        }
    }

    match msg.msg_type.as_str() {
        "session_setup" => handle_session_setup(msg, state).await,

        "message" => {
            let ciphertext = match BASE64_STANDARD.decode(&msg.payload) {
                Ok(bytes) => bytes,
                Err(e) => {
                    warn!(from = %msg.from, error = %e, "message payload not valid base64");
                    return;
                }
            };

            let mut agent_state = state.agent_state.lock().await;
            if let Some(agent) = agent_state.agent.as_ref() {
                // B3 (GHST-1165): use the assembling variant so a peer that
                // fragments a large message (SDK UDP path) is reassembled
                // here too; single-fragment packets pass straight through.
                match agent
                    .session_manager()
                    .process_inbound_assembled(&ciphertext)
                {
                    Ok(InboundOutcome::FragmentBuffered(peer_id)) => {
                        debug!(from = %msg.from, peer_id = peer_id.0, "fragment buffered, awaiting rest of message");
                    }
                    Ok(InboundOutcome::Complete(peer_id, plaintext, action)) => {
                        // Honour core oversight policy first — Drop means the peer
                        // is blocked at the crypto layer (AEAD was skipped entirely).
                        if action == OversightAction::Drop {
                            info!(from = %msg.from, peer_id = peer_id.0, "oversight_drop — blocked at crypto layer");
                            return;
                        }

                        // Re-check blocklist under the same lock that will push to inbox.
                        // Covers TOCTOU: reject may have fired between the outer check
                        // and this point. Check both msg.from (relay envelope) and the
                        // resolved DID from the peer table.
                        let Some(authenticated_from) = agent_state
                            .peers
                            .iter()
                            .find(|p| p.peer_id == Some(peer_id.0))
                            .map(|p| p.did.clone())
                        else {
                            warn!(
                                peer_id = peer_id.0,
                                "authenticated message without peer identity dropped"
                            );
                            return;
                        };

                        if agent_state.is_blocked(&msg.from)
                            || agent_state.is_blocked(&authenticated_from)
                        {
                            info!(from = %msg.from, "blocked_message_dropped (post-decrypt)");
                            return;
                        }

                        // Honour the remaining oversight actions.
                        //
                        // `Queue` (peer OversightMode::Gated) is drop-with-audit
                        // in this release: the message is DROPPED and an audit
                        // line is emitted. This is destructive — there is NO
                        // hold/replay buffer; a real human-approval hold is a
                        // follow-up (GHST-551 family). We deliberately fail
                        // closed (drop) rather than the previous log-and-deliver
                        // so the public repo never advertises an enforced
                        // approval queue the code does not enforce.
                        if action == OversightAction::Queue {
                            info!(
                                from = %authenticated_from,
                                peer_id = peer_id.0,
                                "oversight_queue_dropped — Gated peer; message DROPPED with audit (no hold/replay; enforced approval queue is a follow-up)"
                            );
                            return;
                        }

                        // `Log` (Monitored) delivers with an audit trail.
                        if action == OversightAction::Log {
                            info!(from = %authenticated_from, peer_id = peer_id.0, "oversight_log — delivering with audit trail");
                        }

                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis();
                        let payload_str = String::from_utf8_lossy(&plaintext).to_string();
                        let request_id = invoke_message_request_id(&payload_str);
                        let inbox_msg = InboxMessage {
                            from: authenticated_from,
                            payload: payload_str,
                            received_at: format!("{now}"),
                            owner_auth: None,
                            contract: Default::default(),
                        };
                        let inbox_from = inbox_msg.from.clone();
                        let delivered_to_invoke = agent_state.deliver_invoke_reply(
                            &inbox_from,
                            request_id.as_deref(),
                            inbox_msg.clone(),
                        );
                        if !delivered_to_invoke {
                            agent_state.inbox_push(inbox_msg);
                            agent_state.announce_inbound(&inbox_from);
                        }
                        debug!(from = %msg.from, peer_id = peer_id.0, ?action, "AEAD-authenticated message buffered");
                    }
                    Err(e) => {
                        warn!(from = %msg.from, error = %e, "AEAD decryption failed — dropping");
                    }
                }
            }
        }

        other => {
            debug!(msg_type = other, "ignoring unknown message type");
        }
    }
}

/// Verdict of the inbound `session_setup` admission gate.
///
/// Computed by [`verify_inbound_session_setup`] from the message MAC and the
/// current peer table state, **before** any durable peer/session write. The
/// caller commits state only on [`SetupVerdict::AcceptUnknown`] /
/// [`SetupVerdict::AcceptKnown`]; a [`SetupVerdict::Reject`] leaves the peer
/// table, receiver indices, `session_setup_responded`, and tickets untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SetupVerdict {
    /// MAC verified against the DID-derived pubkey as `SetupRole::Initiator`
    /// (a peer-initiated first `session_setup`). Caller may now `add_relay_peer`,
    /// complete the ephemeral upgrade with `eph`, and set the receiver index.
    AcceptUnknown { eph: x25519_dalek::PublicKey },
    /// MAC verified against the already-committed peer in `role` (Responder:
    /// a reply to our setup; Initiator: glare or a restarted peer). Caller
    /// completes the ephemeral upgrade with `eph` (GHST-1393) and sets the
    /// receiver index.
    AcceptKnown {
        role: SetupRole,
        eph: x25519_dalek::PublicKey,
    },
    /// Missing, malformed, wrong-role, reflected, or otherwise unverifiable MAC.
    /// No durable state may be written.
    Reject,
}

/// Pure, synchronous inbound `session_setup` MAC admission gate (GHST-564 A1).
///
/// Role selection is the security-critical decision and is derived solely from
/// whether the peer is already committed:
///
/// - **Unknown peer** (`peer_id == None`): the only way a peer becomes known to
///   this MCP is for *us* to have initiated `session_setup` to it (as
///   `SetupRole::Initiator`, via `layr0_add_peer` / the reconnect-hint path).
///   So an inbound setup from an unknown DID is necessarily that peer's *first*
///   contact — the peer is the **Initiator**. We verify with
///   [`verify_session_setup_mac_with_pubkey`] (no committed `PeerId` exists yet,
///   so the committed-peer verifier would falsely reject), deriving the static
///   DH shared secret from the DID's X25519 key. This runs **before**
///   `add_relay_peer`, so a packet that never verifies never consumes a peer
///   slot (mirrors the core reference-agent GHST-107 ordering fix).
/// - **Known peer** (`peer_id == Some`): we already initiated, so this inbound
///   setup is the peer's **reply** — the peer is the **Responder**. We verify
///   with [`verify_session_setup_mac`] against the committed peer.
///
/// This selection rejects reflection in both directions: our own outbound
/// `Initiator` MAC reflected back arrives on the *known-peer* path and is
/// verified as `Responder` → role mismatch → reject; a `Responder` MAC replayed
/// from an *unknown* DID is verified as `Initiator` → role mismatch → reject.
///
/// `setup_mac_b64` is the raw base64 string from `RelayMessage::setup_mac`.
/// A `None` (missing MAC) or non-base64 value is rejected fail-closed.
fn verify_inbound_session_setup(
    session: &SessionManager,
    from: &str,
    peer_id: Option<PeerId>,
    receiver_index: u32,
    setup_mac_b64: Option<&str>,
    setup_payload: &[u8],
) -> SetupVerdict {
    // B2 (GHST-1164): index 0 is the reserved core `ReceiverIndex::NONE`
    // sentinel ("remote index not yet learned"); `ReceiverIndex::random()`
    // never generates it, and core outbound encryption refuses to send while
    // the stored index is NONE. Committing it would mark a peer ready whose
    // session can never send — reject before any MAC work, since a valid MAC
    // over the sentinel is still unusable.
    if receiver_index == layr0_core::types::ReceiverIndex::NONE.0 {
        warn!(from = %from, "session_setup rejected: reserved NONE receiver_index (0)");
        return SetupVerdict::Reject;
    }

    // Require a MAC for every inbound session_setup — fail closed on absence.
    let Some(setup_mac_b64) = setup_mac_b64 else {
        warn!(from = %from, "session_setup rejected: missing setup_mac");
        return SetupVerdict::Reject;
    };
    let setup_mac = match BASE64_STANDARD.decode(setup_mac_b64.as_bytes()) {
        Ok(mac) => mac,
        Err(e) => {
            warn!(from = %from, error = %e, "session_setup rejected: setup_mac not valid base64");
            return SetupVerdict::Reject;
        }
    };
    // GHST-1393: every setup must carry the sender's session ephemeral; the
    // MAC binds it. No static-only fallback.
    let eph = match layr0_core::session_manager::decode_setup_payload(setup_payload) {
        Ok(eph) => eph,
        Err(e) => {
            warn!(from = %from, error = %e, "session_setup rejected: invalid ephemeral payload");
            return SetupVerdict::Reject;
        }
    };

    match peer_id {
        // Known peer: prefer Responder (reply to our initiation). If that
        // fails, accept an authenticated Initiator MAC — simultaneous
        // restart leaves both sides Pending and both send Initiator.
        // Our own Initiator MAC reflected back still fails: producer and
        // counterparty identities are swapped.
        Some(peer_id) => {
            // Prefer Responder; short-circuits to Initiator only if that fails
            // (simultaneous restart). `||` keeps both accept-paths in one block
            // so a reflected self-MAC still can't pass (identities are swapped).
            let role = if session.verify_session_setup_mac(
                peer_id,
                SetupRole::Responder,
                receiver_index,
                &eph,
                &setup_mac,
            ) {
                Some(SetupRole::Responder)
            } else if session.verify_session_setup_mac(
                peer_id,
                SetupRole::Initiator,
                receiver_index,
                &eph,
                &setup_mac,
            ) {
                Some(SetupRole::Initiator)
            } else {
                None
            };
            if let Some(role) = role {
                SetupVerdict::AcceptKnown { role, eph }
            } else {
                warn!(from = %from, peer_id = peer_id.0, "session_setup rejected: known-peer MAC verification failed");
                SetupVerdict::Reject
            }
        }
        // Unknown peer → peer-initiated first contact → peer = Initiator.
        // Verify against the DID-derived pubkey WITHOUT committing a slot.
        None => {
            let Some(peer_pk) = derive_peer_x25519(from) else {
                warn!(from = %from, "session_setup rejected: no session and no key in the DID (did:webvh peers must be added with layr0_add_peer first)");
                return SetupVerdict::Reject;
            };
            if session.verify_session_setup_mac_with_pubkey(
                &peer_pk,
                SetupRole::Initiator,
                receiver_index,
                &eph,
                &setup_mac,
            ) {
                SetupVerdict::AcceptUnknown { eph }
            } else {
                warn!(from = %from, "session_setup rejected: initiator MAC verification failed");
                SetupVerdict::Reject
            }
        }
    }
}

/// Handle an inbound `session_setup` relay message.
///
/// Verify-before-mutate (GHST-564 A1): the inbound `setup_mac` is verified by
/// [`verify_inbound_session_setup`] **before** any durable write
/// (`add_relay_peer`, the receiver index, `session_setup_responded`, or a
/// session ticket). A rejected packet returns without touching state, and — the
/// dedup-suppression fix — without inserting into `session_setup_responded`, so
/// a rejected/unverifiable packet can never suppress a later *valid* packet for
/// the same `(did, receiver_index)`.
///
/// Concurrency: every durable write below happens while holding the
/// `tokio::sync::Mutex<AgentState>` (`AppState::agent_state`). The relay-bridge
/// session-setup handler is one writer; MCP tool handlers and the webhook path
/// are the others. The mutex serializes them, so the invariant — *no durable
/// peer/session write for an inbound `session_setup` until MAC verification
/// succeeds* — holds across all writers (no second writer can observe a
/// half-committed slot).
async fn handle_session_setup(msg: &RelayMessage, state: &Arc<AppState>) {
    // Round-2 review I3: absence of a receiver index must be modeled as
    // absence, never fabricated as 0 — committing a fabricated index can mark
    // a peer "ready" whose core session state is unusable. Mirrors the
    // reference-agent server's let-else skip. (An explicit 0 on the wire is
    // the reserved `ReceiverIndex::NONE` sentinel; the verification gate
    // rejects it before any durable write — B2, GHST-1164.)
    let Some(receiver_index) = msg.receiver_index else {
        warn!(from = %msg.from, "session_setup missing receiver_index — ignoring");
        return;
    };

    // Dedup read-only check: skip if we already responded to this
    // (peer_did, receiver_index). A *new* receiver_index means the remote
    // restarted and needs a fresh response. Insertion happens only AFTER a
    // successful, MAC-verified response (below) so a failed/rejected attempt
    // never locks out a later valid one.
    {
        let agent_state = state.agent_state.lock().await;
        let dedup_key = (msg.from.clone(), receiver_index);
        if agent_state.session_setup_responded.contains(&dedup_key) {
            debug!(
                from = %msg.from,
                receiver_index,
                "suppressing duplicate session_setup (already responded)"
            );
            return;
        }
    }

    info!(from = %msg.from, receiver_index, "processing session_setup");

    // Resolve the committed peer_id (if any) under the lock from the MCP's own
    // peer table — the authoritative MCP-side record of which peers we have
    // committed (and therefore initiated to). This determines the role we verify
    // against and whether we must auto-add after verification.
    let existing_peer_id = {
        let agent_state = state.agent_state.lock().await;
        agent_state
            .peers
            .iter()
            .find(|p| p.did == msg.from)
            .and_then(|p| p.peer_id)
            .map(PeerId)
    };

    // --- Verification gate. No durable state has been written above. ---
    let verdict = {
        let agent_state = state.agent_state.lock().await;
        let Some(agent) = agent_state.agent.as_ref() else {
            warn!(from = %msg.from, "session_setup dropped: no agent");
            return;
        };
        verify_inbound_session_setup(
            agent.session_manager(),
            &msg.from,
            existing_peer_id,
            receiver_index,
            msg.setup_mac.as_deref(),
            &BASE64_STANDARD
                .decode(msg.payload.as_bytes())
                .unwrap_or_default(),
        )
    };

    // The verified role and ephemeral drive the forward-secret upgrade below.
    let (setup_role, their_eph, unknown_peer) = match verdict {
        SetupVerdict::AcceptUnknown { eph } => (SetupRole::Initiator, eph, true),
        SetupVerdict::AcceptKnown { role, eph } => (role, eph, false),
        SetupVerdict::Reject => {
            // Fail closed: no peer entry, no receiver index, no dedup insert.
            info!(from = %msg.from, "session_setup rejected — no durable state written");
            return;
        }
    };

    // Whether this handler created the peer entry (as opposed to giving a
    // session to one already known by DID), so a failure undoes only that.
    let mut entry_created = false;
    if unknown_peer {
        // MAC verified as Initiator against the DID-derived pubkey. Only now
        // do we touch the directory and commit a durable peer slot.
        info!(from = %msg.from, "unknown peer verified — fetching from directory");
        let dir_url = {
            let agent_state = state.agent_state.lock().await;
            let env_url = std::env::var("LAYR0_DIRECTORY_URL").ok();
            crate::tools::resolve_directory_url(
                agent_state.directory_url.as_deref(),
                env_url.as_deref(),
            )
            .to_string()
        };
        let dir = DirectoryClient::new(&dir_url);
        if dir.get_card(&msg.from).await.is_err() {
            warn!(from = %msg.from, "session_setup dropped: peer not resolvable in directory");
            return;
        }
        let Some(pk) = derive_peer_x25519(&msg.from) else {
            warn!(from = %msg.from, "session_setup dropped: peer X25519 derivation failed post-verify");
            return;
        };
        let mut agent_state = state.agent_state.lock().await;
        // TOCTOU guard (codex R1 P1): the `existing_peer_id` snapshot that
        // selected the unknown-peer (Initiator) role was read under an
        // earlier lock that we released across the directory `await`. A
        // concurrent writer (a second inbound setup for this DID, the
        // webhook path, or `layr0_add_peer`) may have committed a peer
        // slot for `msg.from` in the meantime. `add_relay_peer` always
        // allocates a FRESH peer_id, so calling it again would create a
        // duplicate session/peer entry for one DID. Re-resolve known/unknown
        // under this commit lock; if the DID became known, abort the
        // unknown-path commit (fail-closed — the racing writer already
        // committed; a later valid setup is handled on the known path).
        if agent_state.is_blocked(&msg.from) {
            return;
        }
        let now_known = agent_state
            .peers
            .iter()
            .any(|p| p.did == msg.from && p.peer_id.is_some());
        if now_known {
            info!(from = %msg.from, "session_setup unknown-path commit aborted: peer became known during directory fetch (TOCTOU guard) — no duplicate slot");
            return;
        }
        let Some(agent) = agent_state.agent.as_ref() else {
            warn!(from = %msg.from, "session_setup dropped: no agent post-verify");
            return;
        };
        match agent.add_relay_peer(&pk, &msg.from) {
            Ok(peer_id) => {
                info!(from = %msg.from, peer_id = peer_id.0, "auto-added peer (MAC-verified)");
                // Reuse an entry known by DID but without a session (after a
                // reconnect, or from discovery): a second entry for the DID
                // would be shadowed by the first in every lookup.
                match agent_state.peers.iter_mut().find(|p| p.did == msg.from) {
                    Some(entry) => {
                        entry.peer_id = Some(peer_id.0);
                        entry.reset_handshake();
                    }
                    None => {
                        entry_created = true;
                        agent_state.peers.push(PeerEntry::new(
                            msg.from.clone(),
                            None,
                            Some(peer_id.0),
                        ));
                    }
                }
            }
            Err(e) => {
                warn!(from = %msg.from, error = %e, "failed to auto-add peer post-verify");
                return;
            }
        }
    } else {
        debug!(from = %msg.from, role = ?setup_role, "known peer verified");
    }

    // Everything after verification — upgrade + index (one core transaction,
    // `accept_peer_setup`, GHST-1393), readiness flags, the reply, and the
    // dedup record — happens under ONE `agent_state` hold. Concurrent setups
    // for this peer (WS bridge + webhook) therefore run strictly one after the
    // other: no handler can reply for, or record readiness against, a session
    // another handler replaced mid-way. Ready still requires confirmed
    // delivery of OUR index for the CURRENT session (a rebuild resets it).
    let committed_here = matches!(verdict, SetupVerdict::AcceptUnknown { .. });
    // The verdict gate already required a present, valid-base64 MAC; the core
    // re-verifies it inside the accept transaction against the session it
    // upgrades (a session replaced since the gate must not consume it).
    let setup_mac_bytes = BASE64_STANDARD
        .decode(msg.setup_mac.as_deref().unwrap_or_default().as_bytes())
        .unwrap_or_default();

    let mut agent_state = state.agent_state.lock().await;
    if agent_state.is_blocked(&msg.from) {
        return;
    }
    let peer_id = agent_state
        .peers
        .iter()
        .find(|p| p.did == msg.from)
        .and_then(|p| p.peer_id)
        .map(PeerId);
    let (Some(agent), Some(peer_id)) = (agent_state.agent.as_ref(), peer_id) else {
        warn!(from = %msg.from, "session_setup dropped: no agent or peer slot post-verify");
        return;
    };
    let outcome = match agent.session_manager().accept_peer_setup(
        peer_id,
        setup_role,
        their_eph,
        layr0_core::types::ReceiverIndex(receiver_index),
        &setup_mac_bytes,
    ) {
        Ok(outcome) => outcome,
        Err(e) => {
            warn!(from = %msg.from, error = %e,
                "session_setup ephemeral rejected — no index learned, no reply");
            // Fail closed: a first-contact peer committed by THIS handler must
            // not stay allocated after its setup failed (e.g. a MAC-valid but
            // non-contributory ephemeral).
            if committed_here {
                let _ = agent.remove_peer_by_did(&msg.from);
                if entry_created {
                    agent_state.peers.retain(|p| p.did != msg.from);
                } else if let Some(entry) = agent_state.peers.iter_mut().find(|p| p.did == msg.from)
                {
                    entry.peer_id = None;
                    entry.reset_handshake();
                }
            }
            return;
        }
    };
    debug!(from = %msg.from, ?outcome, "ephemeral upgrade");
    if let Some(entry) = agent_state.peers.iter_mut().find(|p| p.did == msg.from) {
        if outcome == EphemeralOutcome::Rebuilt {
            // The peer restarted: our index for the new session has not been
            // delivered yet, whatever the old session's flags said.
            entry.mark_setup_failed();
        }
        entry.mark_remote_learned();
    }

    let sent = send_session_setup_response(&mut agent_state, &msg.from, &their_eph).await;

    // Record in dedup set only if the send succeeded — failed sends must not
    // lock out the peer on retry. Cap at 10,000 entries to bound memory; full
    // clear is safe because the worst case is re-sending one session_setup
    // response per peer.
    if let Some(entry) = agent_state.peers.iter_mut().find(|p| p.did == msg.from) {
        if sent {
            entry.mark_setup_delivered();
        } else {
            entry.mark_setup_failed();
        }
    }
    if sent {
        if agent_state.session_setup_responded.len() >= 10_000 {
            warn!("session_setup dedup set at capacity (10,000) — clearing");
            agent_state.session_setup_responded.clear();
        }
        agent_state
            .session_setup_responded
            .insert((msg.from.clone(), receiver_index));
    }
}

/// Send our session_setup response via WsRelayClient.
///
/// Presents any cached session ticket for this peer (skips rate limiting on
/// reconnection). Stores the returned ticket for future use.
/// Returns `true` if the response was sent successfully, `false` on error or
/// if no relay is connected (so the caller can skip dedup recording).
///
/// The caller holds the `agent_state` lock for the whole setup transaction.
/// `answering` is the ephemeral of the setup being replied to; the session
/// must still be bound to it (a defensive check — under the caller's single
/// hold nothing else can have replaced it), otherwise nothing is sent.
async fn send_session_setup_response(
    agent_state: &mut crate::tools::AgentState,
    to_did: &str,
    answering: &x25519_dalek::PublicKey,
) -> bool {
    let peer_id = agent_state
        .peers
        .iter()
        .find(|p| p.did == to_did)
        .and_then(|p| p.peer_id)
        .map(PeerId);

    let Some(peer_id) = peer_id else {
        warn!(to = %to_did, "cannot send session_setup response without peer_id");
        return false;
    };

    let Some(agent) = agent_state.agent.as_ref() else {
        warn!(to = %to_did, "cannot send session_setup response without agent");
        return false;
    };

    if agent.session_manager().their_ephemeral_for_peer(peer_id) != Some(*answering) {
        debug!(to = %to_did, peer_id = peer_id.0,
            "session superseded by a concurrent setup — not replying to this one");
        return false;
    }

    let recv_idx = agent
        .session_manager()
        .receiver_index_for_peer(peer_id)
        .map(|idx| idx.0)
        .unwrap_or(0);
    let Some(setup_mac) =
        agent
            .session_manager()
            .session_setup_mac(peer_id, SetupRole::Responder, recv_idx)
    else {
        warn!(to = %to_did, peer_id = peer_id.0, "cannot send session_setup response without setup MAC");
        return false;
    };
    let setup_mac_b64 = BASE64_STANDARD.encode(&setup_mac);
    let Some(setup_payload) = agent.session_manager().session_setup_payload(peer_id) else {
        warn!(to = %to_did, peer_id = peer_id.0, "cannot send session_setup response without session ephemeral");
        return false;
    };

    let to_did_owned = to_did.to_string();
    let cached_ticket = agent_state.session_tickets.get(&to_did_owned).cloned();
    if let Some(relay) = agent_state.relay.as_mut() {
        match relay
            .send_session_setup(
                &to_did_owned,
                recv_idx,
                &setup_mac_b64,
                &setup_payload,
                cached_ticket.as_deref(),
            )
            .await
        {
            Ok(resp) => {
                info!(to = %to_did_owned, recv_idx, has_ticket = resp.session_ticket.is_some(), "sent session_setup response");
                if let Some(ticket) = resp.session_ticket {
                    agent_state.session_tickets.insert(to_did_owned, ticket);
                }
                true
            }
            Err(e) => {
                warn!(to = %to_did_owned, error = %e, "failed to send session_setup response");
                false
            }
        }
    } else {
        false
    }
}

/// Process a webhook-delivered message. Uses the same logic as the bridge
/// task — session_setup routing and AEAD decryption. Called from server.rs.
pub async fn process_webhook_message(msg: &RelayMessage, state: &Arc<AppState>) {
    process_relay_message(msg, state).await;
}

/// Derive the peer's X25519 public key from their `did:key`.
///
/// Returns `None` for `did:webvh`, whose key is only in a log on the peer's own host. An
/// unauthenticated first contact must not make this process fetch from a host the sender
/// chose, so such a peer is admitted only after `layr0_add_peer` (which resolves the log)
/// has given it a session.
fn derive_peer_x25519(did: &str) -> Option<x25519_dalek::PublicKey> {
    let ed25519_vk = SigningIdentity::verifying_key_from_did(did).ok()?;
    let x25519_bytes = ed25519_public_to_x25519(ed25519_vk.as_bytes())?;
    Some(x25519_dalek::PublicKey::from(x25519_bytes))
}

#[cfg(test)]
mod tests {
    //! Inbound `session_setup` MAC admission gate tests (GHST-564 A1).
    //!
    //! These exercise [`verify_inbound_session_setup`] against real crypto. Two
    //! `StandaloneAgent`s are built — `local` (the MCP, the responder to inbound
    //! first-contact setups) and `peer` (the remote). Each adds the other as a
    //! relay peer, so both share the static-static DH secret the setup MAC is
    //! keyed by. The role binding is what makes the reflection cases fail.
    //!
    //! Fail-before/pass-after: before this change `relay_bridge.rs` had no
    //! `verify_session_setup_mac*` call at all (the handler auto-added peers and
    //! set receiver indices with zero MAC checking), so every assertion below
    //! that expects `Reject` would have been a pass-through admission. The
    //! function under test did not exist; its `Reject` arms ARE the fix.

    use super::*;
    use layr0_core::identity::keypair::SigningIdentity;
    use layr0_core::routing::allowed_ips::PeerId;
    use layr0_core::session_manager::SetupRole;
    use layr0_core::types::OversightMode;

    /// Build session state with a fresh identity. These tests exercise
    /// session_setup verification only, so they avoid UDP transport binding.
    fn make_session() -> (SigningIdentity, SessionManager, String) {
        let identity = SigningIdentity::generate();
        let did = identity.to_did_key();
        let session = SessionManager::new(identity.derive_dh_keypair());
        (identity, session, did)
    }

    fn add_relay_peer(
        session: &SessionManager,
        peer_public_key: &x25519_dalek::PublicKey,
    ) -> PeerId {
        let peer_id = PeerId(session.peer_count() as u32);
        session
            .add_peer(peer_public_key, peer_id, OversightMode::Autonomous)
            .expect("add peer");
        peer_id
    }

    fn mac_b64(
        session: &SessionManager,
        peer_id: PeerId,
        role: SetupRole,
        recv_idx: u32,
    ) -> String {
        let mac = session
            .session_setup_mac(peer_id, role, recv_idx)
            .expect("mac");
        BASE64_STANDARD.encode(&mac)
    }

    /// The v1 setup payload (session ephemeral) a manager sends for `peer_id`.
    fn payload(session: &SessionManager, peer_id: PeerId) -> Vec<u8> {
        session.session_setup_payload(peer_id).expect("payload")
    }

    fn eph(session: &SessionManager, peer_id: PeerId) -> x25519_dalek::PublicKey {
        layr0_core::session_manager::decode_setup_payload(&payload(session, peer_id)).unwrap()
    }

    /// Valid first-contact setup from an UNKNOWN peer (peer = Initiator) is
    /// admitted via the DID-derived pubkey path, with no peer committed yet,
    /// and carries the peer's session ephemeral.
    #[tokio::test]
    async fn valid_initiator_setup_unknown_peer_accepted() {
        let (_local_id, local, local_did) = make_session();
        let (_peer_id_id, peer, peer_did) = make_session();

        let local_pk = derive_peer_x25519(&local_did).unwrap();
        let peer_local_id = add_relay_peer(&peer, &local_pk);
        let peer_recv = peer.receiver_index_for_peer(peer_local_id).unwrap().0;
        let mac = mac_b64(&peer, peer_local_id, SetupRole::Initiator, peer_recv);

        let verdict = verify_inbound_session_setup(
            &local,
            &peer_did,
            None, // unknown peer
            peer_recv,
            Some(&mac),
            &payload(&peer, peer_local_id),
        );
        assert_eq!(
            verdict,
            SetupVerdict::AcceptUnknown {
                eph: eph(&peer, peer_local_id)
            }
        );
    }

    /// Valid reply from a KNOWN peer (peer = Responder) is admitted. The reply
    /// binds OUR current session ephemeral.
    #[tokio::test]
    async fn valid_responder_setup_known_peer_accepted() {
        let (_local_id, local, local_did) = make_session();
        let (_peer_id_id, peer, peer_did) = make_session();

        let peer_pk = derive_peer_x25519(&peer_did).unwrap();
        let committed = add_relay_peer(&local, &peer_pk);

        // The peer accepted our Initiator setup, then replies as Responder.
        let local_pk = derive_peer_x25519(&local_did).unwrap();
        let peer_committed = add_relay_peer(&peer, &local_pk);
        peer.accept_peer_ephemeral(peer_committed, SetupRole::Initiator, eph(&local, committed))
            .unwrap();
        let peer_recv = peer.receiver_index_for_peer(peer_committed).unwrap().0;
        let mac = mac_b64(&peer, peer_committed, SetupRole::Responder, peer_recv);

        let verdict = verify_inbound_session_setup(
            &local,
            &peer_did,
            Some(committed), // known peer
            peer_recv,
            Some(&mac),
            &payload(&peer, peer_committed),
        );
        assert_eq!(
            verdict,
            SetupVerdict::AcceptKnown {
                role: SetupRole::Responder,
                eph: eph(&peer, peer_committed)
            }
        );
    }

    /// Missing MAC is rejected (fail-closed) — both known and unknown paths.
    #[tokio::test]
    async fn missing_mac_rejected() {
        let (_local_id, local, _local_did) = make_session();
        let (_peer_id_id, _peer, peer_did) = make_session();

        let verdict = verify_inbound_session_setup(&local, &peer_did, None, 7, None, &[]);
        assert_eq!(verdict, SetupVerdict::Reject, "unknown-peer missing MAC");

        let peer_pk = derive_peer_x25519(&peer_did).unwrap();
        let committed = add_relay_peer(&local, &peer_pk);
        let verdict =
            verify_inbound_session_setup(&local, &peer_did, Some(committed), 7, None, &[]);
        assert_eq!(verdict, SetupVerdict::Reject, "known-peer missing MAC");
    }

    /// Non-base64 MAC is rejected (fail-closed).
    #[tokio::test]
    async fn invalid_base64_mac_rejected() {
        let (_local_id, local, _local_did) = make_session();
        let (_peer_id_id, _peer, peer_did) = make_session();

        let verdict =
            verify_inbound_session_setup(&local, &peer_did, None, 7, Some("!!!not base64!!!"), &[]);
        assert_eq!(verdict, SetupVerdict::Reject);
    }

    /// GHST-1393: a setup with a valid MAC but no (or a malformed) ephemeral
    /// payload is rejected — there is no static-only fallback.
    #[tokio::test]
    async fn missing_or_malformed_ephemeral_payload_rejected() {
        let (_local_id, local, local_did) = make_session();
        let (_peer_id_id, peer, peer_did) = make_session();

        let local_pk = derive_peer_x25519(&local_did).unwrap();
        let peer_local_id = add_relay_peer(&peer, &local_pk);
        let peer_recv = peer.receiver_index_for_peer(peer_local_id).unwrap().0;
        let mac = mac_b64(&peer, peer_local_id, SetupRole::Initiator, peer_recv);

        for bad in [vec![], vec![1u8; 32], vec![2u8; 33]] {
            let verdict =
                verify_inbound_session_setup(&local, &peer_did, None, peer_recv, Some(&mac), &bad);
            assert_eq!(verdict, SetupVerdict::Reject, "payload {bad:?}");
        }
        // A well-formed payload carrying a DIFFERENT ephemeral fails the MAC.
        let mut swapped = payload(&peer, peer_local_id);
        swapped[1] ^= 0xff;
        let verdict =
            verify_inbound_session_setup(&local, &peer_did, None, peer_recv, Some(&mac), &swapped);
        assert_eq!(verdict, SetupVerdict::Reject, "swapped ephemeral");
    }

    /// Reflection: an attacker reflects OUR own outbound Initiator setup back
    /// to us as a KNOWN peer. Neither role verifies (identities are swapped).
    #[tokio::test]
    async fn reflected_initiator_mac_rejected_on_known_path() {
        let (_local_id, local, _local_did) = make_session();
        let (_peer_id_id, _peer, peer_did) = make_session();

        let peer_pk = derive_peer_x25519(&peer_did).unwrap();
        let committed = add_relay_peer(&local, &peer_pk);
        let our_recv = local.receiver_index_for_peer(committed).unwrap().0;
        let reflected = mac_b64(&local, committed, SetupRole::Initiator, our_recv);

        let verdict = verify_inbound_session_setup(
            &local,
            &peer_did,
            Some(committed),
            our_recv,
            Some(&reflected),
            &payload(&local, committed),
        );
        assert_eq!(verdict, SetupVerdict::Reject);
    }

    /// Wrong role: a Responder-role MAC arriving on the unknown-peer
    /// (Initiator) path is rejected.
    #[tokio::test]
    async fn responder_mac_rejected_on_unknown_path() {
        let (_local_id, local, local_did) = make_session();
        let (_peer_id_id, peer, peer_did) = make_session();

        let local_pk = derive_peer_x25519(&local_did).unwrap();
        let peer_committed = add_relay_peer(&peer, &local_pk);
        // Bind the peer's session to some initiator ephemeral so it can mint a
        // Responder MAC at all.
        let stray = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([9u8; 32]));
        peer.accept_peer_ephemeral(peer_committed, SetupRole::Initiator, stray)
            .unwrap();
        let peer_recv = peer.receiver_index_for_peer(peer_committed).unwrap().0;
        let wrong_role = mac_b64(&peer, peer_committed, SetupRole::Responder, peer_recv);

        let verdict = verify_inbound_session_setup(
            &local,
            &peer_did,
            None,
            peer_recv,
            Some(&wrong_role),
            &payload(&peer, peer_committed),
        );
        assert_eq!(verdict, SetupVerdict::Reject);
    }

    /// A tampered receiver index invalidates an otherwise-valid initiator MAC.
    #[tokio::test]
    async fn tampered_receiver_index_rejected() {
        let (_local_id, local, local_did) = make_session();
        let (_peer_id_id, peer, peer_did) = make_session();

        let local_pk = derive_peer_x25519(&local_did).unwrap();
        let peer_committed = add_relay_peer(&peer, &local_pk);
        let peer_recv = peer.receiver_index_for_peer(peer_committed).unwrap().0;
        let mac = mac_b64(&peer, peer_committed, SetupRole::Initiator, peer_recv);

        let verdict = verify_inbound_session_setup(
            &local,
            &peer_did,
            None,
            peer_recv.wrapping_add(1),
            Some(&mac),
            &payload(&peer, peer_committed),
        );
        assert_eq!(verdict, SetupVerdict::Reject);
    }

    /// B2 (GHST-1164): receiver_index 0 is the reserved core
    /// `ReceiverIndex::NONE` sentinel. A validly-MACed setup over it is
    /// rejected on both the unknown- and known-peer paths.
    #[tokio::test]
    async fn none_sentinel_receiver_index_rejected_despite_valid_mac() {
        let (_local_id, local, local_did) = make_session();
        let (_peer_id_id, peer, peer_did) = make_session();

        let local_pk = derive_peer_x25519(&local_did).unwrap();
        let peer_local_id = add_relay_peer(&peer, &local_pk);
        let sentinel = layr0_core::types::ReceiverIndex::NONE.0;

        let mac = mac_b64(&peer, peer_local_id, SetupRole::Initiator, sentinel);
        let verdict = verify_inbound_session_setup(
            &local,
            &peer_did,
            None,
            sentinel,
            Some(&mac),
            &payload(&peer, peer_local_id),
        );
        assert_eq!(verdict, SetupVerdict::Reject, "unknown-peer path");

        let peer_pk = derive_peer_x25519(&peer_did).unwrap();
        let committed = add_relay_peer(&local, &peer_pk);
        peer.accept_peer_ephemeral(peer_local_id, SetupRole::Initiator, eph(&local, committed))
            .unwrap();
        let mac = mac_b64(&peer, peer_local_id, SetupRole::Responder, sentinel);
        let verdict = verify_inbound_session_setup(
            &local,
            &peer_did,
            Some(committed),
            sentinel,
            Some(&mac),
            &payload(&peer, peer_local_id),
        );
        assert_eq!(verdict, SetupVerdict::Reject, "known-peer path");
    }

    /// Glare / restart: both sides are known and both send Initiator. The
    /// known-peer path accepts the peer's Initiator MAC and reports the role.
    #[tokio::test]
    async fn initiator_setup_known_pending_peer_accepted() {
        let (_local_id, local, local_did) = make_session();
        let (_peer_id_id, peer, peer_did) = make_session();

        let peer_pk = derive_peer_x25519(&peer_did).unwrap();
        let committed = add_relay_peer(&local, &peer_pk);
        let local_pk = derive_peer_x25519(&local_did).unwrap();
        let peer_committed = add_relay_peer(&peer, &local_pk);
        let peer_recv = peer.receiver_index_for_peer(peer_committed).unwrap().0;
        let mac = mac_b64(&peer, peer_committed, SetupRole::Initiator, peer_recv);

        let verdict = verify_inbound_session_setup(
            &local,
            &peer_did,
            Some(committed),
            peer_recv,
            Some(&mac),
            &payload(&peer, peer_committed),
        );
        assert_eq!(
            verdict,
            SetupVerdict::AcceptKnown {
                role: SetupRole::Initiator,
                eph: eph(&peer, peer_committed)
            }
        );
    }
}

#[cfg(test)]
mod missing_receiver_index_tests {
    use super::*;
    use crate::tools::AppState;

    /// Round-2 review I3 regression (fails on 04bff7c, where a missing
    /// receiver_index was fabricated as 0 and committed): a session_setup
    /// without a receiver index must be ignored entirely — no peer entry, no
    /// dedup record, no readiness progress.
    #[tokio::test]
    async fn session_setup_without_receiver_index_is_ignored() {
        let state = Arc::new(AppState {
            agent_state: tokio::sync::Mutex::new(
                crate::tools::AgentState::new(None, None).unwrap(),
            ),
            invoke_lock: tokio::sync::Mutex::new(()),
            api_token: None,
            protocol_mode: crate::protocol::ProtocolMode::Dual,
            idempotency: crate::idempotency::Ledger::in_memory(),
            daemon_mode: false,
        });
        let msg = RelayMessage {
            from: "did:key:zPeerWithoutIndex".to_string(),
            msg_type: "session_setup".to_string(),
            payload: String::new(),
            receiver_index: None,
            ts: None,
            id: None,
            setup_mac: None,
        };

        handle_session_setup(&msg, &state).await;

        let agent_state = state.agent_state.lock().await;
        assert!(
            agent_state.peers.iter().all(|p| p.did != msg.from),
            "no peer entry may be created without a receiver index"
        );
        assert!(
            !agent_state
                .session_setup_responded
                .iter()
                .any(|(did, _)| did == &msg.from),
            "no dedup record may be committed without a receiver index"
        );
    }
}

#[cfg(test)]
#[path = "reject_crypto_tests.rs"]
mod reject_crypto_tests;
