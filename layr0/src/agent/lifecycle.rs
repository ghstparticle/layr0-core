//! Changing the identity of a running daemon: `operator.sock` serves the steps of
//! [`crate::custody::lifecycle`], and a commit takes effect here at once.

use std::path::Path;
use std::sync::atomic::Ordering;

use layr0_core::identity::IdentityKeypair;
use layr0_core::protocol::wire::WireDecode;
use layr0_core::routing::allowed_ips::PeerId;
use zeroize::Zeroizing;

use layr0_sdk::webvh::UpdateKeyAlgorithm;

use super::ops::{AgentResponse, LifecycleRequest, LifecycleState, SecretString};
use super::socket::PeerCredentials;
use super::{AgentDaemon, HandshakeInitPQ, PollDidFetchState, SESSION_DRAIN_WINDOW};
use crate::custody::lifecycle::{
    commit_staged, did_jsonl_uses_pq_update_keys, recovery_key_from_seed, stage_recovery,
    staged_change, ChangeKind, RecoverOptions,
};
use crate::custody::{CustodyError, CustodyIdentity, StateDirLock};

pub(super) fn warn_if_pending(state_dir: &Path) {
    if let Some(notice) = pending_notice(state_dir) {
        tracing::warn!("{notice}");
    }
}

fn pending_notice(state_dir: &Path) -> Option<String> {
    let kind = match staged_change(state_dir) {
        Ok(staged) => staged?.kind.as_str(),
        Err(e) => return Some(format!("The staged identity change cannot be read: {e}")),
    };
    Some(format!(
        "`layr0 {kind}` was started and not finished. Run it again: until then the published DID \
         log may name keys that this agent does not use yet."
    ))
}

/// The state of the identity in the locked directory. Contains no secrets.
pub(crate) fn inspect(lock: &StateDirLock) -> Result<LifecycleState, CustodyError> {
    let record = CustodyIdentity::read_public_record(lock.state_dir())?;
    let pq_update_keys = record.next_update_key_alg == Some(UpdateKeyAlgorithm::MlDsa65)
        || did_jsonl_uses_pq_update_keys(&record.did_jsonl);
    Ok(LifecycleState {
        state_dir: lock.state_dir().display().to_string(),
        did: record.did,
        kid: record.kid,
        did_jsonl: record.did_jsonl,
        revoked: record.revoked,
        pq_update_keys,
        staged: staged_change(lock.state_dir())?,
    })
}

impl AgentDaemon {
    pub(super) async fn op_lifecycle(
        &self,
        creds: PeerCredentials,
        op_name: &str,
        request: LifecycleRequest,
        operator_secret: Option<SecretString>,
    ) -> AgentResponse {
        if self.operator_secret.is_some() {
            let presented = operator_secret.as_ref().map(SecretString::expose);
            if let Err(message) = self.verify_operator_isolation(presented) {
                self.audit_peer_op(
                    &creds,
                    op_name,
                    "denied_operator_isolation_required",
                    Some(message),
                );
                return AgentResponse::Error {
                    code: "operator_isolation_required".to_string(),
                    message: message.to_string(),
                };
            }
        }
        match self.run_lifecycle_step(request).await {
            Ok(state) => {
                let detail = match &state.staged {
                    Some(s) => format!("staged={} version_id={}", s.kind.as_str(), s.version_id),
                    None => format!("kid={} revoked={}", state.kid, state.revoked),
                };
                self.audit_peer_op(&creds, op_name, "allowed", Some(&detail));
                AgentResponse::Lifecycle {
                    state: Box::new(state),
                }
            }
            Err(e) => {
                self.audit_peer_op(&creds, op_name, "error", Some(&e.to_string()));
                AgentResponse::Error {
                    code: "lifecycle_failed".to_string(),
                    message: e.to_string(),
                }
            }
        }
    }

    async fn run_lifecycle_step(
        &self,
        request: LifecycleRequest,
    ) -> Result<LifecycleState, CustodyError> {
        let uids = &self.policy.allowed_uids;
        // Every step holds the write lock, so steps from two clients cannot interleave.
        let mut id = self.identity.write().await;
        // A commit may be the retry of a revocation that could not erase every key.
        let allowed_when_revoked = matches!(
            request,
            LifecycleRequest::Inspect | LifecycleRequest::Commit { .. }
        );
        if !allowed_when_revoked && self.revoked.load(Ordering::SeqCst) {
            return Err(CustodyError::Revoked {
                did: id.did().to_string(),
            });
        }
        match request {
            LifecycleRequest::Inspect => {}
            LifecycleRequest::StageRotate { options } => {
                id.stage_rotation(&self.lock, &options, self.accept_weak_custody, uids)?;
            }
            LifecycleRequest::StageRevoke => {
                id.stage_revocation(&self.lock)?;
            }
            LifecycleRequest::StageRecover {
                did,
                base_did_jsonl,
                recovery_key,
                recovery_key_alg,
                next_recovery_key_hash,
                next_update_key_alg,
                kem_grace_days,
            } => {
                stage_recovery(
                    &self.lock,
                    RecoverOptions {
                        did: &did,
                        base_did_jsonl: &base_did_jsonl,
                        recovery_key: recovery_key_from_seed(
                            recovery_key.expose(),
                            recovery_key_alg,
                        )?,
                        next_recovery_key_hash: &next_recovery_key_hash,
                        next_update_key_alg,
                        kem_grace_days,
                        accept_weak_custody: self.accept_weak_custody,
                        allowed_client_uids: uids,
                    },
                )?;
            }
            LifecycleRequest::Commit { version_id } => {
                let kind = staged_change(self.state_dir())?
                    .filter(|s| s.version_id == version_id)
                    .map(|s| s.kind);
                let mut destroyed = Ok(());
                if kind == Some(ChangeKind::Revoke) {
                    // Stop before the files change: if erasing them fails, this agent must not
                    // go on with the copy in memory.
                    self.revoked.store(true, Ordering::SeqCst);
                    destroyed = id.destroy_keys();
                    self.end_all_sessions();
                    self.restart_relay_connection();
                }
                let committed =
                    commit_staged(&self.lock, &version_id, self.accept_weak_custody, uids)?;
                destroyed?;
                if let Some(new) = committed {
                    let kem_changed = new.x25519_public_bytes() != id.x25519_public_bytes();
                    *id = new;
                    if kem_changed {
                        let key = id.clone_x25519_for_session_manager()?;
                        self.adopt_x25519(key, kind == Some(ChangeKind::Recover));
                    }
                }
                self.restart_relay_connection();
            }
        }
        inspect(&self.lock)
    }

    /// Drop the relay's WebSocket, which was authenticated with the key we had before.
    fn restart_relay_connection(&self) {
        self.relay_ws_connected.store(false, Ordering::Release);
        self.relay_ws_gen_tx.send_modify(|g| *g = g.wrapping_add(1));
        self.wake_relay_poller_urgent();
    }

    /// Use a new static X25519 key from now on.
    ///
    /// Sessions made with the old one only decrypt for a while longer, and
    /// [`Self::run_rehandshakes`] replaces them. If the old key was `compromised` they end now.
    pub(super) fn adopt_x25519(&self, key: IdentityKeypair, compromised: bool) {
        let mut book = self.peers_by_did.lock();
        *self.x25519_secret_bytes.write() = Zeroizing::new(key.secret().to_bytes());
        self.session_manager.set_static_identity(key);
        let mut again = self.rehandshakes.lock();
        for entry in book.values_mut() {
            // Handshakes under way were made with the old key and cannot complete.
            entry.awaiting_confirm = false;
            entry.last_handshake_init_at = None;
            entry.repeatable_init = None;
            entry.answered_init = None;
            entry.answered_init_repeats_left = 0;
            self.v2_peer_dir.remove_peer(entry.peer_id);
            self.register_v2_responder(entry.peer_id, entry.x25519_pub, &entry.did, entry.addr);
            if compromised {
                // `PeerNotFound` only says that there was no session.
                let _ = self.session_manager.remove_peer(entry.peer_id);
            } else if self
                .session_manager
                .drain_peer(entry.peer_id, SESSION_DRAIN_WINDOW)
            {
                again.push((entry.did.clone(), entry.peer_id));
            }
        }
    }

    fn end_all_sessions(&self) {
        *self.relay_client.write() = None;
        let mut book = self.peers_by_did.lock();
        let dids: Vec<String> = book.keys().cloned().collect();
        for did in dids {
            self.quarantine_peer_in_ram_locked(&mut book, &did);
        }
        *self.x25519_secret_bytes.write() = Zeroizing::new([0u8; 32]);
        self.session_manager
            .set_static_identity(IdentityKeypair::generate());
    }

    /// Start the handshakes that a new X25519 key of ours calls for, so that peers learn of it
    /// while the old sessions still decrypt. One that fails is not repeated: the next message to
    /// that peer starts another.
    pub(super) async fn run_rehandshakes(&self) {
        if self.rehandshakes.lock().is_empty() {
            return;
        }
        // Our 0x07 has to reach the relay before any 0x08, as in `op_connect`. A poll that is
        // under way can take seconds, so try again at the next tick.
        let Ok(_poll) = self.relay_poll_lock.try_lock() else {
            return;
        };
        let peers = std::mem::take(&mut *self.rehandshakes.lock());
        for (did, peer_id) in peers {
            if let Err(e) = self.rehandshake(&did, peer_id).await {
                tracing::warn!(error = %e, "failed to renew a session after a key rotation");
            }
        }
        self.note_relay_activity();
        self.wake_relay_poller_urgent();
    }

    async fn rehandshake(&self, did: &str, peer_id: PeerId) -> Result<(), String> {
        if self.session_manager.session_wire_version(peer_id).is_some() {
            return Ok(());
        }
        let Some((peer_pub, addr)) = self
            .peers_by_did
            .lock()
            .get(did)
            .filter(|e| e.peer_id == peer_id)
            .map(|e| (e.x25519_pub, e.addr))
        else {
            return Ok(());
        };
        let relay = self.current_relay_client();
        if addr.is_none() && relay.is_none() {
            return Ok(());
        }
        let init = self
            .initiate_peer_handshake(did, &peer_pub, peer_id)
            .map_err(|e| e.to_string())?;
        if let Some(addr) = addr {
            self.udp
                .send_to(&init, addr)
                .await
                .map_err(|e| e.to_string())?;
        } else if let Some(relay) = relay {
            let index = HandshakeInitPQ::decode_from(&init)
                .map_err(|e| e.to_string())?
                .sender_index;
            if let Err(e) = relay
                .send_session_setup(&self.identity, did, Some(index.0), None, &init)
                .await
            {
                let _ = self
                    .session_manager
                    .cancel_pending_v2_handshake(peer_id, index);
                if let Some(entry) = self
                    .peers_by_did
                    .lock()
                    .get_mut(did)
                    .filter(|e| e.peer_id == peer_id)
                {
                    entry.awaiting_confirm = false;
                    entry.last_handshake_init_at = None;
                    entry.repeatable_init = None;
                }
                return Err(e.to_string());
            }
        }
        Ok(())
    }

    /// Read the DID logs of peers that have a live session and were not looked at lately.
    ///
    /// A handshake proves only an X25519 key, which still matches our pin after the peer revoked
    /// its DID. This notices the revocation and closes the session.
    pub(super) async fn refresh_live_peers(&self) {
        let live: Vec<String> = {
            let book = self.peers_by_did.lock();
            let has_session = |id| self.session_manager.session_wire_version(id).is_some();
            book.values()
                .filter(|entry| has_session(entry.peer_id))
                .map(|entry| entry.did.clone())
                .collect()
        };
        for did in live {
            if self.pinned_peer_is_stale(&did) {
                let mut budget = PollDidFetchState::default();
                let _ = self.refresh_pinned_peer(&did, &mut budget).await;
            }
        }
    }

    /// Erase replaced encryption keys whose grace period is over.
    pub(super) async fn erase_expired_kem(&self) {
        if !self.identity.read().await.has_expired_kem() {
            return;
        }
        let mut id = self.identity.write().await;
        if let Err(e) = id.erase_expired_kem(&self.lock, self.accept_weak_custody) {
            tracing::warn!(error = %e, "failed to erase expired encryption keys");
        }
    }

    pub(super) fn pending_change_notice(&self) -> Option<String> {
        pending_notice(self.state_dir())
    }
}
