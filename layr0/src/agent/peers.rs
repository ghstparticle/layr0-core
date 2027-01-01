//! The peers in force: reloading them from `policy.toml` while the daemon runs, and acting on
//! leases that expire.

use std::sync::atomic::Ordering;

use layr0_mcp::aliases::alias_for_did_in_dir;
use layr0_mcp::leases::OnExpiry;

use super::ops::{AgentResponse, LivePeer};
use super::policy::{PeerMode, PolicyDecision};
use super::policy_edit::PolicyFile;
use super::socket::PeerCredentials;
use super::{sanitize_audit_token, AgentDaemon, SocketChannel};

impl AgentDaemon {
    pub(super) fn op_list_peers(&self, creds: PeerCredentials) -> AgentResponse {
        self.audit_peer_op(&creds, "list_peers", "allowed", None);
        self.peers_response(Vec::new())
    }

    pub(super) fn op_peer_summary(&self, creds: PeerCredentials) -> AgentResponse {
        self.audit_peer_op(&creds, "peer_summary", "allowed", None);
        let (peer_mode, peers) = self.live_peer_snapshot();
        AgentResponse::PeerSummary { peer_mode, peers }
    }

    pub(super) fn op_reload_peers(
        &self,
        creds: PeerCredentials,
        disconnect: Option<String>,
    ) -> AgentResponse {
        if let Err(message) = self.reload_peers() {
            self.audit_peer_op(&creds, "reload_peers", "error", Some(&message));
            return AgentResponse::Error {
                code: "policy_reload_failed".to_string(),
                message,
            };
        }
        if let Some(did) = &disconnect {
            self.forget_pairing(did);
        }
        let disconnected = self.evict_peers(disconnect.as_deref());
        self.enforce_leases();
        let peers = self.peer_policy.read().allowed_peers.len();
        let detail = format!("allowed_peers={peers} disconnected={}", disconnected.len());
        self.audit_peer_op(&creds, "reload_peers", "allowed", Some(&detail));
        self.peers_response(disconnected)
    }

    pub(super) fn audit_peer_op(
        &self,
        creds: &PeerCredentials,
        op: &str,
        result: &str,
        detail: Option<&str>,
    ) {
        let _ = self.audit.record(creds.pid, creds.uid, op, result, detail);
    }

    /// Install the peer settings that `policy.toml` has now. On an error the settings in force
    /// stay as they are.
    pub(super) fn reload_peers(&self) -> Result<(), String> {
        let _reload = self.peer_reload_lock.lock();
        let config = self.read_policy_file()?.config;
        {
            let mut live = self.peer_policy.write();
            live.peer_mode = config.peer_mode;
            live.allowed_peers = config.allowed_peers;
            live.peer_leases = config.peer_leases;
        }
        // Mail from a newly admitted peer may already be waiting on the relay.
        self.invalidate_sealed_peek();
        self.wake_relay_poller_urgent();
        Ok(())
    }

    /// Read `policy.toml`, refusing to take a missing file for the default policy when that would
    /// turn an allowlist into an open door.
    pub(super) fn read_policy_file(&self) -> Result<PolicyFile, String> {
        let file = PolicyFile::read(self.state_dir())?;
        if self.peer_policy.read().peer_mode == PeerMode::Allowlist && !file.path().exists() {
            return Err(format!(
                "{} is missing; the allowlist in force was kept",
                file.path().display()
            ));
        }
        Ok(file)
    }

    /// Unregister every peer that is no longer admitted, and `also`, ending their sessions.
    fn evict_peers(&self, also: Option<&str>) -> Vec<String> {
        let evicted: Vec<String> = {
            let mut book = self.peers_by_did.lock();
            let evicted: Vec<String> = book
                .keys()
                .filter(|did| {
                    also == Some(did.as_str())
                        || !matches!(self.evaluate_peer(did), PolicyDecision::Allowed)
                })
                .cloned()
                .collect();
            for did in &evicted {
                self.quarantine_peer_in_ram_locked(&mut book, did);
            }
            evicted
        };
        if evicted.is_empty() {
            return evicted;
        }
        if let Err(e) = self.persist_peers() {
            tracing::warn!(error = %e, "failed to remove evicted peers from peers.cbor");
        }
        for did in &evicted {
            let detail = format!("peer={}", sanitize_audit_token(did, 160));
            let _ = self.audit.record(
                0,
                self.daemon_uid,
                "peer_evict",
                "session_closed",
                Some(&detail),
            );
        }
        evicted
    }

    /// Report each lease once when it expires, and end the sessions of peers it now denies.
    pub(super) fn enforce_leases(&self) {
        let now = self.clock.now();
        let expired: Vec<_> = self
            .peer_policy
            .read()
            .peer_leases
            .iter()
            .filter(|(_, lease)| lease.is_expired(now))
            .map(|(did, lease)| (did.clone(), *lease))
            .collect();
        for (did, lease) in expired {
            let key = (did.clone(), lease.expires_at.0);
            if !self.reported_leases.lock().insert(key) {
                continue;
            }
            let did = sanitize_audit_token(&did, 160);
            tracing::warn!(
                peer = %did,
                expired_at = %lease.expires_at,
                on_expiry = %lease.on_expiry,
                "peer lease expired; renew it with `layr0 peer renew`"
            );
            let _ = self.audit.record(
                0,
                self.daemon_uid,
                "peer_lease",
                "expired",
                Some(&format!(
                    "peer={did} expired_at={} on_expiry={}",
                    lease.expires_at, lease.on_expiry
                )),
            );
        }
        self.evict_peers(None);
    }

    /// Whether a registered peer has an expired `deny` lease, which `enforce_leases` will act on.
    pub(super) fn has_registered_peer_to_deny(&self) -> bool {
        let now = self.clock.now();
        let book = self.peers_by_did.lock();
        let policy = self.peer_policy.read();
        policy.peer_leases.iter().any(|(did, lease)| {
            lease.on_expiry == OnExpiry::Deny && lease.is_expired(now) && book.contains_key(did)
        })
    }

    /// The peer as an owner knows it: the alias, if there is one, and the DID.
    pub(super) fn peer_label(&self, did: &str) -> String {
        match alias_for_did_in_dir(did, self.state_dir()) {
            Some(alias) => format!("{alias} ({did})"),
            None => did.to_string(),
        }
    }

    /// Expired leases, then new pairings. Pairings say who the owner invited, so they are only
    /// for the operator channel.
    pub(super) fn owner_notices(&self, channel: SocketChannel) -> Vec<String> {
        let now = self.clock.now();
        let leases = self.peer_policy.read().peer_leases.clone();
        let mut notices: Vec<String> = leases
            .iter()
            .filter(|(_, lease)| lease.is_expired(now))
            .map(|(did, lease)| {
                let effect = match lease.on_expiry {
                    OnExpiry::Deny => "its messages are refused",
                    OnExpiry::Demote => "it is untrusted",
                };
                format!(
                    "The lease of {} expired at {}, so {effect}. Renew it with `layr0 peer renew`.",
                    self.peer_label(did),
                    lease.expires_at
                )
            })
            .collect();
        if self.revoked.load(Ordering::SeqCst) {
            notices.push("This identity has been revoked. Its keys are destroyed.".to_string());
        }
        if channel == SocketChannel::Operator {
            notices.extend(self.pending_change_notice());
            notices.extend(self.pairing_notices());
        }
        notices
    }

    fn live_peer_snapshot(&self) -> (PeerMode, Vec<LivePeer>) {
        let now = self.clock.now();
        let live = self.peer_policy.read().clone();
        let registered: Vec<(String, _)> = self
            .peers_by_did
            .lock()
            .iter()
            .map(|(did, entry)| (did.clone(), entry.peer_id))
            .collect();
        let mut dids = live.allowed_peers.clone();
        dids.extend(live.peer_leases.keys().cloned());
        dids.extend(registered.iter().map(|(did, _)| did.clone()));
        dids.sort();
        dids.dedup();
        let peers = dids
            .into_iter()
            .map(|did| LivePeer {
                pinned: live.allowed_peers.contains(&did),
                admitted: matches!(live.evaluate_peer_at(&did, now), PolicyDecision::Allowed),
                lease: live.peer_leases.get(&did).copied(),
                session: registered
                    .iter()
                    .find(|(d, _)| *d == did)
                    .is_some_and(|(_, id)| self.session_manager.peer_session_state(*id).is_some()),
                did,
            })
            .collect();
        (live.peer_mode, peers)
    }

    fn peers_response(&self, disconnected: Vec<String>) -> AgentResponse {
        let (peer_mode, peers) = self.live_peer_snapshot();
        AgentResponse::Peers {
            state_dir: self.state_dir().display().to_string(),
            peer_mode,
            peers,
            disconnected,
            owner_notices: self.owner_notices(SocketChannel::Operator),
        }
    }
}
