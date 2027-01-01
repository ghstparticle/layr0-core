//! One-time invites: a peer that presents the token of an open invite is pinned without the owner
//! typing its DID.
//!
//! The daemon never stores a token, only its SHA-256, in `<state_dir>/invites.json`. It is the
//! only writer of that file. An invite is removed from it before the peer is pinned, so a token
//! works at most once, whatever crashes or races.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::prelude::*;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use layr0_mcp::aliases::{validate_alias_name, PeerAliases};
use layr0_mcp::leases::{OnExpiry, PeerLease, Timestamp, MAX_LEASE_SECS};
use layr0_mcp::tools::{
    forget_trust_in, load_blocklist_at, resolve_peer_keys_with_evidence, stored_trust_level_in,
};

use super::contract::Outbound;
use super::ops::{AgentResponse, InviteInfo, SecretString, WebvhLogBundle};
use super::policy_edit::{PeerEdit, PolicyEditError};
use super::relay_http::RelayClientError;
use super::socket::PeerCredentials;
use super::{
    sanitize_audit_token, AgentDaemon, PollDidFetchState, SealedOutcome, SealedPurpose,
    ValidatedPeerDid, MAX_RELAY_ACK_BATCH, SEALED_PQ_V1_RELAY_TYPE,
};
use crate::custody::{atomic_write_bytes_checked, AtomicWriteError};

/// `type` of the message that answers an invite.
pub const PAIR_ACCEPT_TYPE: &str = "layr0-pair-accept-v1";

/// Default bounded time `layr0 peer add <invite>` waits for the inviter to redeem the invite
/// and complete Wire v2 setup (overridable via `--no-wait`, backward-compatible with older/offline inviters).
pub const DEFAULT_INVITE_ACK_WAIT_MS: u64 = 5_000;
/// Hard ceiling on `AnswerInvite.wait_timeout_ms` so callers cannot stall the daemon indefinitely.
const MAX_INVITE_ACK_WAIT_MS: u64 = 15_000;
/// Brief pause after sending `layr0-pair-accept-v1` before the first `0x07` probe so the inviter's
/// `sweep_invites` can process the invite-accept first.
const POST_INVITE_INITIAL_GRACE: Duration = Duration::from_millis(100);

pub const MIN_INVITE_TTL_SECS: u64 = 60;
pub const MAX_INVITE_TTL_SECS: u64 = 30 * 24 * 60 * 60;
pub const MAX_OPEN_INVITES: usize = 16;

/// Largest base64 payload the sweep looks into. An answer to an invite is about 6 KiB, most of it
/// the ML-DSA-65 signature and the ML-KEM-768 ciphertext.
pub(super) const MAX_PAIR_ACCEPT_B64_LEN: usize = 8 * 1024;

/// Strangers' envelopes the daemon authenticates per minute, in total and per sender.
const CHECKS_PER_MINUTE: usize = 12;
const CHECKS_PER_SENDER_PER_MINUTE: usize = 3;

const MAX_PAGES_PER_SWEEP: usize = 3;
/// Relay ids within one millisecond are unordered, so a late one can sort before the cursor.
const SWEEP_RESTART_INTERVAL: Duration = Duration::from_secs(300);

/// Finished pairings kept for the owner notice, and for how long.
const MAX_PAIRINGS: usize = 32;
const PAIRING_NOTICE_SECS: i64 = 7 * 24 * 60 * 60;

const POLICY_EDIT_ATTEMPTS: usize = 5;

/// Lowercase hex SHA-256 of an invite token.
pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// The token hash in an answer to an invite, or `None` if `plaintext` is something else. An answer
/// without a proper token still counts as one, and matches no invite.
pub(super) fn pair_accept_token(plaintext: &[u8]) -> Option<String> {
    let message: serde_json::Value = serde_json::from_slice(plaintext).ok()?;
    if message.get("type")?.as_str()? != PAIR_ACCEPT_TYPE {
        return None;
    }
    let token = message.get("token").and_then(|t| t.as_str());
    Some(token_hash(token.unwrap_or_default()))
}

/// The host that serves the log of a `did:webvh`.
pub fn did_host(did: &str) -> Option<String> {
    let did = ValidatedPeerDid::parse(did).ok()?;
    Some(did.as_webvh()?.host_encoded.replace("%3A", ":"))
}

/// Parameters of [`super::AgentOp::CreateInvite`].
pub(super) struct NewInvite {
    pub token_sha256: String,
    pub ttl_secs: u64,
    pub alias: Option<String>,
    pub bound_did: Option<String>,
    pub peer_ttl_secs: Option<u64>,
    pub on_expiry: OnExpiry,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Invite {
    token_sha256: String,
    #[serde(flatten)]
    info: InviteInfo,
}

/// A redeemed invite.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Pairing {
    did: String,
    paired_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lease: Option<PeerLease>,
    /// The peer is in `policy.toml`. Until then the daemon keeps trying, also after a restart.
    pinned: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StoreFile {
    invites: Vec<Invite>,
    pairings: Vec<Pairing>,
}

#[derive(Debug)]
pub(super) struct InviteStore {
    path: PathBuf,
    file: StoreFile,
    /// Why `invites.json` could not be read. No invite is open then.
    broken: Option<String>,
}

impl StoreFile {
    /// Add a pairing, dropping old notices. A pairing that is not pinned yet is the only record
    /// of a spent invite, so finished ones make room first.
    fn add_pairing(&mut self, pairing: Pairing, now: i64) {
        self.pairings
            .retain(|p| p.did != pairing.did && (!p.pinned || !notice_is_old(p, now)));
        if self.pairings.len() >= MAX_PAIRINGS {
            let oldest = self.pairings.iter().position(|p| p.pinned).unwrap_or(0);
            self.pairings.remove(oldest);
        }
        self.pairings.push(pairing);
    }
}

impl InviteStore {
    pub(super) fn load(state_dir: &Path) -> Self {
        let path = state_dir.join("invites.json");
        let read = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StoreFile::default()),
            Err(e) => Err(e.to_string()),
        };
        let (file, broken) = match read {
            Ok(file) => (file, None),
            Err(e) => {
                let why = format!(
                    "cannot read {}: {e}; delete it and restart the daemon to use invites again",
                    path.display()
                );
                tracing::error!("{why}");
                (StoreFile::default(), Some(why))
            }
        };
        Self { path, file, broken }
    }

    /// Change the store and write it. If the write fails, neither memory nor disk changes.
    fn update<R>(&mut self, change: impl FnOnce(&mut StoreFile) -> R) -> Result<R, String> {
        if let Some(why) = &self.broken {
            return Err(why.clone());
        }
        let mut file = self.file.clone();
        let result = change(&mut file);
        let json = serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?;
        match atomic_write_bytes_checked(&self.path, &json, 0o600) {
            Ok(()) => {}
            // The new file is in place, but might not survive a power failure.
            Err(AtomicWriteError::AfterRenameSync(e)) => {
                tracing::warn!(error = %e, "invites.json was written but not synced");
            }
            Err(AtomicWriteError::BeforeRename(e)) => {
                return Err(format!("cannot write {}: {e}", self.path.display()));
            }
        }
        self.file = file;
        Ok(result)
    }

    fn open(&self, now: i64) -> impl Iterator<Item = &Invite> {
        self.file.invites.iter().filter(move |i| i.is_open(now))
    }

    fn find(&self, token: &str, from: &str, now: i64) -> Option<&Invite> {
        self.open(now).find(|i| i.accepts(token, from))
    }
}

impl Invite {
    fn is_open(&self, now: i64) -> bool {
        now < self.info.expires_at.0
    }

    fn may_be_used_by(&self, did: &str) -> bool {
        self.info.bound_did.as_deref().is_none_or(|b| b == did)
    }

    fn accepts(&self, token: &str, from: &str) -> bool {
        bool::from(self.token_sha256.as_bytes().ct_eq(token.as_bytes()))
            && self.may_be_used_by(from)
    }
}

/// Position in the relay inbox, and the budget for strangers.
#[derive(Debug, Default)]
pub(super) struct InviteSweep {
    relay_url: String,
    after_id: Option<String>,
    restarted_at: Option<Instant>,
    /// Time and sender of the checks in the last minute.
    checks: VecDeque<(i64, String)>,
}

impl InviteSweep {
    fn start(&mut self, relay_url: &str) -> Option<String> {
        let fresh = self
            .restarted_at
            .is_some_and(|at| at.elapsed() < SWEEP_RESTART_INTERVAL);
        if !fresh || self.relay_url != relay_url {
            self.relay_url = relay_url.to_string();
            self.after_id = None;
            self.restarted_at = Some(Instant::now());
        }
        self.after_id.clone()
    }

    #[cfg(test)]
    pub(super) fn claims(&self) -> usize {
        self.checks.len()
    }

    fn claim(&mut self, from: &str, now: i64) -> Claim {
        self.checks.retain(|(at, _)| (now - 60..=now).contains(at));
        if self.checks.iter().filter(|(_, did)| did == from).count() >= CHECKS_PER_SENDER_PER_MINUTE
        {
            return Claim::SenderExhausted;
        }
        if self.checks.len() >= CHECKS_PER_MINUTE {
            return Claim::Exhausted;
        }
        self.checks.push_back((now, from.to_string()));
        Claim::Granted
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Claim {
    Granted,
    /// Everyone has to wait.
    Exhausted,
    /// This sender sent too much.
    SenderExhausted,
}

/// The message that answers an invite. It holds the token, so it is wiped after use.
fn pair_accept_payload(token: &SecretString) -> Zeroizing<Vec<u8>> {
    #[derive(Serialize)]
    struct PairAccept<'a> {
        r#type: &'a str,
        token: &'a str,
    }
    let token = token.expose();
    // Large enough that the buffer never moves and leaves a copy behind: an escaped byte takes
    // up to 6.
    let mut payload = Zeroizing::new(Vec::with_capacity(64 + 6 * token.len()));
    let answer = PairAccept {
        r#type: PAIR_ACCEPT_TYPE,
        token,
    };
    serde_json::to_writer(&mut *payload, &answer).expect("two strings always serialize");
    payload
}

pub(super) enum Redemption {
    Paired,
    Rejected,
    /// Nothing was consumed; try the same envelope again later.
    Retry,
}

impl AgentDaemon {
    pub(super) async fn op_create_invite(
        &self,
        creds: PeerCredentials,
        new: NewInvite,
    ) -> AgentResponse {
        let own_did = self.identity.read().await.did().to_string();
        let result = self.create_invite(new, &own_did);
        self.invite_response(creds, "create_invite", result.map(|invite| vec![invite]))
    }

    pub(super) fn op_list_invites(&self, creds: PeerCredentials) -> AgentResponse {
        let now = self.clock.now();
        let invites = {
            let store = self.invites.lock();
            match &store.broken {
                Some(why) => Err(why.clone()),
                None => Ok(store.open(now).map(|i| i.info.clone()).collect()),
            }
        };
        self.invite_response(creds, "list_invites", invites)
    }

    pub(super) fn op_revoke_invite(&self, creds: PeerCredentials, id: &str) -> AgentResponse {
        let now = self.clock.now();
        let removed = self.invites.lock().update(|file| {
            let at = file
                .invites
                .iter()
                .position(|i| i.info.id == id && i.is_open(now))?;
            Some(file.invites.remove(at).info)
        });
        let result = removed.and_then(|invite| {
            invite
                .map(|invite| vec![invite])
                .ok_or_else(|| "there is no open invite with that id".to_string())
        });
        self.invite_response(creds, "revoke_invite", result)
    }

    /// Answer somebody else's invite. Without a token, only check that an answer could be sent.
    pub(super) async fn op_answer_invite(
        &self,
        creds: PeerCredentials,
        peer_did: String,
        token: Option<SecretString>,
        wait_timeout_ms: Option<u64>,
    ) -> AgentResponse {
        let audit = |decision: &str, detail: &str| {
            let peer = sanitize_audit_token(&peer_did, 160);
            let detail = format!("peer={peer} {}", sanitize_audit_token(detail, 200));
            let _ = self.audit.record(
                creds.pid,
                creds.uid,
                "answer_invite",
                decision,
                Some(&detail),
            );
        };
        let refuse = |code: &str, message: String| {
            audit("error", &message);
            AgentResponse::Error {
                code: code.to_string(),
                message,
            }
        };
        let peer = match ValidatedPeerDid::parse(&peer_did) {
            Ok(peer) => peer,
            Err(e) => return refuse("invalid_peer_did", e.to_string()),
        };
        if self.is_blocklisted(&peer_did) {
            return refuse(
                "peer_blocked",
                format!("{peer_did} is on the local blocklist"),
            );
        }
        if self.current_relay_client().is_none() {
            return refuse(
                "no_endpoint",
                "answering an invite needs a connected relay".into(),
            );
        }
        let no_pins = serde_json::json!({});
        let insecure = self.allow_insecure_local_relay;
        let keys =
            match resolve_peer_keys_with_evidence(&peer, &no_pins, insecure, &self.egress).await {
                Ok(keys) => keys,
                Err(e) => {
                    // The DID was deactivated or has no keys left. A peer that is still registered
                    // under its old keys is retired, as when `layr0 send` finds this out.
                    if let Some(log) = e.disabling_webvh_log {
                        let log = WebvhLogBundle {
                            did_jsonl: log.did_jsonl,
                            witness_json: log.witness_json,
                        };
                        self.op_observe_webvh_log(creds, peer_did.clone(), log)
                            .await;
                    }
                    return refuse("peer_keys_unavailable", e.message);
                }
            };
        if keys.mlkem768_b64.is_none() {
            return refuse(
                "missing_peer_mlkem768_key",
                format!("{peer_did} publishes no ML-KEM-768 key, so it cannot read an answer"),
            );
        }
        let Some(token) = token else {
            audit("allowed", "check only");
            return AgentResponse::InviteAnswer {
                peer_did,
                sent: false,
                session_ready: false,
            };
        };

        // Register the inviter's verified keys quietly BEFORE sending `layr0-pair-accept-v1`
        // (do NOT emit a premature `0x07` handshake before the inviter has received our invite
        // answer, or the inviter will drop it as unregistered/denied).
        let registered = self
            .op_ensure_peer_quiet(
                creds,
                peer_did.clone(),
                BASE64_STANDARD.encode(keys.x25519),
                keys.mlkem768_b64,
                keys.mldsa65_b64,
                keys.webvh_log.map(|log| WebvhLogBundle {
                    did_jsonl: log.did_jsonl,
                    witness_json: log.witness_json,
                }),
            )
            .await;
        if matches!(registered, AgentResponse::Error { .. }) {
            return registered;
        }
        let payload = pair_accept_payload(&token);
        match self
            .op_send(
                creds,
                peer_did.clone(),
                Outbound::plain(&payload),
                Some(true),
            )
            .await
        {
            AgentResponse::Sent { .. } => {
                // Any Wire v2 session that predated this invite answer may be dead on the inviter
                // (e.g. after `peer rm` or a restart). Retire it now so neither `peer add` nor a
                // subsequent `send` can treat a stale local session as post-invite readiness.
                self.clear_stale_session_for_reinvite(&peer_did).await;
                self.note_recent_invite_answer(&peer_did);
                let mut session_ready = false;
                let wait_ms = wait_timeout_ms.unwrap_or(0).min(MAX_INVITE_ACK_WAIT_MS);
                if wait_ms > 0 {
                    if let Some(relay) = self.current_relay_client() {
                        let total_wait = Duration::from_millis(wait_ms);
                        let grace = POST_INVITE_INITIAL_GRACE.min(total_wait);
                        if !grace.is_zero() {
                            tokio::time::sleep(grace).await;
                        }
                        let remaining = total_wait.saturating_sub(grace);
                        let peer_info = self
                            .peers_by_did
                            .lock()
                            .get(&peer_did)
                            .map(|e| (e.peer_id, e.x25519_pub));
                        if let Some((peer_id, peer_pub)) = peer_info {
                            match self
                                .establish_post_invite_relay_session(
                                    &peer_did, peer_id, &peer_pub, &relay, remaining,
                                )
                                .await
                            {
                                Ok(ready) => session_ready = ready,
                                Err(e) => {
                                    tracing::debug!(
                                        peer = %sanitize_audit_token(&peer_did, 160),
                                        error = %sanitize_audit_token(&e, 200),
                                        "post-invite readiness handshake did not complete within wait window"
                                    );
                                }
                            }
                        }
                    }
                }
                audit(
                    "allowed",
                    if session_ready {
                        "sent session_ready=true"
                    } else {
                        "sent session_ready=false"
                    },
                );
                AgentResponse::InviteAnswer {
                    peer_did,
                    sent: true,
                    session_ready,
                }
            }
            other => other,
        }
    }

    /// Pre-register an invited peer's verified `did:webvh` keys in `peers_by_did` + `peers.cbor`
    /// right after redeeming its invite, without initiating an unsolicited `0x07` handshake.
    ///
    /// This ensures the inviter immediately accepts the invitee's first Wire v2 `0x07` instead of
    /// dropping it as `unregistered sender 0x07` while keeping admission strictly fail-closed for
    /// all uninvited/unpinned peers.
    pub(super) async fn register_invited_peer(&self, peer_did: &str) {
        let Ok(peer) = ValidatedPeerDid::parse(peer_did) else {
            return;
        };
        let no_pins = serde_json::json!({});
        let keys = match resolve_peer_keys_with_evidence(
            &peer,
            &no_pins,
            self.allow_insecure_local_relay,
            &self.egress,
        )
        .await
        {
            Ok(keys) => keys,
            Err(e) => {
                tracing::warn!(
                    peer = %sanitize_audit_token(peer_did, 160),
                    error = %sanitize_audit_token(&e.message, 200),
                    "invited peer pinned in policy.toml, but could not pre-register Wire v2 keys yet"
                );
                return;
            }
        };
        let creds = PeerCredentials {
            uid: self.daemon_uid,
            gid: 0,
            pid: 0,
        };
        let resp = self
            .op_ensure_peer_quiet(
                creds,
                peer_did.to_string(),
                BASE64_STANDARD.encode(keys.x25519),
                keys.mlkem768_b64,
                keys.mldsa65_b64,
                keys.webvh_log.map(|log| WebvhLogBundle {
                    did_jsonl: log.did_jsonl,
                    witness_json: log.witness_json,
                }),
            )
            .await;
        match resp {
            AgentResponse::Error { code, message } => {
                tracing::warn!(
                    peer = %sanitize_audit_token(peer_did, 160),
                    code = %code,
                    error = %sanitize_audit_token(&message, 200),
                    "invited peer pinned in policy.toml, but Wire v2 peer-book registration failed"
                );
            }
            _ => {
                if let Some(entry) = self.peers_by_did.lock().get_mut(peer_did) {
                    entry.post_invite_repeat_budget = (super::POST_INVITE_HANDSHAKE_BACKOFFS_MS
                        .len()
                        .saturating_sub(1))
                        as u8;
                }
            }
        }
    }

    fn invite_response(
        &self,
        creds: PeerCredentials,
        op: &str,
        result: Result<Vec<InviteInfo>, String>,
    ) -> AgentResponse {
        let (decision, detail) = match &result {
            Ok(invites) => {
                let ids: Vec<&str> = invites.iter().map(|i| i.id.as_str()).collect();
                ("allowed", format!("invites={}", ids.join(",")))
            }
            Err(message) => ("error", sanitize_audit_token(message, 200)),
        };
        let _ = self
            .audit
            .record(creds.pid, creds.uid, op, decision, Some(&detail));
        match result {
            Ok(invites) => AgentResponse::Invites { invites },
            Err(message) => AgentResponse::Error {
                code: "invite_failed".to_string(),
                message,
            },
        }
    }

    fn create_invite(&self, new: NewInvite, own_did: &str) -> Result<InviteInfo, String> {
        let token_sha256 = new.token_sha256.to_ascii_lowercase();
        if !matches!(hex::decode(&token_sha256), Ok(bytes) if bytes.len() == 32) {
            return Err("token_sha256 must be 64 hex digits".to_string());
        }
        if !(MIN_INVITE_TTL_SECS..=MAX_INVITE_TTL_SECS).contains(&new.ttl_secs) {
            return Err("an invite can stay open for 1 minute to 30 days".to_string());
        }
        if new
            .peer_ttl_secs
            .is_some_and(|ttl| ttl == 0 || ttl > MAX_LEASE_SECS)
        {
            return Err("a peer lease can last up to 3650 days".to_string());
        }
        if let Some(did) = &new.bound_did {
            ValidatedPeerDid::parse(did).map_err(|e| format!("invalid DID: {e}"))?;
            if !did.starts_with("did:webvh:") {
                return Err("only a did:webvh agent can redeem an invite".to_string());
            }
            if did == own_did {
                return Err("an agent cannot invite itself".to_string());
            }
        }
        if let Some(alias) = &new.alias {
            validate_alias_name(alias)?;
            if let Some(did) = PeerAliases::load(self.state_dir())?.get(alias) {
                if new.bound_did.as_deref() != Some(did) {
                    return Err(format!("the alias {alias} already belongs to {did}"));
                }
            }
        }

        let now = self.clock.now();
        let mut id = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let info = InviteInfo {
            id: format!("inv-{}", hex::encode(id)),
            expires_at: Timestamp(now + new.ttl_secs as i64),
            alias: new.alias,
            bound_did: new.bound_did,
            peer_ttl_secs: new.peer_ttl_secs,
            on_expiry: new.on_expiry,
        };
        let mut store = self.invites.lock();
        if store.open(now).count() >= MAX_OPEN_INVITES {
            return Err(format!(
                "there are already {MAX_OPEN_INVITES} open invites; revoke one first"
            ));
        }
        store.update(|file| {
            file.invites.retain(|i| i.is_open(now));
            file.invites.push(Invite {
                token_sha256,
                info: info.clone(),
            });
        })?;
        drop(store);
        self.wake_relay_poller_urgent();
        Ok(info)
    }

    pub(super) fn has_open_invites(&self) -> bool {
        let now = self.clock.now();
        self.invites.lock().open(now).next().is_some()
    }

    /// Whether an open invite could admit `from`. Decided from the relay's sender field alone.
    pub(super) fn may_redeem_invite(&self, from: &str) -> bool {
        let now = self.clock.now();
        let open = self
            .invites
            .lock()
            .open(now)
            .any(|i| i.may_be_used_by(from));
        open && !self.is_blocklisted(from)
    }

    fn read_blocklisted(&self, did: &str) -> Result<bool, String> {
        let entries = load_blocklist_at(&self.state_dir().join("blocklist.json"))?;
        Ok(entries.iter().any(|entry| entry.did == did))
    }

    /// An unreadable blocklist blocks everyone here.
    pub(super) fn is_blocklisted(&self, did: &str) -> bool {
        self.read_blocklisted(did).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "treating everyone as blocked because the blocklist is unreadable");
            true
        })
    }

    pub(super) fn claim_invite_check(&self, from: &str) -> Claim {
        self.invite_sweep.lock().claim(from, self.clock.now())
    }

    pub(super) fn invite_matches(&self, token: &str, from: &str) -> bool {
        let now = self.clock.now();
        self.invites.lock().find(token, from, now).is_some()
    }

    /// Consume the invite that `token` belongs to and pin `from`, whose signature was verified.
    pub(super) fn redeem_invite(&self, token: &str, from: &str) -> Redemption {
        if self.is_blocklisted(from) {
            return Redemption::Rejected;
        }
        // Do not spend the invite while the peer cannot be pinned.
        if let Err(e) = self.read_policy_file() {
            tracing::error!(error = %e, "cannot redeem an invite now");
            return Redemption::Retry;
        }
        let now = self.clock.now();
        let pairing = {
            // The lookup, the removal, and the write to disk happen under one lock, so two peers
            // with the same token cannot both get past here.
            let mut store = self.invites.lock();
            let Some(invite) = store.find(token, from, now).cloned() else {
                return Redemption::Rejected;
            };
            let pairing = Pairing {
                did: from.to_string(),
                paired_at: Timestamp(now),
                alias: invite.info.alias.clone(),
                lease: invite.info.peer_ttl_secs.map(|ttl| PeerLease {
                    expires_at: Timestamp(now + ttl as i64),
                    on_expiry: invite.info.on_expiry,
                }),
                pinned: false,
            };
            let burned = store.update(|file| {
                file.invites.retain(|i| i.info.id != invite.info.id);
                file.add_pairing(pairing.clone(), now);
            });
            if let Err(e) = burned {
                tracing::error!(error = %e, "cannot redeem an invite now");
                return Redemption::Retry;
            }
            pairing
        };
        self.finish_pairing(&pairing);
        Redemption::Paired
    }

    /// Pin the peers of invites that were consumed but not acted on, for example because the
    /// daemon stopped in between.
    pub(super) async fn finish_pairings(&self) {
        let unfinished: Vec<Pairing> = {
            let store = self.invites.lock();
            let unfinished = store.file.pairings.iter().filter(|p| !p.pinned);
            unfinished.cloned().collect()
        };
        for pairing in &unfinished {
            if self.finish_pairing(pairing) {
                self.register_invited_peer(&pairing.did).await;
            }
        }
    }

    fn finish_pairing(&self, pairing: &Pairing) -> bool {
        let _finish_guard = self.pairing_finish_lock.lock();
        let still_unfinished = {
            let store = self.invites.lock();
            store
                .file
                .pairings
                .iter()
                .any(|p| p.did == pairing.did && !p.pinned)
        };
        if !still_unfinished {
            return false;
        }
        let did = &pairing.did;
        let safe_did = sanitize_audit_token(did, 160);
        let audit = |decision: &str| {
            let detail = format!("peer={safe_did}");
            let _ = self
                .audit
                .record(0, self.daemon_uid, "invite_redeem", decision, Some(&detail));
        };
        match self.pin_pairing(pairing) {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(peer = %safe_did, "dropped the pairing of a blocked peer");
                self.forget_pairing(did);
                audit("denied_blocklist");
                return false;
            }
            Err(e) => {
                tracing::error!(peer = %safe_did, error = %e, "cannot pin the invited peer yet");
                return false;
            }
        }
        let marked = self.invites.lock().update(|file| {
            for p in file.pairings.iter_mut().filter(|p| p.did == *did) {
                p.pinned = true;
            }
        });
        if let Err(e) = marked {
            tracing::warn!(error = %e, "cannot record a finished pairing");
        }
        tracing::info!(peer = %safe_did, "paired with a peer that redeemed an invite");
        audit("paired");
        true
    }

    /// Pin the peer, or return `false` if the owner has blocked it since it redeemed the invite.
    fn pin_pairing(&self, pairing: &Pairing) -> Result<bool, String> {
        let did = pairing.did.as_str();
        if self.read_blocklisted(did)? {
            return Ok(false);
        }
        let now = self.clock.now();
        let mut attempt = 0;
        loop {
            attempt += 1;
            let file = self.read_policy_file()?;
            let lease = file.config.peer_leases.get(did);
            let expired = lease.is_some_and(|l| l.is_expired(now));
            // Trust from an earlier acquaintance does not come back with an invite.
            if expired || !file.config.allowed_peers.iter().any(|p| p == did) {
                forget_trust_in(self.state_dir(), did)?;
            }
            // An invite without a lease replaces an expired one.
            let edit = if pairing.lease.is_none() && lease.is_some() {
                let cleared = PeerEdit::SetLease { did, lease: None };
                file.apply(&cleared).and_then(|_| {
                    let file = self.read_policy_file().map_err(PolicyEditError::Other)?;
                    file.apply(&pin_edit(did, None))
                })
            } else {
                file.apply(&pin_edit(did, pairing.lease))
            };
            match edit {
                Ok(_) => break,
                Err(PolicyEditError::Conflict(_)) if attempt < POLICY_EDIT_ATTEMPTS => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        if let Some(alias) = &pairing.alias {
            let set =
                PeerAliases::update_locked(self.state_dir(), |aliases| match aliases.get(alias) {
                    Some(other) if other != did => Err(format!("{alias} belongs to {other}")),
                    _ => aliases.set(alias, did),
                });
            if let Err(e) = set {
                tracing::warn!(error = %e, "the invited peer got no alias");
            }
        }
        self.reload_peers()?;
        Ok(true)
    }

    /// The owner removed this peer, so do not pin it again.
    pub(super) fn forget_pairing(&self, did: &str) {
        let mut store = self.invites.lock();
        if store.file.pairings.iter().any(|p| p.did == did) {
            if let Err(e) = store.update(|file| file.pairings.retain(|p| p.did != did)) {
                tracing::error!(error = %e, "cannot forget the pairing of a removed peer");
            }
        }
    }

    pub(super) fn pairing_notices(&self) -> Vec<String> {
        let now = self.clock.now();
        let pairings = self.invites.lock().file.pairings.clone();
        pairings
            .iter()
            .filter(|p| !p.pinned || !notice_is_old(p, now))
            .map(|p| {
                let host = did_host(&p.did).map_or(String::new(), |h| format!(" at {h}"));
                let lease = p.lease.map_or(String::new(), |l| {
                    format!(" Its lease runs until {} ({}).", l.expires_at, l.on_expiry)
                });
                // A peer that was pinned before keeps its trust.
                let state = match stored_trust_level_in(self.state_dir(), &p.did) {
                    _ if !p.pinned => "It is not pinned yet; see the log.".to_string(),
                    "untrusted" => "It starts untrusted.".to_string(),
                    level => format!("Its trust level is {level}."),
                };
                format!(
                    "{}{host} redeemed an invite at {}. {state}{lease}",
                    self.peer_label(&p.did),
                    p.paired_at
                )
            })
            .collect()
    }

    /// Look for answers to open invites among the sealed envelopes on the relay. Ordinary mail
    /// stays there until a receive asks for it.
    pub(super) async fn sweep_invites(&self) -> Result<(), RelayClientError> {
        if !self.has_open_invites() {
            return Ok(());
        }
        let _poll = self.relay_poll_lock.lock().await;
        let Some(relay) = self.current_relay_client() else {
            return Ok(());
        };
        let mut after_id = self.invite_sweep.lock().start(relay.base_url());
        // The next sweep starts after the last envelope that has nothing deferred before it.
        let mut settled_id = after_id.clone();
        let mut deferred = false;
        let mut fetches = PollDidFetchState::default();
        let mut acks = Vec::new();
        let (mut acks_used, mut rate_limited) = (0, false);

        for _ in 0..MAX_PAGES_PER_SWEEP {
            let page = self
                .poll_page_with_429_retry(
                    &relay,
                    after_id.as_deref(),
                    Some(SEALED_PQ_V1_RELAY_TYPE),
                )
                .await?;
            let Some(page) = page else { break };
            for env in &page.messages {
                let skip = env.msg_type != SEALED_PQ_V1_RELAY_TYPE
                    || self.deferred_acks.lock().contains(&env.id);
                if !skip {
                    let outcome = self
                        .process_relay_sealed_envelope(
                            env,
                            &mut acks,
                            &mut Vec::new(),
                            &mut fetches,
                            SealedPurpose::InviteSweep,
                        )
                        .await;
                    deferred |= outcome == SealedOutcome::Deferred;
                }
                if !deferred {
                    settled_id = Some(env.id.clone());
                }
                if acks.len() >= MAX_RELAY_ACK_BATCH {
                    self.flush_acks(&relay, &mut acks, &mut acks_used, &mut rate_limited)
                        .await;
                }
            }
            self.flush_acks(&relay, &mut acks, &mut acks_used, &mut rate_limited)
                .await;
            after_id = page.messages.last().map(|m| m.id.clone());
            if !page.has_more || after_id.is_none() || rate_limited {
                break;
            }
        }
        self.invite_sweep.lock().after_id = settled_id;
        Ok(())
    }
}

fn pin_edit(did: &str, lease: Option<PeerLease>) -> PeerEdit<'_> {
    PeerEdit::Add {
        did,
        pin: false,
        lease,
    }
}

fn notice_is_old(pairing: &Pairing, now: i64) -> bool {
    now - pairing.paired_at.0 > PAIRING_NOTICE_SECS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strangers_share_a_budget_per_minute() {
        let mut sweep = InviteSweep::default();
        for _ in 0..CHECKS_PER_SENDER_PER_MINUTE {
            assert_eq!(sweep.claim("did:a", 1000), Claim::Granted);
        }
        assert_eq!(sweep.claim("did:a", 1000), Claim::SenderExhausted);
        for i in CHECKS_PER_SENDER_PER_MINUTE..CHECKS_PER_MINUTE {
            assert_eq!(sweep.claim(&format!("did:{i}"), 1030), Claim::Granted);
        }
        assert_eq!(sweep.claim("did:late", 1059), Claim::Exhausted);
        assert_eq!(sweep.claim("did:late", 1061), Claim::Granted);
        // A clock that is set back does not lock the budget.
        assert_eq!(sweep.claim("did:late", 10), Claim::Granted);
    }

    #[test]
    fn only_a_pair_accept_message_is_taken_for_an_answer() {
        let answer = |token: &str| json(PAIR_ACCEPT_TYPE, token);
        fn json(kind: &str, token: &str) -> Vec<u8> {
            serde_json::json!({ "type": kind, "token": token })
                .to_string()
                .into_bytes()
        }
        assert_eq!(pair_accept_token(&answer("abc")), Some(token_hash("abc")));
        assert_eq!(
            pair_accept_token(br#"{"type":"layr0-pair-accept-v1"}"#),
            Some(token_hash(""))
        );
        assert_eq!(pair_accept_token(&json("chat", "abc")), None);
        assert_eq!(pair_accept_token(b"abc"), None);
    }

    #[test]
    fn an_unfinished_pairing_outlives_finished_ones() {
        let pairing = |i: usize, pinned: bool| Pairing {
            did: format!("did:{i}"),
            paired_at: Timestamp(1000),
            alias: None,
            lease: None,
            pinned,
        };
        let mut file = StoreFile::default();
        file.add_pairing(pairing(0, false), 1000);
        for i in 1..=MAX_PAIRINGS {
            file.add_pairing(pairing(i, true), 1000);
        }
        let dids: Vec<&str> = file.pairings.iter().map(|p| p.did.as_str()).collect();
        assert_eq!(dids.len(), MAX_PAIRINGS);
        assert_eq!(dids[..2], ["did:0", "did:2"]);

        // With nothing finished to drop, the oldest goes.
        let mut file = StoreFile::default();
        for i in 0..=MAX_PAIRINGS {
            file.add_pairing(pairing(i, false), 1000);
        }
        assert_eq!(file.pairings.len(), MAX_PAIRINGS);
        assert_eq!(file.pairings[0].did, "did:1");
    }

    /// If the invite cannot be removed from disk it stays open, and nobody is paired.
    #[test]
    fn a_failed_write_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let invite = Invite {
            token_sha256: token_hash("abc"),
            info: InviteInfo {
                id: "inv-1".into(),
                expires_at: Timestamp(100),
                alias: None,
                bound_did: None,
                peer_ttl_secs: None,
                on_expiry: OnExpiry::Deny,
            },
        };
        let mut store = InviteStore::load(dir.path());
        store.update(|file| file.invites.push(invite)).unwrap();
        // A directory in place of the file makes the rename fail.
        std::fs::remove_file(&store.path).unwrap();
        std::fs::create_dir_all(store.path.join("x")).unwrap();
        assert!(store.update(|file| file.invites.clear()).is_err());
        assert!(store.find(&token_hash("abc"), "did:a", 99).is_some());
        assert!(store.find(&token_hash("abc"), "did:a", 100).is_none());
        assert!(store.find(&token_hash("abd"), "did:a", 99).is_none());

        // Unreadable means closed, and it is never overwritten.
        let mut broken = InviteStore::load(dir.path());
        assert!(broken.open(0).next().is_none());
        assert!(broken.update(|_| ()).is_err());
    }

    #[test]
    fn the_answer_is_json_and_fits_its_first_buffer() {
        for token in ["abc", &"\u{1}".repeat(100)] {
            let payload = pair_accept_payload(&SecretString::new(token.to_string()));
            let answer: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(
                answer,
                serde_json::json!({ "type": PAIR_ACCEPT_TYPE, "token": token })
            );
            assert!(payload.len() <= 64 + 6 * token.len());
        }
    }

    /// Regression test (P2-2 #4): when `finish_pairings()` snapshots an unfinished pairing before
    /// `redeem_invite()` marks it pinned, `finish_pairing` MUST re-check `still_unfinished` under
    /// `pairing_finish_lock` and skip the duplicate instead of pinning/auditing twice.
    #[tokio::test]
    async fn finish_pairing_rechecks_still_unfinished_under_lock_and_audits_once() {
        use crate::agent::AgentDaemonConfig;
        use crate::custody::{CustodyIdentity, InitIdentityOptions, StateDirLock};

        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::tempdir().unwrap();
        {
            let lock = StateDirLock::acquire(dir.path()).unwrap();
            CustodyIdentity::create_and_persist(
                &lock,
                &InitIdentityOptions {
                    host: "example.com".into(),
                    path_segments: vec!["agents".into(), "alice".into()],
                    with_legacy_ed25519: false,
                    accept_weak_custody: true,
                    force: true,
                    allowed_client_uids: Vec::new(),
                },
            )
            .unwrap();
        }
        std::fs::write(
            dir.path().join("policy.toml"),
            "peer_mode = \"allowlist\"\nallowed_peers = []\n",
        )
        .unwrap();

        let peer_did = "did:key:z6MkPeer".to_string();
        let stale_snapshot = Pairing {
            did: peer_did.clone(),
            paired_at: Timestamp(1_700_000_000),
            alias: None,
            lease: None,
            pinned: false,
        };
        let store_json = serde_json::json!({
            "invites": [],
            "pairings": [stale_snapshot],
        });
        std::fs::write(
            dir.path().join("invites.json"),
            serde_json::to_vec(&store_json).unwrap(),
        )
        .unwrap();

        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        let daemon = AgentDaemon::start(cfg).await.unwrap();

        assert!(
            daemon.finish_pairing(&stale_snapshot),
            "first finish_pairing must pin the unfinished pairing"
        );
        assert!(
            !daemon.finish_pairing(&stale_snapshot),
            "second finish_pairing with stale snapshot must recheck still_unfinished under lock and skip"
        );
        let audit = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
        assert_eq!(
            audit.matches("\"invite_redeem\"").count(),
            1,
            "invite_redeem must be audited exactly once: {audit}"
        );
    }
}
