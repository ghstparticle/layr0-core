//! The messages this daemon has received and not yet handed over for good.
//!
//! Each message is one file in `<state_dir>/inbox/` (mode `0600`), written before the relay is
//! told to forget the message. Its state is an enum, so a lease token exists only while there is
//! a lease:
//!
//! ```text
//! Queued --lease--> Leased --complete--> gone
//!    ^                 |
//!    +--nack, expiry---+--after MAX_DELIVERIES--> Dead --nack--> Queued
//! ```
//!
//! All access goes through the mutex around the store in `AgentDaemon`, and the lock on the state
//! directory keeps other processes out. A message that the relay still holds is not accepted if
//! its file cannot be written. After any other failed write the change is in memory only, and is
//! lost with the process.

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;

use layr0_core::message::contract::MessageId;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use super::ops::{DaemonInboxMessage, IdOrigin, Lease};
use super::MAX_INBOUND_QUEUE;
use crate::custody::{atomic_write_bytes, CustodyError};

/// Shortest and longest lease, in seconds.
pub const MIN_LEASE_SECS: u64 = 1;
pub const MAX_LEASE_SECS: u64 = 12 * 60 * 60;
/// Leases a message may get before it becomes a dead letter.
pub const MAX_DELIVERIES: u32 = 5;
/// Dead letters kept. Beyond it the oldest is deleted.
const MAX_DEAD_LETTERS: usize = 256;
const FORMAT_VERSION: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Queued,
    Leased(Lease),
    Dead,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct StoredMessage {
    version: u8,
    recipient_did: String,
    /// Arrival order.
    seq: u64,
    id: MessageId,
    state: State,
    delivery_count: u32,
    /// The sender can read a receipt.
    pub(super) takes_receipts: bool,
    /// `message.payload` and `message.owner_auth_json` hold the result of the owner check. It
    /// consumes a single-use approval, so it runs once however often the message is delivered.
    pub(super) owner_checked: bool,
    message: DaemonInboxMessage,
}

impl StoredMessage {
    pub(super) fn id(&self) -> MessageId {
        self.id
    }

    pub(super) fn sender(&self) -> &str {
        &self.message.from_did
    }

    pub(super) fn wants_receipt(&self) -> bool {
        self.takes_receipts && self.message.contract.receipt_requested
    }

    /// The message as a client gets to see it.
    pub(super) fn into_message(self) -> DaemonInboxMessage {
        let mut message = self.message;
        message.contract.message_id = Some(self.id);
        message.contract.delivery_count = self.delivery_count;
        message.contract.lease = match self.state {
            State::Leased(lease) => Some(lease),
            State::Queued | State::Dead => None,
        };
        message
    }
}

/// Why a message could not be completed or given back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    Unknown,
    /// Somebody else leased the message in the meantime.
    LeaseLost,
}

/// What [`InboxStore::expire`] did.
#[derive(Default)]
pub(super) struct Expired {
    /// Senders whose messages wait again.
    pub(super) requeued_from: Vec<String>,
    pub(super) dead: Vec<MessageId>,
}

pub(super) struct InboxStore {
    dir: PathBuf,
    recipient_did: String,
    next_seq: u64,
    /// In arrival order.
    messages: VecDeque<StoredMessage>,
}

impl InboxStore {
    /// Reads `dir`. A damaged file is set aside and never stops the daemon.
    pub(super) fn load(dir: PathBuf, recipient_did: String) -> Self {
        let mut messages = Vec::new();
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.ends_with(".tmp") {
                // A write that a crash cut short.
                let _ = fs::remove_file(&path);
                continue;
            }
            let Some(id) = name
                .strip_suffix(".cbor")
                .and_then(|stem| stem.parse::<MessageId>().ok())
            else {
                continue;
            };
            let message = fs::read(&path).map_err(|e| e.to_string()).and_then(|raw| {
                ciborium::from_reader::<StoredMessage, _>(raw.as_slice()).map_err(|e| e.to_string())
            });
            match message {
                Ok(m) if m.version == FORMAT_VERSION && m.id == id => {
                    // Mail for an identity that this directory held before stays where it is.
                    if m.recipient_did == recipient_did {
                        messages.push(m);
                    }
                }
                other => {
                    let reason = other.err().unwrap_or_else(|| "unknown format".into());
                    tracing::warn!(file = %path.display(), %reason, "setting aside an unreadable message");
                    let _ = fs::rename(&path, path.with_extension("corrupt"));
                }
            }
        }
        messages.sort_by_key(|m| m.seq);
        Self {
            dir,
            recipient_did,
            next_seq: messages.last().map_or(0, |m| m.seq + 1),
            messages: messages.into(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.messages.len()
    }

    /// Senders of the messages that wait to be received, one entry per message.
    pub(super) fn waiting(&self) -> impl Iterator<Item = &str> {
        self.messages
            .iter()
            .filter(|m| m.state == State::Queued)
            .map(StoredMessage::sender)
    }

    pub(super) fn waiting_from(&self, from: Option<&str>) -> usize {
        self.waiting()
            .filter(|did| from.is_none_or(|want| want == *did))
            .count()
    }

    fn path(&self, id: MessageId) -> PathBuf {
        self.dir.join(format!("{id}.cbor"))
    }

    fn write(&self, message: &StoredMessage) -> Result<(), CustodyError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let made = fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.dir);
            made.map_err(|e| CustodyError::Io(format!("create {}: {e}", self.dir.display())))?;
        }
        let mut bytes = Vec::new();
        ciborium::into_writer(message, &mut bytes)
            .map_err(|e| CustodyError::Codec(e.to_string()))?;
        atomic_write_bytes(&self.path(message.id), &bytes, 0o600)
    }

    fn write_or_warn(&self, message: &StoredMessage) {
        if let Err(e) = self.write(message) {
            tracing::warn!(error = %e, id = %message.id, "message is kept in memory only");
        }
    }

    fn delete(&self, id: MessageId) {
        match fs::remove_file(self.path(id)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                tracing::warn!(error = %e, %id, "a delivered message may come back after a restart");
            }
            _ => {}
        }
    }

    fn position(&self, id: MessageId) -> Option<usize> {
        self.messages.iter().position(|m| m.id == id)
    }

    /// Adds a message and returns its id, or `None` if this sender's message is already here.
    ///
    /// An id that another sender's message has is replaced by a local one, so that nobody can
    /// occupy or shadow the id of a message of somebody else.
    ///
    /// If the file cannot be written, `may_stay_in_memory` decides: the message is added anyway,
    /// or nothing changes and the error is returned.
    pub(super) fn push(
        &mut self,
        id: MessageId,
        mut message: DaemonInboxMessage,
        takes_receipts: bool,
        may_stay_in_memory: bool,
    ) -> Result<Option<MessageId>, CustodyError> {
        let mut id = id;
        let mut takes_receipts = takes_receipts;
        if let Some(at) = self.position(id) {
            if self.messages[at].sender() == message.from_did {
                return Ok(None);
            }
            id = MessageId::local(&message.from_did, &self.recipient_did, id.as_bytes());
            message.contract.id_origin = IdOrigin::Local;
            takes_receipts = false;
            if self.position(id).is_some() {
                return Ok(None);
            }
        }
        let stored = StoredMessage {
            version: FORMAT_VERSION,
            recipient_did: self.recipient_did.clone(),
            seq: self.next_seq,
            id,
            state: State::Queued,
            delivery_count: 0,
            takes_receipts,
            owner_checked: false,
            message,
        };
        if may_stay_in_memory {
            self.write_or_warn(&stored);
        } else {
            self.write(&stored)?;
        }
        self.next_seq += 1;
        self.messages.push_back(stored);
        Ok(Some(id))
    }

    /// Drops the oldest waiting message if the store is full. `false` if there is none to drop.
    pub(super) fn make_room(&mut self) -> bool {
        while self.messages.len() >= MAX_INBOUND_QUEUE {
            let Some(at) = self.messages.iter().position(|m| m.state == State::Queued) else {
                return false;
            };
            self.remove_at(at);
        }
        true
    }

    fn remove_at(&mut self, at: usize) -> Option<StoredMessage> {
        let removed = self.messages.remove(at)?;
        self.delete(removed.id);
        Some(removed)
    }

    pub(super) fn remove(&mut self, id: MessageId) -> Option<StoredMessage> {
        self.remove_at(self.position(id)?)
    }

    /// Drops the messages of senders who are not allowed, and returns those senders.
    pub(super) fn drop_denied(&mut self, is_allowed: impl Fn(&str) -> bool) -> Vec<String> {
        let denied: Vec<MessageId> = self
            .messages
            .iter()
            .filter(|m| !is_allowed(m.sender()))
            .map(|m| m.id)
            .collect();
        denied
            .into_iter()
            .filter_map(|id| self.remove(id))
            .map(|m| m.message.from_did)
            .collect()
    }

    /// Drops messages that were completed before the daemon stopped.
    pub(super) fn drop_completed(&mut self, is_done: impl Fn(MessageId, &str) -> bool) {
        let done = self.messages.iter().filter(|m| is_done(m.id, m.sender()));
        for id in done.map(|m| m.id).collect::<Vec<_>>() {
            self.remove(id);
        }
    }

    fn select(&self, wanted: &State, from: Option<&str>, limit: usize) -> Vec<MessageId> {
        self.messages
            .iter()
            .filter(|m| m.state == *wanted && from.is_none_or(|did| did == m.sender()))
            .take(limit)
            .map(|m| m.id)
            .collect()
    }

    /// Removes and returns waiting messages.
    pub(super) fn take(&mut self, from: Option<&str>, limit: usize) -> Vec<StoredMessage> {
        self.select(&State::Queued, from, limit)
            .into_iter()
            .filter_map(|id| self.remove(id))
            .collect()
    }

    /// Leases waiting messages until `now + secs`.
    pub(super) fn lease(
        &mut self,
        from: Option<&str>,
        limit: usize,
        secs: u64,
        now: u64,
    ) -> Vec<StoredMessage> {
        let until = now + secs.clamp(MIN_LEASE_SECS, MAX_LEASE_SECS);
        let mut leased = Vec::new();
        for id in self.select(&State::Queued, from, limit) {
            let Some(at) = self.position(id) else {
                continue;
            };
            let mut token = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut token);
            let message = &mut self.messages[at];
            message.delivery_count += 1;
            message.state = State::Leased(Lease {
                token: hex::encode(token),
                until,
            });
            self.write_or_warn(&self.messages[at]);
            leased.push(self.messages[at].clone());
        }
        leased
    }

    /// Keeps the result of the owner check of a leased message. The first result stays: a check
    /// that ran at the same time finds the single-use approval consumed.
    pub(super) fn keep_owner_check(&mut self, id: MessageId, checked: &DaemonInboxMessage) {
        if let Some(at) = self.position(id) {
            let stored = &mut self.messages[at];
            if stored.owner_checked {
                return;
            }
            stored.owner_checked = true;
            stored.message.payload.clone_from(&checked.payload);
            stored
                .message
                .owner_auth_json
                .clone_from(&checked.owner_auth_json);
            self.write_or_warn(&self.messages[at]);
        }
    }

    /// Copies of waiting messages, or of dead letters.
    pub(super) fn peek(
        &self,
        from: Option<&str>,
        limit: usize,
        dead_letters: bool,
    ) -> Vec<StoredMessage> {
        let wanted = if dead_letters {
            State::Dead
        } else {
            State::Queued
        };
        self.select(&wanted, from, limit)
            .into_iter()
            .filter_map(|id| self.position(id))
            .map(|at| self.messages[at].clone())
            .collect()
    }

    /// The message, if the holder of `token` may settle it.
    ///
    /// A token only tells two holders apart; it is no secret. One that ran out is still good as
    /// long as nobody else leased the message.
    pub(super) fn check(
        &self,
        id: MessageId,
        token: Option<&str>,
    ) -> Result<&StoredMessage, Refusal> {
        let message = &self.messages[self.position(id).ok_or(Refusal::Unknown)?];
        match (&message.state, token) {
            (State::Leased(lease), Some(token)) if lease.token != token => Err(Refusal::LeaseLost),
            _ => Ok(message),
        }
    }

    /// Ends the lease on a message. Returns its sender, or `None` if it is a dead letter now.
    ///
    /// Without a token, a dead letter goes back into the inbox. With one it stays: the caller
    /// repeats the call that ended its last lease.
    pub(super) fn nack(
        &mut self,
        id: MessageId,
        token: Option<&str>,
    ) -> Result<Option<String>, Refusal> {
        self.check(id, token)?;
        let at = self.position(id).ok_or(Refusal::Unknown)?;
        let message = &mut self.messages[at];
        if message.state == State::Dead {
            if token.is_some() {
                return Ok(None);
            }
            message.delivery_count = 0;
        }
        message.state = after_lease(message.delivery_count);
        let requeued = message.state == State::Queued;
        let from = message.message.from_did.clone();
        self.write_or_warn(&self.messages[at]);
        self.trim_dead_letters();
        Ok(requeued.then_some(from))
    }

    /// Ends the leases that ran out, and writes that down. A restart would otherwise end the same
    /// lease again and report the same dead letter twice.
    pub(super) fn expire(&mut self, now: u64) -> Expired {
        let mut expired = Expired::default();
        for at in 0..self.messages.len() {
            let message = &mut self.messages[at];
            let State::Leased(lease) = &message.state else {
                continue;
            };
            // One that ends later than any lease can was made before the clock was set back.
            if lease.until > now && lease.until <= now + MAX_LEASE_SECS {
                continue;
            }
            message.state = after_lease(message.delivery_count);
            if message.state == State::Dead {
                expired.dead.push(message.id);
            } else {
                expired.requeued_from.push(message.message.from_did.clone());
            }
            self.write_or_warn(&self.messages[at]);
        }
        self.trim_dead_letters();
        expired
    }

    fn trim_dead_letters(&mut self) {
        let dead = self.select(&State::Dead, None, usize::MAX);
        for id in dead.iter().rev().skip(MAX_DEAD_LETTERS) {
            tracing::warn!(%id, "deleting the oldest dead letter");
            self.remove(*id);
        }
    }
}

fn after_lease(delivery_count: u32) -> State {
    if delivery_count >= MAX_DELIVERIES {
        State::Dead
    } else {
        State::Queued
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "did:webvh:me";
    const ALICE: &str = "did:webvh:alice";
    const BOB: &str = "did:webvh:bob";
    const NOW: u64 = 1_800_000_000;

    fn message(from: &str, text: &str) -> DaemonInboxMessage {
        DaemonInboxMessage {
            from_did: from.into(),
            payload: text.into(),
            received_at: String::new(),
            wire_version: 2,
            sealed: false,
            owner_auth_json: None,
            contract: Default::default(),
        }
    }

    fn open(dir: &tempfile::TempDir) -> InboxStore {
        InboxStore::load(dir.path().join("inbox"), ME.into())
    }

    fn with_one(dir: &tempfile::TempDir) -> (InboxStore, MessageId) {
        let mut store = open(dir);
        let id = MessageId::generate(true);
        assert_eq!(push(&mut store, id, message(ALICE, "hi")), Some(id));
        (store, id)
    }

    fn push(
        store: &mut InboxStore,
        id: MessageId,
        message: DaemonInboxMessage,
    ) -> Option<MessageId> {
        store.push(id, message, true, false).unwrap()
    }

    /// A store whose directory cannot be created.
    fn unwritable(dir: &tempfile::TempDir) -> InboxStore {
        let file = dir.path().join("file");
        fs::write(&file, b"").unwrap();
        InboxStore::load(file, ME.into())
    }

    fn token(message: &StoredMessage) -> String {
        match &message.state {
            State::Leased(lease) => lease.token.clone(),
            other => panic!("not leased: {other:?}"),
        }
    }

    #[test]
    fn messages_and_leases_survive_a_restart_in_order() {
        let dir = tempfile::TempDir::new().unwrap();
        let (mut store, first) = with_one(&dir);
        let second = MessageId::generate(false);
        push(&mut store, second, message(BOB, "yo"));
        let lease = token(&store.lease(Some(ALICE), 9, 60, NOW)[0]);
        drop(store);

        let mut store = open(&dir);
        assert_eq!(store.waiting().collect::<Vec<_>>(), [BOB]);
        assert_eq!(
            store.check(first, Some("other")).unwrap_err(),
            Refusal::LeaseLost
        );
        assert!(store.check(first, Some(&lease)).is_ok());
        assert_eq!(store.expire(NOW + 59).requeued_from.len(), 0);
        assert_eq!(store.expire(NOW + 60).requeued_from, [ALICE]);
        let ids: Vec<_> = store.take(None, 9).iter().map(|m| m.id).collect();
        assert_eq!(ids, [first, second]);
        drop(store);
        assert_eq!(open(&dir).len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_the_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let (store, id) = with_one(&dir);
        for (path, mode) in [(store.path(id), 0o600), (store.dir.clone(), 0o700)] {
            let actual = fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(actual & 0o777, mode);
        }
    }

    #[test]
    fn redelivery_counts_up_and_ends_in_a_dead_letter() {
        let dir = tempfile::TempDir::new().unwrap();
        let (mut store, id) = with_one(&dir);
        let mut now = NOW;
        for count in 1..=MAX_DELIVERIES {
            let leased = store.lease(None, 9, 10, now);
            assert_eq!(leased[0].delivery_count, count);
            assert!(store.lease(None, 9, 10, now).is_empty(), "leased twice");
            assert!(store.take(None, 9).is_empty(), "taken while leased");
            now += 10;
            let expired = store.expire(now);
            assert_eq!(expired.dead.len(), usize::from(count == MAX_DELIVERIES));
        }
        assert_eq!(store.waiting().count(), 0);
        assert_eq!(store.peek(None, 9, true)[0].id, id);
        assert_eq!(store.nack(id, None), Ok(Some(ALICE.into())));
        assert_eq!(store.lease(None, 9, 10, now)[0].delivery_count, 1);
    }

    #[test]
    fn a_late_holder_keeps_its_claim_until_somebody_else_leases() {
        let dir = tempfile::TempDir::new().unwrap();
        let (mut store, id) = with_one(&dir);
        let old = token(&store.lease(None, 1, 10, NOW)[0]);
        store.expire(NOW + 10);
        assert!(store.check(id, Some(&old)).is_ok());
        let new = token(&store.lease(None, 1, 10, NOW + 10)[0]);
        assert_eq!(store.nack(id, Some(&old)), Err(Refusal::LeaseLost));
        assert_eq!(store.nack(id, Some(&new)), Ok(Some(ALICE.into())));
    }

    #[test]
    fn a_lease_does_not_outlive_a_clock_set_back() {
        let dir = tempfile::TempDir::new().unwrap();
        let (mut store, _) = with_one(&dir);
        store.lease(None, 1, 10, NOW);
        assert_eq!(store.expire(NOW - MAX_LEASE_SECS).requeued_from, [ALICE]);
    }

    #[test]
    fn nobody_can_take_over_the_id_of_another_senders_message() {
        let dir = tempfile::TempDir::new().unwrap();
        let (mut store, id) = with_one(&dir);
        assert_eq!(push(&mut store, id, message(ALICE, "again")), None);
        let other = push(&mut store, id, message(BOB, "mine")).unwrap();
        assert_ne!(other, id);
        let bobs = store.check(other, None).unwrap();
        assert_eq!(bobs.message.contract.id_origin, IdOrigin::Local);
        assert!(!bobs.takes_receipts);
        assert_eq!(store.check(id, None).unwrap().sender(), ALICE);
    }

    #[test]
    fn damaged_and_foreign_files_do_not_stop_the_others() {
        let dir = tempfile::TempDir::new().unwrap();
        let (store, _) = with_one(&dir);
        let broken = store.path(MessageId::generate(false));
        fs::write(&broken, b"nonsense").unwrap();
        let mut foreign = InboxStore::load(store.dir.clone(), "did:webvh:before".into());
        let foreign_id = MessageId::generate(false);
        push(&mut foreign, foreign_id, message(BOB, "old"));

        let store = open(&dir);
        assert_eq!(store.waiting().collect::<Vec<_>>(), [ALICE]);
        assert!(!broken.exists());
        assert!(broken.with_extension("corrupt").exists());
        assert!(store.path(foreign_id).exists());
    }

    #[test]
    fn a_message_without_a_file_is_accepted_only_if_the_caller_allows_it() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut store = unwritable(&dir);
        let id = MessageId::generate(true);
        assert!(store.push(id, message(ALICE, "hi"), true, false).is_err());
        assert_eq!(store.len(), 0);
        let kept = store.push(id, message(ALICE, "hi"), true, true).unwrap();
        assert_eq!((kept, store.len()), (Some(id), 1));
    }

    #[test]
    fn an_expired_lease_ends_only_once_across_restarts() {
        let dir = tempfile::TempDir::new().unwrap();
        let (mut store, id) = with_one(&dir);
        store.lease(None, 1, 10, NOW);
        assert_eq!(store.expire(NOW + 10).requeued_from, [ALICE]);
        let mut store = open(&dir);
        assert!(store.expire(NOW + 10).requeued_from.is_empty());
        assert_eq!(store.waiting().count(), 1);

        store.messages[0].delivery_count = MAX_DELIVERIES - 1;
        store.lease(None, 1, 10, NOW);
        assert_eq!(store.expire(NOW + 10).dead, [id]);
        let mut store = open(&dir);
        assert!(store.expire(NOW + 10).dead.is_empty());
        assert_eq!(store.peek(None, 9, true)[0].id, id);
    }

    #[test]
    fn the_first_owner_check_stays() {
        let dir = tempfile::TempDir::new().unwrap();
        let (mut store, id) = with_one(&dir);
        store.lease(None, 1, 10, NOW);
        for (text, result) in [("order", "valid"), ("wrapped order", "replayed")] {
            let mut checked = message(ALICE, text);
            checked.owner_auth_json = Some(result.into());
            store.keep_owner_check(id, &checked);
        }
        let kept = open(&dir).check(id, None).unwrap().message.clone();
        assert_eq!(kept.payload, b"order");
        assert_eq!(kept.owner_auth_json.as_deref(), Some("valid"));
    }

    #[test]
    fn dead_letters_are_bounded() {
        let dir = tempfile::TempDir::new().unwrap();
        // Without files, this is fast.
        let mut store = unwritable(&dir);
        for _ in 0..=MAX_DEAD_LETTERS {
            let id = MessageId::generate(false);
            store.push(id, message(ALICE, ""), true, true).unwrap();
        }
        let oldest = store.messages[0].id;
        for message in &mut store.messages {
            message.state = State::Dead;
        }
        store.expire(NOW);
        assert_eq!(store.len(), MAX_DEAD_LETTERS);
        assert_eq!(store.check(oldest, None).unwrap_err(), Refusal::Unknown);
    }
}
