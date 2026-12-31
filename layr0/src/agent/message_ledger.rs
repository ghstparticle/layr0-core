//! What this daemon remembers about messages that are no longer, or never were, in its inbox:
//! which it completed, which it sent, the receipts it still has to send, and which peers
//! understand the message contract.
//!
//! Kept in `<state_dir>/message_ledger.cbor` (mode `0600`). It holds no message content. All
//! access goes through the mutex around the ledger in `AgentDaemon`, which is only ever taken
//! after the inbox mutex.

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;

use layr0_core::message::contract::MessageId;
use layr0_sdk::receipt::{ReceiptStatus, VerifiedReceipt};
use serde::{Deserialize, Serialize};

use super::ops::{SentMessage, SentReceipt};
use crate::custody::{atomic_write_bytes, CustodyError};

const FILE_NAME: &str = "message_ledger.cbor";
const FORMAT_VERSION: u8 = 1;
/// Longest history of each kind.
const MAX_ENTRIES: usize = 1024;
/// How long a completed message is remembered, and how long a receipt is retried.
const KEEP_SECS: u64 = 7 * 24 * 60 * 60;
const FIRST_RETRY_SECS: u64 = 5;
const MAX_RETRY_SECS: u64 = 600;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Done {
    id: MessageId,
    from_did: String,
    at: u64,
}

/// A receipt to be signed and sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PendingReceipt {
    pub(super) id: MessageId,
    pub(super) to_did: String,
    pub(super) status: ReceiptStatus,
    pub(super) timestamp: u64,
    attempts: u32,
    next_try_at: u64,
}

impl PendingReceipt {
    pub(super) fn new(id: MessageId, to_did: &str, status: ReceiptStatus, now: u64) -> Self {
        Self {
            id,
            to_did: to_did.into(),
            status,
            timestamp: now,
            attempts: 0,
            next_try_at: now,
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Contents {
    version: u8,
    did: String,
    done: VecDeque<Done>,
    sent: VecDeque<SentMessage>,
    receipts: VecDeque<PendingReceipt>,
    /// Peers that understand the message contract, latest last.
    contract_peers: VecDeque<String>,
}

pub(super) struct MessageLedger {
    path: PathBuf,
    contents: Contents,
}

/// Appends `item`, and drops the oldest one if there are too many.
fn push_bounded<T>(list: &mut VecDeque<T>, item: T) {
    if list.len() >= MAX_ENTRIES {
        list.pop_front();
    }
    list.push_back(item);
}

impl MessageLedger {
    /// A damaged ledger is set aside. Losing it costs history, never messages.
    pub(super) fn load(state_dir: &std::path::Path, did: String) -> Self {
        let path = state_dir.join(FILE_NAME);
        let contents = fs::read(&path).ok().and_then(|raw| {
            match ciborium::from_reader::<Contents, _>(raw.as_slice()) {
                Ok(contents) if contents.version == FORMAT_VERSION => Some(contents),
                _ => {
                    tracing::warn!(file = %path.display(), "setting aside an unreadable ledger");
                    let _ = fs::rename(&path, path.with_extension("corrupt"));
                    None
                }
            }
        });
        let contents = contents
            // Another identity lived in this directory.
            .filter(|contents| contents.did == did)
            .unwrap_or(Contents {
                version: FORMAT_VERSION,
                did,
                ..Contents::default()
            });
        Self { path, contents }
    }

    fn save(&self) -> Result<(), CustodyError> {
        let mut bytes = Vec::new();
        ciborium::into_writer(&self.contents, &mut bytes)
            .map_err(|e| CustodyError::Codec(e.to_string()))?;
        atomic_write_bytes(&self.path, &bytes, 0o600)
    }

    fn save_or_warn(&self) {
        if let Err(e) = self.save() {
            tracing::warn!(error = %e, "the message ledger is kept in memory only");
        }
    }

    pub(super) fn is_done(&self, id: MessageId, from_did: Option<&str>) -> bool {
        self.contents
            .done
            .iter()
            .any(|d| d.id == id && from_did.is_none_or(|did| did == d.from_did))
    }

    /// Records that a message is completed, together with its receipt. On failure nothing changed.
    pub(super) fn complete(
        &mut self,
        id: MessageId,
        from_did: &str,
        receipt: Option<PendingReceipt>,
        now: u64,
    ) -> Result<(), CustodyError> {
        let before = (self.contents.done.clone(), self.contents.receipts.clone());
        self.contents.done.retain(|d| d.at + KEEP_SECS > now);
        let done = Done {
            id,
            from_did: from_did.into(),
            at: now,
        };
        push_bounded(&mut self.contents.done, done);
        if let Some(receipt) = receipt {
            push_bounded(&mut self.contents.receipts, receipt);
        }
        let saved = self.save();
        if saved.is_err() {
            (self.contents.done, self.contents.receipts) = before;
        }
        saved
    }

    pub(super) fn add_receipts(&mut self, receipts: Vec<PendingReceipt>) {
        if receipts.is_empty() {
            return;
        }
        for receipt in receipts {
            push_bounded(&mut self.contents.receipts, receipt);
        }
        self.save_or_warn();
    }

    /// Receipts whose turn it is. Those that could not be sent for too long are dropped.
    pub(super) fn due_receipts(&mut self, now: u64) -> Vec<PendingReceipt> {
        let count = self.contents.receipts.len();
        let is_fresh = |r: &PendingReceipt| r.timestamp + KEEP_SECS > now;
        self.contents.receipts.retain(is_fresh);
        if self.contents.receipts.len() < count {
            self.save_or_warn();
        }
        let due = self.contents.receipts.iter();
        due.filter(|r| r.next_try_at <= now).cloned().collect()
    }

    pub(super) fn drop_receipt(&mut self, receipt: &PendingReceipt) {
        self.contents
            .receipts
            .retain(|r| (r.id, &r.to_did) != (receipt.id, &receipt.to_did));
        self.save_or_warn();
    }

    /// Tries again later. This is not written down: after a restart every receipt is due.
    pub(super) fn retry_receipt(&mut self, receipt: &PendingReceipt, now: u64) {
        for r in &mut self.contents.receipts {
            if (r.id, &r.to_did) == (receipt.id, &receipt.to_did) {
                let wait = FIRST_RETRY_SECS << r.attempts.min(10);
                r.attempts += 1;
                r.next_try_at = now + wait.min(MAX_RETRY_SECS);
            }
        }
    }

    /// Notes a message before it is sent, so that no receipt can arrive too early. Only one that
    /// asks for a receipt is worth a write; the others are saved with the next one.
    pub(super) fn add_sent(&mut self, message: SentMessage) {
        let is_wanted = message.receipt_requested;
        push_bounded(&mut self.contents.sent, message);
        if is_wanted {
            self.save_or_warn();
        }
    }

    pub(super) fn forget_sent(&mut self, id: MessageId) {
        self.contents.sent.retain(|m| m.message_id != id);
    }

    pub(super) fn is_sent_to(&self, id: MessageId, did: &str) -> bool {
        let mut sent = self.contents.sent.iter();
        sent.any(|m| m.message_id == id && m.peer_did == did)
    }

    /// Newest first.
    pub(super) fn sent(&self, id: Option<MessageId>) -> Vec<SentMessage> {
        let newest_first = self.contents.sent.iter().rev();
        newest_first
            .filter(|m| id.is_none_or(|id| m.message_id == id))
            .cloned()
            .collect()
    }

    /// Applies a receipt to the message it is about. `false` if it changes nothing: the message
    /// is unknown, or its status is final or the same.
    pub(super) fn apply_receipt(&mut self, verified: &VerifiedReceipt) -> bool {
        let receipt = verified.receipt();
        let Some(message) =
            self.contents.sent.iter_mut().find(|m| {
                m.message_id == receipt.receipt_for && m.peer_did == receipt.recipient_did
            })
        else {
            return false;
        };
        let is_news = message
            .receipt
            .is_none_or(|old| !old.status.is_final() && receipt.status.is_final());
        if is_news {
            message.receipt = Some(SentReceipt {
                status: receipt.status,
                timestamp: receipt.timestamp,
            });
            self.save_or_warn();
        }
        is_news
    }

    pub(super) fn has_contract(&self, did: &str) -> bool {
        self.contents.contract_peers.iter().any(|p| p == did)
    }

    /// Notes what the latest message or session of a peer says about it.
    pub(super) fn set_contract(&mut self, did: &str, has_contract: bool) {
        if self.has_contract(did) == has_contract {
            return;
        }
        if has_contract {
            push_bounded(&mut self.contents.contract_peers, did.to_string());
        } else {
            self.contents.contract_peers.retain(|p| p != did);
        }
        self.save_or_warn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn open(dir: &tempfile::TempDir) -> MessageLedger {
        MessageLedger::load(dir.path(), "did:webvh:me".into())
    }

    #[test]
    fn completed_messages_and_their_receipts_survive_a_restart() {
        let dir = tempfile::TempDir::new().unwrap();
        let id = MessageId::generate(true);
        let receipt = PendingReceipt::new(id, "did:webvh:a", ReceiptStatus::Completed, NOW);
        let mut ledger = open(&dir);
        ledger
            .complete(id, "did:webvh:a", Some(receipt.clone()), NOW)
            .unwrap();
        ledger.set_contract("did:webvh:a", true);

        let mut ledger = open(&dir);
        assert!(ledger.is_done(id, None));
        assert!(ledger.is_done(id, Some("did:webvh:a")));
        assert!(!ledger.is_done(id, Some("did:webvh:b")));
        assert!(ledger.has_contract("did:webvh:a"));
        assert_eq!(ledger.due_receipts(NOW), std::slice::from_ref(&receipt));
        ledger.retry_receipt(&receipt, NOW);
        assert!(ledger.due_receipts(NOW).is_empty());
        assert_eq!(ledger.due_receipts(NOW + FIRST_RETRY_SECS).len(), 1);
        assert!(ledger.due_receipts(NOW + KEEP_SECS).is_empty());
        assert!(open(&dir).due_receipts(NOW).is_empty());
    }

    #[test]
    fn a_failed_write_completes_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut ledger = open(&dir);
        ledger.path = dir.path().join("file/ledger.cbor");
        fs::write(dir.path().join("file"), b"").unwrap();
        let id = MessageId::generate(true);
        assert!(ledger.complete(id, "did:webvh:a", None, NOW).is_err());
        assert!(!ledger.is_done(id, None));
    }

    #[test]
    fn a_damaged_or_foreign_ledger_starts_over() {
        let dir = tempfile::TempDir::new().unwrap();
        open(&dir).set_contract("did:webvh:a", true);
        let other = MessageLedger::load(dir.path(), "did:webvh:other".into());
        assert!(!other.has_contract("did:webvh:a"));
        fs::write(dir.path().join(FILE_NAME), b"nonsense").unwrap();
        assert!(!open(&dir).has_contract("did:webvh:a"));
        assert!(dir.path().join("message_ledger.corrupt").exists());
    }
}
