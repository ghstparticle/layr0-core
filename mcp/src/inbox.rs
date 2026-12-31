//! Retained inbox storage is capped at 32 MiB and 10,000 messages.
//! Count owned string capacities and message structs; the bounded deque's
//! allocator bookkeeping and transient decryption/receive buffers are separate.
//! Preserve the existing oldest-first eviction policy. A message larger than
//! the whole budget is discarded without evicting already buffered messages.

use std::collections::{vec_deque::Drain, VecDeque};
use std::ops::{Deref, RangeFull};

use crate::tools::InboxMessage;

const MAX_INBOX_BYTES: usize = 32 * 1024 * 1024;
const MAX_INBOX_MESSAGES: usize = 10_000;

pub struct Inbox {
    messages: VecDeque<InboxMessage>,
    bytes: usize,
}

fn json_value_bytes(val: &serde_json::Value) -> usize {
    match val {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => 8,
        serde_json::Value::String(s) => s.capacity(),
        serde_json::Value::Array(arr) => arr.iter().fold(
            arr.capacity() * std::mem::size_of::<serde_json::Value>(),
            |acc, v| acc.saturating_add(json_value_bytes(v)),
        ),
        serde_json::Value::Object(map) => map.iter().fold(0usize, |acc, (k, v)| {
            acc.saturating_add(k.capacity())
                .saturating_add(json_value_bytes(v))
        }),
    }
}

fn retained_bytes(message: &InboxMessage) -> usize {
    std::mem::size_of::<InboxMessage>()
        .saturating_add(message.from.capacity())
        .saturating_add(message.payload.capacity())
        .saturating_add(message.received_at.capacity())
        .saturating_add(message.owner_auth.as_ref().map_or(0, json_value_bytes))
}

impl Default for Inbox {
    fn default() -> Self {
        Self::new()
    }
}

impl Inbox {
    pub fn new() -> Self {
        Self {
            messages: VecDeque::new(),
            bytes: 0,
        }
    }

    pub fn push_back(&mut self, message: InboxMessage) {
        let bytes = retained_bytes(&message);
        if bytes > MAX_INBOX_BYTES {
            tracing::warn!("inbox message exceeds retained byte budget; dropping");
            return;
        }
        while self.messages.len() >= MAX_INBOX_MESSAGES
            || bytes > MAX_INBOX_BYTES.saturating_sub(self.bytes)
        {
            self.pop_front()
                .expect("nonzero inbox budget requires queued data");
        }
        self.bytes += bytes;
        self.messages.push_back(message);
    }

    pub fn pop_front(&mut self) -> Option<InboxMessage> {
        let message = self.messages.pop_front()?;
        self.bytes -= retained_bytes(&message);
        Some(message)
    }

    #[cfg(test)]
    pub fn remove(&mut self, index: usize) -> Option<InboxMessage> {
        let message = self.messages.remove(index)?;
        self.bytes -= retained_bytes(&message);
        Some(message)
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&InboxMessage) -> bool) {
        self.messages.retain(|message| {
            if keep(message) {
                true
            } else {
                self.bytes -= retained_bytes(message);
                false
            }
        });
    }

    pub fn drain(&mut self, _: RangeFull) -> Drain<'_, InboxMessage> {
        self.bytes = 0;
        self.messages.drain(..)
    }

    pub fn clear(&mut self) {
        self.messages.clear();
        self.bytes = 0;
    }
}

// Read-only access preserves callers' iteration and status queries, while every
// mutation above keeps byte accounting synchronized. No DerefMut is exposed.
impl Deref for Inbox {
    type Target = VecDeque<InboxMessage>;
    fn deref(&self) -> &Self::Target {
        &self.messages
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(from: &str, bytes: usize) -> InboxMessage {
        InboxMessage {
            from: from.into(),
            payload: "x".repeat(bytes),
            received_at: "1".into(),
            owner_auth: None,
            contract: Default::default(),
        }
    }

    #[test]
    fn large_messages_evict_oldest_before_count_limit() {
        let mut inbox = Inbox::new();
        for index in 0..8 {
            inbox.push_back(message(&index.to_string(), 12 * 1024 * 1024));
            assert!(inbox.bytes <= MAX_INBOX_BYTES);
        }
        assert_eq!(inbox.len(), 2);
        assert_eq!(inbox.front().unwrap().from, "6");
        assert_eq!(inbox.back().unwrap().from, "7");
    }

    #[test]
    fn oversized_owned_capacity_does_not_evict_existing_messages() {
        let mut inbox = Inbox::new();
        inbox.push_back(message("keep", 10));
        let mut oversized = message("drop", 0);
        oversized.payload = String::with_capacity(MAX_INBOX_BYTES + 1);
        inbox.push_back(oversized);
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox.front().unwrap().from, "keep");
    }

    #[test]
    fn all_removal_paths_release_accounted_bytes() {
        let mut inbox = Inbox::new();
        for operation in 0..5 {
            inbox.push_back(message("a", 12 * 1024 * 1024));
            inbox.push_back(message("b", 12 * 1024 * 1024));
            match operation {
                0 => {
                    inbox.pop_front();
                    inbox.pop_front();
                }
                1 => {
                    inbox.remove(1);
                    inbox.remove(0);
                }
                2 => inbox.retain(|_| false),
                3 => {
                    drop(inbox.drain(..));
                }
                _ => inbox.clear(),
            }
            assert!(inbox.is_empty());
            assert_eq!(inbox.bytes, 0);
        }
        inbox.push_back(message("still works", 1));
        assert_eq!(inbox.len(), 1);
    }

    #[test]
    fn count_limit_and_mixed_peer_retain_preserve_order() {
        let mut inbox = Inbox::new();
        for _ in 0..MAX_INBOX_MESSAGES {
            inbox.push_back(message("a", 0));
        }
        inbox.push_back(message("b", 0));
        assert_eq!(inbox.len(), MAX_INBOX_MESSAGES);
        inbox.retain(|message| message.from == "b");
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox.bytes, retained_bytes(inbox.front().unwrap()));
    }
}
