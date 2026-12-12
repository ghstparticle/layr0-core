//! Persistent, bounded replay-protection cache for `sealed-pq-v1` envelopes.
//!
//! Stores `(sender_did, msg_id) -> exp_unix_secs` atomically in
//! `<state_dir>/sealed_replay.cbor` (mode `0600`) under the daemon's exclusive
//! `<state_dir>/lock`, pruning expired entries on load and write so replaying a
//! captured `sealed_pq_v1` envelope across daemon restarts is rejected fail-closed.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use layr0_core::crypto::sealed::{MAX_SEALED_CLOCK_SKEW_SECS, SEALED_MSG_ID_LEN};

use crate::custody::{atomic_write_bytes, CustodyError};

/// File name inside `<state_dir>` for the persisted sealed-envelope replay cache.
pub const SEALED_REPLAY_FILENAME: &str = "sealed_replay.cbor";

/// CBOR schema version for `sealed_replay.cbor`.
const SEALED_REPLAY_VERSION: u8 = 1;

/// Maximum unexpired `(sender_did, msg_id)` entries retained in the replay cache.
///
/// Only authenticated envelopes from policy-allowed peers that pass ML-DSA-65
/// verification and AEAD decryption are recorded, so unauthenticated floods
/// cannot exhaust this table. If somehow reached, the cache fails closed rather
/// than evicting unexpired entries.
pub const MAX_SEALED_REPLAY_ENTRIES: usize = 65_536;

/// Errors returned by [`SealedReplayCache`].
#[derive(Debug, Error)]
pub enum SealedReplayError {
    #[error("sealed envelope replay detected")]
    ReplayDetected,

    #[error("sealed replay cache at capacity ({max} unexpired entries)")]
    CapacityExceeded { max: usize },

    #[error("failed to persist sealed replay cache: {0}")]
    Persistence(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedReplayFile {
    version: u8,
    entries: Vec<PersistedReplayEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedReplayEntry {
    sender_did: String,
    #[serde(with = "cbor_msg_id")]
    msg_id: [u8; SEALED_MSG_ID_LEN],
    exp: u64,
}

/// Bounded, disk-persisted replay cache for `sealed-pq-v1` envelopes.
#[derive(Debug)]
pub struct SealedReplayCache {
    path: PathBuf,
    entries: HashMap<(String, [u8; SEALED_MSG_ID_LEN]), u64>,
    max_entries: usize,
}

impl SealedReplayCache {
    /// Load `<state_dir>/sealed_replay.cbor` if present (failing closed on corruption)
    /// or initialize an empty cache for a fresh state directory.
    pub fn load_or_new(state_dir: &Path, now_unix_secs: u64) -> Result<Self, CustodyError> {
        Self::load_or_new_with_cap(state_dir, now_unix_secs, MAX_SEALED_REPLAY_ENTRIES)
    }

    fn load_or_new_with_cap(
        state_dir: &Path,
        now_unix_secs: u64,
        max_entries: usize,
    ) -> Result<Self, CustodyError> {
        let path = state_dir.join(SEALED_REPLAY_FILENAME);
        let mut cache = Self {
            path: path.clone(),
            entries: HashMap::new(),
            max_entries,
        };
        if !path.exists() {
            return Ok(cache);
        }

        let bytes = fs::read(&path)
            .map_err(|e| CustodyError::Io(format!("read {}: {e}", path.display())))?;
        let file: PersistedReplayFile = ciborium::from_reader(bytes.as_slice())
            .map_err(|e| CustodyError::Codec(format!("decode {}: {e}", path.display())))?;
        if file.version != SEALED_REPLAY_VERSION {
            return Err(CustodyError::Codec(format!(
                "unsupported sealed replay cache version {}",
                file.version
            )));
        }

        let cutoff = now_unix_secs.saturating_sub(MAX_SEALED_CLOCK_SKEW_SECS);
        for entry in file.entries {
            if entry.exp >= cutoff {
                cache
                    .entries
                    .insert((entry.sender_did, entry.msg_id), entry.exp);
            }
        }
        Ok(cache)
    }

    /// Remove entries whose `exp` is strictly older than `now - MAX_SEALED_CLOCK_SKEW_SECS`
    /// (such envelopes are guaranteed to be rejected by expiration checks anyway).
    pub fn prune_expired(&mut self, now_unix_secs: u64) {
        let cutoff = now_unix_secs.saturating_sub(MAX_SEALED_CLOCK_SKEW_SECS);
        self.entries.retain(|_, exp| *exp >= cutoff);
    }

    /// Returns `true` if `(sender_did, msg_id)` has already been processed and has not expired.
    pub fn contains(
        &mut self,
        sender_did: &str,
        msg_id: &[u8; SEALED_MSG_ID_LEN],
        now_unix_secs: u64,
    ) -> bool {
        self.prune_expired(now_unix_secs);
        self.entries
            .contains_key(&(sender_did.to_string(), *msg_id))
    }

    /// Atomically record `(sender_did, msg_id, exp)` and persist to disk BEFORE returning `Ok(())`.
    ///
    /// If disk persistence fails, the in-memory insertion is rolled back so disk and memory
    /// stay strictly consistent.
    pub fn record_and_persist(
        &mut self,
        sender_did: &str,
        msg_id: [u8; SEALED_MSG_ID_LEN],
        exp: u64,
        now_unix_secs: u64,
    ) -> Result<(), SealedReplayError> {
        self.prune_expired(now_unix_secs);
        let key = (sender_did.to_string(), msg_id);
        if self.entries.contains_key(&key) {
            return Err(SealedReplayError::ReplayDetected);
        }
        if self.entries.len() >= self.max_entries {
            return Err(SealedReplayError::CapacityExceeded {
                max: self.max_entries,
            });
        }
        self.entries.insert(key.clone(), exp);

        if let Err(e) = self.persist() {
            self.entries.remove(&key);
            return Err(SealedReplayError::Persistence(e.to_string()));
        }
        Ok(())
    }

    /// Atomically record an entire batch of `(sender_did, msg_id, exp)` tuples with a
    /// SINGLE atomic `sealed_replay.cbor` write (avoiding O(N^2) per-envelope rewrites, P3-4).
    ///
    /// Rejects the batch if any entry is already present or duplicated within `batch`,
    /// or if the batch would exceed `max_entries`. On persistence failure, rolls back all
    /// in-memory insertions from this batch.
    pub fn record_batch_and_persist(
        &mut self,
        batch: &[(String, [u8; SEALED_MSG_ID_LEN], u64)],
        now_unix_secs: u64,
    ) -> Result<(), SealedReplayError> {
        if batch.is_empty() {
            return Ok(());
        }
        self.prune_expired(now_unix_secs);

        // Pre-validate every entry before mutating in-memory state.
        let mut batch_seen = std::collections::HashSet::with_capacity(batch.len());
        for (sender_did, msg_id, _) in batch {
            let key = (sender_did.clone(), *msg_id);
            if self.entries.contains_key(&key) || !batch_seen.insert(key) {
                return Err(SealedReplayError::ReplayDetected);
            }
        }
        if self.entries.len().saturating_add(batch.len()) > self.max_entries {
            return Err(SealedReplayError::CapacityExceeded {
                max: self.max_entries,
            });
        }

        for (sender_did, msg_id, exp) in batch {
            self.entries.insert((sender_did.clone(), *msg_id), *exp);
        }

        if let Err(e) = self.persist() {
            for (sender_did, msg_id, _) in batch {
                self.entries.remove(&(sender_did.clone(), *msg_id));
            }
            return Err(SealedReplayError::Persistence(e.to_string()));
        }
        Ok(())
    }

    /// Number of currently tracked unexpired entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no replay entries are tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn persist(&self) -> Result<(), CustodyError> {
        let entries = self
            .entries
            .iter()
            .map(|((sender_did, msg_id), exp)| PersistedReplayEntry {
                sender_did: sender_did.clone(),
                msg_id: *msg_id,
                exp: *exp,
            })
            .collect();
        let file = PersistedReplayFile {
            version: SEALED_REPLAY_VERSION,
            entries,
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&file, &mut buf)
            .map_err(|e| CustodyError::Codec(format!("encode sealed_replay.cbor: {e}")))?;
        atomic_write_bytes(&self.path, &buf, 0o600)
    }
}

mod cbor_msg_id {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 16], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 16], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BytesVisitor;

        impl<'de> serde::de::Visitor<'de> for BytesVisitor {
            type Value = [u8; 16];

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("16-byte CBOR msg_id")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::custom("expected 16-byte msg_id"))
            }

            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::custom("expected 16-byte msg_id"))
            }
        }

        deserializer.deserialize_byte_buf(BytesVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn persists_across_restart_and_prunes_expired() {
        let dir = TempDir::new().unwrap();
        let now = 1_750_000_000u64;
        let msg_a = [0xAA; 16];
        let msg_b = [0xBB; 16];

        {
            let mut cache = SealedReplayCache::load_or_new(dir.path(), now).unwrap();
            assert!(cache.is_empty());
            cache
                .record_and_persist("did:webvh:alice", msg_a, now + 3600, now)
                .unwrap();
            cache
                .record_and_persist("did:webvh:alice", msg_b, now + 100, now)
                .unwrap();
            assert_eq!(cache.len(), 2);

            // Immediate replay fails closed.
            assert!(matches!(
                cache.record_and_persist("did:webvh:alice", msg_a, now + 3600, now),
                Err(SealedReplayError::ReplayDetected)
            ));
        }

        // Reload after "daemon restart": msg_a MUST still be rejected!
        {
            let mut reloaded = SealedReplayCache::load_or_new(dir.path(), now + 50).unwrap();
            assert!(reloaded.contains("did:webvh:alice", &msg_a, now + 50));
            assert!(matches!(
                reloaded.record_and_persist("did:webvh:alice", msg_a, now + 3600, now + 50),
                Err(SealedReplayError::ReplayDetected)
            ));
            // Same msg_id from a different sender DID is distinct.
            assert!(!reloaded.contains("did:webvh:carol", &msg_a, now + 50));
        }

        // Reload after msg_b expired (beyond clock skew): msg_b is pruned while msg_a remains.
        {
            let later = now + 100 + MAX_SEALED_CLOCK_SKEW_SECS + 1;
            let mut reloaded = SealedReplayCache::load_or_new(dir.path(), later).unwrap();
            assert_eq!(reloaded.len(), 1);
            assert!(reloaded.contains("did:webvh:alice", &msg_a, later));
            assert!(!reloaded.contains("did:webvh:alice", &msg_b, later));
        }
    }

    #[test]
    fn fails_closed_on_corrupted_file_and_capacity_limit() {
        let dir = TempDir::new().unwrap();
        let now = 1_750_000_000u64;

        // Capacity enforcement fails closed.
        let mut small = SealedReplayCache::load_or_new_with_cap(dir.path(), now, 1).unwrap();
        small
            .record_and_persist("did:webvh:alice", [1u8; 16], now + 3600, now)
            .unwrap();
        assert!(matches!(
            small.record_and_persist("did:webvh:alice", [2u8; 16], now + 3600, now),
            Err(SealedReplayError::CapacityExceeded { max: 1 })
        ));

        // Corrupted file on disk fails closed rather than wiping replay history.
        fs::write(dir.path().join(SEALED_REPLAY_FILENAME), b"not valid cbor!").unwrap();
        assert!(SealedReplayCache::load_or_new(dir.path(), now).is_err());
    }

    #[test]
    fn batch_record_persists_once_and_rejects_intra_batch_duplicates() {
        let dir = TempDir::new().unwrap();
        let now = 1_750_000_000u64;
        let mut cache = SealedReplayCache::load_or_new(dir.path(), now).unwrap();

        // Intra-batch duplicate must fail atomically without committing any entry.
        let dup_batch = vec![
            ("did:webvh:alice".to_string(), [0x11; 16], now + 3600),
            ("did:webvh:alice".to_string(), [0x11; 16], now + 3600),
        ];
        assert!(matches!(
            cache.record_batch_and_persist(&dup_batch, now),
            Err(SealedReplayError::ReplayDetected)
        ));
        assert!(cache.is_empty());

        // Distinct batch commits atomically and survives reload.
        let ok_batch = vec![
            ("did:webvh:alice".to_string(), [0x01; 16], now + 3600),
            ("did:webvh:alice".to_string(), [0x02; 16], now + 3600),
            ("did:webvh:carol".to_string(), [0x01; 16], now + 3600),
        ];
        cache.record_batch_and_persist(&ok_batch, now).unwrap();
        assert_eq!(cache.len(), 3);

        let mut reloaded = SealedReplayCache::load_or_new(dir.path(), now + 10).unwrap();
        assert_eq!(reloaded.len(), 3);
        assert!(reloaded.contains("did:webvh:alice", &[0x01; 16], now + 10));
        assert!(reloaded.contains("did:webvh:alice", &[0x02; 16], now + 10));
        assert!(reloaded.contains("did:webvh:carol", &[0x01; 16], now + 10));
    }
}
