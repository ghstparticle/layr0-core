//! Persistent, bounded single-use approval nonce store for `layr0-approval-v1`.
//!
//! Stores `(owner_did, nonce) -> expires_at` atomically in
//! `<state_dir>/approval_nonces.cbor` (mode `0600`) under the daemon's exclusive
//! `<state_dir>/lock`, pruning expired entries on load and write so replaying a
//! consumed `layr0-approval-v1` across daemon restarts is rejected fail-closed.
//!
//! Security invariants:
//! - Keyed strictly by `(owner_did, nonce)` (matching `SealedReplayCache` and
//!   MultiMail v2's `owner_approval_nonces_seen(owner_did, nonce)`), so one owner
//!   consuming nonce `N` never blocks a distinct owner using nonce `N`.
//! - Callers MUST call [`ApprovalNonceStore::consume_and_persist`] ONLY AFTER
//!   cryptographic ML-DSA-65 signature and delegation chain verification succeed,
//!   so forged or unauthenticated inputs can never poison or fill this store.
//! - Disk loads use `O_NOFOLLOW | O_NONBLOCK` (on Unix), verify a regular file,
//!   bound reads to [`MAX_APPROVAL_NONCES_FILE_BYTES`], and fail closed on
//!   corrupted CBOR, unsupported version, duplicate `(owner_did, nonce)` keys,
//!   or `> max_entries` unexpired entries.

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use layr0_sdk::delegation_v1::MAX_CLOCK_SKEW_SECS_V1;

use crate::custody::{atomic_write_bytes, CustodyError};

/// File name inside `<state_dir>` for the persisted approval nonce store.
pub const APPROVAL_NONCES_FILENAME: &str = "approval_nonces.cbor";

/// CBOR schema version for `approval_nonces.cbor`.
const APPROVAL_NONCES_VERSION: u8 = 1;

/// Maximum unexpired consumed `(owner_did, nonce)` entries retained in the store.
///
/// Only cryptographically verified `layr0-approval-v1` records signed by a
/// trusted root owner are recorded, so unauthenticated floods cannot exhaust
/// this table. If reached, the store fails closed rather than evicting
/// unexpired nonces.
pub const MAX_APPROVAL_NONCE_ENTRIES: usize = 65_536;

/// Hard file-size cap when reading `approval_nonces.cbor` from disk (32 MiB —
/// comfortably accommodates a full 65,536-entry store with max 128-byte nonces and ~150-byte DIDs).
pub const MAX_APPROVAL_NONCES_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Errors returned by [`ApprovalNonceStore`].
#[derive(Debug, Error)]
pub enum ApprovalNonceError {
    #[error("approval nonce has already been consumed")]
    ReplayedNonce,

    #[error("approval nonce store at capacity ({max} unexpired entries)")]
    CapacityExceeded { max: usize },

    #[error("failed to persist approval nonce store: {0}")]
    Persistence(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedApprovalNonceFile {
    version: u8,
    entries: Vec<PersistedApprovalNonceEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedApprovalNonceEntry {
    owner_did: String,
    nonce: String,
    expires_at: u64,
}

/// Bounded, disk-persisted single-use nonce store for verified `layr0-approval-v1` records.
#[derive(Debug)]
pub struct ApprovalNonceStore {
    path: PathBuf,
    entries: HashMap<(String, String), u64>,
    max_entries: usize,
}

impl ApprovalNonceStore {
    /// Load `<state_dir>/approval_nonces.cbor` if present (failing closed on corruption,
    /// oversize file, symlink/non-regular file, duplicate keys, or capacity overflow)
    /// or initialize an empty store for a fresh state directory.
    pub fn load_or_new(state_dir: &Path, now_unix_secs: u64) -> Result<Self, CustodyError> {
        Self::load_or_new_with_cap(
            state_dir,
            now_unix_secs,
            MAX_APPROVAL_NONCE_ENTRIES,
            MAX_APPROVAL_NONCES_FILE_BYTES,
        )
    }

    fn load_or_new_with_cap(
        state_dir: &Path,
        now_unix_secs: u64,
        max_entries: usize,
        max_file_bytes: u64,
    ) -> Result<Self, CustodyError> {
        let path = state_dir.join(APPROVAL_NONCES_FILENAME);
        let mut store = Self {
            path: path.clone(),
            entries: HashMap::new(),
            max_entries,
        };

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = match opts.open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(store),
            Err(e) => {
                return Err(CustodyError::Io(format!("open {}: {e}", path.display())));
            }
        };

        let meta = file
            .metadata()
            .map_err(|e| CustodyError::Io(format!("stat {}: {e}", path.display())))?;
        if !meta.file_type().is_file() {
            return Err(CustodyError::Io(format!(
                "{} is not a regular file",
                path.display()
            )));
        }

        let mut bytes = Vec::new();
        file.take(max_file_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| CustodyError::Io(format!("read {}: {e}", path.display())))?;
        if bytes.len() as u64 > max_file_bytes {
            return Err(CustodyError::Codec(format!(
                "{} exceeds maximum {max_file_bytes} bytes",
                path.display()
            )));
        }

        let file: PersistedApprovalNonceFile = ciborium::from_reader(bytes.as_slice())
            .map_err(|e| CustodyError::Codec(format!("decode {}: {e}", path.display())))?;
        if file.version != APPROVAL_NONCES_VERSION {
            return Err(CustodyError::Codec(format!(
                "unsupported approval nonce store version {}",
                file.version
            )));
        }

        let cutoff = now_unix_secs.saturating_sub(MAX_CLOCK_SKEW_SECS_V1);
        let mut seen_all: HashSet<(String, String)> = HashSet::with_capacity(file.entries.len());
        for entry in file.entries {
            let key = (entry.owner_did, entry.nonce);
            if !seen_all.insert(key.clone()) {
                return Err(CustodyError::Codec(format!(
                    "duplicate (owner_did, nonce) entry in {}",
                    path.display()
                )));
            }
            if entry.expires_at >= cutoff {
                if store.entries.len() >= max_entries {
                    return Err(CustodyError::Codec(format!(
                        "{} exceeds maximum {max_entries} unexpired entries",
                        path.display()
                    )));
                }
                store.entries.insert(key, entry.expires_at);
            }
        }
        Ok(store)
    }

    /// Prune entries whose `expires_at` is strictly older than `now - MAX_CLOCK_SKEW_SECS_V1`
    /// (such approvals are guaranteed to be rejected as expired even at max clock skew).
    pub fn prune_expired(&mut self, now_unix_secs: u64) {
        let cutoff = now_unix_secs.saturating_sub(MAX_CLOCK_SKEW_SECS_V1);
        self.entries.retain(|_, exp| *exp >= cutoff);
    }

    /// Returns `true` if `(owner_did, nonce)` has already been consumed and has not expired.
    pub fn contains(&mut self, owner_did: &str, nonce: &str, now_unix_secs: u64) -> bool {
        self.prune_expired(now_unix_secs);
        self.entries
            .contains_key(&(owner_did.to_string(), nonce.to_string()))
    }

    /// Atomically check and consume `(owner_did, nonce)`, persisting
    /// `<state_dir>/approval_nonces.cbor` with `0600` permissions BEFORE returning `Ok(())`.
    ///
    /// Rolls back the in-memory insertion if disk persistence fails so disk and memory
    /// remain strictly consistent.
    pub fn consume_and_persist(
        &mut self,
        owner_did: &str,
        nonce: &str,
        expires_at: u64,
        now_unix_secs: u64,
    ) -> Result<(), ApprovalNonceError> {
        self.prune_expired(now_unix_secs);
        let key = (owner_did.to_string(), nonce.to_string());
        if self.entries.contains_key(&key) {
            return Err(ApprovalNonceError::ReplayedNonce);
        }
        if self.entries.len() >= self.max_entries {
            return Err(ApprovalNonceError::CapacityExceeded {
                max: self.max_entries,
            });
        }

        self.entries.insert(key.clone(), expires_at);

        if let Err(e) = self.persist() {
            self.entries.remove(&key);
            return Err(ApprovalNonceError::Persistence(e.to_string()));
        }
        Ok(())
    }

    /// Number of currently tracked unexpired consumed nonces.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no consumed nonces are tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn persist(&self) -> Result<(), CustodyError> {
        let entries = self
            .entries
            .iter()
            .map(
                |((owner_did, nonce), expires_at)| PersistedApprovalNonceEntry {
                    owner_did: owner_did.clone(),
                    nonce: nonce.clone(),
                    expires_at: *expires_at,
                },
            )
            .collect();
        let file = PersistedApprovalNonceFile {
            version: APPROVAL_NONCES_VERSION,
            entries,
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&file, &mut buf)
            .map_err(|e| CustodyError::Codec(format!("encode {APPROVAL_NONCES_FILENAME}: {e}")))?;
        atomic_write_bytes(&self.path, &buf, 0o600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn persists_across_restart_scoped_per_owner_sets_0600_and_prunes_expired() {
        let dir = TempDir::new().unwrap();
        let now = 1_770_000_000u64;
        let owner_a = "did:webvh:QmaOwnerA:owner-a.example.com";
        let owner_b = "did:webvh:QmaOwnerB:owner-b.example.com";

        {
            let mut store = ApprovalNonceStore::load_or_new(dir.path(), now).unwrap();
            assert!(store.is_empty());
            store
                .consume_and_persist(owner_a, "nonce-shared-value-1234", now + 3600, now)
                .unwrap();
            // Distinct owner using the exact same nonce string MUST succeed (P1-2)!
            store
                .consume_and_persist(owner_b, "nonce-shared-value-1234", now + 3600, now)
                .unwrap();
            store
                .consume_and_persist(owner_a, "nonce-short-lived-123", now + 100, now)
                .unwrap();
            assert_eq!(store.len(), 3);

            // Same owner replaying the same nonce fails closed.
            assert!(matches!(
                store.consume_and_persist(owner_a, "nonce-shared-value-1234", now + 3600, now),
                Err(ApprovalNonceError::ReplayedNonce)
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(APPROVAL_NONCES_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "approval_nonces.cbor must have 0600 mode");
        }

        // Reload after restart: consumed (owner_a, nonce) and (owner_b, nonce) MUST still be rejected.
        {
            let mut reloaded = ApprovalNonceStore::load_or_new(dir.path(), now + 50).unwrap();
            assert!(reloaded.contains(owner_a, "nonce-shared-value-1234", now + 50));
            assert!(reloaded.contains(owner_b, "nonce-shared-value-1234", now + 50));
            assert!(matches!(
                reloaded.consume_and_persist(
                    owner_a,
                    "nonce-shared-value-1234",
                    now + 3600,
                    now + 50
                ),
                Err(ApprovalNonceError::ReplayedNonce)
            ));
        }

        // After short-lived nonce expires beyond MAX_CLOCK_SKEW_SECS_V1, only it is pruned.
        {
            let later = now + 100 + MAX_CLOCK_SKEW_SECS_V1 + 1;
            let mut reloaded = ApprovalNonceStore::load_or_new(dir.path(), later).unwrap();
            assert_eq!(reloaded.len(), 2);
            assert!(reloaded.contains(owner_a, "nonce-shared-value-1234", later));
            assert!(reloaded.contains(owner_b, "nonce-shared-value-1234", later));
            assert!(!reloaded.contains(owner_a, "nonce-short-lived-123", later));
        }
    }

    #[test]
    fn fails_closed_on_corrupted_duplicate_oversize_overcap_and_symlink() {
        let dir = TempDir::new().unwrap();
        let now = 1_770_000_000u64;
        let owner = "did:webvh:QmaOwner:owner.example.com";

        // Capacity enforcement on insert fails closed.
        let mut small = ApprovalNonceStore::load_or_new_with_cap(
            dir.path(),
            now,
            1,
            MAX_APPROVAL_NONCES_FILE_BYTES,
        )
        .unwrap();
        small
            .consume_and_persist(owner, "nonce-first-entry-123", now + 3600, now)
            .unwrap();
        assert!(matches!(
            small.consume_and_persist(owner, "nonce-second-entry-12", now + 3600, now),
            Err(ApprovalNonceError::CapacityExceeded { max: 1 })
        ));

        // Duplicate (owner_did, nonce) on disk fails closed.
        let dup_file = PersistedApprovalNonceFile {
            version: APPROVAL_NONCES_VERSION,
            entries: vec![
                PersistedApprovalNonceEntry {
                    owner_did: owner.into(),
                    nonce: "nonce-duplicate-12345".into(),
                    expires_at: now + 3600,
                },
                PersistedApprovalNonceEntry {
                    owner_did: owner.into(),
                    nonce: "nonce-duplicate-12345".into(),
                    expires_at: now + 3600,
                },
            ],
        };
        let mut dup_buf = Vec::new();
        ciborium::into_writer(&dup_file, &mut dup_buf).unwrap();
        fs::write(dir.path().join(APPROVAL_NONCES_FILENAME), &dup_buf).unwrap();
        let err = ApprovalNonceStore::load_or_new(dir.path(), now).unwrap_err();
        assert!(
            err.to_string().contains("duplicate"),
            "expected duplicate error, got: {err}"
        );

        // Unexpired entries > max_entries on disk fails closed.
        let overcap_file = PersistedApprovalNonceFile {
            version: APPROVAL_NONCES_VERSION,
            entries: vec![
                PersistedApprovalNonceEntry {
                    owner_did: owner.into(),
                    nonce: "nonce-overcap-000001".into(),
                    expires_at: now + 3600,
                },
                PersistedApprovalNonceEntry {
                    owner_did: owner.into(),
                    nonce: "nonce-overcap-000002".into(),
                    expires_at: now + 3600,
                },
            ],
        };
        let mut oc_buf = Vec::new();
        ciborium::into_writer(&overcap_file, &mut oc_buf).unwrap();
        fs::write(dir.path().join(APPROVAL_NONCES_FILENAME), &oc_buf).unwrap();
        let err = ApprovalNonceStore::load_or_new_with_cap(
            dir.path(),
            now,
            1,
            MAX_APPROVAL_NONCES_FILE_BYTES,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum 1"),
            "expected cap error, got: {err}"
        );

        // Oversized file fails closed before decoding.
        let err = ApprovalNonceStore::load_or_new_with_cap(dir.path(), now, 10, 16).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum 16 bytes"),
            "expected oversize error, got: {err}"
        );

        // Corrupted file on disk fails closed.
        fs::write(dir.path().join(APPROVAL_NONCES_FILENAME), b"not-valid-cbor").unwrap();
        assert!(ApprovalNonceStore::load_or_new(dir.path(), now).is_err());

        // Symlink fails closed (O_NOFOLLOW).
        #[cfg(unix)]
        {
            let target = dir.path().join("real.cbor");
            fs::write(&target, &oc_buf).unwrap();
            fs::remove_file(dir.path().join(APPROVAL_NONCES_FILENAME)).unwrap();
            std::os::unix::fs::symlink(&target, dir.path().join(APPROVAL_NONCES_FILENAME)).unwrap();
            assert!(ApprovalNonceStore::load_or_new(dir.path(), now).is_err());
        }
    }
}
