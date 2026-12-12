//! Private, bounded local snapshot format, not a wire protocol. One cooperating
//! writer holds an exclusive create-new sentinel. A crash leaves it in place:
//! an operator must establish that the writer stopped before removing the lock.

#[cfg(unix)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{now, PermissionError};

const CAPACITY: usize = 10_000;
const MAX_BYTES: u64 = 8 * 1024 * 1024;
const SNAPSHOT: &str = "permissions.json";
const PENDING: &str = "permissions.pending";
const LOCK: &str = "writer.lock";

type Result<T> = std::result::Result<T, PermissionError>;
fn storage(error: impl std::fmt::Display) -> PermissionError {
    PermissionError::Storage(error.to_string())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Replay {
    key: [u8; 32],
    expires: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    receiver: String,
    // Never forget an expired nonce then allow a clock rollback to revive it.
    time_floor: u64,
    nonces: Vec<Replay>,
    revoked: Vec<[u8; 32]>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    state: State,
    checksum: [u8; 32],
}

pub(crate) struct Store {
    directory: PathBuf,
    directory_handle: File,
    lock_handle: File,
    state: State,
    poisoned: bool,
    #[cfg(test)]
    fail_at: Option<&'static str>,
}

impl Store {
    pub(super) fn create(receiver: &str, path: &Path) -> Result<Self> {
        let path = normalized(path)?;
        create_private_directory(&path)?;
        // Persist the new directory entry as well as each snapshot inside it.
        File::open(
            path.parent()
                .ok_or_else(|| storage("store needs a parent"))?,
        )
        .and_then(|file| file.sync_all())
        .map_err(storage)?;
        let mut store = Self::lock(receiver, path)?;
        store.commit(store.state.clone())?;
        Ok(store)
    }

    pub(super) fn open(receiver: &str, path: &Path) -> Result<Self> {
        let mut store = Self::lock(receiver, normalized(path)?)?;
        let file_path = store.directory.join(SNAPSHOT);
        private_metadata(&file_path, false)?;
        let file = File::open(&file_path).map_err(storage)?;
        if file.metadata().map_err(storage)?.len() > MAX_BYTES {
            return Err(storage("permission snapshot exceeds size limit"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(storage)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(storage("permission snapshot exceeds size limit"));
        }
        let snapshot: Snapshot = serde_json::from_slice(&bytes).map_err(storage)?;
        let state = snapshot.state;
        if snapshot.checksum != digest(&state)? || state.version != 1 || state.receiver != receiver
        {
            return Err(storage(
                "permission snapshot checksum, version, or receiver mismatch",
            ));
        }
        if state.nonces.len() > CAPACITY || state.revoked.len() > CAPACITY {
            return Err(storage("permission snapshot exceeds entry capacity"));
        }
        let keys: std::collections::HashSet<_> =
            state.nonces.iter().map(|entry| entry.key).collect();
        let revocations: std::collections::HashSet<_> = state.revoked.iter().collect();
        if keys.len() != state.nonces.len()
            || revocations.len() != state.revoked.len()
            || state
                .nonces
                .iter()
                .any(|entry| entry.expires > state.time_floor.saturating_add(365 * 24 * 3600))
        {
            return Err(storage("invalid permission snapshot entries"));
        }
        store.state = state;
        store.check()?;
        // A pending file never represents an acknowledged operation. Only a
        // valid committed snapshot may authorize cleanup of an interrupted write.
        match fs::symlink_metadata(store.directory.join(PENDING)) {
            Ok(metadata) if metadata.is_file() => {
                fs::remove_file(store.directory.join(PENDING)).map_err(storage)?;
                store.directory_handle.sync_all().map_err(storage)?;
            }
            Ok(_) => return Err(storage("unexpected pending snapshot type")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(storage(error)),
        }
        Ok(store)
    }

    fn lock(receiver: &str, directory: PathBuf) -> Result<Self> {
        private_metadata(&directory, true)?;
        let directory_handle = File::open(&directory).map_err(storage)?;
        let lock_handle = new_private_file(&directory.join(LOCK)).map_err(|error| {
            storage(format!(
                "cannot acquire permission store; writer.lock may be held or stale: {error}"
            ))
        })?;
        // Construct the guard before fallible syncs so ordinary errors release it.
        let store = Self {
            directory,
            directory_handle,
            lock_handle,
            state: State {
                version: 1,
                receiver: receiver.into(),
                time_floor: now(),
                nonces: vec![],
                revoked: vec![],
            },
            poisoned: false,
            #[cfg(test)]
            fail_at: None,
        };
        store.lock_handle.sync_all().map_err(storage)?;
        store.directory_handle.sync_all().map_err(storage)?;
        Ok(store)
    }

    pub(crate) fn binding(&self) -> Result<[u64; 2]> {
        self.check()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = self.directory_handle.metadata().map_err(storage)?;
            Ok([metadata.dev(), metadata.ino()])
        }
        #[cfg(not(unix))]
        {
            Err(storage("durable handoff requires Unix"))
        }
    }

    pub(super) fn revoked(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.state.revoked.iter().copied()
    }

    pub(super) fn record(&mut self, key: [u8; 32], expires: u64) -> Result<()> {
        self.check()?;
        let time = now();
        if time < self.state.time_floor {
            return Err(storage("clock moved behind persisted permission time"));
        }
        let mut next = self.state.clone();
        next.nonces.retain(|entry| entry.expires > time);
        if next.nonces.iter().any(|entry| entry.key == key) || next.nonces.len() >= CAPACITY {
            return Err(PermissionError::Replay);
        }
        if expires <= time {
            return Err(PermissionError::Expired);
        }
        if expires > time.saturating_add(365 * 24 * 3600) {
            return Err(storage(
                "invocation expiry exceeds durable retention horizon",
            ));
        }
        next.nonces.push(Replay { key, expires });
        next.time_floor = time;
        self.commit(next)
    }

    pub(super) fn revoke(&mut self, fingerprint: [u8; 32]) -> Result<()> {
        self.check()?;
        if self.state.revoked.contains(&fingerprint) {
            return Ok(());
        }
        if self.state.revoked.len() >= CAPACITY {
            return Err(PermissionError::Capacity);
        }
        let mut next = self.state.clone();
        next.revoked.push(fingerprint);
        next.time_floor = now();
        self.commit(next)
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.poisoned {
            return Err(storage(
                "permission store is poisoned; close and reopen after repair",
            ));
        }
        if now() < self.state.time_floor {
            return Err(storage("clock moved behind persisted permission time"));
        }
        // Refuse dispatch if the protected directory or our lock was replaced.
        same_file(&self.directory_handle, &self.directory, true)?;
        same_file(&self.lock_handle, &self.directory.join(LOCK), false)?;
        Ok(())
    }

    fn commit(&mut self, next: State) -> Result<()> {
        let result = (|| {
            self.check()?;
            if next.time_floor < self.state.time_floor {
                return Err(storage("permission time watermark cannot decrease"));
            }
            let checksum = digest(&next)?;
            let bytes = serde_json::to_vec(&Snapshot {
                state: next.clone(),
                checksum,
            })
            .map_err(storage)?;
            if bytes.len() as u64 > MAX_BYTES {
                return Err(storage("permission snapshot exceeds size limit"));
            }
            self.inject("create")?;
            let mut file = new_private_file(&self.directory.join(PENDING)).map_err(storage)?;
            self.inject("write")?;
            file.write_all(&bytes).map_err(storage)?;
            self.inject("file-sync")?;
            file.sync_all().map_err(storage)?;
            self.inject("rename")?;
            fs::rename(self.directory.join(PENDING), self.directory.join(SNAPSHOT))
                .map_err(storage)?;
            self.inject("directory-sync")?;
            self.directory_handle.sync_all().map_err(storage)?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.state = next;
                Ok(())
            }
            Err(error) => {
                self.poisoned = true;
                Err(error)
            }
        }
    }

    fn inject(&self, _phase: &str) -> Result<()> {
        #[cfg(test)]
        if self.fail_at == Some(_phase) {
            return Err(storage("injected storage failure"));
        }
        Ok(())
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // Never unlink another writer's lock if an operator replaced our path.
        if same_file(&self.directory_handle, &self.directory, true).is_ok()
            && same_file(&self.lock_handle, &self.directory.join(LOCK), false).is_ok()
        {
            let _ = fs::remove_file(self.directory.join(LOCK));
            let _ = self.directory_handle.sync_all();
        }
    }
}

fn digest(state: &State) -> Result<[u8; 32]> {
    Ok(Sha256::digest(serde_json::to_vec(state).map_err(storage)?).into())
}

pub(crate) fn normalized(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| storage("store needs a directory name"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(parent.canonicalize().map_err(storage)?.join(name))
}

pub(crate) fn create_private_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .map_err(storage)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(storage("durable permission stores currently require Unix"))
    }
}

pub(crate) fn new_private_file(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "durable permission stores currently require Unix",
        ))
    }
}

pub(crate) fn private_metadata(path: &Path, directory: bool) -> Result<fs::Metadata> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(path).map_err(storage)?;
        if (if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file() || metadata.nlink() != 1
        }) || metadata.mode() & 0o077 != 0
        {
            return Err(storage(
                "store must be a private real directory with private, unlinked regular files",
            ));
        }
        Ok(metadata)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, directory);
        Err(storage("durable permission stores currently require Unix"))
    }
}

pub(crate) fn same_file(file: &File, path: &Path, directory: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let current = private_metadata(path, directory)?;
        let held = file.metadata().map_err(storage)?;
        if current.dev() != held.dev() || current.ino() != held.ino() {
            return Err(storage("permission store directory or lock replaced"));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (file, path, directory);
        Err(storage("durable permission stores currently require Unix"))
    }
}

#[cfg(all(test, unix))]
mod tests;
