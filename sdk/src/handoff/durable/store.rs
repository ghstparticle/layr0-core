use super::{digest, now, DurableError, Result, State};
use crate::permissions::store::{
    create_private_directory, new_private_file, normalized, private_metadata, same_file,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
const MAX_BYTES: u64 = 8 * 1024 * 1024;
const SNAPSHOT: &str = "handoff.json";
const PENDING: &str = "handoff.pending";
const LOCK: &str = "writer.lock";
fn error(e: impl std::fmt::Display) -> DurableError {
    DurableError::Storage(e.to_string())
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    state: State,
    checksum: [u8; 32],
}
pub(super) struct Store {
    path: PathBuf,
    directory: File,
    lock: File,
    pub state: State,
    poisoned: bool,
    #[cfg(test)]
    pub fail_at: Option<&'static str>,
}
impl Store {
    pub fn create(path: &Path, state: State) -> Result<Self> {
        let path = normalized(path)?;
        create_private_directory(&path)?;
        File::open(path.parent().ok_or_else(|| error("missing parent"))?)?.sync_all()?;
        let mut store = Self::lock(path, state.clone())?;
        store.commit(state)?;
        Ok(store)
    }
    pub fn open(path: &Path, expected: State) -> Result<Self> {
        let mut store = Self::lock(normalized(path)?, expected.clone())?;
        let path = store.path.join(SNAPSHOT);
        private_metadata(&path, false)?;
        let file = File::open(path)?;
        if file.metadata()?.len() > MAX_BYTES {
            return Err(error("snapshot size limit"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(error("snapshot size limit"));
        }
        let snapshot: Snapshot = serde_json::from_slice(&bytes).map_err(error)?;
        if snapshot.checksum != digest(&serde_json::to_vec(&snapshot.state).map_err(error)?)
            || snapshot.state.version != 1
            || snapshot.state.role != expected.role
            || snapshot.state.owner != expected.owner
            || snapshot.state.binding != expected.binding
        {
            return Err(error(
                "snapshot checksum/version/owner/permission store mismatch",
            ));
        }
        snapshot.state.validate()?;
        store.state = snapshot.state;
        store.check()?;
        match fs::symlink_metadata(store.path.join(PENDING)) {
            Ok(metadata) if metadata.is_file() => {
                private_metadata(&store.path.join(PENDING), false)?;
                fs::remove_file(store.path.join(PENDING))?;
                store.directory.sync_all()?;
            }
            Ok(_) => return Err(error("unexpected pending file")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(store)
    }
    fn lock(path: PathBuf, state: State) -> Result<Self> {
        private_metadata(&path, true)?;
        let directory = File::open(&path)?;
        let lock = new_private_file(&path.join(LOCK))
            .map_err(|e| error(format!("writer.lock held or stale: {e}")))?;
        let store = Self {
            path,
            directory,
            lock,
            state,
            poisoned: false,
            #[cfg(test)]
            fail_at: None,
        };
        store.lock.sync_all()?;
        store.directory.sync_all()?;
        Ok(store)
    }
    pub fn check(&self) -> Result<()> {
        if self.poisoned {
            return Err(error("journal poisoned; close and reopen after repair"));
        }
        if now()? < self.state.time_floor {
            return Err(error("clock behind persisted watermark"));
        }
        same_file(&self.directory, &self.path, true)?;
        same_file(&self.lock, &self.path.join(LOCK), false)?;
        Ok(())
    }
    pub fn commit(&mut self, mut next: State) -> Result<()> {
        next.time_floor = now()?;
        next.validate()?;
        if next.time_floor < self.state.time_floor {
            return Err(error("time watermark cannot decrease"));
        }
        let checksum = digest(&serde_json::to_vec(&next).map_err(error)?);
        let bytes = serde_json::to_vec(&Snapshot {
            state: next.clone(),
            checksum,
        })
        .map_err(error)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(DurableError::Capacity);
        }
        let result = (|| {
            self.check()?;
            self.inject("create")?;
            let mut file = new_private_file(&self.path.join(PENDING))?;
            self.inject("write")?;
            file.write_all(&bytes)?;
            self.inject("file-sync")?;
            file.sync_all()?;
            self.inject("rename")?;
            fs::rename(self.path.join(PENDING), self.path.join(SNAPSHOT))?;
            self.inject("directory-sync")?;
            self.directory.sync_all()?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.state = next;
                Ok(())
            }
            Err(e) => {
                self.poisoned = true;
                Err(e)
            }
        }
    }
    fn inject(&self, _phase: &str) -> Result<()> {
        #[cfg(test)]
        if self.fail_at == Some(_phase) {
            return Err(error("injected journal failure"));
        }
        Ok(())
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        if same_file(&self.directory, &self.path, true).is_ok()
            && same_file(&self.lock, &self.path.join(LOCK), false).is_ok()
        {
            let _ = fs::remove_file(self.path.join(LOCK));
            let _ = self.directory.sync_all();
        }
    }
}
