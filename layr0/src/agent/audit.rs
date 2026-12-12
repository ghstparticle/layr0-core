//! Append-only JSONL audit log for `layr0 agent` (R17 / Concurrency Topology).
//!
//! Single writer (the daemon holding `<state_dir>/lock`). Every operation and
//! every rejected peer connection appends one `O_APPEND` JSONL line containing
//! `timestamp`, `pid`, `uid`, `op`, `decision`, and `detail` — never secrets.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// One immutable audit record written to `<state_dir>/audit.jsonl`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub timestamp: String,
    pub pid: i32,
    pub uid: u32,
    pub op: String,
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Append-only audit writer backed by `O_APPEND` writes to `<state_dir>/audit.jsonl`.
pub struct AuditLog {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl AuditLog {
    pub fn open(state_dir: &Path) -> std::io::Result<Self> {
        fs::create_dir_all(state_dir)?;
        let path = state_dir.join("audit.jsonl");
        // Ensure the file exists with mode 0600 on Unix.
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let _ = opts.open(&path)?;
        Ok(Self {
            path,
            write_lock: Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one JSONL record atomically using `O_APPEND`.
    pub fn record(
        &self,
        pid: i32,
        uid: u32,
        op: &str,
        decision: &str,
        detail: Option<&str>,
    ) -> std::io::Result<()> {
        let entry = AuditEntry {
            timestamp: Utc::now().to_rfc3339(),
            pid,
            uid,
            op: op.to_string(),
            decision: decision.to_string(),
            detail: detail.map(str::to_string),
        };
        let mut line = serde_json::to_string(&entry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        line.push('\n');

        let _guard = self.write_lock.lock();
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        Ok(())
    }

    /// Read all audit entries from `<state_dir>/audit.jsonl`.
    pub fn read_all(path: &Path) -> std::io::Result<Vec<AuditEntry>> {
        if !path.exists() {
            return Ok(Vec::new());
        }
        let contents = fs::read_to_string(path)?;
        let mut entries = Vec::new();
        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(trimmed)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            entries.push(entry);
        }
        Ok(entries)
    }
}
