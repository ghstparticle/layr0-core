//! Exclusive per-state-directory owner lock (plan U9, ADR DEC-5).
//!
//! One DID = one owner process. The DID state directory (identity key, peer
//! list, allowlist/blocklist, idempotency ledger) must never be driven by two
//! relay-active processes at once: both would log in to the relay as the same
//! DID, split the replay windows and crypto sessions, and race the durable
//! files. This module makes the second process fail closed at startup, before
//! identity load, relay login, or any tool dispatch.
//!
//! # Concurrency walk (Sharp Directive)
//!
//! - **Writers:** every `layr0-mcp` server process (HTTP or stdio mode), once,
//!   at startup, via [`acquire`].
//! - **Readers:** the same processes — a losing acquirer reads the file body
//!   only to report who holds it.
//! - **Exact pathname:** `<state_dir>/owner.lock`, where `state_dir` is the
//!   resolved layr0 state/config directory (`$LAYR0_STATE_DIR`,
//!   `$LAYR0_CONFIG_DIR`, or `$HOME/.config/layr0/`).
//! - **Primitive:** an exclusive advisory `flock(LOCK_EX | LOCK_NB)` on the
//!   open file descriptor, held for the whole process lifetime and released by
//!   the kernel when the descriptor closes (graceful shutdown after drain, or
//!   any process death, clean or not). The file is never unlinked, so all
//!   processes always lock the same inode.
//! - **Falsifying interleaving blocked:** A acquires; B opens the same path
//!   and its `LOCK_EX | LOCK_NB` fails; B exits non-zero before relay login or
//!   dispatch. If A dies uncleanly (SIGKILL, panic, OOM), the kernel releases
//!   the lock with A's fd, so a successor C acquires safely — "stale" is
//!   simply "file exists but unlocked". A *held* lock is never stolen: the
//!   pid/start-time written into the file is diagnostic text for the operator,
//!   not authorization — authorization is the flock itself, and the file
//!   content may be stale.
//!
//! # Scope
//!
//! This is a **local / shared-filesystem guard, not distributed fencing**.
//! `flock` semantics are only reliable on a local filesystem (NFS and friends
//! vary). Production deployment stays one replica per DID; scaling means
//! distinct DIDs in distinct state directories, never a load balancer in
//! front of two owners of one DID. See `mcp/docs/operator-guide.md`.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::Path;

/// Exclusive ownership of one DID state directory. Hold it for the process
/// lifetime; dropping it (or process exit of any kind) releases the flock.
/// The lock file itself is deliberately left in place — unlinking it would
/// let a later opener lock a fresh inode while an older holder still locks
/// the removed one.
#[derive(Debug)]
pub struct OwnerLock {
    /// Keeps the locked descriptor open; the kernel releases the advisory
    /// lock when this closes.
    _file: File,
}

/// Acquire exclusive ownership of `state_dir` or fail with an operator-facing
/// message naming the (advisory) holder. Must be called before identity load,
/// relay login, or tool dispatch.
pub fn acquire(state_dir: &Path) -> Result<OwnerLock, String> {
    fs::create_dir_all(state_dir)
        .map_err(|e| format!("cannot create state directory {}: {e}", state_dir.display()))?;
    let path = state_dir.join("owner.lock");
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let mut holder = String::new();
            let _ = file.read_to_string(&mut holder);
            let holder = holder.trim();
            let holder = if holder.is_empty() {
                "unknown".to_string()
            } else {
                holder.to_string()
            };
            return Err(format!(
                "state directory {} is already owned by another layr0-mcp process \
                 (holder, advisory: {holder}). One DID = one owner: stop the other \
                 process, or point this one at a distinct state directory via \
                 LAYR0_STATE_DIR (or LAYR0_CONFIG_DIR).",
                state_dir.display()
            ));
        }
    }
    #[cfg(not(unix))]
    tracing::warn!(
        "owner.lock exclusivity is not enforced on this platform (no flock); \
         do not run two layr0-mcp processes against {}",
        state_dir.display()
    );

    // Diagnostics only — the flock, not this content, is the authorization.
    // A reader must treat it as possibly stale (e.g. left by a SIGKILLed
    // previous owner whose lock the kernel already released).
    {
        use std::io::{Seek, SeekFrom, Write};
        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let _ = writeln!(
            file,
            "pid={} started={}",
            std::process::id(),
            chrono::Utc::now().to_rfc3339()
        );
        let _ = file.flush();
    }

    Ok(OwnerLock { _file: file })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "layr0-ownership-{tag}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn second_acquire_in_same_process_tree_fails_while_held() {
        let dir = temp_dir("held");
        let lock = acquire(&dir).expect("first acquire succeeds");
        // flock is per open file description: a second open+flock conflicts
        // even within one process, which models the second-process case.
        let err = acquire(&dir).expect_err("second acquire must fail while held");
        assert!(err.contains("already owned"), "unexpected error: {err}");
        assert!(
            err.contains(&format!("pid={}", std::process::id())),
            "error should name the advisory holder: {err}"
        );
        drop(lock);
        acquire(&dir).expect("acquire succeeds after release");
    }

    #[test]
    fn stale_unlocked_file_is_safe_to_acquire() {
        let dir = temp_dir("stale");
        // Simulate an unclean previous owner: file exists with old content,
        // but nobody holds the flock.
        fs::write(dir.join("owner.lock"), "pid=99999 started=1970-01-01").unwrap();
        acquire(&dir).expect("stale (unlocked) lock file must be acquirable");
    }
}
