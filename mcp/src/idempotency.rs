//! Durable idempotency ledger for mutating and consuming tools (plan U4,
//! GHST-1155; ADR threat addendum + state inventory row "Idempotency records").
//!
//! Stateless transports retry: a client that never saw the response to a
//! `layr0_send` cannot know whether the relay accepted it. Without a ledger,
//! its only options are a blind resubmission (duplicate external effect) or
//! giving up (possible silent loss). This module gives every `tools/call`
//! carrying a client idempotency key **at-most-once server submission**
//! semantics: the first execution's logical outcome is recorded durably and
//! replayed to retries; an interrupted execution is reported as
//! outcome-unknown, never silently re-executed. This is at-most-once
//! *submission*, not exactly-once end-to-end delivery — the peer or relay may
//! still drop an accepted message downstream.
//!
//! The client key travels in `params._meta["io.layr0/idempotencyKey"]` and is
//! distinct from the JSON-RPC request `id` (which is a transport-level
//! correlation value a client may legally reuse across independent calls).
//! Each record is bound to the authenticated principal, the loaded agent DID,
//! the tool name, and a canonical digest of the arguments: the same key with
//! the same digest replays the stored logical outcome; the same key with a
//! different digest is a conflict; the same key from a different principal or
//! DID is simply a different record (so one principal can neither observe nor
//! collide with another's records). Server-issued record IDs are generated
//! from the OS CSPRNG (`getrandom`) so they are unguessable, and they are
//! never accepted from a client as an authorization token.
//!
//! # Durability and record format
//!
//! Ledger file: `<state_dir>/idempotency.jsonl`, one JSON object per line,
//! append-only between compactions. Every line carries `"v": 1`; a line with
//! any other version fails the load **closed** (the process refuses to start
//! rather than guess at future semantics). A truncated final line — the
//! signature of a crash mid-append — is dropped; a malformed line anywhere
//! else is corruption and also fails closed. On load the surviving lines are
//! replayed last-wins per record, any record still `pending` is converted to
//! `outcome-unknown` (the process died between submission and outcome), and
//! the file is compacted to one line per live record. A rollback binary that
//! understands `v:1` therefore sees pending work as unknown and must never
//! re-execute it; a rollback binary that does not understand the format
//! refuses to load it (see `mcp/docs/operator-guide.md`).
//!
//! # Bounded retention
//!
//! Terminal records (succeeded / failed / outcome-unknown) are pruned after
//! `LAYR0_IDEMPOTENCY_TTL_SECS` (default 86400); at the capacity cap
//! `LAYR0_IDEMPOTENCY_CAP` (default 4096), the oldest succeeded/failed
//! records are evicted first. `pending` (live in-flight) and
//! `outcome-unknown` records are **never** cap-evicted — evicting either
//! would let a retry blindly re-execute — so when the cap is reached and
//! nothing evictable remains, new keyed operations fail closed with a
//! capacity error instead.
//!
//! # Concurrency walk (Sharp Directive)
//!
//! - **Cross-process:** exactly one `layr0-mcp` process per state directory,
//!   enforced fail-closed by the U9 owner lock (`ownership::acquire`, an
//!   exclusive `flock` on `<state_dir>/owner.lock` taken before any dispatch).
//!   The ledger file therefore has a single writing process by construction.
//! - **In-process writers:** concurrent tool dispatch tasks (HTTP requests;
//!   stdio is line-sequential) calling [`Ledger::begin`] / completion via
//!   [`ExecuteGuard`]. All map mutation and every file append happen inside
//!   `self.inner: std::sync::Mutex<Inner>` — a std (not async) mutex, never
//!   held across an `.await`, so it cannot deadlock the runtime.
//! - **In-process readers:** waiter tasks parked on a record's
//!   `tokio::sync::watch` channel; they re-lookup under the same mutex after
//!   being notified.
//! - **Exact pathname:** `<state_dir>/idempotency.jsonl`; compaction writes
//!   a CSPRNG-named same-directory file, exclusively created owner-only,
//!   syncs it, renames it over the ledger, then syncs the parent directory.
//!   The inode is established durably at open before any append. The supported
//!   persistence contract is Unix local filesystems honoring these syncs;
//!   non-Unix durable opens fail closed. No network-filesystem or hardware
//!   power-loss guarantee is implied. An uncertain commit blocks new keyed
//!   submissions until reopen; stored outcomes remain replayable.
//! - **Falsifying interleaving blocked:** two tasks `begin` the same
//!   (principal, DID, tool, key) concurrently. Both must serialize on
//!   `inner`; the first inserts `pending` and appends the line, the second
//!   observes that entry under the same lock and gets `Begin::Wait`, so a
//!   double `Execute` for one key is impossible. Executor death between
//!   `begin` and completion is covered by [`ExecuteGuard`]'s `Drop`, which
//!   records outcome-unknown and wakes waiters.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::watch;

/// `params._meta` field carrying the client-supplied idempotency key.
pub const META_IDEMPOTENCY_KEY: &str = "io.layr0/idempotencyKey";

const MAX_KEY_LEN: usize = 128;
const RECORD_VERSION: u64 = 1;
const DEFAULT_CAP: usize = 4096;
const DEFAULT_TTL_SECS: u64 = 86_400;

/// How long a duplicate caller waits for the executing caller's outcome
/// before answering outcome-unknown (the record stays pending; a later retry
/// can still pick up the eventual stored outcome).
pub const DUPLICATE_WAIT: Duration = Duration::from_secs(30);

/// The stored logical outcome of a completed keyed operation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StoredOutcome {
    pub ok: bool,
    pub value: Value,
}

impl StoredOutcome {
    pub fn from_result(result: &Result<Value, String>) -> Self {
        match result {
            Ok(v) => Self {
                ok: true,
                value: v.clone(),
            },
            Err(e) => Self {
                ok: false,
                value: Value::String(e.clone()),
            },
        }
    }

    pub fn into_result(self) -> Result<Value, String> {
        if self.ok {
            Ok(self.value)
        } else {
            Err(match self.value {
                Value::String(s) => s,
                other => other.to_string(),
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RecState {
    Pending,
    Succeeded,
    Failed,
    OutcomeUnknown,
}

impl RecState {
    fn is_terminal(self) -> bool {
        self != RecState::Pending
    }

    /// Only records with a stored replayable outcome may be evicted to make
    /// room at the capacity cap. Evicting an outcome-unknown record would let
    /// a later retry blindly re-execute the interrupted operation; unknown
    /// records leave only via TTL expiry, like all terminal records.
    fn is_cap_evictable(self) -> bool {
        matches!(self, RecState::Succeeded | RecState::Failed)
    }
}

/// One durable ledger line. `record_id` is server-issued (OS CSPRNG) and
/// diagnostic/audit-only — it is never accepted back from a client.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecordLine {
    v: u64,
    record_id: String,
    principal: String,
    did: String,
    tool: String,
    key: String,
    digest: String,
    state: RecState,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<StoredOutcome>,
    updated_at_ms: u64,
}

struct Record {
    line: RecordLine,
    /// Present while pending: completion flips it to wake duplicate waiters.
    done_tx: Option<watch::Sender<bool>>,
    done_rx: watch::Receiver<bool>,
}

struct Inner {
    records: HashMap<String, Record>,
    // A failed write/namespace commit may leave durability uncertain. Existing
    // outcomes remain replayable, but no new operation may execute until reopen.
    persistence_error: Option<String>,
}

/// Durable at-most-once ledger. See module docs for the full contract.
pub struct Ledger {
    inner: std::sync::Mutex<Inner>,
    path: Option<PathBuf>,
    cap: usize,
    ttl: Duration,
    #[cfg(all(test, unix))]
    compaction_fault: std::sync::Mutex<Option<CommitStage>>,
}

/// Outcome of [`Ledger::begin`].
pub enum Begin {
    /// No live record: the caller must execute and then complete the guard.
    Execute(ExecuteGuard),
    /// A terminal record exists for this key+digest: replay it, do not execute.
    Replay(StoredOutcome),
    /// Same key, different canonical arguments.
    Conflict,
    /// The recorded operation was interrupted; its effect on the outside
    /// world is unknown and it must not be blindly re-executed.
    OutcomeUnknown,
    /// Retention cap reached with only live (pending) records: fail closed.
    CapacityExhausted,
    /// Another in-process caller is executing this key right now; wait on the
    /// channel then re-`lookup`.
    Wait(watch::Receiver<bool>),
}

/// Held by the executing caller between `begin` and completion. Dropping it
/// without completing records outcome-unknown (executor panicked or was
/// cancelled after possibly submitting), so waiters and later retries can
/// never trigger a blind re-execution.
pub struct ExecuteGuard {
    ledger_key: String,
    completed: bool,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn new_record_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("OS CSPRNG unavailable for idempotency record id");
    hex::encode(bytes)
}

fn persistence_failure(error: &str) -> Begin {
    Begin::Replay(StoredOutcome {
        ok: false,
        value: Value::String(format!(
            "idempotency ledger write failed; reopen required: {error}"
        )),
    })
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommitStage {
    Created,
    Written,
    FileSynced,
    Renamed,
    DirectorySynced,
}

#[cfg(unix)]
fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    // create_new is atomic and refuses both existing files and symlinks.
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(unix)]
fn durable_replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    durable_replace_with(path, bytes, |_, _| Ok(()))
}

#[cfg(not(unix))]
fn durable_replace(_path: &Path, _bytes: &[u8]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "durable idempotency ledger requires Unix file and parent-directory sync support",
    ))
}

// The per-call boundary observer allows real-filesystem failure tests without
// global environment/fault state. Production uses the no-op observer above.
#[cfg(unix)]
fn durable_replace_with(
    path: &Path,
    bytes: &[u8],
    mut boundary: impl FnMut(CommitStage, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| std::io::Error::other("ledger has no parent directory"))?;
    // Open before changing the namespace; a missing/unreadable parent fails
    // without touching the old ledger.
    let directory = std::fs::File::open(parent)?;
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|e| std::io::Error::other(e.to_string()))?;
    let temporary = path.with_extension(format!("jsonl.tmp.{}", hex::encode(random)));
    let mut file = create_private_file(&temporary)?;
    let result = (|| {
        boundary(CommitStage::Created, &temporary)?;
        file.write_all(bytes)?;
        boundary(CommitStage::Written, &temporary)?;
        file.sync_all()?;
        boundary(CommitStage::FileSynced, &temporary)?;
        fs::rename(&temporary, path)?;
        boundary(CommitStage::Renamed, &temporary)?;
        directory.sync_all()?;
        boundary(CommitStage::DirectorySynced, &temporary)?;
        Ok(())
    })();
    if result.is_err() {
        // Before rename this removes only our exclusively created temporary;
        // after rename it is absent. Never roll back an uncertain publication.
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Dedup scope: principal, DID, tool, and client key. `\x1f` cannot appear in
/// hex digests or validated keys, so scopes cannot collide by concatenation.
fn scope_key(principal: &str, did: &str, tool: &str, key: &str) -> String {
    format!("{principal}\x1f{did}\x1f{tool}\x1f{key}")
}

/// Canonical argument digest. `serde_json` maps are BTreeMap-backed (the
/// `preserve_order` feature is off), so `to_string` is key-sorted and stable
/// for logically equal argument objects. The tool name is bound into the
/// digest as defense in depth on top of its presence in the scope key.
pub fn canonical_digest(tool: &str, args: &Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tool.as_bytes());
    hasher.update([0x1f]);
    hasher.update(args.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

/// Extract and validate the idempotency key from `params._meta`. Absent is
/// `Ok(None)`; present-but-invalid (non-string, empty, oversized, or
/// containing control characters) is an error, never silently ignored.
pub fn key_from_meta(params: &Value) -> Result<Option<String>, String> {
    let Some(raw) = params
        .get("_meta")
        .and_then(|m| m.get(META_IDEMPOTENCY_KEY))
    else {
        return Ok(None);
    };
    let Some(key) = raw.as_str() else {
        return Err(format!("{META_IDEMPOTENCY_KEY} must be a string"));
    };
    if key.is_empty() || key.len() > MAX_KEY_LEN || key.chars().any(|c| c.is_control()) {
        return Err(format!(
            "{META_IDEMPOTENCY_KEY} must be 1..={MAX_KEY_LEN} non-control characters"
        ));
    }
    Ok(Some(key.to_string()))
}

impl Ledger {
    /// Open (or create) the durable ledger under `state_dir`. Fails closed on
    /// an unreadable file, a record version this binary does not understand,
    /// or non-trailing corruption.
    pub fn open(state_dir: &std::path::Path) -> Result<Self, String> {
        let path = state_dir.join("idempotency.jsonl");
        let ledger = Self {
            inner: std::sync::Mutex::new(Inner {
                records: HashMap::new(),
                persistence_error: None,
            }),
            #[cfg(all(test, unix))]
            compaction_fault: std::sync::Mutex::new(None),
            path: Some(path.clone()),
            cap: env_usize("LAYR0_IDEMPOTENCY_CAP", DEFAULT_CAP),
            ttl: Duration::from_secs(env_u64("LAYR0_IDEMPOTENCY_TTL_SECS", DEFAULT_TTL_SECS)),
        };
        if path.exists() {
            let data = fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            let lines: Vec<&str> = data.lines().collect();
            let mut inner = ledger.inner.lock().expect("ledger mutex poisoned");
            for (i, line) in lines.iter().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let parsed: Result<RecordLine, _> = serde_json::from_str(line);
                let mut rec_line = match parsed {
                    Ok(l) => l,
                    // A malformed FINAL line is the crash-mid-append case and
                    // is dropped; anywhere else it is corruption: fail closed.
                    Err(e) if i == lines.len() - 1 => {
                        tracing::warn!(
                            "dropping truncated final idempotency line ({} bytes): {e}",
                            line.len()
                        );
                        continue;
                    }
                    Err(e) => {
                        return Err(format!(
                            "corrupt idempotency ledger {} line {}: {e}",
                            path.display(),
                            i + 1
                        ));
                    }
                };
                if rec_line.v != RECORD_VERSION {
                    return Err(format!(
                        "idempotency ledger {} record version {} is not understood by this \
                         binary (supports {RECORD_VERSION}); refusing to guess at its semantics",
                        path.display(),
                        rec_line.v
                    ));
                }
                // A record still pending at load was interrupted by process
                // death: its external effect is unknown. It must never be
                // re-executed, so it becomes outcome-unknown, durably.
                if rec_line.state == RecState::Pending {
                    rec_line.state = RecState::OutcomeUnknown;
                    rec_line.updated_at_ms = now_ms();
                }
                let (tx, rx) = watch::channel(true);
                drop(tx);
                let scope = scope_key(
                    &rec_line.principal,
                    &rec_line.did,
                    &rec_line.tool,
                    &rec_line.key,
                );
                inner.records.insert(
                    scope,
                    Record {
                        line: rec_line,
                        done_tx: None,
                        done_rx: rx,
                    },
                );
            }
        }
        {
            let mut inner = ledger.inner.lock().expect("ledger mutex poisoned");
            ledger.prune_locked(&mut inner)?;
            // Also durably create an empty ledger before any first append.
            ledger.compact_locked(&inner)?;
        }
        Ok(ledger)
    }

    /// Force a compaction rewrite (tests only — exercises the tmp+rename path).
    #[cfg(all(test, unix))]
    pub fn force_compact_for_tests(&self) {
        let inner = self.inner.lock().unwrap();
        self.compact_locked(&inner).expect("compact");
    }

    /// A memory-only ledger for unit tests: identical semantics, no file.
    #[cfg(test)]
    pub fn in_memory() -> Self {
        Self {
            inner: std::sync::Mutex::new(Inner {
                records: HashMap::new(),
                persistence_error: None,
            }),
            #[cfg(all(test, unix))]
            compaction_fault: std::sync::Mutex::new(None),
            path: None,
            cap: env_usize("LAYR0_IDEMPOTENCY_CAP", DEFAULT_CAP),
            ttl: Duration::from_secs(env_u64("LAYR0_IDEMPOTENCY_TTL_SECS", DEFAULT_TTL_SECS)),
        }
    }

    /// Begin a keyed operation. See [`Begin`] for the caller contract.
    pub fn begin(&self, principal: &str, did: &str, tool: &str, key: &str, digest: &str) -> Begin {
        let scope = scope_key(principal, did, tool, key);
        let mut inner = self.inner.lock().expect("ledger mutex poisoned");

        if let Some(existing) = inner.records.get(&scope) {
            if existing.line.digest != digest {
                return Begin::Conflict;
            }
            return match existing.line.state {
                RecState::Pending => Begin::Wait(existing.done_rx.clone()),
                RecState::OutcomeUnknown => Begin::OutcomeUnknown,
                RecState::Succeeded | RecState::Failed => {
                    Begin::Replay(existing.line.outcome.clone().unwrap_or(StoredOutcome {
                        ok: false,
                        value: Value::String(
                            "idempotency record has no stored outcome".to_string(),
                        ),
                    }))
                }
            };
        }

        if let Some(error) = &inner.persistence_error {
            return persistence_failure(error);
        }
        if let Err(error) = self.prune_locked(&mut inner) {
            inner.persistence_error = Some(error.clone());
            return persistence_failure(&error);
        }
        if inner.records.len() >= self.cap {
            // Only live pending (or not-yet-expired terminal) records remain:
            // fail closed rather than evict a live operation.
            return Begin::CapacityExhausted;
        }

        let line = RecordLine {
            v: RECORD_VERSION,
            record_id: new_record_id(),
            principal: principal.to_string(),
            did: did.to_string(),
            tool: tool.to_string(),
            key: key.to_string(),
            digest: digest.to_string(),
            state: RecState::Pending,
            outcome: None,
            updated_at_ms: now_ms(),
        };
        if let Err(e) = self.append_locked(&line) {
            // Durability failed: refusing the keyed operation is the safe
            // side — the client can retry; nothing has executed.
            let error = e.to_string();
            inner.persistence_error = Some(error.clone());
            return persistence_failure(&error);
        }
        let (tx, rx) = watch::channel(false);
        inner.records.insert(
            scope.clone(),
            Record {
                line,
                done_tx: Some(tx),
                done_rx: rx,
            },
        );
        Begin::Execute(ExecuteGuard {
            ledger_key: scope,
            completed: false,
        })
    }

    /// Record the executed operation's logical outcome and wake waiters.
    pub fn complete(&self, mut guard: ExecuteGuard, result: &Result<Value, String>) {
        guard.completed = true;
        let state = if result.is_ok() {
            RecState::Succeeded
        } else {
            RecState::Failed
        };
        self.finish(
            &guard.ledger_key,
            state,
            Some(StoredOutcome::from_result(result)),
        );
    }

    /// Re-read a record's terminal outcome after a [`Begin::Wait`] wake-up.
    pub fn lookup(
        &self,
        principal: &str,
        did: &str,
        tool: &str,
        key: &str,
        digest: &str,
    ) -> Option<Begin> {
        let scope = scope_key(principal, did, tool, key);
        let inner = self.inner.lock().expect("ledger mutex poisoned");
        let existing = inner.records.get(&scope)?;
        if existing.line.digest != digest {
            return Some(Begin::Conflict);
        }
        match existing.line.state {
            RecState::Pending => None,
            RecState::OutcomeUnknown => Some(Begin::OutcomeUnknown),
            RecState::Succeeded | RecState::Failed => {
                existing.line.outcome.clone().map(Begin::Replay)
            }
        }
    }

    fn finish(&self, ledger_key: &str, state: RecState, outcome: Option<StoredOutcome>) {
        let mut inner = self.inner.lock().expect("ledger mutex poisoned");
        let Some(record) = inner.records.get_mut(ledger_key) else {
            return;
        };
        record.line.state = state;
        record.line.outcome = outcome;
        record.line.updated_at_ms = now_ms();
        let line = record.line.clone();
        if let Some(tx) = record.done_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(error) = &inner.persistence_error {
            tracing::error!("idempotency ledger remains unavailable until reopen: {error}");
            return;
        }
        if let Err(e) = self.append_locked(&line) {
            inner.persistence_error = Some(e.to_string());
            tracing::error!(
                "failed to persist idempotency completion (retries in this process still \
                 replay from memory; a restart will report outcome-unknown): {e}"
            );
        }
    }

    /// Append one line and flush it to the OS before the caller proceeds, so
    /// the record survives process death (response-loss safety). Callers hold
    /// `inner`, which serializes all appends (single process per U9).
    fn append_locked(&self, line: &RecordLine) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let serialized = serde_json::to_string(line).map_err(std::io::Error::other)?;
        let mut opts = OpenOptions::new();
        // open() durably establishes this inode; never silently recreate a
        // disappeared ledger and lose its replay history.
        opts.append(true);
        // Stored outcomes carry full tool results (including decrypted message
        // content for keyed receive/invoke) — owner-only, like the identity
        // key and api-token files (repo 0600 convention).
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(path)?;
        writeln!(file, "{serialized}")?;
        file.sync_data()
    }

    /// Evict expired terminal records; then, if over cap, evict the oldest
    /// terminal records. Pending records are never evicted.
    fn prune_locked(&self, inner: &mut Inner) -> Result<(), String> {
        let now = now_ms();
        let ttl_ms = self.ttl.as_millis() as u64;
        let before = inner.records.len();
        inner.records.retain(|_, r| {
            !(r.line.state.is_terminal() && now.saturating_sub(r.line.updated_at_ms) > ttl_ms)
        });
        if inner.records.len() >= self.cap {
            let mut terminal: Vec<(String, u64)> = inner
                .records
                .iter()
                .filter(|(_, r)| r.line.state.is_cap_evictable())
                .map(|(k, r)| (k.clone(), r.line.updated_at_ms))
                .collect();
            terminal.sort_by_key(|(_, ts)| *ts);
            for (key, _) in terminal {
                if inner.records.len() < self.cap {
                    break;
                }
                inner.records.remove(&key);
            }
        }
        if inner.records.len() != before {
            self.compact_locked(inner)?;
        }
        Ok(())
    }

    /// Rewrite the file to one line per live record (temp + atomic rename).
    fn compact_locked(&self, inner: &Inner) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let mut buf = String::new();
        for record in inner.records.values() {
            buf.push_str(
                &serde_json::to_string(&record.line)
                    .map_err(|e| format!("serialize idempotency record: {e}"))?,
            );
            buf.push('\n');
        }
        #[cfg(all(test, unix))]
        if let Some(fault) = self.compaction_fault.lock().unwrap().take() {
            return durable_replace_with(path, buf.as_bytes(), |stage, _| {
                if stage == fault {
                    Err(std::io::Error::other("injected compaction failure"))
                } else {
                    Ok(())
                }
            })
            .map_err(|e| format!("commit idempotency ledger {}: {e}", path.display()));
        }
        durable_replace(path, buf.as_bytes())
            .map_err(|e| format!("commit idempotency ledger {}: {e}", path.display()))
    }
}

impl Drop for ExecuteGuard {
    fn drop(&mut self) {
        // Completed guards were recorded by `complete`/`abandon`. Otherwise
        // the executor was dropped between begin and complete (panic unwind
        // or task cancellation): whether the external submission happened is
        // unknowable. The guard holds no ledger reference, so the record
        // stays pending in this process — same-process retries wait and then
        // report outcome-unknown after `DUPLICATE_WAIT`, and a restart
        // durably converts it to outcome-unknown at load. In no path is the
        // operation blindly re-executed. Dispatchers that can catch the
        // failure explicitly should call [`Ledger::abandon`] instead.
        let _ = self.completed;
    }
}

impl Ledger {
    /// Mark an operation whose executor did not complete as outcome-unknown.
    /// For dispatchers that catch executor failure explicitly; the current
    /// dispatcher always reaches `complete`, so this is exercised by tests.
    #[allow(dead_code)]
    pub fn abandon(&self, guard: ExecuteGuard) {
        let mut guard = guard;
        guard.completed = true;
        self.finish(&guard.ledger_key, RecState::OutcomeUnknown, None);
    }
}

#[cfg(all(test, unix))]
mod durability_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "layr0-idem-{tag}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn ok_result(v: &str) -> Result<Value, String> {
        Ok(json!({ "value": v }))
    }

    #[cfg(not(unix))]
    #[test]
    fn unsupported_platform_refuses_durable_open() {
        let dir = temp_dir("unsupported");
        let error = Ledger::open(&dir)
            .err()
            .expect("unsupported persistence must fail closed");
        assert!(error.contains("requires Unix"));
        assert!(!dir.join("idempotency.jsonl").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn same_key_same_digest_replays_stored_outcome() {
        let ledger = Ledger::in_memory();
        let digest = canonical_digest("layr0_send", &json!({"m": 1}));
        let Begin::Execute(guard) = ledger.begin("p", "d", "layr0_send", "k1", &digest) else {
            panic!("first begin must execute");
        };
        ledger.complete(guard, &ok_result("sent"));
        match ledger.begin("p", "d", "layr0_send", "k1", &digest) {
            Begin::Replay(outcome) => assert_eq!(outcome.into_result(), ok_result("sent")),
            _ => panic!("retry must replay"),
        }
    }

    #[test]
    fn same_key_different_digest_conflicts() {
        let ledger = Ledger::in_memory();
        let d1 = canonical_digest("layr0_send", &json!({"m": 1}));
        let d2 = canonical_digest("layr0_send", &json!({"m": 2}));
        let Begin::Execute(guard) = ledger.begin("p", "d", "layr0_send", "k1", &d1) else {
            panic!("first begin must execute");
        };
        ledger.complete(guard, &ok_result("sent"));
        assert!(matches!(
            ledger.begin("p", "d", "layr0_send", "k1", &d2),
            Begin::Conflict
        ));
    }

    #[test]
    fn scope_binds_principal_did_and_tool() {
        let ledger = Ledger::in_memory();
        let digest = canonical_digest("layr0_send", &json!({}));
        let Begin::Execute(guard) = ledger.begin("p1", "d1", "layr0_send", "k", &digest) else {
            panic!("first begin must execute");
        };
        ledger.complete(guard, &ok_result("a"));
        // Another principal, DID, or tool with the same key is a fresh record,
        // not a replay and not a conflict — no cross-principal observability.
        for (p, d, t) in [
            ("p2", "d1", "layr0_send"),
            ("p1", "d2", "layr0_send"),
            ("p1", "d1", "layr0_publish"),
        ] {
            let digest = canonical_digest(t, &json!({}));
            assert!(
                matches!(ledger.begin(p, d, t, "k", &digest), Begin::Execute(_)),
                "scope ({p},{d},{t}) must be independent"
            );
        }
    }

    #[tokio::test]
    async fn concurrent_same_key_second_caller_waits_and_replays() {
        let ledger = std::sync::Arc::new(Ledger::in_memory());
        let digest = canonical_digest("layr0_send", &json!({"m": 1}));
        let Begin::Execute(guard) = ledger.begin("p", "d", "layr0_send", "k", &digest) else {
            panic!("first begin must execute");
        };
        let Begin::Wait(mut rx) = ledger.begin("p", "d", "layr0_send", "k", &digest) else {
            panic!("second begin must wait");
        };
        let waiter = {
            let ledger = ledger.clone();
            let digest = digest.clone();
            tokio::spawn(async move {
                rx.changed().await.unwrap();
                ledger.lookup("p", "d", "layr0_send", "k", &digest)
            })
        };
        ledger.complete(guard, &ok_result("sent"));
        match waiter.await.unwrap() {
            Some(Begin::Replay(outcome)) => {
                assert_eq!(outcome.into_result(), ok_result("sent"));
            }
            _ => panic!("waiter must observe the stored outcome"),
        }
    }

    #[test]
    fn failed_outcomes_replay_the_stored_failure() {
        let ledger = Ledger::in_memory();
        let digest = canonical_digest("layr0_send", &json!({}));
        let Begin::Execute(guard) = ledger.begin("p", "d", "layr0_send", "k", &digest) else {
            panic!("first begin must execute");
        };
        ledger.complete(guard, &Err("relay send failed: down".to_string()));
        match ledger.begin("p", "d", "layr0_send", "k", &digest) {
            Begin::Replay(outcome) => {
                assert_eq!(
                    outcome.into_result(),
                    Err("relay send failed: down".to_string())
                );
            }
            _ => panic!("failed outcome must replay, not re-execute"),
        }
    }

    #[test]
    fn abandoned_execution_becomes_outcome_unknown() {
        let ledger = Ledger::in_memory();
        let digest = canonical_digest("layr0_send", &json!({}));
        let Begin::Execute(guard) = ledger.begin("p", "d", "layr0_send", "k", &digest) else {
            panic!("first begin must execute");
        };
        ledger.abandon(guard);
        assert!(matches!(
            ledger.begin("p", "d", "layr0_send", "k", &digest),
            Begin::OutcomeUnknown
        ));
    }

    #[cfg(unix)]
    #[test]
    fn ledger_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("perms");
        let digest = canonical_digest("layr0_send", &json!({"m": 1}));
        let ledger = Ledger::open(&dir).unwrap();
        let Begin::Execute(guard) = ledger.begin("p", "d", "layr0_send", "k", &digest) else {
            panic!("begin");
        };
        ledger.complete(guard, &ok_result("sent"));
        let path = dir.join("idempotency.jsonl");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "ledger stores full tool outcomes — must be owner-only like the identity key"
        );
        // Compaction must preserve owner-only perms via the tmp file.
        ledger.force_compact_for_tests();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "compaction must not widen ledger perms");
    }

    #[cfg(unix)]
    #[test]
    fn restart_replays_terminal_and_converts_pending_to_unknown() {
        let dir = temp_dir("restart");
        let done_digest = canonical_digest("layr0_send", &json!({"m": 1}));
        let pend_digest = canonical_digest("layr0_send", &json!({"m": 2}));
        {
            let ledger = Ledger::open(&dir).unwrap();
            let Begin::Execute(guard) = ledger.begin("p", "d", "layr0_send", "done", &done_digest)
            else {
                panic!("begin done");
            };
            ledger.complete(guard, &ok_result("sent"));
            let Begin::Execute(guard) = ledger.begin("p", "d", "layr0_send", "pend", &pend_digest)
            else {
                panic!("begin pend");
            };
            // Simulate process death mid-operation: the pending line is on
            // disk, no completion follows.
            std::mem::forget(guard);
        }
        let ledger = Ledger::open(&dir).unwrap();
        match ledger.begin("p", "d", "layr0_send", "done", &done_digest) {
            Begin::Replay(outcome) => assert_eq!(outcome.into_result(), ok_result("sent")),
            _ => panic!("terminal record must survive restart"),
        }
        assert!(
            matches!(
                ledger.begin("p", "d", "layr0_send", "pend", &pend_digest),
                Begin::OutcomeUnknown
            ),
            "pending-at-load must become outcome-unknown, never re-execute"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unknown_record_version_fails_load_closed() {
        let dir = temp_dir("version");
        fs::write(
            dir.join("idempotency.jsonl"),
            "{\"v\":2,\"record_id\":\"x\",\"principal\":\"p\",\"did\":\"d\",\"tool\":\"t\",\
             \"key\":\"k\",\"digest\":\"g\",\"state\":\"pending\",\"updated_at_ms\":0}\n\
             {\"v\":1,\"record_id\":\"y\",\"principal\":\"p\",\"did\":\"d\",\"tool\":\"t\",\
             \"key\":\"k2\",\"digest\":\"g\",\"state\":\"succeeded\",\
             \"outcome\":{\"ok\":true,\"value\":1},\"updated_at_ms\":0}\n",
        )
        .unwrap();
        let err = match Ledger::open(&dir) {
            Ok(_) => panic!("v2 record must fail load"),
            Err(e) => e,
        };
        assert!(err.contains("version 2"), "unexpected error: {err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn truncated_final_line_is_dropped_not_fatal() {
        let dir = temp_dir("truncated");
        {
            let ledger = Ledger::open(&dir).unwrap();
            let digest = canonical_digest("layr0_send", &json!({}));
            let Begin::Execute(guard) = ledger.begin("p", "d", "layr0_send", "k", &digest) else {
                panic!("begin");
            };
            ledger.complete(guard, &ok_result("sent"));
        }
        let path = dir.join("idempotency.jsonl");
        let mut data = fs::read_to_string(&path).unwrap();
        data.push_str("{\"v\":1,\"record_id\":\"trunc"); // crash mid-append
        fs::write(&path, data).unwrap();
        let ledger = Ledger::open(&dir).expect("truncated final line must not be fatal");
        let digest = canonical_digest("layr0_send", &json!({}));
        assert!(matches!(
            ledger.begin("p", "d", "layr0_send", "k", &digest),
            Begin::Replay(_)
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn capacity_exhaustion_fails_closed_without_evicting_pending() {
        let ledger = Ledger {
            inner: std::sync::Mutex::new(Inner {
                records: HashMap::new(),
                persistence_error: None,
            }),
            #[cfg(all(test, unix))]
            compaction_fault: std::sync::Mutex::new(None),
            path: None,
            cap: 1,
            ttl: Duration::from_secs(3600),
        };
        let digest = canonical_digest("layr0_send", &json!({}));
        let Begin::Execute(_guard) = ledger.begin("p", "d", "layr0_send", "live", &digest) else {
            panic!("first begin must execute");
        };
        // Cap reached and the only record is a live pending operation: the
        // new key fails closed, and the pending record is still there.
        assert!(matches!(
            ledger.begin("p", "d", "layr0_send", "new", &digest),
            Begin::CapacityExhausted
        ));
        assert!(matches!(
            ledger.begin("p", "d", "layr0_send", "live", &digest),
            Begin::Wait(_)
        ));
    }

    #[test]
    fn key_from_meta_validates_shape() {
        assert_eq!(key_from_meta(&json!({})), Ok(None));
        assert_eq!(
            key_from_meta(&json!({"_meta": {META_IDEMPOTENCY_KEY: "k-1"}})),
            Ok(Some("k-1".to_string()))
        );
        assert!(key_from_meta(&json!({"_meta": {META_IDEMPOTENCY_KEY: 7}})).is_err());
        assert!(key_from_meta(&json!({"_meta": {META_IDEMPOTENCY_KEY: ""}})).is_err());
        assert!(key_from_meta(&json!({"_meta": {META_IDEMPOTENCY_KEY: "a\u{1f}b"}})).is_err());
        assert!(key_from_meta(&json!({"_meta": {META_IDEMPOTENCY_KEY: "x".repeat(129)}})).is_err());
    }
}
