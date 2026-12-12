//! Durable SQLite storage for opaque relay envelopes and RFC 9421 nonce replay protection.
//!
//! Uses SQLite WAL mode (bundled SQLite 3.54.1 via `sqlite`) and `BEGIN IMMEDIATE`
//! transactions with RAII rollback guards so:
//! - Nonce replay rejection re-checks current wall time inside the transaction, retains
//!   nonces for a 60s safety margin past `expires`, and rejects duplicates atomically.
//! - Recipient inbox depth, per-sender live byte quota (R2-P2-F), AND global message/row-byte
//!   caps (R2-P2-E counting all stored columns) are strictly atomic under concurrency.
//! - `GET /v2/messages` bounds returned pages by BOTH count AND response byte budget (R2-P1-B).
//! - Expired messages are purged deterministically and never returned.
//! - Cross-recipient ACKs cannot observe or delete another DID's messages.

use std::sync::Arc;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sqlite::{Connection, ConnectionThreadSafe, State};

use crate::config::Clock;
use crate::error::RelayError;

/// SQLite primary error code `SQLITE_CONSTRAINT` (19).
const SQLITE_CONSTRAINT: isize = 19;

/// Safety retention margin (seconds) after RFC 9421 `expires` before a nonce row may be purged.
pub const NONCE_RETENTION_MARGIN_SECS: u64 = 60;

/// Fixed per-row overhead bytes (id + timestamps + receiver_index) added to text columns
/// when accounting for stored row bytes (R2-P2-E).
const ROW_FIXED_OVERHEAD_BYTES: usize = 32;

/// SQL expression computing exact stored bytes for one row in `messages` (all columns).
const ROW_BYTES_SQL_EXPR: &str = "32 + OCTET_LENGTH(recipient_did) + OCTET_LENGTH(sender_did) \
     + OCTET_LENGTH(msg_type) + OCTET_LENGTH(payload) \
     + COALESCE(OCTET_LENGTH(setup_mac), 0)";

/// Storage quota limits enforced atomically on `enqueue_message`.
#[derive(Clone, Copy, Debug)]
pub struct StorageLimits {
    pub max_inbox_depth: usize,
    pub max_total_messages: usize,
    pub max_total_bytes: usize,
    pub max_sender_bytes: usize,
}

/// Opaque message envelope ready to be persisted in SQLite.
#[derive(Clone, Debug)]
pub struct NewMessage {
    pub recipient_did: String,
    pub sender_did: String,
    pub msg_type: String,
    pub payload: String,
    pub receiver_index: Option<u32>,
    pub setup_mac: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
}

impl NewMessage {
    /// Total stored row byte size across all columns (matching [`ROW_BYTES_SQL_EXPR`]).
    pub fn stored_row_bytes(&self) -> usize {
        ROW_FIXED_OVERHEAD_BYTES
            .saturating_add(self.recipient_did.len())
            .saturating_add(self.sender_did.len())
            .saturating_add(self.msg_type.len())
            .saturating_add(self.payload.len())
            .saturating_add(self.setup_mac.as_deref().map_or(0, str::len))
    }
}

/// Receipt returned after atomically persisting a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredReceipt {
    pub id: i64,
    pub created_at: u64,
    pub expires_at: u64,
}

/// Stored opaque message returned by `GET /v2/messages`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessage {
    pub id: i64,
    pub from: String,
    pub to: String,
    pub payload: String,
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiver_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_mac: Option<String>,
    /// Creation timestamp in Unix milliseconds (compatible with SDK `RelayMessage::ts`).
    pub ts: u64,
    pub created_at: u64,
    pub expires_at: u64,
}

/// RAII `BEGIN IMMEDIATE` transaction guard that rolls back automatically on drop
/// unless [`ImmediateTx::commit`] succeeds.
struct ImmediateTx<'a> {
    conn: &'a Connection,
    committed: bool,
}

impl<'a> ImmediateTx<'a> {
    fn begin(conn: &'a Connection) -> Result<Self, RelayError> {
        conn.execute("BEGIN IMMEDIATE;")
            .map_err(|e| RelayError::Internal(format!("begin immediate tx: {e}")))?;
        Ok(Self {
            conn,
            committed: false,
        })
    }

    fn commit(mut self) -> Result<(), RelayError> {
        self.conn
            .execute("COMMIT;")
            .map_err(|e| RelayError::Internal(format!("commit tx: {e}")))?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for ImmediateTx<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute("ROLLBACK;");
        }
    }
}

fn is_constraint_violation(err: &sqlite::Error) -> bool {
    err.code
        .is_some_and(|code| (code & 0xff) == SQLITE_CONSTRAINT)
}

/// Thread-safe handle to the SQLite relay store.
#[derive(Clone)]
pub struct RelayStore {
    conn: Arc<Mutex<ConnectionThreadSafe>>,
}

impl std::fmt::Debug for RelayStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayStore").finish_non_exhaustive()
    }
}

impl RelayStore {
    /// Open (or create) the SQLite database at `db_path` (supports `":memory:"`),
    /// configure WAL mode and durability pragmas, and run schema migrations.
    pub fn open(db_path: &str) -> Result<Self, RelayError> {
        if db_path != ":memory:" {
            if let Some(parent) = std::path::Path::new(db_path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        RelayError::Internal(format!(
                            "create db parent directory '{}': {e}",
                            parent.display()
                        ))
                    })?;
                }
            }
        }

        let conn = Connection::open_thread_safe(db_path)
            .map_err(|e| RelayError::Internal(format!("open sqlite db '{db_path}': {e}")))?;

        // Configure pragmas for durability and concurrent safety.
        conn.execute(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|e| RelayError::Internal(format!("configure sqlite pragmas: {e}")))?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS messages (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 recipient_did TEXT NOT NULL,
                 sender_did TEXT NOT NULL,
                 msg_type TEXT NOT NULL,
                 payload TEXT NOT NULL,
                 receiver_index INTEGER,
                 setup_mac TEXT,
                 created_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_messages_recipient_id
                 ON messages (recipient_did, id);
             CREATE INDEX IF NOT EXISTS idx_messages_sender_did
                 ON messages (sender_did);
             CREATE INDEX IF NOT EXISTS idx_messages_expires_at
                 ON messages (expires_at);

             CREATE TABLE IF NOT EXISTS nonces (
                 did TEXT NOT NULL,
                 nonce TEXT NOT NULL,
                 expires_at INTEGER NOT NULL,
                 PRIMARY KEY (did, nonce)
             );
             CREATE INDEX IF NOT EXISTS idx_nonces_expires_at
                 ON nonces (expires_at);",
        )
        .map_err(|e| RelayError::Internal(format!("initialize sqlite schema: {e}")))?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Atomically verify `now <= sig_expires` inside `BEGIN IMMEDIATE` using the live `clock`
    /// and record `(did, nonce)` with a [`NONCE_RETENTION_MARGIN_SECS`] safety margin.
    pub async fn record_nonce(
        &self,
        did: String,
        nonce: String,
        sig_expires: u64,
        clock: Arc<dyn Clock>,
    ) -> Result<(), RelayError> {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock();
            let tx = ImmediateTx::begin(&guard)?;

            let tx_now = clock.now_unix_secs();
            if tx_now > sig_expires {
                return Err(RelayError::Unauthorized("sig2 has expired".to_string()));
            }

            let retain_until = sig_expires.saturating_add(NONCE_RETENTION_MARGIN_SECS);
            let now_i64 = i64::try_from(tx_now).unwrap_or(i64::MAX);
            let retain_i64 = i64::try_from(retain_until).unwrap_or(i64::MAX);

            {
                let mut stmt = tx
                    .conn
                    .prepare("DELETE FROM nonces WHERE did = ?1 AND nonce = ?2 AND expires_at < ?3")
                    .map_err(|e| RelayError::Internal(format!("prepare prune nonce: {e}")))?;
                stmt.bind((1, did.as_str()))
                    .and_then(|_| stmt.bind((2, nonce.as_str())))
                    .and_then(|_| stmt.bind((3, now_i64)))
                    .map_err(|e| RelayError::Internal(format!("bind prune nonce: {e}")))?;
                stmt.next()
                    .map_err(|e| RelayError::Internal(format!("exec prune nonce: {e}")))?;
            }

            {
                let mut stmt = tx
                    .conn
                    .prepare("INSERT INTO nonces (did, nonce, expires_at) VALUES (?1, ?2, ?3)")
                    .map_err(|e| RelayError::Internal(format!("prepare insert nonce: {e}")))?;
                stmt.bind((1, did.as_str()))
                    .and_then(|_| stmt.bind((2, nonce.as_str())))
                    .and_then(|_| stmt.bind((3, retain_i64)))
                    .map_err(|e| RelayError::Internal(format!("bind insert nonce: {e}")))?;
                match stmt.next() {
                    Ok(_) => {}
                    Err(ref e) if is_constraint_violation(e) => {
                        return Err(RelayError::Unauthorized(
                            "replayed RFC 9421 request nonce".to_string(),
                        ));
                    }
                    Err(e) => {
                        return Err(RelayError::Internal(format!("insert nonce: {e}")));
                    }
                }
            }

            tx.commit()?;
            Ok(())
        })
        .await
        .map_err(|e| RelayError::Internal(format!("nonce task join: {e}")))?
    }

    /// Atomically purge expired messages, enforce per-recipient `max_inbox_depth`,
    /// per-sender `max_sender_bytes` (R2-P2-F), AND global `max_total_messages` /
    /// `max_total_bytes` (full-row accounting, R2-P2-E), then persist `msg`.
    pub async fn enqueue_message(
        &self,
        msg: NewMessage,
        limits: StorageLimits,
        now_unix_secs: u64,
    ) -> Result<StoredReceipt, RelayError> {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock();
            let tx = ImmediateTx::begin(&guard)?;

            let now_i64 = i64::try_from(now_unix_secs).unwrap_or(i64::MAX);
            let created_i64 = i64::try_from(msg.created_at).unwrap_or(i64::MAX);
            let expires_i64 = i64::try_from(msg.expires_at).unwrap_or(i64::MAX);
            let new_row_bytes = msg.stored_row_bytes();

            // 1. Purge expired messages for this recipient before checking per-inbox depth.
            {
                let mut stmt = tx
                    .conn
                    .prepare("DELETE FROM messages WHERE recipient_did = ?1 AND expires_at <= ?2")
                    .map_err(|e| RelayError::Internal(format!("prepare purge expired: {e}")))?;
                stmt.bind((1, msg.recipient_did.as_str()))
                    .and_then(|_| stmt.bind((2, now_i64)))
                    .map_err(|e| RelayError::Internal(format!("bind purge expired: {e}")))?;
                stmt.next()
                    .map_err(|e| RelayError::Internal(format!("exec purge expired: {e}")))?;
            }

            let inbox_count: i64 = {
                let mut stmt = tx
                    .conn
                    .prepare("SELECT COUNT(*) FROM messages WHERE recipient_did = ?1")
                    .map_err(|e| RelayError::Internal(format!("prepare count inbox: {e}")))?;
                stmt.bind((1, msg.recipient_did.as_str()))
                    .map_err(|e| RelayError::Internal(format!("bind count inbox: {e}")))?;
                match stmt.next() {
                    Ok(State::Row) => stmt
                        .read::<i64, _>(0)
                        .map_err(|e| RelayError::Internal(format!("read count inbox: {e}")))?,
                    Ok(State::Done) => 0,
                    Err(e) => {
                        return Err(RelayError::Internal(format!("exec count inbox: {e}")));
                    }
                }
            };

            let inbox_count_usize = usize::try_from(inbox_count.max(0)).unwrap_or(usize::MAX);
            if inbox_count_usize >= limits.max_inbox_depth {
                return Err(RelayError::InboxFull);
            }

            // 2. Enforce per-sender live stored-byte quota (R2-P2-F).
            let mut sender_bytes = query_sender_bytes(tx.conn, &msg.sender_did)?;
            if sender_bytes.saturating_add(new_row_bytes) > limits.max_sender_bytes {
                // Reclaim expired rows owned by this sender before rejecting.
                let mut stmt = tx
                    .conn
                    .prepare("DELETE FROM messages WHERE sender_did = ?1 AND expires_at <= ?2")
                    .map_err(|e| RelayError::Internal(format!("prepare sender purge: {e}")))?;
                stmt.bind((1, msg.sender_did.as_str()))
                    .and_then(|_| stmt.bind((2, now_i64)))
                    .map_err(|e| RelayError::Internal(format!("bind sender purge: {e}")))?;
                stmt.next()
                    .map_err(|e| RelayError::Internal(format!("exec sender purge: {e}")))?;

                sender_bytes = query_sender_bytes(tx.conn, &msg.sender_did)?;
                if sender_bytes.saturating_add(new_row_bytes) > limits.max_sender_bytes {
                    return Err(RelayError::SenderStorageQuotaExceeded);
                }
            }

            // 3. Enforce global message count and full-row byte caps atomically (R2-P2-E).
            let (mut total_count, mut total_bytes) = query_global_usage(tx.conn)?;
            if total_count >= limits.max_total_messages
                || total_bytes.saturating_add(new_row_bytes) > limits.max_total_bytes
            {
                let mut stmt = tx
                    .conn
                    .prepare("DELETE FROM messages WHERE expires_at <= ?1")
                    .map_err(|e| RelayError::Internal(format!("prepare global purge: {e}")))?;
                stmt.bind((1, now_i64))
                    .map_err(|e| RelayError::Internal(format!("bind global purge: {e}")))?;
                stmt.next()
                    .map_err(|e| RelayError::Internal(format!("exec global purge: {e}")))?;

                let refreshed = query_global_usage(tx.conn)?;
                total_count = refreshed.0;
                total_bytes = refreshed.1;

                if total_count >= limits.max_total_messages
                    || total_bytes.saturating_add(new_row_bytes) > limits.max_total_bytes
                {
                    return Err(RelayError::StorageLimitExceeded);
                }
            }

            let receiver_idx_i64 = msg.receiver_index.map(i64::from);
            let id: i64 = {
                let mut stmt = tx
                    .conn
                    .prepare(
                        "INSERT INTO messages (
                             recipient_did, sender_did, msg_type, payload,
                             receiver_index, setup_mac, created_at, expires_at
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                         RETURNING id",
                    )
                    .map_err(|e| RelayError::Internal(format!("prepare insert message: {e}")))?;
                stmt.bind((1, msg.recipient_did.as_str()))
                    .and_then(|_| stmt.bind((2, msg.sender_did.as_str())))
                    .and_then(|_| stmt.bind((3, msg.msg_type.as_str())))
                    .and_then(|_| stmt.bind((4, msg.payload.as_str())))
                    .and_then(|_| stmt.bind((5, receiver_idx_i64)))
                    .and_then(|_| stmt.bind((6, msg.setup_mac.as_deref())))
                    .and_then(|_| stmt.bind((7, created_i64)))
                    .and_then(|_| stmt.bind((8, expires_i64)))
                    .map_err(|e| RelayError::Internal(format!("bind insert message: {e}")))?;
                match stmt.next() {
                    Ok(State::Row) => stmt
                        .read::<i64, _>(0)
                        .map_err(|e| RelayError::Internal(format!("read inserted id: {e}")))?,
                    Ok(State::Done) => {
                        return Err(RelayError::Internal(
                            "insert message did not return id".to_string(),
                        ));
                    }
                    Err(e) => {
                        return Err(RelayError::Internal(format!("insert message: {e}")));
                    }
                }
            };

            tx.commit()?;

            Ok(StoredReceipt {
                id,
                created_at: msg.created_at,
                expires_at: msg.expires_at,
            })
        })
        .await
        .map_err(|e| RelayError::Internal(format!("enqueue task join: {e}")))?
    }

    /// Atomically purge expired messages for `recipient_did` and fetch up to `limit`
    /// unexpired messages addressed strictly to `recipient_did`, ordered by `id ASC`,
    /// stopping early with `has_more = true` once `max_page_bytes` would be exceeded
    /// (always returning at least 1 message if available, R2-P1-B).
    pub async fn list_messages(
        &self,
        recipient_did: String,
        limit: usize,
        max_page_bytes: usize,
        now_unix_secs: u64,
    ) -> Result<(Vec<StoredMessage>, bool), RelayError> {
        self.list_messages_filtered(
            recipient_did,
            limit,
            max_page_bytes,
            now_unix_secs,
            None,
            None,
        )
        .await
    }

    /// Like [`Self::list_messages`], with optional exclusive `after_id` cursor (`id > after_id`)
    /// and optional exact `msg_type` filter (`session_setup`, `message`, etc.).
    pub async fn list_messages_filtered(
        &self,
        recipient_did: String,
        limit: usize,
        max_page_bytes: usize,
        now_unix_secs: u64,
        after_id: Option<i64>,
        msg_type: Option<String>,
    ) -> Result<(Vec<StoredMessage>, bool), RelayError> {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock();
            let tx = ImmediateTx::begin(&guard)?;

            let now_i64 = i64::try_from(now_unix_secs).unwrap_or(i64::MAX);
            let min_id = after_id.unwrap_or(0).max(0);
            let fetch_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);

            {
                let mut stmt = tx
                    .conn
                    .prepare("DELETE FROM messages WHERE recipient_did = ?1 AND expires_at <= ?2")
                    .map_err(|e| RelayError::Internal(format!("prepare purge on list: {e}")))?;
                stmt.bind((1, recipient_did.as_str()))
                    .and_then(|_| stmt.bind((2, now_i64)))
                    .map_err(|e| RelayError::Internal(format!("bind purge on list: {e}")))?;
                stmt.next()
                    .map_err(|e| RelayError::Internal(format!("exec purge on list: {e}")))?;
            }

            let mut out = Vec::with_capacity(limit.min(32));
            let mut page_bytes = 64usize; // outer JSON envelope overhead
            let mut has_more = false;
            {
                let mut stmt = match msg_type.as_deref() {
                    Some(mt) => {
                        let mut s = tx
                            .conn
                            .prepare(
                                "SELECT id, sender_did, recipient_did, msg_type, payload,
                                        receiver_index, setup_mac, created_at, expires_at
                                 FROM messages
                                 WHERE recipient_did = ?1 AND id > ?2 AND expires_at > ?3 AND msg_type = ?4
                                 ORDER BY id ASC
                                 LIMIT ?5",
                            )
                            .map_err(|e| {
                                RelayError::Internal(format!("prepare filtered list query: {e}"))
                            })?;
                        s.bind((1, recipient_did.as_str()))
                            .and_then(|_| s.bind((2, min_id)))
                            .and_then(|_| s.bind((3, now_i64)))
                            .and_then(|_| s.bind((4, mt)))
                            .and_then(|_| s.bind((5, fetch_limit)))
                            .map_err(|e| {
                                RelayError::Internal(format!("bind filtered list query: {e}"))
                            })?;
                        s
                    }
                    None => {
                        let mut s = tx
                            .conn
                            .prepare(
                                "SELECT id, sender_did, recipient_did, msg_type, payload,
                                        receiver_index, setup_mac, created_at, expires_at
                                 FROM messages
                                 WHERE recipient_did = ?1 AND id > ?2 AND expires_at > ?3
                                 ORDER BY id ASC
                                 LIMIT ?4",
                            )
                            .map_err(|e| {
                                RelayError::Internal(format!("prepare list query: {e}"))
                            })?;
                        s.bind((1, recipient_did.as_str()))
                            .and_then(|_| s.bind((2, min_id)))
                            .and_then(|_| s.bind((3, now_i64)))
                            .and_then(|_| s.bind((4, fetch_limit)))
                            .map_err(|e| RelayError::Internal(format!("bind list query: {e}")))?;
                        s
                    }
                };

                while let State::Row = stmt
                    .next()
                    .map_err(|e| RelayError::Internal(format!("step list query: {e}")))?
                {
                    if out.len() >= limit {
                        has_more = true;
                        break;
                    }

                    let id = stmt
                        .read::<i64, _>(0)
                        .map_err(|e| RelayError::Internal(format!("read id: {e}")))?;
                    let from = stmt
                        .read::<String, _>(1)
                        .map_err(|e| RelayError::Internal(format!("read from: {e}")))?;
                    let to = stmt
                        .read::<String, _>(2)
                        .map_err(|e| RelayError::Internal(format!("read to: {e}")))?;
                    let msg_type = stmt
                        .read::<String, _>(3)
                        .map_err(|e| RelayError::Internal(format!("read type: {e}")))?;
                    let payload = stmt
                        .read::<String, _>(4)
                        .map_err(|e| RelayError::Internal(format!("read payload: {e}")))?;
                    let receiver_index = stmt
                        .read::<Option<i64>, _>(5)
                        .map_err(|e| RelayError::Internal(format!("read receiver_index: {e}")))?;
                    let setup_mac = stmt
                        .read::<Option<String>, _>(6)
                        .map_err(|e| RelayError::Internal(format!("read setup_mac: {e}")))?;
                    let created_at_i64 = stmt
                        .read::<i64, _>(7)
                        .map_err(|e| RelayError::Internal(format!("read created_at: {e}")))?;
                    let expires_at_i64 = stmt
                        .read::<i64, _>(8)
                        .map_err(|e| RelayError::Internal(format!("read expires_at: {e}")))?;

                    let created_at = u64::try_from(created_at_i64).unwrap_or(0);
                    let expires_at = u64::try_from(expires_at_i64).unwrap_or(0);

                    let item = StoredMessage {
                        id,
                        from,
                        to,
                        payload,
                        msg_type,
                        receiver_index: receiver_index.and_then(|v| u32::try_from(v).ok()),
                        setup_mac,
                        ts: created_at.saturating_mul(1_000),
                        created_at,
                        expires_at,
                    };

                    // Measure exact serialized JSON length so control-character escaping
                    // (up to 6x expansion, e.g. `\u0001`) cannot stretch a page past `max_page_bytes` (R3-P2-B).
                    let serialized_len = serde_json::to_string(&item)
                        .map_err(|e| {
                            RelayError::Internal(format!("serialize message for page cap: {e}"))
                        })?
                        .len();
                    let item_bytes = if out.is_empty() {
                        serialized_len
                    } else {
                        serialized_len.saturating_add(1) // comma separator
                    };
                    if !out.is_empty() && page_bytes.saturating_add(item_bytes) > max_page_bytes {
                        has_more = true;
                        break;
                    }
                    page_bytes = page_bytes.saturating_add(item_bytes);
                    out.push(item);
                }
            }

            tx.commit()?;
            Ok((out, has_more))
        })
        .await
        .map_err(|e| RelayError::Internal(format!("list task join: {e}")))?
    }

    /// Atomically delete message `id` ONLY IF it belongs to `recipient_did` and has not expired.
    pub async fn ack_message(
        &self,
        recipient_did: String,
        id: i64,
        now_unix_secs: u64,
    ) -> Result<bool, RelayError> {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock();
            let tx = ImmediateTx::begin(&guard)?;

            let now_i64 = i64::try_from(now_unix_secs).unwrap_or(i64::MAX);

            {
                let mut stmt = tx
                    .conn
                    .prepare("DELETE FROM messages WHERE recipient_did = ?1 AND expires_at <= ?2")
                    .map_err(|e| RelayError::Internal(format!("prepare purge on ack: {e}")))?;
                stmt.bind((1, recipient_did.as_str()))
                    .and_then(|_| stmt.bind((2, now_i64)))
                    .map_err(|e| RelayError::Internal(format!("bind purge on ack: {e}")))?;
                stmt.next()
                    .map_err(|e| RelayError::Internal(format!("exec purge on ack: {e}")))?;
            }

            let deleted = {
                let mut stmt = tx
                    .conn
                    .prepare("DELETE FROM messages WHERE id = ?1 AND recipient_did = ?2")
                    .map_err(|e| RelayError::Internal(format!("prepare ack delete: {e}")))?;
                stmt.bind((1, id))
                    .and_then(|_| stmt.bind((2, recipient_did.as_str())))
                    .map_err(|e| RelayError::Internal(format!("bind ack delete: {e}")))?;
                stmt.next()
                    .map_err(|e| RelayError::Internal(format!("exec ack delete: {e}")))?;
                tx.conn.change_count()
            };

            tx.commit()?;
            Ok(deleted > 0)
        })
        .await
        .map_err(|e| RelayError::Internal(format!("ack task join: {e}")))?
    }

    /// Atomically delete up to `ids.len()` messages owned by `recipient_did` in one
    /// `BEGIN IMMEDIATE` transaction, returning the count of deleted rows.
    /// Messages belonging to other recipients are never observable or deleted.
    pub async fn ack_messages_batch(
        &self,
        recipient_did: String,
        ids: Vec<i64>,
        now_unix_secs: u64,
    ) -> Result<usize, RelayError> {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock();
            let tx = ImmediateTx::begin(&guard)?;

            let now_i64 = i64::try_from(now_unix_secs).unwrap_or(i64::MAX);

            {
                let mut stmt = tx
                    .conn
                    .prepare("DELETE FROM messages WHERE recipient_did = ?1 AND expires_at <= ?2")
                    .map_err(|e| {
                        RelayError::Internal(format!("prepare purge on ack_batch: {e}"))
                    })?;
                stmt.bind((1, recipient_did.as_str()))
                    .and_then(|_| stmt.bind((2, now_i64)))
                    .map_err(|e| RelayError::Internal(format!("bind purge on ack_batch: {e}")))?;
                stmt.next()
                    .map_err(|e| RelayError::Internal(format!("exec purge on ack_batch: {e}")))?;
            }

            let mut total_deleted = 0usize;
            {
                let mut stmt = tx
                    .conn
                    .prepare("DELETE FROM messages WHERE id = ?1 AND recipient_did = ?2")
                    .map_err(|e| RelayError::Internal(format!("prepare ack_batch delete: {e}")))?;
                for id in ids {
                    stmt.reset().map_err(|e| {
                        RelayError::Internal(format!("reset ack_batch delete: {e}"))
                    })?;
                    stmt.bind((1, id))
                        .and_then(|_| stmt.bind((2, recipient_did.as_str())))
                        .map_err(|e| RelayError::Internal(format!("bind ack_batch delete: {e}")))?;
                    stmt.next()
                        .map_err(|e| RelayError::Internal(format!("exec ack_batch delete: {e}")))?;
                    total_deleted = total_deleted.saturating_add(tx.conn.change_count());
                }
            }

            tx.commit()?;
            Ok(total_deleted)
        })
        .await
        .map_err(|e| RelayError::Internal(format!("ack_batch task join: {e}")))?
    }

    /// Global background purge of expired messages and expired nonces.
    pub async fn purge_expired(&self, now_unix_secs: u64) -> Result<(usize, usize), RelayError> {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock();
            let tx = ImmediateTx::begin(&guard)?;

            let now_i64 = i64::try_from(now_unix_secs).unwrap_or(i64::MAX);
            let msgs = {
                let mut stmt = tx
                    .conn
                    .prepare("DELETE FROM messages WHERE expires_at <= ?1")
                    .map_err(|e| RelayError::Internal(format!("prepare purge msgs: {e}")))?;
                stmt.bind((1, now_i64))
                    .map_err(|e| RelayError::Internal(format!("bind purge msgs: {e}")))?;
                stmt.next()
                    .map_err(|e| RelayError::Internal(format!("exec purge msgs: {e}")))?;
                tx.conn.change_count()
            };
            let nonces = {
                let mut stmt = tx
                    .conn
                    .prepare("DELETE FROM nonces WHERE expires_at < ?1")
                    .map_err(|e| RelayError::Internal(format!("prepare purge nonces: {e}")))?;
                stmt.bind((1, now_i64))
                    .map_err(|e| RelayError::Internal(format!("bind purge nonces: {e}")))?;
                stmt.next()
                    .map_err(|e| RelayError::Internal(format!("exec purge nonces: {e}")))?;
                tx.conn.change_count()
            };

            tx.commit()?;
            Ok((msgs, nonces))
        })
        .await
        .map_err(|e| RelayError::Internal(format!("purge task join: {e}")))?
    }
}

fn query_global_usage(conn: &Connection) -> Result<(usize, usize), RelayError> {
    let sql = format!("SELECT COUNT(*), COALESCE(SUM({ROW_BYTES_SQL_EXPR}), 0) FROM messages");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| RelayError::Internal(format!("prepare global usage: {e}")))?;
    match stmt.next() {
        Ok(State::Row) => {
            let count = stmt
                .read::<i64, _>(0)
                .map_err(|e| RelayError::Internal(format!("read global count: {e}")))?;
            let bytes = stmt
                .read::<i64, _>(1)
                .map_err(|e| RelayError::Internal(format!("read global bytes: {e}")))?;
            Ok((
                usize::try_from(count.max(0)).unwrap_or(usize::MAX),
                usize::try_from(bytes.max(0)).unwrap_or(usize::MAX),
            ))
        }
        Ok(State::Done) => Ok((0, 0)),
        Err(e) => Err(RelayError::Internal(format!("exec global usage: {e}"))),
    }
}

fn query_sender_bytes(conn: &Connection, sender_did: &str) -> Result<usize, RelayError> {
    let sql = format!(
        "SELECT COALESCE(SUM({ROW_BYTES_SQL_EXPR}), 0) FROM messages WHERE sender_did = ?1"
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| RelayError::Internal(format!("prepare sender usage: {e}")))?;
    stmt.bind((1, sender_did))
        .map_err(|e| RelayError::Internal(format!("bind sender usage: {e}")))?;
    match stmt.next() {
        Ok(State::Row) => {
            let bytes = stmt
                .read::<i64, _>(0)
                .map_err(|e| RelayError::Internal(format!("read sender bytes: {e}")))?;
            Ok(usize::try_from(bytes.max(0)).unwrap_or(usize::MAX))
        }
        Ok(State::Done) => Ok(0),
        Err(e) => Err(RelayError::Internal(format!("exec sender usage: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Debug)]
    struct FixedClock(AtomicU64);

    impl FixedClock {
        fn new(ts: u64) -> Arc<Self> {
            Arc::new(Self(AtomicU64::new(ts)))
        }

        fn set(&self, ts: u64) {
            self.0.store(ts, Ordering::SeqCst);
        }
    }

    impl Clock for FixedClock {
        fn now_unix_secs(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn nonce_replay_rejected_with_expiry_recheck_and_retention_margin() {
        let store = RelayStore::open(":memory:").unwrap();
        let clock = FixedClock::new(1_000);

        store
            .record_nonce(
                "did:webvh:abc:example.com".into(),
                "nonce-123456".into(),
                1_300,
                clock.clone(),
            )
            .await
            .unwrap();

        clock.set(1_100);
        let err = store
            .record_nonce(
                "did:webvh:abc:example.com".into(),
                "nonce-123456".into(),
                1_300,
                clock.clone(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, RelayError::Unauthorized(_)));

        store
            .record_nonce(
                "did:webvh:def:example.com".into(),
                "nonce-123456".into(),
                1_300,
                clock.clone(),
            )
            .await
            .unwrap();

        clock.set(1_301);
        let err = store
            .record_nonce(
                "did:webvh:abc:example.com".into(),
                "nonce-fresh-expired".into(),
                1_300,
                clock.clone(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, RelayError::Unauthorized(_)));

        clock.set(1_350);
        let err = store
            .record_nonce(
                "did:webvh:abc:example.com".into(),
                "nonce-123456".into(),
                1_650,
                clock.clone(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, RelayError::Unauthorized(_)));

        clock.set(1_361);
        store
            .record_nonce(
                "did:webvh:abc:example.com".into(),
                "nonce-123456".into(),
                1_661,
                clock.clone(),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn inbox_depth_sender_quota_global_full_row_caps_and_page_bytes() {
        let store = RelayStore::open(":memory:").unwrap();
        let make = |sender: &str, recip: &str, payload: &str, exp: u64| NewMessage {
            recipient_did: recip.into(),
            sender_did: sender.into(),
            msg_type: "message".into(),
            payload: payload.into(),
            receiver_index: None,
            setup_mac: None,
            created_at: 1_000,
            expires_at: exp,
        };
        let sample = make(
            "did:webvh:alice:example.com",
            "did:webvh:bob:example.com",
            "m1",
            2_000,
        );
        let row_sz = sample.stored_row_bytes();
        // Verify full-row accounting includes DID + msg_type + overhead (far larger than 2-byte payload).
        assert!(row_sz > 80);

        let limits = StorageLimits {
            max_inbox_depth: 5,
            max_total_messages: 4,
            max_total_bytes: row_sz * 3 + 10,
            max_sender_bytes: row_sz * 2 + 5,
        };

        // Alice sends 2 messages -> within max_sender_bytes (2 * row_sz).
        let r1 = store
            .enqueue_message(
                make(
                    "did:webvh:alice:example.com",
                    "did:webvh:bob:example.com",
                    "m1",
                    2_000,
                ),
                limits,
                1_000,
            )
            .await
            .unwrap();
        let _r2 = store
            .enqueue_message(
                make(
                    "did:webvh:alice:example.com",
                    "did:webvh:bob:example.com",
                    "m2",
                    2_000,
                ),
                limits,
                1_000,
            )
            .await
            .unwrap();

        // Alice's 3rd message hits per-sender stored-byte quota (507 SenderStorageQuotaExceeded)!
        let err = store
            .enqueue_message(
                make(
                    "did:webvh:alice:example.com",
                    "did:webvh:bob:example.com",
                    "m3",
                    2_000,
                ),
                limits,
                1_000,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, RelayError::SenderStorageQuotaExceeded));

        // Different sender (Carol) CAN still send 1 message (fits in global 3*row_sz+10)!
        let _r3 = store
            .enqueue_message(
                make(
                    "did:webvh:carol:example.com",
                    "did:webvh:bob:example.com",
                    "m3",
                    2_000,
                ),
                limits,
                1_000,
            )
            .await
            .unwrap();

        // Carol's 2nd message hits global max_total_bytes (full-row accounting)!
        let err = store
            .enqueue_message(
                make(
                    "did:webvh:carol:example.com",
                    "did:webvh:bob:example.com",
                    "m4",
                    2_000,
                ),
                limits,
                1_000,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, RelayError::StorageLimitExceeded));

        // Page byte cap splits Bob's 3-message inbox with has_more = true!
        let (page, has_more) = store
            .list_messages("did:webvh:bob:example.com".into(), 10, 350, 1_000)
            .await
            .unwrap();
        assert_eq!(page.len(), 1);
        assert!(has_more);
        assert_eq!(page[0].id, r1.id);
    }
}
