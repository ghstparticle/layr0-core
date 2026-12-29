//! Notifications that a peer message has arrived, for stdio clients that completed the
//! 2025-03-26 `initialize` handshake.
//!
//! A notification says who has mail and how much. It never carries message content, never
//! names a blocked peer, and never replaces `layr0_receive`. What a client does with it, such
//! as starting a model turn, is up to the client.
//!
//! The 2026-07-28 revision forbids `notifications/message` that a request did not ask for, so
//! nothing is sent to clients of that revision or over HTTP.
//!
//! Waking an agent through MCP instead of polling is an idea from Matt Van Horn's
//! [`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio::time::Instant;

use layr0_sdk::peer_did::ValidatedPeerDid;

use crate::tools::{AppState, DaemonBridge};

/// Notices held for the stdio loop. Beyond it new ones are dropped: they are only hints, and
/// the messages themselves stay in the inbox.
const NOTICE_CAPACITY: usize = 1024;
/// Senders announced in one interval; bounds what a flood of new senders can cause.
const MAX_ANNOUNCED_SENDERS: usize = 64;
/// Least time between two rounds of notifications.
const MIN_INTERVAL: Duration = Duration::from_secs(1);
/// Delay before trying again when a tool call holds the agent state.
const BUSY_RETRY: Duration = Duration::from_millis(250);
const DAEMON_WAIT: Duration = Duration::from_secs(25);
const DAEMON_RETRY: Duration = Duration::from_secs(5);

const LOGGER: &str = "layr0.inbox";
/// Syslog severities in rising order, as listed by the MCP logging utility.
const LEVELS: [&str; 8] = [
    "debug",
    "info",
    "notice",
    "warning",
    "error",
    "critical",
    "alert",
    "emergency",
];
const NOTICE_LEVEL: usize = 2;

/// A peer has undelivered messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundNotice {
    pub from: String,
    pub pending: usize,
}

pub(crate) fn channel() -> (mpsc::Sender<InboundNotice>, mpsc::Receiver<InboundNotice>) {
    mpsc::channel(NOTICE_CAPACITY)
}

/// One answer from [`DaemonBridge::wait_inbox`].
#[derive(Debug, Clone, Default)]
pub struct DaemonInboxStatus {
    /// Highest arrival number so far.
    pub seq: u64,
    /// Random per-boot daemon identifier; resets `seen` to 0 when the daemon restarts.
    pub daemon_boot_id: Option<String>,
    /// Senders with undelivered messages, each with its newest arrival number.
    pub pending: Vec<(InboundNotice, u64)>,
}

/// Turn arrivals at the custody daemon into notices. Stops when the server does, or when the
/// daemon predates the operation.
pub(crate) fn spawn_daemon_watcher(
    bridge: Arc<dyn DaemonBridge>,
    notices: mpsc::Sender<InboundNotice>,
) {
    tokio::spawn(async move {
        let mut seen = 0u64;
        let mut last_boot_id: Option<String> = None;
        while !notices.is_closed() {
            let status = match bridge
                .wait_inbox_with_boot_id(seen, last_boot_id.clone(), DAEMON_WAIT)
                .await
            {
                Ok(status) => status,
                Err(e) if e.contains("not supported") || e.starts_with("invalid_op") => {
                    tracing::warn!(error = %e, "inbound notifications are off: restart layr0 agent with this version");
                    return;
                }
                Err(e) => {
                    tracing::debug!(error = %e, "inbox watch failed, retrying");
                    seen = 0;
                    last_boot_id = None;
                    tokio::time::sleep(DAEMON_RETRY).await;
                    continue;
                }
            };
            let boot_changed = status.daemon_boot_id.is_some()
                && last_boot_id.is_some()
                && status.daemon_boot_id != last_boot_id;
            if boot_changed || status.seq < seen {
                // The daemon restarted and counts from zero again.
                seen = 0;
            }
            if status.daemon_boot_id.is_some() {
                last_boot_id = status.daemon_boot_id.clone();
            }
            for (notice, last_seq) in status.pending {
                if last_seq > seen {
                    let _ = notices.try_send(notice);
                }
            }
            seen = status.seq;
        }
    });
}

/// Notification state of one stdio connection.
pub(crate) struct StdioPush {
    notices: mpsc::Receiver<InboundNotice>,
    waiting: BTreeMap<String, usize>,
    next_flush: Instant,
    /// The client was sent an `initialize` result that declares the logging capability.
    offered: bool,
    /// The client confirmed with `notifications/initialized`.
    active: bool,
    min_level: usize,
}

impl StdioPush {
    pub(crate) fn new(notices: mpsc::Receiver<InboundNotice>) -> Self {
        Self {
            notices,
            waiting: BTreeMap::new(),
            next_flush: Instant::now(),
            offered: false,
            active: false,
            min_level: 0,
        }
    }

    /// Answer `logging/setLevel`, the one request that belongs to this connection rather than
    /// to the shared protocol core. The caller has checked the JSON-RPC shape.
    pub(crate) fn set_level(&mut self, request: &Value) -> Value {
        let level = request["params"]["level"].as_str();
        match level.and_then(|l| LEVELS.iter().position(|known| *known == l)) {
            Some(level) => {
                self.min_level = level;
                json!({ "jsonrpc": "2.0", "result": {}, "id": request["id"] })
            }
            None => json!({
                "jsonrpc": "2.0",
                "error": {
                    "code": -32602,
                    "message": format!("invalid params: level must be one of {}", LEVELS.join(", ")),
                },
                "id": request["id"],
            }),
        }
    }

    /// Follow the handshake, and declare the logging capability in the `initialize` result.
    pub(crate) fn observe(&mut self, method: &str, response: Option<&mut Value>) {
        match (method, response) {
            ("initialize", Some(response)) => {
                if let Some(capabilities) = response.pointer_mut("/result/capabilities") {
                    capabilities["logging"] = json!({});
                    self.offered = true;
                }
            }
            ("notifications/initialized", None) => self.active = self.offered,
            _ => {}
        }
    }

    /// Resolves when a round of notifications is due. Cancel-safe.
    pub(crate) async fn ready(&mut self) {
        loop {
            let due = self.active && !self.waiting.is_empty();
            tokio::select! {
                notice = self.notices.recv() => match notice {
                    Some(notice) => self.hold(notice),
                    // Every sender is gone. Deliver what is held, then stay silent.
                    None if due => {
                        tokio::time::sleep_until(self.next_flush).await;
                        return;
                    }
                    None => std::future::pending().await,
                },
                _ = tokio::time::sleep_until(self.next_flush), if due => return,
            }
        }
    }

    fn hold(&mut self, notice: InboundNotice) {
        // The sender of a sealed envelope that is still on the relay is only the relay's claim,
        // so the text must at least be a DID before it is shown to a model.
        if ValidatedPeerDid::parse(&notice.from).is_err() {
            return;
        }
        if self.waiting.len() < MAX_ANNOUNCED_SENDERS || self.waiting.contains_key(&notice.from) {
            self.waiting.insert(notice.from, notice.pending);
        }
    }

    /// The notifications to write now, blocked peers left out.
    pub(crate) fn take(&mut self, app_state: &AppState) -> Vec<Value> {
        // Tool calls hold this lock across network I/O. Waiting for it here would stall the
        // stdio loop, which may be what has to finish that very call.
        let Ok(state) = app_state.agent_state.try_lock() else {
            self.next_flush = Instant::now() + BUSY_RETRY;
            return Vec::new();
        };
        self.next_flush = Instant::now() + MIN_INTERVAL;
        let waiting = std::mem::take(&mut self.waiting);
        if self.min_level > NOTICE_LEVEL {
            return Vec::new();
        }
        let aliases_dir = state.aliases_dir().ok();
        waiting
            .into_iter()
            .filter(|(from, _)| !state.is_blocked(from))
            .map(|(from, pending)| {
                let alias = aliases_dir
                    .as_deref()
                    .and_then(|dir| crate::aliases::alias_for_did_in_dir(&from, dir));
                notification(&from, pending, alias.as_deref())
            })
            .collect()
    }
}

fn notification(from: &str, pending: usize, peer_alias: Option<&str>) -> Value {
    let mut data = json!({
        "event": "peer_message_waiting",
        "from": from,
        "pending": pending,
        "read_with": "layr0_receive",
    });
    if let Some(alias) = peer_alias {
        data["peer_alias"] = json!(alias);
    }
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/message",
        "params": {
            "level": LEVELS[NOTICE_LEVEL],
            "logger": LOGGER,
            "data": data,
        },
    })
}
