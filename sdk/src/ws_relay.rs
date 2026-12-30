//! WebSocket relay client for the Layr0 relay v2 (DO-backed) endpoints.
//!
//! Connects to a per-DID InboxDO via `GET /v2/inbox?did=...` (WebSocket upgrade),
//! receives messages in real-time, and sends via `POST /v2/send`. Automatic
//! reconnection with exponential backoff (1s base, 30s max, ±25% jitter) and
//! periodic re-auth (sign server's challenge nonce with Ed25519). Automatic
//! delivery queue overflow reconnects with backoff without ACKing the rejected
//! message; manual delivery retains explicit terminal backpressure semantics.
//!
//! HTTP poll fallback via `GET /v2/messages?did=...` activates when the
//! WebSocket cannot be established.
//!
//! # Example
//!
//! ```no_run
//! use layr0_sdk::ws_relay::WsRelayClient;
//! # async fn example() -> layr0_sdk::error::Result<()> {
//! let identity = layr0_core::identity::keypair::SigningIdentity::generate();
//! let mut client = WsRelayClient::connect("https://relay.layr0.dev", &identity).await?;
//!
//! // Send an encrypted message via HTTP POST /v2/send
//! // client.send(to_did, &encrypted_payload, "message").await?;
//!
//! // Receive messages via WebSocket (blocks until a message arrives)
//! let msg = client.recv().await?;
//! println!("from={} type={}", msg.from, msg.msg_type);
//! # Ok(())
//! # }
//! ```

use std::collections::HashSet;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use base64::prelude::*;
use futures_util::{SinkExt, StreamExt};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio_tungstenite::tungstenite::http::Request as WsRequest;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use zeroize::Zeroizing;

use layr0_core::identity::keypair::SigningIdentity;
use layr0_core::identity::MlDsa65KeyPair;
use layr0_core::types::EncryptedPayload;

use crate::error::{Result, SdkError, UpgradeRequired};
use crate::peer_did::ValidatedPeerDid;
#[cfg(test)]
use crate::signed_request::sign_request;
use crate::signed_request::{current_unix_ms, sign_request_overlap};
use crate::transport::{bounded_body, bounded_json, error_body, MAX_ERROR_BODY_BYTES};

// ---------- Wire protocol types (must match relay/src/inbox-do.ts) ----------

/// A message received from the relay.
#[derive(Debug, Clone, Deserialize)]
pub struct RelayMessage {
    pub from: String,
    pub payload: String,
    #[serde(rename = "msg_type")]
    pub msg_type: String,
    pub receiver_index: Option<u32>,
    pub ts: Option<String>,
    /// Message ID in the InboxDO SQLite. Used for ack.
    #[serde(default)]
    pub id: Option<i64>,
    #[serde(default)]
    pub setup_mac: Option<String>,
}

/// Sized for the largest packet a peer may send, which is more than this SDK sends itself.
const MAX_RELAY_WS_MESSAGE_BYTES: usize =
    crate::standalone::SELF_HOSTED_RELAY_FRAGMENT_BUDGET.div_ceil(3) * 4 + 4096;

const BACKPRESSURE: &str =
    "relay delivery capacity exhausted; reconnect explicitly after resolving backlog";

struct DeliveryLease {
    id: i64,
    outstanding: Arc<Mutex<HashSet<i64>>>,
    _permit: OwnedSemaphorePermit,
}
impl Drop for DeliveryLease {
    fn drop(&mut self) {
        self.outstanding.lock().remove(&self.id);
    }
}
struct AckCommand {
    lease: DeliveryLease,
    result: oneshot::Sender<std::result::Result<(), &'static str>>,
}

pub struct RelayDelivery {
    message: RelayMessage,
    ack: mpsc::Sender<AckCommand>,
    lease: DeliveryLease,
}
impl RelayDelivery {
    pub fn message(&self) -> &RelayMessage {
        &self.message
    }
    pub async fn acknowledge(self) -> Result<()> {
        let Self {
            message: _,
            ack,
            lease,
        } = self;
        let (result, rx) = oneshot::channel();
        let submission = async {
            ack.send(AckCommand { lease, result })
                .await
                .map_err(|_| SdkError::DaemonError("relay ACK channel stopped".into()))?;
            rx.await
                .map_err(|_| SdkError::DaemonError("relay ACK outcome unknown".into()))?
                .map_err(|reason| SdkError::DaemonError(reason.into()))
        };
        tokio::time::timeout(Duration::from_secs(15), submission)
            .await
            .map_err(|_| SdkError::DaemonError("relay ACK deadline; submission uncertain".into()))?
    }
}

enum DeliverySink {
    Automatic(mpsc::Sender<RelayMessage>),
    Manual {
        tx: mpsc::Sender<RelayDelivery>,
        ack: mpsc::Sender<AckCommand>,
        outstanding: Arc<Mutex<HashSet<i64>>>,
        capacity: Arc<Semaphore>,
    },
}
impl DeliverySink {
    fn closed(&self) -> bool {
        match self {
            Self::Automatic(tx) => tx.is_closed(),
            Self::Manual { tx, .. } => tx.is_closed(),
        }
    }
    fn manual(&self) -> bool {
        matches!(self, Self::Manual { .. })
    }
    fn deliver(&self, message: RelayMessage) -> std::result::Result<bool, String> {
        match self {
            Self::Automatic(tx) => {
                tx.try_send(message).map_err(|error| match error {
                    mpsc::error::TrySendError::Full(_) => BACKPRESSURE.to_string(),
                    mpsc::error::TrySendError::Closed(_) => "relay consumer stopped".to_string(),
                })?;
                Ok(true)
            }
            Self::Manual {
                tx,
                ack,
                outstanding,
                capacity,
            } => {
                let id = message
                    .id
                    .filter(|id| *id > 0)
                    .ok_or("invalid relay delivery ID")?;
                if outstanding.lock().contains(&id) {
                    return Ok(false);
                }
                let permit = Arc::clone(capacity)
                    .try_acquire_owned()
                    .map_err(|_| BACKPRESSURE.to_string())?;
                outstanding.lock().insert(id);
                let lease = DeliveryLease {
                    id,
                    outstanding: Arc::clone(outstanding),
                    _permit: permit,
                };
                tx.try_send(RelayDelivery {
                    message,
                    ack: ack.clone(),
                    lease,
                })
                .map_err(|error| match error {
                    mpsc::error::TrySendError::Full(_) => BACKPRESSURE.to_string(),
                    mpsc::error::TrySendError::Closed(_) => "relay consumer stopped".to_string(),
                })?;
                Ok(false)
            }
        }
    }
}

pub struct ManualWsRelayClient {
    inner: WsRelayClient,
    rx: mpsc::Receiver<RelayDelivery>,
}
impl ManualWsRelayClient {
    pub fn did(&self) -> &str {
        self.inner.did()
    }
    pub async fn recv(&mut self) -> Result<RelayDelivery> {
        if self.inner.backpressure.load(Ordering::Acquire) {
            return Err(SdkError::Backpressure);
        }
        let delivery = self
            .rx
            .recv()
            .await
            .ok_or_else(|| self.inner.closed_error())?;
        if self.inner.backpressure.load(Ordering::Acquire) {
            return Err(SdkError::Backpressure);
        }
        Ok(delivery)
    }
    pub async fn send(&self, to: &str, payload: &EncryptedPayload, kind: &str) -> Result<()> {
        self.inner.send(to, payload, kind).await
    }
    pub async fn send_session_setup(
        &self,
        to: &str,
        receiver_index: u32,
        setup_mac: &str,
        setup_payload: &[u8],
        ticket: Option<&str>,
    ) -> Result<SendResponse> {
        self.inner
            .send_session_setup(to, receiver_index, setup_mac, setup_payload, ticket)
            .await
    }
}

/// Response from a successful `POST /v2/send` with `type=session_setup`.
///
/// The relay returns `{"ok": true, "id": N}` from the InboxDO. When the
/// Worker has `RELAY_TICKET_HMAC_KEY` configured, a `session_ticket` field
/// is appended. Clients store this ticket per-pair and attach it on
/// subsequent session_setup requests to skip rate limiting. HTTP receipts are
/// limited to 64 KiB and returned session tickets to 4,096 bytes.
#[derive(Debug, Clone, Deserialize)]
pub struct SendResponse {
    /// Whether the message was stored successfully in the recipient's inbox.
    pub ok: bool,
    /// Message ID in the recipient's InboxDO SQLite.
    #[serde(default)]
    pub id: Option<i64>,
    /// Stateless HMAC-signed session ticket (base64url body + "." + hex HMAC).
    /// Present only when the relay has `RELAY_TICKET_HMAC_KEY` configured.
    #[serde(default)]
    pub session_ticket: Option<String>,
}

async fn read_send_response(response: reqwest::Response, context: &str) -> Result<SendResponse> {
    let status = response.status().as_u16();
    let bytes = bounded_body(response, MAX_ERROR_BODY_BYTES, "relay receipt").await?;
    if !(200..300).contains(&status) {
        return Err(SdkError::from_relay_response(
            context,
            status,
            &String::from_utf8_lossy(&bytes),
        ));
    }
    let receipt: SendResponse = serde_json::from_slice(&bytes)
        .map_err(|_| SdkError::DaemonError("relay returned a malformed send receipt".into()))?;
    if !receipt.ok || !matches!(receipt.id, Some(id) if id > 0) {
        return Err(SdkError::DaemonError(
            "relay did not confirm storing this message".into(),
        ));
    }
    Ok(receipt)
}

/// Bound the response before parsing or retaining a pair ticket.
async fn read_session_setup_response(response: reqwest::Response) -> Result<SendResponse> {
    let receipt: SendResponse =
        bounded_json(response, MAX_ERROR_BODY_BYTES, "relay session setup").await?;
    if receipt
        .session_ticket
        .as_ref()
        .is_some_and(|ticket| ticket.len() > 4096)
    {
        return Err(SdkError::Deserialization(
            "relay session ticket exceeds 4096 bytes".into(),
        ));
    }
    Ok(receipt)
}

/// Server → Client messages on the v2 WebSocket protocol.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ServerMessage {
    Connected {
        pending_count: u64,
    },
    Message {
        id: i64,
        from: String,
        payload: String,
        msg_type: String,
        receiver_index: Option<u32>,
        #[serde(default)]
        setup_mac: Option<String>,
        ts: String,
    },
    AuthChallenge {
        nonce: String,
    },
    Error {
        message: String,
    },
    BatchComplete {
        count: u64,
        remaining: u64,
    },
}

/// Client → Server messages on the v2 WebSocket protocol.
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientMessage {
    Auth {
        did: String,
        timestamp: String,
        nonce: String,
        signature: String,
        signature_version: String,
    },
    Ack {
        ids: Vec<i64>,
    },
}

// ---------- WS re-auth (scoped format, not shared with HTTP endpoints) ----------

/// Sign a re-auth challenge nonce (matches relay/src/inbox-do.ts handleWsAuth).
///
/// The signed message format:
/// ```text
/// proofnet-ws-reauth-v1
/// did={did}
/// nonce={nonce}
/// timestamp={timestamp}
/// ```
fn sign_reauth_challenge(identity: &SigningIdentity, nonce: &str) -> ClientMessage {
    let did = identity.to_did_key();
    let timestamp = current_unix_ms().to_string();
    let message = format!("proofnet-ws-reauth-v1\ndid={did}\nnonce={nonce}\ntimestamp={timestamp}");
    let signature = identity.sign(message.as_bytes());
    ClientMessage::Auth {
        did,
        timestamp,
        nonce: nonce.to_string(),
        signature: BASE64_STANDARD.encode(signature.to_bytes()),
        signature_version: "1".to_string(),
    }
}

// ---------- Reconnect backoff ----------

/// Exponential backoff with jitter for WS reconnection.
struct Backoff {
    initial: Duration,
    max: Duration,
    current: Duration,
}

impl Backoff {
    fn new() -> Self {
        Self {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(30),
            current: Duration::from_secs(1),
        }
    }

    fn next_delay(&mut self) -> Duration {
        let delay = self.current;
        // Double for next time, capped at max
        self.current = (self.current * 2).min(self.max);
        // ±25% jitter
        let jitter_range = delay.as_millis() as f64 * 0.25;
        let jitter = (rand::random::<f64>() - 0.5) * 2.0 * jitter_range;
        let ms = (delay.as_millis() as f64 + jitter).max(100.0) as u64;
        Duration::from_millis(ms)
    }

    /// Reset backoff to initial delay after a successful connection.
    pub fn reset(&mut self) {
        self.current = self.initial;
    }
}

/// Extract the HTTP/1.1 Host header value from a URL string.
///
/// Includes the port only when it's non-default for the scheme.
fn extract_host_header(url: &str) -> String {
    // Strip scheme
    let after_scheme = if let Some(rest) = url.strip_prefix("wss://") {
        rest
    } else if let Some(rest) = url.strip_prefix("ws://") {
        rest
    } else if let Some(rest) = url.strip_prefix("https://") {
        rest
    } else if let Some(rest) = url.strip_prefix("http://") {
        rest
    } else {
        return String::new();
    };
    // Take host:port portion (before the first '/')
    let authority = after_scheme.split('/').next().unwrap_or("");
    authority.to_string()
}

/// Client-side DID format validation. Fails fast instead of round-tripping
/// to the server with an invalid DID.
fn validate_did(did: &str) -> Result<()> {
    ValidatedPeerDid::parse(did)
        .map(drop)
        .map_err(|e| SdkError::DaemonError(e.to_string()))
}

// ---------- WsRelayClient ----------

/// WebSocket relay client for the Layr0 relay v2 (DO-backed) endpoints.
///
/// Messages are received in real-time via WebSocket and sent via HTTP.
/// Reconnection is automatic. Auth challenges are handled transparently.
pub struct WsRelayClient {
    base_url: String,
    did: String,
    /// Cloned identity for signing — stored as base64 seed for Send + Sync.
    /// Wrapped in `Zeroizing` so the seed is zeroed on drop, matching the
    /// `ZeroizeOnDrop` semantics of the underlying `SigningIdentity`.
    identity_b64: Zeroizing<String>,
    /// Receiver for messages from the background WS reader task.
    rx: mpsc::Receiver<RelayMessage>,
    /// Handle to cancel the background WS task on drop.
    ws_handle: Option<tokio::task::JoinHandle<()>>,
    /// HTTP client for sends, webhook registration, and health checks.
    http: reqwest::Client,
    /// Set by the WS reader task when the relay rejects this client with
    /// `upgrade_required` (HTTP 426/400 on the `/v2/inbox` upgrade); drained by
    /// `recv()` so a deprecated receive-only client gets a typed error instead of
    /// reconnecting forever (GHST-567).
    upgrade_required: Arc<Mutex<Option<UpgradeRequired>>>,
    backpressure: Arc<AtomicBool>,
    mldsa65: Option<Arc<MlDsa65KeyPair>>,
    signature_agent_url: Option<String>,
}

impl WsRelayClient {
    /// Connect to the relay. Verifies connectivity via /health, then opens
    /// a WebSocket to `/v2/inbox` and starts a background reader task.
    ///
    /// Requires HTTPS, or explicit `PROOFNET_ALLOW_INSECURE=1` for development
    /// HTTP (including loopback). HTTP redirects are never followed.
    pub async fn connect(relay_url: &str, identity: &SigningIdentity) -> Result<Self> {
        Ok(Self::connect_mode(relay_url, identity, false).await?.0)
    }

    pub async fn connect_manual(
        relay_url: &str,
        identity: &SigningIdentity,
    ) -> Result<ManualWsRelayClient> {
        let (inner, rx) = Self::connect_mode(relay_url, identity, true).await?;
        Ok(ManualWsRelayClient {
            inner,
            rx: rx.expect("manual receiver"),
        })
    }

    async fn connect_mode(
        relay_url: &str,
        identity: &SigningIdentity,
        manual: bool,
    ) -> Result<(Self, Option<mpsc::Receiver<RelayDelivery>>)> {
        let allow_insecure = crate::env_migration::resolve_allow_insecure()
            .map_err(|e| SdkError::DaemonError(e.to_string()))?;
        Self::connect_mode_with_policy(relay_url, identity, manual, allow_insecure).await
    }

    async fn connect_mode_with_policy(
        relay_url: &str,
        identity: &SigningIdentity,
        manual: bool,
        allow_insecure: bool,
    ) -> Result<(Self, Option<mpsc::Receiver<RelayDelivery>>)> {
        let base_url = crate::transport::relay_base_url(relay_url, allow_insecure)?;

        let did = identity.to_did_key();
        let identity_b64 = Zeroizing::new(identity.signing_key_base64());

        let http = crate::transport::http_client()?;

        // Verify relay is reachable
        let health_url = format!("{base_url}/health");
        let resp = http
            .get(&health_url)
            .send()
            .await
            .map_err(|e| SdkError::DaemonError(format!("relay health check failed: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "relay").await?;
            return Err(SdkError::from_relay_response(
                "relay health check returned",
                status,
                &text,
            ));
        }

        let (tx, rx) = mpsc::channel(256);
        let (ack, ack_rx) = mpsc::channel(16);
        let (sink, manual_rx) = if manual {
            let (tx, rx) = mpsc::channel(256);
            (
                DeliverySink::Manual {
                    tx,
                    ack,
                    outstanding: Arc::new(Mutex::new(HashSet::new())),
                    capacity: Arc::new(Semaphore::new(256)),
                },
                Some(rx),
            )
        } else {
            (DeliverySink::Automatic(tx), None)
        };
        let backpressure = Arc::new(AtomicBool::new(false));
        let reader_backpressure = Arc::clone(&backpressure);

        let upgrade_required: Arc<Mutex<Option<UpgradeRequired>>> = Arc::new(Mutex::new(None));

        let ws_base_url = base_url.clone();
        let ws_did = did.clone();
        let ws_identity_b64 = identity_b64.clone();
        let ws_upgrade = Arc::clone(&upgrade_required);

        let ws_handle = tokio::spawn(async move {
            ws_reader_loop(
                ws_base_url,
                ws_did,
                ws_identity_b64,
                ws_upgrade,
                sink,
                ack_rx,
                reader_backpressure,
            )
            .await;
        });

        Ok((
            Self {
                base_url,
                did,
                identity_b64,
                rx,
                ws_handle: Some(ws_handle),
                http,
                upgrade_required,
                backpressure,
                mldsa65: None,
                signature_agent_url: None,
            },
            manual_rx,
        ))
    }

    /// Attach an ML-DSA-65 signing keypair (and optional `Signature-Agent` JWKS URL)
    /// so outbound authenticated HTTP relay calls include RFC 9421 `sig2` (`ml-dsa-65`)
    /// alongside `sig1` (`ed25519`) and legacy overlap headers (R14 / P2-10).
    pub fn set_mldsa65(
        &mut self,
        keypair: Arc<MlDsa65KeyPair>,
        signature_agent_url: Option<String>,
    ) {
        self.mldsa65 = Some(keypair);
        self.signature_agent_url = signature_agent_url;
    }

    /// Send an encrypted message to another agent via `POST /v2/send`.
    pub async fn send(
        &self,
        to_did: &str,
        payload: &EncryptedPayload,
        msg_type: &str,
    ) -> Result<()> {
        validate_did(to_did)?;
        let identity = SigningIdentity::from_base64(&self.identity_b64)
            .map_err(|e| SdkError::DaemonError(format!("identity restore: {e}")))?;
        let target = "/v2/send";
        let body = serde_json::json!({
            "from": self.did,
            "to": to_did,
            "payload": BASE64_STANDARD.encode(payload.as_bytes()),
            "type": msg_type,
        });
        let body_str =
            serde_json::to_string(&body).map_err(|e| SdkError::Serialization(e.to_string()))?;

        let url = format!("{}{}", self.base_url, target);
        let (headers, rfc9421) = sign_request_overlap(
            &identity,
            self.mldsa65.as_deref(),
            "relay",
            "POST",
            &url,
            target,
            &body_str,
            self.signature_agent_url.as_deref(),
        );

        let mut req = self
            .http
            .post(&url)
            .header("X-ProofNet-DID", &headers.did)
            .header("X-ProofNet-Timestamp", &headers.timestamp)
            .header("X-ProofNet-Nonce", &headers.nonce)
            .header("X-ProofNet-Signature", &headers.signature_b64)
            .header("X-ProofNet-Signature-Version", "1")
            .header("Content-Type", "application/json");
        if let Some(h) = rfc9421 {
            req = req
                .header("Content-Digest", &h.content_digest)
                .header("Date", &h.date)
                .header("Signature-Input", &h.signature_input)
                .header("Signature", &h.signature);
            if let Some(agent) = h.signature_agent {
                req = req.header("Signature-Agent", agent);
            }
        }
        let resp = req
            .body(body_str)
            .send()
            .await
            .map_err(|e| SdkError::DaemonError(format!("relay send: {e}")))?;

        read_send_response(resp, "relay send").await?;
        Ok(())
    }

    ///
    /// Returns the relay response including an optional session ticket. Callers
    /// should store `session_ticket` per-pair and pass it back on subsequent
    /// calls to skip rate limiting on reconnection.
    pub async fn send_session_setup(
        &self,
        to_did: &str,
        receiver_index: u32,
        setup_mac: &str,
        setup_payload: &[u8],
        session_ticket: Option<&str>,
    ) -> Result<SendResponse> {
        validate_did(to_did)?;
        let identity = SigningIdentity::from_base64(&self.identity_b64)
            .map_err(|e| SdkError::DaemonError(format!("identity restore: {e}")))?;
        let target = "/v2/send";
        let mut body = serde_json::json!({
            "from": self.did,
            "to": to_did,
            "payload": BASE64_STANDARD.encode(setup_payload),
            "type": "session_setup",
            "receiver_index": receiver_index,
            "setup_mac": setup_mac,
        });
        if let Some(ticket) = session_ticket {
            body["session_ticket"] = serde_json::Value::String(ticket.to_string());
        }
        let body_str =
            serde_json::to_string(&body).map_err(|e| SdkError::Serialization(e.to_string()))?;

        let url = format!("{}{}", self.base_url, target);
        let (headers, rfc9421) = sign_request_overlap(
            &identity,
            self.mldsa65.as_deref(),
            "relay",
            "POST",
            &url,
            target,
            &body_str,
            self.signature_agent_url.as_deref(),
        );

        let mut req = self
            .http
            .post(&url)
            .header("X-ProofNet-DID", &headers.did)
            .header("X-ProofNet-Timestamp", &headers.timestamp)
            .header("X-ProofNet-Nonce", &headers.nonce)
            .header("X-ProofNet-Signature", &headers.signature_b64)
            .header("X-ProofNet-Signature-Version", "1")
            .header("Content-Type", "application/json");
        if let Some(h) = rfc9421 {
            req = req
                .header("Content-Digest", &h.content_digest)
                .header("Date", &h.date)
                .header("Signature-Input", &h.signature_input)
                .header("Signature", &h.signature);
            if let Some(agent) = h.signature_agent {
                req = req.header("Signature-Agent", agent);
            }
        }
        let resp = req
            .body(body_str)
            .send()
            .await
            .map_err(|e| SdkError::DaemonError(format!("relay session_setup: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "relay").await?;
            return Err(SdkError::from_relay_response(
                "relay session_setup",
                status,
                &text,
            ));
        }
        read_session_setup_response(resp).await
    }

    /// Receive the next message from the relay. Blocks until a message arrives.
    ///
    /// If the relay deprecated this client (`upgrade_required` on the `/v2/inbox`
    /// upgrade), the reader task stops reconnecting and this returns a typed
    /// [`SdkError::UpgradeRequired`] instead of blocking forever (GHST-567).
    pub async fn recv(&mut self) -> Result<RelayMessage> {
        match self.rx.recv().await {
            Some(msg) => Ok(msg),
            None => Err(SdkError::relay_channel_closed(
                self.upgrade_required.lock().take(),
                "relay WebSocket task stopped",
            )),
        }
    }

    fn closed_error(&self) -> SdkError {
        if self.backpressure.load(Ordering::Acquire) {
            SdkError::Backpressure
        } else {
            SdkError::relay_channel_closed(
                self.upgrade_required.lock().take(),
                "relay WebSocket task stopped",
            )
        }
    }

    /// Try to receive a message without blocking.
    ///
    /// Tri-state (round-2 review I2): `Ok(Some(msg))` — a message was queued;
    /// `Ok(None)` — the queue is empty but the reader is alive; `Err(..)` —
    /// the relay WebSocket task has stopped and no further messages will ever
    /// arrive. Callers must not treat `Err` as "empty": a dead reader that
    /// looks like an idle queue silently converts relay death into success.
    pub fn try_recv(&mut self) -> Result<Option<RelayMessage>> {
        use tokio::sync::mpsc::error::TryRecvError;
        match self.rx.try_recv() {
            Ok(msg) => Ok(Some(msg)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(SdkError::relay_channel_closed(
                self.upgrade_required.lock().take(),
                "relay WebSocket task stopped",
            )),
        }
    }

    /// Register a webhook URL so the relay pushes messages in addition to WS.
    pub async fn register_webhook(&self, url: &str, secret: Option<&str>) -> Result<()> {
        let identity = SigningIdentity::from_base64(&self.identity_b64)
            .map_err(|e| SdkError::DaemonError(format!("identity restore: {e}")))?;
        let target = "/v2/webhooks";
        let body = serde_json::json!({
            "url": url,
            "secret": secret,
        });
        let body_str =
            serde_json::to_string(&body).map_err(|e| SdkError::Serialization(e.to_string()))?;

        let relay_url = format!("{}{}", self.base_url, target);
        let (headers, rfc9421) = sign_request_overlap(
            &identity,
            self.mldsa65.as_deref(),
            "relay",
            "POST",
            &relay_url,
            target,
            &body_str,
            self.signature_agent_url.as_deref(),
        );

        let mut req = self
            .http
            .post(&relay_url)
            .header("X-ProofNet-DID", &headers.did)
            .header("X-ProofNet-Timestamp", &headers.timestamp)
            .header("X-ProofNet-Nonce", &headers.nonce)
            .header("X-ProofNet-Signature", &headers.signature_b64)
            .header("X-ProofNet-Signature-Version", "1")
            .header("Content-Type", "application/json");
        if let Some(h) = rfc9421 {
            req = req
                .header("Content-Digest", &h.content_digest)
                .header("Date", &h.date)
                .header("Signature-Input", &h.signature_input)
                .header("Signature", &h.signature);
            if let Some(agent) = h.signature_agent {
                req = req.header("Signature-Agent", agent);
            }
        }
        let resp = req
            .body(body_str)
            .send()
            .await
            .map_err(|e| SdkError::DaemonError(format!("webhook register: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "relay").await?;
            return Err(SdkError::from_relay_response(
                "webhook register",
                status,
                &text,
            ));
        }
        Ok(())
    }

    /// The DID of this relay client.
    pub fn did(&self) -> &str {
        &self.did
    }
}

impl Drop for WsRelayClient {
    fn drop(&mut self) {
        if let Some(handle) = self.ws_handle.take() {
            handle.abort();
        }
    }
}

// ---------- Background WS reader with reconnection ----------

/// Background task: connect WS, read messages, handle auth challenges,
/// send acks, reconnect on failure.
async fn ws_reader_loop(
    base_url: String,
    did: String,
    identity_b64: Zeroizing<String>,
    upgrade_required: Arc<Mutex<Option<UpgradeRequired>>>,
    sink: DeliverySink,
    mut ack_rx: mpsc::Receiver<AckCommand>,
    backpressure: Arc<AtomicBool>,
) {
    let mut backoff = Backoff::new();

    loop {
        match ws_session(
            &base_url,
            &did,
            &identity_b64,
            &upgrade_required,
            &sink,
            &mut ack_rx,
        )
        .await
        {
            Ok(()) => {
                // Clean close — connection was healthy; reset backoff.
                tracing::info!("relay WebSocket closed cleanly, reconnecting");
                backoff.reset();
            }
            Err(e) => {
                if e == BACKPRESSURE && sink.manual() {
                    // Manual delivery leases can represent unresolved ACK
                    // outcomes; preserve their explicit terminal behavior.
                    backpressure.store(true, Ordering::Release);
                    return;
                }
                // Automatic overflow did not enqueue or ACK the triggering
                // delivery. Keep the consumer channel alive and reconnect with
                // normal backoff so the relay can redeliver once it drains.
                tracing::warn!("relay WebSocket error: {e}, reconnecting");
            }
        }

        // Terminal: the relay rejected this client as too old. Reconnecting will
        // never succeed, so stop and let `recv()` surface the typed error (GHST-567).
        if upgrade_required.lock().is_some() {
            tracing::warn!("relay requires a client upgrade; stopping reconnect loop");
            return; // drops tx → channel closes → recv() surfaces UpgradeRequired
        }

        // If the receiver is dropped, stop reconnecting.
        if sink.closed() {
            tracing::debug!("relay message channel closed, stopping reconnect loop");
            return;
        }

        let delay = backoff.next_delay();
        tracing::info!(delay_ms = delay.as_millis(), "backoff before reconnect");
        tokio::time::sleep(delay).await;
    }
}

/// Run a single WebSocket session. Returns when the connection drops.
async fn ws_session(
    base_url: &str,
    did: &str,
    identity_b64: &str,
    upgrade_required: &Arc<Mutex<Option<UpgradeRequired>>>,
    sink: &DeliverySink,
    ack_rx: &mut mpsc::Receiver<AckCommand>,
) -> std::result::Result<(), String> {
    let identity =
        SigningIdentity::from_base64(identity_b64).map_err(|e| format!("identity restore: {e}"))?;

    // Build authenticated WS upgrade request.
    // The relay Worker verifies these headers before forwarding to InboxDO.
    let target = format!("/v2/inbox?did={did}");
    let full_http_url = format!("{base_url}{target}");
    let (headers, rfc9421) = sign_request_overlap(
        &identity,
        None,
        "relay",
        "GET",
        &full_http_url,
        &target,
        "",
        None,
    );

    // Convert https:// → wss:// for the WS URL
    let ws_base = if base_url.starts_with("https://") {
        base_url.replacen("https://", "wss://", 1)
    } else if base_url.starts_with("http://") {
        base_url.replacen("http://", "ws://", 1)
    } else {
        return Err(format!("unsupported relay URL scheme: {base_url}"));
    };
    let ws_url = format!("{ws_base}{target}");

    // Extract the host from the WS URL for the mandatory HTTP/1.1 Host header.
    // Without it, proxies (including Cloudflare) may reject the upgrade request.
    let host = extract_host_header(&ws_url);

    let mut builder = WsRequest::builder()
        .uri(&ws_url)
        .header("Host", &host)
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .header("Sec-WebSocket-Version", "13")
        .header("X-ProofNet-DID", &headers.did)
        .header("X-ProofNet-Timestamp", &headers.timestamp)
        .header("X-ProofNet-Nonce", &headers.nonce)
        .header("X-ProofNet-Signature", &headers.signature_b64)
        .header("X-ProofNet-Signature-Version", "1");
    if let Some(h) = rfc9421 {
        builder = builder
            .header("Content-Digest", &h.content_digest)
            .header("Date", &h.date)
            .header("Signature-Input", &h.signature_input)
            .header("Signature", &h.signature);
    }
    let request = builder
        .body(())
        .map_err(|e| format!("ws request build: {e}"))?;

    let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_RELAY_WS_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_RELAY_WS_MESSAGE_BYTES));
    crate::transport::install_pq_tls_provider();
    let (ws_stream, _response) =
        match tokio_tungstenite::connect_async_with_config(request, Some(config), false).await {
            Ok(pair) => pair,
            Err(e) => {
                if let tokio_tungstenite::tungstenite::Error::Http(resp) = &e {
                    let status = resp.status().as_u16();
                    let body = resp
                        .body()
                        .as_ref()
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                        .unwrap_or_default();
                    if let SdkError::UpgradeRequired(u) =
                        SdkError::from_relay_response("relay ws upgrade", status, &body)
                    {
                        tracing::warn!("relay ws upgrade rejected: {u}");
                        *upgrade_required.lock() = Some(u);
                        return Err("relay requires a client upgrade".to_string());
                    }
                }
                return Err(format!("ws connect: {e}"));
            }
        };

    let (mut ws_write, mut ws_read) = ws_stream.split();
    let mut pending_acks: Vec<i64> = Vec::new();

    tracing::info!("relay WebSocket connected");

    // Ack flush interval: accumulate acks and flush in batches rather than
    // sending one ack per message. During burst delivery (e.g. 50 pending
    // messages on connect), this reduces frame count from 2N to ~N+1.
    let mut ack_flush = tokio::time::interval(Duration::from_millis(100));
    ack_flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the immediate first tick
    ack_flush.tick().await;

    // Client-side keepalive: Cloudflare's WebSocket proxy has a 100s idle
    // timeout. Sending a ping every 30s keeps the connection alive through
    // intermediaries without waiting for server-side pings.
    let mut keepalive = tokio::time::interval(Duration::from_secs(30));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await; // skip first tick

    // Process messages until the connection drops
    loop {
        tokio::select! {
            frame = ws_read.next() => {
                let frame = match frame {
                    Some(Ok(f)) => f,
                    Some(Err(e)) => return Err(format!("ws read: {e}")),
                    None => {
                        // Clean close — flush any remaining acks
                        flush_acks(&mut ws_write, &mut pending_acks).await?;
                        return Ok(());
                    }
                };

                let text = match frame {
                    WsMessage::Text(t) => t,
                    WsMessage::Close(_) => {
                        flush_acks(&mut ws_write, &mut pending_acks).await?;
                        return Ok(());
                    }
                    WsMessage::Ping(data) => {
                        // A failed pong write means the socket is dead — end
                        // this session so the reconnect loop takes over (and,
                        // if terminal, `try_recv`'s channel-closed error
                        // surfaces the death) instead of idling half-open.
                        if let Err(e) = ws_write.send(WsMessage::Pong(data)).await {
                            tracing::warn!("relay ws: pong write failed, connection dead: {e}");
                            return Err(format!("ws pong write: {e}"));
                        }
                        continue;
                    }
                    _ => continue,
                };

                let server_msg: ServerMessage = match serde_json::from_str(&text) {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::warn!("relay ws: unparseable message: {e}");
                        continue;
                    }
                };

                match server_msg {
                    ServerMessage::Connected { pending_count } => {
                        tracing::info!(pending_count, "relay ws: connected with pending messages");
                    }
                    ServerMessage::Message {
                        id,
                        from,
                        payload,
                        msg_type,
                        receiver_index,
                        setup_mac,
                        ts,
                    } => {
                        let relay_msg = RelayMessage {
                            from,
                            payload,
                            msg_type,
                            receiver_index,
                            ts: Some(ts),
                            id: Some(id),
                            setup_mac,
                        };
                        if sink.deliver(relay_msg)? { pending_acks.push(id); }
                    }
                    ServerMessage::AuthChallenge { nonce } => {
                        tracing::debug!("relay ws: auth challenge received, signing");
                        let auth_msg = sign_reauth_challenge(&identity, &nonce);
                        let auth_json = serde_json::to_string(&auth_msg)
                            .map_err(|e| format!("auth serialize: {e}"))?;
                        ws_write
                            .send(WsMessage::Text(auth_json.into()))
                            .await
                            .map_err(|e| format!("auth send: {e}"))?;
                    }
                    ServerMessage::Error { message } => {
                        tracing::warn!("relay ws error: {message}");
                    }
                    ServerMessage::BatchComplete { count, remaining } => {
                        tracing::debug!(count, remaining, "relay ws: batch complete");
                    }
                }
            }
            command = ack_rx.recv(), if sink.manual() => {
                if let Some(command) = command {
                    let text = serde_json::to_string(&ClientMessage::Ack { ids: vec![command.lease.id] })
                        .map_err(|_| "ACK encoding failed".to_string())?;
                    let submitted = tokio::time::timeout(Duration::from_secs(10), ws_write.send(WsMessage::Text(text.into()))).await;
                    let success = matches!(submitted, Ok(Ok(())));
                    let _ = command.result.send(if success { Ok(()) } else { Err("relay ACK submission uncertain") });
                    if !success { return Err("relay ACK submission uncertain".into()); }
                }
            }
            _ = ack_flush.tick(), if !pending_acks.is_empty() => {
                flush_acks(&mut ws_write, &mut pending_acks).await?;
            }
            _ = keepalive.tick() => {
                // Send a ping frame to keep the connection alive through
                // proxies with idle timeouts (Cloudflare: 100s default).
                // A failed write means the socket is dead — end the session
                // so the reconnect loop (and, if terminal, the tri-state
                // `try_recv` channel-closed error) engages rather than
                // leaving a half-open connection that looks idle.
                if let Err(e) = ws_write.send(WsMessage::Ping(vec![].into())).await {
                    tracing::warn!("relay ws: keepalive ping write failed, connection dead: {e}");
                    return Err(format!("ws keepalive ping write: {e}"));
                }
            }
        }
    }
}

/// Flush accumulated message acks to the server.
async fn flush_acks(
    ws_write: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        WsMessage,
    >,
    pending_acks: &mut Vec<i64>,
) -> std::result::Result<(), String> {
    if pending_acks.is_empty() {
        return Ok(());
    }
    let ack = ClientMessage::Ack {
        ids: std::mem::take(pending_acks),
    };
    let ack_json = serde_json::to_string(&ack).map_err(|e| format!("ack serialize: {e}"))?;
    use futures_util::SinkExt;
    ws_write
        .send(WsMessage::Text(ack_json.into()))
        .await
        .map_err(|e| format!("ack send: {e}"))?;
    Ok(())
}

#[cfg(test)]
#[path = "ws_relay/size_tests.rs"]
mod size_tests;

// ---------- Tests ----------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signed_request::hex_sha256;

    #[test]
    fn sign_request_produces_valid_headers() {
        let id = SigningIdentity::generate();
        let headers = sign_request(&id, "relay", "GET", "/v2/messages?did=did:key:z123", "");
        assert_eq!(headers.did, id.to_did_key());
        assert!(!headers.timestamp.is_empty());
        assert!(!headers.nonce.is_empty());
        // Signature should be 64 bytes = 88 chars base64
        let sig_bytes = BASE64_STANDARD.decode(&headers.signature_b64).unwrap();
        assert_eq!(sig_bytes.len(), 64);
    }

    #[test]
    fn sign_request_uses_v1_format() {
        let id = SigningIdentity::generate();
        let h1 = sign_request(&id, "relay", "POST", "/v2/send", "body-a");
        let h2 = sign_request(&id, "relay", "POST", "/v2/send", "body-b");
        // Different bodies should produce different signatures
        assert_ne!(h1.signature_b64, h2.signature_b64);
    }

    #[test]
    fn hex_sha256_matches_known() {
        let hash = hex_sha256(b"");
        assert_eq!(
            hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sign_reauth_challenge_produces_valid_auth_message() {
        let id = SigningIdentity::generate();
        let nonce = "test-challenge-nonce-base64==";
        let msg = sign_reauth_challenge(&id, nonce);
        match msg {
            ClientMessage::Auth {
                did,
                timestamp,
                nonce: n,
                signature,
                signature_version,
            } => {
                assert_eq!(did, id.to_did_key());
                assert!(!timestamp.is_empty());
                assert_eq!(n, nonce);
                assert!(!signature.is_empty());
                assert_eq!(signature_version, "1");

                // Verify signature is valid Ed25519
                let sig_bytes = BASE64_STANDARD.decode(&signature).unwrap();
                assert_eq!(sig_bytes.len(), 64);
            }
            _ => panic!("expected Auth message"),
        }
    }

    #[test]
    fn backoff_increases_exponentially() {
        let mut b = Backoff::new();
        let _d1 = b.next_delay();
        let d2 = b.next_delay();
        let d3 = b.next_delay();
        // Each delay should be roughly double the previous (±25% jitter)
        assert!(d2 > Duration::from_millis(500)); // at least ~1s (2s base - 50% jitter)
        assert!(d3 > Duration::from_millis(1000)); // at least ~2s (4s base - 50% jitter)
    }

    #[test]
    fn backoff_caps_at_max() {
        let mut b = Backoff::new();
        // Exhaust the backoff to max
        for _ in 0..20 {
            let _ = b.next_delay();
        }
        let d = b.next_delay();
        // Should be around 30s ± jitter
        assert!(d <= Duration::from_secs(38));
        assert!(d >= Duration::from_secs(22));
    }

    #[test]
    fn backoff_resets() {
        let mut b = Backoff::new();
        for _ in 0..10 {
            let _ = b.next_delay();
        }
        b.reset();
        let d = b.next_delay();
        // After reset, should be back near 1s
        assert!(d < Duration::from_secs(2));
    }

    #[test]
    fn server_message_connected_deserializes() {
        let json = r#"{"type":"connected","pending_count":5}"#;
        let msg: ServerMessage = serde_json::from_str(json).unwrap();
        match msg {
            ServerMessage::Connected { pending_count } => assert_eq!(pending_count, 5),
            other => panic!("expected Connected, got {other:?}"),
        }
    }

    #[test]
    fn server_message_message_deserializes() {
        let json = r#"{"type":"message","id":42,"from":"did:key:zAlice","payload":"cGF5bG9hZA==","msg_type":"message","receiver_index":null,"ts":"2026-04-29T00:00:00.000Z"}"#;
        let msg: ServerMessage = serde_json::from_str(json).unwrap();
        match msg {
            ServerMessage::Message {
                id,
                from,
                payload,
                msg_type,
                receiver_index,
                setup_mac,
                ts,
            } => {
                assert_eq!(id, 42);
                assert_eq!(from, "did:key:zAlice");
                assert_eq!(payload, "cGF5bG9hZA==");
                assert_eq!(msg_type, "message");
                assert!(receiver_index.is_none());
                assert_eq!(setup_mac, None);
                assert!(!ts.is_empty());
            }
            other => panic!("expected Message, got {other:?}"),
        }
    }

    #[test]
    fn server_message_with_setup_mac_deserializes() {
        let json = r#"{"type":"message","id":42,"from":"did:key:zAlice","payload":"cGF5bG9hZA==","msg_type":"session_setup","receiver_index":7,"setup_mac":"bWFj","ts":"2026-04-29T00:00:00.000Z"}"#;
        let msg: ServerMessage = serde_json::from_str(json).unwrap();
        match msg {
            ServerMessage::Message {
                receiver_index,
                setup_mac,
                ..
            } => {
                assert_eq!(receiver_index, Some(7));
                assert_eq!(setup_mac.as_deref(), Some("bWFj"));
            }
            other => panic!("expected Message, got {other:?}"),
        }
    }

    #[test]
    fn relay_message_with_setup_mac_deserializes() {
        let json = r#"{"from":"did:key:zAlice","payload":"cGF5bG9hZA==","msg_type":"session_setup","receiver_index":7,"setup_mac":"bWFj","ts":"2026-04-29T00:00:00.000Z","id":42}"#;
        let msg: RelayMessage = serde_json::from_str(json).unwrap();
        assert_eq!(msg.setup_mac.as_deref(), Some("bWFj"));
        assert_eq!(msg.receiver_index, Some(7));
    }

    #[test]
    fn relay_message_without_setup_mac_deserializes() {
        let json = r#"{"from":"did:key:zAlice","payload":"cGF5bG9hZA==","msg_type":"session_setup","receiver_index":7,"ts":"2026-04-29T00:00:00.000Z","id":42}"#;
        let msg: RelayMessage = serde_json::from_str(json).unwrap();
        assert_eq!(msg.setup_mac, None);
        assert_eq!(msg.receiver_index, Some(7));
    }

    #[test]
    fn send_session_setup_body_includes_setup_mac() {
        let body = serde_json::json!({
            "from": "did:key:zSender",
            "to": "did:key:zRecipient",
            "payload": BASE64_STANDARD.encode([]),
            "type": "session_setup",
            "receiver_index": 7,
            "setup_mac": "bWFj",
        });
        let parsed: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&body).unwrap()).unwrap();
        assert_eq!(parsed["type"], "session_setup");
        assert_eq!(parsed["receiver_index"], 7);
        assert_eq!(parsed["setup_mac"], "bWFj");
    }

    #[test]
    fn server_message_auth_challenge_deserializes() {
        let json = r#"{"type":"auth_challenge","nonce":"dGVzdG5vbmNl"}"#;
        let msg: ServerMessage = serde_json::from_str(json).unwrap();
        match msg {
            ServerMessage::AuthChallenge { nonce } => assert_eq!(nonce, "dGVzdG5vbmNl"),
            other => panic!("expected AuthChallenge, got {other:?}"),
        }
    }

    #[test]
    fn server_message_batch_complete_deserializes() {
        let json = r#"{"type":"batch_complete","count":50,"remaining":150}"#;
        let msg: ServerMessage = serde_json::from_str(json).unwrap();
        match msg {
            ServerMessage::BatchComplete { count, remaining } => {
                assert_eq!(count, 50);
                assert_eq!(remaining, 150);
            }
            other => panic!("expected BatchComplete, got {other:?}"),
        }
    }

    #[test]
    fn server_message_error_deserializes() {
        let json = r#"{"type":"error","message":"something went wrong"}"#;
        let msg: ServerMessage = serde_json::from_str(json).unwrap();
        match msg {
            ServerMessage::Error { message } => assert_eq!(message, "something went wrong"),
            other => panic!("expected Error, got {other:?}"),
        }
    }

    #[test]
    fn client_message_ack_serializes() {
        let msg = ClientMessage::Ack { ids: vec![1, 2, 3] };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["type"], "ack");
        assert_eq!(parsed["ids"], serde_json::json!([1, 2, 3]));
    }

    #[test]
    fn client_message_auth_serializes() {
        let msg = ClientMessage::Auth {
            did: "did:key:zTest".into(),
            timestamp: "1234567890123".into(),
            nonce: "test-nonce".into(),
            signature: "dGVzdHNpZw==".into(),
            signature_version: "1".into(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["type"], "auth");
        assert_eq!(parsed["did"], "did:key:zTest");
        assert_eq!(parsed["signature_version"], "1");
    }

    #[test]
    fn send_response_with_ticket_deserializes() {
        let json = r#"{"ok":true,"id":42,"session_ticket":"eyJ2ZXJzaW9uIjoxfQ.abcdef0123456789"}"#;
        let resp: SendResponse = serde_json::from_str(json).unwrap();
        assert!(resp.ok);
        assert_eq!(resp.id, Some(42));
        assert_eq!(
            resp.session_ticket.as_deref(),
            Some("eyJ2ZXJzaW9uIjoxfQ.abcdef0123456789")
        );
    }

    #[test]
    fn send_response_without_ticket_deserializes() {
        let json = r#"{"ok":true,"id":7}"#;
        let resp: SendResponse = serde_json::from_str(json).unwrap();
        assert!(resp.ok);
        assert_eq!(resp.id, Some(7));
        assert_eq!(resp.session_ticket, None);
    }

    #[test]
    fn send_response_with_null_ticket_deserializes() {
        let json = r#"{"ok":true,"id":null,"session_ticket":null}"#;
        let resp: SendResponse = serde_json::from_str(json).unwrap();
        assert!(resp.ok);
        assert_eq!(resp.id, None);
        assert_eq!(resp.session_ticket, None);
    }

    #[test]
    fn send_response_ignores_extra_fields() {
        let json = r#"{"ok":true,"id":1,"session_ticket":"abc.def","extra_field":42}"#;
        let resp: SendResponse = serde_json::from_str(json).unwrap();
        assert!(resp.ok);
        assert_eq!(resp.session_ticket.as_deref(), Some("abc.def"));
    }
    #[tokio::test]
    async fn send_receipt_requires_successful_storage_and_bounds_the_body() {
        use tokio_tungstenite::tungstenite::http::Response;
        for body in [
            br#"{"ok":false,"id":null}"#.as_slice(),
            br#"{"ok":true,"id":0}"#.as_slice(),
            br#"{"ok":true}"#.as_slice(),
            b"not JSON",
        ] {
            let response: reqwest::Response = Response::builder()
                .status(200)
                .body(body.to_vec())
                .unwrap()
                .into();
            assert!(read_send_response(response, "synthetic send")
                .await
                .is_err());
        }
        let response: reqwest::Response = Response::builder()
            .status(200)
            .body(br#"{"ok":true,"id":17}"#.to_vec())
            .unwrap()
            .into();
        assert_eq!(
            read_send_response(response, "synthetic send")
                .await
                .unwrap()
                .id,
            Some(17)
        );
        let response: reqwest::Response = Response::builder()
            .status(200)
            .body(vec![b' '; 65_537])
            .unwrap()
            .into();
        assert!(read_send_response(response, "synthetic send")
            .await
            .is_err());
        let response: reqwest::Response = Response::builder()
            .status(426)
            .body(br#"{"error":"upgrade_required","min_version":2}"#.to_vec())
            .unwrap()
            .into();
        assert!(matches!(
            read_send_response(response, "synthetic send").await,
            Err(SdkError::UpgradeRequired(_))
        ));
    }
    fn synthetic_message(id: i64) -> RelayMessage {
        RelayMessage {
            from: "did:key:zSyntheticForeign".into(),
            payload: "synthetic".into(),
            msg_type: "message".into(),
            receiver_index: None,
            setup_mac: None,
            ts: None,
            id: Some(id),
        }
    }
    fn manual_sink(
        capacity: usize,
    ) -> (
        DeliverySink,
        mpsc::Receiver<RelayDelivery>,
        mpsc::Receiver<AckCommand>,
        Arc<Semaphore>,
    ) {
        let (tx, rx) = mpsc::channel(capacity);
        let (ack, ack_rx) = mpsc::channel(1);
        let permits = Arc::new(Semaphore::new(capacity));
        (
            DeliverySink::Manual {
                tx,
                ack,
                outstanding: Arc::new(Mutex::new(HashSet::new())),
                capacity: Arc::clone(&permits),
            },
            rx,
            ack_rx,
            permits,
        )
    }
    #[tokio::test]
    async fn terminal_backpressure_never_exposes_buffered_or_new_manual_receipts() {
        for buffered in [true, false] {
            let (sink, rx, mut ack_rx, permits) = manual_sink(1);
            let (_, auto_rx) = mpsc::channel(1);
            let fault = Arc::new(AtomicBool::new(false));
            let mut client = ManualWsRelayClient {
                inner: WsRelayClient {
                    base_url: "http://synthetic.invalid".into(),
                    did: "synthetic".into(),
                    identity_b64: Zeroizing::new(String::new()),
                    rx: auto_rx,
                    ws_handle: None,
                    http: {
                        crate::transport::install_pq_tls_provider();
                        reqwest::Client::new()
                    },
                    upgrade_required: Arc::new(Mutex::new(None)),
                    backpressure: Arc::clone(&fault),
                    mldsa65: None,
                    signature_agent_url: None,
                },
                rx,
            };
            if buffered {
                sink.deliver(synthetic_message(61)).unwrap();
                fault.store(true, Ordering::Release);
                assert!(matches!(client.recv().await, Err(SdkError::Backpressure)));
                assert_eq!(permits.available_permits(), 0);
            } else {
                let waiting = tokio::spawn(async move { client.recv().await });
                tokio::task::yield_now().await;
                sink.deliver(synthetic_message(62)).unwrap();
                fault.store(true, Ordering::Release);
                assert!(matches!(
                    waiting.await.unwrap(),
                    Err(SdkError::Backpressure)
                ));
                assert_eq!(permits.available_permits(), 1);
                assert!(ack_rx.try_recv().is_err());
                continue;
            }
            drop(client);
            assert_eq!(permits.available_permits(), 1);
            assert!(ack_rx.try_recv().is_err());
        }
    }
    #[tokio::test]
    async fn dropped_or_duplicate_manual_deliveries_never_ack_and_release_capacity() {
        let (sink, mut rx, mut ack_rx, permits) = manual_sink(1);
        assert!(!sink.deliver(synthetic_message(41)).unwrap());
        assert!(!sink.deliver(synthetic_message(41)).unwrap());
        let delivery = rx.recv().await.unwrap();
        assert!(rx.try_recv().is_err());
        assert_eq!(permits.available_permits(), 0);
        assert!(ack_rx.try_recv().is_err());
        drop(delivery);
        assert_eq!(permits.available_permits(), 1);
        assert!(ack_rx.try_recv().is_err());
        assert!(!sink.deliver(synthetic_message(41)).unwrap());
    }
    #[tokio::test]
    async fn canceled_ack_waiter_does_not_release_a_queued_commands_lease() {
        let (sink, mut rx, mut ack_rx, permits) = manual_sink(1);
        sink.deliver(synthetic_message(51)).unwrap();
        let delivery = rx.recv().await.unwrap();
        let waiter = tokio::spawn(delivery.acknowledge());
        let command = ack_rx.recv().await.unwrap();
        waiter.abort();
        let _ = waiter.await;
        assert_eq!(permits.available_permits(), 0);
        assert_eq!(
            sink.deliver(synthetic_message(52)).unwrap_err(),
            BACKPRESSURE
        );
        drop(command);
        assert_eq!(permits.available_permits(), 1);
        assert!(!sink.deliver(synthetic_message(52)).unwrap());
    }
    #[tokio::test]
    async fn manual_socket_retains_messages_and_handles_auth_with_full_consumer_queue() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback required, never skip");
        let address = listener.local_addr().unwrap();
        let (events_tx, mut events) = mpsc::channel(8);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            for id in [41, 42, 41] {
                let text=serde_json::json!({"type":"message","id":id,"from":"did:key:zSyntheticForeign","payload":"synthetic","msg_type":"message","receiver_index":null,"ts":"synthetic"}).to_string();
                socket.send(WsMessage::Text(text.into())).await.unwrap();
            }
            socket
                .send(WsMessage::Text(
                    r#"{"type":"auth_challenge","nonce":"synthetic_challenge"}"#.into(),
                ))
                .await
                .unwrap();
            while let Some(Ok(WsMessage::Text(text))) = socket.next().await {
                let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                events_tx.send(value).await.unwrap();
            }
        });
        let (sink, mut rx, mut ack_rx, permits) = manual_sink(2);
        let identity = SigningIdentity::generate();
        let did = identity.to_did_key();
        let secret = Zeroizing::new(identity.signing_key_base64());
        let upgrade = Arc::new(Mutex::new(None));
        let reader = tokio::spawn(async move {
            ws_session(
                &format!("http://{address}"),
                &did,
                &secret,
                &upgrade,
                &sink,
                &mut ack_rx,
            )
            .await
        });
        let auth = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(auth["type"], "auth");
        assert_eq!(permits.available_permits(), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), events.recv())
                .await
                .is_err()
        );
        let first = rx.recv().await.unwrap();
        let second = rx.recv().await.unwrap();
        assert_eq!(first.message().id, Some(41));
        assert_eq!(second.message().id, Some(42));
        assert!(rx.try_recv().is_err());
        drop(first);
        second.acknowledge().await.unwrap();
        let ack = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ack, serde_json::json!({"type":"ack","ids":[42]}));
        assert_eq!(permits.available_permits(), 2);
        reader.abort();
        server.abort();
    }
}

#[cfg(test)]
mod transport_tests;

#[cfg(test)]
mod response_bounds_tests {
    use super::*;
    use crate::transport::test_support::ResponseServer;

    #[tokio::test]
    async fn active_health_and_setup_bound_declared_and_chunked_bodies() {
        let identity = SigningIdentity::generate();
        for chunked in [false, true] {
            let server = ResponseServer::new(500, vec![b'x'; 65_537], chunked).await;
            let error =
                match WsRelayClient::connect_mode_with_policy(&server.url, &identity, false, true)
                    .await
                {
                    Ok(_) => panic!("oversized health response accepted"),
                    Err(error) => error,
                };
            assert!(error.to_string().contains("exceeds"));
            let server = ResponseServer::new(200, vec![b' '; 65_537], chunked).await;
            let response = crate::transport::http_client()
                .unwrap()
                .get(&server.url)
                .send()
                .await
                .unwrap();
            assert!(read_session_setup_response(response)
                .await
                .unwrap_err()
                .to_string()
                .contains("exceeds"));
        }
    }

    #[tokio::test]
    async fn setup_ticket_limit_accepts_boundary_and_rejects_overflow() {
        for length in [4096, 4097] {
            let body = serde_json::to_vec(
                &serde_json::json!({"ok":true,"id":17,"session_ticket":"x".repeat(length)}),
            )
            .unwrap();
            let server = ResponseServer::new(200, body, true).await;
            let response = crate::transport::http_client()
                .unwrap()
                .get(&server.url)
                .send()
                .await
                .unwrap();
            let result = read_session_setup_response(response).await;
            if length == 4096 {
                assert_eq!(result.unwrap().session_ticket.unwrap().len(), length);
            } else {
                assert!(result.unwrap_err().to_string().contains("ticket exceeds"));
            }
        }
    }
}

#[cfg(test)]
mod automatic_overflow_tests {
    use super::*;

    fn delivery(id: i64) -> WsMessage {
        WsMessage::Text(serde_json::json!({"type":"message","id":id,"from":"did:key:fixture","payload":"x","msg_type":"message","receiver_index":null,"ts":"fixture"}).to_string().into())
    }

    #[tokio::test]
    async fn automatic_overflow_reconnects_without_acking_undelivered_message() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (ready_tx, ready_rx) = oneshot::channel();
        let (resume_tx, resume_rx) = oneshot::channel();
        let (acks_tx, acks_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            for id in 1..=3 {
                socket.send(delivery(id)).await.unwrap();
            }
            let mut acked = Vec::new();
            while let Some(Ok(frame)) = socket.next().await {
                match frame {
                    WsMessage::Text(text) => {
                        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                        if value["type"] == "ack" {
                            acked.extend(
                                value["ids"]
                                    .as_array()
                                    .unwrap()
                                    .iter()
                                    .map(|id| id.as_i64().unwrap()),
                            );
                        }
                    }
                    WsMessage::Ping(data) => {
                        let _ = socket.send(WsMessage::Pong(data)).await;
                    }
                    _ => {}
                }
            }
            let _ = acks_tx.send(acked);
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            ready_tx.send(()).unwrap();
            resume_rx.await.unwrap();
            socket.send(delivery(3)).await.unwrap();
            while let Some(Ok(frame)) = socket.next().await {
                if let WsMessage::Ping(data) = frame {
                    let _ = socket.send(WsMessage::Pong(data)).await;
                }
            }
        });
        let identity = SigningIdentity::generate();
        let (tx, mut rx) = mpsc::channel(2);
        let (_ack_tx, ack_rx) = mpsc::channel(1);
        let fault = Arc::new(AtomicBool::new(false));
        let reader = tokio::spawn(ws_reader_loop(
            format!("http://{address}"),
            identity.to_did_key(),
            Zeroizing::new(identity.signing_key_base64()),
            Arc::new(Mutex::new(None)),
            DeliverySink::Automatic(tx),
            ack_rx,
            Arc::clone(&fault),
        ));
        tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .expect("overflow permanently stopped reader")
            .unwrap();
        assert!(!fault.load(Ordering::Acquire));
        assert!(!reader.is_finished());
        assert_eq!(rx.recv().await.unwrap().id, Some(1));
        assert_eq!(rx.recv().await.unwrap().id, Some(2));
        resume_tx.send(()).unwrap();
        let recovered = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.id, Some(3));
        let acked = acks_rx.await.unwrap();
        assert!(
            !acked.contains(&3),
            "undelivered message was ACKed before reconnect"
        );
        reader.abort();
        server.abort();
    }
}
