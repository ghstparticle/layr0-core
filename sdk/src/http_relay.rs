//! HTTP polling client for the Layr0 relay at relay.layr0.dev.
//!
//! **Deprecated:** Use [`WsRelayClient`](crate::ws_relay::WsRelayClient) instead,
//! which connects via WebSocket to the v2 DO-backed endpoints for real-time
//! delivery (sub-100ms) instead of polling (30-60s latency).
//!
//! This module uses the v1 KV-backed endpoints (`POST /send`, `GET /messages`)
//! which will be removed in Phase 4 of the DO relay migration.
//!
//! Uses `reqwest` (async) for HTTP requests. Consumed error bodies are limited
//! to 64 KiB; polling responses to 8 MiB and 1,000 messages. Oversized polling
//! responses are rejected and retried with the normal five-second backoff.
#![allow(deprecated)]

use std::sync::Arc;
use std::time::Duration;

use base64::prelude::*;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use layr0_core::identity::keypair::SigningIdentity;
use layr0_core::types::EncryptedPayload;
use zeroize::Zeroizing;

use crate::error::{Result, SdkError, UpgradeRequired};
#[cfg(test)]
use crate::signed_request::hex_sha256;
use crate::signed_request::sign_request;
use crate::transport::{bounded_json, error_body};

// ---------- message types ----------

/// A message received from the HTTP relay.
#[derive(Debug, Clone, Deserialize)]
pub struct RelayMessage {
    pub from: String,
    pub payload: String,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub receiver_index: Option<u32>,
    #[serde(default)]
    pub setup_mac: Option<String>,
    pub ts: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct PollResponse {
    messages: Vec<RelayMessage>,
    #[allow(dead_code)]
    count: usize,
    poll_after_seconds: u64,
}

// The legacy service returns batches of 50; leave bounded compatibility room.
const MAX_POLL_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_POLL_MESSAGES: usize = 1000;

async fn read_poll_response(response: reqwest::Response) -> Result<PollResponse> {
    let poll: PollResponse = bounded_json(response, MAX_POLL_BODY_BYTES, "relay poll").await?;
    if poll.messages.len() > MAX_POLL_MESSAGES {
        return Err(SdkError::Deserialization(
            "relay poll exceeds message limit".into(),
        ));
    }
    Ok(poll)
}

/// Webhook registration request.
#[derive(Serialize)]
struct WebhookRegister {
    url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
}

// ---------- signed-request auth ----------

// ---------- HttpRelayClient ----------

/// HTTP polling client for the Layr0 relay.
///
/// **Deprecated:** Use [`WsRelayClient`](crate::ws_relay::WsRelayClient) for
/// real-time WebSocket delivery via the v2 DO-backed endpoints.
///
/// ```no_run
/// use layr0_sdk::http_relay::HttpRelayClient;
/// # async fn example() -> layr0_sdk::error::Result<()> {
/// let identity = layr0_core::identity::keypair::SigningIdentity::generate();
/// let mut client = HttpRelayClient::connect("https://relay.layr0.dev", &identity).await?;
///
/// // Send an encrypted message
/// // client.send(to_did, &encrypted_payload, "message").await?;
///
/// // Receive messages (blocks until a message arrives)
/// let msg = client.recv().await?;
/// println!("from={} type={}", msg.from, msg.msg_type);
/// # Ok(())
/// # }
/// ```
#[deprecated(
    since = "0.2.0",
    note = "Use WsRelayClient for v2 DO-backed WebSocket delivery"
)]
pub struct HttpRelayClient {
    base_url: String,
    did: String,
    /// Signing seed is wiped when the client is dropped.
    identity_b64: Zeroizing<String>,
    /// Receiver for messages from the background polling task.
    rx: mpsc::Receiver<RelayMessage>,
    /// Handle to cancel the background polling task.
    poll_handle: Option<tokio::task::JoinHandle<()>>,
    /// HTTP client for sends and webhook registration.
    http: reqwest::Client,
    /// Set by the poll task when the relay returns `upgrade_required`; drained by
    /// `recv()` so a deprecated receive-only client gets a typed error instead of
    /// blocking forever (GHST-567).
    upgrade_required: Arc<Mutex<Option<UpgradeRequired>>>,
}

impl HttpRelayClient {
    /// Connect to the relay. Verifies connectivity via /health, then starts
    /// a background polling task that feeds messages into an internal channel.
    ///
    /// Requires HTTPS, or explicit `PROOFNET_ALLOW_INSECURE=1` for development
    /// HTTP (including loopback), matching `WsRelayClient`. Redirects are never
    /// followed. This intentionally rejects previously accepted plaintext URLs.
    pub async fn connect(relay_url: &str, identity: &SigningIdentity) -> Result<Self> {
        let allow_insecure = crate::env_migration::resolve_allow_insecure()
            .map_err(|e| SdkError::DaemonError(e.to_string()))?;
        Self::connect_with_policy(relay_url, identity, allow_insecure).await
    }

    async fn connect_with_policy(
        relay_url: &str,
        identity: &SigningIdentity,
        allow_insecure: bool,
    ) -> Result<Self> {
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

        let upgrade_required: Arc<Mutex<Option<UpgradeRequired>>> = Arc::new(Mutex::new(None));

        let poll_url = base_url.clone();
        let poll_did = did.clone();
        // Clone the guard, not an unprotected String: cancellation/completion
        // drops the polling future and wipes its independently owned seed.
        let poll_identity_b64 = identity_b64.clone();
        let poll_http = http.clone();
        let poll_upgrade = Arc::clone(&upgrade_required);

        let poll_handle = tokio::spawn(async move {
            let mut interval_secs: u64;

            loop {
                let id = match SigningIdentity::from_base64(&poll_identity_b64) {
                    Ok(id) => id,
                    Err(e) => {
                        tracing::warn!("identity restore: {e}");
                        interval_secs = 5;
                        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
                        continue;
                    }
                };
                let target = format!("/messages?did={}", poll_did);
                let headers = sign_request(&id, "relay", "GET", &target, "");
                let full_url = format!("{}{}", poll_url, target);

                let result = poll_http
                    .get(&full_url)
                    .header("X-ProofNet-DID", &headers.did)
                    .header("X-ProofNet-Timestamp", &headers.timestamp)
                    .header("X-ProofNet-Nonce", &headers.nonce)
                    .header("X-ProofNet-Signature", &headers.signature_b64)
                    .header("X-ProofNet-Signature-Version", "1")
                    .send()
                    .await;

                match result {
                    Ok(resp) if resp.status().is_success() => {
                        match read_poll_response(resp).await {
                            Ok(poll_resp) => {
                                interval_secs = poll_resp.poll_after_seconds.max(1);
                                for msg in poll_resp.messages {
                                    if tx.send(msg).await.is_err() {
                                        return; // receiver dropped
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::warn!("relay poll parse: {e}");
                                interval_secs = 5;
                            }
                        }
                    }
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        let text = match error_body(resp, "relay poll").await {
                            Ok(text) => text,
                            Err(error) => {
                                tracing::warn!("relay poll: {error}");
                                interval_secs = 5;
                                tokio::time::sleep(Duration::from_secs(interval_secs)).await;
                                continue;
                            }
                        };
                        // Surface an upgrade_required rejection distinctly: record it
                        // and STOP polling so `recv()` returns the typed error rather
                        // than blocking forever (GHST-567). Retrying would not help —
                        // the client is simply too old.
                        match SdkError::from_relay_response("relay poll", status, &text) {
                            SdkError::UpgradeRequired(u) => {
                                tracing::warn!("relay poll: {u}");
                                *poll_upgrade.lock() = Some(u);
                                return; // drops tx → channel closes → recv() surfaces it
                            }
                            other => tracing::warn!("{other}"),
                        }
                        interval_secs = 5;
                    }
                    Err(e) => {
                        tracing::warn!("relay poll error: {e}");
                        interval_secs = 5;
                    }
                }

                tokio::time::sleep(Duration::from_secs(interval_secs)).await;
            }
        });

        Ok(Self {
            base_url,
            did,
            identity_b64,
            rx,
            poll_handle: Some(poll_handle),
            http,
            upgrade_required,
        })
    }

    /// Send an encrypted message to another agent via the relay.
    pub async fn send(
        &self,
        to_did: &str,
        payload: &EncryptedPayload,
        msg_type: &str,
    ) -> Result<()> {
        let identity = SigningIdentity::from_base64(&self.identity_b64)
            .map_err(|e| SdkError::DaemonError(format!("identity restore: {e}")))?;
        let url = format!("{}/send", self.base_url);
        let body = serde_json::json!({
            "from": self.did,
            "to": to_did,
            "payload": BASE64_STANDARD.encode(payload.as_bytes()),
            "type": msg_type,
        });
        let body_str =
            serde_json::to_string(&body).map_err(|e| SdkError::Serialization(e.to_string()))?;

        let headers = sign_request(&identity, "relay", "POST", "/send", &body_str);

        let resp = self
            .http
            .post(&url)
            .header("X-ProofNet-DID", &headers.did)
            .header("X-ProofNet-Timestamp", &headers.timestamp)
            .header("X-ProofNet-Nonce", &headers.nonce)
            .header("X-ProofNet-Signature", &headers.signature_b64)
            .header("X-ProofNet-Signature-Version", "1")
            .header("Content-Type", "application/json")
            .body(body_str)
            .send()
            .await
            .map_err(|e| SdkError::DaemonError(format!("relay send: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "relay").await?;
            return Err(SdkError::from_relay_response("relay send", status, &text));
        }
        Ok(())
    }

    /// Send a session setup message to initiate key exchange.
    pub async fn send_session_setup(
        &self,
        to_did: &str,
        receiver_index: u32,
        setup_mac: &str,
        setup_payload: &[u8],
    ) -> Result<()> {
        let identity = SigningIdentity::from_base64(&self.identity_b64)
            .map_err(|e| SdkError::DaemonError(format!("identity restore: {e}")))?;
        let url = format!("{}/send", self.base_url);
        let body = serde_json::json!({
            "from": self.did,
            "to": to_did,
            "payload": BASE64_STANDARD.encode(setup_payload),
            "type": "session_setup",
            "receiver_index": receiver_index,
            "setup_mac": setup_mac,
        });
        let body_str =
            serde_json::to_string(&body).map_err(|e| SdkError::Serialization(e.to_string()))?;

        let headers = sign_request(&identity, "relay", "POST", "/send", &body_str);

        let resp = self
            .http
            .post(&url)
            .header("X-ProofNet-DID", &headers.did)
            .header("X-ProofNet-Timestamp", &headers.timestamp)
            .header("X-ProofNet-Nonce", &headers.nonce)
            .header("X-ProofNet-Signature", &headers.signature_b64)
            .header("X-ProofNet-Signature-Version", "1")
            .header("Content-Type", "application/json")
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
        Ok(())
    }

    /// Receive the next message from the relay. Blocks until a message arrives.
    ///
    /// If the relay deprecated this client (`upgrade_required`), the poll task
    /// stops and this returns a typed [`SdkError::UpgradeRequired`] instead of
    /// blocking forever (GHST-567).
    pub async fn recv(&mut self) -> Result<RelayMessage> {
        match self.rx.recv().await {
            Some(msg) => Ok(msg),
            None => Err(SdkError::relay_channel_closed(
                self.upgrade_required.lock().take(),
                "relay polling task stopped",
            )),
        }
    }

    /// Try to receive a message without blocking.
    ///
    /// Tri-state (round-2 review I2, kept consistent with
    /// `WsRelayClient::try_recv` even though this client is deprecated):
    /// `Ok(Some)` — message; `Ok(None)` — empty, reader alive; `Err` — the
    /// polling task stopped.
    pub fn try_recv(&mut self) -> Result<Option<RelayMessage>> {
        use tokio::sync::mpsc::error::TryRecvError;
        match self.rx.try_recv() {
            Ok(msg) => Ok(Some(msg)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(SdkError::DaemonError(
                "relay polling task stopped".to_string(),
            )),
        }
    }

    /// Register a webhook URL so the relay pushes messages instead of
    /// requiring polling. The background poll task continues as fallback.
    pub async fn register_webhook(&self, url: &str, secret: Option<&str>) -> Result<()> {
        let identity = SigningIdentity::from_base64(&self.identity_b64)
            .map_err(|e| SdkError::DaemonError(format!("identity restore: {e}")))?;
        let relay_url = format!("{}/webhooks", self.base_url);
        let body = serde_json::to_string(&WebhookRegister {
            url: url.to_string(),
            secret: secret.map(|s| s.to_string()),
        })
        .map_err(|e| SdkError::Serialization(e.to_string()))?;

        let headers = sign_request(&identity, "relay", "POST", "/webhooks", &body);

        let resp = self
            .http
            .post(&relay_url)
            .header("X-ProofNet-DID", &headers.did)
            .header("X-ProofNet-Timestamp", &headers.timestamp)
            .header("X-ProofNet-Nonce", &headers.nonce)
            .header("X-ProofNet-Signature", &headers.signature_b64)
            .header("X-ProofNet-Signature-Version", "1")
            .header("Content-Type", "application/json")
            .body(body)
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

impl Drop for HttpRelayClient {
    fn drop(&mut self) {
        if let Some(handle) = self.poll_handle.take() {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_request_produces_valid_headers() {
        let id = SigningIdentity::generate();
        let headers = sign_request(&id, "relay", "GET", "/messages?did=did:key:z123", "");
        assert_eq!(headers.did, id.to_did_key());
        assert!(!headers.timestamp.is_empty());
        assert!(!headers.nonce.is_empty());
        // Signature should be 64 bytes = 88 chars base64
        let sig_bytes = BASE64_STANDARD.decode(&headers.signature_b64).unwrap();
        assert_eq!(sig_bytes.len(), 64);
    }

    #[test]
    fn sign_request_includes_body_hash() {
        let id = SigningIdentity::generate();
        let h1 = sign_request(&id, "relay", "POST", "/send", "body-a");
        let h2 = sign_request(&id, "relay", "POST", "/send", "body-b");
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
    fn relay_message_with_setup_mac_deserializes() {
        let json = r#"{"from":"did:key:zAlice","payload":"cGF5bG9hZA==","type":"session_setup","receiver_index":7,"setup_mac":"bWFj","ts":1713916800000}"#;
        let msg: RelayMessage = serde_json::from_str(json).unwrap();
        assert_eq!(msg.setup_mac.as_deref(), Some("bWFj"));
        assert_eq!(msg.receiver_index, Some(7));
    }

    #[test]
    fn relay_message_without_setup_mac_deserializes() {
        let json = r#"{"from":"did:key:zAlice","payload":"cGF5bG9hZA==","type":"session_setup","receiver_index":7,"ts":1713916800000}"#;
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
}

#[cfg(test)]
mod transport_tests;

#[cfg(test)]
mod response_bounds_tests {
    use super::*;
    use crate::transport::test_support::ResponseServer;

    #[tokio::test]
    async fn legacy_health_and_poll_bound_declared_and_chunked_bodies() {
        let identity = SigningIdentity::generate();
        for chunked in [false, true] {
            let server = ResponseServer::new(500, vec![b'x'; 65_537], chunked).await;
            let error =
                match HttpRelayClient::connect_with_policy(&server.url, &identity, true).await {
                    Ok(_) => panic!("oversized health response accepted"),
                    Err(error) => error,
                };
            assert!(error.to_string().contains("exceeds"));
            let server =
                ResponseServer::new(200, vec![b' '; MAX_POLL_BODY_BYTES + 1], chunked).await;
            let response = crate::transport::http_client()
                .unwrap()
                .get(&server.url)
                .send()
                .await
                .unwrap();
            assert!(read_poll_response(response)
                .await
                .unwrap_err()
                .to_string()
                .contains("exceeds"));
        }
    }

    #[tokio::test]
    async fn legacy_poll_message_count_and_valid_empty_batch() {
        let message = serde_json::json!({"from":"did:key:test","payload":"","type":"message","receiver_index":null,"ts":null});
        for count in [0, MAX_POLL_MESSAGES, MAX_POLL_MESSAGES + 1] {
            let body = serde_json::to_vec(&serde_json::json!({"messages":vec![message.clone();count],"count":count,"poll_after_seconds":5})).unwrap();
            let server = ResponseServer::new(200, body, true).await;
            let response = crate::transport::http_client()
                .unwrap()
                .get(&server.url)
                .send()
                .await
                .unwrap();
            let result = read_poll_response(response).await;
            if count <= MAX_POLL_MESSAGES {
                assert_eq!(result.unwrap().messages.len(), count);
            } else {
                assert!(result.unwrap_err().to_string().contains("message limit"));
            }
        }
    }
}
