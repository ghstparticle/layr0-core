//! Legacy WebSocket relay types for A2A agent communication.
//!
//! The unscoped challenge-response authentication is unsupported:
//! [`RelayClient::connect`] fails closed before network access or signing.
//! Use [`WsRelayClient`](crate::ws_relay::WsRelayClient) for the supported
//! v2 relay transport and [`DirectoryClient`](crate::directory::DirectoryClient)
//! for Agent Card discovery.

use base64::prelude::*;
use futures_util::stream::SplitSink;
use futures_util::SinkExt;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use layr0_core::identity::SigningIdentity;

use crate::agent_card::AgentCard;
use crate::error::{Result, SdkError};

/// A session_setup message received from a peer.
#[derive(Debug, Clone)]
pub struct SessionSetupEvent {
    pub from_did: String,
    pub receiver_index: u32,
    pub setup_mac: Option<String>,
    /// Decoded `payload` bytes (the v1 handshake payload). Empty when the
    /// relay frame omitted it or it was not valid base64 — the session layer
    /// rejects an empty payload, so a malformed frame can never kill the reader.
    pub payload: Vec<u8>,
}

// The disabled legacy client no longer reads frames. Keep this decoder only
// for the existing legacy wire fixtures, not as unused production code.
#[cfg(test)]
impl SessionSetupEvent {
    /// Build an event from a relay frame, decoding the base64 `payload`.
    /// Invalid base64 decodes to empty bytes (rejected upstream) rather than
    /// failing, so one malformed frame cannot stop the reader loop.
    pub(crate) fn from_frame(
        from_did: String,
        receiver_index: u32,
        setup_mac: Option<String>,
        payload_b64: &str,
    ) -> Self {
        Self {
            from_did,
            receiver_index,
            setup_mac,
            payload: BASE64_STANDARD.decode(payload_b64).unwrap_or_default(),
        }
    }
}

// ---------------------------------------------------------------------------
// Relay protocol messages
// ---------------------------------------------------------------------------

/// Messages sent to the relay.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OutboundMessage {
    Register {
        did: String,
        agent_card: serde_json::Value,
    },
    Auth {
        signature: String,
    },
    Forward {
        from: String,
        to: String,
        payload: String,
    },
    Discover {
        did: String,
    },
    SessionSetup {
        from: String,
        to: String,
        receiver_index: u32,
        setup_mac: String,
        payload: String,
    },
}

/// Messages received from the relay.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InboundRelayMessage {
    Challenge {
        nonce: String,
    },
    Registered {
        did: String,
        online_agents: u64,
    },
    Message {
        from: String,
        payload: String,
    },
    AgentCard {
        did: String,
        agent_card: serde_json::Value,
        online: bool,
    },
    SessionSetup {
        from: String,
        receiver_index: u32,
        #[serde(default)]
        setup_mac: Option<String>,
        #[serde(default)]
        payload: String,
    },
    Stored {
        #[serde(default)]
        to: Option<String>,
        #[serde(default)]
        message: Option<String>,
    },
    Error {
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        did: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        peer: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// RelayClient
// ---------------------------------------------------------------------------

type WsSink = SplitSink<WebSocketStream<MaybeTlsStream<TcpStream>>, Message>;

/// Legacy WebSocket client retained for source compatibility.
///
/// [`connect`](Self::connect) always returns an error: the legacy protocol
/// cannot safely authenticate with the long-term identity key. Use
/// [`WsRelayClient`](crate::ws_relay::WsRelayClient) for new connections.
pub struct RelayClient {
    ws_write: WsSink,
    inbound_rx: mpsc::Receiver<InboundRelayMessage>,
    session_setup_rx: mpsc::Receiver<SessionSetupEvent>,
    did: String,
}

impl RelayClient {
    /// Reject the unsupported legacy relay authentication protocol.
    ///
    /// Always returns [`SdkError::NotImplemented`] before opening a connection,
    /// sending an Agent Card, or signing any relay-controlled bytes. The old
    /// protocol requested raw Ed25519 signatures over arbitrary challenges,
    /// which could be reused as signatures on Agent Cards or UCANs.
    ///
    /// Migrate transport calls to [`WsRelayClient`](crate::ws_relay::WsRelayClient)
    /// using the relay service base URL (for example, `https://relay.layr0.dev`).
    /// Use [`DirectoryClient`](crate::directory::DirectoryClient) for discovery.
    /// This is not a drop-in replacement for `StandaloneAgent::set_relay`;
    /// callers of that legacy adapter must explicitly migrate their transport.
    /// No URL, environment override, or raw-signing fallback enables this path.
    #[deprecated(
        note = "legacy relay authentication is disabled; migrate to WsRelayClient and DirectoryClient"
    )]
    pub async fn connect(
        _relay_url: &str,
        _identity: &SigningIdentity,
        _agent_card: &AgentCard,
    ) -> Result<Self> {
        Err(SdkError::NotImplemented(
            "legacy RelayClient authentication is disabled: unscoped challenges can expose reusable identity signatures; migrate transport to WsRelayClient::connect with the relay service base URL and discovery to DirectoryClient; StandaloneAgent::set_relay requires explicit transport migration"
                .to_string(),
        ))
    }

    /// Forward AEAD-encrypted bytes to a peer via the relay.
    ///
    /// Takes `EncryptedPayload` which can only be constructed by
    /// `SessionManager::prepare_outbound()`. Plaintext cannot be passed here.
    pub(crate) async fn forward_encrypted(
        &mut self,
        to_did: &str,
        payload: &layr0_core::types::EncryptedPayload,
    ) -> Result<()> {
        let msg = OutboundMessage::Forward {
            from: self.did.clone(),
            to: to_did.to_string(),
            payload: BASE64_STANDARD.encode(payload.as_bytes()),
        };
        send_msg(&mut self.ws_write, &msg).await
    }

    /// Send a session_setup message to exchange receiver indices with a peer.
    pub(crate) async fn send_session_setup(
        &mut self,
        to_did: &str,
        receiver_index: u32,
        setup_mac: &str,
        setup_payload: &[u8],
    ) -> Result<()> {
        let msg = OutboundMessage::SessionSetup {
            from: self.did.clone(),
            to: to_did.to_string(),
            receiver_index,
            setup_mac: setup_mac.to_string(),
            payload: BASE64_STANDARD.encode(setup_payload),
        };
        send_msg(&mut self.ws_write, &msg).await
    }

    /// Receive the next inbound message. Blocks until a message arrives or the
    /// connection closes.
    ///
    /// Returns `(from_did, payload_bytes)` for `message` type messages.
    /// Other message types (e.g. `agent_card` responses) are returned to the
    /// caller as errors with context so they can be handled separately, or use
    /// [`recv_raw`](Self::recv_raw) for full control.
    pub async fn recv(&mut self) -> Result<(String, Vec<u8>)> {
        loop {
            let msg = self
                .inbound_rx
                .recv()
                .await
                .ok_or_else(|| SdkError::ControlSocket("relay connection closed".into()))?;

            match msg {
                InboundRelayMessage::Message { from, payload } => {
                    let bytes = BASE64_STANDARD.decode(&payload).map_err(|e| {
                        SdkError::Deserialization(format!("invalid payload base64: {e}"))
                    })?;
                    return Ok((from, bytes));
                }
                InboundRelayMessage::Error { message, .. } => {
                    return Err(SdkError::DaemonError(format!("relay error: {message}")));
                }
                // Skip non-message types (e.g. agent_card responses when
                // another task called discover). In a production system you
                // would use a proper request-response correlation layer.
                _ => continue,
            }
        }
    }

    /// Receive the next raw relay message of any type.
    pub async fn recv_raw(&mut self) -> Result<InboundRelayMessage> {
        self.inbound_rx
            .recv()
            .await
            .ok_or_else(|| SdkError::ControlSocket("relay connection closed".into()))
    }

    /// Discover a peer's Agent Card by DID.
    ///
    /// Sends a `discover` request and waits for the `agent_card` response.
    /// Note: this consumes messages from the inbound channel until it finds the
    /// matching `agent_card` response, so interleaved `recv()` calls from
    /// another task may miss messages.
    pub async fn discover(&mut self, did: &str) -> Result<serde_json::Value> {
        let msg = OutboundMessage::Discover {
            did: did.to_string(),
        };
        send_msg(&mut self.ws_write, &msg).await?;

        // Wait for the agent_card response
        loop {
            let reply = self
                .inbound_rx
                .recv()
                .await
                .ok_or_else(|| SdkError::ControlSocket("relay connection closed".into()))?;

            match reply {
                InboundRelayMessage::AgentCard { agent_card, .. } => {
                    return Ok(agent_card);
                }
                InboundRelayMessage::Error { message, .. } => {
                    return Err(SdkError::DaemonError(format!("discover failed: {message}")));
                }
                _ => continue,
            }
        }
    }

    /// Try to receive a pending session_setup event (non-blocking).
    ///
    /// Tri-state (round-2 review I2, same class as `WsRelayClient::try_recv`):
    /// `Ok(Some)` — event queued; `Ok(None)` — queue empty, reader alive;
    /// `Err` — the relay reader task stopped and no further events will
    /// arrive. Callers must not treat `Err` as "empty".
    pub fn try_recv_session_setup(&mut self) -> Result<Option<SessionSetupEvent>> {
        use tokio::sync::mpsc::error::TryRecvError;
        match self.session_setup_rx.try_recv() {
            Ok(ev) => Ok(Some(ev)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(SdkError::DaemonError(
                "relay reader task stopped (session_setup channel closed)".to_string(),
            )),
        }
    }

    /// Try to receive a regular inbound message (non-blocking).
    pub fn inbound_rx_try_recv(
        &mut self,
    ) -> std::result::Result<InboundRelayMessage, tokio::sync::mpsc::error::TryRecvError> {
        self.inbound_rx.try_recv()
    }

    /// Return this client's DID.
    pub fn did(&self) -> &str {
        &self.did
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn send_msg(sink: &mut WsSink, msg: &OutboundMessage) -> Result<()> {
    let json = serde_json::to_string(msg)
        .map_err(|e| SdkError::Serialization(format!("failed to serialize message: {e}")))?;
    sink.send(Message::Text(json.into()))
        .await
        .map_err(|e| SdkError::ControlSocket(format!("WebSocket send failed: {e}")))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_agent_card() -> AgentCard {
        AgentCard {
            version: "0.1.0".into(),
            identity: "did:key:z6MkTest".into(),
            fingerprint: "pn:test12345".into(),
            name: "test-agent".into(),
            description: "A test agent".into(),
            capabilities: vec![],
            oversight_mode: "autonomous".into(),
            supported_message_types: vec!["task".into()],
            groups: vec![],
            wire_versions: vec![2, 1],
            wake_mode: None,
            signature: None,
            signatures: vec![],
        }
    }

    #[test]
    fn outbound_register_serializes_correctly() {
        let card = sample_agent_card();
        let card_json = serde_json::to_value(&card).unwrap();
        let msg = OutboundMessage::Register {
            did: "did:key:z6MkTest".into(),
            agent_card: card_json,
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["type"], "register");
        assert_eq!(parsed["did"], "did:key:z6MkTest");
        assert!(parsed["agent_card"].is_object());
    }

    #[test]
    fn outbound_auth_serializes_correctly() {
        let msg = OutboundMessage::Auth {
            signature: "dGVzdHNpZw==".into(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["type"], "auth");
        assert_eq!(parsed["signature"], "dGVzdHNpZw==");
    }

    #[test]
    fn outbound_forward_serializes_correctly() {
        let msg = OutboundMessage::Forward {
            from: "did:key:z6MkAlice".into(),
            to: "did:key:z6MkBob".into(),
            payload: BASE64_STANDARD.encode(b"encrypted-data"),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["type"], "forward");
        assert_eq!(parsed["from"], "did:key:z6MkAlice");
        assert_eq!(parsed["to"], "did:key:z6MkBob");
        // Verify payload is valid base64
        let decoded = BASE64_STANDARD
            .decode(parsed["payload"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded, b"encrypted-data");
    }

    #[test]
    fn outbound_discover_serializes_correctly() {
        let msg = OutboundMessage::Discover {
            did: "did:key:z6MkPeer".into(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["type"], "discover");
        assert_eq!(parsed["did"], "did:key:z6MkPeer");
    }

    #[test]
    fn inbound_challenge_deserializes() {
        let json = r#"{"type":"challenge","nonce":"dGVzdG5vbmNl"}"#;
        let msg: InboundRelayMessage = serde_json::from_str(json).unwrap();
        match msg {
            InboundRelayMessage::Challenge { nonce } => {
                assert_eq!(nonce, "dGVzdG5vbmNl");
            }
            other => panic!("expected Challenge, got {other:?}"),
        }
    }

    #[test]
    fn inbound_registered_deserializes() {
        let json = r#"{"type":"registered","did":"did:key:z6MkTest","online_agents":5}"#;
        let msg: InboundRelayMessage = serde_json::from_str(json).unwrap();
        match msg {
            InboundRelayMessage::Registered { did, online_agents } => {
                assert_eq!(did, "did:key:z6MkTest");
                assert_eq!(online_agents, 5);
            }
            other => panic!("expected Registered, got {other:?}"),
        }
    }

    #[test]
    fn inbound_message_deserializes() {
        let payload_b64 = BASE64_STANDARD.encode(b"hello");
        let json =
            format!(r#"{{"type":"message","from":"did:key:z6MkAlice","payload":"{payload_b64}"}}"#);
        let msg: InboundRelayMessage = serde_json::from_str(&json).unwrap();
        match msg {
            InboundRelayMessage::Message { from, payload } => {
                assert_eq!(from, "did:key:z6MkAlice");
                let decoded = BASE64_STANDARD.decode(&payload).unwrap();
                assert_eq!(decoded, b"hello");
            }
            other => panic!("expected Message, got {other:?}"),
        }
    }

    #[test]
    fn inbound_agent_card_deserializes() {
        let json = r#"{
            "type": "agent_card",
            "did": "did:key:z6MkPeer",
            "agent_card": {"name": "peer-agent", "version": "0.1.0"},
            "online": true
        }"#;
        let msg: InboundRelayMessage = serde_json::from_str(json).unwrap();
        match msg {
            InboundRelayMessage::AgentCard {
                did,
                agent_card,
                online,
            } => {
                assert_eq!(did, "did:key:z6MkPeer");
                assert_eq!(agent_card["name"], "peer-agent");
                assert!(online);
            }
            other => panic!("expected AgentCard, got {other:?}"),
        }
    }

    #[test]
    fn inbound_error_deserializes() {
        let json = r#"{"type":"error","message":"not authenticated"}"#;
        let msg: InboundRelayMessage = serde_json::from_str(json).unwrap();
        match msg {
            InboundRelayMessage::Error { message, .. } => {
                assert_eq!(message, "not authenticated");
            }
            other => panic!("expected Error, got {other:?}"),
        }
    }

    #[test]
    fn inbound_error_with_peer_deserializes() {
        let json = r#"{"type":"error","message":"peer not connected","peer":"did:key:z6MkBob"}"#;
        let msg: InboundRelayMessage = serde_json::from_str(json).unwrap();
        match msg {
            InboundRelayMessage::Error { message, peer, .. } => {
                assert_eq!(message, "peer not connected");
                assert_eq!(peer.as_deref(), Some("did:key:z6MkBob"));
            }
            other => panic!("expected Error, got {other:?}"),
        }
    }

    #[test]
    fn inbound_session_setup_with_setup_mac_deserializes() {
        let json = r#"{"type":"session_setup","from":"did:key:z6MkAlice","receiver_index":7,"setup_mac":"bWFj"}"#;
        let msg: InboundRelayMessage = serde_json::from_str(json).unwrap();
        match msg {
            InboundRelayMessage::SessionSetup {
                from,
                receiver_index,
                setup_mac,
                payload,
            } => {
                assert_eq!(from, "did:key:z6MkAlice");
                assert_eq!(receiver_index, 7);
                assert_eq!(setup_mac.as_deref(), Some("bWFj"));
                assert!(payload.is_empty(), "missing payload must default to empty");
            }
            other => panic!("expected SessionSetup, got {other:?}"),
        }
    }

    #[test]
    fn inbound_session_setup_payload_round_trips_to_event_bytes() {
        let bytes = [1u8, 2, 3, 250];
        let json = format!(
            r#"{{"type":"session_setup","from":"did:key:z6MkAlice","receiver_index":7,"setup_mac":"bWFj","payload":"{}"}}"#,
            BASE64_STANDARD.encode(bytes)
        );
        let InboundRelayMessage::SessionSetup {
            from,
            receiver_index,
            setup_mac,
            payload,
        } = serde_json::from_str(&json).unwrap()
        else {
            panic!("expected SessionSetup");
        };
        let event = SessionSetupEvent::from_frame(from, receiver_index, setup_mac, &payload);
        assert_eq!(event.payload, bytes);
    }

    #[test]
    fn session_setup_event_invalid_base64_payload_decodes_to_empty() {
        let event =
            SessionSetupEvent::from_frame("did:key:z6MkAlice".into(), 7, None, "@@not-base64@@");
        assert!(event.payload.is_empty());
    }

    #[test]
    fn outbound_session_setup_serializes_payload() {
        let msg = OutboundMessage::SessionSetup {
            from: "did:key:z6MkAlice".into(),
            to: "did:key:z6MkBob".into(),
            receiver_index: 7,
            setup_mac: "bWFj".into(),
            payload: BASE64_STANDARD.encode([9u8; 41]),
        };
        let v: serde_json::Value = serde_json::to_value(&msg).unwrap();
        assert_eq!(v["type"], "session_setup");
        assert_eq!(
            BASE64_STANDARD
                .decode(v["payload"].as_str().unwrap())
                .unwrap(),
            [9u8; 41]
        );
    }

    #[test]
    fn inbound_session_setup_without_setup_mac_deserializes() {
        let json = r#"{"type":"session_setup","from":"did:key:z6MkAlice","receiver_index":7}"#;
        let msg: InboundRelayMessage = serde_json::from_str(json).unwrap();
        match msg {
            InboundRelayMessage::SessionSetup {
                from,
                receiver_index,
                setup_mac,
                payload,
            } => {
                assert_eq!(from, "did:key:z6MkAlice");
                assert_eq!(receiver_index, 7);
                assert_eq!(setup_mac, None);
                assert!(payload.is_empty());
            }
            other => panic!("expected SessionSetup, got {other:?}"),
        }
    }

    #[test]
    fn outbound_messages_round_trip_through_json() {
        let messages = vec![
            OutboundMessage::Register {
                did: "did:key:z6MkTest".into(),
                agent_card: serde_json::json!({"name": "test"}),
            },
            OutboundMessage::Auth {
                signature: "sig==".into(),
            },
            OutboundMessage::Forward {
                from: "did:key:z6MkA".into(),
                to: "did:key:z6MkB".into(),
                payload: "cGF5bG9hZA==".into(),
            },
            OutboundMessage::Discover {
                did: "did:key:z6MkC".into(),
            },
        ];

        for msg in &messages {
            let json = serde_json::to_string(msg).unwrap();
            let roundtrip: OutboundMessage = serde_json::from_str(&json).unwrap();
            let json2 = serde_json::to_string(&roundtrip).unwrap();
            assert_eq!(json, json2);
        }
    }
}
