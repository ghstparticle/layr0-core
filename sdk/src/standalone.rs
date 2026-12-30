//! Standalone agent mode — in-process crypto engine with UDP transport.
//!
//! Provides `StandaloneAgent`, which manages its own UDP socket and session
//! crypto without requiring a daemon, TUN device, or root privileges.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use bytes::BytesMut;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use layr0_core::auth::oversight::OversightAction;
use layr0_core::auth::ucan::{SignedUcan, UcanToken};
use layr0_core::crypto::cookie::CookieManager;
use layr0_core::crypto::{kdf, mac};
use layr0_core::error::ProofNetError;
use layr0_core::identity::SigningIdentity;
use layr0_core::message::envelope::{Envelope, MessageType};
use layr0_core::protocol::wire::{
    CookieChallengePacket, HandshakeInitPQ, WireDecode, WireEncode, COOKIE_CHALLENGE_SIZE,
    WIRE_VERSIONS_V1_V2, WIRE_VERSION_2, WIRE_VERSION_BIT_V2,
};
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{
    select_wire_version, InboundOutcome, SessionManager, SetupRole, V2PeerDirectory,
};
use layr0_core::types::{OversightMode, PacketType, PeerWireVersionState, VersionPinKey};
use zeroize::Zeroizing;

use crate::error::{Result, SdkError};
use crate::relay::RelayClient;

/// Maximum outbound envelope size (bytes). Matches the core crate's
/// `MAX_ENVELOPE_CBOR_SIZE` (src/message/envelope.rs:7) which is private.
/// If the core crate makes it `pub`, replace this with a re-import.
const MAX_OUTBOUND_ENVELOPE_SIZE: usize = 65_536;

/// Hard ceiling for a single direct-UDP datagram payload (65,535 minus 8-byte
/// UDP header minus 20-byte IPv4 header). Anything larger cannot be carried in
/// one datagram at all (round-2 review I4).
const MAX_UDP_DATAGRAM: usize = 65_507;

/// Per-packet budget the direct-UDP send path fragments to (B3, GHST-1165).
/// MTU-safe: fits a 1500-byte Ethernet MTU without IP fragmentation (which is
/// loss-prone) and stays under macOS's default `net.inet.udp.maxdgram` (9216).
/// Payloads above `MAX_FRAGMENTS (1024) * (1400 - 36)` ≈ 1.3 MiB fail cleanly
/// with `MessageTooLarge`.
pub const UDP_FRAGMENT_BUDGET: usize = 1400;

/// Largest payload `relay.layr0.dev` accepts in one envelope, after base64 decoding.
/// Anything larger is refused with HTTP 413.
pub const MANAGED_RELAY_MAX_PAYLOAD_BYTES: usize = 64 * 1024;

/// Room kept for the JSON around the payload: two DIDs of up to 1,024 bytes, the message type
/// and the field names.
const RELAY_ENVELOPE_JSON_RESERVE: usize = 4 * 1024;

/// Per-packet budget for sending through a relay: 46,080 bytes (45 KiB).
///
/// The budget covers the 26-byte Type 0x06 header, the ciphertext and the 16-byte AEAD tag.
/// The packet is then base64-encoded (4 bytes for every 3) into a JSON body:
///
/// ```text
/// (65,536 - 4,096) / 4 * 3 = 46,080 packet bytes
///  46,080 / 3 * 4 + 4,096  = 65,536 body bytes at most
/// ```
///
/// So the whole request body, not only the decoded payload, stays within the managed relay's
/// 64 KiB. A message may still be up to the core's `MAX_MESSAGE_BYTES` (16 MiB), the cap the
/// receiver's `FragmentAssembler` enforces too. The receiver also holds at most 64 MiB of
/// unfinished messages in total, so several very large ones at once can still be refused.
///
/// Such a message is up to 365 relay requests. The receiver keeps an unfinished message while new
/// packets arrive at least every `FRAGMENT_IDLE_TIMEOUT` (60 seconds), for at most
/// `MAX_ASSEMBLY_LIFETIME` (5 minutes) in total.
pub const RELAY_FRAGMENT_BUDGET: usize =
    (MANAGED_RELAY_MAX_PAYLOAD_BYTES - RELAY_ENVELOPE_JSON_RESERVE) / 4 * 3;

/// Largest Type 0x06 packet a relay may carry: the budget for a self-hosted `layr0-relay`, whose
/// default payload cap is 384 KiB of base64, and the size receivers must accept. Earlier
/// releases sent packets this large to every relay.
pub const SELF_HOSTED_RELAY_FRAGMENT_BUDGET: usize = 256 * 1024;

// Keep the arithmetic above true by construction.
const _: () = {
    use layr0_core::message::fragment::{MAX_FRAGMENTS, MAX_MESSAGE_BYTES};
    use layr0_core::protocol::wire::TYPE_SIX_MIN_SIZE;

    assert!(
        RELAY_FRAGMENT_BUDGET.div_ceil(3) * 4 + RELAY_ENVELOPE_JSON_RESERVE
            <= MANAGED_RELAY_MAX_PAYLOAD_BYTES
    );
    // Smaller fragments must not lower the largest message that can be sent.
    assert!(
        (RELAY_FRAGMENT_BUDGET - TYPE_SIX_MIN_SIZE) * MAX_FRAGMENTS as usize >= MAX_MESSAGE_BYTES
    );
};

/// An inbound message received from a peer.
#[derive(Debug)]
pub struct InboundMessage {
    /// The peer that sent this message.
    pub peer_id: PeerId,
    /// The decrypted payload bytes.
    pub payload: Vec<u8>,
}

/// UCAN issuer context for per-message token generation (sender side).
pub struct UcanIssuer {
    /// Pre-signed delegation chain (root-first). Each entry's `.raw` bytes
    /// are included in every message. The chain is reused as-is — only the
    /// leaf token is minted per-send.
    pub delegation_chain: Vec<SignedUcan>,
    /// Signing identity for issuing leaf tokens.
    pub issuer_identity: SigningIdentity,
}

/// Mapping from PeerId to the peer's UDP endpoint.
struct PeerEndpoint {
    addr: SocketAddr,
}

/// A standalone layr0 agent that manages its own UDP socket and crypto.
///
/// No daemon, no root, no TUN required. The agent:
/// - Binds a UDP socket on the specified address
/// - Uses `SessionManager` from layr0-core for AEAD encrypt/decrypt
/// - Spawns an inbound decryption task that delivers messages via an mpsc channel
/// - Provides `send()` for encrypting and transmitting outbound messages
pub struct StandaloneAgent {
    /// The bound UDP socket (shared with the inbound task)
    socket: Arc<UdpSocket>,
    /// Session manager for encrypt/decrypt
    session_manager: Arc<SessionManager>,
    /// PeerId -> endpoint address
    peer_endpoints: Arc<parking_lot::RwLock<HashMap<u32, PeerEndpoint>>>,
    /// PeerId -> did:key (for relay routing)
    peer_dids: Arc<parking_lot::RwLock<HashMap<u32, String>>>,
    /// Cookie-first, source-addr fast-path directory for inbound UDP `0x07` handshakes.
    v2_peer_directory: Arc<V2PeerDirectory>,
    /// Stateless DoS cookie manager for inbound UDP `0x07` handshakes under load.
    cookie_manager: Arc<CookieManager>,
    /// Our static X25519 secret bytes (zeroized on drop; used only to precompute
    /// hint keys when registering v2 UDP responder peers).
    dh_secret_bytes: Zeroizing<[u8; 32]>,
    /// Peers for which we sent the initiating `session_setup` and still expect
    /// the responder MAC reply.
    pending_setup_replies: parking_lot::Mutex<HashSet<u32>>,
    /// Channel for receiving inbound messages (consumer side)
    inbound_rx: mpsc::Receiver<InboundMessage>,
    /// Our DH public key (for peers to add us)
    dh_public_key: x25519_dalek::PublicKey,
    /// Next PeerId to assign
    next_peer_id: std::sync::atomic::AtomicU32,
    /// Optional relay client — when set, messages route through WebSocket relay
    relay: Option<RelayClient>,
    /// Optional UCAN issuer context for `send_with_envelope()`.
    ucan_issuer: Option<UcanIssuer>,
}

impl StandaloneAgent {
    /// Create a standalone agent that manages its own UDP socket and crypto.
    ///
    /// Derives an X25519 DH keypair from the Ed25519 `SigningIdentity`, binds
    /// a UDP socket on `bind_addr`, and spawns an inbound decryption task.
    pub async fn new(signing_identity: &SigningIdentity, bind_addr: &str) -> Result<Self> {
        Self::new_with_require_pq(signing_identity, bind_addr, false).await
    }

    /// Create a standalone agent with explicit `require_pq` downgrade-resistance policy.
    pub async fn new_with_require_pq(
        signing_identity: &SigningIdentity,
        bind_addr: &str,
        require_pq: bool,
    ) -> Result<Self> {
        let dh_keypair = signing_identity.derive_dh_keypair();
        let dh_public_key = *dh_keypair.public_key();
        let dh_secret_bytes = Zeroizing::new(*dh_keypair.secret().as_bytes());
        let session_manager = Arc::new(SessionManager::with_require_pq(dh_keypair, require_pq));

        let socket = UdpSocket::bind(bind_addr).await.map_err(SdkError::Io)?;
        let socket = Arc::new(socket);

        let (inbound_tx, inbound_rx) = mpsc::channel::<InboundMessage>(256);
        let peer_endpoints: Arc<parking_lot::RwLock<HashMap<u32, PeerEndpoint>>> =
            Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let peer_dids: Arc<parking_lot::RwLock<HashMap<u32, String>>> =
            Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let v2_peer_directory = Arc::new(V2PeerDirectory::new());
        let cookie_manager = Arc::new(CookieManager::new());

        // Spawn inbound task
        let sm = Arc::clone(&session_manager);
        let sock = Arc::clone(&socket);
        let v2_dir = Arc::clone(&v2_peer_directory);
        let dids_ref = Arc::clone(&peer_dids);
        let endpoints_ref = Arc::clone(&peer_endpoints);
        let cookies = Arc::clone(&cookie_manager);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((len, src)) => {
                        let raw = &buf[..len];
                        if raw.first() == Some(&(PacketType::HandshakeInitPQ as u8)) {
                            match v2_dir.dispatch_inbound_init(
                                &sm,
                                cookies.as_ref(),
                                raw,
                                src,
                                OversightMode::Autonomous,
                            ) {
                                Ok(resp_bytes) => {
                                    if let Err(e) = sock.send_to(&resp_bytes, src).await {
                                        tracing::warn!("UDP v2 0x08 reply failed: {e}");
                                    }
                                }
                                Err(ProofNetError::CookieChallengeRequired) => {
                                    if let Ok(init) = HandshakeInitPQ::decode_from(raw) {
                                        let challenge = CookieChallengePacket {
                                            nonce: (init.sender_index.0 & 0xFFFF) as u16,
                                            cookie: cookies.generate_cookie(src),
                                        };
                                        let mut out =
                                            BytesMut::with_capacity(COOKIE_CHALLENGE_SIZE);
                                        if challenge.encode_into(&mut out).is_ok() {
                                            if let Err(e) = sock.send_to(&out, src).await {
                                                tracing::warn!(
                                                    "UDP 0x05 cookie challenge send failed: {e}"
                                                );
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    tracing::debug!("inbound v2 0x07 rejected: {e}");
                                }
                            }
                            continue;
                        }
                        if raw.first() == Some(&(PacketType::CookieChallenge as u8)) {
                            if let Ok(challenge) = CookieChallengePacket::decode_from(raw) {
                                let matching_peer = {
                                    let eps = endpoints_ref.read();
                                    eps.iter()
                                        .find(|(&id, ep)| {
                                            ep.addr == src
                                                && sm
                                                    .receiver_index_for_peer(PeerId(id))
                                                    .is_some_and(|idx| {
                                                        (idx.0 & 0xFFFF) as u16 == challenge.nonce
                                                    })
                                        })
                                        .map(|(&id, _)| PeerId(id))
                                };
                                if let Some(peer_id) = matching_peer {
                                    match sm
                                        .retry_v2_handshake_with_cookie(peer_id, challenge.cookie)
                                    {
                                        Ok(retry_bytes) => {
                                            if let Err(e) = sock.send_to(&retry_bytes, src).await {
                                                tracing::warn!(
                                                    "UDP v2 0x07 cookie retry send failed: {e}"
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            tracing::debug!(
                                                "UDP 0x05 cookie retry skipped for peer {}: {e}",
                                                peer_id.0
                                            );
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        if raw.first() == Some(&(PacketType::HandshakeRespPQ as u8)) {
                            let peer_did = match sm.complete_v2_handshake_resp(raw, None) {
                                Ok(pid) => {
                                    let did = dids_ref.read().get(&pid.0).cloned();
                                    if let Some(d) = did {
                                        sm.pin_peer_v2(Some(&d), None);
                                        Some(d)
                                    } else {
                                        None
                                    }
                                }
                                Err(e) => {
                                    tracing::debug!("inbound v2 0x08 rejected: {e}");
                                    None
                                }
                            };
                            let _ = peer_did;
                            continue;
                        }
                        // B3 (GHST-1165): the assembling variant buffers
                        // multi-fragment Type 0x06 packets (byte-capped in
                        // core) and yields the complete message on the final
                        // fragment; single-fragment packets pass straight
                        // through.
                        match sm.process_inbound_assembled(raw) {
                            Ok(InboundOutcome::FragmentBuffered(peer_id)) => {
                                tracing::trace!(peer = ?peer_id, "fragment buffered, awaiting rest of message");
                            }
                            Ok(InboundOutcome::Complete(peer_id, payload, oversight_action)) => {
                                // GHST-615: honor the per-peer OversightAction the
                                // SessionManager computed. Gate on the ACTION, never on
                                // payload emptiness — a Blocked peer yields an empty payload
                                // (core skips AEAD), but legitimate zero-length messages can
                                // also occur. Drop/Queue must `continue`; only a failed send
                                // (receiver gone) breaks the loop.
                                match oversight_action {
                                    OversightAction::Allow => {
                                        let msg = InboundMessage { peer_id, payload };
                                        if inbound_tx.send(msg).await.is_err() {
                                            break; // receiver dropped, shut down
                                        }
                                    }
                                    OversightAction::Log => {
                                        // Monitored: emit a review signal, then deliver.
                                        tracing::info!(
                                            peer = ?peer_id,
                                            oversight = "monitored",
                                            "oversight: monitored peer — inbound message admitted under human review"
                                        );
                                        let msg = InboundMessage { peer_id, payload };
                                        if inbound_tx.send(msg).await.is_err() {
                                            break;
                                        }
                                    }
                                    OversightAction::Queue => {
                                        // Gated: the SDK ships no human-approval queue, so drop
                                        // the (already-decrypted) plaintext with a WARN rather
                                        // than passing it through. Fail visible, never silent.
                                        // A real approval queue is a deliberate future SDK API
                                        // (GHST-615 follow-up): it must capture this decrypted
                                        // payload + peer here, because process_inbound cannot be
                                        // replayed later (session replay state has advanced).
                                        tracing::warn!(
                                            peer = ?peer_id,
                                            oversight = "gated",
                                            "oversight: gated peer — inbound message dropped (no SDK approval queue; plaintext NOT delivered)"
                                        );
                                        // continue: do not deliver, do not break
                                    }
                                    OversightAction::Drop => {
                                        // Blocked: drop silently (DEBUG). core already skipped
                                        // AEAD and returned an empty payload; dropping is the
                                        // only correct move.
                                        tracing::debug!(
                                            peer = ?peer_id,
                                            oversight = "blocked",
                                            "oversight: blocked peer — inbound message dropped"
                                        );
                                        // continue
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::debug!("inbound decrypt failed: {e}");
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!("UDP recv error: {e}");
                    }
                }
            }
        });

        Ok(Self {
            socket,
            session_manager,
            peer_endpoints,
            peer_dids,
            v2_peer_directory,
            cookie_manager,
            dh_secret_bytes,
            pending_setup_replies: parking_lot::Mutex::new(HashSet::new()),
            inbound_rx,
            dh_public_key,
            next_peer_id: std::sync::atomic::AtomicU32::new(0),
            relay: None,
            ucan_issuer: None,
        })
    }

    /// Enable or disable `require_pq` (fail closed on wire v1 handshakes).
    pub fn set_require_pq(&self, require_pq: bool) {
        self.session_manager.set_require_pq(require_pq);
    }

    /// Whether `require_pq` is enabled.
    pub fn require_pq(&self) -> bool {
        self.session_manager.require_pq()
    }

    /// Return the UDP stateless DoS cookie manager.
    pub fn cookie_manager(&self) -> &CookieManager {
        &self.cookie_manager
    }

    /// Toggle responder under-load state (enables `0x05 CookieChallenge` on
    /// inbound UDP `0x07 HandshakeInitPQ`).
    pub fn set_under_load(&self, under_load: bool) {
        self.cookie_manager.set_under_load(under_load);
    }

    /// Return the UDP wire v2 responder peer directory (cookie-first + addr fast-path).
    pub fn v2_peer_directory(&self) -> &V2PeerDirectory {
        &self.v2_peer_directory
    }

    /// Export responder/initiator wire-version pins (both DID and static public
    /// key pins) for embedder persistence across restarts (KTD3, P1-A).
    pub fn export_version_pins(&self) -> Vec<(VersionPinKey, u16)> {
        self.session_manager.export_version_pins()
    }

    /// Import persisted wire-version pins (both DID and static public key pins,
    /// KTD3, P1-A).
    pub fn import_version_pins(&self, pins: impl IntoIterator<Item = (VersionPinKey, u16)>) {
        self.session_manager.import_version_pins(pins);
    }

    /// Export the highest emitted wire v2 handshake counter for persistence
    /// across restarts (P2-D).
    pub fn export_v2_handshake_counter(&self) -> u64 {
        self.session_manager.export_v2_handshake_counter()
    }

    /// Import a persisted wire v2 handshake counter floor (P2-D).
    pub fn import_v2_handshake_counter(&self, floor: u64) {
        self.session_manager.import_v2_handshake_counter(floor);
    }

    /// Register a peer on the responder side so inbound UDP `0x07 HandshakeInitPQ`
    /// packets from it are authenticated and answered with `0x08 HandshakeRespPQ`.
    pub fn register_v2_responder_peer(
        &self,
        peer_public_key: &x25519_dalek::PublicKey,
        peer_did: Option<&str>,
        peer_addr: SocketAddr,
    ) -> Result<PeerId> {
        let id = self
            .next_peer_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let peer_id = PeerId(id);
        let our_secret = x25519_dalek::StaticSecret::from(*self.dh_secret_bytes);
        let static_shared = Zeroizing::new(
            kdf::compute_static_shared(&our_secret, peer_public_key)
                .map_err(|e| SdkError::ControlSocket(format!("v2 static DH failed: {e}")))?,
        );
        let hint_key = Zeroizing::new(mac::compute_hint_key(&static_shared));
        self.peer_endpoints
            .write()
            .insert(id, PeerEndpoint { addr: peer_addr });
        if let Some(did) = peer_did {
            self.peer_dids.write().insert(id, did.to_string());
        }
        self.v2_peer_directory.register_peer(
            peer_id,
            *peer_public_key,
            peer_did.map(str::to_string),
            peer_addr,
            hint_key,
        );
        Ok(peer_id)
    }

    /// Initiate a UDP session using the peer's advertised `wire_versions` (R5).
    ///
    /// When `peer_wire_versions` advertises wire version `>= 2`, emits ONLY
    /// `0x07 HandshakeInitPQ` and never falls back to `0x01`.
    pub async fn initiate_handshake_udp(
        &self,
        peer_public_key: &x25519_dalek::PublicKey,
        peer_did: Option<&str>,
        peer_addr: SocketAddr,
        peer_wire_versions: &[u16],
    ) -> Result<PeerId> {
        let is_pinned_v2 = peer_did.is_some_and(|did| {
            self.session_manager.peer_wire_state(did) == PeerWireVersionState::V2Pinned
        }) || self.session_manager.pubkey_wire_state(peer_public_key)
            == PeerWireVersionState::V2Pinned;
        let effective_require_pq = self.require_pq() || is_pinned_v2;
        let selected =
            select_wire_version(peer_wire_versions, effective_require_pq).map_err(|e| {
                SdkError::ControlSocket(format!("wire version negotiation failed: {e}"))
            })?;
        if selected == WIRE_VERSION_2 {
            let id = self
                .next_peer_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let peer_id = PeerId(id);
            let offered = if effective_require_pq {
                WIRE_VERSION_BIT_V2
            } else {
                WIRE_VERSIONS_V1_V2
            };
            let init_bytes = self
                .session_manager
                .initiate_v2_handshake(
                    peer_public_key,
                    peer_id,
                    OversightMode::Autonomous,
                    offered,
                    None,
                )
                .map_err(|e| SdkError::ControlSocket(format!("v2 handshake init failed: {e}")))?;
            self.peer_endpoints
                .write()
                .insert(id, PeerEndpoint { addr: peer_addr });
            if let Some(did) = peer_did {
                self.peer_dids.write().insert(id, did.to_string());
            }
            self.socket
                .send_to(&init_bytes, peer_addr)
                .await
                .map_err(SdkError::Io)?;
            Ok(peer_id)
        } else {
            let peer_id = self.add_peer(peer_public_key, peer_addr)?;
            if let Some(did) = peer_did {
                self.peer_dids.write().insert(peer_id.0, did.to_string());
            }
            Ok(peer_id)
        }
    }

    /// Return the local address the UDP socket is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.socket.local_addr().map_err(SdkError::Io)
    }

    /// Return our X25519 DH public key (peers need this to add us).
    pub fn dh_public_key(&self) -> &x25519_dalek::PublicKey {
        &self.dh_public_key
    }

    /// Return a reference to the inner `SessionManager`.
    pub fn session_manager(&self) -> &SessionManager {
        &self.session_manager
    }

    /// Add a peer by their X25519 public key and UDP endpoint address.
    ///
    /// Returns the assigned `PeerId`. After both sides call `add_peer` and
    /// exchange receiver indices (via `set_peer_receiver_index`), they can
    /// exchange encrypted messages.
    pub fn add_peer(
        &self,
        peer_public_key: &x25519_dalek::PublicKey,
        peer_addr: SocketAddr,
    ) -> Result<PeerId> {
        let id = self
            .next_peer_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let peer_id = PeerId(id);

        self.session_manager
            .add_peer(
                peer_public_key,
                peer_id,
                layr0_core::types::OversightMode::Autonomous,
            )
            .map_err(|e| SdkError::ControlSocket(format!("add_peer failed: {e}")))?;

        self.peer_endpoints
            .write()
            .insert(id, PeerEndpoint { addr: peer_addr });

        Ok(peer_id)
    }

    /// Set the receiver index that a peer assigned for us.
    ///
    /// Must be called after both sides have called `add_peer` so that outbound
    /// packets contain the correct receiver index.
    ///
    /// GHST-1166 B4: the core setter now rejects the reserved
    /// `ReceiverIndex::NONE` sentinel and unknown peers; the error is
    /// propagated here rather than swallowed.
    pub fn set_peer_receiver_index(
        &self,
        peer_id: PeerId,
        their_recv_idx: layr0_core::types::ReceiverIndex,
    ) -> Result<()> {
        self.session_manager
            .set_peer_receiver_index(peer_id, their_recv_idx)
            .map_err(|e| {
                SdkError::ControlSocket(format!(
                    "set_peer_receiver_index for peer {}: {e}",
                    peer_id.0
                ))
            })
    }

    /// Return the receiver index this agent allocated for a given peer.
    pub fn receiver_index_for_peer(
        &self,
        peer_id: PeerId,
    ) -> Option<layr0_core::types::ReceiverIndex> {
        self.session_manager.receiver_index_for_peer(peer_id)
    }

    /// Attach a relay client for WebSocket transport.
    ///
    /// When set, `send()` routes AEAD-encrypted packets through the relay
    /// instead of direct UDP. The relay only sees opaque ciphertext.
    pub fn set_relay(&mut self, relay: RelayClient) {
        self.relay = Some(relay);
    }

    /// Return a mutable reference to the relay client (if connected).
    pub fn relay_mut(&mut self) -> Option<&mut RelayClient> {
        self.relay.as_mut()
    }

    /// Send an AEAD-encrypted message to a peer.
    ///
    /// Routes through either:
    /// - The relay WebSocket (if `set_relay()` was called) — encrypted via
    ///   `prepare_outbound_fragmented()` at [`RELAY_FRAGMENT_BUDGET`], one
    ///   relay frame per fragment, reassembled by the receiver's assembling
    ///   inbound path (W2 follow-up to B3, GHST-1165).
    /// - Direct UDP (if no relay) — encrypted via
    ///   `prepare_outbound_fragmented()`: payloads larger than one UDP
    ///   datagram are split into Type 0x06 wire fragments, each independently
    ///   AEAD-encrypted, and reassembled by the receiving agent's inbound task
    ///   (B3, GHST-1165).
    ///
    /// Plaintext never leaves this function. The relay cannot read the message.
    pub async fn send(&mut self, peer_id: PeerId, payload: &[u8]) -> Result<()> {
        // Route through relay if available
        if let Some(relay) = self.relay.as_mut() {
            // AEAD encrypt — returns EncryptedPayload packets (type-enforced).
            // Fragmented to the relay frame budget: large payloads previously
            // failed here (single-packet prepare_outbound) and never exercised
            // the assembled inbound path over the relay.
            let packets = self
                .session_manager
                .prepare_outbound_fragmented(peer_id, payload, RELAY_FRAGMENT_BUDGET)
                .map_err(|e| SdkError::ControlSocket(format!("encrypt failed: {e}")))?;
            let peer_did = {
                let dids = self.peer_dids.read();
                dids.get(&peer_id.0).cloned().ok_or_else(|| {
                    SdkError::ControlSocket(format!("no DID for peer {}", peer_id.0))
                })?
            };
            for encrypted in &packets {
                relay.forward_encrypted(&peer_did, encrypted).await?;
            }
        } else {
            // Direct UDP
            let addr = {
                let endpoints = self.peer_endpoints.read();
                endpoints.get(&peer_id.0).map(|ep| ep.addr).ok_or_else(|| {
                    SdkError::ControlSocket(format!("no endpoint for peer {}", peer_id.0))
                })?
            };
            // Fragment to the MTU-safe budget; every produced packet fits
            // one datagram by construction.
            let packets = self
                .session_manager
                .prepare_outbound_fragmented(peer_id, payload, UDP_FRAGMENT_BUDGET)
                .map_err(|e| SdkError::ControlSocket(format!("encrypt failed: {e}")))?;
            for encrypted in &packets {
                // Round-2 review I4, now defensive: fragmentation guarantees
                // each packet fits a datagram, so this fires only if a single
                // fragment somehow cannot fit — never silently emit an
                // oversized datagram (it errors at the OS boundary or
                // IP-fragments and drops, both looking like message loss).
                if encrypted.as_bytes().len() > MAX_UDP_DATAGRAM {
                    return Err(SdkError::DatagramTooLarge {
                        size: encrypted.as_bytes().len(),
                        max: MAX_UDP_DATAGRAM,
                    });
                }
                self.socket
                    .send_to(encrypted.as_bytes(), addr)
                    .await
                    .map_err(SdkError::Io)?;
            }
        }

        Ok(())
    }

    /// Add a peer with a DID (for relay routing). Call this instead of
    /// `add_peer()` when using relay transport.
    pub fn add_peer_with_did(
        &self,
        peer_public_key: &x25519_dalek::PublicKey,
        peer_did: &str,
        peer_addr: SocketAddr,
    ) -> Result<PeerId> {
        let id = self
            .next_peer_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let peer_id = PeerId(id);

        self.session_manager
            .add_peer_with_did(
                peer_public_key,
                peer_did,
                peer_id,
                layr0_core::types::OversightMode::Autonomous,
            )
            .map_err(|e| SdkError::ControlSocket(format!("add_peer failed: {e}")))?;

        self.peer_endpoints
            .write()
            .insert(id, PeerEndpoint { addr: peer_addr });
        self.peer_dids
            .write()
            .insert(peer_id.0, peer_did.to_string());
        Ok(peer_id)
    }

    /// Add a relay-only peer by their X25519 public key and DID.
    ///
    /// Like `add_peer()` but does NOT require a UDP `SocketAddr`. Use this
    /// when the peer is reachable only through the relay WebSocket. Derives
    /// DH session keys via `SessionManager::add_peer_with_did()` so that
    /// `prepare_outbound()` / `process_inbound()` work for this peer while
    /// enforcing both DID and static-public-key v2 downgrade pins.
    pub fn add_relay_peer(
        &self,
        peer_public_key: &x25519_dalek::PublicKey,
        peer_did: &str,
    ) -> Result<PeerId> {
        let id = self
            .next_peer_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let peer_id = PeerId(id);

        self.session_manager
            .add_peer_with_did(
                peer_public_key,
                peer_did,
                peer_id,
                layr0_core::types::OversightMode::Autonomous,
            )
            .map_err(|e| SdkError::ControlSocket(format!("add_peer failed: {e}")))?;

        // Store DID for relay routing (no UDP endpoint needed)
        self.peer_dids
            .write()
            .insert(peer_id.0, peer_did.to_string());

        Ok(peer_id)
    }

    /// Check if a peer DID is known.
    pub fn peer_dids_contains(&self, did: &str) -> bool {
        self.peer_dids.read().values().any(|d| d == did)
    }

    /// Remove a peer, cleaning up AEAD session state, endpoint, and DID mappings.
    ///
    /// A new peer can be added afterward via `add_relay_peer` or `add_peer_with_did`,
    /// which allocates a fresh `PeerId` (the old one is retired). The inbound index
    /// table entry enters a cooling period before the receiver index is freed.
    ///
    /// A peer registered with `register_v2_responder_peer` also loses that
    /// registration, so it cannot open a new session under the retired id.
    pub fn remove_peer(&self, peer_id: PeerId) -> Result<()> {
        let was_responder = self.v2_peer_directory.remove_peer(peer_id);
        match self.session_manager.remove_peer(peer_id) {
            Ok(()) => {}
            // A registered responder peer has no session until it handshakes.
            Err(ProofNetError::PeerNotFound(_)) if was_responder => {}
            Err(e) => {
                return Err(SdkError::ControlSocket(format!("remove_peer failed: {e}")));
            }
        }

        self.peer_endpoints.write().remove(&peer_id.0);
        self.peer_dids.write().remove(&peer_id.0);
        self.pending_setup_replies.lock().remove(&peer_id.0);

        Ok(())
    }

    /// Remove a peer by their DID, cleaning up all associated state.
    ///
    /// Convenience wrapper for consumers that track peers by DID (e.g. layr0-mcp).
    pub fn remove_peer_by_did(&self, did: &str) -> Result<()> {
        let peer_id = {
            let dids = self.peer_dids.read();
            dids.iter()
                .find(|(_, d)| d.as_str() == did)
                .map(|(id, _)| PeerId(*id))
                .ok_or_else(|| SdkError::ControlSocket(format!("unknown peer DID: {did}")))?
        };

        self.remove_peer(peer_id)
    }

    /// Send a session_setup message through the relay to exchange receiver indices.
    ///
    /// Call this after `add_relay_peer()` to tell the remote peer what receiver
    /// index to use when sending us packets.
    pub async fn send_session_setup(&mut self, peer_id: PeerId) -> Result<()> {
        let relay = self
            .relay
            .as_mut()
            .ok_or(SdkError::ControlSocket("no relay connected".into()))?;

        let peer_did = {
            let dids = self.peer_dids.read();
            dids.get(&peer_id.0)
                .cloned()
                .ok_or_else(|| SdkError::ControlSocket(format!("no DID for peer {}", peer_id.0)))?
        };

        let our_recv_idx = self
            .session_manager
            .receiver_index_for_peer(peer_id)
            .ok_or_else(|| SdkError::ControlSocket("no receiver index allocated".into()))?;

        // The party that sends `session_setup` acts as the initiator.
        let mac = self
            .session_manager
            .session_setup_mac(peer_id, SetupRole::Initiator, our_recv_idx.0)
            .ok_or_else(|| SdkError::ControlSocket("no shared secret for MAC".into()))?;
        let mac_b64 = BASE64_STANDARD.encode(&mac);
        // Our session's ephemeral: without it the peer cannot complete the
        // forward-secret upgrade, and neither side will carry traffic.
        let payload = self
            .session_manager
            .session_setup_payload(peer_id)
            .ok_or_else(|| SdkError::ControlSocket("no session ephemeral for peer".into()))?;

        relay
            .send_session_setup(&peer_did, our_recv_idx.0, &mac_b64, &payload)
            .await?;
        self.pending_setup_replies.lock().insert(peer_id.0);
        Ok(())
    }

    fn resolve_peer_id_by_did(&self, peer_did: &str) -> Result<PeerId> {
        let dids = self.peer_dids.read();
        dids.iter()
            .find(|(_, did)| did.as_str() == peer_did)
            .map(|(id, _)| PeerId(*id))
            .ok_or_else(|| SdkError::ControlSocket(format!("unknown peer DID: {peer_did}")))
    }

    /// Set a peer's receiver index by their DID (used when processing inbound session_setup).
    pub fn set_peer_receiver_index_by_did(
        &self,
        peer_did: &str,
        their_recv_idx: u32,
    ) -> Result<()> {
        // B2 (GHST-1164): 0 is the reserved `ReceiverIndex::NONE` sentinel
        // ("remote index not yet learned"). Storing it would clobber any
        // learned index and leave a session that reports setup-complete but
        // can never send — core outbound refuses to encrypt to NONE.
        if their_recv_idx == layr0_core::types::ReceiverIndex::NONE.0 {
            return Err(SdkError::ControlSocket(format!(
                "refusing reserved NONE receiver index (0) for peer {peer_did}"
            )));
        }
        let peer_id = self.resolve_peer_id_by_did(peer_did)?;

        self.session_manager
            .set_peer_receiver_index(peer_id, layr0_core::types::ReceiverIndex(their_recv_idx))
            .map_err(|e| {
                SdkError::ControlSocket(format!("set_peer_receiver_index for peer {peer_did}: {e}"))
            })?;

        Ok(())
    }

    /// True once the session can carry traffic: the remote receiver index is
    /// learned AND the ephemeral upgrade completed (GHST-1393 — static-only
    /// sessions refuse to encrypt).
    ///
    /// `receiver_index_for_peer` is the locally allocated index, set at
    /// `add_peer`, so it is already `Some` the instant a peer is added.
    pub fn peer_session_ready(&self, peer_id: PeerId) -> bool {
        self.session_manager.is_session_upgraded(peer_id)
            && self
                .session_manager
                .their_receiver_index_for_peer(peer_id)
                .is_some_and(|idx| idx != layr0_core::types::ReceiverIndex::NONE)
    }

    fn handle_session_setup_event(&self, event: crate::relay::SessionSetupEvent) {
        tracing::info!(
            from = %event.from_did,
            receiver_index = event.receiver_index,
            "received session_setup from peer"
        );

        // B2 (GHST-1164): 0 is the reserved `ReceiverIndex::NONE` sentinel —
        // storing it would clobber any learned index and leave a session that
        // reports setup-complete but can never send. Reject at ingestion,
        // regardless of MAC validity.
        if event.receiver_index == layr0_core::types::ReceiverIndex::NONE.0 {
            tracing::warn!(from = %event.from_did,
                "session_setup carries reserved NONE receiver_index (0) — rejecting");
            return;
        }

        let peer_id = match self.resolve_peer_id_by_did(&event.from_did) {
            Ok(id) => id,
            Err(e) => {
                tracing::warn!(from = %event.from_did, error = %e,
                    "session_setup from unknown peer — rejecting");
                return;
            }
        };

        if self.session_manager.peer_wire_state(&event.from_did)
            == layr0_core::types::PeerWireVersionState::V2Pinned
            || self.session_manager.require_pq()
        {
            tracing::warn!(from = %event.from_did,
                "v1 session_setup rejected: peer pinned to wire v2 or require_pq enabled");
            return;
        }

        let Some(mac_b64) = &event.setup_mac else {
            tracing::warn!(from = %event.from_did,
                "session_setup missing MAC — rejecting");
            return;
        };
        let Ok(mac_bytes) = BASE64_STANDARD.decode(mac_b64) else {
            tracing::warn!(from = %event.from_did,
                "session_setup setup_mac invalid base64 — rejecting");
            return;
        };

        let their_eph = match layr0_core::session_manager::decode_setup_payload(&event.payload) {
            Ok(eph) => eph,
            Err(e) => {
                tracing::warn!(from = %event.from_did, error = %e,
                    "session_setup without a valid ephemeral payload — rejecting");
                return;
            }
        };

        let awaiting_reply = self.pending_setup_replies.lock().contains(&peer_id.0);
        let verified_role = if awaiting_reply
            && self.session_manager.verify_session_setup_mac(
                peer_id,
                SetupRole::Responder,
                event.receiver_index,
                &their_eph,
                &mac_bytes,
            ) {
            Some(SetupRole::Responder)
        } else if self.session_manager.verify_session_setup_mac(
            peer_id,
            SetupRole::Initiator,
            event.receiver_index,
            &their_eph,
            &mac_bytes,
        ) {
            Some(SetupRole::Initiator)
        } else {
            None
        };

        let Some(role) = verified_role else {
            tracing::warn!(from = %event.from_did,
                "session_setup MAC verification FAILED — rejecting");
            return;
        };

        // Complete the forward-secret upgrade and learn the index in one core
        // transaction (a restarted peer's Initiator setup rebuilds the session).
        match self.session_manager.accept_peer_setup(
            peer_id,
            role,
            their_eph,
            layr0_core::types::ReceiverIndex(event.receiver_index),
            &mac_bytes,
        ) {
            Ok(layr0_core::session_manager::EphemeralOutcome::Rebuilt) => {
                self.pending_setup_replies.lock().remove(&peer_id.0);
                tracing::warn!(from = %event.from_did,
                    "peer restarted — session rebuilt; call send_session_setup to re-establish");
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(from = %event.from_did, error = %e,
                    "session_setup rejected by core (ephemeral or receiver index)");
                return;
            }
        }
        if matches!(role, SetupRole::Responder) {
            self.pending_setup_replies.lock().remove(&peer_id.0);
        }
        tracing::info!(from = %event.from_did, role = ?role, "session_setup complete — AEAD ready");
    }

    /// Process any pending session_setup events from the relay.
    ///
    /// This handles the receiver index exchange automatically:
    /// - When a peer sends us a session_setup, we set their receiver index
    /// - If we don't know this peer yet, we log a warning (they need to be added first)
    ///
    /// Call this periodically or before send() to process handshake responses.
    pub fn process_session_setups(&mut self) {
        // Collect events first to avoid borrow conflict
        let mut reader_dead = false;
        let events: Vec<_> = if let Some(relay) = self.relay.as_mut() {
            let mut collected = Vec::new();
            loop {
                match relay.try_recv_session_setup() {
                    Ok(Some(event)) => collected.push(event),
                    Ok(None) => break,
                    Err(e) => {
                        // Round-2 review I2 (sibling of WsRelayClient fix): a
                        // dead reader must not look like an idle queue. Drop
                        // the dead client so callers observe "no relay".
                        tracing::warn!(error = %e, "relay reader dead — dropping relay client");
                        reader_dead = true;
                        break;
                    }
                }
            }
            collected
        } else {
            Vec::new()
        };
        if reader_dead {
            self.relay = None;
        }

        for event in events {
            self.handle_session_setup_event(event);
        }
    }

    /// Configure UCAN issuer context for per-message token generation.
    ///
    /// When configured, `send_with_envelope()` will mint a fresh leaf UCAN for
    /// each message, attaching the delegation chain + leaf to the envelope.
    pub fn configure_ucan_issuer(&mut self, issuer: UcanIssuer) {
        self.ucan_issuer = Some(issuer);
    }

    /// Store a DID for a peer that was added via `add_peer()`.
    ///
    /// Allows UCAN-authenticated envelopes for peers initially added without a DID.
    /// Peers added via `add_peer_with_did()` or `add_relay_peer()` already have
    /// their DID stored.
    pub fn set_peer_did(&self, peer_id: PeerId, did: String) {
        self.peer_dids.write().insert(peer_id.0, did);
    }

    /// Send a message wrapped in an Envelope with optional UCAN proof.
    ///
    /// Constructs an `Envelope` with all required fields, optionally mints a fresh
    /// leaf UCAN (if `ucan_issuer` is configured), serializes to CBOR, and calls
    /// `send()` with the serialized bytes.
    ///
    /// Returns the generated `correlation_id` (UUIDv4 bytes) for request/response
    /// matching.
    pub async fn send_with_envelope(
        &mut self,
        peer_id: PeerId,
        msg_type: MessageType,
        payload: &[u8],
        cmd: &str,
    ) -> Result<[u8; 16]> {
        let correlation_id = uuid::Uuid::new_v4().into_bytes();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Build UCAN proof if issuer is configured
        let ucan_proof = if let Some(issuer) = &self.ucan_issuer {
            // Resolve peer DID
            let peer_did = {
                let dids = self.peer_dids.read();
                dids.get(&peer_id.0).cloned().ok_or_else(|| {
                    SdkError::ControlSocket(format!(
                        "no DID for peer {}: use add_peer_with_did() or set_peer_did()",
                        peer_id.0
                    ))
                })?
            };

            // Mint fresh leaf token
            let exp = timestamp + 300; // 5 minutes
            let nonce = {
                let mut buf = [0u8; 16];
                use rand::RngCore;
                rand::rngs::OsRng.fill_bytes(&mut buf);
                buf.to_vec()
            };

            let leaf_token = UcanToken {
                iss: issuer.issuer_identity.to_did_key(),
                aud: peer_did.clone(),
                sub: peer_did,
                cmd: cmd.to_string(),
                pol: vec![],
                exp,
                nonce,
                prf: vec![],
            };
            let signed_leaf = leaf_token
                .sign(&issuer.issuer_identity)
                .map_err(|e| SdkError::ControlSocket(format!("UCAN leaf signing failed: {e}")))?;

            // Serialize chain as Vec<Vec<u8>> (each element is .raw bytes)
            let mut raw_vecs: Vec<Vec<u8>> = issuer
                .delegation_chain
                .iter()
                .map(|s| s.to_bytes().to_vec())
                .collect();
            raw_vecs.push(signed_leaf.to_bytes().to_vec());

            let mut cbor_buf = Vec::new();
            ciborium::into_writer(&raw_vecs, &mut cbor_buf).map_err(|e| {
                SdkError::ControlSocket(format!("UCAN proof CBOR serialization failed: {e}"))
            })?;

            Some(cbor_buf)
        } else {
            None
        };

        let envelope = Envelope {
            // Single source of truth for the on-wire version (GHST-567 compat
            // contract). Never hardcode a literal here — a bump is a coordinated
            // protocol break, guarded by `Envelope::version_is_pinned_at_one`.
            version: Envelope::CURRENT_VERSION,
            msg_type,
            ucan_proof,
            correlation_id,
            timestamp,
            payload: payload.to_vec(),
        };

        let envelope_bytes = envelope.to_cbor().map_err(|e| {
            SdkError::ControlSocket(format!("envelope CBOR serialization failed: {e}"))
        })?;

        // Size guard
        if envelope_bytes.len() > MAX_OUTBOUND_ENVELOPE_SIZE {
            return Err(SdkError::ControlSocket(format!(
                "envelope too large: {} bytes exceeds {}",
                envelope_bytes.len(),
                MAX_OUTBOUND_ENVELOPE_SIZE
            )));
        }

        self.send(peer_id, &envelope_bytes).await?;
        Ok(correlation_id)
    }

    /// Receive the next inbound message (blocks until one arrives).
    pub async fn recv(&mut self) -> Option<InboundMessage> {
        self.inbound_rx.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use layr0_core::identity::{IdentityKeypair, SigningIdentity};
    use layr0_core::types::OversightMode;
    use std::io::ErrorKind;

    /// Out-of-band ephemeral exchange for UDP-direct tests (the relay path does
    /// this via `session_setup`). Sessions carry no traffic until upgraded
    /// (GHST-1393).
    fn exchange_ephemerals(a: &SessionManager, a_peer: PeerId, b: &SessionManager, b_peer: PeerId) {
        let (a_eph, _) = a.initiate_ephemeral_exchange(a_peer).unwrap();
        let (b_eph, _) = b.initiate_ephemeral_exchange(b_peer).unwrap();
        a.complete_ephemeral_exchange(a_peer, b_eph).unwrap();
        b.complete_ephemeral_exchange(b_peer, a_eph).unwrap();
    }

    async fn new_test_agent(identity: &SigningIdentity) -> Option<StandaloneAgent> {
        match StandaloneAgent::new(identity, "127.0.0.1:0").await {
            Ok(agent) => Some(agent),
            Err(SdkError::Io(e)) if e.kind() == ErrorKind::PermissionDenied => None,
            Err(e) => panic!("agent init failed: {e}"),
        }
    }

    #[tokio::test]
    async fn standalone_binds_socket() {
        let identity = SigningIdentity::generate();
        let Some(agent) = new_test_agent(&identity).await else {
            return;
        };
        let addr = agent.local_addr().unwrap();
        assert!(addr.port() > 0);
    }

    #[tokio::test]
    async fn two_standalone_agents_exchange_message() {
        let alice_id = SigningIdentity::generate();
        let bob_id = SigningIdentity::generate();

        let Some(mut alice) = new_test_agent(&alice_id).await else {
            return;
        };
        let Some(mut bob) = new_test_agent(&bob_id).await else {
            return;
        };

        let alice_addr = alice.local_addr().unwrap();
        let bob_addr = bob.local_addr().unwrap();

        let alice_dh_pub = *alice.dh_public_key();
        let bob_dh_pub = *bob.dh_public_key();

        // Alice adds Bob
        let bob_peer_id = alice.add_peer(&bob_dh_pub, bob_addr).unwrap();
        // Bob adds Alice
        let alice_peer_id = bob.add_peer(&alice_dh_pub, alice_addr).unwrap();
        assert!(
            !alice.peer_session_ready(bob_peer_id),
            "local index at add_peer must not count as ready"
        );

        // Exchange receiver indices
        let alice_recv_for_bob = alice.receiver_index_for_peer(bob_peer_id).unwrap();
        let bob_recv_for_alice = bob.receiver_index_for_peer(alice_peer_id).unwrap();

        alice
            .set_peer_receiver_index(bob_peer_id, bob_recv_for_alice)
            .unwrap();
        bob.set_peer_receiver_index(alice_peer_id, alice_recv_for_bob)
            .unwrap();
        exchange_ephemerals(
            alice.session_manager(),
            bob_peer_id,
            bob.session_manager(),
            alice_peer_id,
        );

        // Alice sends a message to Bob
        alice.send(bob_peer_id, b"hello bob").await.unwrap();

        // Bob receives it
        let msg = tokio::time::timeout(std::time::Duration::from_secs(2), bob.recv())
            .await
            .expect("timeout waiting for message")
            .expect("channel closed");

        assert_eq!(msg.peer_id, alice_peer_id);
        assert_eq!(msg.payload, b"hello bob");

        // Bob replies
        bob.send(alice_peer_id, b"hello alice").await.unwrap();

        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), alice.recv())
            .await
            .expect("timeout waiting for reply")
            .expect("channel closed");

        assert_eq!(reply.peer_id, bob_peer_id);
        assert_eq!(reply.payload, b"hello alice");
    }

    /// B3 (GHST-1165): a payload larger than one UDP datagram round-trips over
    /// loopback — the send path fragments to MTU-sized datagrams, the inbound task
    /// reassembles, and the consumer sees one intact message. Before the fix,
    /// this send failed with `DatagramTooLarge` (no outbound fragmentation
    /// existed at any layer).
    #[tokio::test]
    async fn large_payload_fragments_and_reassembles_over_udp() {
        let Some((mut alice, mut bob, bob_peer_id, alice_peer_id)) = establish_session_pair().await
        else {
            return;
        };

        // Larger than the pre-fix single-datagram ceiling (65,507) — the exact
        // case that used to fail — and ~49 MTU-sized fragments post-fix.
        let payload: Vec<u8> = (0..(MAX_UDP_DATAGRAM + 1024))
            .map(|i| (i % 251) as u8)
            .collect();
        alice.send(bob_peer_id, &payload).await.unwrap();

        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), bob.recv())
            .await
            .expect("timeout waiting for reassembled message")
            .expect("channel closed");
        assert_eq!(msg.peer_id, alice_peer_id);
        assert_eq!(msg.payload.len(), payload.len());
        assert_eq!(
            msg.payload, payload,
            "reassembled payload must match byte-for-byte"
        );

        // The session stays healthy for ordinary traffic afterwards.
        bob.send(alice_peer_id, b"ack").await.unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), alice.recv())
            .await
            .expect("timeout waiting for ack")
            .expect("channel closed");
        assert_eq!(reply.payload, b"ack");
    }

    /// W2 (GHST-1165 follow-up): the relay-path budget fragments correctly at
    /// the boundary and every produced packet fits the relay frame budget.
    /// Exercised at the SessionManager layer (the exact calls the relay branch
    /// of `send()` makes) so no live relay is needed; the wired relay path is
    /// covered end-to-end by the MCP mock-relay suite.
    #[test]
    fn relay_budget_fragments_fit_and_reassemble() {
        use layr0_core::identity::IdentityKeypair;
        use layr0_core::session_manager::InboundOutcome;

        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let alice_pub = *alice_id.public_key();
        let bob_pub = *bob_id.public_key();
        let alice = SessionManager::new(alice_id);
        let bob = SessionManager::new(bob_id);
        alice
            .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
            .unwrap();
        bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
            .unwrap();
        let alice_recv = alice.receiver_index_for_peer(PeerId(1)).unwrap();
        let bob_recv = bob.receiver_index_for_peer(PeerId(0)).unwrap();
        alice.set_peer_receiver_index(PeerId(1), bob_recv).unwrap();
        bob.set_peer_receiver_index(PeerId(0), alice_recv).unwrap();
        exchange_ephemerals(&alice, PeerId(1), &bob, PeerId(0));

        // 26-byte Type 0x06 header + 16-byte AEAD tag per packet.
        let chunk = RELAY_FRAGMENT_BUDGET - 42;

        // Boundary: exactly one chunk is a single packet.
        let boundary = vec![0x11u8; chunk];
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &boundary, RELAY_FRAGMENT_BUDGET)
            .unwrap();
        assert_eq!(packets.len(), 1, "exact boundary must be one packet");

        // Multi-fragment: > 2 chunks → 3 packets, each within the budget,
        // reassembling byte-for-byte on the receiver's assembled path.
        let payload: Vec<u8> = (0..(2 * chunk + 100)).map(|i| (i % 251) as u8).collect();
        let packets = alice
            .prepare_outbound_fragmented(PeerId(1), &payload, RELAY_FRAGMENT_BUDGET)
            .unwrap();
        assert_eq!(packets.len(), 3);
        let mut complete = None;
        for pkt in &packets {
            assert!(
                pkt.as_bytes().len() <= RELAY_FRAGMENT_BUDGET,
                "every relay packet must fit the frame budget"
            );
            match bob.process_inbound_assembled(pkt.as_bytes()).unwrap() {
                InboundOutcome::Complete(_, p, _) => complete = Some(p),
                InboundOutcome::FragmentBuffered(_) => {}
            }
        }
        assert_eq!(complete.expect("message completed"), payload);

        // A full fragment between two DIDs of the maximum length is within the managed relay's
        // limit as a complete request body, not only as a decoded payload.
        assert_eq!(packets[0].as_bytes().len(), RELAY_FRAGMENT_BUDGET);
        let did = "d".repeat(1024);
        let body = serde_json::json!({
            "from": did,
            "to": did,
            "type": "message",
            "payload": BASE64_STANDARD.encode(packets[0].as_bytes()),
        })
        .to_string();
        assert!(
            body.len() <= MANAGED_RELAY_MAX_PAYLOAD_BYTES,
            "relay request body is {} bytes",
            body.len()
        );
    }

    /// Establish a full bidirectional session between two fresh agents over UDP
    /// loopback. Returns (alice, bob, bob_peer_id_on_alice, alice_peer_id_on_bob).
    /// Mirrors `two_standalone_agents_exchange_message`'s setup so the GHST-615
    /// oversight tests below differ only in the per-peer mode under test.
    async fn establish_session_pair() -> Option<(StandaloneAgent, StandaloneAgent, PeerId, PeerId)>
    {
        let alice_id = SigningIdentity::generate();
        let bob_id = SigningIdentity::generate();
        let alice = new_test_agent(&alice_id).await?;
        let bob = new_test_agent(&bob_id).await?;
        let alice_addr = alice.local_addr().unwrap();
        let bob_addr = bob.local_addr().unwrap();
        let alice_dh_pub = *alice.dh_public_key();
        let bob_dh_pub = *bob.dh_public_key();
        let bob_peer_id = alice.add_peer(&bob_dh_pub, bob_addr).unwrap();
        let alice_peer_id = bob.add_peer(&alice_dh_pub, alice_addr).unwrap();
        let alice_recv_for_bob = alice.receiver_index_for_peer(bob_peer_id).unwrap();
        let bob_recv_for_alice = bob.receiver_index_for_peer(alice_peer_id).unwrap();
        alice
            .set_peer_receiver_index(bob_peer_id, bob_recv_for_alice)
            .unwrap();
        bob.set_peer_receiver_index(alice_peer_id, alice_recv_for_bob)
            .unwrap();
        exchange_ephemerals(
            alice.session_manager(),
            bob_peer_id,
            bob.session_manager(),
            alice_peer_id,
        );
        Some((alice, bob, bob_peer_id, alice_peer_id))
    }

    /// GHST-615: a Blocked peer's inbound datagram must produce no InboundMessage.
    /// Positive control first (Autonomous delivers), then flip to Blocked and prove the
    /// next message is dropped — so the negative assertion can't pass on a dead session.
    #[tokio::test]
    async fn oversight_blocked_peer_message_is_dropped() {
        let Some((mut alice, mut bob, bob_peer_id, alice_peer_id)) = establish_session_pair().await
        else {
            return;
        };

        // Positive control: Autonomous (default) delivers.
        alice.send(bob_peer_id, b"control-allowed").await.unwrap();
        let ctl = tokio::time::timeout(std::time::Duration::from_secs(2), bob.recv())
            .await
            .expect("control message should be delivered")
            .expect("channel closed");
        assert_eq!(ctl.payload, b"control-allowed");

        // Flip Alice -> Blocked on Bob's side.
        bob.session_manager()
            .update_oversight_mode(alice_peer_id, OversightMode::Blocked)
            .unwrap();

        alice.send(bob_peer_id, b"should-be-blocked").await.unwrap();
        let blocked = tokio::time::timeout(std::time::Duration::from_secs(1), bob.recv()).await;
        assert!(
            blocked.is_err(),
            "Blocked peer message must NOT be delivered, got {blocked:?}"
        );
    }

    /// GHST-615 regression: a Gated peer's plaintext must never reach the consumer.
    /// This is the pass-through bug — core decrypts (returns Queue), and the old code
    /// delivered the full plaintext. The SDK has no approval queue, so it drops-with-warn.
    #[tokio::test]
    async fn oversight_gated_peer_plaintext_not_delivered() {
        let Some((mut alice, mut bob, bob_peer_id, alice_peer_id)) = establish_session_pair().await
        else {
            return;
        };

        // Positive control: Autonomous delivers.
        alice.send(bob_peer_id, b"control-allowed").await.unwrap();
        let ctl = tokio::time::timeout(std::time::Duration::from_secs(2), bob.recv())
            .await
            .expect("control message should be delivered")
            .expect("channel closed");
        assert_eq!(ctl.payload, b"control-allowed");

        // Flip Alice -> Gated on Bob's side.
        bob.session_manager()
            .update_oversight_mode(alice_peer_id, OversightMode::Gated)
            .unwrap();

        let secret = b"TOP-SECRET-gated-plaintext";
        alice.send(bob_peer_id, secret).await.unwrap();
        let gated = tokio::time::timeout(std::time::Duration::from_secs(1), bob.recv()).await;
        assert!(
            gated.is_err(),
            "Gated peer plaintext must NOT be delivered, got {gated:?}"
        );
    }

    /// GHST-615: a Monitored peer is logged (human-review signal) but STILL delivered.
    /// The tracing line is verified by review; asserting it would add a logging
    /// dev-dependency to a crate about to publish. The load-bearing behavior — delivery,
    /// which distinguishes Monitored from Blocked/Gated — is asserted here.
    #[tokio::test]
    async fn oversight_monitored_peer_logs_and_delivers() {
        let Some((mut alice, mut bob, bob_peer_id, alice_peer_id)) = establish_session_pair().await
        else {
            return;
        };

        bob.session_manager()
            .update_oversight_mode(alice_peer_id, OversightMode::Monitored)
            .unwrap();

        alice.send(bob_peer_id, b"monitored-message").await.unwrap();
        let msg = tokio::time::timeout(std::time::Duration::from_secs(2), bob.recv())
            .await
            .expect("Monitored peer message should still be delivered")
            .expect("channel closed");
        assert_eq!(msg.peer_id, alice_peer_id);
        assert_eq!(msg.payload, b"monitored-message");
    }

    #[tokio::test]
    async fn add_relay_peer_establishes_session() {
        let alice_id = SigningIdentity::generate();
        let bob_id = SigningIdentity::generate();

        let Some(alice) = new_test_agent(&alice_id).await else {
            return;
        };

        let bob_dh_pub = {
            let bob_dh = bob_id.derive_dh_keypair();
            *bob_dh.public_key()
        };

        // add_relay_peer should succeed and establish a DH session
        let bob_peer_id = alice
            .add_relay_peer(&bob_dh_pub, "did:key:z6MkBob")
            .unwrap();

        // Session should have a receiver index allocated
        let recv_idx = alice.receiver_index_for_peer(bob_peer_id);
        assert!(recv_idx.is_some(), "receiver index should be allocated");

        // DID should be stored
        let dids = alice.peer_dids.read();
        assert_eq!(dids.get(&bob_peer_id.0).unwrap(), "did:key:z6MkBob");
    }

    #[tokio::test]
    async fn remove_peer_cleans_up_all_state() {
        let alice_id = SigningIdentity::generate();
        let bob_id = SigningIdentity::generate();

        let Some(alice) = new_test_agent(&alice_id).await else {
            return;
        };

        let bob_dh_pub = {
            let bob_dh = bob_id.derive_dh_keypair();
            *bob_dh.public_key()
        };

        let bob_peer_id = alice
            .add_relay_peer(&bob_dh_pub, "did:key:z6MkBob")
            .unwrap();

        // Verify peer exists
        assert!(alice.peer_dids_contains("did:key:z6MkBob"));
        assert!(alice.receiver_index_for_peer(bob_peer_id).is_some());

        // Remove
        alice.remove_peer(bob_peer_id).unwrap();

        // Verify all state cleaned up
        assert!(!alice.peer_dids_contains("did:key:z6MkBob"));
        assert!(alice.receiver_index_for_peer(bob_peer_id).is_none());
        assert!(alice.peer_dids.read().get(&bob_peer_id.0).is_none());
    }

    #[tokio::test]
    async fn remove_peer_by_did_resolves_and_removes() {
        let alice_id = SigningIdentity::generate();
        let bob_id = SigningIdentity::generate();

        let Some(alice) = new_test_agent(&alice_id).await else {
            return;
        };

        let bob_dh_pub = {
            let bob_dh = bob_id.derive_dh_keypair();
            *bob_dh.public_key()
        };

        let bob_peer_id = alice
            .add_relay_peer(&bob_dh_pub, "did:key:z6MkBob")
            .unwrap();

        assert!(alice.peer_dids_contains("did:key:z6MkBob"));

        // Remove by DID
        alice.remove_peer_by_did("did:key:z6MkBob").unwrap();

        // Verify removed
        assert!(!alice.peer_dids_contains("did:key:z6MkBob"));
        assert!(alice.receiver_index_for_peer(bob_peer_id).is_none());
    }

    #[tokio::test]
    async fn remove_peer_by_unknown_did_returns_error() {
        let alice_id = SigningIdentity::generate();
        let Some(alice) = new_test_agent(&alice_id).await else {
            return;
        };

        let err = alice.remove_peer_by_did("did:key:z6MkUnknown").unwrap_err();
        assert!(err.to_string().contains("unknown peer DID"));
    }

    #[tokio::test]
    async fn add_remove_readd_peer() {
        let alice_id = SigningIdentity::generate();
        let bob_id = SigningIdentity::generate();

        let Some(alice) = new_test_agent(&alice_id).await else {
            return;
        };

        let bob_dh_pub = {
            let bob_dh = bob_id.derive_dh_keypair();
            *bob_dh.public_key()
        };

        // Add
        let peer_id1 = alice
            .add_relay_peer(&bob_dh_pub, "did:key:z6MkBob")
            .unwrap();
        // Remove
        alice.remove_peer(peer_id1).unwrap();
        // Re-add
        let peer_id2 = alice
            .add_relay_peer(&bob_dh_pub, "did:key:z6MkBob")
            .unwrap();

        assert!(alice.peer_dids_contains("did:key:z6MkBob"));
        assert!(alice.receiver_index_for_peer(peer_id2).is_some());
    }

    #[tokio::test]
    async fn process_session_setups_accepts_responder_reply_after_outbound_setup() {
        let alice_id = SigningIdentity::generate();
        let bob_id = SigningIdentity::generate();

        let Some(alice) = new_test_agent(&alice_id).await else {
            return;
        };
        let bob_did = bob_id.to_did_key();
        let bob_dh = bob_id.derive_dh_keypair();

        let bob_peer_id = alice.add_relay_peer(bob_dh.public_key(), &bob_did).unwrap();
        let alice_recv_for_bob = alice.receiver_index_for_peer(bob_peer_id).unwrap();

        let bob_mgr = SessionManager::new(bob_dh);
        bob_mgr
            .add_peer(alice.dh_public_key(), PeerId(0), OversightMode::Autonomous)
            .unwrap();
        // Bob accepted Alice's Initiator setup (her session ephemeral) and now
        // replies as Responder, binding it.
        let alice_payload = alice
            .session_manager()
            .session_setup_payload(bob_peer_id)
            .unwrap();
        bob_mgr
            .accept_peer_ephemeral(
                PeerId(0),
                SetupRole::Initiator,
                layr0_core::session_manager::decode_setup_payload(&alice_payload).unwrap(),
            )
            .unwrap();
        let bob_recv_for_alice = bob_mgr.receiver_index_for_peer(PeerId(0)).unwrap();
        let reply_mac = bob_mgr
            .session_setup_mac(PeerId(0), SetupRole::Responder, bob_recv_for_alice.0)
            .unwrap();
        let reply_payload = bob_mgr.session_setup_payload(PeerId(0)).unwrap();

        bob_mgr
            .set_peer_receiver_index(PeerId(0), alice_recv_for_bob)
            .unwrap();
        alice.pending_setup_replies.lock().insert(bob_peer_id.0);
        alice.handle_session_setup_event(crate::relay::SessionSetupEvent {
            from_did: bob_did,
            receiver_index: bob_recv_for_alice.0,
            setup_mac: Some(BASE64_STANDARD.encode(reply_mac)),
            payload: reply_payload,
        });

        assert!(
            alice
                .session_manager()
                .prepare_outbound(bob_peer_id, b"ready")
                .is_ok(),
            "responder reply should make the peer send-ready"
        );
        assert!(
            !alice.pending_setup_replies.lock().contains(&bob_peer_id.0),
            "accepted responder reply should clear the pending marker"
        );
    }

    /// B2 (GHST-1164): a session_setup carrying the reserved NONE sentinel
    /// (0) must never be stored — before the fix it clobbered an
    /// already-learned index back to NONE, flipping a send-ready session to
    /// one that reports setup-complete but can never send.
    #[tokio::test]
    async fn session_setup_with_none_sentinel_index_is_rejected() {
        let alice_id = SigningIdentity::generate();
        let bob_id = SigningIdentity::generate();

        let Some(alice) = new_test_agent(&alice_id).await else {
            return;
        };
        let bob_did = bob_id.to_did_key();
        let bob_dh = bob_id.derive_dh_keypair();

        let bob_peer_id = alice.add_relay_peer(bob_dh.public_key(), &bob_did).unwrap();
        let alice_recv_for_bob = alice.receiver_index_for_peer(bob_peer_id).unwrap();

        let bob_mgr = SessionManager::new(bob_dh);
        bob_mgr
            .add_peer(alice.dh_public_key(), PeerId(0), OversightMode::Autonomous)
            .unwrap();
        let bob_recv_for_alice = bob_mgr.receiver_index_for_peer(PeerId(0)).unwrap();
        bob_mgr
            .set_peer_receiver_index(PeerId(0), alice_recv_for_bob)
            .unwrap();

        // Establish a ready session via a valid initiator setup.
        let init_mac = bob_mgr
            .session_setup_mac(PeerId(0), SetupRole::Initiator, bob_recv_for_alice.0)
            .unwrap();
        alice.handle_session_setup_event(crate::relay::SessionSetupEvent {
            from_did: bob_did.clone(),
            receiver_index: bob_recv_for_alice.0,
            setup_mac: Some(BASE64_STANDARD.encode(init_mac)),
            payload: bob_mgr.session_setup_payload(PeerId(0)).unwrap(),
        });
        assert!(alice.peer_session_ready(bob_peer_id));

        // A later setup MAC'd over the sentinel must be rejected, not stored.
        let sentinel = layr0_core::types::ReceiverIndex::NONE.0;
        let sentinel_mac = bob_mgr
            .session_setup_mac(PeerId(0), SetupRole::Initiator, sentinel)
            .unwrap();
        alice.handle_session_setup_event(crate::relay::SessionSetupEvent {
            from_did: bob_did,
            receiver_index: sentinel,
            setup_mac: Some(BASE64_STANDARD.encode(sentinel_mac)),
            payload: bob_mgr.session_setup_payload(PeerId(0)).unwrap(),
        });

        assert!(
            alice.peer_session_ready(bob_peer_id),
            "sentinel setup must not clobber the learned index"
        );
        assert!(
            alice
                .session_manager()
                .prepare_outbound(bob_peer_id, b"still ready")
                .is_ok(),
            "session must remain send-ready after a sentinel setup"
        );
    }

    /// B2 (GHST-1164): the wire-facing setter refuses the NONE sentinel.
    #[tokio::test]
    async fn set_peer_receiver_index_by_did_rejects_none_sentinel() {
        let alice_id = SigningIdentity::generate();
        let bob_dh = IdentityKeypair::generate();

        let Some(alice) = new_test_agent(&alice_id).await else {
            return;
        };
        let bob_peer_id = alice
            .add_relay_peer(bob_dh.public_key(), "did:key:z6MkBob")
            .unwrap();
        alice
            .set_peer_receiver_index_by_did("did:key:z6MkBob", 42)
            .unwrap();
        // Ready also requires the ephemeral upgrade (GHST-1393).
        alice
            .session_manager()
            .complete_ephemeral_exchange(
                bob_peer_id,
                x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([5u8; 32])),
            )
            .unwrap();

        let sentinel = layr0_core::types::ReceiverIndex::NONE.0;
        assert!(
            alice
                .set_peer_receiver_index_by_did("did:key:z6MkBob", sentinel)
                .is_err(),
            "NONE sentinel must be refused"
        );
        assert!(
            alice.peer_session_ready(bob_peer_id),
            "refused sentinel must not clobber the learned index"
        );
    }

    #[tokio::test]
    async fn process_session_setups_still_accepts_unsolicited_initiator_setup() {
        let alice_id = SigningIdentity::generate();
        let bob_dh = IdentityKeypair::generate();

        let Some(alice) = new_test_agent(&alice_id).await else {
            return;
        };
        let bob_peer_id = alice
            .add_relay_peer(bob_dh.public_key(), "did:key:z6MkBob")
            .unwrap();

        let bob_mgr = SessionManager::new(bob_dh);
        bob_mgr
            .add_peer(alice.dh_public_key(), PeerId(0), OversightMode::Autonomous)
            .unwrap();
        let bob_recv_for_alice = bob_mgr.receiver_index_for_peer(PeerId(0)).unwrap();
        let init_mac = bob_mgr
            .session_setup_mac(PeerId(0), SetupRole::Initiator, bob_recv_for_alice.0)
            .unwrap();

        alice.handle_session_setup_event(crate::relay::SessionSetupEvent {
            from_did: "did:key:z6MkBob".to_string(),
            receiver_index: bob_recv_for_alice.0,
            setup_mac: Some(BASE64_STANDARD.encode(init_mac)),
            payload: bob_mgr.session_setup_payload(PeerId(0)).unwrap(),
        });

        assert!(
            alice
                .session_manager()
                .prepare_outbound(bob_peer_id, b"ready")
                .is_ok(),
            "initiator-path setup should remain accepted"
        );
    }
    #[tokio::test]
    async fn relay_admission_limit_rejects_without_growing_did_or_session_maps() {
        let identity = SigningIdentity::generate();
        let agent = StandaloneAgent::new(&identity, "127.0.0.1:0")
            .await
            .unwrap();
        let peer = SigningIdentity::generate();
        let key = *peer.derive_dh_keypair().public_key();
        for index in 0..1024 {
            agent
                .add_relay_peer(&key, &format!("did:key:fixture{index}"))
                .unwrap();
        }
        assert!(agent.add_relay_peer(&key, "did:key:rejected").is_err());
        assert_eq!(agent.session_manager().peer_count(), 1024);
        assert_eq!(agent.peer_dids.read().len(), 1024);
        assert!(!agent.peer_dids_contains("did:key:rejected"));
        assert_eq!(agent.peer_endpoints.read().len(), 0);
        agent.remove_peer(PeerId(0)).unwrap();
        agent.add_relay_peer(&key, "did:key:replacement").unwrap();
        assert_eq!(agent.session_manager().peer_count(), 1024);
        assert_eq!(agent.peer_dids.read().len(), 1024);
    }
}
