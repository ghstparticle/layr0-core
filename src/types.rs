use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// AEAD-encrypted payload. Can only be constructed by `SessionManager::prepare_outbound()`.
/// Prevents passing plaintext to transport layers (relay, UDP).
#[derive(Debug, Clone)]
pub struct EncryptedPayload(pub(crate) Vec<u8>);

impl EncryptedPayload {
    /// Access the raw ciphertext bytes (for serialization/transport).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume and return the raw ciphertext bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Length of the ciphertext.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the ciphertext is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Oversight mode for a peer — controls human visibility into agent communication.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OversightMode {
    Blocked,
    Gated,
    Monitored,
    #[default]
    Autonomous,
}

impl OversightMode {
    /// Convert to u8 for atomic storage.
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Blocked => 0,
            Self::Gated => 1,
            Self::Monitored => 2,
            Self::Autonomous => 3,
        }
    }

    /// Convert from u8. Unknown values default to Blocked (fail-closed).
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Blocked,
            1 => Self::Gated,
            2 => Self::Monitored,
            3 => Self::Autonomous,
            _ => Self::Blocked,
        }
    }
}

/// ChaCha20-Poly1305 session key (32 bytes). Zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionKey([u8; 32]);

impl SessionKey {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Directional session keys. Zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeyPair {
    pub send: SessionKey,
    pub recv: SessionKey,
}

/// Receiver index for O(1) peer lookup (4 bytes, randomly generated).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ReceiverIndex(pub u32);

impl ReceiverIndex {
    /// The null index (first-contact, no assigned index yet).
    pub const NONE: Self = Self(0);

    /// Generate a random index. Caller MUST check for collisions.
    pub fn random() -> Self {
        let mut val = OsRng.next_u32();
        // Ensure we never generate the reserved NONE index
        while val == 0 {
            val = OsRng.next_u32();
        }
        Self(val)
    }

    /// Check if this is a group index (high bit set).
    pub fn is_group(&self) -> bool {
        self.0 & 0x8000_0000 != 0
    }
}

/// Per-key-phase monotonic counter. Starts at 0 for each new key derivation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Counter(pub u64);

/// Key phase identifier. Increments on each key derivation (initial=0, upgraded=1, rekey=2,3,...).
/// Internal tracking only — does NOT appear in the wire format. Cross-phase nonce safety is
/// guaranteed by each phase having unique HKDF-derived keys, not by nonce prefixes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyPhase(pub u16);

/// Packet type discriminant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PacketType {
    Keepalive = 0x00,
    DataWithEphemeral = 0x01,
    Data = 0x02,
    DataWithEphemeralGroup = 0x03,
    DataGroup = 0x04,
    CookieChallenge = 0x05,
    ApplicationMessage = 0x06,
    HandshakeInitPQ = 0x07,
    HandshakeRespPQ = 0x08,
}

impl TryFrom<u8> for PacketType {
    type Error = crate::error::ProofNetError;

    fn try_from(v: u8) -> crate::error::Result<Self> {
        match v {
            0x00 => Ok(PacketType::Keepalive),
            0x01 => Ok(PacketType::DataWithEphemeral),
            0x02 => Ok(PacketType::Data),
            0x03 => Ok(PacketType::DataWithEphemeralGroup),
            0x04 => Ok(PacketType::DataGroup),
            0x05 => Ok(PacketType::CookieChallenge),
            0x06 => Ok(PacketType::ApplicationMessage),
            0x07 => Ok(PacketType::HandshakeInitPQ),
            0x08 => Ok(PacketType::HandshakeRespPQ),
            _ => Err(crate::error::ProofNetError::UnknownPacketType(v)),
        }
    }
}

/// Signal byte (inline congestion info, 1 byte).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignalByte {
    /// bits 0-1
    pub queue_depth: u8,
    /// bits 2-3
    pub loss_rate: u8,
    /// bits 4-5
    pub rtt_class: u8,
    /// bit 6: cookie is present after header
    pub cookie_present: bool,
}

impl SignalByte {
    pub fn encode(&self) -> u8 {
        (self.queue_depth & 0x03)
            | ((self.loss_rate & 0x03) << 2)
            | ((self.rtt_class & 0x03) << 4)
            | (if self.cookie_present { 1 << 6 } else { 0 })
    }

    pub fn decode(byte: u8) -> Self {
        Self {
            queue_depth: byte & 0x03,
            loss_rate: (byte >> 2) & 0x03,
            rtt_class: (byte >> 4) & 0x03,
            cookie_present: (byte >> 6) & 0x01 != 0,
        }
    }

    /// Strict decoder for wire v2 (`0x07` / `0x08`) packets: rejects bytes
    /// with reserved bit 7 (`0x80`) set so accepted wire bytes match
    /// authenticated bytes canonically (Lean `Wire.V2.signal_bit7_malleable`).
    pub fn decode_strict(byte: u8) -> crate::error::Result<Self> {
        if byte & 0x80 != 0 {
            return Err(crate::error::ProofNetError::MalformedPacket);
        }
        Ok(Self::decode(byte))
    }
}

/// Typed persistence key for sticky wire-version downgrade pins (R5, P1-A).
///
/// Exporting and importing both DID and static-public-key pins through a
/// single typed key makes unpersisted pubkey pins impossible across restarts.
#[derive(
    Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum VersionPinKey {
    /// Peer DID string (e.g., `did:key:...`).
    Did(String),
    /// Peer static X25519 public key bytes.
    PublicKey([u8; 32]),
}

impl VersionPinKey {
    /// Construct a pubkey pin key from an X25519 public key.
    pub fn from_public_key(pk: &x25519_dalek::PublicKey) -> Self {
        Self::PublicKey(*pk.as_bytes())
    }
}

/// Session state enum (used in peer table).
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Initial,
    AwaitingConfirm,
    /// Wire v2 responder has replied with `0x08` and installed hybrid keys for
    /// inbound decryption, but refuses to emit application data until the
    /// initiator's first AEAD-valid packet confirms key agreement.
    ResponderUnconfirmed,
    Upgraded,
    Rekeying,
    Expired,
}

/// Per-peer responder wire-version pinning state (R5).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerWireVersionState {
    #[default]
    Unknown,
    V1Only,
    V2Pinned,
}
