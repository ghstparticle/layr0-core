use crate::crypto::mac;
use crate::crypto::pq::{ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN};
use crate::error::{ProofNetError, Result};
use crate::types::{Counter, PacketType, ReceiverIndex, SignalByte};
use bytes::{BufMut, BytesMut};

/// Header for Type 0x01: Data-With-Ephemeral (64 bytes total)
///
/// Used for session establishment (first contact) and rekeying.
/// Carries real data AND ephemeral key material + MAC sender hint.
#[derive(Clone, Debug)]
pub struct TypeOneHeader {
    /// Inline congestion signaling
    pub signal: SignalByte,
    /// 0x0000 = first contact (no assigned index yet)
    pub receiver_index_hint: u16,
    /// Index the receiver should use to reach us
    pub sender_index: ReceiverIndex,
    /// Monotonic nonce for AEAD and replay protection
    pub counter: Counter,
    /// Sender's ephemeral X25519 public key (32 bytes)
    pub sender_ephemeral: [u8; 32],
    /// MAC over ephemeral, keyed with pairwise DH secret (16 bytes)
    pub sender_mac: [u8; 16],
}

/// Header for Type 0x02: Data (16 bytes total)
///
/// The steady-state packet. Minimal header, maximum efficiency.
/// Also used for Type 0x00 keepalives (empty payload).
#[derive(Clone, Debug)]
pub struct TypeTwoHeader {
    /// Inline congestion signaling
    pub signal: SignalByte,
    /// Reserved for future use
    pub reserved: u16,
    /// O(1) constant-time peer lookup
    pub receiver_index: ReceiverIndex,
    /// Monotonic nonce for AEAD and replay protection
    pub counter: Counter,
}

/// Minimum packet sizes (header + 16-byte AEAD tag, no payload)
pub const TYPE_ONE_MIN_SIZE: usize = 64 + 16; // 80 bytes
pub const TYPE_TWO_MIN_SIZE: usize = 16 + 16; // 32 bytes

/// Header sizes
pub const TYPE_ONE_HEADER_SIZE: usize = 64;
pub const TYPE_TWO_HEADER_SIZE: usize = 16;

/// Zero-copy wire format encoding.
pub trait WireEncode {
    /// Encode this header into the provided buffer.
    fn encode_into(&self, buf: &mut BytesMut) -> Result<()>;
    /// Returns the encoded size in bytes.
    fn encoded_len(&self) -> usize;
}

/// Zero-copy wire format decoding.
pub trait WireDecode: Sized {
    /// Decode from a byte slice. Does NOT copy -- reads directly from the buffer.
    fn decode_from(buf: &[u8]) -> Result<Self>;
}

/// Decode the packet type from the first byte of a buffer.
pub fn decode_packet_type(buf: &[u8]) -> Result<PacketType> {
    if buf.is_empty() {
        return Err(ProofNetError::PacketTooShort {
            expected: 1,
            actual: 0,
        });
    }
    PacketType::try_from(buf[0])
}

// --- WireEncode / WireDecode for TypeOneHeader ---

impl WireEncode for TypeOneHeader {
    fn encoded_len(&self) -> usize {
        TYPE_ONE_HEADER_SIZE
    }

    fn encode_into(&self, buf: &mut BytesMut) -> Result<()> {
        buf.put_u8(0x01); // type byte
        buf.put_u8(self.signal.encode()); // signal byte
        buf.put_u16(self.receiver_index_hint); // bytes 2-3
        buf.put_u32(self.sender_index.0); // bytes 4-7
        buf.put_u64(self.counter.0); // bytes 8-15
        buf.put_slice(&self.sender_ephemeral); // bytes 16-47
        buf.put_slice(&self.sender_mac); // bytes 48-63
        Ok(())
    }
}

impl WireDecode for TypeOneHeader {
    fn decode_from(buf: &[u8]) -> Result<Self> {
        if buf.len() < TYPE_ONE_HEADER_SIZE {
            return Err(ProofNetError::PacketTooShort {
                expected: TYPE_ONE_HEADER_SIZE,
                actual: buf.len(),
            });
        }
        // byte 0 is packet type (already consumed by caller or skipped)
        let signal = SignalByte::decode(buf[1]);
        let receiver_index_hint = u16::from_be_bytes([buf[2], buf[3]]);
        let sender_index = ReceiverIndex(u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]));
        let counter = Counter(u64::from_be_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]));
        let mut sender_ephemeral = [0u8; 32];
        sender_ephemeral.copy_from_slice(&buf[16..48]);
        let mut sender_mac = [0u8; 16];
        sender_mac.copy_from_slice(&buf[48..64]);

        Ok(Self {
            signal,
            receiver_index_hint,
            sender_index,
            counter,
            sender_ephemeral,
            sender_mac,
        })
    }
}

// --- WireEncode / WireDecode for TypeTwoHeader ---

impl WireEncode for TypeTwoHeader {
    fn encoded_len(&self) -> usize {
        TYPE_TWO_HEADER_SIZE
    }

    fn encode_into(&self, buf: &mut BytesMut) -> Result<()> {
        buf.put_u8(0x02); // type byte
        buf.put_u8(self.signal.encode()); // signal byte
        buf.put_u16(self.reserved); // bytes 2-3
        buf.put_u32(self.receiver_index.0); // bytes 4-7
        buf.put_u64(self.counter.0); // bytes 8-15
        Ok(())
    }
}

impl WireDecode for TypeTwoHeader {
    fn decode_from(buf: &[u8]) -> Result<Self> {
        if buf.len() < TYPE_TWO_HEADER_SIZE {
            return Err(ProofNetError::PacketTooShort {
                expected: TYPE_TWO_HEADER_SIZE,
                actual: buf.len(),
            });
        }
        let signal = SignalByte::decode(buf[1]);
        let reserved = u16::from_be_bytes([buf[2], buf[3]]);
        let receiver_index = ReceiverIndex(u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]));
        let counter = Counter(u64::from_be_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]));

        Ok(Self {
            signal,
            reserved,
            receiver_index,
            counter,
        })
    }
}

// --- CookieChallenge (Type 0x05) ---

pub const COOKIE_SIZE: usize = 16;
pub const COOKIE_CHALLENGE_SIZE: usize = 20;

/// Cookie challenge packet sent in response to an unauthenticated Type 0x01
/// when the server is under load. The client must echo the cookie in its
/// next Type 0x01 to prove it can receive replies at its claimed address.
#[derive(Clone, Debug)]
pub struct CookieChallengePacket {
    pub nonce: u16,
    pub cookie: [u8; COOKIE_SIZE],
}

impl WireEncode for CookieChallengePacket {
    fn encoded_len(&self) -> usize {
        COOKIE_CHALLENGE_SIZE
    }

    fn encode_into(&self, buf: &mut BytesMut) -> Result<()> {
        buf.put_u8(0x05); // type byte
        buf.put_u8(0x00); // reserved
        buf.put_u16(self.nonce); // bytes 2-3
        buf.put_slice(&self.cookie); // bytes 4-19
        Ok(())
    }
}

impl WireDecode for CookieChallengePacket {
    fn decode_from(buf: &[u8]) -> Result<Self> {
        if buf.len() < COOKIE_CHALLENGE_SIZE {
            return Err(ProofNetError::PacketTooShort {
                expected: COOKIE_CHALLENGE_SIZE,
                actual: buf.len(),
            });
        }
        let nonce = u16::from_be_bytes([buf[2], buf[3]]);
        let mut cookie = [0u8; COOKIE_SIZE];
        cookie.copy_from_slice(&buf[4..20]);

        Ok(Self { nonce, cookie })
    }
}

// --- Type 0x06: ApplicationMessage ---

/// Header for Type 0x06: ApplicationMessage (26 bytes total)
///
/// Used for agent-to-agent application-layer messaging. Supports fragmentation
/// of large CBOR-encoded message envelopes across multiple UDP datagrams.
#[derive(Clone, Debug)]
pub struct TypeSixHeader {
    /// Inline congestion signaling
    pub signal: SignalByte,
    /// O(1) constant-time peer lookup
    pub receiver_index: ReceiverIndex,
    /// Monotonic nonce for AEAD and replay protection
    pub counter: Counter,
    /// Message identifier (groups fragments of the same message).
    ///
    /// u64: a per-session monotonically increasing counter that never wraps in
    /// practice, so a fresh fragment can never collide with (and complete) a
    /// stale partial assembly left over from a wrapped id (GHST-1166 B1).
    pub msg_id: u64,
    /// Fragment index (0-based)
    pub fragment: u16,
    /// Total number of fragments in this message
    pub total: u16,
}

pub const TYPE_SIX_HEADER_SIZE: usize = 26;
pub const TYPE_SIX_MIN_SIZE: usize = 26 + 16; // header + AEAD tag

impl WireEncode for TypeSixHeader {
    fn encoded_len(&self) -> usize {
        TYPE_SIX_HEADER_SIZE
    }

    fn encode_into(&self, buf: &mut BytesMut) -> Result<()> {
        buf.put_u8(0x06); // byte 0: type
        buf.put_u8(self.signal.encode()); // byte 1: signal
        buf.put_u32(self.receiver_index.0); // bytes 2-5
        buf.put_u64(self.counter.0); // bytes 6-13
        buf.put_u64(self.msg_id); // bytes 14-21
        buf.put_u16(self.fragment); // bytes 22-23
        buf.put_u16(self.total); // bytes 24-25
        Ok(())
    }
}

impl WireDecode for TypeSixHeader {
    fn decode_from(buf: &[u8]) -> Result<Self> {
        if buf.len() < TYPE_SIX_HEADER_SIZE {
            return Err(ProofNetError::PacketTooShort {
                expected: TYPE_SIX_HEADER_SIZE,
                actual: buf.len(),
            });
        }
        let signal = SignalByte::decode(buf[1]);
        let receiver_index = ReceiverIndex(u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]));
        let counter = Counter(u64::from_be_bytes([
            buf[6], buf[7], buf[8], buf[9], buf[10], buf[11], buf[12], buf[13],
        ]));
        let msg_id = u64::from_be_bytes([
            buf[14], buf[15], buf[16], buf[17], buf[18], buf[19], buf[20], buf[21],
        ]);
        let fragment = u16::from_be_bytes([buf[22], buf[23]]);
        let total = u16::from_be_bytes([buf[24], buf[25]]);

        Ok(Self {
            signal,
            receiver_index,
            counter,
            msg_id,
            fragment,
            total,
        })
    }
}

/// Extract a cookie from a Type 0x01 packet if the cookie_present signal bit is set.
///
/// Returns `(Some(cookie), 80)` when cookie is present and data is sufficient,
/// otherwise `(None, 64)`. The returned offset is where ciphertext starts.
pub fn extract_type_one_cookie(
    buf: &[u8],
    header: &TypeOneHeader,
) -> (Option<[u8; COOKIE_SIZE]>, usize) {
    if header.signal.cookie_present && buf.len() >= TYPE_ONE_HEADER_SIZE + COOKIE_SIZE {
        let mut cookie = [0u8; COOKIE_SIZE];
        cookie.copy_from_slice(&buf[TYPE_ONE_HEADER_SIZE..TYPE_ONE_HEADER_SIZE + COOKIE_SIZE]);
        (Some(cookie), TYPE_ONE_HEADER_SIZE + COOKIE_SIZE)
    } else {
        (None, TYPE_ONE_HEADER_SIZE)
    }
}

// --- Wire v2: Type 0x07 (HandshakeInitPQ) & Type 0x08 (HandshakeRespPQ) ---

/// Wire protocol version numbers.
pub const WIRE_VERSION_1: u16 = 1;
pub const WIRE_VERSION_2: u16 = 2;

/// Bitmask flags for `offered_versions` in `HandshakeInitPQ` (0x07).
pub const WIRE_VERSION_BIT_V1: u16 = 1 << 0;
pub const WIRE_VERSION_BIT_V2: u16 = 1 << 1;
pub const WIRE_VERSIONS_V1_V2: u16 = WIRE_VERSION_BIT_V1 | WIRE_VERSION_BIT_V2;

/// Set in `offered_versions` by an initiator that understands [`crate::message::contract`], and
/// answered in `selected_version` by a responder that does too. Both fields are authenticated by
/// the handshake. Peers that do not know the bit ignore the offer, and are never sent the answer.
pub const WIRE_FEATURE_MESSAGE_CONTRACT: u16 = 1 << 15;

/// Single-datagram MTU budget for wire v2 handshake packets (R1, R2).
pub const MAX_HANDSHAKE_DATAGRAM_SIZE: usize = 1400;

/// Fixed byte length of the MAC-authenticated prefix of `HandshakeInitPQ` (0x07)
/// preceding `sender_mac` and optional `cookie`:
/// `type(1) + signal(1) + receiver_index_hint(2) + receiver_index(4) +
/// sender_index(4) + counter(8) + offered_versions(2) + sender_ephemeral(32) +
/// mlkem_ek(1184) = 1238`.
pub const HANDSHAKE_INIT_PQ_MAC_PREFIX_SIZE: usize =
    1 + 1 + 2 + 4 + 4 + 8 + 2 + 32 + ML_KEM_768_EK_LEN;

/// Fixed byte length of `HandshakeInitPQ` (0x07) without cookie:
/// `HANDSHAKE_INIT_PQ_MAC_PREFIX_SIZE (1238) + sender_mac(16) = 1254`.
pub const HANDSHAKE_INIT_PQ_SIZE: usize = HANDSHAKE_INIT_PQ_MAC_PREFIX_SIZE + 16;

/// Fixed byte length of `HandshakeInitPQ` (0x07) with trailing 16-byte cookie: `1270`.
pub const HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE: usize = HANDSHAKE_INIT_PQ_SIZE + COOKIE_SIZE;

/// Fixed byte length of the AEAD-sealed key-confirmation block in `HandshakeRespPQ`:
/// 32-byte confirm tag + 16-byte Poly1305 tag = 48 bytes.
pub const HANDSHAKE_CONFIRM_BLOCK_SIZE: usize = 32 + 16;

/// Fixed byte length of the authenticated header prefix in `HandshakeRespPQ` (0x08),
/// used as AAD for `confirm_block` and transcript input:
/// `type(1) + signal(1) + selected_version(2) + receiver_index(4) + sender_index(4) +
/// counter(8) + sender_ephemeral(32) + mlkem_ct(1088) = 1140`.
pub const HANDSHAKE_RESP_PQ_HEADER_SIZE: usize = 1 + 1 + 2 + 4 + 4 + 8 + 32 + ML_KEM_768_CT_LEN;

/// Fixed byte length of `HandshakeRespPQ` (0x08): `1140 + 48 = 1188`.
pub const HANDSHAKE_RESP_PQ_SIZE: usize =
    HANDSHAKE_RESP_PQ_HEADER_SIZE + HANDSHAKE_CONFIRM_BLOCK_SIZE;

const _: () = assert!(HANDSHAKE_INIT_PQ_MAC_PREFIX_SIZE == 1238);
const _: () = assert!(HANDSHAKE_INIT_PQ_SIZE == 1254);
const _: () = assert!(HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE == 1270);
const _: () = assert!(HANDSHAKE_RESP_PQ_HEADER_SIZE == 1140);
const _: () = assert!(HANDSHAKE_RESP_PQ_SIZE == 1188);
const _: () = assert!(HANDSHAKE_INIT_PQ_SIZE <= MAX_HANDSHAKE_DATAGRAM_SIZE);
const _: () = assert!(HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE <= MAX_HANDSHAKE_DATAGRAM_SIZE);
const _: () = assert!(HANDSHAKE_RESP_PQ_SIZE <= MAX_HANDSHAKE_DATAGRAM_SIZE);

/// Packet Type 0x07: `HandshakeInitPQ` (1,254 B without cookie; 1,270 B with cookie).
///
/// Single-datagram initiator flight for the wire v2 1-RTT hybrid X25519 + ML-KEM-768
/// handshake and rekey. Carries no application data (R4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeInitPQ {
    /// Inline congestion signaling; bit 6 (`cookie_present`) reflects `cookie.is_some()`.
    pub signal: SignalByte,
    /// Low-16-bit receiver hint (`0x0000` on initial handshake).
    pub receiver_index_hint: u16,
    /// `ReceiverIndex::NONE` (0) on initial handshake; live peer receiver index on rekey.
    pub receiver_index: ReceiverIndex,
    /// Receiver index the responder should address to reach us.
    pub sender_index: ReceiverIndex,
    /// Handshake/rekey counter.
    pub counter: Counter,
    /// Bitmask of wire protocol versions offered by the initiator (bound into transcript).
    pub offered_versions: u16,
    /// Initiator's ephemeral X25519 public key (32 bytes).
    pub sender_ephemeral: [u8; 32],
    /// Initiator's ephemeral ML-KEM-768 encapsulation key (1,184 bytes).
    pub mlkem_ek: [u8; ML_KEM_768_EK_LEN],
    /// 16-byte domain-separated full-prefix MAC over bytes `[0..1238]`
    /// (with `cookie_present = false`) keyed with `hint_key`.
    pub sender_mac: [u8; 16],
    /// Optional 16-byte stateless DoS cookie echoed from `0x05 CookieChallenge`.
    pub cookie: Option<[u8; COOKIE_SIZE]>,
}

impl HandshakeInitPQ {
    /// Canonical 1,238-byte MAC-authenticated prefix (all fields preceding
    /// `sender_mac`, with transient `cookie_present` cleared).
    pub fn mac_prefix(&self) -> [u8; HANDSHAKE_INIT_PQ_MAC_PREFIX_SIZE] {
        let mut buf = BytesMut::with_capacity(HANDSHAKE_INIT_PQ_MAC_PREFIX_SIZE);
        let mut sig = self.signal;
        sig.cookie_present = false;
        buf.put_u8(PacketType::HandshakeInitPQ as u8);
        buf.put_u8(sig.encode());
        buf.put_u16(self.receiver_index_hint);
        buf.put_u32(self.receiver_index.0);
        buf.put_u32(self.sender_index.0);
        buf.put_u64(self.counter.0);
        buf.put_u16(self.offered_versions);
        buf.put_slice(&self.sender_ephemeral);
        buf.put_slice(&self.mlkem_ek);
        let mut out = [0u8; HANDSHAKE_INIT_PQ_MAC_PREFIX_SIZE];
        out.copy_from_slice(&buf);
        out
    }

    /// Compute the domain-separated full-prefix v2 MAC for this packet.
    pub fn compute_mac(&self, hint_key: &[u8; 32]) -> [u8; 16] {
        mac::compute_v2_init_mac(hint_key, &self.mac_prefix())
    }

    /// Verify `self.sender_mac` over the full 1,238-byte prefix in constant time.
    pub fn verify_mac(&self, hint_key: &[u8; 32]) -> bool {
        mac::verify_v2_init_mac(hint_key, &self.mac_prefix(), &self.sender_mac)
    }

    /// Canonical 1,254-byte transcript prefix (all fields with transient cookie
    /// stripped and `cookie_present` cleared) so cookie retries keep one transcript.
    pub fn transcript_prefix(&self) -> [u8; HANDSHAKE_INIT_PQ_SIZE] {
        let mac_prefix = self.mac_prefix();
        let mut out = [0u8; HANDSHAKE_INIT_PQ_SIZE];
        out[..HANDSHAKE_INIT_PQ_MAC_PREFIX_SIZE].copy_from_slice(&mac_prefix);
        out[HANDSHAKE_INIT_PQ_MAC_PREFIX_SIZE..].copy_from_slice(&self.sender_mac);
        out
    }
}

impl WireEncode for HandshakeInitPQ {
    fn encoded_len(&self) -> usize {
        if self.cookie.is_some() {
            HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE
        } else {
            HANDSHAKE_INIT_PQ_SIZE
        }
    }

    fn encode_into(&self, buf: &mut BytesMut) -> Result<()> {
        let mut sig = self.signal;
        sig.cookie_present = self.cookie.is_some();
        buf.put_u8(PacketType::HandshakeInitPQ as u8); // byte 0
        buf.put_u8(sig.encode()); // byte 1
        buf.put_u16(self.receiver_index_hint); // bytes 2..4
        buf.put_u32(self.receiver_index.0); // bytes 4..8
        buf.put_u32(self.sender_index.0); // bytes 8..12
        buf.put_u64(self.counter.0); // bytes 12..20
        buf.put_u16(self.offered_versions); // bytes 20..22
        buf.put_slice(&self.sender_ephemeral); // bytes 22..54
        buf.put_slice(&self.mlkem_ek); // bytes 54..1238
        buf.put_slice(&self.sender_mac); // bytes 1238..1254
        if let Some(cookie) = &self.cookie {
            buf.put_slice(cookie); // bytes 1254..1270
        }
        Ok(())
    }
}

impl WireDecode for HandshakeInitPQ {
    /// Exact-length decoder (KTD2): rejects any buffer whose length does not
    /// exactly equal `1,254` (no cookie) or `1,270` (`cookie_present` set).
    fn decode_from(buf: &[u8]) -> Result<Self> {
        if buf.len() < 2 {
            return Err(ProofNetError::PacketTooShort {
                expected: HANDSHAKE_INIT_PQ_SIZE,
                actual: buf.len(),
            });
        }
        if buf[0] != PacketType::HandshakeInitPQ as u8 {
            return Err(ProofNetError::MalformedPacket);
        }
        let signal = SignalByte::decode_strict(buf[1])?;
        let expected_len = if signal.cookie_present {
            HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE
        } else {
            HANDSHAKE_INIT_PQ_SIZE
        };
        if buf.len() != expected_len {
            return Err(ProofNetError::MalformedPacket);
        }

        let receiver_index_hint = u16::from_be_bytes([buf[2], buf[3]]);
        let receiver_index = ReceiverIndex(u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]));
        let sender_index = ReceiverIndex(u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]));
        let counter = Counter(u64::from_be_bytes([
            buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
        ]));
        let offered_versions = u16::from_be_bytes([buf[20], buf[21]]);

        let mut sender_ephemeral = [0u8; 32];
        sender_ephemeral.copy_from_slice(&buf[22..54]);

        let mut mlkem_ek = [0u8; ML_KEM_768_EK_LEN];
        mlkem_ek.copy_from_slice(&buf[54..1238]);

        let mut sender_mac = [0u8; 16];
        sender_mac.copy_from_slice(&buf[1238..1254]);

        let cookie = if signal.cookie_present {
            let mut c = [0u8; COOKIE_SIZE];
            c.copy_from_slice(&buf[1254..1270]);
            Some(c)
        } else {
            None
        };

        Ok(Self {
            signal,
            receiver_index_hint,
            receiver_index,
            sender_index,
            counter,
            offered_versions,
            sender_ephemeral,
            mlkem_ek,
            sender_mac,
            cookie,
        })
    }
}

/// Packet Type 0x08: `HandshakeRespPQ` (1,188 B fixed).
///
/// Single-datagram responder flight carrying the responder's ephemeral X25519
/// public key, ML-KEM-768 ciphertext, and AEAD-sealed key-confirmation block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeRespPQ {
    /// Inline congestion signaling.
    pub signal: SignalByte,
    /// Selected wire protocol version (`2` for wire v2; bound into transcript & AAD).
    pub selected_version: u16,
    /// Initiator's `sender_index` from `0x07` (routes response to pending session).
    pub receiver_index: ReceiverIndex,
    /// Responder's receiver index (initiator stamps this on outbound data packets).
    pub sender_index: ReceiverIndex,
    /// Response counter (used as AEAD nonce for `confirm_block` and replay window).
    pub counter: Counter,
    /// Responder's ephemeral X25519 public key (32 bytes).
    pub sender_ephemeral: [u8; 32],
    /// ML-KEM-768 ciphertext encapsulated to the initiator's `mlkem_ek` (1,088 bytes).
    pub mlkem_ct: [u8; ML_KEM_768_CT_LEN],
    /// AEAD-sealed 32-byte confirmation tag + 16-byte Poly1305 tag (48 bytes).
    pub confirm_block: [u8; HANDSHAKE_CONFIRM_BLOCK_SIZE],
}

impl HandshakeRespPQ {
    /// Return the exact 1,140-byte authenticated header prefix preceding
    /// `confirm_block` (used as AEAD AAD and transcript input).
    pub fn aad_bytes(&self) -> [u8; HANDSHAKE_RESP_PQ_HEADER_SIZE] {
        let mut buf = BytesMut::with_capacity(HANDSHAKE_RESP_PQ_HEADER_SIZE);
        buf.put_u8(PacketType::HandshakeRespPQ as u8);
        buf.put_u8(self.signal.encode());
        buf.put_u16(self.selected_version);
        buf.put_u32(self.receiver_index.0);
        buf.put_u32(self.sender_index.0);
        buf.put_u64(self.counter.0);
        buf.put_slice(&self.sender_ephemeral);
        buf.put_slice(&self.mlkem_ct);
        let mut out = [0u8; HANDSHAKE_RESP_PQ_HEADER_SIZE];
        out.copy_from_slice(&buf);
        out
    }
}

impl WireEncode for HandshakeRespPQ {
    fn encoded_len(&self) -> usize {
        HANDSHAKE_RESP_PQ_SIZE
    }

    fn encode_into(&self, buf: &mut BytesMut) -> Result<()> {
        buf.put_u8(PacketType::HandshakeRespPQ as u8); // byte 0
        buf.put_u8(self.signal.encode()); // byte 1
        buf.put_u16(self.selected_version); // bytes 2..4
        buf.put_u32(self.receiver_index.0); // bytes 4..8
        buf.put_u32(self.sender_index.0); // bytes 8..12
        buf.put_u64(self.counter.0); // bytes 12..20
        buf.put_slice(&self.sender_ephemeral); // bytes 20..52
        buf.put_slice(&self.mlkem_ct); // bytes 52..1140
        buf.put_slice(&self.confirm_block); // bytes 1140..1188
        Ok(())
    }
}

impl WireDecode for HandshakeRespPQ {
    /// Exact-length decoder (KTD2): rejects any buffer whose length does not
    /// exactly equal `1,188` bytes.
    fn decode_from(buf: &[u8]) -> Result<Self> {
        if buf.is_empty() {
            return Err(ProofNetError::PacketTooShort {
                expected: HANDSHAKE_RESP_PQ_SIZE,
                actual: 0,
            });
        }
        if buf[0] != PacketType::HandshakeRespPQ as u8 {
            return Err(ProofNetError::MalformedPacket);
        }
        if buf.len() != HANDSHAKE_RESP_PQ_SIZE {
            return Err(ProofNetError::MalformedPacket);
        }

        let signal = SignalByte::decode_strict(buf[1])?;
        let selected_version = u16::from_be_bytes([buf[2], buf[3]]);
        let receiver_index = ReceiverIndex(u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]));
        let sender_index = ReceiverIndex(u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]));
        let counter = Counter(u64::from_be_bytes([
            buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
        ]));

        let mut sender_ephemeral = [0u8; 32];
        sender_ephemeral.copy_from_slice(&buf[20..52]);

        let mut mlkem_ct = [0u8; ML_KEM_768_CT_LEN];
        mlkem_ct.copy_from_slice(&buf[52..1140]);

        let mut confirm_block = [0u8; HANDSHAKE_CONFIRM_BLOCK_SIZE];
        confirm_block.copy_from_slice(&buf[1140..1188]);

        Ok(Self {
            signal,
            selected_version,
            receiver_index,
            sender_index,
            counter,
            sender_ephemeral,
            mlkem_ct,
            confirm_block,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_type_one() -> TypeOneHeader {
        TypeOneHeader {
            signal: SignalByte {
                queue_depth: 1,
                loss_rate: 2,
                rtt_class: 3,
                cookie_present: false,
            },
            receiver_index_hint: 0xABCD,
            sender_index: ReceiverIndex(0x12345678),
            counter: Counter(0xDEADBEEF_CAFEBABE),
            sender_ephemeral: [0x42; 32],
            sender_mac: [0x77; 16],
        }
    }

    fn sample_type_two() -> TypeTwoHeader {
        TypeTwoHeader {
            signal: SignalByte {
                queue_depth: 3,
                loss_rate: 1,
                rtt_class: 2,
                cookie_present: false,
            },
            reserved: 0x0000,
            receiver_index: ReceiverIndex(0xAABBCCDD),
            counter: Counter(0x0102030405060708),
        }
    }

    #[test]
    fn roundtrip_type_one() {
        let original = sample_type_one();
        let mut buf = BytesMut::with_capacity(TYPE_ONE_HEADER_SIZE);
        original.encode_into(&mut buf).unwrap();
        assert_eq!(buf.len(), TYPE_ONE_HEADER_SIZE);

        let decoded = TypeOneHeader::decode_from(&buf).unwrap();
        assert_eq!(decoded.signal.queue_depth, original.signal.queue_depth);
        assert_eq!(decoded.signal.loss_rate, original.signal.loss_rate);
        assert_eq!(decoded.signal.rtt_class, original.signal.rtt_class);
        assert_eq!(decoded.receiver_index_hint, original.receiver_index_hint);
        assert_eq!(decoded.sender_index, original.sender_index);
        assert_eq!(decoded.counter, original.counter);
        assert_eq!(decoded.sender_ephemeral, original.sender_ephemeral);
        assert_eq!(decoded.sender_mac, original.sender_mac);
    }

    #[test]
    fn roundtrip_type_two() {
        let original = sample_type_two();
        let mut buf = BytesMut::with_capacity(TYPE_TWO_HEADER_SIZE);
        original.encode_into(&mut buf).unwrap();
        assert_eq!(buf.len(), TYPE_TWO_HEADER_SIZE);

        let decoded = TypeTwoHeader::decode_from(&buf).unwrap();
        assert_eq!(decoded.signal.queue_depth, original.signal.queue_depth);
        assert_eq!(decoded.signal.loss_rate, original.signal.loss_rate);
        assert_eq!(decoded.signal.rtt_class, original.signal.rtt_class);
        assert_eq!(decoded.reserved, original.reserved);
        assert_eq!(decoded.receiver_index, original.receiver_index);
        assert_eq!(decoded.counter, original.counter);
    }

    #[test]
    fn truncated_type_one() {
        let buf = [0u8; TYPE_ONE_HEADER_SIZE - 1];
        let err = TypeOneHeader::decode_from(&buf).unwrap_err();
        match err {
            ProofNetError::PacketTooShort { expected, actual } => {
                assert_eq!(expected, TYPE_ONE_HEADER_SIZE);
                assert_eq!(actual, TYPE_ONE_HEADER_SIZE - 1);
            }
            other => panic!("expected PacketTooShort, got: {other:?}"),
        }
    }

    #[test]
    fn truncated_type_two() {
        let buf = [0u8; TYPE_TWO_HEADER_SIZE - 1];
        let err = TypeTwoHeader::decode_from(&buf).unwrap_err();
        match err {
            ProofNetError::PacketTooShort { expected, actual } => {
                assert_eq!(expected, TYPE_TWO_HEADER_SIZE);
                assert_eq!(actual, TYPE_TWO_HEADER_SIZE - 1);
            }
            other => panic!("expected PacketTooShort, got: {other:?}"),
        }
    }

    #[test]
    fn unknown_packet_type() {
        let buf = [0xFF, 0x00, 0x00, 0x00];
        let err = decode_packet_type(&buf).unwrap_err();
        match err {
            ProofNetError::UnknownPacketType(0xFF) => {}
            other => panic!("expected UnknownPacketType(0xFF), got: {other:?}"),
        }
    }

    #[test]
    fn decode_packet_type_empty_buffer() {
        let buf: &[u8] = &[];
        let err = decode_packet_type(buf).unwrap_err();
        match err {
            ProofNetError::PacketTooShort {
                expected: 1,
                actual: 0,
            } => {}
            other => panic!("expected PacketTooShort, got: {other:?}"),
        }
    }

    #[test]
    fn decode_packet_type_valid() {
        assert_eq!(decode_packet_type(&[0x00]).unwrap(), PacketType::Keepalive);
        assert_eq!(
            decode_packet_type(&[0x01]).unwrap(),
            PacketType::DataWithEphemeral
        );
        assert_eq!(decode_packet_type(&[0x02]).unwrap(), PacketType::Data);
        assert_eq!(
            decode_packet_type(&[0x06]).unwrap(),
            PacketType::ApplicationMessage
        );
    }

    #[test]
    fn type_one_wire_layout() {
        let header = sample_type_one();
        let mut buf = BytesMut::with_capacity(TYPE_ONE_HEADER_SIZE);
        header.encode_into(&mut buf).unwrap();

        // byte 0: type
        assert_eq!(buf[0], 0x01);
        // byte 1: signal
        assert_eq!(buf[1], header.signal.encode());
        // bytes 2-3: receiver_index_hint big-endian
        assert_eq!(&buf[2..4], &0xABCDu16.to_be_bytes());
        // bytes 4-7: sender_index big-endian
        assert_eq!(&buf[4..8], &0x12345678u32.to_be_bytes());
        // bytes 8-15: counter big-endian
        assert_eq!(&buf[8..16], &0xDEADBEEF_CAFEBABEu64.to_be_bytes());
        // bytes 16-47: ephemeral
        assert_eq!(&buf[16..48], &[0x42u8; 32]);
        // bytes 48-63: mac
        assert_eq!(&buf[48..64], &[0x77u8; 16]);
    }

    fn sample_type_six() -> TypeSixHeader {
        TypeSixHeader {
            signal: SignalByte {
                queue_depth: 1,
                loss_rate: 0,
                rtt_class: 2,
                cookie_present: false,
            },
            receiver_index: ReceiverIndex(0xAABBCCDD),
            counter: Counter(0x0102030405060708),
            msg_id: 0x1234,
            fragment: 0x0002,
            total: 0x0005,
        }
    }

    #[test]
    fn roundtrip_type_six() {
        let original = sample_type_six();
        let mut buf = BytesMut::with_capacity(TYPE_SIX_HEADER_SIZE);
        original.encode_into(&mut buf).unwrap();
        assert_eq!(buf.len(), TYPE_SIX_HEADER_SIZE);

        let decoded = TypeSixHeader::decode_from(&buf).unwrap();
        assert_eq!(decoded.signal.queue_depth, original.signal.queue_depth);
        assert_eq!(decoded.signal.rtt_class, original.signal.rtt_class);
        assert_eq!(decoded.receiver_index, original.receiver_index);
        assert_eq!(decoded.counter, original.counter);
        assert_eq!(decoded.msg_id, original.msg_id);
        assert_eq!(decoded.fragment, original.fragment);
        assert_eq!(decoded.total, original.total);
    }

    #[test]
    fn truncated_type_six() {
        let buf = [0u8; TYPE_SIX_HEADER_SIZE - 1];
        let err = TypeSixHeader::decode_from(&buf).unwrap_err();
        match err {
            ProofNetError::PacketTooShort { expected, actual } => {
                assert_eq!(expected, TYPE_SIX_HEADER_SIZE);
                assert_eq!(actual, TYPE_SIX_HEADER_SIZE - 1);
            }
            other => panic!("expected PacketTooShort, got: {other:?}"),
        }
    }

    #[test]
    fn type_six_wire_layout() {
        let header = sample_type_six();
        let mut buf = BytesMut::with_capacity(TYPE_SIX_HEADER_SIZE);
        header.encode_into(&mut buf).unwrap();

        // byte 0: type
        assert_eq!(buf[0], 0x06);
        // byte 1: signal
        assert_eq!(buf[1], header.signal.encode());
        // bytes 2-5: receiver_index big-endian
        assert_eq!(&buf[2..6], &0xAABBCCDDu32.to_be_bytes());
        // bytes 6-13: counter big-endian
        assert_eq!(&buf[6..14], &0x0102030405060708u64.to_be_bytes());
        // bytes 14-21: msg_id big-endian (u64)
        assert_eq!(&buf[14..22], &0x1234u64.to_be_bytes());
        // bytes 22-23: fragment big-endian
        assert_eq!(&buf[22..24], &0x0002u16.to_be_bytes());
        // bytes 24-25: total big-endian
        assert_eq!(&buf[24..26], &0x0005u16.to_be_bytes());
    }

    fn sample_handshake_init_pq(with_cookie: bool) -> HandshakeInitPQ {
        let mut ek = [0u8; ML_KEM_768_EK_LEN];
        for (i, b) in ek.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        HandshakeInitPQ {
            signal: SignalByte {
                queue_depth: 1,
                loss_rate: 2,
                rtt_class: 3,
                cookie_present: with_cookie,
            },
            receiver_index_hint: 0x0000,
            receiver_index: ReceiverIndex::NONE,
            sender_index: ReceiverIndex(0x1122_3344),
            counter: Counter(0x0102_0304_0506_0708),
            offered_versions: WIRE_VERSIONS_V1_V2,
            sender_ephemeral: [0x24; 32],
            mlkem_ek: ek,
            sender_mac: [0x99; 16],
            cookie: if with_cookie { Some([0x5A; 16]) } else { None },
        }
    }

    fn sample_handshake_resp_pq() -> HandshakeRespPQ {
        let mut ct = [0u8; ML_KEM_768_CT_LEN];
        for (i, b) in ct.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(11).wrapping_add(5);
        }
        HandshakeRespPQ {
            signal: SignalByte {
                queue_depth: 2,
                loss_rate: 0,
                rtt_class: 1,
                cookie_present: false,
            },
            selected_version: WIRE_VERSION_2,
            receiver_index: ReceiverIndex(0x1122_3344),
            sender_index: ReceiverIndex(0x5566_7788),
            counter: Counter(0x0000_0000_0000_0001),
            sender_ephemeral: [0x48; 32],
            mlkem_ct: ct,
            confirm_block: [0xCC; HANDSHAKE_CONFIRM_BLOCK_SIZE],
        }
    }

    #[test]
    fn roundtrip_handshake_init_pq_without_and_with_cookie() {
        for with_cookie in [false, true] {
            let orig = sample_handshake_init_pq(with_cookie);
            let mut buf = BytesMut::with_capacity(orig.encoded_len());
            orig.encode_into(&mut buf).unwrap();
            let expected_len = if with_cookie {
                HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE
            } else {
                HANDSHAKE_INIT_PQ_SIZE
            };
            assert_eq!(buf.len(), expected_len);
            assert!(buf.len() <= MAX_HANDSHAKE_DATAGRAM_SIZE);

            let decoded = HandshakeInitPQ::decode_from(&buf).unwrap();
            assert_eq!(decoded, orig);
        }
    }

    #[test]
    fn roundtrip_handshake_resp_pq() {
        let orig = sample_handshake_resp_pq();
        let mut buf = BytesMut::with_capacity(orig.encoded_len());
        orig.encode_into(&mut buf).unwrap();
        assert_eq!(buf.len(), HANDSHAKE_RESP_PQ_SIZE);
        assert!(buf.len() <= MAX_HANDSHAKE_DATAGRAM_SIZE);

        let decoded = HandshakeRespPQ::decode_from(&buf).unwrap();
        assert_eq!(decoded, orig);
    }

    #[test]
    fn handshake_init_pq_exact_length_enforced() {
        for with_cookie in [false, true] {
            let orig = sample_handshake_init_pq(with_cookie);
            let mut buf = BytesMut::with_capacity(orig.encoded_len() + 1);
            orig.encode_into(&mut buf).unwrap();

            // 1 byte short -> MalformedPacket
            let short = &buf[..buf.len() - 1];
            assert!(matches!(
                HandshakeInitPQ::decode_from(short),
                Err(ProofNetError::MalformedPacket)
            ));

            // 1 byte long -> MalformedPacket
            let mut long = buf.to_vec();
            long.push(0x00);
            assert!(matches!(
                HandshakeInitPQ::decode_from(&long),
                Err(ProofNetError::MalformedPacket)
            ));
        }
    }

    #[test]
    fn handshake_resp_pq_exact_length_enforced() {
        let orig = sample_handshake_resp_pq();
        let mut buf = BytesMut::with_capacity(orig.encoded_len() + 1);
        orig.encode_into(&mut buf).unwrap();

        assert!(matches!(
            HandshakeRespPQ::decode_from(&buf[..buf.len() - 1]),
            Err(ProofNetError::MalformedPacket)
        ));

        let mut long = buf.to_vec();
        long.push(0x00);
        assert!(matches!(
            HandshakeRespPQ::decode_from(&long),
            Err(ProofNetError::MalformedPacket)
        ));
    }

    #[test]
    fn decode_packet_type_v2_and_unknown_0x09() {
        assert_eq!(
            decode_packet_type(&[0x07]).unwrap(),
            PacketType::HandshakeInitPQ
        );
        assert_eq!(
            decode_packet_type(&[0x08]).unwrap(),
            PacketType::HandshakeRespPQ
        );
        assert!(matches!(
            decode_packet_type(&[0x09]),
            Err(ProofNetError::UnknownPacketType(0x09))
        ));
    }
}
