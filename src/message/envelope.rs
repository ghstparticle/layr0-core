use serde::{Deserialize, Serialize};

use crate::error::{ProofNetError, Result};

/// Maximum CBOR payload size for envelope deserialization (64 KiB).
/// Matches the relay's MAX_PAYLOAD_CHARS (87,382 chars ≈ 64 KiB base64-decoded).
const MAX_ENVELOPE_CBOR_SIZE: usize = 65_536;

/// Application-layer message types for A2A agent communication.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MessageType {
    /// Agent capability advertisement (A2A Agent Card)
    AgentCard = 0,
    /// Create a new task for execution by a remote agent
    TaskCreate = 1,
    /// Status update for an in-progress task
    TaskStatus = 2,
    /// Final result of a completed task
    TaskResult = 3,
    /// Direct method invocation on a remote agent
    Invoke = 4,
    /// Peer introduction (forwarded by a mutual peer)
    Introduction = 5,
    /// Oversight/governance message from a supervisor agent
    Oversight = 6,
}

/// CBOR-encoded message envelope carried inside Type 0x06 packets.
///
/// After AEAD decryption and fragment reassembly, the payload of a Type 0x06
/// packet is a CBOR-serialized Envelope. The `payload` field contains the
/// inner message body whose schema depends on `msg_type`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    /// Envelope format version. The on-wire compat contract (GHST-567): this is
    /// `1` for the published `0.1.0` line. See [`Envelope::CURRENT_VERSION`] —
    /// bumping it is a deliberate protocol break, not a silent edit.
    pub version: u8,
    /// Discriminant for the inner payload schema
    pub msg_type: MessageType,
    /// UCAN authorization chain, CBOR-serialized as `Vec<Vec<u8>>` where each
    /// inner `Vec<u8>` is a `SignedUcan`'s raw bytes (recoverable via
    /// `SignedUcan::from_bytes()`). Populated by SDK `send_with_envelope()` when
    /// agent has UCAN issuer configured. Each message gets a fresh leaf token
    /// with a unique nonce.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ucan_proof: Option<Vec<u8>>,
    /// Correlation ID for request/response matching (16 bytes, typically UUIDv4)
    pub correlation_id: [u8; 16],
    /// Unix timestamp in seconds (when the message was created)
    pub timestamp: u64,
    /// Inner message body (opaque bytes; schema determined by msg_type)
    pub payload: Vec<u8>,
}

impl Envelope {
    /// The current on-wire envelope format version.
    ///
    /// This is the single source of truth for the version stamped onto outbound
    /// envelopes (see the SDK send path). It is part of the published wire-format
    /// compat contract: once `0.1.0` ships to PyPI, old clients are immortal, so a
    /// silent bump here would break interop without any negotiation path. Changing
    /// it is a coordinated protocol break — pair it with relay version negotiation /
    /// `upgrade_required` handling and update the deprecation policy in `SECURITY.md`.
    /// The golden fixtures and `version_is_pinned_at_one` guard this against a
    /// silent change (CI fails if it drifts).
    pub const CURRENT_VERSION: u8 = 1;

    /// Envelope v2 format carrying COSE ML-DSA-65 / dual-signed delegations (R11).
    /// Only emitted to peers whose signed Agent Card or DID Document advertises wire >= 2.
    pub const V2_VERSION: u8 = 2;

    /// True if this envelope's `version` is either v1 (legacy `SignedUcan`) or v2 (COSE delegation).
    pub const fn is_supported_version(&self) -> bool {
        self.version == Self::CURRENT_VERSION || self.version == Self::V2_VERSION
    }

    /// Serialize this envelope to CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf)
            .map_err(|e| ProofNetError::CborEncode(e.to_string()))?;
        Ok(buf)
    }

    /// Deserialize an envelope from CBOR bytes.
    pub fn from_cbor(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_ENVELOPE_CBOR_SIZE {
            return Err(ProofNetError::MessageTooLarge {
                size: data.len(),
                max: MAX_ENVELOPE_CBOR_SIZE,
            });
        }
        ciborium::from_reader(data).map_err(|e| ProofNetError::CborDecode(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_envelope() -> Envelope {
        Envelope {
            version: 1,
            msg_type: MessageType::TaskCreate,
            ucan_proof: None,
            correlation_id: [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10,
            ],
            timestamp: 1711500000,
            payload: b"hello agent".to_vec(),
        }
    }

    #[test]
    fn cbor_roundtrip() {
        let original = sample_envelope();
        let bytes = original.to_cbor().unwrap();
        let decoded = Envelope::from_cbor(&bytes).unwrap();

        assert_eq!(decoded.version, original.version);
        assert_eq!(decoded.msg_type, original.msg_type);
        assert_eq!(decoded.ucan_proof, original.ucan_proof);
        assert_eq!(decoded.correlation_id, original.correlation_id);
        assert_eq!(decoded.timestamp, original.timestamp);
        assert_eq!(decoded.payload, original.payload);
    }

    #[test]
    fn cbor_roundtrip_with_ucan() {
        let mut env = sample_envelope();
        env.ucan_proof = Some(vec![0xDE, 0xAD, 0xBE, 0xEF]);

        let bytes = env.to_cbor().unwrap();
        let decoded = Envelope::from_cbor(&bytes).unwrap();
        assert_eq!(decoded.ucan_proof, Some(vec![0xDE, 0xAD, 0xBE, 0xEF]));
    }

    #[test]
    fn cbor_roundtrip_all_message_types() {
        let types = [
            MessageType::AgentCard,
            MessageType::TaskCreate,
            MessageType::TaskStatus,
            MessageType::TaskResult,
            MessageType::Invoke,
            MessageType::Introduction,
            MessageType::Oversight,
        ];

        for mt in types {
            let env = Envelope {
                version: 1,
                msg_type: mt,
                ucan_proof: None,
                correlation_id: [0u8; 16],
                timestamp: 0,
                payload: vec![],
            };
            let bytes = env.to_cbor().unwrap();
            let decoded = Envelope::from_cbor(&bytes).unwrap();
            assert_eq!(decoded.msg_type, mt);
        }
    }

    #[test]
    fn cbor_oversized_envelope_rejected() {
        let data = vec![0u8; MAX_ENVELOPE_CBOR_SIZE + 1];
        let result = Envelope::from_cbor(&data);
        assert!(matches!(result, Err(ProofNetError::MessageTooLarge { .. })));
    }

    #[test]
    fn cbor_at_exact_limit_allowed() {
        // Data at exactly the limit is allowed (though it won't parse as valid CBOR)
        let data = vec![0u8; MAX_ENVELOPE_CBOR_SIZE];
        let result = Envelope::from_cbor(&data);
        // Should fail with CborDecode (valid size but invalid CBOR), not MessageTooLarge
        assert!(matches!(result, Err(ProofNetError::CborDecode(_))));
    }

    #[test]
    fn cbor_decode_garbage_fails() {
        let garbage = [0xFF, 0xFE, 0x00, 0x01];
        let result = Envelope::from_cbor(&garbage);
        assert!(result.is_err());
    }

    /// Wire-compat tripwire (GHST-567). The on-wire envelope version is part of
    /// the published `0.1.0` compat contract. A silent bump breaks every already-
    /// published client because nothing negotiates the version yet. If this test
    /// fails, you changed the wire protocol: that is only legitimate as a
    /// coordinated break (bump the crate's protocol story, ship relay version
    /// negotiation / `upgrade_required`, update `SECURITY.md`). Do NOT "fix" the
    /// test by editing the literal below to match — update the contract first.
    #[test]
    fn version_is_pinned_at_one() {
        assert_eq!(
            Envelope::CURRENT_VERSION,
            1,
            "envelope wire version bumped from 1 — this is a protocol break; see GHST-567"
        );

        // The version the SDK actually stamps must equal the pinned constant, so
        // the constant is genuinely load-bearing rather than decorative.
        let env = Envelope {
            version: Envelope::CURRENT_VERSION,
            msg_type: MessageType::TaskCreate,
            ucan_proof: None,
            correlation_id: [0u8; 16],
            timestamp: 0,
            payload: vec![],
        };
        let decoded = Envelope::from_cbor(&env.to_cbor().unwrap()).unwrap();
        assert_eq!(decoded.version, 1);
    }

    #[test]
    fn cbor_empty_payload() {
        let env = Envelope {
            version: 1,
            msg_type: MessageType::AgentCard,
            ucan_proof: None,
            correlation_id: [0u8; 16],
            timestamp: 42,
            payload: vec![],
        };
        let bytes = env.to_cbor().unwrap();
        let decoded = Envelope::from_cbor(&bytes).unwrap();
        assert!(decoded.payload.is_empty());
        assert_eq!(decoded.timestamp, 42);
    }

    #[test]
    fn cbor_roundtrip_envelope_v2() {
        let env = Envelope {
            version: Envelope::V2_VERSION,
            msg_type: MessageType::Invoke,
            ucan_proof: Some(vec![0xd2, 0x84, 0x40, 0xa0, 0x40, 0x40]),
            correlation_id: [0x22; 16],
            timestamp: 1796726400,
            payload: b"v2-payload".to_vec(),
        };
        assert!(env.is_supported_version());
        let bytes = env.to_cbor().unwrap();
        let decoded = Envelope::from_cbor(&bytes).unwrap();
        assert_eq!(decoded.version, Envelope::V2_VERSION);
        assert!(decoded.is_supported_version());
        assert_eq!(decoded.payload, b"v2-payload");
    }
}
