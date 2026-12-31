//! Message contract: message ids, reply correlation, and receipts inside encrypted payloads.
//!
//! See `docs/message-contract.md`. A [`Frame`] is what a sender encrypts for a peer that is known
//! to understand it. It starts with [`FRAME_MAGIC`], so a receiver can tell it from the bare
//! payloads of older peers, and nothing outside the encryption can add, remove or change it.
//!
//! [`Frame::Receipt`] has no message id and cannot ask for a receipt. A receipt for a receipt can
//! therefore not be written down, which rules out receipt loops.

use std::fmt;
use std::str::FromStr;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{ProofNetError, Result};

/// Length of a [`MessageId`] in bytes.
pub const MESSAGE_ID_LEN: usize = 16;

/// First bytes of every [`Frame`]. The last byte is the format version.
pub const FRAME_MAGIC: &[u8; 8] = b"\0layr0m\x01";

/// First bytes of an id made by a sender that understands this contract.
const ID_MARKER: [u8; 3] = [0x4c, 0x30, 0x01];

const LOCAL_ID_DOMAIN: &[u8] = b"layr0-local-message-id-v1\0";

const KIND_MESSAGE: u8 = 1;
const KIND_REPLY: u8 = 2;
const KIND_RECEIPT: u8 = 3;

/// Identifies one message. Its text form is exactly 32 lowercase hex digits.
///
/// [`Self::generate`] makes 96 random bits behind a 4-byte prefix. In a `sealed-pq-v1` envelope
/// the id is the signed `msg_id`, and the prefix tells the receiver two things that older peers
/// ignore: the sender understands the contract, and whether it asks for a receipt.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MessageId([u8; MESSAGE_ID_LEN]);

/// What the prefix of an id says about its sender. See [`MessageId::sender_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SenderContract {
    /// The sender asks for a signed receipt.
    pub receipt_requested: bool,
}

impl MessageId {
    /// A new random id.
    pub fn generate(receipt_requested: bool) -> Self {
        let mut id = [0u8; MESSAGE_ID_LEN];
        rand::rngs::OsRng.fill_bytes(&mut id);
        id[..3].copy_from_slice(&ID_MARKER);
        id[3] = u8::from(receipt_requested);
        Self(id)
    }

    /// The id a receiver gives a Wire v2 message of a peer that sent none: a hash of both DIDs
    /// and the authenticated packet that completed the message. Only the receiver knows it.
    pub fn local(sender_did: &str, recipient_did: &str, packet: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(LOCAL_ID_DOMAIN);
        for part in [sender_did.as_bytes(), recipient_did.as_bytes(), packet] {
            hasher.update((part.len() as u64).to_be_bytes());
            hasher.update(part);
        }
        let mut id = [0u8; MESSAGE_ID_LEN];
        id.copy_from_slice(&hasher.finalize()[..MESSAGE_ID_LEN]);
        Self(id)
    }

    pub const fn from_bytes(bytes: [u8; MESSAGE_ID_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; MESSAGE_ID_LEN] {
        &self.0
    }

    /// `None` if the sender of this id predates the contract. An id of such a sender is random,
    /// so it is mistaken for a marked one once in 2^31 messages.
    pub fn sender_contract(&self) -> Option<SenderContract> {
        if self.0[..3] != ID_MARKER || self.0[3] > 1 {
            return None;
        }
        Some(SenderContract {
            receipt_requested: self.0[3] == 1,
        })
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MessageId({self})")
    }
}

/// A string that is not a [`MessageId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a message id is exactly 32 lowercase hex digits")]
pub struct InvalidMessageId;

impl FromStr for MessageId {
    type Err = InvalidMessageId;

    fn from_str(s: &str) -> std::result::Result<Self, InvalidMessageId> {
        let digit = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(InvalidMessageId),
        };
        let text = s.as_bytes();
        if text.len() != MESSAGE_ID_LEN * 2 {
            return Err(InvalidMessageId);
        }
        let mut id = [0u8; MESSAGE_ID_LEN];
        for (byte, pair) in id.iter_mut().zip(text.chunks_exact(2)) {
            *byte = digit(pair[0])? << 4 | digit(pair[1])?;
        }
        Ok(Self(id))
    }
}

impl Serialize for MessageId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MessageId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// The plaintext of a packet or envelope between two peers that understand the contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    Message {
        id: MessageId,
        /// The message this one answers.
        in_reply_to: Option<MessageId>,
        payload: &'a [u8],
    },
    /// A signed receipt record. It is never delivered to the application or answered.
    Receipt(&'a [u8]),
}

impl<'a> Frame<'a> {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = FRAME_MAGIC.to_vec();
        match self {
            Self::Message {
                id,
                in_reply_to,
                payload,
            } => {
                out.push(match in_reply_to {
                    Some(_) => KIND_REPLY,
                    None => KIND_MESSAGE,
                });
                out.extend_from_slice(id.as_bytes());
                if let Some(answered) = in_reply_to {
                    out.extend_from_slice(answered.as_bytes());
                }
                out.extend_from_slice(payload);
            }
            Self::Receipt(record) => {
                out.push(KIND_RECEIPT);
                out.extend_from_slice(record);
            }
        }
        out
    }

    /// `None` if `plaintext` is a bare payload, and an error if it is a damaged frame.
    pub fn decode(plaintext: &'a [u8]) -> Result<Option<Self>> {
        let Some(rest) = plaintext.strip_prefix(FRAME_MAGIC) else {
            return Ok(None);
        };
        let (&kind, rest) = rest.split_first().ok_or(ProofNetError::MalformedPacket)?;
        match kind {
            KIND_MESSAGE => {
                let (id, payload) = split_id(rest)?;
                Ok(Some(Self::Message {
                    id,
                    in_reply_to: None,
                    payload,
                }))
            }
            KIND_REPLY => {
                let (id, rest) = split_id(rest)?;
                let (answered, payload) = split_id(rest)?;
                Ok(Some(Self::Message {
                    id,
                    in_reply_to: Some(answered),
                    payload,
                }))
            }
            KIND_RECEIPT => Ok(Some(Self::Receipt(rest))),
            _ => Err(ProofNetError::MalformedPacket),
        }
    }
}

fn split_id(bytes: &[u8]) -> Result<(MessageId, &[u8])> {
    let (id, rest) = bytes
        .split_first_chunk::<MESSAGE_ID_LEN>()
        .ok_or(ProofNetError::MalformedPacket)?;
    Ok((MessageId(*id), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_text_form_is_strict() {
        let id = MessageId::generate(true);
        assert_eq!(id.to_string().parse(), Ok(id));
        let text = id.to_string();
        for bad in [
            String::new(),
            text[1..].to_string(),
            format!("{text}0"),
            text.to_uppercase(),
            format!(" {}", &text[1..]),
            format!("+{}", &text[1..]),
            format!("é{}", &text[2..]),
        ] {
            assert_eq!(bad.parse::<MessageId>(), Err(InvalidMessageId), "{bad:?}");
            assert!(serde_json::from_value::<MessageId>(bad.into()).is_err());
        }
    }

    #[test]
    fn only_marked_ids_speak_for_their_sender() {
        for receipt_requested in [true, false] {
            assert_eq!(
                MessageId::generate(receipt_requested).sender_contract(),
                Some(SenderContract { receipt_requested })
            );
        }
        assert_eq!(MessageId::from_bytes([0x4c; 16]).sender_contract(), None);
        let mut unknown_flag = *MessageId::generate(true).as_bytes();
        unknown_flag[3] = 2;
        assert_eq!(MessageId::from_bytes(unknown_flag).sender_contract(), None);
    }

    #[test]
    fn local_id_depends_on_every_input() {
        let id = MessageId::local("a", "b", b"packet");
        assert_eq!(id, MessageId::local("a", "b", b"packet"));
        assert_ne!(id, MessageId::local("b", "a", b"packet"));
        assert_ne!(id, MessageId::local("a", "b", b"packets"));
        assert_ne!(id, MessageId::local("ab", "", b"packet"));
    }

    #[test]
    fn frames_round_trip() {
        let id = MessageId::generate(false);
        let answered = MessageId::generate(true);
        for frame in [
            Frame::Message {
                id,
                in_reply_to: None,
                payload: b"",
            },
            Frame::Message {
                id,
                in_reply_to: Some(answered),
                payload: b"hi\0",
            },
            Frame::Receipt(b"{}"),
        ] {
            assert_eq!(Frame::decode(&frame.encode()).unwrap(), Some(frame));
        }
    }

    #[test]
    fn bare_payloads_pass_and_damaged_frames_fail() {
        for bare in [&b""[..], b"hello", b"\0layr0m", b"\0layr0m\x02hello"] {
            assert_eq!(Frame::decode(bare).unwrap(), None);
        }
        let reply = Frame::Message {
            id: MessageId::generate(false),
            in_reply_to: Some(MessageId::generate(false)),
            payload: b"",
        }
        .encode();
        for len in FRAME_MAGIC.len()..reply.len() {
            assert!(Frame::decode(&reply[..len]).is_err(), "{len} bytes");
        }
        let mut unknown_kind = reply;
        unknown_kind[FRAME_MAGIC.len()] = 9;
        assert!(Frame::decode(&unknown_kind).is_err());
    }
}
