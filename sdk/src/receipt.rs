//! Signed message receipts (`layr0-receipt-v1`).
//!
//! The recipient of a message states what became of it and signs that with its ML-DSA-65 identity
//! key:
//!
//! ```text
//! ML-DSA-65.Sign(sk_recipient, "layr0-receipt-v1" || 0x00 || JCS(record without sig))
//! ```
//!
//! No other algorithm can be named. A receipt goes through three types: a [`Receipt`] is a claim,
//! an [`UnverifiedReceipt`] is a parsed record from the network, and only
//! [`UnverifiedReceipt::verify`] makes a [`VerifiedReceipt`]:
//!
//! ```compile_fail
//! use layr0_sdk::receipt::{Receipt, VerifiedReceipt};
//! fn forge(claim: Receipt) -> VerifiedReceipt {
//!     VerifiedReceipt { receipt: claim }
//! }
//! ```

use std::fmt;
use std::str::FromStr;

use layr0_core::message::contract::MessageId;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::delegation_v1::{
    as_non_negative_safe_int, domain_separated, first_unknown_key, is_valid_did, jcs_string,
    sign_bytes, validate_signature_object, verify_signature_against_candidates,
    MlDsa65RawPublicKeyV1, SigMeta,
};
use crate::jcs::parse_json_no_duplicate_keys;
use crate::signer::MlDsa65Signer;

/// `version` of a receipt record, and the label its signature is separated by.
pub const RECEIPT_V1_VERSION: &str = "layr0-receipt-v1";
/// Longest receipt record accepted. The signature alone takes 4,412 bytes.
pub const MAX_RECEIPT_JSON_BYTES: usize = 8_192;
/// How far ahead of our clock the time in a receipt may be.
pub const MAX_RECEIPT_CLOCK_SKEW_SECS: u64 = 300;

const FIELDS: &[&str] = &[
    "version",
    "receipt_for",
    "status",
    "timestamp",
    "recipient_did",
    "sender_did",
    "sig",
];

/// What the recipient says became of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptStatus {
    /// Handed to the application, which has not said more.
    Delivered,
    /// The application finished its work on the message.
    Completed,
    /// The application refused the message.
    Rejected,
}

impl ReceiptStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Completed => "completed",
            Self::Rejected => "rejected",
        }
    }

    /// Whether no later receipt can change this status.
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Delivered)
    }
}

impl fmt::Display for ReceiptStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReceiptStatus {
    type Err = ReceiptError;

    fn from_str(s: &str) -> Result<Self, ReceiptError> {
        match s {
            "delivered" => Ok(Self::Delivered),
            "completed" => Ok(Self::Completed),
            "rejected" => Ok(Self::Rejected),
            _ => Err(ReceiptError::Malformed("unknown status".into())),
        }
    }
}

/// Why a receipt was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptError {
    #[error("malformed receipt: {0}")]
    Malformed(String),
    #[error("the receipt is not from the peer the message was sent to")]
    WrongRecipient,
    #[error("the receipt is for a message of another sender")]
    WrongSender,
    #[error("the receipt is dated in the future")]
    FromTheFuture,
    #[error("the receipt signature does not verify: {0}")]
    BadSignature(String),
    #[error("signing the receipt failed: {0}")]
    Signing(String),
}

/// The statement in a receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The message it is about.
    pub receipt_for: MessageId,
    pub status: ReceiptStatus,
    /// Unix seconds.
    pub timestamp: u64,
    /// Who received the message, and signs.
    pub recipient_did: String,
    /// Who sent the message.
    pub sender_did: String,
}

impl Receipt {
    fn to_map(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("version".into(), RECEIPT_V1_VERSION.into());
        map.insert("receipt_for".into(), self.receipt_for.to_string().into());
        map.insert("status".into(), self.status.as_str().into());
        map.insert("timestamp".into(), self.timestamp.into());
        map.insert("recipient_did".into(), self.recipient_did.clone().into());
        map.insert("sender_did".into(), self.sender_did.clone().into());
        map
    }

    fn signing_bytes(&self) -> Vec<u8> {
        domain_separated(
            RECEIPT_V1_VERSION,
            &jcs_string(&Value::Object(self.to_map())),
        )
    }

    /// The signed record as canonical JSON. `signer` holds the key of `recipient_did`.
    pub fn sign(&self, signer: &dyn MlDsa65Signer) -> Result<String, ReceiptError> {
        // A record we could not parse ourselves must not get a signature.
        Self::from_map(&self.to_map())?;
        let sig = sign_bytes(signer, &self.signing_bytes(), true).map_err(ReceiptError::Signing)?;
        let mut map = self.to_map();
        map.insert("sig".into(), sig.to_json(true));
        Ok(jcs_string(&Value::Object(map)))
    }

    fn from_map(map: &Map<String, Value>) -> Result<Self, ReceiptError> {
        let malformed = |what: &str| ReceiptError::Malformed(what.into());
        if let Some(field) = first_unknown_key(map, FIELDS) {
            return Err(ReceiptError::Malformed(format!("unknown field {field:?}")));
        }
        let text = |field: &str| map.get(field).and_then(Value::as_str);
        if text("version") != Some(RECEIPT_V1_VERSION) {
            return Err(malformed("unsupported version"));
        }
        Ok(Self {
            receipt_for: text("receipt_for")
                .and_then(|id| id.parse().ok())
                .ok_or_else(|| malformed("receipt_for is not a message id"))?,
            status: text("status")
                .ok_or_else(|| malformed("status is missing"))?
                .parse()?,
            timestamp: map
                .get("timestamp")
                .and_then(as_non_negative_safe_int)
                .ok_or_else(|| malformed("timestamp is not in Unix seconds"))?,
            recipient_did: is_valid_did(map.get("recipient_did"))
                .ok_or_else(|| malformed("recipient_did is not a did:webvh"))?,
            sender_did: is_valid_did(map.get("sender_did"))
                .ok_or_else(|| malformed("sender_did is not a did:webvh"))?,
        })
    }
}

/// A well-formed receipt whose signature nobody has checked.
pub struct UnverifiedReceipt {
    claim: Receipt,
    sig: SigMeta,
}

impl UnverifiedReceipt {
    /// Parses a record strictly: size limit, no duplicate or unknown fields, ML-DSA-65 only.
    pub fn parse(record: &[u8]) -> Result<Self, ReceiptError> {
        let malformed = |what: String| ReceiptError::Malformed(what);
        if record.len() > MAX_RECEIPT_JSON_BYTES {
            return Err(malformed("the record is too long".into()));
        }
        let text = std::str::from_utf8(record).map_err(|e| malformed(e.to_string()))?;
        let value = parse_json_no_duplicate_keys(text).map_err(|e| malformed(e.to_string()))?;
        let map = value
            .as_object()
            .ok_or_else(|| malformed("not a JSON object".into()))?;
        Ok(Self {
            claim: Receipt::from_map(map)?,
            sig: validate_signature_object(map.get("sig")).map_err(|e| malformed(e.message))?,
        })
    }

    /// The id of the message it claims to be about.
    pub fn claimed_message(&self) -> MessageId {
        self.claim.receipt_for
    }

    /// Checks that `recipient_did` signed this about a message of `sender_did`.
    ///
    /// `recipient_keys` are the current keys of `recipient_did`, from its verified log or the
    /// pinned peer record. With no keys nothing verifies.
    pub fn verify(
        &self,
        recipient_did: &str,
        recipient_keys: &[MlDsa65RawPublicKeyV1],
        sender_did: &str,
        now_unix_secs: u64,
    ) -> Result<VerifiedReceipt, ReceiptError> {
        if self.claim.recipient_did != recipient_did {
            return Err(ReceiptError::WrongRecipient);
        }
        if self.claim.sender_did != sender_did {
            return Err(ReceiptError::WrongSender);
        }
        if self.claim.timestamp > now_unix_secs.saturating_add(MAX_RECEIPT_CLOCK_SKEW_SECS) {
            return Err(ReceiptError::FromTheFuture);
        }
        verify_signature_against_candidates(
            recipient_keys,
            &self.claim.signing_bytes(),
            &self.sig.sig_bytes,
            self.sig.kid.as_ref(),
            "receipt",
        )
        .map_err(|e| ReceiptError::BadSignature(e.message))?;
        Ok(VerifiedReceipt {
            receipt: self.claim.clone(),
        })
    }
}

/// A receipt whose ML-DSA-65 signature and parties were checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReceipt {
    receipt: Receipt,
}

impl VerifiedReceipt {
    pub fn receipt(&self) -> &Receipt {
        &self.receipt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use layr0_core::identity::MlDsa65KeyPair;

    const RECIPIENT: &str =
        "did:webvh:QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG:example.com:agents:recipient";
    const SENDER: &str =
        "did:webvh:QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG:example.com:agents:sender";
    const NOW: u64 = 1_800_000_000;

    fn claim() -> Receipt {
        Receipt {
            receipt_for: MessageId::generate(true),
            status: ReceiptStatus::Completed,
            timestamp: NOW,
            recipient_did: RECIPIENT.into(),
            sender_did: SENDER.into(),
        }
    }

    fn key(pair: &MlDsa65KeyPair) -> [MlDsa65RawPublicKeyV1; 1] {
        [*pair.public_key().as_bytes()]
    }

    fn check(record: &str, pair: &MlDsa65KeyPair) -> Result<VerifiedReceipt, ReceiptError> {
        UnverifiedReceipt::parse(record.as_bytes())?.verify(RECIPIENT, &key(pair), SENDER, NOW)
    }

    /// `record` with `field` set to `value` and the signature left alone.
    fn with(record: &str, field: &str, value: Value) -> String {
        let mut json: Value = serde_json::from_str(record).unwrap();
        json[field] = value;
        json.to_string()
    }

    #[test]
    fn signed_receipt_verifies() {
        let pair = MlDsa65KeyPair::generate().unwrap();
        let claim = claim();
        let record = claim.sign(&pair).unwrap();
        assert!(record.len() < MAX_RECEIPT_JSON_BYTES);
        assert_eq!(check(&record, &pair).unwrap().receipt(), &claim);
    }

    #[test]
    fn every_changed_field_breaks_the_signature() {
        let pair = MlDsa65KeyPair::generate().unwrap();
        let record = claim().sign(&pair).unwrap();
        for (field, value) in [
            ("receipt_for", MessageId::generate(true).to_string().into()),
            ("status", "rejected".into()),
            ("timestamp", (NOW - 1).into()),
        ] {
            assert!(matches!(
                check(&with(&record, field, value), &pair),
                Err(ReceiptError::BadSignature(_))
            ));
        }
        assert_eq!(
            check(&with(&record, "recipient_did", SENDER.into()), &pair),
            Err(ReceiptError::WrongRecipient)
        );
        assert_eq!(
            check(&with(&record, "sender_did", RECIPIENT.into()), &pair),
            Err(ReceiptError::WrongSender)
        );
    }

    #[test]
    fn only_the_recipients_key_counts() {
        let (pair, other) = (
            MlDsa65KeyPair::generate().unwrap(),
            MlDsa65KeyPair::generate().unwrap(),
        );
        let record = claim().sign(&other).unwrap();
        assert!(check(&record, &pair).is_err());
        let mut no_kid: Value = serde_json::from_str(&record).unwrap();
        no_kid["sig"].as_object_mut().unwrap().remove("kid");
        assert!(check(&no_kid.to_string(), &pair).is_err());
        let parsed = UnverifiedReceipt::parse(record.as_bytes()).unwrap();
        assert!(parsed.verify(RECIPIENT, &[], SENDER, NOW).is_err());
    }

    #[test]
    fn another_label_does_not_verify() {
        let pair = MlDsa65KeyPair::generate().unwrap();
        let claim = claim();
        let preimage = domain_separated(
            "layr0-approval-v1",
            &jcs_string(&Value::Object(claim.to_map())),
        );
        let mut map = claim.to_map();
        let sig = sign_bytes(&pair, &preimage, true).unwrap();
        map.insert("sig".into(), sig.to_json(true));
        assert!(matches!(
            check(&Value::Object(map).to_string(), &pair),
            Err(ReceiptError::BadSignature(_))
        ));
    }

    #[test]
    fn malformed_records_are_refused() {
        let pair = MlDsa65KeyPair::generate().unwrap();
        let record = claim().sign(&pair).unwrap();
        let mut classical: Value = serde_json::from_str(&record).unwrap();
        classical["sig"]["alg"] = "Ed25519".into();
        let mut short: Value = serde_json::from_str(&record).unwrap();
        short["sig"]["value"] = "AAAA".into();
        for bad in [
            classical.to_string(),
            short.to_string(),
            with(&record, "sig", Value::Null),
            with(&record, "note", "x".into()),
            with(&record, "version", "layr0-receipt-v2".into()),
            with(&record, "status", "read".into()),
            with(&record, "receipt_for", "ABC".into()),
            with(&record, "timestamp", (-1).into()),
            with(&record, "recipient_did", "did:key:z6Mk".into()),
            record.replacen('{', "{\"status\":\"completed\",", 1),
            format!("{record}{}", " ".repeat(MAX_RECEIPT_JSON_BYTES)),
            "[]".into(),
            String::new(),
        ] {
            assert!(
                matches!(check(&bad, &pair), Err(ReceiptError::Malformed(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn future_receipts_are_refused() {
        let pair = MlDsa65KeyPair::generate().unwrap();
        for (ahead, ok) in [
            (MAX_RECEIPT_CLOCK_SKEW_SECS, true),
            (MAX_RECEIPT_CLOCK_SKEW_SECS + 1, false),
        ] {
            let mut claim = claim();
            claim.timestamp = NOW + ahead;
            assert_eq!(check(&claim.sign(&pair).unwrap(), &pair).is_ok(), ok);
        }
    }

    #[test]
    fn a_claim_no_verifier_would_accept_is_not_signed() {
        let mut claim = claim();
        claim.recipient_did = "did:key:z6Mk".into();
        assert!(claim.sign(&MlDsa65KeyPair::generate().unwrap()).is_err());
    }
}
