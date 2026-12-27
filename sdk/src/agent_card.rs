use base64::prelude::*;
use ed25519_dalek::{Signature, Verifier};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use layr0_core::identity::keypair::SigningIdentity;
use layr0_core::identity::{KeyIdMultihash, MlDsa65KeyPair};
use subtle::ConstantTimeEq;

use crate::cose::IssuerKeySet;
use crate::error::{Result, SdkError};
use crate::jcs::{canonicalize_value, parse_json_no_duplicate_keys, to_jcs_bytes};
use crate::jws::{
    sign_detached_ed25519, sign_detached_mldsa65_with_signer, verify_detached_ed25519,
    verify_detached_mldsa65, DetachedJws, JwsAlg,
};
use crate::signer::MlDsa65Signer;
use crate::webvh::VerifiedDidLog;

/// A capability advertised by an agent in its Agent Card.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
pub struct Capability {
    pub command: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<serde_json::Value>,
}

/// How an agent learns that it has inbound messages.
///
/// This is advisory metadata: it tells a sender whether to expect a prompt reply, and nothing
/// enforces it. The idea of advertising a wake mode per agent comes from Matt Van Horn's
/// [`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan).
///
/// Legacy v1 cards are verified by re-serializing the parsed struct. An SDK release that
/// predates this field drops it while parsing, so it rejects a v1-signed card that sets
/// `wake_mode`. Leave it unset on v1 cards that older verifiers must accept. JCS-signed v2
/// cards verified from their raw JSON are unaffected.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum WakeMode {
    /// A process is always running and polls or holds a relay connection.
    AlwaysOn,
    /// An external webhook starts the agent when a message arrives.
    Webhook,
    /// The agent wakes on a timer and reads its inbox then.
    Scheduled {
        /// Seconds between wake-ups.
        interval_secs: u64,
    },
}

/// The form [`WakeMode::from_str`](std::str::FromStr::from_str) parses.
impl std::fmt::Display for WakeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlwaysOn => f.write_str("always-on"),
            Self::Webhook => f.write_str("webhook"),
            Self::Scheduled { interval_secs } => write!(f, "scheduled:{interval_secs}"),
        }
    }
}

impl WakeMode {
    /// What a sender should know about a peer that is not always running. `None` for
    /// [`WakeMode::AlwaysOn`]. Contains no text chosen by the peer.
    pub fn sender_hint(&self) -> Option<String> {
        match self {
            Self::AlwaysOn => None,
            Self::Webhook => Some("peer is asleep until a webhook wakes it".to_string()),
            Self::Scheduled { interval_secs } => {
                Some(format!("peer wakes on a {interval_secs}s schedule"))
            }
        }
    }
}

impl std::str::FromStr for WakeMode {
    type Err = String;

    /// Parse `always-on`, `webhook`, or `scheduled:<seconds>`.
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s {
            "always-on" => Ok(Self::AlwaysOn),
            "webhook" => Ok(Self::Webhook),
            _ => s
                .strip_prefix("scheduled:")
                .and_then(|secs| secs.parse().ok())
                .filter(|secs| *secs > 0)
                .map(|interval_secs| Self::Scheduled { interval_secs })
                .ok_or_else(|| "expected always-on, webhook, or scheduled:<seconds>".to_string()),
        }
    }
}

/// Agent Card: a signed, self-describing advertisement of an agent's identity
/// and capabilities, exchanged over layr0 after session establishment.
///
/// Inspired by Google A2A Agent Cards but adapted for layr0's cryptographic
/// identity model. The card is signed with the agent's Ed25519 key and can be
/// verified by any peer holding the agent's `did:key`.
///
/// This struct is the **single source of truth** for the Agent Card shape. The
/// directory validates incoming cards against a JSON Schema generated from this
/// struct via `schemars`; regenerate `sdk/schema/agent_card.schema.json` whenever
/// the fields change. See `sdk/tests/schema.rs` for the sync check.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AgentCard {
    /// Agent Card format version
    pub version: String,
    /// The agent's `did:key:z6Mk...` identity
    pub identity: String,
    /// Human-readable fingerprint (`pn:XXXXXXXXX`)
    pub fingerprint: String,
    /// Human-readable agent name
    pub name: String,
    /// Agent description
    pub description: String,
    /// List of capabilities this agent offers
    pub capabilities: Vec<Capability>,
    /// Current oversight mode for this agent
    pub oversight_mode: String,
    /// Message types this agent can handle
    pub supported_message_types: Vec<String>,
    /// Groups this agent belongs to
    pub groups: Vec<String>,
    /// Supported wire protocol versions advertised by this agent (e.g. `[2, 1]`).
    /// Absent on legacy v1 cards (interpreted as `[1]`). Covered by `signature`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wire_versions: Vec<u16>,
    /// How this agent gets woken when a message arrives, as a hint to senders about reply
    /// latency. Omitted from the JSON when `None`, so cards that do not set it keep the same
    /// signed bytes. Covered by the card signatures when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_mode: Option<WakeMode>,
    /// Base64-encoded Ed25519 signature over the card contents (excluding this field; legacy v1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Detached JWS signatures over RFC 8785 JCS-canonicalized card bytes (`ML-DSA-65`, plus
    /// optional `Ed25519` during transition overlap; R13).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<DetachedJws>,
}

impl AgentCard {
    /// Default wire versions advertised by wire-v2-capable agents.
    pub const DEFAULT_WIRE_VERSIONS: &'static [u16] = &[2, 1];

    /// Return the effective advertised wire versions (`&[1]` when absent on a
    /// legacy v1 card).
    pub fn advertised_wire_versions(&self) -> &[u16] {
        if self.wire_versions.is_empty() {
            &[1]
        } else {
            &self.wire_versions
        }
    }

    /// True if this card advertises wire protocol version 2 or higher.
    pub fn supports_wire_v2(&self) -> bool {
        self.wire_versions.iter().any(|&v| v >= 2)
    }

    /// Sign this Agent Card with the given signing identity.
    ///
    /// The signature covers all fields except `signature` itself.
    /// After signing, the `signature` field is populated with the base64-encoded
    /// Ed25519 signature.
    pub fn sign(&mut self, identity: &SigningIdentity) -> Result<()> {
        let signing_bytes = self.signing_bytes()?;
        let sig = identity.sign(&signing_bytes);
        self.signature = Some(BASE64_STANDARD.encode(sig.to_bytes()));
        Ok(())
    }

    /// Verify this Agent Card's signature against the embedded `identity` did:key.
    ///
    /// Returns `Ok(())` if the signature is valid, or an error otherwise.
    pub fn verify(&self) -> Result<()> {
        let sig_b64 = self
            .signature
            .as_deref()
            .ok_or_else(|| SdkError::InvalidAgentCard("missing signature".into()))?;

        let sig_bytes = BASE64_STANDARD
            .decode(sig_b64)
            .map_err(|e| SdkError::InvalidAgentCard(format!("invalid signature base64: {e}")))?;

        let signature = Signature::from_slice(&sig_bytes)
            .map_err(|e| SdkError::InvalidAgentCard(format!("invalid signature bytes: {e}")))?;

        let verifying_key = SigningIdentity::verifying_key_from_did(&self.identity)
            .map_err(|e| SdkError::InvalidAgentCard(format!("invalid identity did:key: {e}")))?;

        let signing_bytes = self.signing_bytes()?;

        verifying_key
            .verify(&signing_bytes, &signature)
            .map_err(|_| SdkError::SignatureVerificationFailed)
    }

    /// Produce the canonical bytes that are signed/verified (legacy v1).
    /// This is the JSON serialization of the card with `signature` set to None.
    fn signing_bytes(&self) -> Result<Vec<u8>> {
        let mut card_for_signing = self.clone();
        card_for_signing.signature = None;
        card_for_signing.signatures.clear();
        serde_json::to_vec(&card_for_signing).map_err(|e| {
            SdkError::Serialization(format!("failed to serialize card for signing: {e}"))
        })
    }

    /// Produce the RFC 8785 JCS-canonicalized bytes covered by v2 detached JWS `signatures[]` (R13).
    pub fn jcs_signing_bytes(&self) -> Result<Vec<u8>> {
        let mut card_for_signing = self.clone();
        card_for_signing.signature = None;
        card_for_signing.signatures.clear();
        to_jcs_bytes(&card_for_signing)
    }

    /// Sign this Agent Card using RFC 8785 JCS + detached JWS (`ML-DSA-65`, plus optional
    /// overlap `Ed25519` carrying `pq_companion`; R13).
    pub fn sign_v2(
        &mut self,
        mldsa65: &MlDsa65KeyPair,
        legacy_ed25519: Option<&SigningIdentity>,
    ) -> Result<()> {
        self.sign_v2_with_signer(mldsa65, legacy_ed25519)
    }

    /// Hardware-agnostic variant of [`Self::sign_v2`] taking any [`MlDsa65Signer`].
    pub fn sign_v2_with_signer(
        &mut self,
        mldsa65: &(impl MlDsa65Signer + ?Sized),
        legacy_ed25519: Option<&SigningIdentity>,
    ) -> Result<()> {
        let jcs_bytes = self.jcs_signing_bytes()?;
        let mut sigs = Vec::with_capacity(2);
        sigs.push(sign_detached_mldsa65_with_signer(
            mldsa65,
            &jcs_bytes,
            Some("application/a2a-card+json"),
        )?);
        if let Some(ed) = legacy_ed25519 {
            sigs.push(sign_detached_ed25519(
                ed,
                &jcs_bytes,
                Some("application/a2a-card+json"),
                Some(mldsa65.key_id()),
            )?);
        }
        self.signatures = sigs;
        Ok(())
    }

    /// Verify v2 detached JWS `signatures[]` over JCS-canonicalized card bytes against
    /// `issuer_keys`, enforcing PQ strip-resistance (R10, R13).
    ///
    /// Dropping the ML-DSA-65 JWS whenever `issuer_keys.mldsa65.is_some()` OR whenever
    /// an Ed25519 JWS carries `pq_companion` MUST fail verification. Unverified Ed25519
    /// entries when `issuer_keys.ed25519` is `None` are rejected fail-closed (N1).
    pub fn verify_v2(&self, issuer_keys: &IssuerKeySet) -> Result<()> {
        let jcs_bytes = self.jcs_signing_bytes()?;
        let pq_keys: Vec<_> = issuer_keys.mldsa65.iter().cloned().collect();
        let ed_keys: Vec<_> = issuer_keys.ed25519.iter().copied().collect();
        verify_card_jws_set(&self.signatures, &jcs_bytes, &pq_keys, &ed_keys)
    }

    /// Verify v2 Agent Card signatures directly against a [`VerifiedDidLog`].
    ///
    /// Rejects deactivated DIDs and matches JWS `kid` across ALL current `assertionMethod`
    /// keys in the resolved DID Document (P2-5).
    pub fn verify_v2_with_did_log(&self, log: &VerifiedDidLog) -> Result<()> {
        if log.is_deactivated() {
            return Err(SdkError::InvalidAgentCard(format!(
                "DID '{}' is deactivated",
                log.did()
            )));
        }
        if self.identity != log.did() {
            return Err(SdkError::InvalidAgentCard(format!(
                "card identity '{}' does not match verified DID log '{}'",
                self.identity,
                log.did()
            )));
        }
        let jcs_bytes = self.jcs_signing_bytes()?;
        verify_card_jws_set(
            &self.signatures,
            &jcs_bytes,
            &log.current_mldsa65_keys(),
            &log.current_ed25519_keys(),
        )
    }

    /// Parse and verify a raw received Agent Card JSON string over the **exact received JSON
    /// object** minus `signature`/`signatures` (rejecting duplicate keys and preventing
    /// unsigned extra-field injection; P2-6).
    pub fn verify_v2_json(raw_json: &str, issuer_keys: &IssuerKeySet) -> Result<Self> {
        let pq_keys: Vec<_> = issuer_keys.mldsa65.iter().cloned().collect();
        let ed_keys: Vec<_> = issuer_keys.ed25519.iter().copied().collect();
        verify_v2_json_with_keys(raw_json, &pq_keys, &ed_keys)
    }

    /// Parse and verify a raw received Agent Card JSON string against a [`VerifiedDidLog`],
    /// rejecting deactivated DIDs, duplicate JSON keys, and unsigned extra fields (P2-5, P2-6).
    pub fn verify_v2_json_with_did_log(raw_json: &str, log: &VerifiedDidLog) -> Result<Self> {
        if log.is_deactivated() {
            return Err(SdkError::InvalidAgentCard(format!(
                "DID '{}' is deactivated",
                log.did()
            )));
        }
        let card = verify_v2_json_with_keys(
            raw_json,
            &log.current_mldsa65_keys(),
            &log.current_ed25519_keys(),
        )?;
        if card.identity != log.did() {
            return Err(SdkError::InvalidAgentCard(format!(
                "card identity '{}' does not match verified DID log '{}'",
                card.identity,
                log.did()
            )));
        }
        Ok(card)
    }
}

fn verify_v2_json_with_keys(
    raw_json: &str,
    pq_keys: &[layr0_core::identity::MlDsa65PublicKey],
    ed_keys: &[ed25519_dalek::VerifyingKey],
) -> Result<AgentCard> {
    let parsed_val = parse_json_no_duplicate_keys(raw_json)?;
    let mut obj = match parsed_val {
        serde_json::Value::Object(map) => map,
        _ => {
            return Err(SdkError::InvalidAgentCard(
                "AgentCard JSON must be an object".into(),
            ));
        }
    };

    let sigs_val = obj
        .get("signatures")
        .cloned()
        .ok_or_else(|| SdkError::InvalidAgentCard("missing v2 JWS signatures[]".into()))?;
    let signatures: Vec<DetachedJws> = serde_json::from_value(sigs_val)
        .map_err(|e| SdkError::InvalidAgentCard(format!("invalid signatures[]: {e}")))?;

    // Canonicalize the EXACT received JSON object minus `signature`/`signatures` so any
    // unsigned extra field injected into the received JSON breaks JCS signature verification.
    let mut unsigned_obj = obj.clone();
    unsigned_obj.remove("signature");
    unsigned_obj.remove("signatures");
    let received_jcs_bytes = canonicalize_value(&serde_json::Value::Object(unsigned_obj))?;

    verify_card_jws_set(&signatures, &received_jcs_bytes, pq_keys, ed_keys)?;

    let card: AgentCard =
        serde_json::from_value(serde_json::Value::Object(std::mem::take(&mut obj)))
            .map_err(|e| SdkError::InvalidAgentCard(format!("invalid AgentCard fields: {e}")))?;
    Ok(card)
}

fn verify_card_jws_set(
    signatures: &[DetachedJws],
    jcs_bytes: &[u8],
    pq_keys: &[layr0_core::identity::MlDsa65PublicKey],
    ed_keys: &[ed25519_dalek::VerifyingKey],
) -> Result<()> {
    if signatures.is_empty() {
        return Err(SdkError::InvalidAgentCard(
            "missing v2 JWS signatures[]".into(),
        ));
    }
    let mut seen_algs = std::collections::HashSet::new();
    let mut verified_pq_kid: Option<KeyIdMultihash> = None;
    let mut verified_ed = false;
    let mut companion_required_kid: Option<KeyIdMultihash> = None;

    for jws in signatures {
        let hdr = jws.decode_protected()?;
        let alg = JwsAlg::parse(&hdr.alg)?;
        if !seen_algs.insert(alg) {
            return Err(SdkError::InvalidAgentCard(
                "duplicate algorithm in AgentCard signatures[]".into(),
            ));
        }
        match alg {
            JwsAlg::MlDsa65 => {
                if pq_keys.is_empty() {
                    return Err(SdkError::SignatureVerificationFailed);
                }
                let matched_pk = if let Some(ref kid_str) = hdr.kid {
                    let target_kid = KeyIdMultihash::from_base58(kid_str)
                        .map_err(|_| SdkError::SignatureVerificationFailed)?;
                    pq_keys
                        .iter()
                        .find(|pk| target_kid.matches_public_key(pk))
                        .ok_or(SdkError::SignatureVerificationFailed)?
                } else if pq_keys.len() == 1 {
                    &pq_keys[0]
                } else {
                    return Err(SdkError::SignatureVerificationFailed);
                };
                let kid = verify_detached_mldsa65(jws, jcs_bytes, matched_pk)?;
                verified_pq_kid = Some(kid);
            }
            JwsAlg::Ed25519 => {
                if let Some(ref comp_str) = hdr.pq_companion {
                    let comp = KeyIdMultihash::from_base58(comp_str)
                        .map_err(|_| SdkError::SignatureVerificationFailed)?;
                    companion_required_kid = Some(comp);
                }
                if ed_keys.is_empty() {
                    return Err(SdkError::SignatureVerificationFailed);
                }
                let matched_vk = if let Some(ref kid_str) = hdr.kid {
                    let target_kid = KeyIdMultihash::from_base58(kid_str)
                        .map_err(|_| SdkError::SignatureVerificationFailed)?;
                    ed_keys
                        .iter()
                        .find(|vk| target_kid.matches_raw_bytes(vk.as_bytes()))
                        .ok_or(SdkError::SignatureVerificationFailed)?
                } else if ed_keys.len() == 1 {
                    &ed_keys[0]
                } else {
                    return Err(SdkError::SignatureVerificationFailed);
                };
                let comp = verify_detached_ed25519(jws, jcs_bytes, matched_vk)?;
                if comp.is_some() {
                    companion_required_kid = comp;
                }
                verified_ed = true;
            }
        }
    }

    if !pq_keys.is_empty() && verified_pq_kid.is_none() {
        return Err(SdkError::SignatureVerificationFailed);
    }
    if let Some(required) = companion_required_kid {
        match verified_pq_kid {
            Some(actual) if bool::from(actual.as_bytes().ct_eq(required.as_bytes())) => {}
            _ => return Err(SdkError::SignatureVerificationFailed),
        }
    }
    if verified_pq_kid.is_none() && !verified_ed {
        return Err(SdkError::SignatureVerificationFailed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_card() -> AgentCard {
        AgentCard {
            version: "0.1.0".into(),
            identity: String::new(), // filled in by test
            fingerprint: "pn:test12345".into(),
            name: "test-agent".into(),
            description: "A test agent".into(),
            capabilities: vec![Capability {
                command: "/test/hello".into(),
                description: "Say hello".into(),
                input_schema: None,
            }],
            oversight_mode: "autonomous".into(),
            supported_message_types: vec!["task".into(), "result".into()],
            groups: vec!["test-group".into()],
            wire_versions: vec![2, 1],
            wake_mode: None,
            signature: None,
            signatures: vec![],
        }
    }

    #[test]
    fn wake_mode_round_trips_and_is_omitted_when_unset() {
        let mut card = sample_card();
        let unset = serde_json::to_value(&card).unwrap();
        assert!(unset.get("wake_mode").is_none());
        let parsed: AgentCard = serde_json::from_value(unset).unwrap();
        assert_eq!(parsed.wake_mode, None);

        for (text, mode, json) in [
            ("always-on", WakeMode::AlwaysOn, r#"{"mode":"always_on"}"#),
            ("webhook", WakeMode::Webhook, r#"{"mode":"webhook"}"#),
            (
                "scheduled:900",
                WakeMode::Scheduled { interval_secs: 900 },
                r#"{"mode":"scheduled","interval_secs":900}"#,
            ),
        ] {
            assert_eq!(text.parse::<WakeMode>().unwrap(), mode);
            assert_eq!(mode.to_string(), text);
            assert_eq!(serde_json::to_string(&mode).unwrap(), json);
            card.wake_mode = Some(mode);
            let round = serde_json::to_string(&card).unwrap();
            let parsed: AgentCard = serde_json::from_str(&round).unwrap();
            assert_eq!(parsed.wake_mode, Some(mode));
        }
        for bad in ["", "scheduled", "scheduled:0", "scheduled:x", "AlwaysOn"] {
            assert!(bad.parse::<WakeMode>().is_err(), "{bad}");
        }
    }

    #[test]
    fn only_sleeping_peers_get_a_sender_hint() {
        assert_eq!(WakeMode::AlwaysOn.sender_hint(), None);
        assert!(WakeMode::Webhook.sender_hint().unwrap().contains("webhook"));
        let scheduled = WakeMode::Scheduled { interval_secs: 900 };
        assert_eq!(
            scheduled.sender_hint().unwrap(),
            "peer wakes on a 900s schedule"
        );
    }

    /// The exact bytes covered by both signature schemes before `wake_mode` existed.
    #[test]
    fn signed_bytes_without_wake_mode_are_unchanged() {
        let mut card = sample_card();
        let v1 = r#"{"version":"0.1.0","identity":"","fingerprint":"pn:test12345","name":"test-agent","description":"A test agent","capabilities":[{"command":"/test/hello","description":"Say hello"}],"oversight_mode":"autonomous","supported_message_types":["task","result"],"groups":["test-group"],"wire_versions":[2,1]}"#;
        assert_eq!(card.signing_bytes().unwrap(), v1.as_bytes());
        let jcs = r#"{"capabilities":[{"command":"/test/hello","description":"Say hello"}],"description":"A test agent","fingerprint":"pn:test12345","groups":["test-group"],"identity":"","name":"test-agent","oversight_mode":"autonomous","supported_message_types":["task","result"],"version":"0.1.0","wire_versions":[2,1]}"#;
        assert_eq!(card.jcs_signing_bytes().unwrap(), jcs.as_bytes());

        card.wake_mode = Some(WakeMode::Webhook);
        assert_ne!(card.jcs_signing_bytes().unwrap(), jcs.as_bytes());
    }

    #[test]
    fn wake_mode_is_covered_by_the_signature() {
        let identity = SigningIdentity::generate();
        let mut card = sample_card();
        card.identity = identity.to_did_key();
        card.wake_mode = Some(WakeMode::AlwaysOn);
        card.sign(&identity).unwrap();
        card.verify().unwrap();
        card.wake_mode = Some(WakeMode::Webhook);
        assert!(card.verify().is_err());
    }

    #[test]
    fn json_round_trip() {
        let card = sample_card();
        let json = serde_json::to_string_pretty(&card).unwrap();
        let deserialized: AgentCard = serde_json::from_str(&json).unwrap();
        assert_eq!(card.name, deserialized.name);
        assert_eq!(card.version, deserialized.version);
        assert_eq!(card.capabilities.len(), deserialized.capabilities.len());
        assert_eq!(
            card.capabilities[0].command,
            deserialized.capabilities[0].command
        );
        assert_eq!(card.groups, deserialized.groups);
        assert_eq!(
            card.supported_message_types,
            deserialized.supported_message_types
        );
    }

    #[test]
    fn json_round_trip_with_schema() {
        let mut card = sample_card();
        card.capabilities[0].input_schema = Some(serde_json::json!({
            "type": "object",
            "properties": {
                "query": { "type": "string" }
            }
        }));
        let json = serde_json::to_string(&card).unwrap();
        let deserialized: AgentCard = serde_json::from_str(&json).unwrap();
        assert!(deserialized.capabilities[0].input_schema.is_some());
    }

    #[test]
    fn sign_and_verify() {
        let identity = SigningIdentity::generate();
        let mut card = sample_card();
        card.identity = identity.to_did_key();

        card.sign(&identity).unwrap();
        assert!(card.signature.is_some());

        // Verification should succeed
        card.verify().unwrap();
    }

    #[test]
    fn verify_rejects_tampered_card() {
        let identity = SigningIdentity::generate();
        let mut card = sample_card();
        card.identity = identity.to_did_key();
        card.sign(&identity).unwrap();

        // Tamper with a field
        card.name = "tampered-agent".into();

        // Verification should fail
        assert!(card.verify().is_err());
    }

    #[test]
    fn verify_rejects_missing_signature() {
        let card = sample_card();
        assert!(card.verify().is_err());
    }

    #[test]
    fn verify_rejects_wrong_key() {
        let identity1 = SigningIdentity::generate();
        let identity2 = SigningIdentity::generate();

        let mut card = sample_card();
        // Sign with identity1 but set identity to identity2's did:key
        card.identity = identity2.to_did_key();
        // Manually sign with identity1
        let signing_bytes = {
            let mut c = card.clone();
            c.signature = None;
            serde_json::to_vec(&c).unwrap()
        };
        let sig = identity1.sign(&signing_bytes);
        card.signature = Some(BASE64_STANDARD.encode(sig.to_bytes()));

        // Verification should fail (signed by wrong key)
        assert!(card.verify().is_err());
    }
}
