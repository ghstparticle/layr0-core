//! UCAN envelope validation for received messages.
//!
//! Provides `validate_envelope_ucan()` — a single function that encapsulates
//! two-pass UCAN chain validation for message-level envelopes:
//!
//! 1. **Pass 1 (chain integrity):** Validates signatures, expiration, chain
//!    continuity, attenuation, and trusted root — without nonce tracking.
//!    This allows parent delegation tokens (with fixed nonces) to be reused
//!    across messages without triggering replay rejection.
//!
//! 2. **Pass 2 (leaf replay protection):** Tracks only the leaf token's nonce,
//!    ensuring each message invocation is unique.

use std::collections::{HashMap, HashSet};

use layr0_core::auth::capability::Capability;
use layr0_core::auth::ucan::{
    validate_chain, NonceError, NonceTracker, SignedUcan, UcanValidationError,
};
use layr0_core::message::envelope::{Envelope, MessageType};

use crate::cose::IssuerKeySet;
use crate::delegation_v2::{
    compute_proof_multihash, verify_delegation_chain_v2, DelegationV2Error, PolicyContext,
    ProofMultihash, VerifiedDelegation,
};

/// Error type for envelope-level UCAN validation.
///
/// Wraps `UcanValidationError` for chain-level errors and adds envelope-specific
/// variants for missing proof, CBOR decode failure, and malformed token bytes.
#[derive(Debug)]
pub enum EnvelopeUcanError {
    /// `ucan_proof` field is None but UCAN validation was requested.
    MissingProof,
    /// CBOR deserialization of proof bytes failed.
    ProofDecodeFailed(String),
    /// `SignedUcan::from_bytes()` failed on one of the chain entries.
    MalformedToken { index: usize, reason: String },
    /// Delegation chain validation failed (wraps UcanValidationError).
    ChainValidation(UcanValidationError),
    /// Leaf nonce replay detected.
    LeafNonceReplay { nonce_hex: String },
    /// Leaf nonce tracker at capacity.
    LeafNonceCapacityExceeded,
    /// Envelope v2 COSE delegation validation failed.
    DelegationV2(DelegationV2Error),
    /// Envelope version is unsupported or incompatible with peer capabilities.
    UnsupportedEnvelopeVersion { version: u8, reason: String },
}

impl std::fmt::Display for EnvelopeUcanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingProof => write!(f, "envelope ucan_proof is None"),
            Self::ProofDecodeFailed(msg) => write!(f, "CBOR decode of ucan_proof failed: {msg}"),
            Self::MalformedToken { index, reason } => {
                write!(f, "malformed UCAN token at index {index}: {reason}")
            }
            Self::ChainValidation(e) => write!(f, "UCAN chain validation failed: {e}"),
            Self::LeafNonceReplay { nonce_hex } => {
                write!(f, "leaf UCAN nonce replay: {nonce_hex}")
            }
            Self::LeafNonceCapacityExceeded => {
                write!(f, "leaf nonce tracker at capacity")
            }
            Self::DelegationV2(e) => write!(f, "v2 delegation validation failed: {e}"),
            Self::UnsupportedEnvelopeVersion { version, reason } => {
                write!(f, "unsupported envelope version {version}: {reason}")
            }
        }
    }
}

impl std::error::Error for EnvelopeUcanError {}

/// Validate the UCAN proof chain embedded in an Envelope.
///
/// Two-pass validation:
/// 1. Chain integrity (signatures, expiration, chain continuity, attenuation,
///    trusted root) — nonce tracking DISABLED to allow parent token reuse.
/// 2. Leaf replay protection — only the leaf token's nonce is tracked.
///
/// Returns the validated leaf `Capability` on success.
pub fn validate_envelope_ucan(
    envelope: &Envelope,
    trusted_roots: &HashSet<String>,
    nonce_tracker: &mut NonceTracker,
    expected_audience: Option<&str>,
    expected_subject: Option<&str>,
) -> Result<Capability, EnvelopeUcanError> {
    let chain = decode_proof(envelope)?;

    // Pass 1: Chain integrity (no nonce tracker)
    let capability = validate_chain(
        &chain,
        trusted_roots,
        expected_audience,
        expected_subject,
        None, // nonce_tracker: None — skip nonce tracking for parent tokens
    )
    .map_err(EnvelopeUcanError::ChainValidation)?;

    // Pass 2: Leaf replay protection
    let leaf = chain.last().ok_or(EnvelopeUcanError::ChainValidation(
        UcanValidationError::EmptyChain,
    ))?;

    match nonce_tracker.check_and_record(&leaf.token().nonce, leaf.token().exp) {
        Ok(()) => {}
        Err(NonceError::Replay) => {
            return Err(EnvelopeUcanError::LeafNonceReplay {
                nonce_hex: hex::encode(&leaf.token().nonce),
            });
        }
        Err(NonceError::CapacityExceeded) => {
            return Err(EnvelopeUcanError::LeafNonceCapacityExceeded);
        }
    }

    Ok(capability)
}

pub(crate) fn decode_proof(envelope: &Envelope) -> Result<Vec<SignedUcan>, EnvelopeUcanError> {
    // Decode a bounded proof before validation.
    let proof_bytes = envelope
        .ucan_proof
        .as_ref()
        .ok_or(EnvelopeUcanError::MissingProof)?;

    if proof_bytes.len() > 65_536 {
        return Err(EnvelopeUcanError::ProofDecodeFailed(
            "proof exceeds 64 KiB".into(),
        ));
    }
    // Step 2: Deserialize CBOR → Vec<Vec<u8>> → Vec<SignedUcan>
    let mut reader = std::io::Cursor::new(proof_bytes.as_slice());
    let raw_vecs: Vec<Vec<u8>> = ciborium::from_reader(&mut reader)
        .map_err(|e| EnvelopeUcanError::ProofDecodeFailed(e.to_string()))?;

    if reader.position() != proof_bytes.len() as u64 {
        return Err(EnvelopeUcanError::ProofDecodeFailed(
            "trailing bytes after proof".into(),
        ));
    }
    if raw_vecs.len() > 16 {
        return Err(EnvelopeUcanError::ChainValidation(
            UcanValidationError::ChainTooDeep {
                depth: raw_vecs.len(),
                max: 16,
            },
        ));
    }
    let mut chain = Vec::with_capacity(raw_vecs.len());
    for (index, raw) in raw_vecs.iter().enumerate() {
        let signed =
            SignedUcan::from_bytes(raw).map_err(|e| EnvelopeUcanError::MalformedToken {
                index,
                reason: e.to_string(),
            })?;
        chain.push(signed);
    }

    Ok(chain)
}

/// Wire payload carried inside `Envelope.ucan_proof` when `Envelope.version == 2` (R11).
///
/// Contains the leaf COSE delegation bytes plus an optional side-bundle of parent COSE
/// delegations referenced by multihash in `prf`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct EnvelopeProofV2 {
    pub leaf: Vec<u8>,
    #[serde(default)]
    pub parents: Vec<Vec<u8>>,
}

impl EnvelopeProofV2 {
    pub fn to_cbor(&self) -> Result<Vec<u8>, EnvelopeUcanError> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf)
            .map_err(|e| EnvelopeUcanError::ProofDecodeFailed(e.to_string()))?;
        Ok(buf)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, EnvelopeUcanError> {
        if bytes.len() > 65_536 {
            return Err(EnvelopeUcanError::ProofDecodeFailed(
                "v2 proof exceeds 64 KiB".into(),
            ));
        }
        let mut reader = std::io::Cursor::new(bytes);
        let proof: Self = ciborium::from_reader(&mut reader)
            .map_err(|e| EnvelopeUcanError::ProofDecodeFailed(e.to_string()))?;
        if reader.position() as usize != bytes.len() {
            return Err(EnvelopeUcanError::ProofDecodeFailed(
                "trailing bytes after v2 proof".into(),
            ));
        }
        if proof.parents.len() > 16 {
            return Err(EnvelopeUcanError::DelegationV2(
                DelegationV2Error::ChainTooDeep { max: 16 },
            ));
        }
        Ok(proof)
    }
}

/// Select the highest mutually supported envelope version for a peer based on its
/// advertised `wire_versions`. A v1-only peer (`&[1]` or empty) NEVER receives envelope v2.
pub fn select_envelope_version_for_peer(peer_wire_versions: &[u16]) -> u8 {
    if peer_wire_versions.iter().any(|&v| v >= 2) {
        Envelope::V2_VERSION
    } else {
        Envelope::CURRENT_VERSION
    }
}

/// Build an outbound `Envelope` respecting the peer's advertised `wire_versions` (R11).
///
/// Refuses to send a v2 envelope (`version = 2`) to a v1-only peer: when `peer_wire_versions`
/// does not advertise `>= 2`, selects v1 (`v1_proof`) or returns an error if only a v2 proof
/// was supplied.
#[allow(clippy::too_many_arguments)]
pub fn build_envelope_for_peer(
    peer_wire_versions: &[u16],
    msg_type: MessageType,
    correlation_id: [u8; 16],
    timestamp: u64,
    payload: Vec<u8>,
    v1_proof: Option<Vec<u8>>,
    v2_proof: Option<&EnvelopeProofV2>,
) -> Result<Envelope, EnvelopeUcanError> {
    let selected = select_envelope_version_for_peer(peer_wire_versions);
    if selected == Envelope::V2_VERSION {
        if let Some(p2) = v2_proof {
            return Ok(Envelope {
                version: Envelope::V2_VERSION,
                msg_type,
                ucan_proof: Some(p2.to_cbor()?),
                correlation_id,
                timestamp,
                payload,
            });
        }
    }
    // Peer is v1-only (or no v2 proof provided): refuse to stamp version=2.
    if selected == Envelope::CURRENT_VERSION && v1_proof.is_none() && v2_proof.is_some() {
        return Err(EnvelopeUcanError::UnsupportedEnvelopeVersion {
            version: Envelope::V2_VERSION,
            reason: "peer advertises v1 only; refusing to send envelope v2 without v1 fallback"
                .into(),
        });
    }
    Ok(Envelope {
        version: Envelope::CURRENT_VERSION,
        msg_type,
        ucan_proof: v1_proof,
        correlation_id,
        timestamp,
        payload,
    })
}

/// Validate a v2 COSE delegation embedded inside an `Envelope` (`version == 2`).
#[allow(clippy::too_many_arguments)]
pub fn validate_envelope_v2_delegation<F>(
    envelope: &Envelope,
    resolve_issuer_keys: &F,
    trusted_roots: &HashSet<String>,
    expected_audience: Option<&str>,
    expected_subject: Option<&str>,
    policy_ctx: &PolicyContext,
    now_unix_secs: u64,
    nonce_tracker: &mut NonceTracker,
) -> Result<VerifiedDelegation, EnvelopeUcanError>
where
    F: Fn(&str) -> Option<IssuerKeySet>,
{
    if envelope.version != Envelope::V2_VERSION {
        return Err(EnvelopeUcanError::UnsupportedEnvelopeVersion {
            version: envelope.version,
            reason: "expected envelope version 2 for COSE delegation validation".into(),
        });
    }
    let raw_proof = envelope
        .ucan_proof
        .as_ref()
        .ok_or(EnvelopeUcanError::MissingProof)?;
    let decoded = EnvelopeProofV2::from_cbor(raw_proof)?;

    let mut parent_store: HashMap<ProofMultihash, Vec<u8>> =
        HashMap::with_capacity(decoded.parents.len());
    for parent in decoded.parents {
        let hash = compute_proof_multihash(&parent);
        parent_store.insert(hash, parent);
    }

    verify_delegation_chain_v2(
        &decoded.leaf,
        &parent_store,
        resolve_issuer_keys,
        trusted_roots,
        expected_audience,
        expected_subject,
        policy_ctx,
        now_unix_secs,
        Some(nonce_tracker),
    )
    .map_err(EnvelopeUcanError::DelegationV2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use layr0_core::auth::ucan::UcanToken;
    use layr0_core::identity::SigningIdentity;
    use layr0_core::message::envelope::{Envelope, MessageType};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now_plus(secs: u64) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + secs
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Build a UCAN proof chain as CBOR bytes (Vec<Vec<u8>> serialized).
    fn build_proof_bytes(chain: &[SignedUcan]) -> Vec<u8> {
        let raw_vecs: Vec<Vec<u8>> = chain.iter().map(|s| s.to_bytes().to_vec()).collect();
        let mut buf = Vec::new();
        ciborium::into_writer(&raw_vecs, &mut buf).unwrap();
        buf
    }

    fn make_envelope_with_proof(proof_bytes: Option<Vec<u8>>) -> Envelope {
        Envelope {
            version: 1,
            msg_type: MessageType::Invoke,
            ucan_proof: proof_bytes,
            correlation_id: [0u8; 16],
            timestamp: now_secs(),
            payload: b"test".to_vec(),
        }
    }

    fn make_token_with_nonce(
        issuer: &SigningIdentity,
        aud_did: &str,
        sub_did: &str,
        cmd: &str,
        exp: u64,
        nonce: Vec<u8>,
    ) -> SignedUcan {
        let token = UcanToken {
            iss: issuer.to_did_key(),
            aud: aud_did.to_string(),
            sub: sub_did.to_string(),
            cmd: cmd.to_string(),
            pol: vec![],
            exp,
            nonce,
            prf: vec![],
        };
        token.sign(issuer).unwrap()
    }

    #[test]
    fn proof_bounds_apply_to_the_general_envelope_validator() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();
        let signed = make_token_with_nonce(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(60),
            vec![1; 32],
        );
        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());
        let valid = build_proof_bytes(std::slice::from_ref(&signed));
        let mut trailing = valid.clone();
        trailing.push(0);
        for proof in [
            trailing,
            vec![0; 65_537],
            build_proof_bytes(&vec![signed; 17]),
        ] {
            let envelope = make_envelope_with_proof(Some(proof));
            assert!(validate_envelope_ucan(
                &envelope,
                &trusted,
                &mut NonceTracker::default(),
                None,
                None
            )
            .is_err());
        }
        let envelope = make_envelope_with_proof(Some(valid));
        assert!(validate_envelope_ucan(
            &envelope,
            &trusted,
            &mut NonceTracker::default(),
            None,
            None
        )
        .is_ok());
    }

    // -- Missing proof → MissingProof --

    #[test]
    fn missing_proof_returns_error() {
        let envelope = make_envelope_with_proof(None);
        let trusted = HashSet::new();
        let mut tracker = NonceTracker::default();

        let err =
            validate_envelope_ucan(&envelope, &trusted, &mut tracker, None, None).unwrap_err();
        assert!(matches!(err, EnvelopeUcanError::MissingProof));
    }

    // -- Garbage CBOR → ProofDecodeFailed --

    #[test]
    fn garbage_cbor_returns_decode_error() {
        let envelope = make_envelope_with_proof(Some(vec![0xFF, 0xFE]));
        let trusted = HashSet::new();
        let mut tracker = NonceTracker::default();

        let err =
            validate_envelope_ucan(&envelope, &trusted, &mut tracker, None, None).unwrap_err();
        assert!(matches!(err, EnvelopeUcanError::ProofDecodeFailed(_)));
    }

    // -- Valid single-token chain --

    #[test]
    fn valid_single_token_chain() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();

        let signed = make_token_with_nonce(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
            vec![1, 2, 3],
        );

        let proof = build_proof_bytes(&[signed]);
        let envelope = make_envelope_with_proof(Some(proof));

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());
        let mut tracker = NonceTracker::default();

        let cap = validate_envelope_ucan(&envelope, &trusted, &mut tracker, None, None).unwrap();
        assert_eq!(cap.command(), "/agent/invoke");
    }

    // -- Two messages with same parent chain, different leaf nonces --

    #[test]
    fn parent_chain_reuse_with_different_leaf_nonces() {
        let human = SigningIdentity::generate();
        let agent_a = SigningIdentity::generate();
        let agent_b = SigningIdentity::generate();

        // Parent delegation: human → agent_a (static, reused across messages)
        let parent = make_token_with_nonce(
            &human,
            &agent_a.to_did_key(),
            &agent_b.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
            vec![0xDE, 0xAD], // fixed parent nonce
        );

        // Leaf 1: agent_a → agent_b, unique nonce
        let leaf1 = make_token_with_nonce(
            &agent_a,
            &agent_b.to_did_key(),
            &agent_b.to_did_key(),
            "/agent/invoke/papers",
            now_plus(300),
            vec![1, 1, 1],
        );

        // Leaf 2: agent_a → agent_b, different unique nonce
        let leaf2 = make_token_with_nonce(
            &agent_a,
            &agent_b.to_did_key(),
            &agent_b.to_did_key(),
            "/agent/invoke/papers",
            now_plus(300),
            vec![2, 2, 2],
        );

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());
        let mut tracker = NonceTracker::default();

        // Message 1: same parent + leaf1
        let proof1 = build_proof_bytes(&[parent.clone(), leaf1]);
        let env1 = make_envelope_with_proof(Some(proof1));
        validate_envelope_ucan(&env1, &trusted, &mut tracker, None, None).unwrap();

        // Message 2: same parent + leaf2 — MUST succeed (parent nonce not tracked)
        let proof2 = build_proof_bytes(&[parent, leaf2]);
        let env2 = make_envelope_with_proof(Some(proof2));
        validate_envelope_ucan(&env2, &trusted, &mut tracker, None, None).unwrap();
    }

    // -- Leaf nonce replay → rejected --

    #[test]
    fn leaf_nonce_replay_rejected() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();

        let signed = make_token_with_nonce(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
            vec![42, 42, 42],
        );

        let proof = build_proof_bytes(&[signed]);
        let envelope = make_envelope_with_proof(Some(proof.clone()));

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());
        let mut tracker = NonceTracker::default();

        // First: succeeds
        validate_envelope_ucan(&envelope, &trusted, &mut tracker, None, None).unwrap();

        // Replay: same proof bytes → leaf nonce replay
        let envelope2 = make_envelope_with_proof(Some(proof));
        let err =
            validate_envelope_ucan(&envelope2, &trusted, &mut tracker, None, None).unwrap_err();
        assert!(matches!(err, EnvelopeUcanError::LeafNonceReplay { .. }));
    }

    // -- Expired chain → ChainValidation --

    #[test]
    fn expired_chain_rejected() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();

        // Token expired 10 minutes ago (beyond 5-minute skew tolerance)
        let expired = now_secs().saturating_sub(600);
        let signed = make_token_with_nonce(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            expired,
            vec![1],
        );

        let proof = build_proof_bytes(&[signed]);
        let envelope = make_envelope_with_proof(Some(proof));

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());
        let mut tracker = NonceTracker::default();

        let err =
            validate_envelope_ucan(&envelope, &trusted, &mut tracker, None, None).unwrap_err();
        assert!(matches!(
            err,
            EnvelopeUcanError::ChainValidation(UcanValidationError::Expired { .. })
        ));
    }

    // -- Wrong audience → ChainValidation --

    #[test]
    fn wrong_audience_rejected() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();
        let other = SigningIdentity::generate();

        let signed = make_token_with_nonce(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
            vec![1],
        );

        let proof = build_proof_bytes(&[signed]);
        let envelope = make_envelope_with_proof(Some(proof));

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());
        let mut tracker = NonceTracker::default();

        let err = validate_envelope_ucan(
            &envelope,
            &trusted,
            &mut tracker,
            Some(&other.to_did_key()),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            EnvelopeUcanError::ChainValidation(UcanValidationError::InvalidLeafAudience { .. })
        ));
    }

    // -- Malformed token bytes → MalformedToken --

    #[test]
    fn malformed_token_bytes_rejected() {
        // Build a CBOR array with garbage byte vectors
        let raw_vecs: Vec<Vec<u8>> = vec![vec![0xFF; 10]]; // too short for valid SignedUcan
        let mut buf = Vec::new();
        ciborium::into_writer(&raw_vecs, &mut buf).unwrap();

        let envelope = make_envelope_with_proof(Some(buf));
        let trusted = HashSet::new();
        let mut tracker = NonceTracker::default();

        let err =
            validate_envelope_ucan(&envelope, &trusted, &mut tracker, None, None).unwrap_err();
        assert!(matches!(err, EnvelopeUcanError::MalformedToken { .. }));
    }

    // -- Raw bytes roundtrip: Vec<Vec<u8>> CBOR serialization --

    #[test]
    fn raw_bytes_roundtrip() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();

        let signed = make_token_with_nonce(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
            vec![7, 8, 9],
        );

        // Serialize chain as Vec<Vec<u8>> from .raw fields
        let raw_vecs: Vec<Vec<u8>> = vec![signed.to_bytes().to_vec()];
        let mut cbor_buf = Vec::new();
        ciborium::into_writer(&raw_vecs, &mut cbor_buf).unwrap();

        // Deserialize
        let recovered_vecs: Vec<Vec<u8>> = ciborium::from_reader(cbor_buf.as_slice()).unwrap();
        assert_eq!(recovered_vecs.len(), 1);

        let recovered = SignedUcan::from_bytes(&recovered_vecs[0]).unwrap();
        assert_eq!(recovered.token().iss, signed.token().iss);
        assert_eq!(recovered.token().aud, signed.token().aud);
        assert_eq!(recovered.token().nonce, signed.token().nonce);
        assert!(recovered.verify_signature(root.verifying_key()).unwrap());
    }
}
