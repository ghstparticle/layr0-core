//! Layr0 PQC v2 COSE delegation tokens (R9, R10).
//!
//! Carries UCAN-v1 payload fields (`iss`, `aud`, `sub`, `cmd`, `pol`, `nonce`,
//! `nbf`, `exp`, `prf`, `meta`) inside a COSE_Sign1 (`alg = -49`, ML-DSA-65) or
//! dual-signed COSE_Sign (`-49` + `-19` with `pq-companion`) carrying `typ = 16`
//! = `"application/layr0-dlg+cbor"`.
//!
//! # Security Invariants
//! 1. **Hash-linked `prf`:** Parents are referenced strictly by 34-byte `sha2-256`
//!    multihash (`[0x12, 0x20, SHA-256(parent_cose_bytes)]`), never embedded. Any
//!    substituted parent whose digest disagrees with the child's `prf` hash is rejected.
//! 2. **Fail-closed `pol`:** Only `["==", ".from", "<addr-spec>"]` is currently
//!    supported; every unknown predicate operator, field selector, or arity fails closed.
//! 3. **Time window with ±300 s skew:** Both `nbf` and `exp` are enforced against
//!    `now_unix_secs` with `CLOCK_SKEW_SECS = 300`.
//! 4. **Typestate output:** [`VerifiedDelegation`] has private fields and can only
//!    be constructed by passing cryptographic + chain + policy verification.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Cursor;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use layr0_core::auth::capability::Capability;
use layr0_core::auth::ucan::{NonceError, NonceTracker};
use layr0_core::identity::mldsa::{MULTIHASH_SHA2_256_CODE, MULTIHASH_SHA2_256_LEN};
use layr0_core::identity::{KeyIdMultihash, MlDsa65KeyPair, MlDsa65PublicKey, SigningIdentity};

use crate::cose::{
    sign1_mldsa65_with_signer, sign_dual_with_signer, verify_cose, IssuerKeySet, VerifiedCose,
    TYP_LAYR0_DELEGATION,
};
use crate::error::{Result, SdkError};
use crate::signer::MlDsa65Signer;

/// Clock skew tolerance for `nbf` and `exp` checks (±5 minutes, matching MultiMail & UCAN v1).
pub const CLOCK_SKEW_SECS: u64 = 300;

/// Maximum delegation chain depth.
pub const MAX_DELEGATION_CHAIN_DEPTH: usize = 16;

/// Maximum serialized delegation payload size in bytes.
pub const MAX_DELEGATION_PAYLOAD_SIZE: usize = 8_192;

/// Default maximum TTL for `/email/*` delegations (24 hours, per R9).
pub const DEFAULT_EMAIL_DELEGATION_TTL_SECS: u64 = 24 * 3600;

/// Maximum parent proof hashes (`prf.len()`) allowed on a single delegation node (P1-1).
pub const MAX_PRF_PER_NODE: usize = 8;

/// Maximum total DAG node visits permitted during a single chain verification (P1-1).
pub const MAX_DAG_NODE_VISITS: usize = 64;

/// Raw 34-byte `sha2-256` multihash of a parent COSE token's bytes.
pub type ProofMultihash = [u8; 34];

/// Compute `multihash(sha2-256, parent_cose_bytes)` (`[0x12, 0x20, SHA-256(bytes)]`).
pub fn compute_proof_multihash(parent_cose_bytes: &[u8]) -> ProofMultihash {
    let digest = Sha256::digest(parent_cose_bytes);
    let mut out = [0u8; 34];
    out[0] = MULTIHASH_SHA2_256_CODE;
    out[1] = MULTIHASH_SHA2_256_LEN;
    out[2..].copy_from_slice(&digest);
    out
}

/// Validate that a byte slice is a 34-byte `sha2-256` multihash.
pub fn parse_proof_multihash(
    bytes: &[u8],
) -> std::result::Result<ProofMultihash, DelegationV2Error> {
    if bytes.len() != 34
        || bytes[0] != MULTIHASH_SHA2_256_CODE
        || bytes[1] != MULTIHASH_SHA2_256_LEN
    {
        return Err(DelegationV2Error::MalformedProofHash);
    }
    let mut out = [0u8; 34];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// A single UCAN v1 policy statement tuple (e.g. `["==", ".from", "alice@example.com"]`).
pub type RawPolicyStatement = Vec<String>;

/// Parsed, enforced policy predicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyPredicate {
    /// `["==", ".from", "<addr-spec>"]` — requires message `From` addr-spec to match.
    FromEquals(String),
}

impl PolicyPredicate {
    /// Parse a raw policy tuple strictly, failing closed on any unknown predicate.
    pub fn parse(raw: &[String]) -> std::result::Result<Self, DelegationV2Error> {
        if raw.len() == 3 && raw[0] == "==" && raw[1] == ".from" && !raw[2].trim().is_empty() {
            Ok(Self::FromEquals(normalize_addr_spec(&raw[2])))
        } else {
            Err(DelegationV2Error::UnsupportedPolicyPredicate(raw.join(" ")))
        }
    }

    /// Encode as a UCAN `pol` tuple `["==", ".from", "<addr-spec>"]`.
    pub fn to_raw(&self) -> RawPolicyStatement {
        match self {
            Self::FromEquals(addr) => vec!["==".into(), ".from".into(), addr.clone()],
        }
    }
}

/// Evaluation context supplied by the verifier when checking `pol` predicates.
#[derive(Clone, Debug, Default)]
pub struct PolicyContext {
    /// Message `From` addr-spec (e.g. `"agent@example.com"`).
    pub from: Option<String>,
}

/// Normalize an email addr-spec for case-insensitive comparison.
pub fn normalize_addr_spec(addr: &str) -> String {
    addr.trim().to_ascii_lowercase()
}

/// UCAN-v1-compatible payload carried inside a Layr0 v2 COSE delegation token (R9).
///
/// `deny_unknown_fields` fails closed on unrecognized payload claims (P2-8).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DelegationV2Payload {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub cmd: String,
    #[serde(default)]
    pub pol: Vec<RawPolicyStatement>,
    #[serde(with = "serde_bytes_vec")]
    pub nonce: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    pub exp: u64,
    #[serde(default, with = "serde_vec_of_bytes")]
    pub prf: Vec<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<BTreeMap<String, String>>,
}

impl DelegationV2Payload {
    /// Encode payload to CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).map_err(|e| {
            SdkError::Serialization(format!("delegation v2 CBOR encode failed: {e}"))
        })?;
        if buf.len() > MAX_DELEGATION_PAYLOAD_SIZE {
            return Err(SdkError::Serialization(format!(
                "delegation v2 payload exceeds max {MAX_DELEGATION_PAYLOAD_SIZE} bytes"
            )));
        }
        Ok(buf)
    }

    /// Decode payload from CBOR bytes, rejecting oversized payloads and trailing bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_DELEGATION_PAYLOAD_SIZE {
            return Err(SdkError::Deserialization(format!(
                "delegation v2 payload exceeds max {MAX_DELEGATION_PAYLOAD_SIZE} bytes"
            )));
        }
        let mut cursor = Cursor::new(bytes);
        let payload: Self = ciborium::from_reader(&mut cursor).map_err(|e| {
            SdkError::Deserialization(format!("delegation v2 CBOR decode failed: {e}"))
        })?;
        if cursor.position() as usize != bytes.len() {
            return Err(SdkError::Deserialization(
                "trailing bytes after delegation v2 payload CBOR".into(),
            ));
        }
        Ok(payload)
    }

    /// Return the `.from` policy constraint if one is declared in `pol`.
    pub fn required_from(&self) -> std::result::Result<Option<String>, DelegationV2Error> {
        let mut required: Option<String> = None;
        for stmt in &self.pol {
            let pred = PolicyPredicate::parse(stmt)?;
            match pred {
                PolicyPredicate::FromEquals(addr) => {
                    if let Some(ref prev) = required {
                        if prev != &addr {
                            return Err(DelegationV2Error::PolicyViolation {
                                predicate: ".from".into(),
                                expected: prev.clone(),
                                actual: addr,
                            });
                        }
                    } else {
                        required = Some(addr);
                    }
                }
            }
        }
        Ok(required)
    }
}

/// Typed validation errors for v2 COSE delegations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DelegationV2Error {
    #[error("COSE verification failed: {0}")]
    CoseVerification(String),
    #[error("delegation payload CBOR decode failed: {0}")]
    PayloadDecode(String),
    #[error("delegation issuer '{iss}' could not be resolved to verification keys")]
    UnknownIssuer { iss: String },
    #[error("root issuer '{iss}' is not in trusted roots")]
    UntrustedRoot { iss: String },
    #[error("delegation expired at {exp} (now={now}, skew={CLOCK_SKEW_SECS}s)")]
    Expired { exp: u64, now: u64 },
    #[error("delegation not valid before {nbf} (now={now}, skew={CLOCK_SKEW_SECS}s)")]
    NotYetValid { nbf: u64, now: u64 },
    #[error("invalid capability '{cmd}': {reason}")]
    InvalidCapability { cmd: String, reason: String },
    #[error(
        "attenuation violation: child cmd '{child_cmd}' is not a subset of parent '{parent_cmd}'"
    )]
    AttenuationViolation {
        child_cmd: String,
        parent_cmd: String,
    },
    #[error("broken delegation chain: parent aud '{parent_aud}' != child iss '{child_iss}'")]
    BrokenChain {
        parent_aud: String,
        child_iss: String,
    },
    #[error("broken subject chain: parent sub '{parent_sub}' != child sub '{child_sub}'")]
    BrokenSubjectChain {
        parent_sub: String,
        child_sub: String,
    },
    #[error("malformed prf multihash (expected 34-byte sha2-256 multihash)")]
    MalformedProofHash,
    #[error("missing parent proof referenced by prf hash {hash_b58}")]
    MissingParentProof { hash_b58: String },
    #[error("parent proof hash mismatch for {expected_b58}")]
    ParentHashMismatch { expected_b58: String },
    #[error("delegation chain exceeds maximum depth {max}")]
    ChainTooDeep { max: usize },
    #[error("cycle detected in delegation prf graph")]
    CycleDetected,
    #[error("node has {count} parent prf entries, exceeding maximum {max}")]
    TooManyParentProofs { count: usize, max: usize },
    #[error("duplicate parent proof hash in node prf list")]
    DuplicateParentProof,
    #[error("delegation DAG visit budget exceeded (max {max} visits)")]
    NodeVisitBudgetExceeded { max: usize },
    #[error("/email/* delegation TTL {ttl_secs}s exceeds maximum {max_secs}s")]
    EmailTtlExceeded { ttl_secs: u64, max_secs: u64 },
    #[error("unsupported policy predicate (fail-closed): {0}")]
    UnsupportedPolicyPredicate(String),
    #[error("policy violation on {predicate}: expected '{expected}', got '{actual}'")]
    PolicyViolation {
        predicate: String,
        expected: String,
        actual: String,
    },
    #[error("leaf audience mismatch: expected '{expected}', got '{actual}'")]
    AudienceMismatch { expected: String, actual: String },
    #[error("leaf subject mismatch: expected '{expected}', got '{actual}'")]
    SubjectMismatch { expected: String, actual: String },
    #[error("leaf delegation nonce replay detected")]
    NonceReplay,
    #[error("nonce tracker capacity exceeded")]
    NonceCapacityExceeded,
}

/// Typestate proof that a v2 COSE delegation (and its full `prf` chain, time window,
/// capability attenuation, and `pol` predicates) passed verification.
#[derive(Clone, Debug)]
pub struct VerifiedDelegation {
    payload: DelegationV2Payload,
    capability: Capability,
    cose: VerifiedCose,
    verified_mldsa65_pk: Option<MlDsa65PublicKey>,
    enforced_from: Option<String>,
    chain_depth: usize,
}

impl VerifiedDelegation {
    pub fn payload(&self) -> &DelegationV2Payload {
        &self.payload
    }

    pub fn capability(&self) -> &Capability {
        &self.capability
    }

    pub fn mldsa65_kid(&self) -> Option<KeyIdMultihash> {
        self.cose.mldsa65_kid()
    }

    /// Return the exact ML-DSA-65 public key that verified this leaf delegation's signature.
    pub fn verified_mldsa65_pk(&self) -> Option<&MlDsa65PublicKey> {
        self.verified_mldsa65_pk.as_ref()
    }

    pub fn verified_mldsa65(&self) -> bool {
        self.cose.verified_mldsa65()
    }

    pub fn verified_ed25519(&self) -> bool {
        self.cose.verified_ed25519()
    }

    pub fn enforced_from(&self) -> Option<&str> {
        self.enforced_from.as_deref()
    }

    pub fn chain_depth(&self) -> usize {
        self.chain_depth
    }
}

#[derive(Clone)]
struct VerifiedNodeMemo {
    payload: DelegationV2Payload,
    capability: Capability,
    cose: VerifiedCose,
    verified_mldsa65_pk: Option<MlDsa65PublicKey>,
    enforced_from: Option<String>,
    subtree_depth: usize,
}

/// Sign a v2 delegation as a `COSE_Sign1` (`alg = -49`, `typ = "application/layr0-dlg+cbor"`).
pub fn issue_delegation_mldsa65(
    payload: &DelegationV2Payload,
    keypair: &MlDsa65KeyPair,
) -> Result<Vec<u8>> {
    issue_delegation_mldsa65_with_signer(payload, keypair)
}

/// Hardware-agnostic variant of [`issue_delegation_mldsa65`] taking any [`MlDsa65Signer`].
pub fn issue_delegation_mldsa65_with_signer(
    payload: &DelegationV2Payload,
    signer: &(impl MlDsa65Signer + ?Sized),
) -> Result<Vec<u8>> {
    // Validate policy syntax at issuance time so malformed predicates are never signed.
    for stmt in &payload.pol {
        PolicyPredicate::parse(stmt)
            .map_err(|e| SdkError::Serialization(format!("invalid delegation policy: {e}")))?;
    }
    let cbor = payload.to_cbor()?;
    sign1_mldsa65_with_signer(signer, TYP_LAYR0_DELEGATION, &cbor, b"")
}

/// Dual-sign a v2 delegation as a `COSE_Sign` (`-49` + `-19` with `pq-companion`) for overlap.
pub fn issue_delegation_dual(
    payload: &DelegationV2Payload,
    mldsa_keypair: &MlDsa65KeyPair,
    ed25519_identity: &SigningIdentity,
) -> Result<Vec<u8>> {
    issue_delegation_dual_with_signer(payload, mldsa_keypair, ed25519_identity)
}

/// Hardware-agnostic variant of [`issue_delegation_dual`] taking any [`MlDsa65Signer`].
pub fn issue_delegation_dual_with_signer(
    payload: &DelegationV2Payload,
    mldsa_signer: &(impl MlDsa65Signer + ?Sized),
    ed25519_identity: &SigningIdentity,
) -> Result<Vec<u8>> {
    for stmt in &payload.pol {
        PolicyPredicate::parse(stmt)
            .map_err(|e| SdkError::Serialization(format!("invalid delegation policy: {e}")))?;
    }
    let cbor = payload.to_cbor()?;
    sign_dual_with_signer(
        mldsa_signer,
        ed25519_identity,
        TYP_LAYR0_DELEGATION,
        &cbor,
        b"",
    )
}

/// Verify a standalone single-hop or hash-linked multi-hop v2 COSE delegation chain.
#[allow(clippy::too_many_arguments)]
pub fn verify_delegation_chain_v2<F>(
    leaf_cose_bytes: &[u8],
    parent_store: &HashMap<ProofMultihash, Vec<u8>>,
    resolve_issuer_keys: &F,
    trusted_roots: &HashSet<String>,
    expected_audience: Option<&str>,
    expected_subject: Option<&str>,
    policy_ctx: &PolicyContext,
    now_unix_secs: u64,
    nonce_tracker: Option<&mut NonceTracker>,
) -> std::result::Result<VerifiedDelegation, DelegationV2Error>
where
    F: Fn(&str) -> Option<IssuerKeySet>,
{
    let mut visiting = HashSet::new();
    let mut memo: HashMap<ProofMultihash, VerifiedNodeMemo> = HashMap::new();
    let mut total_visits: usize = 0;
    let leaf = verify_node_recursive(
        leaf_cose_bytes,
        parent_store,
        resolve_issuer_keys,
        trusted_roots,
        policy_ctx,
        now_unix_secs,
        1,
        &mut visiting,
        &mut memo,
        &mut total_visits,
    )?;

    if let Some(exp_aud) = expected_audience {
        if leaf.payload.aud != exp_aud {
            return Err(DelegationV2Error::AudienceMismatch {
                expected: exp_aud.to_string(),
                actual: leaf.payload.aud,
            });
        }
    }

    if let Some(exp_sub) = expected_subject {
        if leaf.payload.sub != exp_sub {
            return Err(DelegationV2Error::SubjectMismatch {
                expected: exp_sub.to_string(),
                actual: leaf.payload.sub,
            });
        }
    }

    // Commit leaf nonce ONLY after all signatures, chain links, attenuation, and policies pass.
    if let Some(tracker) = nonce_tracker {
        match tracker.check_and_record(&leaf.payload.nonce, leaf.payload.exp) {
            Ok(()) => {}
            Err(NonceError::Replay) => return Err(DelegationV2Error::NonceReplay),
            Err(NonceError::CapacityExceeded) => {
                return Err(DelegationV2Error::NonceCapacityExceeded);
            }
        }
    }

    Ok(VerifiedDelegation {
        payload: leaf.payload,
        capability: leaf.capability,
        cose: leaf.cose,
        verified_mldsa65_pk: leaf.verified_mldsa65_pk,
        enforced_from: leaf.enforced_from,
        chain_depth: leaf.subtree_depth,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_node_recursive<F>(
    cose_bytes: &[u8],
    parent_store: &HashMap<ProofMultihash, Vec<u8>>,
    resolve_issuer_keys: &F,
    trusted_roots: &HashSet<String>,
    policy_ctx: &PolicyContext,
    now_unix_secs: u64,
    depth: usize,
    visiting: &mut HashSet<ProofMultihash>,
    memo: &mut HashMap<ProofMultihash, VerifiedNodeMemo>,
    total_visits: &mut usize,
) -> std::result::Result<VerifiedNodeMemo, DelegationV2Error>
where
    F: Fn(&str) -> Option<IssuerKeySet>,
{
    if depth > MAX_DELEGATION_CHAIN_DEPTH {
        return Err(DelegationV2Error::ChainTooDeep {
            max: MAX_DELEGATION_CHAIN_DEPTH,
        });
    }

    *total_visits = total_visits.saturating_add(1);
    if *total_visits > MAX_DAG_NODE_VISITS {
        return Err(DelegationV2Error::NodeVisitBudgetExceeded {
            max: MAX_DAG_NODE_VISITS,
        });
    }

    let node_hash = compute_proof_multihash(cose_bytes);
    if visiting.contains(&node_hash) {
        return Err(DelegationV2Error::CycleDetected);
    }
    if let Some(cached) = memo.get(&node_hash) {
        // Depth check still applies on cached subtrees so deep DAG paths cannot bypass MAX_DELEGATION_CHAIN_DEPTH.
        let path_depth = depth.saturating_add(cached.subtree_depth.saturating_sub(1));
        if path_depth > MAX_DELEGATION_CHAIN_DEPTH {
            return Err(DelegationV2Error::ChainTooDeep {
                max: MAX_DELEGATION_CHAIN_DEPTH,
            });
        }
        return Ok(cached.clone());
    }
    visiting.insert(node_hash);

    // Parse payload first ONLY to look up `iss` for key resolution; never trust any field
    // until `verify_cose` succeeds over verbatim received bytes.
    let parsed_unverified = crate::cose::parse_cose(cose_bytes)
        .map_err(|e| DelegationV2Error::CoseVerification(e.to_string()))?;
    let unverified_payload_bytes = match &parsed_unverified {
        crate::cose::ParsedCose::Sign1(s) => s.payload.as_slice(),
        crate::cose::ParsedCose::Sign(s) => s.payload.as_slice(),
    };
    let unverified_payload = DelegationV2Payload::from_cbor(unverified_payload_bytes)
        .map_err(|e| DelegationV2Error::PayloadDecode(e.to_string()))?;

    let issuer_keys = resolve_issuer_keys(&unverified_payload.iss).ok_or_else(|| {
        DelegationV2Error::UnknownIssuer {
            iss: unverified_payload.iss.clone(),
        }
    })?;

    let verified_cose = verify_cose(cose_bytes, &issuer_keys, Some(TYP_LAYR0_DELEGATION), b"")
        .map_err(|e| DelegationV2Error::CoseVerification(e.to_string()))?;
    let verified_mldsa65_pk = if verified_cose.verified_mldsa65() {
        issuer_keys.mldsa65.clone()
    } else {
        None
    };

    let payload = DelegationV2Payload::from_cbor(verified_cose.payload())
        .map_err(|e| DelegationV2Error::PayloadDecode(e.to_string()))?;

    // Check time window with ±300 s skew tolerance.
    if now_unix_secs > payload.exp.saturating_add(CLOCK_SKEW_SECS) {
        return Err(DelegationV2Error::Expired {
            exp: payload.exp,
            now: now_unix_secs,
        });
    }
    if let Some(nbf) = payload.nbf {
        if nbf > payload.exp {
            return Err(DelegationV2Error::Expired {
                exp: payload.exp,
                now: now_unix_secs,
            });
        }
        if now_unix_secs.saturating_add(CLOCK_SKEW_SECS) < nbf {
            return Err(DelegationV2Error::NotYetValid {
                nbf,
                now: now_unix_secs,
            });
        }
    }

    // Parse capability path.
    let cap = Capability::new(&payload.cmd).map_err(|e| DelegationV2Error::InvalidCapability {
        cmd: payload.cmd.clone(),
        reason: e.to_string(),
    })?;

    // P2-8: Enforce R9 `/email/*` TTL cap (<= 24 hours).
    if payload.cmd == "/email" || payload.cmd.starts_with("/email/") {
        let ttl_secs = match payload.nbf {
            Some(nbf) => payload.exp.saturating_sub(nbf),
            None => payload.exp.saturating_sub(now_unix_secs),
        };
        if ttl_secs > DEFAULT_EMAIL_DELEGATION_TTL_SECS {
            return Err(DelegationV2Error::EmailTtlExceeded {
                ttl_secs,
                max_secs: DEFAULT_EMAIL_DELEGATION_TTL_SECS,
            });
        }
    }

    // Evaluate `pol` predicates strictly (fail-closed on unknown predicates or mismatches).
    let mut enforced_from = evaluate_policies(&payload.pol, policy_ctx)?;

    // P1-1: Cap `prf` fan-out and reject duplicate hashes within any node's `prf` list.
    if payload.prf.len() > MAX_PRF_PER_NODE {
        return Err(DelegationV2Error::TooManyParentProofs {
            count: payload.prf.len(),
            max: MAX_PRF_PER_NODE,
        });
    }

    let mut max_subtree_depth: usize = 1;
    if payload.prf.is_empty() {
        // Root delegation: issuer MUST be in trusted roots.
        if !trusted_roots.contains(&payload.iss) {
            return Err(DelegationV2Error::UntrustedRoot {
                iss: payload.iss.clone(),
            });
        }
    } else {
        let mut seen_node_prfs: HashSet<ProofMultihash> = HashSet::with_capacity(payload.prf.len());
        for prf_raw in &payload.prf {
            let expected_hash = parse_proof_multihash(prf_raw)?;
            if !seen_node_prfs.insert(expected_hash) {
                return Err(DelegationV2Error::DuplicateParentProof);
            }
            let parent_bytes = parent_store.get(&expected_hash).ok_or_else(|| {
                DelegationV2Error::MissingParentProof {
                    hash_b58: bs58::encode(&expected_hash).into_string(),
                }
            })?;

            // Recompute hash of retrieved parent bytes and verify constant-time equality.
            let actual_hash = compute_proof_multihash(parent_bytes);
            if !bool::from(actual_hash.ct_eq(&expected_hash)) {
                return Err(DelegationV2Error::ParentHashMismatch {
                    expected_b58: bs58::encode(&expected_hash).into_string(),
                });
            }

            let parent = verify_node_recursive(
                parent_bytes,
                parent_store,
                resolve_issuer_keys,
                trusted_roots,
                policy_ctx,
                now_unix_secs,
                depth + 1,
                visiting,
                memo,
                total_visits,
            )?;
            max_subtree_depth = max_subtree_depth.max(parent.subtree_depth.saturating_add(1));

            // Continuity: parent.aud == child.iss and parent.sub == child.sub.
            if parent.payload.aud != payload.iss {
                return Err(DelegationV2Error::BrokenChain {
                    parent_aud: parent.payload.aud,
                    child_iss: payload.iss,
                });
            }
            if parent.payload.sub != payload.sub {
                return Err(DelegationV2Error::BrokenSubjectChain {
                    parent_sub: parent.payload.sub,
                    child_sub: payload.sub,
                });
            }

            // Capability attenuation: child cmd MUST be a subset of parent cmd.
            if !cap.is_subset_of(&parent.capability) {
                return Err(DelegationV2Error::AttenuationViolation {
                    child_cmd: payload.cmd,
                    parent_cmd: parent.payload.cmd,
                });
            }

            // Inherit parent `.from` constraint if child did not restate it (and forbid widening).
            if let Some(pf) = parent.enforced_from {
                if let Some(ref cf) = enforced_from {
                    if cf != &pf {
                        return Err(DelegationV2Error::PolicyViolation {
                            predicate: ".from".into(),
                            expected: pf,
                            actual: cf.clone(),
                        });
                    }
                } else {
                    enforced_from = Some(pf);
                }
            }
        }
    }

    visiting.remove(&node_hash);
    let result = VerifiedNodeMemo {
        payload,
        capability: cap,
        cose: verified_cose,
        verified_mldsa65_pk,
        enforced_from,
        subtree_depth: max_subtree_depth,
    };
    memo.insert(node_hash, result.clone());
    Ok(result)
}

fn evaluate_policies(
    raw_pol: &[RawPolicyStatement],
    ctx: &PolicyContext,
) -> std::result::Result<Option<String>, DelegationV2Error> {
    let mut matched_from: Option<String> = None;
    for stmt in raw_pol {
        let pred = PolicyPredicate::parse(stmt)?;
        match pred {
            PolicyPredicate::FromEquals(expected_from) => {
                let actual = ctx
                    .from
                    .as_deref()
                    .map(normalize_addr_spec)
                    .unwrap_or_default();
                if actual != expected_from {
                    return Err(DelegationV2Error::PolicyViolation {
                        predicate: ".from".into(),
                        expected: expected_from,
                        actual,
                    });
                }
                matched_from = Some(expected_from);
            }
        }
    }
    Ok(matched_from)
}

/// Serde helper so `nonce: Vec<u8>` encodes as a CBOR byte string (`bstr`), not an array of u8s.
mod serde_bytes_vec {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct BytesVisitor;
        impl<'de> serde::de::Visitor<'de> for BytesVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("CBOR byte string")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_any(BytesVisitor)
    }
}

/// Serde helper so `prf: Vec<Vec<u8>>` encodes each hash as a CBOR byte string (`bstr`).
mod serde_vec_of_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    struct ByteSlice<'a>(&'a [u8]);
    impl Serialize for ByteSlice<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(self.0)
        }
    }

    struct ByteBufWrap(Vec<u8>);
    impl<'de> Deserialize<'de> for ByteBufWrap {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            super::serde_bytes_vec::deserialize(deserializer).map(ByteBufWrap)
        }
    }

    pub fn serialize<S: Serializer>(items: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(items.len()))?;
        for item in items {
            seq.serialize_element(&ByteSlice(item))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        let wrapped: Vec<ByteBufWrap> = Vec::deserialize(deserializer)?;
        Ok(wrapped.into_iter().map(|w| w.0).collect())
    }
}
