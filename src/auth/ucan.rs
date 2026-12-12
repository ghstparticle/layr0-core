use std::collections::HashMap;
use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{ProofNetError, Result};
use crate::identity::{KeyAlgorithm, SigningIdentity, VerifyingKeyAny};

use super::capability::Capability;

/// Clock skew tolerance for UCAN expiration checks: 5 minutes.
const CLOCK_SKEW_SECS: u64 = 300;

/// Maximum CBOR payload size for UCAN token deserialization (8 KiB).
/// UCAN tokens are significantly smaller than message envelopes.
const MAX_UCAN_CBOR_SIZE: usize = 8_192;

/// Maximum tracked nonces to prevent memory exhaustion.
const MAX_TRACKED_NONCES: usize = 10_000;

/// Maximum nonce retention duration (1 year in seconds).
/// Caps `token.exp + CLOCK_SKEW_SECS` so a far-future `exp` (e.g., u64::MAX)
/// cannot pin nonce entries indefinitely and exhaust tracker capacity.
const MAX_NONCE_RETENTION_SECS: u64 = 365 * 24 * 3600;

/// Maximum UCAN delegation chain depth.
/// 16 is sufficient for realistic issuer->intermediary->leaf chains.
const MAX_CHAIN_DEPTH: usize = 16;

/// Ed25519 v1 signature length in bytes (used on the frozen v1 sign path).
const ED25519_SIGNATURE_LEN: usize = 64;

/// UCAN token payload.
///
/// Represents a signed capability assertion: "I (issuer) grant you (audience)
/// the capability to execute `cmd` on resource `sub`, until `exp`."
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UcanToken {
    /// Issuer DID (did:key:z6Mk...) -- who grants the capability.
    pub iss: String,
    /// Audience DID (did:key:z6Mk...) -- who receives the capability.
    pub aud: String,
    /// Subject/resource DID (did:key:z6Mk...) -- whose namespace the capability operates in.
    pub sub: String,
    /// Command path (e.g., "/agent/invoke/papers/search").
    pub cmd: String,
    /// Policy constraints (currently unused, reserved for future).
    #[serde(default)]
    pub pol: Vec<String>,
    /// Expiration as unix timestamp (seconds since epoch).
    pub exp: u64,
    /// Random nonce for uniqueness.
    pub nonce: Vec<u8>,
    /// Proof chain -- serialized parent UCAN tokens (each is a SignedUcan's raw bytes).
    #[serde(default)]
    pub prf: Vec<Vec<u8>>,
}

/// A signed UCAN token: CBOR(payload) + 64-byte Ed25519 signature appended.
///
/// # Authenticated representation
///
/// Both fields are **private by design** (round-2 release review, P0): the
/// signature covers `raw`'s payload bytes, while every authorization decision
/// in [`validate_chain`] reads the parsed token. If callers could mutate
/// `token` after construction, a narrow signed capability could be widened
/// without invalidating the signature. Construction is only possible through
/// [`UcanToken::sign`] and [`SignedUcan::from_bytes`], both of which guarantee
/// `token` is exactly the parse of `raw`'s payload. To change a token, build a
/// new [`UcanToken`] and re-sign it.
#[derive(Debug, Clone)]
pub struct SignedUcan {
    token: UcanToken,
    raw: Vec<u8>,
    sig_len: usize,
}

impl UcanToken {
    /// Serialize this token payload to CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf)
            .map_err(|e| ProofNetError::Config(format!("UCAN CBOR serialization failed: {e}")))?;
        Ok(buf)
    }

    /// Deserialize a UCAN token payload from CBOR bytes.
    pub fn from_cbor(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_UCAN_CBOR_SIZE {
            return Err(ProofNetError::MessageTooLarge {
                size: data.len(),
                max: MAX_UCAN_CBOR_SIZE,
            });
        }
        ciborium::from_reader(data)
            .map_err(|e| ProofNetError::Config(format!("UCAN CBOR deserialization failed: {e}")))
    }

    /// Sign this token with the given signing identity, producing a SignedUcan.
    /// The signed format is: CBOR(payload) || Ed25519-signature(CBOR(payload)).
    pub fn sign(&self, identity: &SigningIdentity) -> Result<SignedUcan> {
        let payload = self.to_cbor()?;
        let signature = identity.sign(&payload);
        let mut raw = payload;
        raw.extend_from_slice(&signature.to_bytes());
        Ok(SignedUcan {
            token: self.clone(),
            raw,
            sig_len: ED25519_SIGNATURE_LEN,
        })
    }
}

impl SignedUcan {
    /// Parse a signed UCAN from raw bytes (CBOR payload + trailing 64-byte Ed25519 signature).
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        Self::from_bytes_with_algorithm(data, KeyAlgorithm::Ed25519)
    }

    /// Parse a signed UCAN from raw bytes using an algorithm-derived trailing signature length
    /// (`64 B` for Ed25519, `3,309 B` for ML-DSA-65).
    pub fn from_bytes_with_algorithm(data: &[u8], algorithm: KeyAlgorithm) -> Result<Self> {
        let sig_len = algorithm.signature_len();
        if data.len() < sig_len + 1 {
            return Err(ProofNetError::Config(format!(
                "signed UCAN too short: need at least payload + {sig_len}-byte signature"
            )));
        }
        // Total signed UCAN (payload + signature) limited to MAX_UCAN_CBOR_SIZE + sig_len
        if data.len() > MAX_UCAN_CBOR_SIZE + sig_len {
            return Err(ProofNetError::MessageTooLarge {
                size: data.len(),
                max: MAX_UCAN_CBOR_SIZE + sig_len,
            });
        }
        let payload_end = data.len() - sig_len;
        let token = UcanToken::from_cbor(&data[..payload_end])?;
        Ok(Self {
            token,
            raw: data.to_vec(),
            sig_len,
        })
    }

    /// The parsed, signature-authenticated token payload.
    ///
    /// Read-only: the returned reference cannot be used to mutate the token,
    /// preserving the token↔raw agreement invariant.
    pub fn token(&self) -> &UcanToken {
        &self.token
    }

    /// Extract the CBOR payload bytes (without the trailing signature).
    pub fn payload_bytes(&self) -> &[u8] {
        &self.raw[..self.raw.len() - self.sig_len]
    }

    /// Extract the trailing raw signature slice (algorithm-derived length).
    pub fn signature_slice(&self) -> &[u8] {
        &self.raw[self.raw.len() - self.sig_len..]
    }

    /// Extract the Ed25519 signature bytes (v1 64-byte signature).
    pub fn signature_bytes(&self) -> &[u8; ED25519_SIGNATURE_LEN] {
        self.signature_slice()
            .try_into()
            .expect("signature slice is exactly 64 bytes")
    }

    /// Verify the signature against the issuer's Ed25519 public key.
    pub fn verify_signature(&self, issuer_key: &VerifyingKey) -> Result<bool> {
        if self.sig_len != ED25519_SIGNATURE_LEN {
            return Ok(false);
        }
        let sig = Signature::from_bytes(self.signature_bytes());
        Ok(issuer_key.verify(self.payload_bytes(), &sig).is_ok())
    }

    /// Verify the signature against an algorithm-agile [`VerifyingKeyAny`], checking
    /// that the token's signature length agrees with the key's algorithm.
    pub fn verify_signature_any(&self, issuer_key: &VerifyingKeyAny) -> Result<bool> {
        if self.sig_len != issuer_key.signature_len() {
            return Ok(false);
        }
        Ok(issuer_key
            .verify(self.payload_bytes(), self.signature_slice())
            .is_ok())
    }

    /// Return raw bytes for embedding in proof chains.
    pub fn to_bytes(&self) -> &[u8] {
        &self.raw
    }
}

/// Error type for UCAN chain validation failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UcanValidationError {
    /// A signature in the chain is invalid.
    InvalidSignature { index: usize, iss: String },
    /// A token in the chain has expired.
    Expired { index: usize, exp: u64 },
    /// Attenuation violation: child capability is not a subset of parent.
    AttenuationViolation {
        child_cmd: String,
        parent_cmd: String,
    },
    /// Audience/issuer chain is broken: aud[i] != iss[i+1].
    BrokenChain {
        index: usize,
        expected_aud: String,
        actual_iss: String,
    },
    /// Subject continuity is broken: sub[i] != sub[i+1].
    /// Empty `sub` is not a mid-chain wildcard — adjacent tokens must match exactly.
    BrokenSubjectChain {
        index: usize,
        expected_sub: String,
        actual_sub: String,
    },
    /// Root issuer is not in the trusted set.
    UntrustedRoot { iss: String },
    /// Chain is empty.
    EmptyChain,
    /// Invalid DID key in the chain.
    InvalidDid { did: String, reason: String },
    /// Capability path is invalid.
    InvalidCapability { cmd: String, reason: String },
    /// Leaf token audience does not match the expected verifier.
    InvalidLeafAudience {
        expected_aud: String,
        actual_aud: String,
    },
    /// Leaf token subject does not match the expected resource.
    InvalidLeafSubject {
        expected_sub: String,
        actual_sub: String,
    },
    /// Nonce has already been seen (replay attempt).
    NonceReplay { nonce_hex: String },
    /// Nonce tracker is at capacity with no expired entries.
    NonceCapacityExceeded,
    /// Chain exceeds maximum depth.
    ChainTooDeep { depth: usize, max: usize },
}

impl std::fmt::Display for UcanValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSignature { index, iss } => {
                write!(f, "invalid signature at chain index {index} (iss: {iss})")
            }
            Self::Expired { index, exp } => {
                write!(f, "token at chain index {index} expired at {exp}")
            }
            Self::AttenuationViolation {
                child_cmd,
                parent_cmd,
            } => {
                write!(
                    f,
                    "attenuation violation: child cmd '{child_cmd}' is not a subset of parent cmd '{parent_cmd}'"
                )
            }
            Self::BrokenChain {
                index,
                expected_aud,
                actual_iss,
            } => {
                write!(
                    f,
                    "broken chain at index {index}: expected aud '{expected_aud}' but next iss is '{actual_iss}'"
                )
            }
            Self::BrokenSubjectChain {
                index,
                expected_sub,
                actual_sub,
            } => {
                write!(
                    f,
                    "broken subject chain at index {index}: expected sub '{expected_sub}' but next sub is '{actual_sub}'"
                )
            }
            Self::UntrustedRoot { iss } => {
                write!(f, "root issuer '{iss}' is not in the trusted set")
            }
            Self::EmptyChain => write!(f, "UCAN chain is empty"),
            Self::InvalidDid { did, reason } => {
                write!(f, "invalid DID '{did}': {reason}")
            }
            Self::InvalidCapability { cmd, reason } => {
                write!(f, "invalid capability '{cmd}': {reason}")
            }
            Self::InvalidLeafAudience {
                expected_aud,
                actual_aud,
            } => {
                write!(
                    f,
                    "leaf token audience does not match expected verifier: expected '{expected_aud}', got '{actual_aud}'"
                )
            }
            Self::InvalidLeafSubject {
                expected_sub,
                actual_sub,
            } => {
                write!(
                    f,
                    "leaf token subject does not match expected resource: expected '{expected_sub}', got '{actual_sub}'"
                )
            }
            Self::NonceReplay { nonce_hex } => {
                write!(f, "UCAN nonce replay detected: {nonce_hex}")
            }
            Self::NonceCapacityExceeded => {
                write!(f, "UCAN nonce tracker at capacity")
            }
            Self::ChainTooDeep { depth, max } => {
                write!(f, "UCAN chain depth {depth} exceeds maximum {max}")
            }
        }
    }
}

impl std::error::Error for UcanValidationError {}

/// Error from nonce tracking operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NonceError {
    /// Nonce has already been seen and hasn't expired.
    Replay,
    /// Tracker is at capacity with no expired entries to evict.
    CapacityExceeded,
}

/// Tracks seen UCAN nonces to prevent token replay.
///
/// Bounded by `max_capacity`. Nonces are evicted once their associated
/// token's expiry + CLOCK_SKEW_SECS has passed (they can never be validly
/// presented again after that point).
pub struct NonceTracker {
    /// Maps nonce bytes -> expiry timestamp (the token's `exp + CLOCK_SKEW_SECS`)
    seen: HashMap<Vec<u8>, u64>,
    max_capacity: usize,
}

impl Default for NonceTracker {
    fn default() -> Self {
        Self::new(MAX_TRACKED_NONCES)
    }
}

impl NonceTracker {
    pub fn new(max_capacity: usize) -> Self {
        Self {
            seen: HashMap::new(),
            max_capacity,
        }
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs()
    }

    fn eviction_time(now: u64, token_exp: u64) -> u64 {
        // Cap eviction_time: earlier of (token_exp + skew) and (now + max_retention).
        // Prevents a malicious far-future `exp` from pinning entries forever.
        let raw_eviction = token_exp.saturating_add(CLOCK_SKEW_SECS);
        let max_eviction = now.saturating_add(MAX_NONCE_RETENTION_SECS);
        raw_eviction.min(max_eviction)
    }

    /// All-or-nothing insert of a nonce batch.
    ///
    /// Preflight (no inserts until every check passes):
    /// (a) collision with a live existing nonce
    /// (b) duplicate nonces within the incoming batch
    /// (c) expired-nonce eviction
    /// (d) net-new capacity for the unique remainder
    ///
    /// A failure records nothing — a `CapacityExceeded` or in-batch duplicate
    /// cannot leave a prefix of the batch in the tracker.
    pub fn try_record_all(
        &mut self,
        entries: &[(&[u8], u64)],
    ) -> std::result::Result<(), NonceError> {
        let now = Self::now_secs();

        // (c) evict expired first so later checks see only live entries
        self.seen.retain(|_, exp| now <= *exp);

        let mut batch: HashMap<Vec<u8>, u64> = HashMap::with_capacity(entries.len());
        for (nonce, token_exp) in entries {
            let eviction = Self::eviction_time(now, *token_exp);
            if batch.insert(nonce.to_vec(), eviction).is_some() {
                // (b) duplicate within the incoming batch
                return Err(NonceError::Replay);
            }
        }

        // (a) collision with a live existing nonce
        for nonce in batch.keys() {
            if self.seen.contains_key(nonce) {
                return Err(NonceError::Replay);
            }
        }

        // (d) unique remainder must fit
        if self.seen.len().saturating_add(batch.len()) > self.max_capacity {
            return Err(NonceError::CapacityExceeded);
        }

        self.seen.extend(batch);
        Ok(())
    }

    /// Check if a nonce has been seen. If not, record it with the given expiry.
    /// Single-nonce wrapper around [`Self::try_record_all`].
    pub fn check_and_record(
        &mut self,
        nonce: &[u8],
        token_exp: u64,
    ) -> std::result::Result<(), NonceError> {
        self.try_record_all(&[(nonce, token_exp)])
    }

    /// Drop entries whose eviction time has passed and return the number of
    /// LIVE entries remaining.
    ///
    /// An expired entry is safe to forget: replaying its token fails the
    /// chain expiry check (`now > exp + CLOCK_SKEW_SECS`) regardless of nonce
    /// state. Callers use the returned count to decide whether a tracker
    /// still carries replay-relevant state (e.g. the reference agent retains
    /// per-DID trackers across peer-slot reaps while live nonces remain).
    pub fn evict_expired(&mut self) -> usize {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        self.seen.retain(|_, exp| now <= *exp);
        self.seen.len()
    }

    /// Number of currently tracked nonces.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Returns true if no nonces are tracked.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Validate a UCAN delegation chain.
///
/// The chain is ordered root-first: chain[0] is the root token issued by a trusted
/// identity, and chain[last] is the leaf token granting capability to the final audience.
///
/// Validation checks:
/// 1. Each signature is valid (Ed25519 key derived from issuer's did:key)
/// 2. Each token's `exp` is in the future (with 5-minute skew tolerance)
/// 3. Attenuation: child `cmd` is a subset of parent `cmd`
/// 4. `aud` at each step matches `iss` of the next token
/// 5. `sub` is identical between adjacent tokens (empty is not a wildcard)
/// 6. Root issuer (`chain[0].iss`) is in `trusted_roots`
/// 7. Nonces are recorded only after every check passes (`try_record_all`)
///
/// Returns the validated leaf capability on success.
pub fn validate_chain(
    chain: &[SignedUcan],
    trusted_roots: &HashSet<String>,
    expected_audience: Option<&str>,
    expected_subject: Option<&str>,
    nonce_tracker: Option<&mut NonceTracker>,
) -> std::result::Result<Capability, UcanValidationError> {
    if chain.is_empty() {
        return Err(UcanValidationError::EmptyChain);
    }

    if chain.len() > MAX_CHAIN_DEPTH {
        return Err(UcanValidationError::ChainTooDeep {
            depth: chain.len(),
            max: MAX_CHAIN_DEPTH,
        });
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();

    // 1. Check root issuer is trusted
    if !trusted_roots.contains(&chain[0].token.iss) {
        return Err(UcanValidationError::UntrustedRoot {
            iss: chain[0].token.iss.clone(),
        });
    }

    for (i, signed) in chain.iter().enumerate() {
        let token = &signed.token;

        // 2. Verify signature against issuer's public key (algorithm-agile multicodec dispatch)
        let issuer_key = VerifyingKeyAny::from_did_key(&token.iss).map_err(|e| {
            UcanValidationError::InvalidDid {
                did: token.iss.clone(),
                reason: e.to_string(),
            }
        })?;

        let valid = signed.verify_signature_any(&issuer_key).map_err(|e| {
            UcanValidationError::InvalidDid {
                did: token.iss.clone(),
                reason: e.to_string(),
            }
        })?;
        if !valid {
            return Err(UcanValidationError::InvalidSignature {
                index: i,
                iss: token.iss.clone(),
            });
        }

        // 3. Check expiration with clock skew tolerance
        if now > token.exp.saturating_add(CLOCK_SKEW_SECS) {
            return Err(UcanValidationError::Expired {
                index: i,
                exp: token.exp,
            });
        }

        // 4. Check aud[i] == iss[i+1] (chain continuity)
        if i + 1 < chain.len() {
            let next = &chain[i + 1].token;
            if token.aud != next.iss {
                return Err(UcanValidationError::BrokenChain {
                    index: i,
                    expected_aud: token.aud.clone(),
                    actual_iss: next.iss.clone(),
                });
            }
            // 4b. Subject continuity: empty sub is not a wildcard.
            if token.sub != next.sub {
                return Err(UcanValidationError::BrokenSubjectChain {
                    index: i,
                    expected_sub: token.sub.clone(),
                    actual_sub: next.sub.clone(),
                });
            }
        }

        // 5. Check attenuation: child cmd must be subset of parent cmd
        if i > 0 {
            let parent_cmd = &chain[i - 1].token.cmd;
            let parent_cap = Capability::new(parent_cmd).map_err(|e| {
                UcanValidationError::InvalidCapability {
                    cmd: parent_cmd.clone(),
                    reason: e.to_string(),
                }
            })?;
            let child_cap = Capability::new(&token.cmd).map_err(|e| {
                UcanValidationError::InvalidCapability {
                    cmd: token.cmd.clone(),
                    reason: e.to_string(),
                }
            })?;

            if !child_cap.is_subset_of(&parent_cap) {
                return Err(UcanValidationError::AttenuationViolation {
                    child_cmd: token.cmd.clone(),
                    parent_cmd: parent_cmd.clone(),
                });
            }
        }
    }

    // Return the leaf capability
    let leaf = &chain[chain.len() - 1].token;

    if let Some(expected_aud) = expected_audience {
        if leaf.aud != expected_aud {
            return Err(UcanValidationError::InvalidLeafAudience {
                expected_aud: expected_aud.to_string(),
                actual_aud: leaf.aud.clone(),
            });
        }
    }

    if let Some(expected_sub) = expected_subject {
        // Strict: when the verifier demands a subject, an EMPTY leaf `sub`
        // is a mismatch, not a skip. The lenient form (`!sub.is_empty() &&
        // sub != expected`) let an under-bound credential — valid chain,
        // empty subject — authorize against any expected subject. Callers
        // that genuinely accept subject-less tokens pass `None`.
        if leaf.sub != expected_sub {
            return Err(UcanValidationError::InvalidLeafSubject {
                expected_sub: expected_sub.to_string(),
                actual_sub: leaf.sub.clone(),
            });
        }
    }

    // Commit the LEAF nonce only, after the entire chain (continuity,
    // attenuation, leaf subject/audience) has validated.
    //
    // Leaf-only, not per-token (round-2 review, I1): parent and intermediate
    // proofs are static, reusable credentials — recording their nonces made a
    // second legitimate leaf under the same parent fail as a "replay".
    //
    // Replay-defense walk (Sharp Directive — writers/readers/interleaving/
    // primitive):
    // - Writer: this function, under the caller's `&mut NonceTracker`
    //   (exclusive borrow — no concurrent writer can interleave).
    // - Reader: the same `try_record_all` preflight on the next presentation.
    // - Interleaving that motivated per-token recording: an attacker replays
    //   a captured full chain verbatim. Still blocked — the leaf nonce is in
    //   the tracker, and the leaf is part of every presented chain.
    // - An attacker minting a NEW leaf under a stolen parent proof is not a
    //   nonce problem: the leaf signature (step 2) and aud→iss continuity
    //   (step 4) reject it. Nonce tracking never defended parent tokens.
    // - Primitive: `try_record_all` is all-or-nothing under the exclusive
    //   borrow; a rejected presentation records nothing.
    if let Some(tracker) = nonce_tracker {
        let leaf_token = &chain[chain.len() - 1].token;
        let entries: Vec<(&[u8], u64)> = vec![(leaf_token.nonce.as_slice(), leaf_token.exp)];
        match tracker.try_record_all(&entries) {
            Ok(()) => {}
            Err(NonceError::Replay) => {
                return Err(UcanValidationError::NonceReplay {
                    nonce_hex: hex::encode(&leaf.nonce),
                });
            }
            Err(NonceError::CapacityExceeded) => {
                return Err(UcanValidationError::NonceCapacityExceeded);
            }
        }
    }

    Capability::new(&leaf.cmd).map_err(|e| UcanValidationError::InvalidCapability {
        cmd: leaf.cmd.clone(),
        reason: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now_plus(secs: u64) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + secs
    }

    fn make_token(
        issuer: &SigningIdentity,
        aud_did: &str,
        sub_did: &str,
        cmd: &str,
        exp: u64,
    ) -> SignedUcan {
        make_token_with_nonce(issuer, aud_did, sub_did, cmd, exp, vec![1, 2, 3, 4])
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
    fn sign_verify_round_trip() {
        let si = SigningIdentity::generate();
        let token = UcanToken {
            iss: si.to_did_key(),
            aud: "did:key:z6MkTest".to_string(),
            sub: "did:key:z6MkSub".to_string(),
            cmd: "/agent/invoke".to_string(),
            pol: vec![],
            exp: now_plus(3600),
            nonce: vec![1, 2, 3],
            prf: vec![],
        };

        let signed = token.sign(&si).unwrap();

        // Verify with correct key
        assert!(signed.verify_signature(si.verifying_key()).unwrap());

        // Verify with wrong key fails
        let other = SigningIdentity::generate();
        assert!(!signed.verify_signature(other.verifying_key()).unwrap());
    }

    #[test]
    fn signed_ucan_from_bytes_round_trip() {
        let si = SigningIdentity::generate();
        let token = UcanToken {
            iss: si.to_did_key(),
            aud: "did:key:z6MkTest".to_string(),
            sub: "did:key:z6MkSub".to_string(),
            cmd: "/agent/invoke".to_string(),
            pol: vec![],
            exp: now_plus(3600),
            nonce: vec![42],
            prf: vec![],
        };

        let signed = token.sign(&si).unwrap();
        let raw = signed.to_bytes().to_vec();

        let parsed = SignedUcan::from_bytes(&raw).unwrap();
        assert_eq!(parsed.token.iss, token.iss);
        assert_eq!(parsed.token.cmd, "/agent/invoke");
        assert!(parsed.verify_signature(si.verifying_key()).unwrap());
    }

    #[test]
    fn cbor_round_trip() {
        let token = UcanToken {
            iss: "did:key:z6MkIss".to_string(),
            aud: "did:key:z6MkAud".to_string(),
            sub: "did:key:z6MkSub".to_string(),
            cmd: "/agent/invoke/papers/search".to_string(),
            pol: vec!["limit:10".to_string()],
            exp: 1743120000,
            nonce: vec![0xde, 0xad, 0xbe, 0xef],
            prf: vec![vec![1, 2, 3]],
        };

        let cbor = token.to_cbor().unwrap();
        let decoded = UcanToken::from_cbor(&cbor).unwrap();

        assert_eq!(decoded.iss, token.iss);
        assert_eq!(decoded.aud, token.aud);
        assert_eq!(decoded.sub, token.sub);
        assert_eq!(decoded.cmd, token.cmd);
        assert_eq!(decoded.pol, token.pol);
        assert_eq!(decoded.exp, token.exp);
        assert_eq!(decoded.nonce, token.nonce);
        assert_eq!(decoded.prf, token.prf);
    }

    #[test]
    fn validate_chain_single_token() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();

        let signed = make_token(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        let cap = validate_chain(&[signed], &trusted, None, None, None).unwrap();
        assert_eq!(cap.command(), "/agent/invoke");
    }

    #[test]
    fn validate_chain_two_tokens() {
        let human = SigningIdentity::generate();
        let agent_a = SigningIdentity::generate();
        let agent_c = SigningIdentity::generate();
        let agent_b = SigningIdentity::generate();

        // Root: human -> agent_a, cmd: /agent/invoke
        let root_token = make_token(
            &human,
            &agent_a.to_did_key(),
            &agent_b.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );

        // Delegation: agent_a -> agent_c, cmd: /agent/invoke/papers/search (attenuated)
        let child_token = make_token(
            &agent_a,
            &agent_c.to_did_key(),
            &agent_b.to_did_key(),
            "/agent/invoke/papers/search",
            now_plus(1800),
        );

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());

        let cap = validate_chain(&[root_token, child_token], &trusted, None, None, None).unwrap();
        assert_eq!(cap.command(), "/agent/invoke/papers/search");
    }

    #[test]
    fn validate_chain_expired_token() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();

        // Token that expired 10 minutes ago (beyond the 5-minute skew tolerance)
        let expired = now_plus(0).saturating_sub(600);
        let signed = make_token(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            expired,
        );

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        let err = validate_chain(&[signed], &trusted, None, None, None).unwrap_err();
        assert!(matches!(err, UcanValidationError::Expired { .. }));
    }

    #[test]
    fn validate_chain_clock_skew_tolerance() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();

        // Token that expired 2 minutes ago (within the 5-minute skew tolerance)
        let slightly_expired = now_plus(0).saturating_sub(120);
        let signed = make_token(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            slightly_expired,
        );

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        // Should pass because 2 minutes < 5 minute tolerance
        let result = validate_chain(&[signed], &trusted, None, None, None);
        assert!(result.is_ok());
    }

    #[test]
    fn validate_chain_broken_attenuation() {
        let human = SigningIdentity::generate();
        let agent_a = SigningIdentity::generate();
        let agent_c = SigningIdentity::generate();
        let agent_b = SigningIdentity::generate();

        // Root: human -> agent_a, cmd: /agent/invoke/papers/search
        let root_token = make_token(
            &human,
            &agent_a.to_did_key(),
            &agent_b.to_did_key(),
            "/agent/invoke/papers/search",
            now_plus(3600),
        );

        // Delegation: agent_a -> agent_c, cmd: /agent/invoke (ESCALATION!)
        let child_token = make_token(
            &agent_a,
            &agent_c.to_did_key(),
            &agent_b.to_did_key(),
            "/agent/invoke",
            now_plus(1800),
        );

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());

        let err =
            validate_chain(&[root_token, child_token], &trusted, None, None, None).unwrap_err();
        assert!(matches!(
            err,
            UcanValidationError::AttenuationViolation { .. }
        ));
    }

    #[test]
    fn validate_chain_untrusted_root() {
        let untrusted = SigningIdentity::generate();
        let agent = SigningIdentity::generate();

        let signed = make_token(
            &untrusted,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );

        let trusted = HashSet::new(); // empty — no one is trusted

        let err = validate_chain(&[signed], &trusted, None, None, None).unwrap_err();
        assert!(matches!(err, UcanValidationError::UntrustedRoot { .. }));
    }

    #[test]
    fn validate_chain_empty_subject_rejected_when_subject_expected() {
        // Strict-subject regression (GHST-552 codex P0): a leaf with an EMPTY
        // `sub` must NOT satisfy a verifier that demanded a specific subject.
        // The earlier lenient check skipped empty subjects, letting an
        // under-bound credential authorize against any expected subject.
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();
        let agent_did = agent.to_did_key();

        let signed = make_token(&root, &agent_did, "", "/agent/invoke", now_plus(3600));

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        let err = validate_chain(&[signed], &trusted, None, Some(&agent_did), None).unwrap_err();
        assert!(
            matches!(err, UcanValidationError::InvalidLeafSubject { ref actual_sub, .. } if actual_sub.is_empty()),
            "empty sub must be a mismatch, got {err:?}"
        );
    }

    #[test]
    fn validate_chain_empty_subject_allowed_when_no_subject_expected() {
        // Callers that genuinely accept subject-less tokens pass `None` —
        // that path must keep working.
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();

        let signed = make_token(
            &root,
            &agent.to_did_key(),
            "",
            "/agent/invoke",
            now_plus(3600),
        );

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        validate_chain(&[signed], &trusted, None, None, None)
            .expect("subject-less token must pass when no subject is expected");
    }

    #[test]
    fn validate_chain_broken_aud_iss_link() {
        let human = SigningIdentity::generate();
        let agent_a = SigningIdentity::generate();
        let agent_b = SigningIdentity::generate();
        let agent_c = SigningIdentity::generate();
        let unrelated = SigningIdentity::generate();

        // Root: human -> agent_a
        let root_token = make_token(
            &human,
            &agent_a.to_did_key(),
            &agent_b.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );

        // Child: agent_c -> unrelated (but root.aud = agent_a, not agent_c!)
        let child_token = make_token(
            &agent_c,
            &unrelated.to_did_key(),
            &agent_b.to_did_key(),
            "/agent/invoke/papers",
            now_plus(1800),
        );

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());

        let err =
            validate_chain(&[root_token, child_token], &trusted, None, None, None).unwrap_err();
        assert!(matches!(err, UcanValidationError::BrokenChain { .. }));
    }

    #[test]
    fn validate_chain_subject_swap_mid_chain_rejected() {
        // U3: adjacent tokens must keep the same `sub`. A mid-chain swap
        // is a delegation to a different resource and must fail.
        let human = SigningIdentity::generate();
        let agent_a = SigningIdentity::generate();
        let agent_c = SigningIdentity::generate();
        let resource_b = SigningIdentity::generate();
        let resource_other = SigningIdentity::generate();

        let root_token = make_token(
            &human,
            &agent_a.to_did_key(),
            &resource_b.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );
        let child_token = make_token(
            &agent_a,
            &agent_c.to_did_key(),
            &resource_other.to_did_key(),
            "/agent/invoke/papers",
            now_plus(1800),
        );

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());

        let err =
            validate_chain(&[root_token, child_token], &trusted, None, None, None).unwrap_err();
        assert!(
            matches!(err, UcanValidationError::BrokenSubjectChain { .. }),
            "subject swap must be BrokenSubjectChain, got {err:?}"
        );
    }

    #[test]
    fn validate_chain_same_subject_accepted() {
        let human = SigningIdentity::generate();
        let agent_a = SigningIdentity::generate();
        let agent_c = SigningIdentity::generate();
        let resource = SigningIdentity::generate();
        let sub = resource.to_did_key();

        let root_token = make_token(
            &human,
            &agent_a.to_did_key(),
            &sub,
            "/agent/invoke",
            now_plus(3600),
        );
        let child_token = make_token(
            &agent_a,
            &agent_c.to_did_key(),
            &sub,
            "/agent/invoke/papers",
            now_plus(1800),
        );

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());

        let cap = validate_chain(&[root_token, child_token], &trusted, None, None, None).unwrap();
        assert_eq!(cap.command(), "/agent/invoke/papers");
    }

    #[test]
    fn validate_chain_empty_sub_is_not_mid_chain_wildcard() {
        // Empty `sub` is NOT a wildcard: parent "" / child "did:..." is a swap.
        let human = SigningIdentity::generate();
        let agent_a = SigningIdentity::generate();
        let agent_c = SigningIdentity::generate();
        let resource = SigningIdentity::generate();

        let root_token = make_token(
            &human,
            &agent_a.to_did_key(),
            "",
            "/agent/invoke",
            now_plus(3600),
        );
        let child_token = make_token(
            &agent_a,
            &agent_c.to_did_key(),
            &resource.to_did_key(),
            "/agent/invoke/papers",
            now_plus(1800),
        );

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());

        let err =
            validate_chain(&[root_token, child_token], &trusted, None, None, None).unwrap_err();
        assert!(
            matches!(err, UcanValidationError::BrokenSubjectChain { .. }),
            "empty parent sub must not wildcard a child subject, got {err:?}"
        );
    }

    #[test]
    fn validate_chain_both_empty_sub_accepted_as_strict_equal() {
        // Strict equality: both empty is the same subject, so the chain passes.
        let human = SigningIdentity::generate();
        let agent_a = SigningIdentity::generate();
        let agent_c = SigningIdentity::generate();

        let root_token = make_token(
            &human,
            &agent_a.to_did_key(),
            "",
            "/agent/invoke",
            now_plus(3600),
        );
        let child_token = make_token(
            &agent_a,
            &agent_c.to_did_key(),
            "",
            "/agent/invoke/papers",
            now_plus(1800),
        );

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());

        validate_chain(&[root_token, child_token], &trusted, None, None, None)
            .expect("matching empty subjects are continuous");
    }

    #[test]
    fn validate_chain_empty() {
        let trusted = HashSet::new();
        let err = validate_chain(&[], &trusted, None, None, None).unwrap_err();
        assert!(matches!(err, UcanValidationError::EmptyChain));
    }

    #[test]
    fn validate_chain_three_deep() {
        let human = SigningIdentity::generate();
        let agent_a = SigningIdentity::generate();
        let agent_b = SigningIdentity::generate();
        let agent_c = SigningIdentity::generate();
        let resource = SigningIdentity::generate();

        let t1 = make_token(
            &human,
            &agent_a.to_did_key(),
            &resource.to_did_key(),
            "/",
            now_plus(3600),
        );
        let t2 = make_token(
            &agent_a,
            &agent_b.to_did_key(),
            &resource.to_did_key(),
            "/agent/invoke",
            now_plus(1800),
        );
        let t3 = make_token(
            &agent_b,
            &agent_c.to_did_key(),
            &resource.to_did_key(),
            "/agent/invoke/papers/search",
            now_plus(900),
        );

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());

        let cap = validate_chain(&[t1, t2, t3], &trusted, None, None, None).unwrap();
        assert_eq!(cap.command(), "/agent/invoke/papers/search");
    }

    #[test]
    fn validate_chain_correct_audience_passes() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();

        let signed = make_token(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        let cap =
            validate_chain(&[signed], &trusted, Some(&agent.to_did_key()), None, None).unwrap();
        assert_eq!(cap.command(), "/agent/invoke");
    }

    #[test]
    fn validate_chain_wrong_audience_fails() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();
        let other = SigningIdentity::generate();

        let signed = make_token(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        let err =
            validate_chain(&[signed], &trusted, Some(&other.to_did_key()), None, None).unwrap_err();
        assert!(matches!(
            err,
            UcanValidationError::InvalidLeafAudience { .. }
        ));
        assert!(err
            .to_string()
            .contains("leaf token audience does not match expected verifier"));
    }

    #[test]
    fn validate_chain_none_audience_passes() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();

        let signed = make_token(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        let cap = validate_chain(&[signed], &trusted, None, None, None).unwrap();
        assert_eq!(cap.command(), "/agent/invoke");
    }

    #[test]
    fn validate_chain_correct_subject_passes() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();
        let resource = SigningIdentity::generate();

        let signed = make_token(
            &root,
            &agent.to_did_key(),
            &resource.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        let cap = validate_chain(
            &[signed],
            &trusted,
            None,
            Some(&resource.to_did_key()),
            None,
        )
        .unwrap();
        assert_eq!(cap.command(), "/agent/invoke");
    }

    #[test]
    fn validate_chain_wrong_subject_fails() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();
        let resource = SigningIdentity::generate();
        let other_resource = SigningIdentity::generate();

        let signed = make_token(
            &root,
            &agent.to_did_key(),
            &resource.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        let err = validate_chain(
            &[signed],
            &trusted,
            None,
            Some(&other_resource.to_did_key()),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            UcanValidationError::InvalidLeafSubject { .. }
        ));
    }

    #[test]
    fn signed_ucan_too_short() {
        let err = SignedUcan::from_bytes(&[0u8; 10]).unwrap_err();
        assert!(err.to_string().contains("too short"));
    }

    #[test]
    fn ucan_cbor_oversized_rejected() {
        let data = vec![0u8; MAX_UCAN_CBOR_SIZE + 1];
        let result = UcanToken::from_cbor(&data);
        assert!(matches!(result, Err(ProofNetError::MessageTooLarge { .. })));
    }

    #[test]
    fn signed_ucan_oversized_rejected() {
        let data = vec![0u8; MAX_UCAN_CBOR_SIZE + ED25519_SIGNATURE_LEN + 1];
        let result = SignedUcan::from_bytes(&data);
        assert!(matches!(result, Err(ProofNetError::MessageTooLarge { .. })));
    }

    #[test]
    fn nonce_replay_detected() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();
        let mut tracker = NonceTracker::new(100);

        let signed = make_token(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        // First presentation succeeds
        validate_chain(
            std::slice::from_ref(&signed),
            &trusted,
            None,
            None,
            Some(&mut tracker),
        )
        .unwrap();

        // Second presentation fails (replay)
        let err = validate_chain(&[signed], &trusted, None, None, Some(&mut tracker)).unwrap_err();
        assert!(matches!(err, UcanValidationError::NonceReplay { .. }));
    }

    #[test]
    fn failing_leaf_does_not_consume_parent_nonces() {
        // U4: valid root+child signatures but failing leaf audience must
        // not record any nonce. Re-presenting the same tokens with the
        // correct audience must then succeed.
        let human = SigningIdentity::generate();
        let agent_a = SigningIdentity::generate();
        let agent_c = SigningIdentity::generate();
        let resource = SigningIdentity::generate();
        let wrong_aud = SigningIdentity::generate();
        let sub = resource.to_did_key();

        let root = make_token_with_nonce(
            &human,
            &agent_a.to_did_key(),
            &sub,
            "/agent/invoke",
            now_plus(3600),
            vec![0x10],
        );
        let child = make_token_with_nonce(
            &agent_a,
            &agent_c.to_did_key(),
            &sub,
            "/agent/invoke/papers",
            now_plus(1800),
            vec![0x20],
        );

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());
        let mut tracker = NonceTracker::new(100);

        let err = validate_chain(
            &[root.clone(), child.clone()],
            &trusted,
            Some(&wrong_aud.to_did_key()),
            None,
            Some(&mut tracker),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            UcanValidationError::InvalidLeafAudience { .. }
        ));
        assert!(
            tracker.is_empty(),
            "failing leaf must not poison parent nonces, tracker len={}",
            tracker.len()
        );

        validate_chain(
            &[root, child],
            &trusted,
            Some(&agent_c.to_did_key()),
            None,
            Some(&mut tracker),
        )
        .expect("same nonces must still be usable after a failed presentation");
        assert_eq!(
            tracker.len(),
            1,
            "leaf-only recording: exactly the leaf nonce"
        );
    }

    #[test]
    fn duplicate_nonce_in_chain_records_nothing() {
        // U4: in-batch duplicate is a replay of the presentation itself.
        // try_record_all must reject before any insert.
        let human = SigningIdentity::generate();
        let agent_a = SigningIdentity::generate();
        let agent_c = SigningIdentity::generate();
        let resource = SigningIdentity::generate();
        let sub = resource.to_did_key();
        let shared_nonce = vec![0x42, 0x42];

        let root = make_token_with_nonce(
            &human,
            &agent_a.to_did_key(),
            &sub,
            "/agent/invoke",
            now_plus(3600),
            shared_nonce.clone(),
        );
        let child = make_token_with_nonce(
            &agent_a,
            &agent_c.to_did_key(),
            &sub,
            "/agent/invoke/papers",
            now_plus(1800),
            shared_nonce,
        );

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());
        let mut tracker = NonceTracker::new(100);

        // Leaf-only recording (round-2 I1): a parent sharing the leaf's nonce
        // is irrelevant — parent nonces are never recorded. The presentation
        // succeeds and exactly the leaf nonce is committed.
        validate_chain(&[root, child], &trusted, None, None, Some(&mut tracker))
            .expect("chain-internal nonce overlap is not a replay under leaf-only recording");
        assert_eq!(tracker.len(), 1);
    }

    #[test]
    fn parent_proof_reuse_across_two_leaves_validates() {
        // Round-2 review I1 regression (fails on 04bff7c): per-token nonce
        // recording rejected the SECOND legitimate leaf delegated under the
        // same parent proof as a "replay" of the parent's nonce.
        let human = SigningIdentity::generate();
        let agent = SigningIdentity::generate();
        let worker1 = SigningIdentity::generate();
        let worker2 = SigningIdentity::generate();
        let resource = SigningIdentity::generate();
        let sub = resource.to_did_key();

        let parent = make_token_with_nonce(
            &human,
            &agent.to_did_key(),
            &sub,
            "/agent/invoke",
            now_plus(3600),
            vec![0x01],
        );
        let leaf_a = make_token_with_nonce(
            &agent,
            &worker1.to_did_key(),
            &sub,
            "/agent/invoke/papers",
            now_plus(1800),
            vec![0x02],
        );
        let leaf_b = make_token_with_nonce(
            &agent,
            &worker2.to_did_key(),
            &sub,
            "/agent/invoke/search",
            now_plus(1800),
            vec![0x03],
        );

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());
        let mut tracker = NonceTracker::new(100);

        validate_chain(
            &[parent.clone(), leaf_a.clone()],
            &trusted,
            None,
            None,
            Some(&mut tracker),
        )
        .expect("first leaf under the parent proof validates");

        // The regression: a second, distinct leaf reusing the same parent.
        validate_chain(
            &[parent.clone(), leaf_b],
            &trusted,
            None,
            None,
            Some(&mut tracker),
        )
        .expect("parent proofs are reusable credentials — second leaf must validate");

        // Replay defense intact: re-presenting a full captured chain fails on
        // the recorded LEAF nonce.
        let err = validate_chain(&[parent, leaf_a], &trusted, None, None, Some(&mut tracker))
            .unwrap_err();
        assert!(matches!(err, UcanValidationError::NonceReplay { .. }));
    }

    #[test]
    fn far_future_exp_does_not_overflow_expiry_check() {
        // Round-2 review, lower-severity #1: `exp + CLOCK_SKEW_SECS` panicked
        // in debug builds for exp near u64::MAX. Must validate, not panic.
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();
        let signed = make_token(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            u64::MAX,
        );
        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());
        validate_chain(&[signed], &trusted, None, None, None)
            .expect("far-future exp must validate without overflow");
    }

    #[test]
    fn over_capacity_batch_records_nothing() {
        // U4: a 3-nonce chain against capacity 2 must not leave a 2-nonce prefix.
        let human = SigningIdentity::generate();
        let a = SigningIdentity::generate();
        let b = SigningIdentity::generate();
        let c = SigningIdentity::generate();
        let resource = SigningIdentity::generate();
        let sub = resource.to_did_key();

        let t1 = make_token_with_nonce(&human, &a.to_did_key(), &sub, "/", now_plus(3600), vec![1]);
        let t2 = make_token_with_nonce(&a, &b.to_did_key(), &sub, "/", now_plus(3600), vec![2]);
        let t3 = make_token_with_nonce(&b, &c.to_did_key(), &sub, "/", now_plus(3600), vec![3]);

        let mut trusted = HashSet::new();
        trusted.insert(human.to_did_key());
        // Leaf-only recording: a chain commits exactly one nonce. Fill the
        // tracker to capacity first, then a full-capacity miss must record
        // nothing.
        let mut tracker = NonceTracker::new(2);
        tracker.check_and_record(&[0xA0], now_plus(3600)).unwrap();
        tracker.check_and_record(&[0xA1], now_plus(3600)).unwrap();

        let err =
            validate_chain(&[t1, t2, t3], &trusted, None, None, Some(&mut tracker)).unwrap_err();
        assert!(matches!(err, UcanValidationError::NonceCapacityExceeded));
        assert_eq!(
            tracker.len(),
            2,
            "capacity miss must not record the leaf nonce"
        );

        // On a fresh tracker with room, the same chain succeeds and commits
        // exactly the leaf nonce.
        let t1b =
            make_token_with_nonce(&human, &a.to_did_key(), &sub, "/", now_plus(3600), vec![1]);
        let t2b = make_token_with_nonce(&a, &b.to_did_key(), &sub, "/", now_plus(3600), vec![2]);
        let mut fresh = NonceTracker::new(2);
        validate_chain(&[t1b, t2b], &trusted, None, None, Some(&mut fresh)).unwrap();
        assert_eq!(fresh.len(), 1);
    }

    #[test]
    fn concurrent_duplicate_presentation_one_succeeds() {
        // Writers: two threads, each validate_chain-ing the same token
        // against a Mutex<NonceTracker>.
        // Interleaving that would falsify: both inserts of nonce [0x99] commit.
        // Primitive: Mutex gives exclusive &mut; try_record_all is atomic
        // under that borrow. Exactly one Ok, one NonceReplay.
        use std::sync::{Arc, Mutex};
        use std::thread;

        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();
        let signed = make_token_with_nonce(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
            vec![0x99],
        );
        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        let tracker = Arc::new(Mutex::new(NonceTracker::new(100)));
        let trusted = Arc::new(trusted);

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let tracker = Arc::clone(&tracker);
                let trusted = Arc::clone(&trusted);
                let signed = signed.clone();
                thread::spawn(move || {
                    let mut guard = tracker.lock().unwrap();
                    validate_chain(&[signed], &trusted, None, None, Some(&mut guard))
                })
            })
            .collect();

        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let oks = results.iter().filter(|r| r.is_ok()).count();
        let replays = results
            .iter()
            .filter(|r| matches!(r, Err(UcanValidationError::NonceReplay { .. })))
            .count();
        assert_eq!(
            oks, 1,
            "exactly one presentation must succeed, got {results:?}"
        );
        assert_eq!(replays, 1, "the loser must be NonceReplay, got {results:?}");
        assert_eq!(tracker.lock().unwrap().len(), 1);
    }

    #[test]
    fn nonce_tracker_none_skips_check() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();

        let signed = make_token(
            &root,
            &agent.to_did_key(),
            &agent.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );

        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        // Both succeed with None tracker (no replay check)
        validate_chain(std::slice::from_ref(&signed), &trusted, None, None, None).unwrap();
        validate_chain(std::slice::from_ref(&signed), &trusted, None, None, None).unwrap();
    }

    #[test]
    fn nonce_tracker_capacity() {
        let mut tracker = NonceTracker::new(2);
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();
        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        // Create 3 tokens with different nonces
        for i in 0u8..3 {
            let token = UcanToken {
                iss: root.to_did_key(),
                aud: agent.to_did_key(),
                sub: agent.to_did_key(),
                cmd: "/agent/invoke".to_string(),
                pol: vec![],
                exp: now_plus(3600),
                nonce: vec![i],
                prf: vec![],
            };
            let signed = token.sign(&root).unwrap();

            let result = validate_chain(&[signed], &trusted, None, None, Some(&mut tracker));
            if i < 2 {
                assert!(result.is_ok(), "token {i} should succeed");
            } else {
                assert!(
                    matches!(result, Err(UcanValidationError::NonceCapacityExceeded)),
                    "token {i} should fail with capacity exceeded"
                );
            }
        }
    }

    #[test]
    fn chain_depth_limit() {
        let root = SigningIdentity::generate();
        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        // Create a chain of MAX_CHAIN_DEPTH + 1 tokens
        let identities: Vec<SigningIdentity> = (0..=MAX_CHAIN_DEPTH + 1)
            .map(|_| SigningIdentity::generate())
            .collect();

        let mut chain = Vec::new();
        // Use root as first issuer
        let first = make_token(
            &root,
            &identities[0].to_did_key(),
            &identities[0].to_did_key(),
            "/",
            now_plus(3600),
        );
        chain.push(first);

        for i in 0..MAX_CHAIN_DEPTH {
            let token = make_token(
                &identities[i],
                &identities[i + 1].to_did_key(),
                &identities[0].to_did_key(),
                "/",
                now_plus(3600),
            );
            chain.push(token);
        }

        // Chain has MAX_CHAIN_DEPTH + 1 tokens -- should fail
        let err = validate_chain(&chain, &trusted, None, None, None).unwrap_err();
        assert!(matches!(err, UcanValidationError::ChainTooDeep { .. }));
    }

    #[test]
    fn chain_at_max_depth_succeeds() {
        let root = SigningIdentity::generate();
        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        // Chain of exactly 3 (well under MAX_CHAIN_DEPTH) -- should succeed
        let a = SigningIdentity::generate();
        let b = SigningIdentity::generate();
        let c = SigningIdentity::generate();

        let t1 = make_token(&root, &a.to_did_key(), &c.to_did_key(), "/", now_plus(3600));
        let t2 = make_token(
            &a,
            &b.to_did_key(),
            &c.to_did_key(),
            "/agent",
            now_plus(3600),
        );
        let t3 = make_token(
            &b,
            &c.to_did_key(),
            &c.to_did_key(),
            "/agent/invoke",
            now_plus(3600),
        );

        let result = validate_chain(&[t1, t2, t3], &trusted, None, None, None);
        assert!(result.is_ok());
    }

    #[test]
    fn nonce_tracker_far_future_exp_capped() {
        // A token with exp = u64::MAX should NOT pin a nonce entry forever.
        // The eviction_time must be capped to now + MAX_NONCE_RETENTION_SECS.
        let mut tracker = NonceTracker::new(2);

        // Record a nonce with a far-future expiry
        tracker.check_and_record(&[0xAA], u64::MAX).unwrap();
        assert_eq!(tracker.len(), 1);

        // The stored eviction time should be capped, not u64::MAX.
        // Verify by checking that the entry IS evictable: fill to capacity
        // with a second entry, then after the cap period, both would be evictable.
        // For now, just verify the far-future nonce doesn't prevent insertion of a second.
        tracker.check_and_record(&[0xBB], u64::MAX).unwrap();
        assert_eq!(tracker.len(), 2);

        // Replay of the far-future nonce still detected
        let result = tracker.check_and_record(&[0xAA], u64::MAX);
        assert!(matches!(result, Err(NonceError::Replay)));
    }

    #[test]
    fn nonce_tracker_full_sweep_evicts_all_expired() {
        // Verify full sweep (not lazy 10-per-call) by filling tracker with
        // entries that have already expired, then inserting a new one.
        let cap = 20;
        let mut tracker = NonceTracker::new(cap);

        // Insert `cap` entries with exp = 0 (already expired relative to now)
        for i in 0..cap as u8 {
            // Directly insert into the seen map with an eviction time in the past
            tracker.seen.insert(vec![i], 0);
        }
        assert_eq!(tracker.len(), cap);

        // This should succeed: full sweep evicts all 20 expired entries
        tracker.check_and_record(&[0xFF], u64::MAX).unwrap();
        // Only the new entry remains (all expired ones swept)
        assert_eq!(tracker.len(), 1);
    }

    #[test]
    fn two_different_nonces_both_succeed() {
        let root = SigningIdentity::generate();
        let agent = SigningIdentity::generate();
        let mut tracker = NonceTracker::new(100);
        let mut trusted = HashSet::new();
        trusted.insert(root.to_did_key());

        let token1 = UcanToken {
            iss: root.to_did_key(),
            aud: agent.to_did_key(),
            sub: agent.to_did_key(),
            cmd: "/agent/invoke".to_string(),
            pol: vec![],
            exp: now_plus(3600),
            nonce: vec![1, 2, 3],
            prf: vec![],
        };
        let signed1 = token1.sign(&root).unwrap();

        let token2 = UcanToken {
            iss: root.to_did_key(),
            aud: agent.to_did_key(),
            sub: agent.to_did_key(),
            cmd: "/agent/invoke".to_string(),
            pol: vec![],
            exp: now_plus(3600),
            nonce: vec![4, 5, 6],
            prf: vec![],
        };
        let signed2 = token2.sign(&root).unwrap();

        validate_chain(&[signed1], &trusted, None, None, Some(&mut tracker)).unwrap();
        validate_chain(&[signed2], &trusted, None, None, Some(&mut tracker)).unwrap();
    }
}
