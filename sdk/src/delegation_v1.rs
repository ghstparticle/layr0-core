//! Unified, transport-agnostic, 100% post-quantum (ML-DSA-65 / FIPS 204)
//! owner-to-agent delegation (`layr0-delegation-v1`) and human-owner action
//! approval (`layr0-approval-v1`) records.
//!
//! This is the byte-for-byte Rust port of `multimail-v2@b60028b0`
//! `src/proof/delegation-v1.ts`, specified in
//! `docs/specs/layr0-delegation-approval-v1.md` and pinned by the shared golden
//! vectors in `sdk/tests/vectors/delegation_approval_v1/`.
//!
//! # Security invariants
//! - **ML-DSA-65 only.** Pure FIPS 204 ML-DSA-65 with the empty context string
//!   (routed through [`layr0_core::identity::mldsa`]); `sig.alg` other than
//!   `"ML-DSA-65"` (Ed25519, ECDSA, RSA, ML-DSA-44/87, ...) is rejected with
//!   `UNSUPPORTED_ALG`. There is no classical fallback.
//! - **Domain-separated JCS preimages.**
//!   `UTF8("layr0-delegation-v1") || 0x00 || UTF8(JCS(unsigned))` and
//!   `UTF8("layr0-approval-v1") || 0x00 || UTF8(JCS(unsigned))` (RFC 8785).
//! - **Non-malleable `delegation_digest`.** SHA-256 over
//!   `JCS({ ...unsigned, sig: { alg, value } })`, which excludes the optional,
//!   unauthenticated `sig.kid` hint. Adding or removing `sig.kid` cannot change a
//!   `prf` link or a revocation-list digest.
//! - **Fail-closed parsing.** Raw JSON is parsed with duplicate-key rejection
//!   (any depth) and a 32 KiB cap, and every object is checked against an explicit
//!   field allowlist (the `deny_unknown_fields` contract, reported as
//!   `UNKNOWN_FIELD`). `"__proto__"` is an unknown field like any other. These
//!   record types intentionally do **not** implement `serde::Deserialize`: a
//!   derived impl driven by `serde_json::from_str` silently keeps the *last*
//!   duplicate key, which would bypass the duplicate-key guard. The only entry
//!   points are [`parse_delegation_v1_json`], [`parse_approval_v1_json`],
//!   [`validate_delegation_v1`] and [`validate_approval_v1`].
//! - **Sealed chain proof.** [`VerifiedDelegationChainV1`] has private fields and
//!   no public constructor; it can only be obtained from
//!   [`verify_delegation_chain`].
//! - **Strict monotonic attenuation** on every hop over all six scope
//!   dimensions (capability, `requires_approval`, `max_amount_minor`, `currency`,
//!   `max_per_hour`, `max_per_day`) plus the time window, with depth `<= 4`,
//!   `<= 16` parent candidates, and cycle / duplicate-`prf` detection.
//! - **Approval binding.** [`verify_owner_approval`] re-checks the cached chain's
//!   validity window at `now`, then binds the root owner, agent, leaf digest,
//!   action kind, action digest and delegated scope. It verifies the ML-DSA-65
//!   signature *before* consulting the required `used_nonces` replay set, so the
//!   nonce set cannot be probed without a valid owner signature.
//!
//! # Example
//!
//! [`VerifiedDelegationChainV1`] cannot be hand-constructed outside this module:
//!
//! ```compile_fail
//! use layr0_sdk::delegation_v1::VerifiedDelegationChainV1;
//! let forged = VerifiedDelegationChainV1 { chain: Vec::new(), digests: Vec::new() };
//! ```

use std::collections::{HashMap, HashSet};
use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use layr0_core::identity::{
    KeyIdMultihash, MlDsa65PublicKey, MlDsa65Signature, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN,
};

use crate::jcs::{canonicalize_value, parse_json_no_duplicate_keys};
use crate::signer::MlDsa65Signer;
use crate::webvh::resolve::VerifiedDidLog;
use crate::webvh::scid::{validate_sha256_multihash_b58, ParsedWebvhDid};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// `version` literal and signing domain label of delegation records.
pub const DELEGATION_V1_VERSION: &str = "layr0-delegation-v1";
/// `version` literal and signing domain label of approval records.
pub const APPROVAL_V1_VERSION: &str = "layr0-approval-v1";
/// The only accepted `sig.alg` value.
pub const MLDSA65_ALG_V1: &str = "ML-DSA-65";

/// Maximum number of records in a delegation chain (`leaf ..= root`).
pub const MAX_DELEGATION_DEPTH_V1: usize = 4;
/// Maximum number of parent candidates accepted as a list.
pub const MAX_PARENT_CANDIDATES_V1: usize = 16;
/// Maximum number of scopes on a single delegation.
pub const MAX_SCOPES_PER_DELEGATION_V1: usize = 32;
/// Maximum UTF-8 byte length of a raw record JSON document.
pub const MAX_RECORD_JSON_BYTES_V1: usize = 32_768;
/// Maximum caller-supplied clock skew tolerance in seconds.
pub const MAX_CLOCK_SKEW_SECS_V1: u64 = 300;
/// Maximum length of a capability `<resource>` component.
pub const MAX_CAPABILITY_RESOURCE_LEN_V1: usize = 512;
/// ECMAScript `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), the upper bound of every
/// timestamp, amount and rate field.
pub const MAX_SAFE_INTEGER_V1: u64 = (1 << 53) - 1;

const ALLOWED_SIG_KEYS: &[&str] = &["alg", "value", "kid"];
const ALLOWED_SCOPE_KEYS: &[&str] = &[
    "capability",
    "requires_approval",
    "max_amount_minor",
    "currency",
    "max_per_hour",
    "max_per_day",
];
const ALLOWED_DELEGATION_KEYS: &[&str] = &[
    "version",
    "id",
    "issuer",
    "subject",
    "scopes",
    "not_before",
    "expires_at",
    "prf",
    "sig",
];
const ALLOWED_APPROVAL_KEYS: &[&str] = &[
    "version",
    "id",
    "owner_did",
    "agent_did",
    "delegation_digest",
    "action_kind",
    "action_digest",
    "issued_at",
    "expires_at",
    "nonce",
    "sig",
];

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

macro_rules! error_codes {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $code:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $(
                #[doc = concat!("`", $code, "`")]
                $variant,
            )+
        }

        impl $name {
            /// Stable cross-language error code string (matches the TypeScript reference).
            pub fn as_str(&self) -> &'static str {
                match self {
                    $(Self::$variant => $code,)+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

error_codes!(
    /// Error codes returned by delegation parsing, validation, signing and chain verification.
    DelegationV1ErrorCode {
        InvalidJson => "INVALID_JSON",
        DuplicateJsonKey => "DUPLICATE_JSON_KEY",
        RecordTooLarge => "RECORD_TOO_LARGE",
        UnknownField => "UNKNOWN_FIELD",
        InvalidVersion => "INVALID_VERSION",
        InvalidId => "INVALID_ID",
        InvalidDid => "INVALID_DID",
        InvalidScope => "INVALID_SCOPE",
        DuplicateCapability => "DUPLICATE_CAPABILITY",
        InvalidTimestamp => "INVALID_TIMESTAMP",
        InvalidPrf => "INVALID_PRF",
        InvalidSignatureObject => "INVALID_SIGNATURE_OBJECT",
        UnsupportedAlg => "UNSUPPORTED_ALG",
        InvalidKid => "INVALID_KID",
        KidMismatch => "KID_MISMATCH",
        UnknownIssuer => "UNKNOWN_ISSUER",
        UntrustedRoot => "UNTRUSTED_ROOT",
        SignatureInvalid => "SIGNATURE_INVALID",
        Expired => "EXPIRED",
        NotYetValid => "NOT_YET_VALID",
        InvalidClockSkew => "INVALID_CLOCK_SKEW",
        ChainTooDeep => "CHAIN_TOO_DEEP",
        CycleDetected => "CYCLE_DETECTED",
        TooManyParentProofs => "TOO_MANY_PARENT_PROOFS",
        DuplicateParentProof => "DUPLICATE_PARENT_PROOF",
        MissingParentProof => "MISSING_PARENT_PROOF",
        ParentDigestMismatch => "PARENT_DIGEST_MISMATCH",
        BrokenChain => "BROKEN_CHAIN",
        ScopeAttenuationViolation => "SCOPE_ATTENUATION_VIOLATION",
        WindowAttenuationViolation => "WINDOW_ATTENUATION_VIOLATION",
        SubjectMismatch => "SUBJECT_MISMATCH",
        CryptoError => "CRYPTO_ERROR",
    }
);

error_codes!(
    /// Error codes returned by approval parsing, validation, signing and verification.
    ApprovalV1ErrorCode {
        InvalidJson => "INVALID_JSON",
        DuplicateJsonKey => "DUPLICATE_JSON_KEY",
        RecordTooLarge => "RECORD_TOO_LARGE",
        UnknownField => "UNKNOWN_FIELD",
        InvalidVersion => "INVALID_VERSION",
        InvalidId => "INVALID_ID",
        InvalidDid => "INVALID_DID",
        InvalidDigest => "INVALID_DIGEST",
        InvalidActionKind => "INVALID_ACTION_KIND",
        InvalidTimestamp => "INVALID_TIMESTAMP",
        InvalidNonce => "INVALID_NONCE",
        InvalidSignatureObject => "INVALID_SIGNATURE_OBJECT",
        UnsupportedAlg => "UNSUPPORTED_ALG",
        InvalidKid => "INVALID_KID",
        KidMismatch => "KID_MISMATCH",
        UnknownOwner => "UNKNOWN_OWNER",
        UnverifiedDelegation => "UNVERIFIED_DELEGATION",
        OwnerDidMismatch => "OWNER_DID_MISMATCH",
        AgentDidMismatch => "AGENT_DID_MISMATCH",
        DelegationDigestMismatch => "DELEGATION_DIGEST_MISMATCH",
        ActionKindMismatch => "ACTION_KIND_MISMATCH",
        ActionDigestMismatch => "ACTION_DIGEST_MISMATCH",
        ScopeNotAuthorized => "SCOPE_NOT_AUTHORIZED",
        Expired => "EXPIRED",
        NotYetValid => "NOT_YET_VALID",
        InvalidClockSkew => "INVALID_CLOCK_SKEW",
        ReplayedNonce => "REPLAYED_NONCE",
        SignatureInvalid => "SIGNATURE_INVALID",
        CryptoError => "CRYPTO_ERROR",
    }
);

/// A `layr0-delegation-v1` failure: stable code plus a human-readable message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationV1Error {
    /// Stable cross-language error code.
    pub code: DelegationV1ErrorCode,
    /// Diagnostic message (not part of the cross-language contract).
    pub message: String,
}

/// A `layr0-approval-v1` failure: stable code plus a human-readable message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalV1Error {
    /// Stable cross-language error code.
    pub code: ApprovalV1ErrorCode,
    /// Diagnostic message (not part of the cross-language contract).
    pub message: String,
}

impl DelegationV1Error {
    fn new(code: DelegationV1ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl ApprovalV1Error {
    fn new(code: ApprovalV1ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for DelegationV1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl fmt::Display for ApprovalV1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for DelegationV1Error {}
impl std::error::Error for ApprovalV1Error {}

type DResult<T> = std::result::Result<T, DelegationV1Error>;
type AResult<T> = std::result::Result<T, ApprovalV1Error>;

/// Failure classes shared by both record types (signature object validation and
/// multi-key verification), mapped onto each record's error code space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SharedCode {
    UnknownField,
    InvalidSignatureObject,
    UnsupportedAlg,
    InvalidKid,
    KidMismatch,
    SignatureInvalid,
}

pub(crate) struct SharedError {
    code: SharedCode,
    pub(crate) message: String,
}

impl SharedError {
    fn new(code: SharedCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<SharedError> for DelegationV1Error {
    fn from(e: SharedError) -> Self {
        let code = match e.code {
            SharedCode::UnknownField => DelegationV1ErrorCode::UnknownField,
            SharedCode::InvalidSignatureObject => DelegationV1ErrorCode::InvalidSignatureObject,
            SharedCode::UnsupportedAlg => DelegationV1ErrorCode::UnsupportedAlg,
            SharedCode::InvalidKid => DelegationV1ErrorCode::InvalidKid,
            SharedCode::KidMismatch => DelegationV1ErrorCode::KidMismatch,
            SharedCode::SignatureInvalid => DelegationV1ErrorCode::SignatureInvalid,
        };
        Self::new(code, e.message)
    }
}

impl From<SharedError> for ApprovalV1Error {
    fn from(e: SharedError) -> Self {
        let code = match e.code {
            SharedCode::UnknownField => ApprovalV1ErrorCode::UnknownField,
            SharedCode::InvalidSignatureObject => ApprovalV1ErrorCode::InvalidSignatureObject,
            SharedCode::UnsupportedAlg => ApprovalV1ErrorCode::UnsupportedAlg,
            SharedCode::InvalidKid => ApprovalV1ErrorCode::InvalidKid,
            SharedCode::KidMismatch => ApprovalV1ErrorCode::KidMismatch,
            SharedCode::SignatureInvalid => ApprovalV1ErrorCode::SignatureInvalid,
        };
        Self::new(code, e.message)
    }
}

// ---------------------------------------------------------------------------
// Record types
// ---------------------------------------------------------------------------

/// `MlDsa65SignatureV1` signature object. `alg` is always `"ML-DSA-65"`, so it
/// is not stored: non-ML-DSA-65 signatures are unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsa65SignatureV1 {
    /// Base64url (no padding) encoding of the raw 3,309-byte signature.
    pub value: String,
    /// Optional base58btc `sha2-256` multihash of the signer's raw public key.
    /// Unauthenticated lookup hint, excluded from `delegation_digest`.
    pub kid: Option<String>,
}

impl MlDsa65SignatureV1 {
    /// Always `"ML-DSA-65"`.
    pub fn alg(&self) -> &'static str {
        MLDSA65_ALG_V1
    }

    pub(crate) fn to_json(&self, include_kid: bool) -> Value {
        let mut out = Map::new();
        out.insert("alg".into(), Value::String(MLDSA65_ALG_V1.into()));
        out.insert("value".into(), Value::String(self.value.clone()));
        if include_kid {
            if let Some(kid) = &self.kid {
                out.insert("kid".into(), Value::String(kid.clone()));
            }
        }
        Value::Object(out)
    }
}

/// A single `DelegationScopeV1` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationScopeV1 {
    /// `<domain>:<action>` or `<domain>:<action>:<resource>`.
    pub capability: String,
    /// `true` requires a `layr0-approval-v1` before acting.
    pub requires_approval: bool,
    /// Optional monetary ceiling in minor units (paired with `currency`).
    pub max_amount_minor: Option<u64>,
    /// Optional ISO-4217 code (paired with `max_amount_minor`).
    pub currency: Option<String>,
    /// Optional hourly rate ceiling (`>= 1`).
    pub max_per_hour: Option<u64>,
    /// Optional daily rate ceiling (`>= 1`).
    pub max_per_day: Option<u64>,
}

impl DelegationScopeV1 {
    /// Construct an unbounded scope for `capability`.
    pub fn new(capability: impl Into<String>, requires_approval: bool) -> Self {
        Self {
            capability: capability.into(),
            requires_approval,
            max_amount_minor: None,
            currency: None,
            max_per_hour: None,
            max_per_day: None,
        }
    }

    fn to_json(&self) -> Value {
        let mut out = Map::new();
        out.insert("capability".into(), Value::String(self.capability.clone()));
        out.insert(
            "requires_approval".into(),
            Value::Bool(self.requires_approval),
        );
        if let Some(v) = self.max_amount_minor {
            out.insert("max_amount_minor".into(), Value::from(v));
        }
        if let Some(v) = &self.currency {
            out.insert("currency".into(), Value::String(v.clone()));
        }
        if let Some(v) = self.max_per_hour {
            out.insert("max_per_hour".into(), Value::from(v));
        }
        if let Some(v) = self.max_per_day {
            out.insert("max_per_day".into(), Value::from(v));
        }
        Value::Object(out)
    }
}

/// Parsed `<domain>:<action>[:<resource>]` capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCapabilityV1 {
    /// Lowercase domain (`^[a-z][a-z0-9_-]{0,63}$`).
    pub domain: String,
    /// `"*"` or lowercase action.
    pub action: String,
    /// Optional printable-ASCII resource (colons preserved).
    pub resource: Option<String>,
}

/// Unsigned `layr0-delegation-v1` payload (`version` is implicit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedDelegationV1 {
    /// ULID or canonical lowercase UUID.
    pub id: String,
    /// `did:webvh` of the root owner or parent delegate.
    pub issuer: String,
    /// `did:webvh` of the delegate or leaf agent.
    pub subject: String,
    /// `1..=32` semantically unique scopes.
    pub scopes: Vec<DelegationScopeV1>,
    /// Unix seconds.
    pub not_before: u64,
    /// Unix seconds.
    pub expires_at: u64,
    /// Lowercase hex digest of the parent delegation; `None` on root delegations.
    pub prf: Option<String>,
}

impl UnsignedDelegationV1 {
    /// Canonical JSON object (field set fixed by the spec).
    pub fn to_json_value(&self) -> Value {
        Value::Object(self.to_json_map())
    }

    fn to_json_map(&self) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert(
            "version".into(),
            Value::String(DELEGATION_V1_VERSION.into()),
        );
        out.insert("id".into(), Value::String(self.id.clone()));
        out.insert("issuer".into(), Value::String(self.issuer.clone()));
        out.insert("subject".into(), Value::String(self.subject.clone()));
        out.insert(
            "scopes".into(),
            Value::Array(self.scopes.iter().map(DelegationScopeV1::to_json).collect()),
        );
        out.insert("not_before".into(), Value::from(self.not_before));
        out.insert("expires_at".into(), Value::from(self.expires_at));
        if let Some(prf) = &self.prf {
            out.insert("prf".into(), Value::String(prf.clone()));
        }
        out
    }
}

/// Signed `layr0-delegation-v1` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationRecordV1 {
    /// Signed payload.
    pub payload: UnsignedDelegationV1,
    /// ML-DSA-65 signature by `payload.issuer`.
    pub sig: MlDsa65SignatureV1,
}

impl DelegationRecordV1 {
    /// Full wire JSON object (including `sig.kid` when present).
    pub fn to_json_value(&self) -> Value {
        self.to_json_value_inner(true)
    }

    fn to_json_value_inner(&self, include_kid: bool) -> Value {
        let mut out = self.payload.to_json_map();
        out.insert("sig".into(), self.sig.to_json(include_kid));
        Value::Object(out)
    }
}

/// Unsigned `layr0-approval-v1` payload (`version` is implicit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedApprovalV1 {
    /// ULID or canonical lowercase UUID.
    pub id: String,
    /// `did:webvh` of the human root owner.
    pub owner_did: String,
    /// `did:webvh` of the acting agent (leaf delegation subject).
    pub agent_did: String,
    /// Lowercase hex digest of the verified leaf delegation.
    pub delegation_digest: String,
    /// Concrete `<domain>:<action>`.
    pub action_kind: String,
    /// Lowercase hex SHA-256 of the canonical action payload.
    pub action_digest: String,
    /// Unix seconds.
    pub issued_at: u64,
    /// Unix seconds.
    pub expires_at: u64,
    /// Single-use anti-replay token (`^[A-Za-z0-9_-]{16,128}$`).
    pub nonce: String,
}

impl UnsignedApprovalV1 {
    /// Canonical JSON object (field set fixed by the spec).
    pub fn to_json_value(&self) -> Value {
        Value::Object(self.to_json_map())
    }

    fn to_json_map(&self) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("version".into(), Value::String(APPROVAL_V1_VERSION.into()));
        out.insert("id".into(), Value::String(self.id.clone()));
        out.insert("owner_did".into(), Value::String(self.owner_did.clone()));
        out.insert("agent_did".into(), Value::String(self.agent_did.clone()));
        out.insert(
            "delegation_digest".into(),
            Value::String(self.delegation_digest.clone()),
        );
        out.insert(
            "action_kind".into(),
            Value::String(self.action_kind.clone()),
        );
        out.insert(
            "action_digest".into(),
            Value::String(self.action_digest.clone()),
        );
        out.insert("issued_at".into(), Value::from(self.issued_at));
        out.insert("expires_at".into(), Value::from(self.expires_at));
        out.insert("nonce".into(), Value::String(self.nonce.clone()));
        out
    }
}

/// Signed `layr0-approval-v1` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRecordV1 {
    /// Signed payload.
    pub payload: UnsignedApprovalV1,
    /// ML-DSA-65 signature by `payload.owner_did`.
    pub sig: MlDsa65SignatureV1,
}

impl ApprovalRecordV1 {
    /// Full wire JSON object (including `sig.kid` when present).
    pub fn to_json_value(&self) -> Value {
        let mut out = self.payload.to_json_map();
        out.insert("sig".into(), self.sig.to_json(true));
        Value::Object(out)
    }
}

// ---------------------------------------------------------------------------
// Primitive validators
// ---------------------------------------------------------------------------

/// `Number.isSafeInteger(v) && v >= 0`. Integral JSON floats (`1.0`, `1e3`) are
/// accepted exactly as the TypeScript reference accepts them; canonical bytes
/// are always re-derived from the normalized integer.
pub(crate) fn as_non_negative_safe_int(v: &Value) -> Option<u64> {
    let Value::Number(n) = v else {
        return None;
    };
    if let Some(u) = n.as_u64() {
        return (u <= MAX_SAFE_INTEGER_V1).then_some(u);
    }
    if n.is_i64() {
        return None;
    }
    let f = n.as_f64()?;
    if f.is_finite() && f.fract() == 0.0 && f >= 0.0 && f <= MAX_SAFE_INTEGER_V1 as f64 {
        // Lossless: integral and within [0, 2^53 - 1].
        Some(f as u64)
    } else {
        None
    }
}

fn as_positive_safe_int(v: &Value) -> Option<u64> {
    as_non_negative_safe_int(v).filter(|&n| n >= 1)
}

fn is_safe(n: u64) -> bool {
    n <= MAX_SAFE_INTEGER_V1
}

fn is_ulid(s: &str) -> bool {
    s.len() == 26
        && s.bytes().all(|b| {
            b.is_ascii_digit()
                || (b.is_ascii_uppercase() && !matches!(b, b'I' | b'L' | b'O' | b'U'))
        })
}

fn is_uuid_lower(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

fn is_valid_record_id(s: &str) -> bool {
    is_ulid(s) || is_uuid_lower(s)
}

fn is_sha256_hex_lower(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// `^[a-z][a-z0-9_-]{0,63}$`
fn is_domain_or_action(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

fn is_currency(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|c| c.is_ascii_uppercase())
}

fn is_valid_nonce(s: &str) -> bool {
    (16..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

fn is_printable_ascii_resource(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_CAPABILITY_RESOURCE_LEN_V1
        && s.bytes().all(|c| (0x21..=0x7e).contains(&c))
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub(crate) fn first_unknown_key<'a>(
    obj: &'a Map<String, Value>,
    allowed: &[&str],
) -> Option<&'a str> {
    obj.keys()
        .map(String::as_str)
        .find(|k| !allowed.contains(k))
}

/// Strict, printable-ASCII `did:webvh` syntax check (`did:webvh:<scid>:<host>[:<path>...]`).
///
/// Rejects whitespace, control bytes, non-ASCII, `@` userinfo, `/`, `\`, `?`, `#`,
/// `..`, empty or dot path segments, and non-`sha2-256`-multihash SCIDs. Stricter
/// than [`ParsedWebvhDid::parse`], matching `parseWebvhDid` in the reference.
pub fn parse_webvh_did_v1(did: &str) -> Option<ParsedWebvhDid> {
    if !did.bytes().all(|c| (0x21..=0x7e).contains(&c)) {
        return None;
    }
    let rest = did.strip_prefix("did:webvh:")?;
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() < 2 {
        return None;
    }
    validate_sha256_multihash_b58(parts[0]).ok()?;
    let host = parts[1];
    if host.is_empty()
        || host.contains(['@', '/', '\\', '?', '#'])
        || host.contains("..")
        || !is_webvh_host(host)
    {
        return None;
    }
    let mut path_segments = Vec::with_capacity(parts.len() - 2);
    for seg in &parts[2..] {
        if seg.is_empty()
            || *seg == "."
            || *seg == ".."
            || seg.contains(['@', '/', '\\', '?', '#'])
            || !seg
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'%' | b'-'))
        {
            return None;
        }
        path_segments.push((*seg).to_string());
    }
    Some(ParsedWebvhDid {
        scid: parts[0].to_string(),
        host_encoded: host.to_string(),
        path_segments,
    })
}

/// `^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*(?:%3[Aa][0-9]{1,5})?$`
fn is_webvh_host(host: &str) -> bool {
    let (name, port) = match host.find('%') {
        Some(idx) => (&host[..idx], Some(&host[idx..])),
        None => (host, None),
    };
    let labels_ok = name.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    });
    let port_ok = match port {
        None => true,
        Some(p) => {
            let digits = p.strip_prefix("%3A").or_else(|| p.strip_prefix("%3a"));
            matches!(digits, Some(d) if (1..=5).contains(&d.len()) && d.bytes().all(|c| c.is_ascii_digit()))
        }
    };
    labels_ok && port_ok
}

pub(crate) fn is_valid_did(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) if parse_webvh_did_v1(s).is_some() => Some(s.clone()),
        _ => None,
    }
}

/// Strict RFC 5322 addr-spec check for an ASCII mailbox resource, ported from
/// `parseAddrSpec` (ASCII lowercasing, SP/HTAB trim). Returns the normalized form.
///
/// Callers only reach this with printable-ASCII input; any non-ASCII byte is
/// rejected outright (stricter than the SMTPUTF8-aware reference, never weaker).
fn parse_addr_spec_ascii(raw: &str) -> Option<String> {
    if raw.contains(['\r', '\n', '\0']) || !raw.is_ascii() {
        return None;
    }
    let normalized = raw.trim_matches([' ', '\t']).to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 254 {
        return None;
    }
    if normalized
        .bytes()
        .any(|c| matches!(c, b',' | b'<' | b'>') || c.is_ascii_whitespace() || c == 0x0b)
    {
        return None;
    }
    let at = normalized.find('@')?;
    if at == 0 || Some(at) != normalized.rfind('@') {
        return None;
    }
    let local = &normalized[..at];
    let domain = &normalized[at + 1..];
    if domain.len() > 253 || local.is_empty() || local.len() > 64 {
        return None;
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return None;
    }
    let local_ok = local.bytes().all(|c| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || b".!#$%&'*+/=?^_`{|}~-".contains(&c)
    });
    if !local_ok {
        return None;
    }
    // ^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$
    let labels: Vec<&str> = domain.split('.').collect();
    let domain_ok = labels.len() >= 2
        && labels.iter().all(|l| {
            let b = l.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
                && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
                && b.iter()
                    .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        });
    domain_ok.then_some(normalized)
}

// ---------------------------------------------------------------------------
// Signature object
// ---------------------------------------------------------------------------

pub(crate) struct SigMeta {
    sig: MlDsa65SignatureV1,
    pub(crate) sig_bytes: Vec<u8>,
    pub(crate) kid: Option<KeyIdMultihash>,
}

pub(crate) fn validate_signature_object(
    raw: Option<&Value>,
) -> std::result::Result<SigMeta, SharedError> {
    let Some(Value::Object(obj)) = raw else {
        return Err(SharedError::new(
            SharedCode::InvalidSignatureObject,
            "sig must be a JSON object",
        ));
    };
    if let Some(k) = first_unknown_key(obj, ALLOWED_SIG_KEYS) {
        return Err(SharedError::new(
            SharedCode::UnknownField,
            format!("unknown field '{k}' in sig (fail-closed)"),
        ));
    }
    match obj.get("alg") {
        Some(Value::String(alg)) if alg == MLDSA65_ALG_V1 => {}
        other => {
            return Err(SharedError::new(
                SharedCode::UnsupportedAlg,
                format!(
                    "unsupported signature alg '{}' (ML-DSA-65 only; zero classical fallback)",
                    other.map_or_else(|| "undefined".to_string(), value_label)
                ),
            ))
        }
    }
    let value = match obj.get("value") {
        Some(Value::String(v)) if !v.is_empty() => v.clone(),
        _ => {
            return Err(SharedError::new(
                SharedCode::InvalidSignatureObject,
                "sig.value must be a non-empty base64url-nopad string",
            ))
        }
    };
    let sig_bytes = URL_SAFE_NO_PAD.decode(value.as_bytes()).map_err(|e| {
        SharedError::new(
            SharedCode::InvalidSignatureObject,
            format!("sig.value invalid base64url: {e}"),
        )
    })?;
    if sig_bytes.len() != ML_DSA_65_SIG_LEN {
        return Err(SharedError::new(
            SharedCode::InvalidSignatureObject,
            format!(
                "sig.value must decode to {ML_DSA_65_SIG_LEN} bytes, got {}",
                sig_bytes.len()
            ),
        ));
    }
    let (kid, kid_str) = match obj.get("kid") {
        None => (None, None),
        Some(Value::String(k)) if !k.is_empty() => {
            // `from_base58` enforces `len <= 64` BEFORE the O(n^2) base58 decode
            // (a valid 34-byte sha2-256 multihash is at most 48 chars).
            let mh = KeyIdMultihash::from_base58(k).map_err(|e| {
                SharedError::new(
                    SharedCode::InvalidKid,
                    format!("sig.kid invalid base58btc sha2-256 multihash: {e}"),
                )
            })?;
            (Some(mh), Some(k.clone()))
        }
        Some(_) => {
            return Err(SharedError::new(
                SharedCode::InvalidKid,
                "sig.kid must be a non-empty base58btc string",
            ))
        }
    };
    Ok(SigMeta {
        sig: MlDsa65SignatureV1 {
            value,
            kid: kid_str,
        },
        sig_bytes,
        kid,
    })
}

fn value_label(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Capability & scope parsing + monotonic attenuation preorder
// ---------------------------------------------------------------------------

fn normalize_resource_for_domain(domain: &str, resource: Option<&str>) -> Option<String> {
    match resource {
        None | Some("*") => None,
        Some(r) if domain == "email" => Some(r.to_ascii_lowercase()),
        Some(r) => Some(r.to_string()),
    }
}

fn canonical_capability_dedup_key(p: &ParsedCapabilityV1) -> String {
    let norm = normalize_resource_for_domain(&p.domain, p.resource.as_deref());
    format!(
        "{}:{}:{}",
        p.domain,
        p.action,
        norm.as_deref().unwrap_or("*")
    )
}

/// Parse a capability `<domain>:<action>` or `<domain>:<action>:<resource>`.
///
/// Colons inside `<resource>` are preserved (`relay:message:did:webvh:...`). For
/// the `email` domain a concrete resource must be a strict RFC 5322 addr-spec.
pub fn parse_capability_v1(raw: &str) -> DResult<ParsedCapabilityV1> {
    let invalid = |msg: String| DelegationV1Error::new(DelegationV1ErrorCode::InvalidScope, msg);
    let first = match raw.find(':') {
        Some(i) if i > 0 => i,
        _ => {
            return Err(invalid(format!(
                "capability '{raw}' must have at least <domain>:<action>"
            )))
        }
    };
    let domain = &raw[..first];
    if !is_domain_or_action(domain) {
        return Err(invalid(format!("invalid capability domain '{domain}'")));
    }
    let rest = &raw[first + 1..];
    let (action, resource) = match rest.find(':') {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    if action != "*" && !is_domain_or_action(action) {
        return Err(invalid(format!("invalid capability action '{action}'")));
    }
    let Some(resource) = resource else {
        return Ok(ParsedCapabilityV1 {
            domain: domain.to_string(),
            action: action.to_string(),
            resource: None,
        });
    };
    if !is_printable_ascii_resource(resource) {
        return Err(invalid(format!("invalid capability resource in '{raw}'")));
    }
    if domain == "email" && resource != "*" && parse_addr_spec_ascii(resource).is_none() {
        return Err(invalid(format!(
            "invalid email mailbox resource '{resource}'"
        )));
    }
    Ok(ParsedCapabilityV1 {
        domain: domain.to_string(),
        action: action.to_string(),
        resource: Some(resource.to_string()),
    })
}

/// Validate a concrete approval `action_kind` (`<domain>:<action>`, no wildcard).
pub fn parse_concrete_action_kind_v1(raw: &str) -> AResult<(String, String)> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 2 {
        return Err(ApprovalV1Error::new(
            ApprovalV1ErrorCode::InvalidActionKind,
            format!("action_kind '{raw}' must have exact format <domain>:<action>"),
        ));
    }
    if !is_domain_or_action(parts[0]) || !is_domain_or_action(parts[1]) {
        return Err(ApprovalV1Error::new(
            ApprovalV1ErrorCode::InvalidActionKind,
            format!(
                "action_kind '{raw}' must use concrete lowercase domain and action (wildcards forbidden)"
            ),
        ));
    }
    Ok((parts[0].to_string(), parts[1].to_string()))
}

/// `true` iff `child` is equal to or narrower than `parent` (reflexive,
/// transitive preorder). `email` mailbox resources compare ASCII-case-insensitively.
pub fn is_capability_attenuated_v1(child: &str, parent: &str) -> bool {
    let (Ok(c), Ok(p)) = (parse_capability_v1(child), parse_capability_v1(parent)) else {
        return false;
    };
    if c.domain != p.domain {
        return false;
    }
    if p.action != "*" && c.action != p.action {
        return false;
    }
    let Some(parent_res) = normalize_resource_for_domain(&p.domain, p.resource.as_deref()) else {
        return true;
    };
    normalize_resource_for_domain(&c.domain, c.resource.as_deref()).as_deref()
        == Some(parent_res.as_str())
}

fn is_upper_bound_attenuated(child: Option<u64>, parent: Option<u64>) -> bool {
    match parent {
        None => true,
        Some(p) => matches!(child, Some(c) if c <= p),
    }
}

/// `true` iff `child` attenuates `parent` across all six scope dimensions.
pub fn is_scope_attenuated_v1(child: &DelegationScopeV1, parent: &DelegationScopeV1) -> bool {
    is_capability_attenuated_v1(&child.capability, &parent.capability)
        && (child.requires_approval || !parent.requires_approval)
        && is_upper_bound_attenuated(child.max_amount_minor, parent.max_amount_minor)
        && (parent.currency.is_none() || child.currency == parent.currency)
        && is_upper_bound_attenuated(child.max_per_hour, parent.max_per_hour)
        && is_upper_bound_attenuated(child.max_per_day, parent.max_per_day)
}

/// `true` iff every child scope attenuates at least one parent scope (both non-empty).
pub fn are_scopes_attenuated_v1(child: &[DelegationScopeV1], parent: &[DelegationScopeV1]) -> bool {
    !child.is_empty()
        && !parent.is_empty()
        && child
            .iter()
            .all(|cs| parent.iter().any(|ps| is_scope_attenuated_v1(cs, ps)))
}

/// First scope authorizing `(action_kind, resource?, amount_minor?, currency?)`.
///
/// A supplied `resource` must be concrete (`"*"` is rejected), printable ASCII,
/// and a valid mailbox for `email:*` kinds.
pub fn find_authorizing_scope_v1<'a>(
    scopes: &'a [DelegationScopeV1],
    action_kind: &str,
    resource: Option<&str>,
    amount_minor: Option<u64>,
    currency: Option<&str>,
) -> Option<&'a DelegationScopeV1> {
    let (domain, _) = parse_concrete_action_kind_v1(action_kind).ok()?;
    if let Some(r) = resource {
        if r == "*" || !is_printable_ascii_resource(r) {
            return None;
        }
        if domain == "email" && parse_addr_spec_ascii(r).is_none() {
            return None;
        }
    }
    if amount_minor.is_some_and(|a| !is_safe(a)) {
        return None;
    }
    if currency.is_some_and(|c| !is_currency(c)) {
        return None;
    }
    let requested = match resource {
        Some(r) => format!("{action_kind}:{r}"),
        None => action_kind.to_string(),
    };
    scopes.iter().find(|scope| {
        if !is_capability_attenuated_v1(&requested, &scope.capability) {
            return false;
        }
        if let Some(max) = scope.max_amount_minor {
            match amount_minor {
                Some(a) if a <= max => {}
                _ => return false,
            }
            if scope.currency.is_some() && currency != scope.currency.as_deref() {
                return false;
            }
        }
        true
    })
}

// ---------------------------------------------------------------------------
// Schema validation
// ---------------------------------------------------------------------------

fn validate_scope_object(raw: &Value) -> DResult<(DelegationScopeV1, ParsedCapabilityV1)> {
    let scope_err = |msg: &str| DelegationV1Error::new(DelegationV1ErrorCode::InvalidScope, msg);
    let Value::Object(obj) = raw else {
        return Err(scope_err("scope entry must be a JSON object"));
    };
    if let Some(k) = first_unknown_key(obj, ALLOWED_SCOPE_KEYS) {
        return Err(DelegationV1Error::new(
            DelegationV1ErrorCode::UnknownField,
            format!("unknown field '{k}' in scope (fail-closed)"),
        ));
    }
    let Some(Value::String(capability)) = obj.get("capability") else {
        return Err(scope_err("scope.capability must be a string"));
    };
    let parsed_cap = parse_capability_v1(capability)?;
    let Some(Value::Bool(requires_approval)) = obj.get("requires_approval") else {
        return Err(scope_err(
            "scope.requires_approval must be an explicit boolean",
        ));
    };

    let max_amount_minor = match obj.get("max_amount_minor") {
        None => None,
        Some(v) => Some(as_non_negative_safe_int(v).ok_or_else(|| {
            scope_err("scope.max_amount_minor must be a non-negative safe integer")
        })?),
    };
    let currency = match obj.get("currency") {
        None => None,
        Some(Value::String(c)) if is_currency(c) => Some(c.clone()),
        Some(_) => {
            return Err(scope_err(
                "scope.currency must be an uppercase 3-letter ISO-4217 code",
            ))
        }
    };
    if max_amount_minor.is_some() != currency.is_some() {
        return Err(scope_err(
            "scope.max_amount_minor and scope.currency must either both be present or both be omitted",
        ));
    }
    let max_per_hour = match obj.get("max_per_hour") {
        None => None,
        Some(v) => Some(
            as_positive_safe_int(v)
                .ok_or_else(|| scope_err("scope.max_per_hour must be a positive safe integer"))?,
        ),
    };
    let max_per_day = match obj.get("max_per_day") {
        None => None,
        Some(v) => Some(
            as_positive_safe_int(v)
                .ok_or_else(|| scope_err("scope.max_per_day must be a positive safe integer"))?,
        ),
    };
    if let (Some(h), Some(d)) = (max_per_hour, max_per_day) {
        if h > d {
            return Err(DelegationV1Error::new(
                DelegationV1ErrorCode::InvalidScope,
                format!("scope.max_per_hour ({h}) exceeds scope.max_per_day ({d})"),
            ));
        }
    }
    Ok((
        DelegationScopeV1 {
            capability: capability.clone(),
            requires_approval: *requires_approval,
            max_amount_minor,
            currency,
            max_per_hour,
            max_per_day,
        },
        parsed_cap,
    ))
}

fn validate_unsigned_delegation_fields(raw: &Map<String, Value>) -> DResult<UnsignedDelegationV1> {
    use DelegationV1ErrorCode as C;
    match raw.get("version") {
        Some(Value::String(v)) if v == DELEGATION_V1_VERSION => {}
        other => {
            return Err(DelegationV1Error::new(
                C::InvalidVersion,
                format!(
                    "expected version '{DELEGATION_V1_VERSION}', got '{}'",
                    other.map_or_else(|| "undefined".to_string(), value_label)
                ),
            ))
        }
    }
    let id = match raw.get("id") {
        Some(Value::String(id)) if is_valid_record_id(id) => id.clone(),
        _ => {
            return Err(DelegationV1Error::new(
                C::InvalidId,
                "delegation.id must be a valid ULID or canonical lowercase UUID",
            ))
        }
    };
    let issuer = is_valid_did(raw.get("issuer")).ok_or_else(|| {
        DelegationV1Error::new(
            C::InvalidDid,
            "delegation.issuer must be a valid did:webvh identifier",
        )
    })?;
    let subject = is_valid_did(raw.get("subject")).ok_or_else(|| {
        DelegationV1Error::new(
            C::InvalidDid,
            "delegation.subject must be a valid did:webvh identifier",
        )
    })?;
    let raw_scopes = match raw.get("scopes") {
        Some(Value::Array(a)) if !a.is_empty() => a,
        _ => {
            return Err(DelegationV1Error::new(
                C::InvalidScope,
                "delegation.scopes must be a non-empty array",
            ))
        }
    };
    if raw_scopes.len() > MAX_SCOPES_PER_DELEGATION_V1 {
        return Err(DelegationV1Error::new(
            C::InvalidScope,
            format!("delegation.scopes exceeds maximum count {MAX_SCOPES_PER_DELEGATION_V1}"),
        ));
    }
    let mut scopes = Vec::with_capacity(raw_scopes.len());
    let mut seen = HashSet::with_capacity(raw_scopes.len());
    for item in raw_scopes {
        let (scope, parsed) = validate_scope_object(item)?;
        if !seen.insert(canonical_capability_dedup_key(&parsed)) {
            return Err(DelegationV1Error::new(
                C::DuplicateCapability,
                format!(
                    "duplicate semantic capability '{}' in delegation.scopes",
                    scope.capability
                ),
            ));
        }
        scopes.push(scope);
    }
    let not_before = raw.get("not_before").and_then(as_non_negative_safe_int);
    let expires_at = raw.get("expires_at").and_then(as_non_negative_safe_int);
    let (Some(not_before), Some(expires_at)) = (not_before, expires_at) else {
        return Err(DelegationV1Error::new(
            C::InvalidTimestamp,
            "delegation.not_before and delegation.expires_at must be non-negative safe integers",
        ));
    };
    if not_before > expires_at {
        return Err(DelegationV1Error::new(
            C::InvalidTimestamp,
            format!(
                "delegation.not_before ({not_before}) exceeds delegation.expires_at ({expires_at})"
            ),
        ));
    }
    let prf = match raw.get("prf") {
        None => None,
        Some(Value::String(p)) if is_sha256_hex_lower(p) => Some(p.clone()),
        Some(_) => {
            return Err(DelegationV1Error::new(
                C::InvalidPrf,
                "delegation.prf must be a 64-character lowercase hex SHA-256 digest",
            ))
        }
    };
    Ok(UnsignedDelegationV1 {
        id,
        issuer,
        subject,
        scopes,
        not_before,
        expires_at,
        prf,
    })
}

fn validate_delegation_inner(raw: &Value) -> DResult<(DelegationRecordV1, SigMeta)> {
    let Value::Object(obj) = raw else {
        return Err(DelegationV1Error::new(
            DelegationV1ErrorCode::InvalidJson,
            "delegation record must be a plain JSON object",
        ));
    };
    if let Some(k) = first_unknown_key(obj, ALLOWED_DELEGATION_KEYS) {
        return Err(DelegationV1Error::new(
            DelegationV1ErrorCode::UnknownField,
            format!("unknown field '{k}' in layr0-delegation-v1 (fail-closed)"),
        ));
    }
    let payload = validate_unsigned_delegation_fields(obj)?;
    let meta = validate_signature_object(obj.get("sig"))?;
    Ok((
        DelegationRecordV1 {
            payload,
            sig: meta.sig.clone(),
        },
        meta,
    ))
}

/// Strictly validate an untrusted JSON value as a signed `layr0-delegation-v1` record.
pub fn validate_delegation_v1(raw: &Value) -> DResult<DelegationRecordV1> {
    validate_delegation_inner(raw).map(|(r, _)| r)
}

/// Parse raw JSON with the strict v1 rules: `<= 32 KiB`, no duplicate keys at any
/// depth, no trailing data. On failure returns `(too_large, duplicate_key, message)`.
fn parse_strict_record_json(raw: &str) -> std::result::Result<Value, (bool, bool, String)> {
    if raw.len() > MAX_RECORD_JSON_BYTES_V1 {
        return Err((
            true,
            false,
            format!("record JSON exceeds maximum {MAX_RECORD_JSON_BYTES_V1} bytes"),
        ));
    }
    // The strict parser is the sole authority on acceptance. Only after it has
    // rejected the input does a structural scan classify the failure as a duplicate
    // key, independent of error-message wording.
    parse_json_no_duplicate_keys(raw)
        .map_err(|e| (false, has_duplicate_json_key(raw), e.to_string()))
}

/// `true` iff scanning `raw` in document order reaches a duplicate object key before
/// any other error (matching the reference parser, which reports whichever comes
/// first). Nesting is bounded by `MAX_JCS_DEPTH`.
fn has_duplicate_json_key(raw: &str) -> bool {
    use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
    use std::cell::Cell;

    struct Scan<'f> {
        depth: usize,
        found: &'f Cell<bool>,
    }

    impl<'de> DeserializeSeed<'de> for Scan<'_> {
        type Value = IgnoredAny;
        fn deserialize<D: serde::Deserializer<'de>>(
            self,
            d: D,
        ) -> std::result::Result<IgnoredAny, D::Error> {
            d.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Scan<'_> {
        type Value = IgnoredAny;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_bool<E>(self, _: bool) -> std::result::Result<IgnoredAny, E> {
            Ok(IgnoredAny)
        }
        fn visit_i64<E>(self, _: i64) -> std::result::Result<IgnoredAny, E> {
            Ok(IgnoredAny)
        }
        fn visit_u64<E>(self, _: u64) -> std::result::Result<IgnoredAny, E> {
            Ok(IgnoredAny)
        }
        fn visit_f64<E>(self, _: f64) -> std::result::Result<IgnoredAny, E> {
            Ok(IgnoredAny)
        }
        fn visit_str<E>(self, _: &str) -> std::result::Result<IgnoredAny, E> {
            Ok(IgnoredAny)
        }
        fn visit_unit<E>(self) -> std::result::Result<IgnoredAny, E> {
            Ok(IgnoredAny)
        }
        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<IgnoredAny, A::Error> {
            if self.depth >= crate::jcs::MAX_JCS_DEPTH {
                return Err(serde::de::Error::custom("nesting too deep"));
            }
            while seq
                .next_element_seed(Scan {
                    depth: self.depth + 1,
                    found: self.found,
                })?
                .is_some()
            {}
            Ok(IgnoredAny)
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<IgnoredAny, A::Error> {
            if self.depth >= crate::jcs::MAX_JCS_DEPTH {
                return Err(serde::de::Error::custom("nesting too deep"));
            }
            let mut seen = HashSet::new();
            while let Some(k) = map.next_key::<String>()? {
                if !seen.insert(k) {
                    // Stop at the first duplicate, exactly where the reference does.
                    self.found.set(true);
                    return Err(serde::de::Error::custom("duplicate key"));
                }
                map.next_value_seed(Scan {
                    depth: self.depth + 1,
                    found: self.found,
                })?;
            }
            Ok(IgnoredAny)
        }
    }

    let found = Cell::new(false);
    let mut de = serde_json::Deserializer::from_str(raw);
    let _ = Scan {
        depth: 0,
        found: &found,
    }
    .deserialize(&mut de);
    found.get()
}

/// Parse a raw `layr0-delegation-v1` JSON document (size cap, duplicate-key and
/// `"__proto__"` rejection, unknown-field rejection, full schema validation).
pub fn parse_delegation_v1_json(raw: &str) -> DResult<DelegationRecordV1> {
    let value = parse_delegation_v1_json_value(raw)?;
    validate_delegation_v1(&value)
}

/// Strictly parse raw delegation JSON into a [`Value`] without schema validation,
/// for feeding [`verify_delegation_chain`].
pub fn parse_delegation_v1_json_value(raw: &str) -> DResult<Value> {
    parse_strict_record_json(raw).map_err(|(too_large, dup, msg)| {
        let code = if too_large {
            DelegationV1ErrorCode::RecordTooLarge
        } else if dup {
            DelegationV1ErrorCode::DuplicateJsonKey
        } else {
            DelegationV1ErrorCode::InvalidJson
        };
        DelegationV1Error::new(code, msg)
    })
}

fn validate_unsigned_approval_fields(raw: &Map<String, Value>) -> AResult<UnsignedApprovalV1> {
    use ApprovalV1ErrorCode as C;
    match raw.get("version") {
        Some(Value::String(v)) if v == APPROVAL_V1_VERSION => {}
        other => {
            return Err(ApprovalV1Error::new(
                C::InvalidVersion,
                format!(
                    "expected version '{APPROVAL_V1_VERSION}', got '{}'",
                    other.map_or_else(|| "undefined".to_string(), value_label)
                ),
            ))
        }
    }
    let id = match raw.get("id") {
        Some(Value::String(id)) if is_valid_record_id(id) => id.clone(),
        _ => {
            return Err(ApprovalV1Error::new(
                C::InvalidId,
                "approval.id must be a valid ULID or canonical lowercase UUID",
            ))
        }
    };
    let owner_did = is_valid_did(raw.get("owner_did")).ok_or_else(|| {
        ApprovalV1Error::new(
            C::InvalidDid,
            "approval.owner_did must be a valid did:webvh identifier",
        )
    })?;
    let agent_did = is_valid_did(raw.get("agent_did")).ok_or_else(|| {
        ApprovalV1Error::new(
            C::InvalidDid,
            "approval.agent_did must be a valid did:webvh identifier",
        )
    })?;
    let delegation_digest =
        match raw.get("delegation_digest") {
            Some(Value::String(d)) if is_sha256_hex_lower(d) => d.clone(),
            _ => return Err(ApprovalV1Error::new(
                C::InvalidDigest,
                "approval.delegation_digest must be a 64-character lowercase hex SHA-256 digest",
            )),
        };
    let Some(Value::String(action_kind)) = raw.get("action_kind") else {
        return Err(ApprovalV1Error::new(
            C::InvalidActionKind,
            "approval.action_kind must be a string",
        ));
    };
    parse_concrete_action_kind_v1(action_kind)?;
    let action_digest = match raw.get("action_digest") {
        Some(Value::String(d)) if is_sha256_hex_lower(d) => d.clone(),
        _ => {
            return Err(ApprovalV1Error::new(
                C::InvalidDigest,
                "approval.action_digest must be a 64-character lowercase hex SHA-256 digest",
            ))
        }
    };
    let issued_at = raw.get("issued_at").and_then(as_non_negative_safe_int);
    let expires_at = raw.get("expires_at").and_then(as_non_negative_safe_int);
    let (Some(issued_at), Some(expires_at)) = (issued_at, expires_at) else {
        return Err(ApprovalV1Error::new(
            C::InvalidTimestamp,
            "approval.issued_at and approval.expires_at must be non-negative safe integers",
        ));
    };
    if issued_at > expires_at {
        return Err(ApprovalV1Error::new(
            C::InvalidTimestamp,
            format!("approval.issued_at ({issued_at}) exceeds approval.expires_at ({expires_at})"),
        ));
    }
    let nonce = match raw.get("nonce") {
        Some(Value::String(n)) if is_valid_nonce(n) => n.clone(),
        _ => {
            return Err(ApprovalV1Error::new(
                C::InvalidNonce,
                "approval.nonce must be 16..128 URL-safe characters ([A-Za-z0-9_-])",
            ))
        }
    };
    Ok(UnsignedApprovalV1 {
        id,
        owner_did,
        agent_did,
        delegation_digest,
        action_kind: action_kind.clone(),
        action_digest,
        issued_at,
        expires_at,
        nonce,
    })
}

fn validate_approval_inner(raw: &Value) -> AResult<(ApprovalRecordV1, SigMeta)> {
    let Value::Object(obj) = raw else {
        return Err(ApprovalV1Error::new(
            ApprovalV1ErrorCode::InvalidJson,
            "approval record must be a plain JSON object",
        ));
    };
    if let Some(k) = first_unknown_key(obj, ALLOWED_APPROVAL_KEYS) {
        return Err(ApprovalV1Error::new(
            ApprovalV1ErrorCode::UnknownField,
            format!("unknown field '{k}' in layr0-approval-v1 (fail-closed)"),
        ));
    }
    let payload = validate_unsigned_approval_fields(obj)?;
    let meta = validate_signature_object(obj.get("sig"))?;
    Ok((
        ApprovalRecordV1 {
            payload,
            sig: meta.sig.clone(),
        },
        meta,
    ))
}

/// Strictly validate an untrusted JSON value as a signed `layr0-approval-v1` record.
pub fn validate_approval_v1(raw: &Value) -> AResult<ApprovalRecordV1> {
    validate_approval_inner(raw).map(|(r, _)| r)
}

/// Parse a raw `layr0-approval-v1` JSON document (size cap, duplicate-key and
/// `"__proto__"` rejection, unknown-field rejection, full schema validation).
pub fn parse_approval_v1_json(raw: &str) -> AResult<ApprovalRecordV1> {
    let value = parse_approval_v1_json_value(raw)?;
    validate_approval_v1(&value)
}

/// Strictly parse raw approval JSON into a [`Value`] without schema validation,
/// for feeding [`verify_owner_approval`].
pub fn parse_approval_v1_json_value(raw: &str) -> AResult<Value> {
    parse_strict_record_json(raw).map_err(|(too_large, dup, msg)| {
        let code = if too_large {
            ApprovalV1ErrorCode::RecordTooLarge
        } else if dup {
            ApprovalV1ErrorCode::DuplicateJsonKey
        } else {
            ApprovalV1ErrorCode::InvalidJson
        };
        ApprovalV1Error::new(code, msg)
    })
}

// ---------------------------------------------------------------------------
// Canonical JCS, signing preimages & digests
// ---------------------------------------------------------------------------

pub(crate) fn jcs_string(value: &Value) -> String {
    // Records are flat (depth <= 3), far below `MAX_JCS_DEPTH`, and contain only
    // strings, booleans and safe integers, so canonicalization cannot fail.
    let bytes = canonicalize_value(value).expect("flat v1 record JSON is always JCS-encodable");
    String::from_utf8(bytes).expect("JCS output of a serde_json::Value is UTF-8")
}

pub(crate) fn domain_separated(label: &str, jcs: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(label.len() + 1 + jcs.len());
    out.extend_from_slice(label.as_bytes());
    out.push(0x00);
    out.extend_from_slice(jcs.as_bytes());
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// RFC 8785 JCS string of an unsigned delegation payload.
pub fn canonicalize_delegation_payload_v1(unsigned: &UnsignedDelegationV1) -> String {
    jcs_string(&unsigned.to_json_value())
}

/// RFC 8785 JCS string of a signed delegation for digesting (excludes `sig.kid`).
pub fn canonicalize_signed_delegation_v1(record: &DelegationRecordV1) -> String {
    jcs_string(&record.to_json_value_inner(false))
}

/// `UTF8("layr0-delegation-v1") || 0x00 || UTF8(JCS(unsigned))`.
pub fn build_delegation_signing_bytes_v1(unsigned: &UnsignedDelegationV1) -> Vec<u8> {
    domain_separated(
        DELEGATION_V1_VERSION,
        &canonicalize_delegation_payload_v1(unsigned),
    )
}

/// Lowercase hex SHA-256 of the non-malleable signed delegation JCS (no `sig.kid`).
pub fn compute_delegation_digest_v1(record: &DelegationRecordV1) -> String {
    sha256_hex(canonicalize_signed_delegation_v1(record).as_bytes())
}

/// RFC 8785 JCS string of an unsigned approval payload.
pub fn canonicalize_approval_payload_v1(unsigned: &UnsignedApprovalV1) -> String {
    jcs_string(&unsigned.to_json_value())
}

/// RFC 8785 JCS string of a signed approval (including `sig.kid` when present).
pub fn canonicalize_signed_approval_v1(record: &ApprovalRecordV1) -> String {
    jcs_string(&record.to_json_value())
}

/// `UTF8("layr0-approval-v1") || 0x00 || UTF8(JCS(unsigned))`.
pub fn build_approval_signing_bytes_v1(unsigned: &UnsignedApprovalV1) -> Vec<u8> {
    domain_separated(
        APPROVAL_V1_VERSION,
        &canonicalize_approval_payload_v1(unsigned),
    )
}

/// Lowercase hex SHA-256 of `JCS(payload)` for a proposed action payload.
///
/// Fails only if the payload exceeds the JCS nesting depth limit or contains a
/// non-representable number.
pub fn compute_action_digest_v1(payload: &Value) -> crate::error::Result<String> {
    Ok(sha256_hex(&canonicalize_value(payload)?))
}

// ---------------------------------------------------------------------------
// Signers
// ---------------------------------------------------------------------------

pub(crate) fn sign_bytes(
    signer: &dyn MlDsa65Signer,
    bytes: &[u8],
    include_kid: bool,
) -> std::result::Result<MlDsa65SignatureV1, String> {
    let sig = signer.sign(bytes).map_err(|e| e.to_string())?;
    Ok(MlDsa65SignatureV1 {
        value: URL_SAFE_NO_PAD.encode(sig.as_bytes()),
        kid: include_kid.then(|| signer.key_id().to_base58()),
    })
}

/// Validate and sign an unsigned delegation with pure ML-DSA-65 (`ctx = ""`).
/// With `include_kid`, embeds the signer's `sha2-256` multihash as `sig.kid`.
pub fn sign_delegation_v1(
    unsigned: &UnsignedDelegationV1,
    signer: &dyn MlDsa65Signer,
    include_kid: bool,
) -> DResult<DelegationRecordV1> {
    let checked = validate_unsigned_delegation_fields(&unsigned.to_json_map())?;
    let bytes = build_delegation_signing_bytes_v1(&checked);
    let sig = sign_bytes(signer, &bytes, include_kid)
        .map_err(|e| DelegationV1Error::new(DelegationV1ErrorCode::CryptoError, e))?;
    Ok(DelegationRecordV1 {
        payload: checked,
        sig,
    })
}

/// Validate and sign an unsigned approval with pure ML-DSA-65 (`ctx = ""`).
/// With `include_kid`, embeds the signer's `sha2-256` multihash as `sig.kid`.
pub fn sign_approval_v1(
    unsigned: &UnsignedApprovalV1,
    signer: &dyn MlDsa65Signer,
    include_kid: bool,
) -> AResult<ApprovalRecordV1> {
    let checked = validate_unsigned_approval_fields(&unsigned.to_json_map())?;
    let bytes = build_approval_signing_bytes_v1(&checked);
    let sig = sign_bytes(signer, &bytes, include_kid)
        .map_err(|e| ApprovalV1Error::new(ApprovalV1ErrorCode::CryptoError, e))?;
    Ok(ApprovalRecordV1 {
        payload: checked,
        sig,
    })
}

// ---------------------------------------------------------------------------
// Key resolution (multi-key rotation)
// ---------------------------------------------------------------------------

/// Raw 1,952-byte ML-DSA-65 public key.
pub type MlDsa65RawPublicKeyV1 = [u8; ML_DSA_65_PK_LEN];

/// Resolve a `did:webvh` (plus optional `sig.kid` hint) to every currently active
/// raw ML-DSA-65 public key. Returning several keys supports rotation when
/// `sig.kid` is omitted; an empty list means "unknown" and fails closed.
pub trait DelegationV1KeyResolver {
    /// Active keys for `did`. `kid` is a hint only: verification filters by it again.
    fn resolve_keys(&self, did: &str, kid: Option<&KeyIdMultihash>) -> Vec<MlDsa65RawPublicKeyV1>;
}

impl<F> DelegationV1KeyResolver for F
where
    F: Fn(&str, Option<&KeyIdMultihash>) -> Vec<MlDsa65RawPublicKeyV1>,
{
    fn resolve_keys(&self, did: &str, kid: Option<&KeyIdMultihash>) -> Vec<MlDsa65RawPublicKeyV1> {
        self(did, kid)
    }
}

/// In-memory `did -> [keys]` resolver (pinned keys, tests, offline tooling).
#[derive(Clone, Debug, Default)]
pub struct StaticKeyResolverV1 {
    keys: HashMap<String, Vec<MlDsa65RawPublicKeyV1>>,
}

impl StaticKeyResolverV1 {
    /// Empty resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an active key for `did` (call repeatedly for rotation sets).
    pub fn insert(&mut self, did: impl Into<String>, key: MlDsa65RawPublicKeyV1) {
        self.keys.entry(did.into()).or_default().push(key);
    }
}

impl DelegationV1KeyResolver for StaticKeyResolverV1 {
    fn resolve_keys(&self, did: &str, _kid: Option<&KeyIdMultihash>) -> Vec<MlDsa65RawPublicKeyV1> {
        self.keys.get(did).cloned().unwrap_or_default()
    }
}

/// Resolver over already-verified `did:webvh` logs ([`crate::webvh::verify_did_log`]).
///
/// Fails closed (no keys) for syntactically invalid DIDs, for DIDs with no exactly
/// matching log, for DIDs with more than one matching log (ambiguous), and for DIDs
/// where *any* matching log is deactivated. Otherwise returns all current ML-DSA-65
/// keys so rotation works without `sig.kid`.
#[derive(Clone, Copy, Debug)]
pub struct WebvhKeyResolverV1<'a> {
    logs: &'a [VerifiedDidLog],
}

impl<'a> WebvhKeyResolverV1<'a> {
    /// Build over a set of verified logs.
    pub fn new(logs: &'a [VerifiedDidLog]) -> Self {
        Self { logs }
    }

    /// `true` iff any supplied log for exactly `did` is deactivated. Callers that
    /// combine this resolver with other key sources MUST treat such a DID as
    /// unresolvable: a pinned key never overrides a verified deactivation.
    pub fn is_deactivated(&self, did: &str) -> bool {
        self.logs
            .iter()
            .any(|l| l.did() == did && l.is_deactivated())
    }
}

impl DelegationV1KeyResolver for WebvhKeyResolverV1<'_> {
    fn resolve_keys(&self, did: &str, _kid: Option<&KeyIdMultihash>) -> Vec<MlDsa65RawPublicKeyV1> {
        if parse_webvh_did_v1(did).is_none() {
            return Vec::new();
        }
        let mut matching = self.logs.iter().filter(|l| l.did() == did);
        let (Some(log), None) = (matching.next(), matching.next()) else {
            // Zero logs (unknown) or several logs (ambiguous): fail closed.
            return Vec::new();
        };
        if log.is_deactivated() {
            return Vec::new();
        }
        log.current_mldsa65_keys()
            .iter()
            .map(|k| *k.as_bytes())
            .collect()
    }
}

pub(crate) fn verify_signature_against_candidates(
    candidates: &[MlDsa65RawPublicKeyV1],
    signing_bytes: &[u8],
    sig_bytes: &[u8],
    kid: Option<&KeyIdMultihash>,
    label: &str,
) -> std::result::Result<(), SharedError> {
    let matching: Vec<&MlDsa65RawPublicKeyV1> = match kid {
        None => candidates.iter().collect(),
        Some(kid) => {
            let filtered: Vec<_> = candidates
                .iter()
                .filter(|pk| kid.matches_raw_bytes(pk.as_slice()))
                .collect();
            if filtered.is_empty() {
                return Err(SharedError::new(
                    SharedCode::KidMismatch,
                    format!("{label} sig.kid does not match any resolved ML-DSA-65 public key"),
                ));
            }
            filtered
        }
    };
    let invalid = || {
        SharedError::new(
            SharedCode::SignatureInvalid,
            format!("ML-DSA-65 signature verification failed for {label}"),
        )
    };
    let sig = MlDsa65Signature::from_bytes(sig_bytes).map_err(|_| invalid())?;
    for raw in matching {
        let Ok(pk) = MlDsa65PublicKey::from_bytes(raw) else {
            continue;
        };
        if pk.verify(signing_bytes, &sig) {
            return Ok(());
        }
    }
    Err(invalid())
}

// ---------------------------------------------------------------------------
// Delegation chain verification
// ---------------------------------------------------------------------------

/// Parent delegation candidates for a chain walk.
#[derive(Clone, Copy, Debug, Default)]
pub enum DelegationParentsV1<'a> {
    /// No parents (single-hop root delegation).
    #[default]
    None,
    /// Bounded list (`<= 16`) of parent records, validated and digested eagerly.
    List(&'a [Value]),
    /// Map keyed by lowercase hex delegation digest, validated lazily on lookup
    /// (unrelated entries are never hashed).
    Map(&'a HashMap<String, Value>),
}

/// Input to [`verify_delegation_chain`].
pub struct VerifyDelegationChainV1Input<'a> {
    /// Untrusted leaf record.
    pub leaf: &'a Value,
    /// Untrusted parent candidates.
    pub parents: DelegationParentsV1<'a>,
    /// Issuer key resolver.
    pub resolve_issuer_key: &'a dyn DelegationV1KeyResolver,
    /// DIDs allowed to issue root (`prf`-less) delegations.
    pub trusted_roots: &'a HashSet<String>,
    /// Current Unix time in seconds.
    pub now_unix_secs: u64,
    /// Clock skew tolerance (`0..=300`, default `0`).
    pub clock_skew_secs: Option<u64>,
    /// Optional required leaf subject.
    pub expected_subject: Option<&'a str>,
}

/// Sealed proof that a `layr0-delegation-v1` chain verified.
///
/// The fields are private and there is no public constructor: values exist only
/// as the output of [`verify_delegation_chain`]. Cached values are re-checked
/// against `now` by [`verify_owner_approval`].
#[derive(Clone, Debug)]
pub struct VerifiedDelegationChainV1 {
    /// `[leaf, ..., root]`, `1..=4` records.
    chain: Vec<DelegationRecordV1>,
    /// Digests aligned with `chain`.
    digests: Vec<String>,
}

impl VerifiedDelegationChainV1 {
    /// Leaf delegation (acting agent is its `subject`).
    pub fn leaf(&self) -> &DelegationRecordV1 {
        &self.chain[0]
    }

    /// Root delegation (issued by a trusted root owner).
    pub fn root(&self) -> &DelegationRecordV1 {
        &self.chain[self.chain.len() - 1]
    }

    /// Ordered `[leaf, ..., root]`.
    pub fn chain(&self) -> &[DelegationRecordV1] {
        &self.chain
    }

    /// Delegation digests aligned with [`Self::chain`].
    pub fn digests(&self) -> &[String] {
        &self.digests
    }

    /// Leaf delegation digest.
    pub fn leaf_digest(&self) -> &str {
        &self.digests[0]
    }

    /// Root delegation digest.
    pub fn root_digest(&self) -> &str {
        &self.digests[self.digests.len() - 1]
    }

    /// Root owner DID (`root.issuer`).
    pub fn root_owner_did(&self) -> &str {
        &self.root().payload.issuer
    }

    /// Acting agent DID (`leaf.subject`).
    pub fn subject_did(&self) -> &str {
        &self.leaf().payload.subject
    }

    /// Chain depth (`1..=4`).
    pub fn depth(&self) -> usize {
        self.chain.len()
    }

    /// Effective (leaf) scopes.
    pub fn effective_scopes(&self) -> &[DelegationScopeV1] {
        &self.leaf().payload.scopes
    }

    /// Effective (leaf) `not_before`.
    pub fn effective_not_before(&self) -> u64 {
        self.leaf().payload.not_before
    }

    /// Effective (leaf) `expires_at`.
    pub fn effective_expires_at(&self) -> u64 {
        self.leaf().payload.expires_at
    }
}

fn check_clock_inputs(now: u64, skew: Option<u64>) -> std::result::Result<u64, (bool, String)> {
    let skew = skew.unwrap_or(0);
    if skew > MAX_CLOCK_SKEW_SECS_V1 {
        return Err((
            true,
            format!("clock_skew_secs must be an integer in [0, {MAX_CLOCK_SKEW_SECS_V1}]"),
        ));
    }
    if !is_safe(now) {
        return Err((
            false,
            "now_unix_secs must be a non-negative safe integer".into(),
        ));
    }
    Ok(skew)
}

enum ParentLookup<'a> {
    None,
    Eager(HashMap<String, DelegationRecordV1>),
    Lazy(&'a HashMap<String, Value>),
}

impl ParentLookup<'_> {
    fn get(&self, digest: &str) -> DResult<Option<DelegationRecordV1>> {
        match self {
            ParentLookup::None => Ok(None),
            ParentLookup::Eager(map) => Ok(map.get(digest).cloned()),
            ParentLookup::Lazy(map) => match map.get(digest) {
                None => Ok(None),
                Some(raw) => validate_delegation_v1(raw).map(Some),
            },
        }
    }
}

fn prepare_parent_lookup(parents: DelegationParentsV1<'_>) -> DResult<ParentLookup<'_>> {
    match parents {
        DelegationParentsV1::None => Ok(ParentLookup::None),
        DelegationParentsV1::Map(m) => Ok(ParentLookup::Lazy(m)),
        DelegationParentsV1::List(list) => {
            if list.len() > MAX_PARENT_CANDIDATES_V1 {
                return Err(DelegationV1Error::new(
                    DelegationV1ErrorCode::TooManyParentProofs,
                    format!(
                        "parents array length ({}) exceeds maximum {MAX_PARENT_CANDIDATES_V1}",
                        list.len()
                    ),
                ));
            }
            let mut map = HashMap::with_capacity(list.len());
            for item in list {
                let record = validate_delegation_v1(item)?;
                let digest = compute_delegation_digest_v1(&record);
                if map.contains_key(&digest) {
                    return Err(DelegationV1Error::new(
                        DelegationV1ErrorCode::DuplicateParentProof,
                        format!("duplicate parent delegation digest '{digest}' in parent store"),
                    ));
                }
                map.insert(digest, record);
            }
            Ok(ParentLookup::Eager(map))
        }
    }
}

fn verify_single_delegation_crypto_and_time(
    record: &DelegationRecordV1,
    resolver: &dyn DelegationV1KeyResolver,
    now: u64,
    skew: u64,
) -> DResult<()> {
    let p = &record.payload;
    if p.not_before.saturating_sub(now) > skew {
        return Err(DelegationV1Error::new(
            DelegationV1ErrorCode::NotYetValid,
            format!(
                "delegation '{}' not valid before {} (now={now}, skew={skew}s)",
                p.id, p.not_before
            ),
        ));
    }
    if now.saturating_sub(p.expires_at) > skew {
        return Err(DelegationV1Error::new(
            DelegationV1ErrorCode::Expired,
            format!(
                "delegation '{}' expired at {} (now={now}, skew={skew}s)",
                p.id, p.expires_at
            ),
        ));
    }
    let meta = validate_signature_object(Some(&record.sig.to_json(true)))?;
    let candidates = resolver.resolve_keys(&p.issuer, meta.kid.as_ref());
    if candidates.is_empty() {
        return Err(DelegationV1Error::new(
            DelegationV1ErrorCode::UnknownIssuer,
            format!(
                "unable to resolve ML-DSA-65 public key for issuer '{}'",
                p.issuer
            ),
        ));
    }
    let signing_bytes = build_delegation_signing_bytes_v1(p);
    verify_signature_against_candidates(
        &candidates,
        &signing_bytes,
        &meta.sig_bytes,
        meta.kid.as_ref(),
        &format!("delegation '{}'", p.id),
    )?;
    Ok(())
}

/// Verify a 1..=4-hop `layr0-delegation-v1` chain: ML-DSA-65 signatures and time
/// windows on every hop, acyclicity, root trust, hash linkage, authority linkage,
/// and monotonic window and scope attenuation. Returns the sealed proof.
pub fn verify_delegation_chain(
    input: &VerifyDelegationChainV1Input<'_>,
) -> DResult<VerifiedDelegationChainV1> {
    let skew = check_clock_inputs(input.now_unix_secs, input.clock_skew_secs).map_err(
        |(is_skew, msg)| {
            let code = if is_skew {
                DelegationV1ErrorCode::InvalidClockSkew
            } else {
                DelegationV1ErrorCode::InvalidTimestamp
            };
            DelegationV1Error::new(code, msg)
        },
    )?;
    let now = input.now_unix_secs;

    let leaf = validate_delegation_v1(input.leaf)?;
    let lookup = prepare_parent_lookup(input.parents)?;

    let mut chain: Vec<DelegationRecordV1> = Vec::new();
    let mut digests: Vec<String> = Vec::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut current = leaf;

    loop {
        let current_digest = compute_delegation_digest_v1(&current);
        if !visited.insert(current_digest.clone()) {
            return Err(DelegationV1Error::new(
                DelegationV1ErrorCode::CycleDetected,
                format!("cycle detected in delegation prf chain at digest '{current_digest}'"),
            ));
        }
        verify_single_delegation_crypto_and_time(&current, input.resolve_issuer_key, now, skew)?;

        let prf = current.payload.prf.clone();
        chain.push(current);
        digests.push(current_digest);
        let current_ref = &chain[chain.len() - 1];

        let Some(prf) = prf else {
            if !input.trusted_roots.contains(&current_ref.payload.issuer) {
                return Err(DelegationV1Error::new(
                    DelegationV1ErrorCode::UntrustedRoot,
                    format!(
                        "root delegation issuer '{}' is not in trusted_roots",
                        current_ref.payload.issuer
                    ),
                ));
            }
            break;
        };

        // Cycle check precedes the depth check so a 4-hop cycle reports CYCLE_DETECTED.
        if visited.contains(&prf) {
            return Err(DelegationV1Error::new(
                DelegationV1ErrorCode::CycleDetected,
                format!(
                    "cycle detected: delegation '{}' references already-visited prf '{prf}'",
                    current_ref.payload.id
                ),
            ));
        }
        if chain.len() >= MAX_DELEGATION_DEPTH_V1 {
            return Err(DelegationV1Error::new(
                DelegationV1ErrorCode::ChainTooDeep,
                format!("delegation chain exceeds maximum depth {MAX_DELEGATION_DEPTH_V1}"),
            ));
        }
        let Some(parent) = lookup.get(&prf)? else {
            return Err(DelegationV1Error::new(
                DelegationV1ErrorCode::MissingParentProof,
                format!("missing parent delegation for prf '{prf}'"),
            ));
        };
        let actual_parent_digest = compute_delegation_digest_v1(&parent);
        if visited.contains(&actual_parent_digest) {
            return Err(DelegationV1Error::new(
                DelegationV1ErrorCode::CycleDetected,
                format!(
                    "cycle detected: parent store for prf '{prf}' resolves to already-visited delegation '{actual_parent_digest}'"
                ),
            ));
        }
        if !constant_time_str_eq(&actual_parent_digest, &prf) {
            return Err(DelegationV1Error::new(
                DelegationV1ErrorCode::ParentDigestMismatch,
                format!("parent delegation digest mismatch for prf '{prf}'"),
            ));
        }

        let child = &current_ref.payload;
        let par = &parent.payload;
        if child.issuer != par.subject {
            return Err(DelegationV1Error::new(
                DelegationV1ErrorCode::BrokenChain,
                format!(
                    "broken delegation chain: child.issuer '{}' != parent.subject '{}'",
                    child.issuer, par.subject
                ),
            ));
        }
        if child.not_before < par.not_before || child.expires_at > par.expires_at {
            return Err(DelegationV1Error::new(
                DelegationV1ErrorCode::WindowAttenuationViolation,
                format!(
                    "child time window [{}, {}] widens parent window [{}, {}]",
                    child.not_before, child.expires_at, par.not_before, par.expires_at
                ),
            ));
        }
        if !are_scopes_attenuated_v1(&child.scopes, &par.scopes) {
            return Err(DelegationV1Error::new(
                DelegationV1ErrorCode::ScopeAttenuationViolation,
                format!(
                    "child delegation '{}' widens scopes beyond parent '{}'",
                    child.id, par.id
                ),
            ));
        }
        current = parent;
    }

    let subject = &chain[0].payload.subject;
    if let Some(expected) = input.expected_subject {
        if subject != expected {
            return Err(DelegationV1Error::new(
                DelegationV1ErrorCode::SubjectMismatch,
                format!("leaf subject '{subject}' does not match expected '{expected}'"),
            ));
        }
    }
    Ok(VerifiedDelegationChainV1 { chain, digests })
}

// ---------------------------------------------------------------------------
// Owner approval verification
// ---------------------------------------------------------------------------

/// Input to [`verify_owner_approval`].
pub struct VerifyOwnerApprovalV1Input<'a> {
    /// Untrusted approval record.
    pub approval: &'a Value,
    /// Sealed chain from [`verify_delegation_chain`] (re-checked against `now`).
    pub verified_delegation: &'a VerifiedDelegationChainV1,
    /// Owner key resolver.
    pub resolve_owner_key: &'a dyn DelegationV1KeyResolver,
    /// Required concrete `action_kind`.
    pub expected_action_kind: &'a str,
    /// Required lowercase hex action digest.
    pub expected_action_digest: &'a str,
    /// Optional required agent DID.
    pub expected_agent_did: Option<&'a str>,
    /// Optional concrete resource (wildcard `"*"` forbidden).
    pub action_resource: Option<&'a str>,
    /// Optional amount in minor units checked against `max_amount_minor`.
    pub action_amount_minor: Option<u64>,
    /// Optional ISO-4217 currency checked with `action_amount_minor`.
    pub action_currency: Option<&'a str>,
    /// Current Unix time in seconds.
    pub now_unix_secs: u64,
    /// Clock skew tolerance (`0..=300`, default `0`).
    pub clock_skew_secs: Option<u64>,
    /// Required set of consumed nonces, checked only after the signature verifies.
    pub used_nonces: &'a HashSet<String>,
}

/// Successful owner approval verification.
#[derive(Clone, Debug)]
pub struct VerifiedOwnerApprovalV1<'a> {
    approval: ApprovalRecordV1,
    delegation: &'a VerifiedDelegationChainV1,
    matched_scope: DelegationScopeV1,
}

impl<'a> VerifiedOwnerApprovalV1<'a> {
    /// The validated approval record.
    pub fn approval(&self) -> &ApprovalRecordV1 {
        &self.approval
    }

    /// The delegation chain the approval is bound to.
    pub fn delegation(&self) -> &'a VerifiedDelegationChainV1 {
        self.delegation
    }

    /// The leaf scope that authorized the action.
    pub fn matched_scope(&self) -> &DelegationScopeV1 {
        &self.matched_scope
    }

    /// Approving root owner DID.
    pub fn owner_did(&self) -> &str {
        &self.approval.payload.owner_did
    }

    /// Acting agent DID.
    pub fn agent_did(&self) -> &str {
        &self.approval.payload.agent_did
    }

    /// Bound leaf delegation digest.
    pub fn delegation_digest(&self) -> &str {
        &self.approval.payload.delegation_digest
    }

    /// Approved action kind.
    pub fn action_kind(&self) -> &str {
        &self.approval.payload.action_kind
    }

    /// Approved action digest.
    pub fn action_digest(&self) -> &str {
        &self.approval.payload.action_digest
    }

    /// Nonce the caller MUST atomically record as consumed before acting.
    pub fn nonce(&self) -> &str {
        &self.approval.payload.nonce
    }
}

/// Verify a `layr0-approval-v1` against a sealed, currently valid delegation chain,
/// the exact action digest, root owner, agent, approval window, delegated scope
/// authority, and (after the ML-DSA-65 signature verifies) the replay nonce set.
pub fn verify_owner_approval<'a>(
    input: &VerifyOwnerApprovalV1Input<'a>,
) -> AResult<VerifiedOwnerApprovalV1<'a>> {
    use ApprovalV1ErrorCode as C;
    let skew = check_clock_inputs(input.now_unix_secs, input.clock_skew_secs).map_err(
        |(is_skew, msg)| {
            ApprovalV1Error::new(
                if is_skew {
                    C::InvalidClockSkew
                } else {
                    C::InvalidTimestamp
                },
                msg,
            )
        },
    )?;
    let now = input.now_unix_secs;
    // Step 0 (UNVERIFIED_DELEGATION) of the reference is enforced by the type
    // system: `VerifiedDelegationChainV1` has no public constructor.
    let delegation = input.verified_delegation;

    parse_concrete_action_kind_v1(input.expected_action_kind)?;
    if !is_sha256_hex_lower(input.expected_action_digest) {
        return Err(ApprovalV1Error::new(
            C::InvalidDigest,
            "expected_action_digest must be a 64-character lowercase hex SHA-256 digest",
        ));
    }

    let (approval, meta) = validate_approval_inner(input.approval)?;
    let a = &approval.payload;

    // 1. Cached delegation must still be inside its validity window.
    if delegation.effective_not_before().saturating_sub(now) > skew {
        return Err(ApprovalV1Error::new(
            C::NotYetValid,
            format!(
                "verified delegation '{}' not valid before {} (now={now}, skew={skew}s)",
                delegation.leaf().payload.id,
                delegation.effective_not_before()
            ),
        ));
    }
    if now.saturating_sub(delegation.effective_expires_at()) > skew {
        return Err(ApprovalV1Error::new(
            C::Expired,
            format!(
                "verified delegation '{}' expired at {} (now={now}, skew={skew}s)",
                delegation.leaf().payload.id,
                delegation.effective_expires_at()
            ),
        ));
    }

    // 2. Root-owner binding.
    if a.owner_did != delegation.root_owner_did() {
        return Err(ApprovalV1Error::new(
            C::OwnerDidMismatch,
            format!(
                "approval.owner_did '{}' does not match delegation root owner '{}'",
                a.owner_did,
                delegation.root_owner_did()
            ),
        ));
    }

    // 3. Agent binding.
    if a.agent_did != delegation.subject_did() {
        return Err(ApprovalV1Error::new(
            C::AgentDidMismatch,
            format!(
                "approval.agent_did '{}' does not match delegation subject '{}'",
                a.agent_did,
                delegation.subject_did()
            ),
        ));
    }
    if let Some(expected) = input.expected_agent_did {
        if a.agent_did != expected {
            return Err(ApprovalV1Error::new(
                C::AgentDidMismatch,
                format!(
                    "approval.agent_did '{}' does not match expected agent '{expected}'",
                    a.agent_did
                ),
            ));
        }
    }

    // 4. Delegation digest binding.
    if !constant_time_str_eq(&a.delegation_digest, delegation.leaf_digest()) {
        return Err(ApprovalV1Error::new(
            C::DelegationDigestMismatch,
            "approval.delegation_digest does not match verified leaf delegation digest",
        ));
    }

    // 5. Exact action kind and digest binding.
    if a.action_kind != input.expected_action_kind {
        return Err(ApprovalV1Error::new(
            C::ActionKindMismatch,
            format!(
                "approval.action_kind '{}' does not match expected '{}'",
                a.action_kind, input.expected_action_kind
            ),
        ));
    }
    if !constant_time_str_eq(&a.action_digest, input.expected_action_digest) {
        return Err(ApprovalV1Error::new(
            C::ActionDigestMismatch,
            "approval.action_digest does not match expected canonical action digest",
        ));
    }

    // 6. Scope authorization (no escalation beyond delegated / root authority).
    let Some(matched_scope) = find_authorizing_scope_v1(
        delegation.effective_scopes(),
        &a.action_kind,
        input.action_resource,
        input.action_amount_minor,
        input.action_currency,
    ) else {
        return Err(ApprovalV1Error::new(
            C::ScopeNotAuthorized,
            format!(
                "verified delegation does not authorize action '{}' within requested resource/monetary bounds",
                a.action_kind
            ),
        ));
    };
    let matched_scope = matched_scope.clone();

    // 7. Approval validity window.
    if a.issued_at.saturating_sub(now) > skew {
        return Err(ApprovalV1Error::new(
            C::NotYetValid,
            format!(
                "approval '{}' not valid before {} (now={now}, skew={skew}s)",
                a.id, a.issued_at
            ),
        ));
    }
    if now.saturating_sub(a.expires_at) > skew {
        return Err(ApprovalV1Error::new(
            C::Expired,
            format!(
                "approval '{}' expired at {} (now={now}, skew={skew}s)",
                a.id, a.expires_at
            ),
        ));
    }

    // 8. ML-DSA-65 signature by the root owner.
    let candidates = input
        .resolve_owner_key
        .resolve_keys(&a.owner_did, meta.kid.as_ref());
    if candidates.is_empty() {
        return Err(ApprovalV1Error::new(
            C::UnknownOwner,
            format!(
                "unable to resolve ML-DSA-65 public key for owner '{}'",
                a.owner_did
            ),
        ));
    }
    let signing_bytes = build_approval_signing_bytes_v1(a);
    verify_signature_against_candidates(
        &candidates,
        &signing_bytes,
        &meta.sig_bytes,
        meta.kid.as_ref(),
        &format!("approval '{}'", a.id),
    )?;

    // 9. Single-use replay guard, only after the signature verified.
    if input.used_nonces.contains(&a.nonce) {
        return Err(ApprovalV1Error::new(
            C::ReplayedNonce,
            format!("approval nonce '{}' has already been consumed", a.nonce),
        ));
    }

    Ok(VerifiedOwnerApprovalV1 {
        approval,
        delegation,
        matched_scope,
    })
}

// ---------------------------------------------------------------------------
// Bridge helper: layr0-delegation-v1 -> MultiMail v2 X-MM-Proof v4 UCAN
// ---------------------------------------------------------------------------

/// UCAN `cmd` + `pol` projection of a concrete `email:send:<mailbox>` scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailUcanPolicyV1 {
    /// Always `"/email/send"`.
    pub cmd: String,
    /// `[["==", ".from", "<normalized mailbox>"]]`.
    pub pol: Vec<[String; 3]>,
}

/// Project a concrete `email:send:<mailbox>` scope onto UCAN `cmd` / `pol`.
pub fn email_scope_to_ucan_policy_v1(scope: &DelegationScopeV1) -> DResult<EmailUcanPolicyV1> {
    let parsed = parse_capability_v1(&scope.capability)?;
    if parsed.domain != "email" || parsed.action != "send" {
        return Err(DelegationV1Error::new(
            DelegationV1ErrorCode::InvalidScope,
            format!(
                "scope '{}' is not an email:send capability",
                scope.capability
            ),
        ));
    }
    let mailbox = match parsed.resource.as_deref() {
        None | Some("*") => {
            return Err(DelegationV1Error::new(
                DelegationV1ErrorCode::InvalidScope,
                format!(
                    "email:send scope '{}' must specify a concrete mailbox address",
                    scope.capability
                ),
            ))
        }
        Some(m) => m,
    };
    let normalized = parse_addr_spec_ascii(mailbox).ok_or_else(|| {
        DelegationV1Error::new(
            DelegationV1ErrorCode::InvalidScope,
            format!(
                "email:send scope '{}' has invalid mailbox address",
                scope.capability
            ),
        )
    })?;
    Ok(EmailUcanPolicyV1 {
        cmd: "/email/send".into(),
        pol: vec![["==".into(), ".from".into(), normalized]],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_parsing_preserves_resource_colons_and_validates_mailboxes() {
        let p = parse_capability_v1("relay:message:did:webvh:Qm:peer.example").unwrap();
        assert_eq!(p.resource.as_deref(), Some("did:webvh:Qm:peer.example"));
        assert!(parse_capability_v1("email:send:Bot@Example.com").is_ok());
        for bad in [
            "email",
            ":send",
            "Email:send",
            "email:Send",
            "email:send:",
            "email:send:not-an-address",
            "email:send:a@@b.com",
            "email:send:.a@b.com",
            "email:send:a@localhost",
            "email:send:a b@c.com",
        ] {
            assert!(parse_capability_v1(bad).is_err(), "{bad} must be rejected");
        }
        let long = format!(
            "relay:message:{}",
            "a".repeat(MAX_CAPABILITY_RESOURCE_LEN_V1 + 1)
        );
        assert!(parse_capability_v1(&long).is_err());
    }

    #[test]
    fn capability_attenuation_preorder() {
        assert!(is_capability_attenuated_v1("deal:commit", "deal:commit"));
        assert!(is_capability_attenuated_v1("deal:commit", "deal:*"));
        assert!(is_capability_attenuated_v1(
            "email:send:a@b.com",
            "email:send:*"
        ));
        assert!(is_capability_attenuated_v1(
            "email:send:A@B.com",
            "email:send:a@b.com"
        ));
        assert!(is_capability_attenuated_v1(
            "email:send:a@b.com",
            "email:send"
        ));
        assert!(!is_capability_attenuated_v1(
            "email:send:*",
            "email:send:a@b.com"
        ));
        assert!(!is_capability_attenuated_v1("deal:*", "deal:commit"));
        assert!(!is_capability_attenuated_v1("payment:authorize", "deal:*"));
        assert!(!is_capability_attenuated_v1(
            "relay:message:X",
            "relay:message:x"
        ));
    }

    #[test]
    fn webvh_did_syntax_is_strict_ascii() {
        let good = "did:webvh:Qmbepwb4VJJd9yv7td5hoHNeA3KjijdGbvepMMErtKtFa2:owner.example.com";
        assert!(parse_webvh_did_v1(good).is_some());
        assert!(parse_webvh_did_v1(&format!("{good}:a:b")).is_some());
        assert!(parse_webvh_did_v1(&format!("{good}%3A8443")).is_some());
        for bad in [
            format!("{good} "),
            format!("{good}\u{e9}"),
            good.replace("owner.example.com", "user@owner.example.com"),
            good.replace("owner.example.com", "owner..example.com"),
            good.replace("owner.example.com", "owner.example.com%3A123456"),
            format!("{good}::x"),
            format!("{good}:.."),
            "did:web:example.com".to_string(),
            "did:webvh:notamultihash:example.com".to_string(),
        ] {
            assert!(
                parse_webvh_did_v1(&bad).is_none(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn safe_integer_semantics_match_ecmascript() {
        assert_eq!(as_non_negative_safe_int(&serde_json::json!(0)), Some(0));
        assert_eq!(
            as_non_negative_safe_int(&serde_json::json!(MAX_SAFE_INTEGER_V1)),
            Some(MAX_SAFE_INTEGER_V1)
        );
        assert_eq!(
            as_non_negative_safe_int(&serde_json::json!(MAX_SAFE_INTEGER_V1 + 1)),
            None
        );
        assert_eq!(as_non_negative_safe_int(&serde_json::json!(-1)), None);
        assert_eq!(as_non_negative_safe_int(&serde_json::json!(1.5)), None);
        assert_eq!(as_non_negative_safe_int(&serde_json::json!(10.0)), Some(10));
        assert_eq!(as_non_negative_safe_int(&serde_json::json!("1")), None);
        assert_eq!(as_positive_safe_int(&serde_json::json!(0)), None);
    }

    #[test]
    fn ids_nonces_and_digests() {
        assert!(is_valid_record_id("01JQX7W3K9M2N4P5Q6R7S8T9VW"));
        assert!(!is_valid_record_id("01JQX7W3K9M2N4P5Q6R7S8T9VU"));
        assert!(is_valid_record_id("123e4567-e89b-12d3-a456-426614174000"));
        assert!(!is_valid_record_id("123E4567-E89B-12D3-A456-426614174000"));
        assert!(is_valid_nonce("n9f3c7e1a2b4d6f80123456789abcdef"));
        assert!(!is_valid_nonce("short"));
        assert!(!is_valid_nonce("has space in the nonce value"));
        assert!(is_sha256_hex_lower(&"a".repeat(64)));
        assert!(!is_sha256_hex_lower(&"A".repeat(64)));
    }
}
