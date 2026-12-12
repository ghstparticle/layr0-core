//! Owner delegation & approval helpers for `layr0 agent`:
//! - Read-only loader for operator-provisioned `<state_dir>/owner_delegation.json`
//!   (agent custody NEVER mints or signs owner delegations or approvals).
//! - Optional read-only `<state_dir>/did_logs/*.jsonl` loader with bounded directory
//!   scanning and `O_NOFOLLOW | O_NONBLOCK` regular-file checks (P2-2).
//! - Zero-network structural, attenuation, self-delegation, and trusted-root pre-filters
//!   that run BEFORE any remote `did:webvh` HTTP fetch (P1-3, P2-4).
//! - Live-precedence `did:webvh` log merger guaranteeing stale inline logs can never
//!   bypass live deactivation or key rotation (P1-1).
//! - Backward-compatible `layr0-authorized-message-v1` JSON envelope codec with strict
//!   top-level discrimination (P2-1) and inner-payload approval binding (P0-1).

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

use base64::prelude::*;
use serde_json::{json, Map, Value};
use subtle::ConstantTimeEq;

use layr0_core::crypto::sealed::MAX_SEALED_PLAINTEXT_BYTES;
use layr0_sdk::delegation_v1::{
    are_scopes_attenuated_v1, compute_action_digest_v1, compute_delegation_digest_v1,
    parse_approval_v1_json_value, parse_delegation_v1_json_value, validate_approval_v1,
    validate_delegation_v1, DelegationRecordV1, DelegationScopeV1, VerifiedDelegationChainV1,
    VerifiedOwnerApprovalV1, MAX_CLOCK_SKEW_SECS_V1, MAX_DELEGATION_DEPTH_V1,
    MAX_PARENT_CANDIDATES_V1,
};
use layr0_sdk::jcs::parse_json_no_duplicate_keys;
use layr0_sdk::webvh::{verify_did_log, VerifiedDidLog};

use crate::verify_delegation_v1::{MAX_ACTION_PAYLOAD_BYTES, MAX_DID_LOG_BYTES};

/// Operator-provisioned read-only owner delegation file inside `<state_dir>`.
pub const OWNER_DELEGATION_FILENAME: &str = "owner_delegation.json";

/// Optional operator-provisioned read-only directory of `did.jsonl` logs inside `<state_dir>`.
pub const DID_LOGS_DIRNAME: &str = "did_logs";

/// Envelope version tag for peer messages carrying `layr0-delegation-v1` / `layr0-approval-v1`.
pub const AUTHORIZED_MESSAGE_ENVELOPE_V1: &str = "layr0-authorized-message-v1";

/// Maximum file size accepted when reading `<state_dir>/owner_delegation.json` (128 KiB,
/// aligned with `multimail-v2` outbound bundle cap).
pub const MAX_OWNER_DELEGATION_FILE_BYTES: u64 = 128 * 1024;

/// Maximum number of inline `did_logs` accepted in a single RPC call.
pub const MAX_INLINE_DID_LOGS: usize = 16;

/// Maximum number of `*.jsonl` files loaded from `<state_dir>/did_logs/`.
pub const MAX_LOCAL_DID_LOG_FILES: usize = 64;

/// Maximum total directory entries scanned in `<state_dir>/did_logs/` (P2-2).
pub const MAX_LOCAL_DID_LOG_DIR_SCAN_ENTRIES: usize = 256;

/// Maximum encoded byte length of an authorized peer message envelope.
pub const MAX_AUTHORIZED_MESSAGE_BYTES: usize = MAX_SEALED_PLAINTEXT_BYTES;

const ALLOWED_BUNDLE_KEYS: &[&str] = &["leaf", "parents"];

const ALLOWED_AUTHORIZED_ENVELOPE_KEYS: &[&str] = &[
    "layr0_envelope",
    "message",
    "message_b64",
    "owner_delegation",
    "owner_approval",
    "action_kind",
    "action_payload",
    "action_resource",
    "action_amount_minor",
    "action_currency",
];

/// Validated `layr0-delegation-v1` chain bundle (1 leaf + `0..=16` parent candidates).
#[derive(Clone, Debug)]
pub struct ParsedDelegationBundle {
    pub leaf: Value,
    pub parents: Vec<Value>,
}

impl ParsedDelegationBundle {
    /// Serialize to canonical wire JSON object: `{ "leaf": <leaf>, "parents": [<parents>...] }`
    /// (aligned with `multimail-v2` `send.ts`).
    pub fn to_json_value(&self) -> Value {
        json!({
            "leaf": self.leaf,
            "parents": self.parents,
        })
    }
}

/// Decoded inbound `layr0-authorized-message-v1` payload.
#[derive(Clone, Debug)]
pub struct DecodedAuthorizedMessage {
    pub inner_payload: Vec<u8>,
    pub inner_text: Option<String>,
    pub owner_delegation: ParsedDelegationBundle,
    pub owner_approval: Option<Value>,
    pub action_kind: Option<String>,
    pub action_payload: Option<Value>,
    pub action_resource: Option<String>,
    pub action_amount_minor: Option<u64>,
    pub action_currency: Option<String>,
}

/// Result of zero-network structural/policy pre-filtering of a delegation chain (P1-3, P2-4).
#[derive(Clone, Debug)]
pub struct PrefilteredChain {
    /// Leaf delegation digest (SHA-256 hex, non-malleable).
    pub leaf_digest: String,
    /// Root owner DID (`root.issuer`, guaranteed in `trusted_roots`).
    pub root_owner_did: String,
    /// Leaf subject DID (`leaf.subject`, guaranteed `!= root_owner_did`).
    pub subject_did: String,
    /// Exact unique issuer DIDs along the verified `leaf ..= root` path (`1..=4` DIDs).
    pub path_issuer_dids: Vec<String>,
}

/// Strictly bound approval context derived from `decoded.inner_payload` (P0-1).
#[derive(Clone, Debug)]
pub struct BoundInboundApprovalContext {
    pub action_kind: String,
    pub expected_action_digest: String,
    pub bound_resource: Option<String>,
    pub bound_amount_minor: Option<u64>,
    pub bound_currency: Option<String>,
}

/// Open a regular file safely (`O_NOFOLLOW | O_NONBLOCK` on Unix, verifying `is_file()`)
/// and read at most `max` bytes using a single file handle (`take(max + 1)`), preventing
/// symlink traversal, FIFO open blocking, and stat-then-read TOCTOU (P2-2).
pub fn read_bounded_utf8(path: &Path, max: u64, what: &str) -> Result<String, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("{what} '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("{what} '{}': stat failed: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{what} '{}' is not a regular file", path.display()));
    }
    let mut buf = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("{what} '{}': {e}", path.display()))?;
    if buf.len() as u64 > max {
        return Err(format!(
            "RECORD_TOO_LARGE: {what} '{}' exceeds maximum {max} bytes",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("{what} '{}': invalid UTF-8: {e}", path.display()))
}

/// Parse a raw JSON string into a validated [`ParsedDelegationBundle`].
///
/// Accepts EITHER:
/// - a single `layr0-delegation-v1` JSON object (normalized to `{ leaf, parents: [] }`), OR
/// - a bundle object `{ "leaf": <layr0-delegation-v1>, "parents"?: [<layr0-delegation-v1>, ...] }`.
///
/// Rejects oversized input (`> 128 KiB`), duplicate JSON keys at any depth, unknown fields,
/// `> 16` parents, non-ML-DSA-65 records, and individual records `> 32 KiB`.
pub fn parse_delegation_bundle_json(raw: &str) -> Result<ParsedDelegationBundle, (String, String)> {
    if raw.len() as u64 > MAX_OWNER_DELEGATION_FILE_BYTES {
        return Err((
            "RECORD_TOO_LARGE".to_string(),
            format!(
                "owner_delegation JSON exceeds maximum {MAX_OWNER_DELEGATION_FILE_BYTES} bytes"
            ),
        ));
    }
    let val = parse_json_no_duplicate_keys(raw)
        .map_err(|e| ("INVALID_JSON".to_string(), format!("owner_delegation: {e}")))?;
    validate_delegation_bundle_value(&val)
}

/// Validate a parsed JSON `Value` as a [`ParsedDelegationBundle`].
pub fn validate_delegation_bundle_value(
    val: &Value,
) -> Result<ParsedDelegationBundle, (String, String)> {
    let Value::Object(obj) = val else {
        return Err((
            "INVALID_JSON".to_string(),
            "owner_delegation must be a JSON object".to_string(),
        ));
    };

    // Form A: single `layr0-delegation-v1` object directly.
    if obj.contains_key("version") {
        let serialized =
            serde_json::to_string(val).map_err(|e| ("INVALID_JSON".to_string(), e.to_string()))?;
        let leaf_val = parse_delegation_v1_json_value(&serialized)
            .map_err(|e| (e.code.as_str().to_string(), e.message))?;
        validate_delegation_v1(&leaf_val).map_err(|e| (e.code.as_str().to_string(), e.message))?;
        return Ok(ParsedDelegationBundle {
            leaf: leaf_val,
            parents: Vec::new(),
        });
    }

    // Form B: `{ "leaf": ..., "parents"?: [...] }` bundle (strict allowlist).
    if let Some(unknown) = obj
        .keys()
        .find(|k| !ALLOWED_BUNDLE_KEYS.contains(&k.as_str()))
    {
        return Err((
            "UNKNOWN_FIELD".to_string(),
            format!("unknown field '{unknown}' in owner_delegation bundle (fail-closed)"),
        ));
    }
    let Some(raw_leaf) = obj.get("leaf") else {
        return Err((
            "INVALID_JSON".to_string(),
            "owner_delegation bundle missing required 'leaf' field".to_string(),
        ));
    };
    let leaf_str =
        serde_json::to_string(raw_leaf).map_err(|e| ("INVALID_JSON".to_string(), e.to_string()))?;
    let leaf_val = parse_delegation_v1_json_value(&leaf_str)
        .map_err(|e| (e.code.as_str().to_string(), e.message))?;
    validate_delegation_v1(&leaf_val).map_err(|e| (e.code.as_str().to_string(), e.message))?;

    let mut parents = Vec::new();
    if let Some(raw_parents) = obj.get("parents") {
        let Some(arr) = raw_parents.as_array() else {
            return Err((
                "INVALID_JSON".to_string(),
                "owner_delegation.parents must be a JSON array".to_string(),
            ));
        };
        if arr.len() > MAX_PARENT_CANDIDATES_V1 {
            return Err((
                "TOO_MANY_PARENT_PROOFS".to_string(),
                format!(
                    "owner_delegation.parents length ({}) exceeds maximum {MAX_PARENT_CANDIDATES_V1}",
                    arr.len()
                ),
            ));
        }
        for item in arr {
            let s = serde_json::to_string(item)
                .map_err(|e| ("INVALID_JSON".to_string(), e.to_string()))?;
            let pval = parse_delegation_v1_json_value(&s)
                .map_err(|e| (e.code.as_str().to_string(), e.message))?;
            validate_delegation_v1(&pval).map_err(|e| (e.code.as_str().to_string(), e.message))?;
            parents.push(pval);
        }
    }

    let bundle = ParsedDelegationBundle {
        leaf: leaf_val,
        parents,
    };
    let encoded_len = serde_json::to_vec(&bundle.to_json_value())
        .map_err(|e| ("INVALID_JSON".to_string(), e.to_string()))?
        .len();
    if encoded_len as u64 > MAX_OWNER_DELEGATION_FILE_BYTES {
        return Err((
            "RECORD_TOO_LARGE".to_string(),
            format!(
                "owner_delegation bundle ({encoded_len} bytes) exceeds maximum {MAX_OWNER_DELEGATION_FILE_BYTES} bytes"
            ),
        ));
    }
    Ok(bundle)
}

/// Strictly parse & validate a raw `layr0-approval-v1` JSON string (`<= 32 KiB`,
/// no duplicate keys, no unknown fields, ML-DSA-65 only).
pub fn parse_strict_approval_json(raw: &str) -> Result<Value, (String, String)> {
    let val =
        parse_approval_v1_json_value(raw).map_err(|e| (e.code.as_str().to_string(), e.message))?;
    validate_approval_v1(&val).map_err(|e| (e.code.as_str().to_string(), e.message))?;
    Ok(val)
}

/// Read-only check whether `<state_dir>/owner_delegation.json` exists as a regular non-symlink file.
pub fn has_local_owner_delegation(state_dir: &Path) -> bool {
    fs::symlink_metadata(state_dir.join(OWNER_DELEGATION_FILENAME))
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

/// Read and strictly validate the operator-provisioned `<state_dir>/owner_delegation.json`
/// (STRICTLY read-only — agent custody never writes or mints owner delegations).
///
/// Returns `Ok(None)` when the file does not exist; fails closed on symlinks, FIFOs,
/// invalid JSON, oversize file, duplicate keys, unknown fields, or malformed records.
pub fn load_local_owner_delegation(
    state_dir: &Path,
) -> Result<Option<ParsedDelegationBundle>, (String, String)> {
    let path = state_dir.join(OWNER_DELEGATION_FILENAME);
    match fs::symlink_metadata(&path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err((
                "OWNER_DELEGATION_READ_FAILED".to_string(),
                format!(
                    "owner_delegation '{}' is not a regular file",
                    path.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err((
                "OWNER_DELEGATION_READ_FAILED".to_string(),
                format!("owner_delegation '{}': {e}", path.display()),
            ));
        }
    }
    let raw = read_bounded_utf8(&path, MAX_OWNER_DELEGATION_FILE_BYTES, "owner_delegation")
        .map_err(|msg| {
            let code = if msg.starts_with("RECORD_TOO_LARGE:") {
                "RECORD_TOO_LARGE"
            } else {
                "OWNER_DELEGATION_READ_FAILED"
            };
            (code.to_string(), msg)
        })?;
    parse_delegation_bundle_json(&raw).map(Some)
}

/// Zero-network structural, window, attenuation, self-delegation, and trusted-root
/// pre-filter for a `layr0-delegation-v1` chain (P1-3, P2-4).
///
/// MUST run BEFORE any remote `did:webvh` HTTP fetch so malformed, expired,
/// cycle/deep, wrong-subject, self-delegated, or untrusted-root chains NEVER
/// trigger outbound network requests, and only the `<= 4` issuers actually on
/// the chain path are resolved.
pub fn prefilter_delegation_chain_for_resolution(
    leaf_val: &Value,
    parent_vals: &[Value],
    trusted_roots: &HashSet<String>,
    expected_subject: Option<&str>,
    now_unix_secs: u64,
    clock_skew_secs: Option<u64>,
) -> Result<PrefilteredChain, (String, String)> {
    let skew = clock_skew_secs.unwrap_or(0);
    if skew > MAX_CLOCK_SKEW_SECS_V1 {
        return Err((
            "INVALID_CLOCK_SKEW".to_string(),
            format!("clock_skew_secs must be an integer in [0, {MAX_CLOCK_SKEW_SECS_V1}]"),
        ));
    }
    if parent_vals.len() > MAX_PARENT_CANDIDATES_V1 {
        return Err((
            "TOO_MANY_PARENT_PROOFS".to_string(),
            format!(
                "parents array length ({}) exceeds maximum {MAX_PARENT_CANDIDATES_V1}",
                parent_vals.len()
            ),
        ));
    }

    let leaf =
        validate_delegation_v1(leaf_val).map_err(|e| (e.code.as_str().to_string(), e.message))?;

    if let Some(expected) = expected_subject {
        if leaf.payload.subject != expected {
            return Err((
                "SUBJECT_MISMATCH".to_string(),
                format!(
                    "leaf subject '{}' does not match expected '{expected}'",
                    leaf.payload.subject
                ),
            ));
        }
    }

    let mut parent_map: HashMap<String, DelegationRecordV1> =
        HashMap::with_capacity(parent_vals.len());
    for raw_p in parent_vals {
        let rec =
            validate_delegation_v1(raw_p).map_err(|e| (e.code.as_str().to_string(), e.message))?;
        let digest = compute_delegation_digest_v1(&rec);
        if parent_map.contains_key(&digest) {
            return Err((
                "DUPLICATE_PARENT_PROOF".to_string(),
                format!("duplicate parent delegation digest '{digest}' in parent store"),
            ));
        }
        parent_map.insert(digest, rec);
    }

    let mut chain: Vec<DelegationRecordV1> = Vec::with_capacity(MAX_DELEGATION_DEPTH_V1);
    let mut visited: HashSet<String> = HashSet::with_capacity(MAX_DELEGATION_DEPTH_V1);
    let mut path_issuer_dids: Vec<String> = Vec::with_capacity(MAX_DELEGATION_DEPTH_V1);
    let mut seen_issuers: HashSet<String> = HashSet::with_capacity(MAX_DELEGATION_DEPTH_V1);
    let leaf_digest = compute_delegation_digest_v1(&leaf);
    let subject_did = leaf.payload.subject.clone();

    let mut current = leaf;
    loop {
        let p = &current.payload;
        // P1-3: forbid self-delegation on every hop.
        if p.issuer == p.subject {
            return Err((
                "SELF_DELEGATION_FORBIDDEN".to_string(),
                format!(
                    "delegation '{}' issuer '{}' must not equal subject (self-delegation forbidden)",
                    p.id, p.issuer
                ),
            ));
        }
        // Check validity window before any network fetch.
        if p.not_before.saturating_sub(now_unix_secs) > skew {
            return Err((
                "NOT_YET_VALID".to_string(),
                format!(
                    "delegation '{}' not valid before {} (now={now_unix_secs}, skew={skew}s)",
                    p.id, p.not_before
                ),
            ));
        }
        if now_unix_secs.saturating_sub(p.expires_at) > skew {
            return Err((
                "EXPIRED".to_string(),
                format!(
                    "delegation '{}' expired at {} (now={now_unix_secs}, skew={skew}s)",
                    p.id, p.expires_at
                ),
            ));
        }

        let current_digest = compute_delegation_digest_v1(&current);
        if !visited.insert(current_digest.clone()) {
            return Err((
                "CYCLE_DETECTED".to_string(),
                format!("cycle detected in delegation prf chain at digest '{current_digest}'"),
            ));
        }
        if seen_issuers.insert(p.issuer.clone()) {
            path_issuer_dids.push(p.issuer.clone());
        }

        let prf = p.prf.clone();
        chain.push(current);
        let current_ref = &chain[chain.len() - 1];

        let Some(prf) = prf else {
            let root_owner = &current_ref.payload.issuer;
            // P1-3: forbid multi-hop cycle back to subject as root owner.
            if root_owner == &subject_did {
                return Err((
                    "SELF_DELEGATION_FORBIDDEN".to_string(),
                    format!(
                        "delegation chain root owner '{root_owner}' must not equal leaf subject '{subject_did}'"
                    ),
                ));
            }
            // P2-4: enforce trusted root membership BEFORE any remote did:webvh fetch!
            if !trusted_roots.contains(root_owner) {
                return Err((
                    "UNTRUSTED_ROOT".to_string(),
                    format!("root delegation issuer '{root_owner}' is not in trusted_roots"),
                ));
            }
            return Ok(PrefilteredChain {
                leaf_digest,
                root_owner_did: root_owner.clone(),
                subject_did,
                path_issuer_dids,
            });
        };

        if visited.contains(&prf) {
            return Err((
                "CYCLE_DETECTED".to_string(),
                format!(
                    "cycle detected: delegation '{}' references already-visited prf '{prf}'",
                    current_ref.payload.id
                ),
            ));
        }
        if chain.len() >= MAX_DELEGATION_DEPTH_V1 {
            return Err((
                "CHAIN_TOO_DEEP".to_string(),
                format!("delegation chain exceeds maximum depth {MAX_DELEGATION_DEPTH_V1}"),
            ));
        }
        let Some(parent) = parent_map.get(&prf).cloned() else {
            return Err((
                "MISSING_PARENT_PROOF".to_string(),
                format!("missing parent delegation for prf '{prf}'"),
            ));
        };
        let actual_parent_digest = compute_delegation_digest_v1(&parent);
        if visited.contains(&actual_parent_digest) {
            return Err((
                "CYCLE_DETECTED".to_string(),
                format!(
                    "cycle detected: parent store for prf '{prf}' resolves to already-visited delegation '{actual_parent_digest}'"
                ),
            ));
        }
        if !bool::from(actual_parent_digest.as_bytes().ct_eq(prf.as_bytes())) {
            return Err((
                "PARENT_DIGEST_MISMATCH".to_string(),
                format!("parent delegation digest mismatch for prf '{prf}'"),
            ));
        }

        let child = &current_ref.payload;
        let par = &parent.payload;
        if child.issuer != par.subject {
            return Err((
                "BROKEN_CHAIN".to_string(),
                format!(
                    "broken delegation chain: child.issuer '{}' != parent.subject '{}'",
                    child.issuer, par.subject
                ),
            ));
        }
        if child.not_before < par.not_before || child.expires_at > par.expires_at {
            return Err((
                "WINDOW_ATTENUATION_VIOLATION".to_string(),
                format!(
                    "child time window [{}, {}] widens parent window [{}, {}]",
                    child.not_before, child.expires_at, par.not_before, par.expires_at
                ),
            ));
        }
        if !are_scopes_attenuated_v1(&child.scopes, &par.scopes) {
            return Err((
                "SCOPE_ATTENUATION_VIOLATION".to_string(),
                format!(
                    "child delegation '{}' widens scopes beyond parent '{}'",
                    child.id, par.id
                ),
            ));
        }
        current = parent;
    }
}

/// Zero-network structural, binding, self-delegation, and time-window pre-filter for
/// a `layr0-approval-v1` record against a [`PrefilteredChain`] (P1-3, P2-4).
#[allow(clippy::too_many_arguments)]
pub fn prefilter_approval_for_resolution(
    approval_val: &Value,
    chain: &PrefilteredChain,
    expected_action_kind: &str,
    expected_action_digest: &str,
    expected_agent_did: Option<&str>,
    now_unix_secs: u64,
    clock_skew_secs: Option<u64>,
) -> Result<(), (String, String)> {
    let skew = clock_skew_secs.unwrap_or(0);
    if skew > MAX_CLOCK_SKEW_SECS_V1 {
        return Err((
            "INVALID_CLOCK_SKEW".to_string(),
            format!("clock_skew_secs must be an integer in [0, {MAX_CLOCK_SKEW_SECS_V1}]"),
        ));
    }
    let rec =
        validate_approval_v1(approval_val).map_err(|e| (e.code.as_str().to_string(), e.message))?;
    let a = &rec.payload;

    if a.owner_did == a.agent_did {
        return Err((
            "SELF_DELEGATION_FORBIDDEN".to_string(),
            format!(
                "approval.owner_did '{}' must not equal approval.agent_did (self-approval forbidden)",
                a.owner_did
            ),
        ));
    }
    if a.owner_did != chain.root_owner_did {
        return Err((
            "OWNER_DID_MISMATCH".to_string(),
            format!(
                "approval.owner_did '{}' does not match delegation root owner '{}'",
                a.owner_did, chain.root_owner_did
            ),
        ));
    }
    if a.agent_did != chain.subject_did {
        return Err((
            "AGENT_DID_MISMATCH".to_string(),
            format!(
                "approval.agent_did '{}' does not match delegation subject '{}'",
                a.agent_did, chain.subject_did
            ),
        ));
    }
    if let Some(expected) = expected_agent_did {
        if a.agent_did != expected {
            return Err((
                "AGENT_DID_MISMATCH".to_string(),
                format!(
                    "approval.agent_did '{}' does not match expected agent '{expected}'",
                    a.agent_did
                ),
            ));
        }
    }
    if !bool::from(
        a.delegation_digest
            .as_bytes()
            .ct_eq(chain.leaf_digest.as_bytes()),
    ) {
        return Err((
            "DELEGATION_DIGEST_MISMATCH".to_string(),
            "approval.delegation_digest does not match leaf delegation digest".to_string(),
        ));
    }
    if a.action_kind != expected_action_kind {
        return Err((
            "ACTION_KIND_MISMATCH".to_string(),
            format!(
                "approval.action_kind '{}' does not match expected '{expected_action_kind}'",
                a.action_kind
            ),
        ));
    }
    if !bool::from(
        a.action_digest
            .as_bytes()
            .ct_eq(expected_action_digest.as_bytes()),
    ) {
        return Err((
            "ACTION_DIGEST_MISMATCH".to_string(),
            "approval.action_digest does not match expected canonical action digest".to_string(),
        ));
    }
    if a.issued_at.saturating_sub(now_unix_secs) > skew {
        return Err((
            "NOT_YET_VALID".to_string(),
            format!(
                "approval '{}' not valid before {} (now={now_unix_secs}, skew={skew}s)",
                a.id, a.issued_at
            ),
        ));
    }
    if now_unix_secs.saturating_sub(a.expires_at) > skew {
        return Err((
            "EXPIRED".to_string(),
            format!(
                "approval '{}' expired at {} (now={now_unix_secs}, skew={skew}s)",
                a.id, a.expires_at
            ),
        ));
    }
    Ok(())
}

/// Strictly derive and verify the inbound approval binding context from `decoded.inner_payload`
/// and the local daemon's own DID (P0-1).
///
/// Security invariants:
/// - `expected_action_digest` is ALWAYS computed from `decoded.inner_payload` (never from an
///   unbound peer sidecar `action_payload`!). If `decoded.action_payload` is present, its
///   canonical JCS digest MUST equal the JCS digest of `decoded.inner_payload` JSON or we fail
///   closed with `ACTION_PAYLOAD_MISMATCH`.
/// - For `action_kind == "relay:message"`, `bound_resource` is ALWAYS forced to `local_did`;
///   any diverging peer-supplied `action_resource` fails closed (`ACTION_RESOURCE_MISMATCH`).
/// - For structured JSON actions (`action_kind != "relay:message"`), `amount_minor`, `currency`,
///   and `resource` are extracted STRICTLY from the canonical `inner_payload` JSON object; any
///   diverging peer-supplied sidecar value fails closed (`ACTION_PAYLOAD_MISMATCH`).
pub fn bind_inbound_approval_context(
    decoded: &DecodedAuthorizedMessage,
    local_did: &str,
) -> Result<BoundInboundApprovalContext, (String, String)> {
    let action_kind = decoded
        .action_kind
        .as_deref()
        .unwrap_or("relay:message")
        .to_string();

    let Some(ref inner_text) = decoded.inner_text else {
        return Err((
            "ACTION_PAYLOAD_MISMATCH".to_string(),
            "owner_approval on non-UTF-8 binary payload cannot be cryptographically bound"
                .to_string(),
        ));
    };

    if action_kind == "relay:message" {
        if let Some(ref sidecar_res) = decoded.action_resource {
            if sidecar_res != local_did {
                return Err((
                    "ACTION_RESOURCE_MISMATCH".to_string(),
                    format!(
                        "relay:message action_resource '{}' does not match local recipient DID '{local_did}'",
                        sidecar_res
                    ),
                ));
            }
        }
        if decoded.action_amount_minor.is_some() || decoded.action_currency.is_some() {
            return Err((
                "ACTION_PAYLOAD_MISMATCH".to_string(),
                "relay:message must not carry unbound monetary sidecar fields".to_string(),
            ));
        }

        let expected_action_digest = if let Some(ref sidecar_payload) = decoded.action_payload {
            let inner_json = parse_json_no_duplicate_keys(inner_text).map_err(|_| {
                (
                    "ACTION_PAYLOAD_MISMATCH".to_string(),
                    "sidecar action_payload requires inner message payload to be identical JSON"
                        .to_string(),
                )
            })?;
            let inner_digest = compute_action_digest_v1(&inner_json)
                .map_err(|e| ("INVALID_DIGEST".to_string(), e.to_string()))?;
            let sidecar_digest = compute_action_digest_v1(sidecar_payload)
                .map_err(|e| ("INVALID_DIGEST".to_string(), e.to_string()))?;
            if !bool::from(inner_digest.as_bytes().ct_eq(sidecar_digest.as_bytes())) {
                return Err((
                    "ACTION_PAYLOAD_MISMATCH".to_string(),
                    "sidecar action_payload digest does not match inner message payload"
                        .to_string(),
                ));
            }
            inner_digest
        } else {
            compute_action_digest_v1(&Value::String(inner_text.clone()))
                .map_err(|e| ("INVALID_DIGEST".to_string(), e.to_string()))?
        };

        return Ok(BoundInboundApprovalContext {
            action_kind,
            expected_action_digest,
            bound_resource: Some(local_did.to_string()),
            bound_amount_minor: None,
            bound_currency: None,
        });
    }

    // Structured action (e.g. `deal:commit`, `payment:authorize`): inner message payload MUST
    // parse cleanly as strict JSON without duplicate keys and carry the canonical action payload!
    let inner_json = parse_json_no_duplicate_keys(inner_text).map_err(|_| {
        (
            "ACTION_PAYLOAD_MISMATCH".to_string(),
            format!(
                "action_kind '{action_kind}' requires inner message payload to be canonical JSON matching the approved action"
            ),
        )
    })?;
    let expected_action_digest = compute_action_digest_v1(&inner_json)
        .map_err(|e| ("INVALID_DIGEST".to_string(), e.to_string()))?;

    // If a sidecar `action_payload` was attached, it MUST be canonically identical to `inner_json`!
    if let Some(ref sidecar_payload) = decoded.action_payload {
        let sidecar_digest = compute_action_digest_v1(sidecar_payload)
            .map_err(|e| ("INVALID_DIGEST".to_string(), e.to_string()))?;
        if !bool::from(
            expected_action_digest
                .as_bytes()
                .ct_eq(sidecar_digest.as_bytes()),
        ) {
            return Err((
                "ACTION_PAYLOAD_MISMATCH".to_string(),
                "sidecar action_payload digest does not match inner message payload (possible approval transplant)"
                    .to_string(),
            ));
        }
    }

    // Extract resource, amount_minor, currency STRICTLY from the verified `inner_json` object,
    // and reject any peer-supplied sidecar field that diverges from `inner_json`!
    let inner_obj = inner_json.as_object();
    let bound_amount_minor = match inner_obj.and_then(|o| o.get("amount_minor")) {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64() {
            Some(n) => Some(n),
            None => {
                return Err((
                    "ACTION_PAYLOAD_MISMATCH".to_string(),
                    "inner action payload 'amount_minor' must be a non-negative integer"
                        .to_string(),
                ));
            }
        },
    };
    let bound_currency = match inner_obj.and_then(|o| o.get("currency")) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err((
                "ACTION_PAYLOAD_MISMATCH".to_string(),
                "inner action payload 'currency' must be a string".to_string(),
            ));
        }
    };
    let bound_resource = match inner_obj.and_then(|o| o.get("resource")) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err((
                "ACTION_PAYLOAD_MISMATCH".to_string(),
                "inner action payload 'resource' must be a string".to_string(),
            ));
        }
    };

    if let Some(sidecar_amt) = decoded.action_amount_minor {
        if bound_amount_minor != Some(sidecar_amt) {
            return Err((
                "ACTION_PAYLOAD_MISMATCH".to_string(),
                "sidecar action_amount_minor does not match inner action payload amount_minor"
                    .to_string(),
            ));
        }
    }
    if let Some(ref sidecar_cur) = decoded.action_currency {
        if bound_currency.as_deref() != Some(sidecar_cur.as_str()) {
            return Err((
                "ACTION_PAYLOAD_MISMATCH".to_string(),
                "sidecar action_currency does not match inner action payload currency".to_string(),
            ));
        }
    }
    if let Some(ref sidecar_res) = decoded.action_resource {
        if bound_resource.as_deref() != Some(sidecar_res.as_str()) {
            return Err((
                "ACTION_RESOURCE_MISMATCH".to_string(),
                "sidecar action_resource does not match inner action payload resource".to_string(),
            ));
        }
    }

    Ok(BoundInboundApprovalContext {
        action_kind,
        expected_action_digest,
        bound_resource,
        bound_amount_minor,
        bound_currency,
    })
}

/// Verify a single raw `did.jsonl` string (bounded by `MAX_DID_LOG_BYTES`), returning
/// the verified [`VerifiedDidLog`] (active OR deactivated).
pub fn parse_and_verify_did_log_str(
    jsonl: &str,
    wall_now: i64,
    label: &str,
) -> Result<VerifiedDidLog, String> {
    if jsonl.len() as u64 > MAX_DID_LOG_BYTES {
        return Err(format!(
            "RECORD_TOO_LARGE: {label} exceeds maximum {MAX_DID_LOG_BYTES} bytes"
        ));
    }
    let first = jsonl
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| format!("{label} is empty"))?;
    let first_val =
        parse_json_no_duplicate_keys(first).map_err(|e| format!("{label}: invalid JSON: {e}"))?;
    let did = first_val
        .get("state")
        .and_then(|s| s.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{label} missing state.id"))?;
    verify_did_log(did, jsonl, None, wall_now).map_err(|e| format!("{label}: {e}"))
}

/// Load operator-provisioned verified `did.jsonl` logs from `<state_dir>/did_logs/`
/// (if present). Enforces BOTH a total scanned-entry cap AND a `.jsonl` count cap
/// INSIDE the `read_dir` loop, skips/rejects symlinks via `file_type()` (no link
/// following), and fails closed on duplicate active logs while ensuring deactivated
/// logs ALWAYS win (P2-2).
pub fn load_local_did_logs(state_dir: &Path, wall_now: i64) -> Result<Vec<VerifiedDidLog>, String> {
    let dir = state_dir.join(DID_LOGS_DIRNAME);
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(format!("{} is not a real directory", dir.display()));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("stat {}: {e}", dir.display())),
    }

    let mut paths = Vec::new();
    let mut scanned = 0usize;
    for entry in fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
        scanned += 1;
        if scanned > MAX_LOCAL_DID_LOG_DIR_SCAN_ENTRIES {
            return Err(format!(
                "{} exceeds maximum {MAX_LOCAL_DID_LOG_DIR_SCAN_ENTRIES} scanned directory entries",
                dir.display()
            ));
        }
        let entry = entry.map_err(|e| format!("read_dir entry {}: {e}", dir.display()))?;
        let ftype = entry
            .file_type()
            .map_err(|e| format!("file_type {}: {e}", entry.path().display()))?;
        let path = entry.path();
        if !path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
        {
            continue;
        }
        if !ftype.is_file() {
            return Err(format!(
                "local did log '{}' is not a regular file (symlinks/FIFOs forbidden)",
                path.display()
            ));
        }
        if paths.len() >= MAX_LOCAL_DID_LOG_FILES {
            return Err(format!(
                "{} exceeds maximum {MAX_LOCAL_DID_LOG_FILES} .jsonl files",
                dir.display()
            ));
        }
        paths.push(path);
    }
    paths.sort();

    let mut by_did: HashMap<String, VerifiedDidLog> = HashMap::new();
    for path in paths {
        let raw = read_bounded_utf8(&path, MAX_DID_LOG_BYTES, "local did log")?;
        let log = parse_and_verify_did_log_str(&raw, wall_now, &path.display().to_string())?;
        let did = log.did().to_string();
        if let Some(existing) = by_did.get(&did) {
            if log.is_deactivated() && !existing.is_deactivated() {
                by_did.insert(did, log);
            } else if !log.is_deactivated() && existing.is_deactivated() {
                // Deactivated log ALWAYS wins.
            } else {
                return Err(format!(
                    "duplicate local did_log entries for DID '{did}' in {}",
                    dir.display()
                ));
            }
        } else {
            by_did.insert(did, log);
        }
    }
    Ok(by_did.into_values().collect())
}

/// Merge operator local `VerifiedDidLog`s, live-fetched `VerifiedDidLog`s, and (only when
/// `allow_inline_did_logs == true`) caller-supplied inline `did_logs` (P1-1).
///
/// Strict security precedence per DID:
/// 1. If `allow_inline_did_logs == false` and `!inline_raw.is_empty()` -> reject with
///    `INLINE_DID_LOGS_DISABLED`.
/// 2. Duplicate inline logs for the same DID are rejected outright.
/// 3. **Deactivated ALWAYS wins** across ALL sources (operator local, live fetch, inline).
/// 4. Among active logs: **operator local > live fetched > inline fallback**. A stale
///    caller-supplied inline genesis snapshot can NEVER override a live-fetched log!
pub fn merge_verified_did_logs_with_live(
    local_logs: Vec<VerifiedDidLog>,
    live_logs: Vec<VerifiedDidLog>,
    inline_raw: &[String],
    allow_inline_did_logs: bool,
    wall_now: i64,
) -> Result<Vec<VerifiedDidLog>, (String, String)> {
    if !inline_raw.is_empty() && !allow_inline_did_logs {
        return Err((
            "INLINE_DID_LOGS_DISABLED".to_string(),
            "caller-supplied inline did_logs are disabled by daemon policy (set allow_inline_did_logs=true only for explicit offline testing)"
                .to_string(),
        ));
    }
    if inline_raw.len() > MAX_INLINE_DID_LOGS {
        return Err((
            "INVALID_DID_LOG".to_string(),
            format!(
                "at most {MAX_INLINE_DID_LOGS} inline did_logs are accepted, got {}",
                inline_raw.len()
            ),
        ));
    }

    let mut merged: HashMap<String, VerifiedDidLog> = HashMap::new();
    for log in local_logs {
        merged.insert(log.did().to_string(), log);
    }

    // Live-fetched logs: deactivated ALWAYS wins; otherwise fills any DID not pinned locally.
    for log in live_logs {
        let did = log.did().to_string();
        match merged.get(&did) {
            Some(existing) if existing.is_deactivated() => {}
            Some(_) if log.is_deactivated() => {
                merged.insert(did, log);
            }
            Some(_) => {
                // Local operator pin remains authoritative if active and live is also active.
            }
            None => {
                merged.insert(did, log);
            }
        }
    }

    // Inline fallback (only reachable when allow_inline_did_logs == true):
    // NEVER overrides an active live or local log, while a deactivation proof still wins!
    let mut seen_inline_dids = HashSet::new();
    for (idx, raw) in inline_raw.iter().enumerate() {
        let log = parse_and_verify_did_log_str(raw, wall_now, &format!("did_logs[{idx}]"))
            .map_err(|e| ("INVALID_DID_LOG".to_string(), e))?;
        let did = log.did().to_string();
        if !seen_inline_dids.insert(did.clone()) {
            return Err((
                "INVALID_DID_LOG".to_string(),
                format!(
                    "duplicate inline did_log entries for DID '{did}' (supply at most one log per DID)"
                ),
            ));
        }
        match merged.get(&did) {
            Some(existing) if existing.is_deactivated() => {}
            Some(_) if log.is_deactivated() => {
                // Deactivation proof ALWAYS wins.
                merged.insert(did, log);
            }
            Some(_) => {
                // Operator local or live-fetched log ALWAYS overrides stale inline snapshot!
            }
            None => {
                merged.insert(did, log);
            }
        }
    }

    Ok(merged.into_values().collect())
}

/// Build an outbound `layr0-authorized-message-v1` JSON envelope carrying an application
/// payload plus a validated `layr0-delegation-v1` bundle (and optional `layr0-approval-v1`
/// + optional bound action metadata).
#[allow(clippy::too_many_arguments)]
pub fn encode_authorized_message_v1(
    payload: &[u8],
    delegation: &ParsedDelegationBundle,
    approval: Option<&Value>,
    action_kind: Option<&str>,
    action_payload_json: Option<&str>,
    action_resource: Option<&str>,
    action_amount_minor: Option<u64>,
    action_currency: Option<&str>,
) -> Result<Vec<u8>, (String, String)> {
    let mut obj = Map::new();
    obj.insert(
        "layr0_envelope".to_string(),
        Value::String(AUTHORIZED_MESSAGE_ENVELOPE_V1.to_string()),
    );
    match std::str::from_utf8(payload) {
        Ok(text) => {
            obj.insert("message".to_string(), Value::String(text.to_string()));
        }
        Err(_) => {
            obj.insert(
                "message_b64".to_string(),
                Value::String(BASE64_STANDARD.encode(payload)),
            );
        }
    }
    obj.insert("owner_delegation".to_string(), delegation.to_json_value());
    if let Some(appr) = approval {
        obj.insert("owner_approval".to_string(), appr.clone());
    }
    if let Some(kind) = action_kind {
        obj.insert("action_kind".to_string(), Value::String(kind.to_string()));
    }
    if let Some(ap_raw) = action_payload_json {
        if ap_raw.len() as u64 > MAX_ACTION_PAYLOAD_BYTES {
            return Err((
                "RECORD_TOO_LARGE".to_string(),
                format!("action_payload exceeds maximum {MAX_ACTION_PAYLOAD_BYTES} bytes"),
            ));
        }
        let ap_val = parse_json_no_duplicate_keys(ap_raw).map_err(|e| {
            (
                "INVALID_JSON".to_string(),
                format!("invalid action_payload JSON: {e}"),
            )
        })?;
        obj.insert("action_payload".to_string(), ap_val);
    }
    if let Some(res) = action_resource {
        obj.insert(
            "action_resource".to_string(),
            Value::String(res.to_string()),
        );
    }
    if let Some(amt) = action_amount_minor {
        obj.insert("action_amount_minor".to_string(), Value::from(amt));
    }
    if let Some(cur) = action_currency {
        obj.insert(
            "action_currency".to_string(),
            Value::String(cur.to_string()),
        );
    }

    let bytes = serde_json::to_vec(&Value::Object(obj))
        .map_err(|e| ("INVALID_JSON".to_string(), e.to_string()))?;
    if bytes.len() > MAX_AUTHORIZED_MESSAGE_BYTES {
        return Err((
            "RECORD_TOO_LARGE".to_string(),
            format!(
                "encoded authorized message ({} bytes) exceeds maximum {MAX_AUTHORIZED_MESSAGE_BYTES} bytes",
                bytes.len()
            ),
        ));
    }
    Ok(bytes)
}

/// Lightweight check for oversized inputs: returns `true` only if `text` starts with a JSON
/// object declaring `"layr0_envelope": "layr0-authorized-message-v1"` at the opening of the
/// top-level object (avoiding false-positive errors on large ordinary messages, P2-1).
fn prefix_declares_authorized_envelope(text: &str) -> bool {
    let rest = text.trim_start();
    let Some(rest) = rest.strip_prefix('{') else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix("\"layr0_envelope\"") else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix(':') else {
        return false;
    };
    let rest = rest.trim_start();
    rest.starts_with(&format!("\"{AUTHORIZED_MESSAGE_ENVELOPE_V1}\""))
}

/// Inspect an inbound decrypted message payload.
///
/// - Returns `Ok(None)` for ALL ordinary messages that do NOT declare top-level
///   `"layr0_envelope": "layr0-authorized-message-v1"` — including ordinary text,
///   arbitrary JSON, or malformed JSON that merely mentions that string (P2-1).
/// - Returns `Ok(Some(DecodedAuthorizedMessage))` when an actual authorized envelope
///   parses cleanly under strict fail-closed rules (bounded size, no duplicate keys,
///   allowlisted fields, valid record schemas).
/// - Returns `Err((code, message))` ONLY when a genuine top-level
///   `layr0-authorized-message-v1` envelope is oversized, has duplicate keys, smuggles
///   unknown fields (such as a forged `"owner_auth"`), or violates record caps.
pub fn try_decode_authorized_message_v1(
    raw: &[u8],
) -> Result<Option<DecodedAuthorizedMessage>, (String, String)> {
    let trimmed = match raw.iter().position(|b| !b.is_ascii_whitespace()) {
        Some(pos) if raw[pos] == b'{' => &raw[pos..],
        _ => return Ok(None),
    };
    let Ok(text) = std::str::from_utf8(trimmed) else {
        return Ok(None);
    };
    if !text.contains("\"layr0_envelope\"") {
        return Ok(None);
    }
    if raw.len() > MAX_AUTHORIZED_MESSAGE_BYTES {
        if prefix_declares_authorized_envelope(text) {
            return Err((
                "RECORD_TOO_LARGE".to_string(),
                format!(
                    "authorized message ({} bytes) exceeds maximum {MAX_AUTHORIZED_MESSAGE_BYTES} bytes",
                    raw.len()
                ),
            ));
        }
        return Ok(None);
    }

    // First check whether this is actually a JSON object declaring top-level
    // `"layr0_envelope": "layr0-authorized-message-v1"`. Non-JSON or ordinary JSON
    // messages that merely contain that substring elsewhere MUST pass through as `Ok(None)`!
    let Ok(probe) = serde_json::from_str::<Value>(text) else {
        return Ok(None);
    };
    let Some(probe_obj) = probe.as_object() else {
        return Ok(None);
    };
    if probe_obj.get("layr0_envelope").and_then(Value::as_str)
        != Some(AUTHORIZED_MESSAGE_ENVELOPE_V1)
    {
        return Ok(None);
    }

    // Confirmed top-level authorized envelope: now enforce strict duplicate-key rejection!
    let val = parse_json_no_duplicate_keys(text).map_err(|e| {
        (
            "INVALID_JSON".to_string(),
            format!("invalid authorized message JSON: {e}"),
        )
    })?;
    let Some(obj) = val.as_object() else {
        return Ok(None);
    };

    // Strict allowlist rejects any smuggled fields (e.g. attacker-forged "owner_auth").
    if let Some(unknown) = obj
        .keys()
        .find(|k| !ALLOWED_AUTHORIZED_ENVELOPE_KEYS.contains(&k.as_str()))
    {
        return Err((
            "UNKNOWN_FIELD".to_string(),
            format!("unknown field '{unknown}' in {AUTHORIZED_MESSAGE_ENVELOPE_V1} envelope"),
        ));
    }

    let (inner_payload, inner_text) = match (obj.get("message"), obj.get("message_b64")) {
        (Some(Value::String(s)), None) => (s.as_bytes().to_vec(), Some(s.clone())),
        (None, Some(Value::String(b64))) => {
            let bytes = BASE64_STANDARD.decode(b64.trim()).map_err(|e| {
                (
                    "INVALID_JSON".to_string(),
                    format!("invalid message_b64 in authorized envelope: {e}"),
                )
            })?;
            let text_opt = String::from_utf8(bytes.clone()).ok();
            (bytes, text_opt)
        }
        _ => {
            return Err((
                "INVALID_JSON".to_string(),
                "authorized envelope must contain exactly one of 'message' or 'message_b64'"
                    .to_string(),
            ));
        }
    };

    let Some(raw_dlg) = obj.get("owner_delegation") else {
        return Err((
            "INVALID_JSON".to_string(),
            "authorized envelope missing required 'owner_delegation'".to_string(),
        ));
    };
    let owner_delegation = validate_delegation_bundle_value(raw_dlg)?;

    let owner_approval = match obj.get("owner_approval") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = serde_json::to_string(v)
                .map_err(|e| ("INVALID_JSON".to_string(), e.to_string()))?;
            Some(parse_strict_approval_json(&s)?)
        }
    };

    let action_kind = match obj.get("action_kind") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err((
                "INVALID_ACTION_KIND".to_string(),
                "action_kind must be a string".to_string(),
            ));
        }
    };
    let action_payload = obj.get("action_payload").filter(|v| !v.is_null()).cloned();
    let action_resource = match obj.get("action_resource") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err((
                "INVALID_SCOPE".to_string(),
                "action_resource must be a string".to_string(),
            ));
        }
    };
    let action_amount_minor = match obj.get("action_amount_minor") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64() {
            Some(n) => Some(n),
            None => {
                return Err((
                    "INVALID_SCOPE".to_string(),
                    "action_amount_minor must be a non-negative integer".to_string(),
                ));
            }
        },
    };
    let action_currency = match obj.get("action_currency") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err((
                "INVALID_SCOPE".to_string(),
                "action_currency must be a string".to_string(),
            ));
        }
    };

    Ok(Some(DecodedAuthorizedMessage {
        inner_payload,
        inner_text,
        owner_delegation,
        owner_approval,
        action_kind,
        action_payload,
        action_resource,
        action_amount_minor,
        action_currency,
    }))
}

/// Format a [`DelegationScopeV1`] as JSON.
pub fn scope_summary_json(s: &DelegationScopeV1) -> Value {
    let mut v = json!({
        "capability": s.capability,
        "requires_approval": s.requires_approval,
    });
    let o = v.as_object_mut().expect("object literal");
    if let Some(a) = s.max_amount_minor {
        o.insert("max_amount_minor".into(), json!(a));
    }
    if let Some(c) = &s.currency {
        o.insert("currency".into(), json!(c));
    }
    if let Some(h) = s.max_per_hour {
        o.insert("max_per_hour".into(), json!(h));
    }
    if let Some(d) = s.max_per_day {
        o.insert("max_per_day".into(), json!(d));
    }
    v
}

/// Format a verified `layr0-delegation-v1` chain as a structured JSON summary.
pub fn delegation_summary_json(c: &VerifiedDelegationChainV1, now: u64) -> Value {
    json!({
        "valid": true,
        "version": "layr0-delegation-v1",
        "alg": "ML-DSA-65",
        "verified_at": now,
        "depth": c.depth(),
        "root_owner_did": c.root_owner_did(),
        "subject_did": c.subject_did(),
        "leaf_digest": c.leaf_digest(),
        "digests": c.digests(),
        "effective_not_before": c.effective_not_before(),
        "effective_expires_at": c.effective_expires_at(),
        "effective_scopes": c.effective_scopes().iter().map(scope_summary_json).collect::<Vec<_>>(),
    })
}

/// Format a verified `layr0-approval-v1` (with nonce consumed) as a structured JSON summary,
/// echoing any cryptographically bound action resource/monetary parameters (P0-1).
pub fn approval_summary_json(
    ok: &VerifiedOwnerApprovalV1<'_>,
    chain: &VerifiedDelegationChainV1,
    now: u64,
    bound_resource: Option<&str>,
    bound_amount_minor: Option<u64>,
    bound_currency: Option<&str>,
) -> Value {
    let mut v = json!({
        "valid": true,
        "version": "layr0-approval-v1",
        "alg": "ML-DSA-65",
        "verified_at": now,
        "owner_did": ok.owner_did(),
        "agent_did": ok.agent_did(),
        "delegation_digest": ok.delegation_digest(),
        "action_kind": ok.action_kind(),
        "action_digest": ok.action_digest(),
        "nonce": ok.nonce(),
        "nonce_consumed": true,
        "matched_scope": scope_summary_json(ok.matched_scope()),
        "delegation": delegation_summary_json(chain, now),
    });
    let o = v.as_object_mut().expect("object literal");
    if let Some(res) = bound_resource {
        o.insert("bound_action_resource".into(), json!(res));
    }
    if let Some(amt) = bound_amount_minor {
        o.insert("bound_action_amount_minor".into(), json!(amt));
    }
    if let Some(cur) = bound_currency {
        o.insert("bound_action_currency".into(), json!(cur));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use layr0_core::identity::MlDsa65KeyPair;
    use layr0_sdk::delegation_v1::{sign_delegation_v1, UnsignedDelegationV1};
    use tempfile::TempDir;

    const OWNER_DID: &str =
        "did:webvh:Qmbepwb4VJJd9yv7td5hoHNeA3KjijdGbvepMMErtKtFa2:owner.example.com";
    const AGENT_DID: &str =
        "did:webvh:QmcrgdL6vWPAv8CrjWDm996VezrLJBfGQpRVckF2Aw2bMT:agents.example.com:bot1";

    fn sample_delegation() -> Value {
        let kp = MlDsa65KeyPair::from_seed(&[0x42; 32]).unwrap();
        sign_delegation_v1(
            &UnsignedDelegationV1 {
                id: "01JQX7W3K9M2N4P5Q6R7S8T9X1".into(),
                issuer: OWNER_DID.into(),
                subject: AGENT_DID.into(),
                scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
                not_before: 1_770_000_000,
                expires_at: 1_770_086_400,
                prf: None,
            },
            &kp,
            true,
        )
        .unwrap()
        .to_json_value()
    }

    #[test]
    fn authorized_message_roundtrip_and_plain_payload_passthrough_including_mention_string() {
        assert!(try_decode_authorized_message_v1(b"plain hello")
            .unwrap()
            .is_none());
        assert!(try_decode_authorized_message_v1(br#"{"hello":"world"}"#)
            .unwrap()
            .is_none());
        // P2-1: Ordinary legacy JSON/text merely mentioning the envelope string must pass through!
        assert!(try_decode_authorized_message_v1(
            br#"{"comment":"discussing layr0-authorized-message-v1 format"}"#
        )
        .unwrap()
        .is_none());
        assert!(try_decode_authorized_message_v1(
            br#"{not valid json mentioning "layr0_envelope" layr0-authorized-message-v1"#
        )
        .unwrap()
        .is_none());

        let leaf = sample_delegation();
        let bundle = ParsedDelegationBundle {
            leaf: leaf.clone(),
            parents: Vec::new(),
        };
        let encoded = encode_authorized_message_v1(
            b"hello authorized world",
            &bundle,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let decoded = try_decode_authorized_message_v1(&encoded)
            .unwrap()
            .expect("authorized envelope");
        assert_eq!(decoded.inner_payload, b"hello authorized world");
        assert_eq!(
            decoded.inner_text.as_deref(),
            Some("hello authorized world")
        );
        assert_eq!(decoded.owner_delegation.leaf, leaf);
        assert!(decoded.owner_approval.is_none());
    }

    #[test]
    fn authorized_message_rejects_smuggled_owner_auth_field() {
        let leaf = sample_delegation();
        let forged = json!({
            "layr0_envelope": AUTHORIZED_MESSAGE_ENVELOPE_V1,
            "message": "hi",
            "owner_delegation": leaf,
            "owner_auth": { "valid": true }
        });
        let raw = serde_json::to_vec(&forged).unwrap();
        let (code, _) = try_decode_authorized_message_v1(&raw).unwrap_err();
        assert_eq!(code, "UNKNOWN_FIELD");
    }

    #[test]
    fn delegation_bundle_enforces_parent_cap() {
        let leaf = sample_delegation();
        let parents: Vec<Value> = (0..17).map(|_| leaf.clone()).collect();
        let raw = serde_json::to_string(&json!({
            "leaf": leaf,
            "parents": parents,
        }))
        .unwrap();
        let (code, _) = parse_delegation_bundle_json(&raw).unwrap_err();
        assert_eq!(code, "TOO_MANY_PARENT_PROOFS");
    }

    #[test]
    fn prefilter_rejects_self_delegation_and_untrusted_root_before_network() {
        let kp = MlDsa65KeyPair::from_seed(&[0x99; 32]).unwrap();
        let self_dlg = sign_delegation_v1(
            &UnsignedDelegationV1 {
                id: "01JQX7W3K9M2N4P5Q6R7S8T9X2".into(),
                issuer: OWNER_DID.into(),
                subject: OWNER_DID.into(),
                scopes: vec![DelegationScopeV1::new("relay:message:*", false)],
                not_before: 1_770_000_000,
                expires_at: 1_770_086_400,
                prf: None,
            },
            &kp,
            true,
        )
        .unwrap()
        .to_json_value();

        let mut roots = HashSet::new();
        roots.insert(OWNER_DID.to_string());
        let (code, _) = prefilter_delegation_chain_for_resolution(
            &self_dlg,
            &[],
            &roots,
            None,
            1_770_000_100,
            None,
        )
        .unwrap_err();
        assert_eq!(code, "SELF_DELEGATION_FORBIDDEN");
    }

    #[cfg(unix)]
    #[test]
    fn local_did_logs_and_owner_delegation_reject_symlinks_and_dir_overflow() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target.json");
        fs::write(&target, "{}").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join(OWNER_DELEGATION_FILENAME)).unwrap();
        assert!(!has_local_owner_delegation(dir.path()));
        assert!(load_local_owner_delegation(dir.path()).is_err());

        let logs_dir = dir.path().join(DID_LOGS_DIRNAME);
        fs::create_dir_all(&logs_dir).unwrap();
        std::os::unix::fs::symlink(&target, logs_dir.join("evil.jsonl")).unwrap();
        assert!(load_local_did_logs(dir.path(), 1_770_000_000).is_err());

        // Bounded dir scan cap inside read_dir loop (P2-2).
        let dir2 = TempDir::new().unwrap();
        let logs_dir2 = dir2.path().join(DID_LOGS_DIRNAME);
        fs::create_dir_all(&logs_dir2).unwrap();
        for i in 0..=MAX_LOCAL_DID_LOG_DIR_SCAN_ENTRIES {
            fs::write(logs_dir2.join(format!("noise-{i}.txt")), b"").unwrap();
        }
        let err = load_local_did_logs(dir2.path(), 1_770_000_000).unwrap_err();
        assert!(err.contains("scanned directory entries"), "got: {err}");
    }
}
