//! `layr0 verify delegation-v1` / `layr0 verify approval-v1`: offline verification of
//! JSON `layr0-delegation-v1` chains and `layr0-approval-v1` owner approvals
//! (`docs/specs/layr0-delegation-approval-v1.md`).
//!
//! Issuer and owner keys come only from explicitly supplied sources: verified
//! `did:webvh` logs (`--did-log`, deactivated DIDs resolve to no keys) and/or pinned
//! raw ML-DSA-65 public keys (`--public-key DID=BASE64URL`). Trust roots are always
//! explicit (`--trusted-root`). Verification is pure ML-DSA-65; there is no
//! classical fallback.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};

use layr0_core::identity::{KeyIdMultihash, ML_DSA_65_PK_LEN};
use layr0_sdk::delegation_v1::{
    compute_action_digest_v1, parse_approval_v1_json_value, parse_delegation_v1_json_value,
    parse_webvh_did_v1, verify_delegation_chain, verify_owner_approval, DelegationParentsV1,
    DelegationScopeV1, DelegationV1KeyResolver, MlDsa65RawPublicKeyV1, StaticKeyResolverV1,
    VerifiedDelegationChainV1, VerifyDelegationChainV1Input, VerifyOwnerApprovalV1Input,
    WebvhKeyResolverV1, MAX_PARENT_CANDIDATES_V1, MAX_RECORD_JSON_BYTES_V1,
};
use layr0_sdk::jcs::parse_json_no_duplicate_keys;
use layr0_sdk::webvh::{verify_did_log, VerifiedDidLog};

/// Maximum size of an `--action-payload` file.
pub const MAX_ACTION_PAYLOAD_BYTES: u64 = 1024 * 1024;

/// Delegation chain inputs shared by both subcommands.
#[derive(Clone, Debug, Default)]
pub struct DelegationV1ChainSource {
    /// Leaf delegation JSON file.
    pub leaf: PathBuf,
    /// Parent delegation JSON files (`<= 16`).
    pub parents: Vec<PathBuf>,
    /// `did.jsonl` logs providing issuer / owner ML-DSA-65 keys.
    pub did_logs: Vec<PathBuf>,
    /// Pinned keys as `DID=BASE64URL(raw 1,952-byte ML-DSA-65 public key)`.
    pub public_keys: Vec<String>,
    /// Trusted root owner DIDs (at least one).
    pub trusted_roots: Vec<String>,
    /// Optional required leaf subject DID.
    pub expected_subject: Option<String>,
    /// Verification time (default: current wall clock).
    pub now_unix_secs: Option<u64>,
    /// Clock skew tolerance (`0..=300`).
    pub clock_skew_secs: Option<u64>,
}

/// `layr0 verify approval-v1` inputs.
#[derive(Clone, Debug, Default)]
pub struct VerifyApprovalV1Args {
    /// Approval JSON file.
    pub approval: PathBuf,
    /// Delegation chain the approval is bound to.
    pub chain: DelegationV1ChainSource,
    /// Required concrete action kind (e.g. `deal:commit`).
    pub action_kind: String,
    /// Expected action digest (lowercase hex). Exclusive with `action_payload`.
    pub action_digest: Option<String>,
    /// Canonical action payload JSON file; its JCS SHA-256 is the expected digest.
    pub action_payload: Option<PathBuf>,
    /// Optional required agent DID.
    pub expected_agent: Option<String>,
    /// Optional concrete action resource (mailbox, peer DID, ...).
    pub action_resource: Option<String>,
    /// Optional amount in minor units.
    pub action_amount_minor: Option<u64>,
    /// Optional ISO-4217 currency.
    pub action_currency: Option<String>,
    /// Already-consumed nonces (replay guard).
    pub used_nonces: Vec<String>,
}

/// Maximum size of a `--did-log` file (matches `verify::MAX_LIVE_DID_LOG_BYTES`).
pub const MAX_DID_LOG_BYTES: u64 = 1024 * 1024;

/// Read at most `max` bytes. Uses a single open handle with `take(max + 1)`, so there
/// is no stat-then-read TOCTOU window and FIFOs / pipes (which report `len() == 0`)
/// can never force an unbounded read. Oversize input is rejected, prefixed with
/// `too_large_code` (e.g. `RECORD_TOO_LARGE`) when given.
fn read_bounded(
    path: &Path,
    max: u64,
    what: &str,
    too_large_code: Option<&str>,
) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("{what} '{}': {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("{what} '{}': {e}", path.display()))?;
    if buf.len() as u64 > max {
        let prefix = too_large_code.map(|c| format!("{c}: ")).unwrap_or_default();
        return Err(format!(
            "{prefix}{what} '{}' exceeds maximum {max} bytes",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("{what} '{}': invalid UTF-8: {e}", path.display()))
}

fn read_delegation(path: &Path) -> Result<Value, String> {
    let raw = read_bounded(
        path,
        MAX_RECORD_JSON_BYTES_V1 as u64,
        "delegation",
        Some("RECORD_TOO_LARGE"),
    )?;
    parse_delegation_v1_json_value(&raw).map_err(|e| format!("{}: {e}", path.display()))
}

fn wall_clock_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

fn parse_pinned_key(spec: &str) -> Result<(String, MlDsa65RawPublicKeyV1), String> {
    let (did, b64) = spec
        .split_once('=')
        .ok_or_else(|| format!("--public-key '{spec}' must be DID=BASE64URL"))?;
    if parse_webvh_did_v1(did).is_none() {
        return Err(format!("--public-key DID '{did}' is not a valid did:webvh"));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(b64.trim())
        .map_err(|e| format!("--public-key for '{did}': invalid base64url: {e}"))?;
    let key: MlDsa65RawPublicKeyV1 = bytes.try_into().map_err(|b: Vec<u8>| {
        format!(
            "--public-key for '{did}' must decode to {ML_DSA_65_PK_LEN} bytes, got {}",
            b.len()
        )
    })?;
    Ok((did.to_string(), key))
}

fn load_did_log(path: &Path, now: u64) -> Result<VerifiedDidLog, String> {
    let jsonl = read_bounded(path, MAX_DID_LOG_BYTES, "did log", None)?;
    let first = jsonl
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| format!("did log '{}' is empty", path.display()))?;
    let first: Value = parse_json_no_duplicate_keys(first)
        .map_err(|e| format!("did log '{}': {e}", path.display()))?;
    let did = first
        .get("state")
        .and_then(|s| s.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("did log '{}' missing state.id", path.display()))?;
    let now = i64::try_from(now).map_err(|_| "now out of range".to_string())?;
    verify_did_log(did, &jsonl, None, now).map_err(|e| format!("did log '{}': {e}", path.display()))
}

/// Keys from pinned entries plus verified `did:webvh` logs. A DID with a verified
/// deactivated log resolves to no keys, even if a pinned key was supplied for it.
struct CombinedResolver<'a> {
    pinned: StaticKeyResolverV1,
    webvh: WebvhKeyResolverV1<'a>,
}

impl DelegationV1KeyResolver for CombinedResolver<'_> {
    fn resolve_keys(&self, did: &str, kid: Option<&KeyIdMultihash>) -> Vec<MlDsa65RawPublicKeyV1> {
        if self.webvh.is_deactivated(did) {
            return Vec::new();
        }
        let mut keys = self.pinned.resolve_keys(did, kid);
        keys.extend(self.webvh.resolve_keys(did, kid));
        keys
    }
}

struct LoadedChain {
    leaf: Value,
    parents: Vec<Value>,
    pinned: StaticKeyResolverV1,
    logs: Vec<VerifiedDidLog>,
    roots: HashSet<String>,
    now: u64,
}

fn load_chain(src: &DelegationV1ChainSource) -> Result<LoadedChain, String> {
    if src.trusted_roots.is_empty() {
        return Err("at least one --trusted-root DID is required".into());
    }
    if src.did_logs.is_empty() && src.public_keys.is_empty() {
        return Err("supply issuer keys via --did-log and/or --public-key".into());
    }
    if src.parents.len() > MAX_PARENT_CANDIDATES_V1 {
        return Err(format!(
            "at most {MAX_PARENT_CANDIDATES_V1} --parent records are accepted"
        ));
    }
    let now = src.now_unix_secs.unwrap_or_else(wall_clock_now);
    let leaf = read_delegation(&src.leaf)?;
    let parents = src
        .parents
        .iter()
        .map(|p| read_delegation(p))
        .collect::<Result<Vec<_>, _>>()?;
    let mut pinned = StaticKeyResolverV1::new();
    for spec in &src.public_keys {
        let (did, key) = parse_pinned_key(spec)?;
        pinned.insert(did, key);
    }
    let wall = wall_clock_now();
    let logs = src
        .did_logs
        .iter()
        .map(|p| load_did_log(p, wall))
        .collect::<Result<Vec<_>, _>>()?;
    let mut seen_dids = HashSet::new();
    for log in &logs {
        if !seen_dids.insert(log.did().to_string()) {
            return Err(format!(
                "duplicate --did-log entries for DID '{}' (supply exactly one log per DID)",
                log.did()
            ));
        }
    }
    Ok(LoadedChain {
        leaf,
        parents,
        pinned,
        logs,
        roots: src.trusted_roots.iter().cloned().collect(),
        now,
    })
}

fn verify_loaded(
    loaded: &LoadedChain,
    resolver: &dyn DelegationV1KeyResolver,
    src: &DelegationV1ChainSource,
) -> Result<VerifiedDelegationChainV1, String> {
    verify_delegation_chain(&VerifyDelegationChainV1Input {
        leaf: &loaded.leaf,
        parents: if loaded.parents.is_empty() {
            DelegationParentsV1::None
        } else {
            DelegationParentsV1::List(&loaded.parents)
        },
        resolve_issuer_key: resolver,
        trusted_roots: &loaded.roots,
        now_unix_secs: loaded.now,
        clock_skew_secs: src.clock_skew_secs,
        expected_subject: src.expected_subject.as_deref(),
    })
    .map_err(|e| e.to_string())
}

fn scope_json(s: &DelegationScopeV1) -> Value {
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

fn chain_summary(c: &VerifiedDelegationChainV1, now: u64) -> Value {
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
        "effective_scopes": c.effective_scopes().iter().map(scope_json).collect::<Vec<_>>(),
    })
}

/// Verify a `layr0-delegation-v1` chain; returns a JSON summary or `"CODE: message"`.
pub fn run_verify_delegation_v1(src: &DelegationV1ChainSource) -> Result<Value, String> {
    let loaded = load_chain(src)?;
    let resolver = CombinedResolver {
        pinned: loaded.pinned.clone(),
        webvh: WebvhKeyResolverV1::new(&loaded.logs),
    };
    let chain = verify_loaded(&loaded, &resolver, src)?;
    Ok(chain_summary(&chain, loaded.now))
}

/// Verify a `layr0-approval-v1` against its delegation chain; returns a JSON summary
/// or `"CODE: message"`.
pub fn run_verify_approval_v1(args: &VerifyApprovalV1Args) -> Result<Value, String> {
    let expected_digest = match (&args.action_digest, &args.action_payload) {
        (Some(d), None) => d.clone(),
        (None, Some(path)) => {
            let raw = read_bounded(path, MAX_ACTION_PAYLOAD_BYTES, "action payload", None)?;
            let payload = parse_json_no_duplicate_keys(&raw)
                .map_err(|e| format!("action payload '{}': {e}", path.display()))?;
            compute_action_digest_v1(&payload)
                .map_err(|e| format!("action payload '{}': {e}", path.display()))?
        }
        _ => return Err("supply exactly one of --action-digest or --action-payload".into()),
    };
    let raw_approval = read_bounded(
        &args.approval,
        MAX_RECORD_JSON_BYTES_V1 as u64,
        "approval",
        Some("RECORD_TOO_LARGE"),
    )?;
    let approval = parse_approval_v1_json_value(&raw_approval)
        .map_err(|e| format!("{}: {e}", args.approval.display()))?;

    let loaded = load_chain(&args.chain)?;
    let resolver = CombinedResolver {
        pinned: loaded.pinned.clone(),
        webvh: WebvhKeyResolverV1::new(&loaded.logs),
    };
    let chain = verify_loaded(&loaded, &resolver, &args.chain)?;
    let used: HashSet<String> = args.used_nonces.iter().cloned().collect();
    let ok = verify_owner_approval(&VerifyOwnerApprovalV1Input {
        approval: &approval,
        verified_delegation: &chain,
        resolve_owner_key: &resolver,
        expected_action_kind: &args.action_kind,
        expected_action_digest: &expected_digest,
        expected_agent_did: args.expected_agent.as_deref(),
        action_resource: args.action_resource.as_deref(),
        action_amount_minor: args.action_amount_minor,
        action_currency: args.action_currency.as_deref(),
        now_unix_secs: loaded.now,
        clock_skew_secs: args.chain.clock_skew_secs,
        used_nonces: &used,
    })
    .map_err(|e| e.to_string())?;
    Ok(json!({
        "valid": true,
        "version": "layr0-approval-v1",
        "alg": "ML-DSA-65",
        "verified_at": loaded.now,
        "owner_did": ok.owner_did(),
        "agent_did": ok.agent_did(),
        "delegation_digest": ok.delegation_digest(),
        "action_kind": ok.action_kind(),
        "action_digest": ok.action_digest(),
        "nonce": ok.nonce(),
        "nonce_note": "record this nonce atomically as consumed before executing the action",
        "matched_scope": scope_json(ok.matched_scope()),
        "delegation": chain_summary(&chain, loaded.now),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_key_spec_is_strict() {
        let did = "did:webvh:Qmbepwb4VJJd9yv7td5hoHNeA3KjijdGbvepMMErtKtFa2:owner.example.com";
        let key = URL_SAFE_NO_PAD.encode([7u8; ML_DSA_65_PK_LEN]);
        assert!(parse_pinned_key(&format!("{did}={key}")).is_ok());
        assert!(parse_pinned_key(did).is_err());
        assert!(parse_pinned_key(&format!("did:key:z6Mk={key}")).is_err());
        let short = URL_SAFE_NO_PAD.encode([7u8; 32]);
        assert!(parse_pinned_key(&format!("{did}={short}")).is_err());
    }

    #[test]
    fn missing_roots_or_keys_fail_before_io() {
        let src = DelegationV1ChainSource::default();
        assert!(run_verify_delegation_v1(&src)
            .unwrap_err()
            .contains("--trusted-root"));
        let src = DelegationV1ChainSource {
            trusted_roots: vec!["x".into()],
            ..Default::default()
        };
        assert!(run_verify_delegation_v1(&src)
            .unwrap_err()
            .contains("--did-log"));
    }
}
