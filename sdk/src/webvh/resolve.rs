//! Fail-closed `did:webvh` v1.0 log verifier and resolver.
//!
//! Enforces every normative check from `did:webvh` v1.0:
//! - Strict `method == "did:webvh:1.0"` (no silent downgrade on unknown values).
//! - SCID verification on entry 1 and SCID immutability in `state.id` across ALL entries.
//! - Sequential `versionId` (`1-<hash>`, `2-<hash>`, ...) and full `entryHash` chain verification.
//! - Strict UTC ISO-8601 `versionTime` monotonicity (`t[i] > t[i-1]`) and future-skew cap (`<= 300 s`).
//! - `eddsa-jcs-2022` (legacy Ed25519) or `mldsa65-jcs-2026` (post-quantum ML-DSA-65)
//!   Data Integrity proof verification on EVERY entry, with strict cryptosuite-to-key
//!   binding and a fail-closed no-downgrade invariant once ML-DSA-65 update keys activate.
//! - Mandatory pre-rotation validation: when previous `nextKeyHashes` is non-empty, the current
//!   entry MUST explicitly provide `updateKeys` (no omission/inheritance) and `nextKeyHashes`, and
//!   EVERY key in `updateKeys` MUST hash to an element in the previous entry's `nextKeyHashes`.
//! - Witness threshold verification against `did-witness.json` when witnesses are active.
//! - Reciprocal `alsoKnownAs` legacy `did:key` verification (`layr0-alias-v1`).
//! - Typestate output [`VerifiedDidLog`] with current vs historical ML-DSA-65 `kid` lookup.

use std::collections::{HashMap, HashSet};

use base64::prelude::*;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use serde_json::{json, Value};

use layr0_core::crypto::pq::ML_KEM_768_EK_LEN;
use layr0_core::identity::{KeyIdMultihash, MlDsa65PublicKey, SigningIdentity, VerifyingKeyAny};

use crate::error::{Result, SdkError};
use crate::identity_v2::{decode_mlkem768_multibase, decode_x25519_multibase};
use crate::jcs::parse_json_no_duplicate_keys;
use crate::webvh::eddsa_jcs::{verify_data_integrity_proof, UpdateKeyAlgorithm};
use crate::webvh::log::{alias_proof_message, WebvhLogEntry, WitnessFileEntry, WitnessParameter};
use crate::webvh::scid::{
    compute_jcs_entry_hash, compute_next_key_hash, replace_json_strings,
    validate_sha256_multihash_b58, ParsedWebvhDid, SCID_PLACEHOLDER, WEBVH_METHOD_V1,
};

/// Maximum permitted future clock skew for `versionTime` (5 minutes, per did:webvh v1.0).
pub const MAX_FUTURE_SKEW_SECS: i64 = 300;

/// Maximum log entries processed in a single resolution (DoS guard).
pub const MAX_LOG_ENTRIES: usize = 1024;

/// Resolution status of a `kid` multihash against a [`VerifiedDidLog`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyResolutionStatus {
    /// Key is currently active in the latest DID Document's `assertionMethod`.
    Current(MlDsa65PublicKey),
    /// Key appeared in an earlier verified version's `assertionMethod` but has been rotated out.
    Historical {
        key: MlDsa65PublicKey,
        last_version: u64,
    },
    /// Key never appeared in any verified entry of this DID log.
    Unknown,
}

/// Time-bounded validity window for an ML-DSA-65 `kid` within a [`VerifiedDidLog`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyValidityWindow {
    pub key: MlDsa65PublicKey,
    /// Earliest `versionTime` (Unix seconds) at which this `kid` entered `assertionMethod`.
    pub active_from: i64,
    /// `versionTime` (Unix seconds) at which this `kid` was rotated out or the DID was
    /// deactivated, or `None` if it remains active in the latest non-deactivated version.
    pub active_until: Option<i64>,
    /// Last verified version number in which this `kid` was active.
    pub last_version: u64,
    /// Whether this `kid` is currently active in the latest non-deactivated DID document.
    pub is_current: bool,
}

/// Trust classification of an `alsoKnownAs` legacy `did:key` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AliasStatus {
    /// Legacy `did:key` signed a valid `layr0-alias-v1` reciprocal proof over this `did:webvh`.
    Verified {
        did_key: String,
        verifying_key: VerifyingKey,
    },
    /// `alsoKnownAs` claimed this `did:key`, but no valid reciprocal signature exists — DO NOT TRUST.
    Unverified { did_key: String },
}

/// One verified version snapshot inside a [`VerifiedDidLog`].
///
/// Private fields prevent external construction without running [`verify_did_log`].
#[derive(Clone, Debug)]
pub struct VerifiedLogVersion {
    version_num: u64,
    version_id: String,
    version_time: String,
    version_time_unix: i64,
    state: Value,
    active_update_keys: Vec<String>,
    next_key_hashes: Vec<String>,
    update_key_algorithm: UpdateKeyAlgorithm,
}

impl VerifiedLogVersion {
    pub fn version_num(&self) -> u64 {
        self.version_num
    }

    pub fn version_id(&self) -> &str {
        &self.version_id
    }

    pub fn version_time(&self) -> &str {
        &self.version_time
    }

    pub fn version_time_unix(&self) -> i64 {
        self.version_time_unix
    }

    pub fn state(&self) -> &Value {
        &self.state
    }

    pub fn active_update_keys(&self) -> &[String] {
        &self.active_update_keys
    }

    pub fn next_key_hashes(&self) -> &[String] {
        &self.next_key_hashes
    }

    pub fn update_key_algorithm(&self) -> UpdateKeyAlgorithm {
        self.update_key_algorithm
    }
}

/// Typestate proof that a `did:webvh` log passed full-chain cryptographic verification.
///
/// Private fields prevent constructing a `VerifiedDidLog` without running [`verify_did_log`].
#[derive(Clone, Debug)]
pub struct VerifiedDidLog {
    did: String,
    scid: String,
    versions: Vec<VerifiedLogVersion>,
    raw_entries: Vec<WebvhLogEntry>,
    deactivated: bool,
    portable: bool,
    uses_pq_update_keys: bool,
    aliases: Vec<AliasStatus>,
}

impl VerifiedDidLog {
    pub fn did(&self) -> &str {
        &self.did
    }

    pub fn scid(&self) -> &str {
        &self.scid
    }

    pub fn versions(&self) -> &[VerifiedLogVersion] {
        &self.versions
    }

    pub fn raw_entries(&self) -> &[WebvhLogEntry] {
        &self.raw_entries
    }

    pub fn latest(&self) -> &VerifiedLogVersion {
        self.versions
            .last()
            .expect("VerifiedDidLog always has at least one verified version")
    }

    pub fn latest_version_num(&self) -> u64 {
        self.latest().version_num
    }

    pub fn latest_version_id(&self) -> &str {
        &self.latest().version_id
    }

    /// Look up the verified `versionId` at 1-based sequence number `version_num` in O(1).
    pub fn version_id_at(&self, version_num: u64) -> Option<&str> {
        let idx = usize::try_from(version_num.checked_sub(1)?).ok()?;
        self.versions
            .get(idx)
            .filter(|v| v.version_num == version_num)
            .map(|v| v.version_id.as_str())
    }

    /// Return the ordered list of verified `versionId` strings (`1-...`, `2-...`, ...).
    pub fn version_ids(&self) -> Vec<String> {
        self.versions.iter().map(|v| v.version_id.clone()).collect()
    }

    pub fn latest_document(&self) -> &Value {
        &self.latest().state
    }

    pub fn is_deactivated(&self) -> bool {
        self.deactivated
    }

    pub fn is_portable(&self) -> bool {
        self.portable
    }

    /// Return `true` if this log has activated ML-DSA-65 (`mldsa65-jcs-2026`) update keys
    /// (at inception or via an Ed25519 -> ML-DSA-65 upgrade rotation). Once `true`, the
    /// no-downgrade invariant requires every subsequent entry to use ML-DSA-65 update keys.
    pub fn uses_pq_update_keys(&self) -> bool {
        self.uses_pq_update_keys
    }

    pub fn aliases(&self) -> &[AliasStatus] {
        &self.aliases
    }

    /// Return only `alsoKnownAs` legacy `did:key` entries that carry a verified reciprocal signature.
    pub fn verified_legacy_did_keys(&self) -> Vec<(&str, &VerifyingKey)> {
        self.aliases
            .iter()
            .filter_map(|a| match a {
                AliasStatus::Verified {
                    did_key,
                    verifying_key,
                } => Some((did_key.as_str(), verifying_key)),
                AliasStatus::Unverified { .. } => None,
            })
            .collect()
    }

    /// Return all active ML-DSA-65 `assertionMethod` public keys from the latest DID Document.
    /// Returns an empty list if this DID has been deactivated.
    pub fn current_mldsa65_keys(&self) -> Vec<MlDsa65PublicKey> {
        if self.deactivated {
            return vec![];
        }
        extract_mldsa65_assertion_keys(&self.latest().state)
    }

    /// Return all active Ed25519 `assertionMethod` public keys from the latest DID Document.
    /// Returns an empty list if this DID has been deactivated.
    pub fn current_ed25519_keys(&self) -> Vec<VerifyingKey> {
        if self.deactivated {
            return vec![];
        }
        extract_ed25519_assertion_keys(&self.latest().state)
    }

    /// Return all active X25519 `keyAgreement` public keys from the latest DID Document.
    /// Returns an empty list if this DID has been deactivated.
    pub fn current_x25519_keys(&self) -> Vec<[u8; 32]> {
        if self.deactivated {
            return vec![];
        }
        extract_key_agreement_multibases(&self.latest().state)
            .into_iter()
            .filter_map(|mb| decode_x25519_multibase(mb).ok())
            .collect()
    }

    /// Return all active ML-KEM-768 `keyAgreement` encapsulation keys from the latest DID Document.
    /// Returns an empty list if this DID has been deactivated.
    pub fn current_mlkem768_keys(&self) -> Vec<[u8; ML_KEM_768_EK_LEN]> {
        if self.deactivated {
            return vec![];
        }
        extract_key_agreement_multibases(&self.latest().state)
            .into_iter()
            .filter_map(|mb| decode_mlkem768_multibase(mb).ok())
            .collect()
    }

    /// Classify an ML-DSA-65 `kid` multihash as `Current`, `Historical`, or `Unknown`.
    pub fn resolve_key_status(&self, kid: &KeyIdMultihash) -> KeyResolutionStatus {
        for pk in self.current_mldsa65_keys() {
            if kid.matches_public_key(&pk) {
                return KeyResolutionStatus::Current(pk);
            }
        }
        let skip_latest = usize::from(!self.deactivated);
        for ver in self.versions.iter().rev().skip(skip_latest) {
            for pk in extract_mldsa65_assertion_keys(&ver.state) {
                if kid.matches_public_key(&pk) {
                    return KeyResolutionStatus::Historical {
                        key: pk,
                        last_version: ver.version_num,
                    };
                }
            }
        }
        KeyResolutionStatus::Unknown
    }

    /// Compute every chronological validity window `[active_from, active_until]` during which
    /// `kid` was an active ML-DSA-65 `assertionMethod` key in this verified `did:webvh` log.
    ///
    /// A deactivated final entry terminates any active window at that entry's `versionTime`
    /// and never grants a new window.
    pub fn resolve_key_windows(&self, kid: &KeyIdMultihash) -> Vec<KeyValidityWindow> {
        let mut windows: Vec<KeyValidityWindow> = Vec::new();
        let mut current: Option<KeyValidityWindow> = None;
        let len = self.versions.len();

        for (idx, ver) in self.versions.iter().enumerate() {
            let is_deactivation_entry = self.deactivated && idx + 1 == len;
            let matched_pk = if is_deactivation_entry {
                None
            } else {
                extract_mldsa65_assertion_keys(&ver.state)
                    .into_iter()
                    .find(|pk| kid.matches_public_key(pk))
            };

            match (matched_pk, &mut current) {
                (Some(pk), None) => {
                    current = Some(KeyValidityWindow {
                        key: pk,
                        active_from: ver.version_time_unix,
                        active_until: None,
                        last_version: ver.version_num,
                        is_current: false,
                    });
                }
                (Some(_), Some(win)) => {
                    win.last_version = ver.version_num;
                }
                (None, Some(_)) => {
                    let mut finished = current.take().unwrap();
                    finished.active_until = Some(ver.version_time_unix);
                    finished.is_current = false;
                    windows.push(finished);
                }
                (None, None) => {}
            }
        }

        if let Some(mut open) = current {
            open.active_until = None;
            open.is_current = !self.deactivated;
            windows.push(open);
        }

        windows
    }

    /// Extract advertised `wire_versions` from the latest DID Document's `service` entries.
    pub fn advertised_wire_versions(&self) -> Vec<u16> {
        let Some(services) = self.latest().state.get("service").and_then(Value::as_array) else {
            return vec![];
        };
        for svc in services {
            if let Some(arr) = svc.get("wire_versions").and_then(Value::as_array) {
                let versions: Vec<u16> = arr
                    .iter()
                    .filter_map(|v| v.as_u64().and_then(|n| u16::try_from(n).ok()))
                    .collect();
                if !versions.is_empty() {
                    return versions;
                }
            }
        }
        vec![]
    }
}

/// Return `true` if any entry in `did_jsonl` activates a non-empty `did:webvh` witness policy
/// (`parameters.witness` with `threshold > 0` and at least one witness), meaning verification
/// requires a sibling `did-witness.json` file.
///
/// Unwitnessed logs return `false` so fetchers avoid any extra HTTP request.
pub fn did_log_requires_witness(did_jsonl: &str) -> bool {
    let mut count = 0usize;
    for line in did_jsonl.lines().map(str::trim).filter(|l| !l.is_empty()) {
        count += 1;
        if count > MAX_LOG_ENTRIES {
            return false;
        }
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            return false;
        };
        let Some(witness_val) = val.get("parameters").and_then(|p| p.get("witness")) else {
            continue;
        };
        if let Ok(param) = serde_json::from_value::<WitnessParameter>(witness_val.clone()) {
            if param.is_active() {
                return true;
            }
        }
    }
    false
}

/// Verify an entire `did.jsonl` log (and optional `did-witness.json`) for `target_did`.
///
/// `now_unix_secs` is the resolver's current UTC timestamp (used for the +300 s future skew check).
pub fn verify_did_log(
    target_did: &str,
    did_jsonl: &str,
    witness_json: Option<&str>,
    now_unix_secs: i64,
) -> Result<VerifiedDidLog> {
    let parsed_target = ParsedWebvhDid::parse(target_did)?;

    let lines: Vec<&str> = did_jsonl
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return Err(SdkError::Deserialization("did.jsonl log is empty".into()));
    }
    if lines.len() > MAX_LOG_ENTRIES {
        return Err(SdkError::Deserialization(format!(
            "did.jsonl exceeds maximum {MAX_LOG_ENTRIES} entries"
        )));
    }

    let witness_entries: HashMap<String, Vec<Value>> = if let Some(wj) = witness_json {
        let parsed_val = parse_json_no_duplicate_keys(wj)?;
        let parsed: Vec<WitnessFileEntry> = serde_json::from_value(parsed_val)
            .map_err(|e| SdkError::Deserialization(format!("invalid did-witness.json: {e}")))?;
        let mut map = HashMap::with_capacity(parsed.len());
        for w in parsed {
            if map.insert(w.version_id, w.proof).is_some() {
                return Err(SdkError::Deserialization(
                    "duplicate versionId in did-witness.json".into(),
                ));
            }
        }
        map
    } else {
        HashMap::new()
    };

    let mut versions: Vec<VerifiedLogVersion> = Vec::with_capacity(lines.len());
    let mut raw_entries: Vec<WebvhLogEntry> = Vec::with_capacity(lines.len());
    let mut active_next_key_hashes: Vec<String> = Vec::new();
    let mut used_update_keys: HashSet<String> = HashSet::new();
    let mut active_witness = WitnessParameter::default();
    let mut portable = false;
    let mut deactivated = false;
    let mut pq_update_keys_activated = false;
    let mut did_id_match_count: usize = 0;

    for (idx, line) in lines.iter().enumerate() {
        let expected_num = (idx as u64) + 1;
        let raw_val = parse_json_no_duplicate_keys(line).map_err(|e| {
            SdkError::Deserialization(format!(
                "invalid JSON on did.jsonl line {expected_num}: {e}"
            ))
        })?;
        let raw_obj = raw_val.as_object().ok_or_else(|| {
            SdkError::Deserialization(format!("did.jsonl line {expected_num} must be an object"))
        })?;
        let entry: WebvhLogEntry = serde_json::from_value(raw_val.clone()).map_err(|e| {
            SdkError::Deserialization(format!("invalid webvh entry on line {expected_num}: {e}"))
        })?;

        if deactivated {
            return Err(SdkError::Deserialization(
                "did:webvh log contains entries after deactivation".into(),
            ));
        }

        // 1. Validate `parameters.method` strictly ("did:webvh:1.0").
        if idx == 0 {
            let method = entry.parameters.method.as_deref().ok_or_else(|| {
                SdkError::Deserialization("entry 1 missing parameters.method".into())
            })?;
            if method != WEBVH_METHOD_V1 {
                return Err(SdkError::Deserialization(format!(
                    "unsupported did:webvh method '{method}' (expected '{WEBVH_METHOD_V1}')"
                )));
            }
            let scid = entry.parameters.scid.as_deref().ok_or_else(|| {
                SdkError::Deserialization("entry 1 missing parameters.scid".into())
            })?;
            if scid != parsed_target.scid {
                return Err(SdkError::Deserialization(format!(
                    "entry 1 parameters.scid '{scid}' != target DID SCID '{}'",
                    parsed_target.scid
                )));
            }
            if let Some(p) = entry.parameters.portable {
                portable = p;
            }
        } else if let Some(ref m) = entry.parameters.method {
            if m != WEBVH_METHOD_V1 {
                return Err(SdkError::Deserialization(format!(
                    "unsupported did:webvh method '{m}' on entry {expected_num}"
                )));
            }
        }

        // 2. Validate `versionId` numbering and single-dash format.
        let (num_str, entry_hash) = match entry.version_id.split_once('-') {
            Some((n, h)) if !h.contains('-') => (n, h),
            _ => {
                return Err(SdkError::Deserialization(format!(
                    "malformed versionId '{}' on entry {expected_num}",
                    entry.version_id
                )));
            }
        };
        let actual_num: u64 = num_str.parse().map_err(|_| {
            SdkError::Deserialization(format!(
                "non-numeric version number in versionId '{}'",
                entry.version_id
            ))
        })?;
        if actual_num != expected_num {
            return Err(SdkError::Deserialization(format!(
                "versionId sequence gap/mismatch: expected {expected_num}, got {actual_num}"
            )));
        }
        validate_sha256_multihash_b58(entry_hash)?;

        // 3. Validate `versionTime` (UTC ISO-8601, strictly increasing, <= now + 300s).
        let ts = parse_utc_iso8601(&entry.version_time)?;
        if ts > now_unix_secs.saturating_add(MAX_FUTURE_SKEW_SECS) {
            return Err(SdkError::Deserialization(format!(
                "entry {expected_num} versionTime '{}' exceeds future skew tolerance",
                entry.version_time
            )));
        }
        if let Some(prev) = versions.last() {
            if ts <= prev.version_time_unix {
                return Err(SdkError::Deserialization(format!(
                    "entry {expected_num} versionTime '{}' is not strictly greater than previous '{}'",
                    entry.version_time, prev.version_time
                )));
            }
        }

        // 4. Verify SCID on entry 1 and verify `state.id` SCID immutability on EVERY entry.
        let state_id = entry
            .state
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                SdkError::Deserialization(format!("entry {expected_num} state missing 'id'"))
            })?;
        let parsed_state_did = ParsedWebvhDid::parse(state_id)?;
        if parsed_state_did.scid != parsed_target.scid {
            return Err(SdkError::Deserialization(format!(
                "entry {expected_num} state.id SCID '{}' != log SCID '{}'",
                parsed_state_did.scid, parsed_target.scid
            )));
        }
        if let Some(prev) = versions.last() {
            let prev_id = prev.state.get("id").and_then(Value::as_str).unwrap_or("");
            if prev_id != state_id && !portable {
                return Err(SdkError::Deserialization(format!(
                    "entry {expected_num} changed DID from '{prev_id}' to '{state_id}' while portable=false"
                )));
            }
        }
        if state_id == target_did {
            did_id_match_count += 1;
        }

        let mut doc_without_proof = raw_obj.clone();
        doc_without_proof.remove("proof");

        if idx == 0 {
            let mut prelim = doc_without_proof.clone();
            prelim.insert("versionId".into(), Value::String(SCID_PLACEHOLDER.into()));
            let prelim_val = replace_json_strings(
                &Value::Object(prelim),
                &parsed_target.scid,
                SCID_PLACEHOLDER,
            );
            let computed_scid = compute_jcs_entry_hash(&prelim_val)?;
            if computed_scid != parsed_target.scid {
                return Err(SdkError::Deserialization(format!(
                    "SCID verification failed: computed '{computed_scid}', expected '{}'",
                    parsed_target.scid
                )));
            }
        }

        // 5. Verify `entryHash` chain linkage.
        let mut entry_for_hash = doc_without_proof.clone();
        let prev_vid = if idx == 0 {
            parsed_target.scid.clone()
        } else {
            versions[idx - 1].version_id.clone()
        };
        entry_for_hash.insert("versionId".into(), Value::String(prev_vid));
        let computed_hash = compute_jcs_entry_hash(&Value::Object(entry_for_hash))?;
        if computed_hash != entry_hash {
            return Err(SdkError::Deserialization(format!(
                "entry {expected_num} entryHash mismatch: computed '{computed_hash}', expected '{entry_hash}'"
            )));
        }

        // 6. Enforce mandatory pre-rotation & single-use update keys (Q1=A / P2-4).
        let is_deactivating = entry.parameters.deactivated == Some(true);
        let entry_update_keys = entry.parameters.update_keys.clone().ok_or_else(|| {
            SdkError::Deserialization(format!(
                "entry {expected_num} omitted parameters.updateKeys (mandatory under pre-rotation)"
            ))
        })?;
        if entry_update_keys.is_empty() {
            return Err(SdkError::Deserialization(format!(
                "entry {expected_num} has empty parameters.updateKeys"
            )));
        }

        let mut entry_seen_keys = HashSet::with_capacity(entry_update_keys.len());
        let mut entry_alg: Option<UpdateKeyAlgorithm> = None;
        for mk in &entry_update_keys {
            if !entry_seen_keys.insert(mk.as_str()) {
                return Err(SdkError::Deserialization(format!(
                    "entry {expected_num} contains duplicate updateKey '{mk}'"
                )));
            }
            if used_update_keys.contains(mk) {
                return Err(SdkError::Deserialization(format!(
                    "entry {expected_num} reuses previously revealed single-use updateKey '{mk}'"
                )));
            }
            let parsed_key = VerifyingKeyAny::from_multibase(mk).map_err(|e| {
                SdkError::Deserialization(format!(
                    "entry {expected_num} has invalid updateKey multikey '{mk}': {e}"
                ))
            })?;
            let key_alg = match parsed_key {
                VerifyingKeyAny::Ed25519(_) => UpdateKeyAlgorithm::Ed25519,
                VerifyingKeyAny::MlDsa65(_) => UpdateKeyAlgorithm::MlDsa65,
            };
            if let Some(prev_alg) = entry_alg {
                if prev_alg != key_alg {
                    return Err(SdkError::Deserialization(format!(
                        "entry {expected_num} mixes Ed25519 and ML-DSA-65 keys in parameters.updateKeys"
                    )));
                }
            } else {
                entry_alg = Some(key_alg);
            }
        }
        let entry_alg = entry_alg.expect("entry_update_keys is non-empty");

        // Strict NO-DOWNGRADE invariant (fail closed): once ML-DSA-65 update keys activate
        // (at inception or after an Ed25519 -> ML-DSA-65 upgrade rotation), no subsequent
        // entry may re-introduce Ed25519 updateKeys or eddsa-jcs-2022 proofs.
        if pq_update_keys_activated && entry_alg != UpdateKeyAlgorithm::MlDsa65 {
            return Err(SdkError::Deserialization(format!(
                "entry {expected_num} attempted forbidden downgrade from ML-DSA-65 to Ed25519 updateKeys"
            )));
        }
        if entry_alg == UpdateKeyAlgorithm::MlDsa65 {
            pq_update_keys_activated = true;
        }

        // Every non-deactivating entry (including entry 1) MUST commit non-empty `nextKeyHashes`
        // so pre-rotation cannot be omitted or disabled.
        let next_active_hashes = if is_deactivating {
            entry.parameters.next_key_hashes.clone().unwrap_or_default()
        } else {
            let hashes = entry.parameters.next_key_hashes.clone().ok_or_else(|| {
                SdkError::Deserialization(format!(
                    "entry {expected_num} omitted parameters.nextKeyHashes (mandatory pre-rotation)"
                ))
            })?;
            if hashes.is_empty() {
                return Err(SdkError::Deserialization(format!(
                    "entry {expected_num} disabled pre-rotation with empty nextKeyHashes"
                )));
            }
            hashes
        };

        if idx > 0 {
            for mk in &entry_update_keys {
                let h = compute_next_key_hash(mk);
                if !active_next_key_hashes.contains(&h) {
                    return Err(SdkError::Deserialization(format!(
                        "entry {expected_num} updateKey '{mk}' hash '{h}' not committed in previous nextKeyHashes"
                    )));
                }
            }
        }

        for mk in &entry_update_keys {
            used_update_keys.insert(mk.clone());
        }

        let signing_keys_for_this_entry = entry_update_keys.clone();
        let next_active_update_keys = entry_update_keys;

        // 7. Verify Data Integrity proof (`eddsa-jcs-2022` or `mldsa65-jcs-2026`, bound to
        //    `entry_alg` and obeying the no-downgrade invariant) by an authorized update key.
        if entry.proof.is_empty() {
            return Err(SdkError::Deserialization(format!(
                "entry {expected_num} missing Data Integrity proof"
            )));
        }
        let doc_val = Value::Object(doc_without_proof);
        let mut authorized_sig_ok = false;
        for proof_val in &entry.proof {
            let verified = verify_data_integrity_proof(&doc_val, proof_val)?;
            if pq_update_keys_activated && verified.algorithm != UpdateKeyAlgorithm::MlDsa65 {
                return Err(SdkError::Deserialization(format!(
                    "entry {expected_num} attempted forbidden downgrade to {} proof after ML-DSA-65 activation",
                    verified.algorithm.cryptosuite()
                )));
            }
            if verified.algorithm != entry_alg {
                return Err(SdkError::Deserialization(format!(
                    "entry {expected_num} proof cryptosuite {} does not match updateKeys algorithm {}",
                    verified.algorithm.cryptosuite(),
                    entry_alg.as_str()
                )));
            }
            if signing_keys_for_this_entry.contains(&verified.multikey) {
                authorized_sig_ok = true;
            }
        }
        if !authorized_sig_ok {
            return Err(SdkError::SignatureVerificationFailed);
        }

        // 8. Verify witness proofs if witnesses are active for this entry.
        let new_witness_param: Option<WitnessParameter> = match entry.parameters.witness.as_ref() {
            Some(v) if v.as_object().is_some_and(|m| m.is_empty()) => {
                Some(WitnessParameter::default())
            }
            Some(v) => Some(serde_json::from_value(v.clone()).map_err(|e| {
                SdkError::Deserialization(format!(
                    "invalid witness parameter on entry {expected_num}: {e}"
                ))
            })?),
            None => None,
        };

        // Per did:webvh v1.0: on entry 1 (or when transitioning from `{}` to non-empty),
        // the new witness list takes effect immediately; updates to an already-active witness
        // list take effect AFTER this entry is witnessed by the prior list.
        let witness_for_this_entry = if !active_witness.is_active() {
            new_witness_param
                .as_ref()
                .cloned()
                .unwrap_or_else(|| active_witness.clone())
        } else {
            active_witness.clone()
        };

        if witness_for_this_entry.is_active() {
            let proofs = witness_entries.get(&entry.version_id).ok_or_else(|| {
                SdkError::Deserialization(format!(
                    "missing witness proofs for versionId '{}'",
                    entry.version_id
                ))
            })?;
            verify_witness_threshold(&entry.version_id, proofs, &witness_for_this_entry)?;
        }

        if let Some(nw) = new_witness_param {
            active_witness = nw;
        }
        if entry.parameters.deactivated == Some(true) {
            deactivated = true;
        }

        // 8b. Validate every `assertionMethod` reference and multibase key fail-closed so
        // relative `#ref`s resolve against `state.id` and malformed entries cannot silently
        // empty `mldsa65` keys and weaken PQ strip resistance.
        let _ = extract_assertion_keys(&entry.state)?;

        active_next_key_hashes = next_active_hashes.clone();

        versions.push(VerifiedLogVersion {
            version_num: expected_num,
            version_id: entry.version_id.clone(),
            version_time: entry.version_time.clone(),
            version_time_unix: ts,
            state: entry.state.clone(),
            active_update_keys: next_active_update_keys,
            next_key_hashes: next_active_hashes,
            update_key_algorithm: entry_alg,
        });
        raw_entries.push(entry);
    }

    if did_id_match_count == 0 {
        return Err(SdkError::Deserialization(format!(
            "no entry in did.jsonl matched target DID '{target_did}'"
        )));
    }

    let latest_state = &versions.last().unwrap().state;
    let aliases = evaluate_also_known_as(target_did, latest_state);

    Ok(VerifiedDidLog {
        did: target_did.to_string(),
        scid: parsed_target.scid,
        versions,
        raw_entries,
        deactivated,
        portable,
        uses_pq_update_keys: pq_update_keys_activated,
        aliases,
    })
}

fn verify_witness_threshold(
    version_id: &str,
    proofs: &[Value],
    witness_param: &WitnessParameter,
) -> Result<()> {
    let witness_doc = json!({ "versionId": version_id });
    let mut allowed: HashMap<String, u64> = HashMap::new();
    for w in &witness_param.witnesses {
        let mk =
            w.id.strip_prefix("did:key:")
                .ok_or_else(|| {
                    SdkError::Deserialization(format!("witness id '{}' must be a did:key", w.id))
                })?
                .to_string();
        allowed.insert(mk, w.weight);
    }

    let mut seen_witnesses = HashSet::new();
    let mut weight_sum: u64 = 0;

    for proof_val in proofs {
        let verified = verify_data_integrity_proof(&witness_doc, proof_val)?;
        if let Some(&weight) = allowed.get(&verified.multikey) {
            if !seen_witnesses.insert(verified.multikey) {
                return Err(SdkError::Deserialization(
                    "duplicate witness proof for the same witness key".into(),
                ));
            }
            weight_sum = weight_sum.saturating_add(weight);
        }
    }

    if weight_sum < witness_param.threshold {
        return Err(SdkError::SignatureVerificationFailed);
    }
    Ok(())
}

/// Evaluate `alsoKnownAs` legacy `did:key` claims against reciprocal `layr0-alias-v1`
/// signatures stored in `service` (type `"Layr0AliasProof"`) or `layr0AliasProofs` map.
///
/// Any `did:key` in `alsoKnownAs` lacking a valid reciprocal signature from that exact
/// legacy Ed25519 key is strictly classified as [`AliasStatus::Unverified`].
fn evaluate_also_known_as(did_webvh: &str, state: &Value) -> Vec<AliasStatus> {
    let Some(aka) = state.get("alsoKnownAs").and_then(Value::as_array) else {
        return vec![];
    };

    // Collect candidate alias proof signatures (did:key -> base64url signature).
    let mut proof_map: HashMap<String, String> = HashMap::new();
    if let Some(obj) = state.get("layr0AliasProofs").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(sig) = v.as_str() {
                proof_map.insert(k.clone(), sig.to_string());
            }
        }
    }
    if let Some(services) = state.get("service").and_then(Value::as_array) {
        for svc in services {
            if svc.get("type").and_then(Value::as_str) == Some("Layr0AliasProof") {
                if let (Some(alias), Some(sig)) = (
                    svc.get("alias").and_then(Value::as_str),
                    svc.get("signature").and_then(Value::as_str),
                ) {
                    proof_map.insert(alias.to_string(), sig.to_string());
                }
            }
        }
    }

    let expected_msg = alias_proof_message(did_webvh);
    let mut out = Vec::new();
    for entry in aka {
        let Some(alias_str) = entry.as_str() else {
            continue;
        };
        if !alias_str.starts_with("did:key:") {
            continue;
        }
        let verified_vk = proof_map.get(alias_str).and_then(|sig_b64| {
            let vk = SigningIdentity::verifying_key_from_did(alias_str).ok()?;
            let sig_bytes = BASE64_URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
            let sig = Ed25519Signature::from_slice(&sig_bytes).ok()?;
            vk.verify_strict(&expected_msg, &sig).ok()?;
            Some(vk)
        });
        match verified_vk {
            Some(verifying_key) => out.push(AliasStatus::Verified {
                did_key: alias_str.to_string(),
                verifying_key,
            }),
            None => out.push(AliasStatus::Unverified {
                did_key: alias_str.to_string(),
            }),
        }
    }
    out
}

fn normalize_vm_id(state_id: Option<&str>, id: &str) -> String {
    if id.starts_with('#') {
        if let Some(base) = state_id {
            return format!("{base}{id}");
        }
    }
    id.to_string()
}

fn extract_assertion_keys(state: &Value) -> Result<Vec<VerifyingKeyAny>> {
    let state_id = state.get("id").and_then(Value::as_str);
    let mut vm_by_id: HashMap<String, &str> = HashMap::new();
    if let Some(vms) = state.get("verificationMethod").and_then(Value::as_array) {
        for vm in vms {
            if let (Some(id), Some(mb)) = (
                vm.get("id").and_then(Value::as_str),
                vm.get("publicKeyMultibase").and_then(Value::as_str),
            ) {
                vm_by_id.insert(normalize_vm_id(state_id, id), mb);
            }
        }
    }

    let Some(assertions_val) = state.get("assertionMethod") else {
        return Ok(vec![]);
    };
    let assertions = assertions_val.as_array().ok_or_else(|| {
        SdkError::Deserialization("DID document assertionMethod must be an array".into())
    })?;

    let mut keys = Vec::with_capacity(assertions.len());
    for entry in assertions {
        let mb = if let Some(ref_id) = entry.as_str() {
            let normalized = normalize_vm_id(state_id, ref_id);
            vm_by_id.get(&normalized).copied().ok_or_else(|| {
                SdkError::Deserialization(format!(
                    "unresolvable assertionMethod reference '{ref_id}' (normalized '{normalized}')"
                ))
            })?
        } else if entry.is_object() {
            entry
                .get("publicKeyMultibase")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    SdkError::Deserialization(
                        "embedded assertionMethod verificationMethod missing publicKeyMultibase"
                            .into(),
                    )
                })?
        } else {
            return Err(SdkError::Deserialization(
                "assertionMethod entry must be a verificationMethod reference string or object"
                    .into(),
            ));
        };

        let key = VerifyingKeyAny::from_multibase(mb).map_err(|e| {
            SdkError::Deserialization(format!(
                "undecodable assertionMethod publicKeyMultibase: {e}"
            ))
        })?;
        keys.push(key);
    }
    Ok(keys)
}

/// Invariant: only called on `state` entries from a [`VerifiedDidLog`] where
/// `verify_did_log` step 8b has already validated every `assertionMethod`
/// reference and multibase key fail-closed, so `extract_assertion_keys` is
/// guaranteed `Ok` here.
fn extract_mldsa65_assertion_keys(state: &Value) -> Vec<MlDsa65PublicKey> {
    extract_assertion_keys(state)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|k| match k {
            VerifyingKeyAny::MlDsa65(pk) => Some(*pk),
            VerifyingKeyAny::Ed25519(_) => None,
        })
        .collect()
}

/// Invariant: only called on `state` entries already validated fail-closed by
/// `verify_did_log` step 8b (see [`extract_mldsa65_assertion_keys`]).
fn extract_ed25519_assertion_keys(state: &Value) -> Vec<VerifyingKey> {
    extract_assertion_keys(state)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|k| match k {
            VerifyingKeyAny::Ed25519(vk) => Some(vk),
            VerifyingKeyAny::MlDsa65(_) => None,
        })
        .collect()
}

fn extract_key_agreement_multibases(state: &Value) -> Vec<&str> {
    let state_id = state.get("id").and_then(Value::as_str);
    let mut vm_by_id: HashMap<String, &str> = HashMap::new();
    if let Some(vms) = state.get("verificationMethod").and_then(Value::as_array) {
        for vm in vms {
            if let (Some(id), Some(mb)) = (
                vm.get("id").and_then(Value::as_str),
                vm.get("publicKeyMultibase").and_then(Value::as_str),
            ) {
                vm_by_id.insert(normalize_vm_id(state_id, id), mb);
            }
        }
    }

    let Some(entries) = state.get("keyAgreement").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(ref_id) = entry.as_str() {
            let normalized = normalize_vm_id(state_id, ref_id);
            if let Some(mb) = vm_by_id.get(&normalized).copied() {
                out.push(mb);
            }
        } else if let Some(mb) = entry.get("publicKeyMultibase").and_then(Value::as_str) {
            out.push(mb);
        }
    }
    out
}

/// Parse a strict UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SS[.<frac>](Z|+00:00)`)
/// into Unix seconds. Rejects non-UTC offsets or missing timezone designators.
pub fn parse_utc_iso8601(s: &str) -> Result<i64> {
    let body = if let Some(b) = s.strip_suffix('Z') {
        b
    } else if let Some(b) = s.strip_suffix("+00:00") {
        b
    } else {
        return Err(SdkError::Deserialization(format!(
            "versionTime '{s}' must be UTC (ending in 'Z' or '+00:00')"
        )));
    };

    let (date_part, time_part_with_frac) = body
        .split_once('T')
        .ok_or_else(|| SdkError::Deserialization(format!("invalid ISO-8601 timestamp '{s}'")))?;
    let time_part = time_part_with_frac
        .split_once('.')
        .map_or(time_part_with_frac, |(t, _)| t);

    let mut d = date_part.split('-');
    let year: i64 = d
        .next()
        .and_then(|v| (v.len() == 4).then(|| v.parse().ok()).flatten())
        .ok_or_else(|| SdkError::Deserialization(format!("invalid year in '{s}'")))?;
    let month: u32 = d
        .next()
        .and_then(|v| (v.len() == 2).then(|| v.parse().ok()).flatten())
        .ok_or_else(|| SdkError::Deserialization(format!("invalid month in '{s}'")))?;
    let day: u32 = d
        .next()
        .and_then(|v| (v.len() == 2).then(|| v.parse().ok()).flatten())
        .ok_or_else(|| SdkError::Deserialization(format!("invalid day in '{s}'")))?;
    if d.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(SdkError::Deserialization(format!("invalid date in '{s}'")));
    }

    let mut t = time_part.split(':');
    let hour: i64 = t
        .next()
        .and_then(|v| (v.len() == 2).then(|| v.parse().ok()).flatten())
        .ok_or_else(|| SdkError::Deserialization(format!("invalid hour in '{s}'")))?;
    let min: i64 = t
        .next()
        .and_then(|v| (v.len() == 2).then(|| v.parse().ok()).flatten())
        .ok_or_else(|| SdkError::Deserialization(format!("invalid minute in '{s}'")))?;
    let sec: i64 = t
        .next()
        .and_then(|v| (v.len() == 2).then(|| v.parse().ok()).flatten())
        .ok_or_else(|| SdkError::Deserialization(format!("invalid second in '{s}'")))?;
    if t.next().is_some()
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=59).contains(&sec)
    {
        return Err(SdkError::Deserialization(format!("invalid time in '{s}'")));
    }

    // Howard Hinnant's civil-from-days inverse algorithm (exact proleptic Gregorian calendar).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let m = i64::from(month);
    let d_i = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d_i - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    let days_since_epoch = era * 146_097 + doe - 719_468;

    Ok(days_since_epoch * 86_400 + hour * 3_600 + min * 60 + sec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use layr0_core::identity::MlDsa65KeyPair;
    use serde_json::json;

    #[test]
    fn assertion_method_resolves_relative_hash_refs_against_state_id() {
        let kp = MlDsa65KeyPair::generate().unwrap();
        let pk_mb = kp.public_key().to_multibase();
        let did = "did:webvh:QmQ6FJ4fk2xheSSQoEjVpTgx9AQPKhJgtR9hn1nr4EeCrZ:example.com";

        // Relative `#pq-1` in assertionMethod matching absolute `<did>#pq-1` in verificationMethod
        let state = json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#pq-1"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": pk_mb,
            }],
            "assertionMethod": ["#pq-1"],
        });
        let keys = extract_assertion_keys(&state).expect("relative #ref must resolve");
        assert_eq!(keys.len(), 1);
        assert!(matches!(keys[0], VerifyingKeyAny::MlDsa65(_)));

        // Symmetric case: relative `#pq-2` in verificationMethod matching absolute `<did>#pq-2`
        let state_rev = json!({
            "id": did,
            "verificationMethod": [{
                "id": "#pq-2",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": pk_mb,
            }],
            "assertionMethod": [format!("{did}#pq-2")],
        });
        let keys_rev =
            extract_assertion_keys(&state_rev).expect("absolute ref to relative VM must resolve");
        assert_eq!(keys_rev.len(), 1);
        assert!(matches!(keys_rev[0], VerifyingKeyAny::MlDsa65(_)));
    }

    #[test]
    fn assertion_method_fails_closed_on_unresolvable_or_undecodable_entries() {
        let did = "did:webvh:QmQ6FJ4fk2xheSSQoEjVpTgx9AQPKhJgtR9hn1nr4EeCrZ:example.com";

        // 1. Unresolvable relative reference
        let missing_ref = json!({
            "id": did,
            "verificationMethod": [],
            "assertionMethod": ["#missing-key"],
        });
        assert!(
            extract_assertion_keys(&missing_ref).is_err(),
            "unresolvable assertionMethod ref must fail closed"
        );

        // 2. Undecodable multibase key
        let bad_mb = json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#pq-bad"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": "zNotValidBase58!!!",
            }],
            "assertionMethod": ["#pq-bad"],
        });
        assert!(
            extract_assertion_keys(&bad_mb).is_err(),
            "undecodable assertionMethod key must fail closed"
        );

        // 3. Embedded object missing publicKeyMultibase
        let missing_mb = json!({
            "id": did,
            "assertionMethod": [{ "id": "#inline", "type": "Multikey" }],
        });
        assert!(
            extract_assertion_keys(&missing_mb).is_err(),
            "embedded assertionMethod missing publicKeyMultibase must fail closed"
        );
    }
}
