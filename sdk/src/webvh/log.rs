//! `did:webvh` v1.0 log entry types, witness records, and log creation/update builders.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{Result, SdkError};
use crate::webvh::eddsa_jcs::{DataIntegrityProof, PreRotatedUpdateKey};
use crate::webvh::scid::{
    compute_jcs_entry_hash, replace_json_strings, SCID_PLACEHOLDER, WEBVH_METHOD_V1,
};

/// Domain separation label for reciprocal legacy `did:key` alias signatures (R12).
pub const ALIAS_PROOF_DOMAIN_LABEL: &str = "layr0-alias-v1";

/// Witness descriptor inside `parameters.witness.witnesses`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessDescriptor {
    pub id: String,
    #[serde(default = "default_weight")]
    pub weight: u64,
}

const fn default_weight() -> u64 {
    1
}

/// Witness configuration inside `parameters.witness`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct WitnessParameter {
    #[serde(default)]
    pub threshold: u64,
    #[serde(default)]
    pub witnesses: Vec<WitnessDescriptor>,
}

impl WitnessParameter {
    pub fn is_active(&self) -> bool {
        self.threshold > 0 && !self.witnesses.is_empty()
    }
}

/// Entry in a `did-witness.json` file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessFileEntry {
    #[serde(rename = "versionId")]
    pub version_id: String,
    pub proof: Vec<Value>,
}

/// `did:webvh` v1.0 log entry parameters.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct WebvhParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scid: Option<String>,
    #[serde(rename = "updateKeys", skip_serializing_if = "Option::is_none")]
    pub update_keys: Option<Vec<String>>,
    #[serde(rename = "nextKeyHashes", skip_serializing_if = "Option::is_none")]
    pub next_key_hashes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watchers: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deactivated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u64>,
}

/// One line in a `did.jsonl` log file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebvhLogEntry {
    #[serde(rename = "versionId")]
    pub version_id: String,
    #[serde(rename = "versionTime")]
    pub version_time: String,
    pub parameters: WebvhParameters,
    pub state: Value,
    pub proof: Vec<Value>,
}

impl WebvhLogEntry {
    /// Serialize this entry as a single compact JSON line (no trailing newline).
    pub fn to_json_line(&self) -> Result<String> {
        serde_json::to_string(self)
            .map_err(|e| SdkError::Serialization(format!("failed to serialize webvh entry: {e}")))
    }
}

/// Build the initial (version 1) `did:webvh:1.0` log entry with mandatory pre-rotation.
///
/// Consumes `initial_update_key` (single-use) and commits to `next_update_key` in
/// `parameters.nextKeyHashes`. Returns `(resolved_did, entry_1, scid)`.
pub fn create_initial_entry(
    state_with_scid_placeholder: &Value,
    initial_update_key: PreRotatedUpdateKey,
    next_update_key: &PreRotatedUpdateKey,
    version_time: &str,
    portable: bool,
    witness: Option<WitnessParameter>,
) -> Result<(String, WebvhLogEntry, String)> {
    create_initial_entry_with_hashes(
        state_with_scid_placeholder,
        initial_update_key,
        &[next_update_key.next_key_hash()],
        version_time,
        portable,
        witness,
    )
}

/// [`create_initial_entry`], committing to several keys. Any one of `next_key_hashes` may sign
/// the next entry, so an offline recovery key can be committed next to the operational one.
pub fn create_initial_entry_with_hashes(
    state_with_scid_placeholder: &Value,
    initial_update_key: PreRotatedUpdateKey,
    next_key_hashes: &[String],
    version_time: &str,
    portable: bool,
    witness: Option<WitnessParameter>,
) -> Result<(String, WebvhLogEntry, String)> {
    let update_mk = initial_update_key.multikey();

    let witness_val = witness
        .map(|w| {
            serde_json::to_value(w).map_err(|e| {
                SdkError::Serialization(format!("failed to serialize witness param: {e}"))
            })
        })
        .transpose()?;

    let prelim_params = WebvhParameters {
        method: Some(WEBVH_METHOD_V1.to_string()),
        scid: Some(SCID_PLACEHOLDER.to_string()),
        update_keys: Some(vec![update_mk.clone()]),
        next_key_hashes: Some(next_key_hashes.to_vec()),
        witness: witness_val.clone(),
        watchers: None,
        portable: Some(portable),
        deactivated: None,
        ttl: None,
    };

    // 1. Compute SCID over preliminary entry with `{SCID}` placeholders and no proof.
    let prelim_doc = json!({
        "versionId": SCID_PLACEHOLDER,
        "versionTime": version_time,
        "parameters": prelim_params,
        "state": state_with_scid_placeholder,
    });
    let scid = compute_jcs_entry_hash(&prelim_doc)?;

    // 2. Replace `{SCID}` everywhere with computed SCID.
    let resolved_state = replace_json_strings(state_with_scid_placeholder, SCID_PLACEHOLDER, &scid);
    let resolved_did = resolved_state
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| SdkError::Serialization("DIDDoc state missing top-level 'id'".into()))?
        .to_string();

    let resolved_params = WebvhParameters {
        method: Some(WEBVH_METHOD_V1.to_string()),
        scid: Some(scid.clone()),
        update_keys: Some(vec![update_mk]),
        next_key_hashes: Some(next_key_hashes.to_vec()),
        witness: witness_val,
        watchers: None,
        portable: Some(portable),
        deactivated: None,
        ttl: None,
    };

    // 3. Compute entryHash with `versionId = scid` (predecessor for version 1) and no proof.
    let entry_for_hash = json!({
        "versionId": scid,
        "versionTime": version_time,
        "parameters": resolved_params,
        "state": resolved_state,
    });
    let entry_hash = compute_jcs_entry_hash(&entry_for_hash)?;
    let version_id = format!("1-{entry_hash}");

    // 4. Sign the entry (with final `versionId`, without `proof`) using the single-use update key.
    let entry_for_sign = json!({
        "versionId": version_id,
        "versionTime": version_time,
        "parameters": resolved_params,
        "state": resolved_state,
    });
    let proof: DataIntegrityProof =
        initial_update_key.consume_to_sign(&entry_for_sign, version_time)?;
    let proof_val = serde_json::to_value(proof)
        .map_err(|e| SdkError::Serialization(format!("failed to serialize proof: {e}")))?;

    Ok((
        resolved_did,
        WebvhLogEntry {
            version_id,
            version_time: version_time.to_string(),
            parameters: resolved_params,
            state: resolved_state,
            proof: vec![proof_val],
        },
        scid,
    ))
}

/// Build the next log entry (`version_num = prev_num + 1`) under mandatory pre-rotation.
///
/// Consumes `current_update_key` (whose hash MUST be in the previous entry's `nextKeyHashes`)
/// and commits to `next_update_key` in the new entry's `nextKeyHashes`.
pub fn create_update_entry(
    prev_version_id: &str,
    new_state: &Value,
    current_update_key: PreRotatedUpdateKey,
    next_update_key: &PreRotatedUpdateKey,
    version_time: &str,
) -> Result<WebvhLogEntry> {
    create_update_entry_with_hashes(
        prev_version_id,
        new_state,
        current_update_key,
        &[next_update_key.next_key_hash()],
        version_time,
    )
}

/// [`create_update_entry`], committing to several keys. Any one of `next_key_hashes` may sign
/// the next entry.
pub fn create_update_entry_with_hashes(
    prev_version_id: &str,
    new_state: &Value,
    current_update_key: PreRotatedUpdateKey,
    next_key_hashes: &[String],
    version_time: &str,
) -> Result<WebvhLogEntry> {
    if next_key_hashes.is_empty() {
        return Err(SdkError::Serialization(
            "an update entry must commit to at least one next key".into(),
        ));
    }
    build_next_entry(
        prev_version_id,
        new_state,
        current_update_key,
        next_key_hashes,
        None,
        version_time,
    )
}

/// Build the entry that permanently deactivates the DID: `deactivated: true` and no further
/// update keys. [`verify_did_log`](crate::webvh::verify_did_log) accepts no entry after it.
pub fn create_deactivation_entry(
    prev_version_id: &str,
    final_state: &Value,
    current_update_key: PreRotatedUpdateKey,
    version_time: &str,
) -> Result<WebvhLogEntry> {
    build_next_entry(
        prev_version_id,
        final_state,
        current_update_key,
        &[],
        Some(true),
        version_time,
    )
}

fn build_next_entry(
    prev_version_id: &str,
    new_state: &Value,
    current_update_key: PreRotatedUpdateKey,
    next_key_hashes: &[String],
    deactivated: Option<bool>,
    version_time: &str,
) -> Result<WebvhLogEntry> {
    let prev_num: u64 = prev_version_id
        .split_once('-')
        .and_then(|(n, _)| n.parse().ok())
        .ok_or_else(|| {
            SdkError::Deserialization(format!("invalid previous versionId '{prev_version_id}'"))
        })?;
    let next_num = prev_num
        .checked_add(1)
        .ok_or_else(|| SdkError::Serialization("version number overflow".into()))?;

    let params = WebvhParameters {
        method: None,
        scid: None,
        update_keys: Some(vec![current_update_key.multikey()]),
        next_key_hashes: Some(next_key_hashes.to_vec()),
        witness: None,
        watchers: None,
        portable: None,
        deactivated,
        ttl: None,
    };

    let entry_for_hash = json!({
        "versionId": prev_version_id,
        "versionTime": version_time,
        "parameters": params,
        "state": new_state,
    });
    let entry_hash = compute_jcs_entry_hash(&entry_for_hash)?;
    let version_id = format!("{next_num}-{entry_hash}");

    let entry_for_sign = json!({
        "versionId": version_id,
        "versionTime": version_time,
        "parameters": params,
        "state": new_state,
    });
    let proof = current_update_key.consume_to_sign(&entry_for_sign, version_time)?;
    let proof_val = serde_json::to_value(proof)
        .map_err(|e| SdkError::Serialization(format!("failed to serialize proof: {e}")))?;

    Ok(WebvhLogEntry {
        version_id,
        version_time: version_time.to_string(),
        parameters: params,
        state: new_state.clone(),
        proof: vec![proof_val],
    })
}

/// Format a slice of log entries as a `did.jsonl` string (one compact JSON line per entry).
pub fn serialize_did_jsonl(entries: &[WebvhLogEntry]) -> Result<String> {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&entry.to_json_line()?);
        out.push('\n');
    }
    Ok(out)
}

/// Build the canonical bytes signed by a legacy Ed25519 `did:key` to prove reciprocal
/// control of an `alsoKnownAs` alias (R12): `b"layr0-alias-v1\n" || did_webvh`.
pub fn alias_proof_message(did_webvh: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(ALIAS_PROOF_DOMAIN_LABEL.len() + 1 + did_webvh.len());
    msg.extend_from_slice(ALIAS_PROOF_DOMAIN_LABEL.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(did_webvh.as_bytes());
    msg
}
