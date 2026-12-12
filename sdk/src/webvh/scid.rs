//! SCID, entryHash, pre-rotation key hash, and DID-to-HTTPS helpers for `did:webvh` v1.0.

use serde_json::Value;
use sha2::{Digest, Sha256};

use layr0_core::identity::mldsa::{MULTIHASH_SHA2_256_CODE, MULTIHASH_SHA2_256_LEN};

use crate::error::{Result, SdkError};
use crate::jcs::canonicalize_value;

/// Literal SCID placeholder used during inception entry construction.
pub const SCID_PLACEHOLDER: &str = "{SCID}";

/// Normative `did:webvh` v1.0 method parameter value.
pub const WEBVH_METHOD_V1: &str = "did:webvh:1.0";

/// Hard length bound for a base58btc-encoded 34-byte `sha2-256` multihash.
///
/// A valid 34-byte multihash encodes to 46-47 base58 characters. Rejecting
/// oversized inputs before `bs58::decode` prevents $O(N^2)$ CPU exhaustion.
pub const MAX_SHA256_MULTIHASH_B58_LEN: usize = 64;

/// Compute `base58btc(multihash(data, sha2-256))`.
pub fn sha256_multihash_b58(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut mh = [0u8; 34];
    mh[0] = MULTIHASH_SHA2_256_CODE;
    mh[1] = MULTIHASH_SHA2_256_LEN;
    mh[2..].copy_from_slice(&digest);
    bs58::encode(&mh).into_string()
}

/// Validate that a base58btc string decodes to a valid 34-byte `sha2-256` multihash.
pub fn validate_sha256_multihash_b58(s: &str) -> Result<[u8; 34]> {
    if s.len() > MAX_SHA256_MULTIHASH_B58_LEN {
        return Err(SdkError::Deserialization(format!(
            "base58 multihash exceeds maximum length of {MAX_SHA256_MULTIHASH_B58_LEN} chars (got {})",
            s.len()
        )));
    }
    let decoded = bs58::decode(s)
        .into_vec()
        .map_err(|e| SdkError::Deserialization(format!("invalid base58 multihash '{s}': {e}")))?;
    if decoded.len() != 34
        || decoded[0] != MULTIHASH_SHA2_256_CODE
        || decoded[1] != MULTIHASH_SHA2_256_LEN
    {
        return Err(SdkError::Deserialization(format!(
            "multihash '{s}' is not a valid sha2-256 multihash (expected 0x12 0x20 || 32 bytes)"
        )));
    }
    let mut out = [0u8; 34];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Compute `base58btc(multihash(JCS(value), sha2-256))`.
pub fn compute_jcs_entry_hash(entry_without_proof: &Value) -> Result<String> {
    let jcs = canonicalize_value(entry_without_proof)?;
    Ok(sha256_multihash_b58(&jcs))
}

/// Compute the pre-rotation key hash: `base58btc(multihash(multikey_utf8, sha2-256))`.
pub fn compute_next_key_hash(multikey: &str) -> String {
    sha256_multihash_b58(multikey.as_bytes())
}

/// Recursively replace every occurrence of `from` with `to` inside JSON strings.
pub fn replace_json_strings(val: &Value, from: &str, to: &str) -> Value {
    match val {
        Value::String(s) => Value::String(s.replace(from, to)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| replace_json_strings(v, from, to))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.replace(from, to), replace_json_strings(v, from, to));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Parsed components of a `did:webvh:<SCID>:<domain>[:path...]` identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedWebvhDid {
    pub scid: String,
    pub host_encoded: String,
    pub path_segments: Vec<String>,
}

impl ParsedWebvhDid {
    /// Parse and validate a `did:webvh:<SCID>:<domain>[:path]` identifier.
    pub fn parse(did: &str) -> Result<Self> {
        let rest = did.strip_prefix("did:webvh:").ok_or_else(|| {
            SdkError::Deserialization(format!("not a did:webvh identifier: {did}"))
        })?;
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() < 2 {
            return Err(SdkError::Deserialization(format!(
                "did:webvh must contain at least SCID and host: {did}"
            )));
        }
        let scid = parts[0];
        validate_sha256_multihash_b58(scid)?;

        let host_encoded = parts[1];
        if host_encoded.is_empty()
            || host_encoded.contains('/')
            || host_encoded.contains('?')
            || host_encoded.contains('#')
            || host_encoded.contains("..")
        {
            return Err(SdkError::Deserialization(format!(
                "invalid did:webvh host segment '{host_encoded}'"
            )));
        }

        let mut path_segments = Vec::with_capacity(parts.len() - 2);
        for seg in &parts[2..] {
            if seg.is_empty()
                || *seg == "."
                || *seg == ".."
                || seg.contains('/')
                || seg.contains('\\')
                || seg.contains('?')
                || seg.contains('#')
            {
                return Err(SdkError::Deserialization(format!(
                    "invalid did:webvh path segment '{seg}'"
                )));
            }
            path_segments.push((*seg).to_string());
        }

        Ok(Self {
            scid: scid.to_string(),
            host_encoded: host_encoded.to_string(),
            path_segments,
        })
    }

    /// Transform this `did:webvh` DID to its HTTPS `did.jsonl` URL per did:webvh v1.0.
    pub fn to_https_log_url(&self) -> String {
        let host = self.host_encoded.replace("%3A", ":").replace("%3a", ":");
        if self.path_segments.is_empty() {
            format!("https://{host}/.well-known/did.jsonl")
        } else {
            format!("https://{host}/{}/did.jsonl", self.path_segments.join("/"))
        }
    }

    /// Transform this `did:webvh` DID to its sibling HTTPS `did-witness.json` URL.
    pub fn to_https_witness_url(&self) -> String {
        let host = self.host_encoded.replace("%3A", ":").replace("%3a", ":");
        if self.path_segments.is_empty() {
            format!("https://{host}/.well-known/did-witness.json")
        } else {
            format!(
                "https://{host}/{}/did-witness.json",
                self.path_segments.join("/")
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn oversized_multihash_and_scid_rejected_fast() {
        let bomb = "z".repeat(240_000);
        let t = Instant::now();
        assert!(validate_sha256_multihash_b58(&bomb).is_err());
        assert!(ParsedWebvhDid::parse(&format!("did:webvh:{bomb}:example.com")).is_err());
        assert!(
            t.elapsed() < Duration::from_millis(100),
            "oversized base58 multihash rejection took {:?}",
            t.elapsed()
        );
    }
}
