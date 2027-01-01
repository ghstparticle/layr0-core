//! Streaming authenticated encryption and wire format for `layr0-blob-v1`
//! E2E-encrypted off-relay blob pointers.
//!
//! # Cryptographic construction
//!
//! - **AEAD:** ChaCha20-Poly1305 (RFC 8439, via `aws-lc-rs`, matching the rest of `layr0-core`).
//! - **Key & nonce:** Fresh CSPRNG 32-byte key (wrapped in [`Zeroizing`]) and 4-byte random
//!   nonce prefix per blob. Per-chunk 12-byte nonce is `nonce_prefix[0..4] || chunk_index_u64_be`.
//! - **Per-chunk AAD:**
//!   `b"layr0-blob-v1\0" || plaintext_sha256 (32 B) || (recipient_did.len() as u32).to_be_bytes() || recipient_did || chunk_index_u64_be || [is_final_u8]`
//!   This cryptographically binds every chunk to the exact unpadded plaintext digest, recipient
//!   DID, chunk sequence position, and stream terminator so chunks cannot be reordered,
//!   truncated, or transplanted across blobs or recipients — without any chicken-and-egg
//!   dependency on the relay-assigned `blob_id`.
//! - **Coarse bucket padding:** Each encrypted chunk on the wire is exactly `chunk_bytes` bytes
//!   (default `65_536` bytes): `[real_len: u32 LE][plaintext (real_len B)][zero pad]` sealed with
//!   a 16-byte Poly1305 tag (`max_data_per_chunk = chunk_bytes - 20`). Total ciphertext size is
//!   padded up with zero-data chunks to coarse stepped buckets (`64 KiB`, `256 KiB`, `1 MiB`,
//!   `4 MiB`, `16 MiB`, `64 MiB`, `100 MiB`), obscuring exact plaintext length while keeping
//!   streaming RAM usage strictly `O(chunk_bytes)`.

use std::fmt;
use std::io::{Read, Write};

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use base64::prelude::*;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Wire type discriminator for `layr0-blob-v1` JSON pointers.
pub const BLOB_POINTER_TYPE_V1: &str = "layr0-blob-v1";

/// AEAD algorithm identifier in `layr0-blob-v1` pointers.
pub const BLOB_AEAD_CHACHA20_POLY1305: &str = "chacha20-poly1305";

/// Default encrypted chunk size on the wire (64 KiB).
pub const DEFAULT_BLOB_CHUNK_BYTES: usize = 65_536;

/// Minimum permitted `chunk_bytes` when parsing/decrypting untrusted pointers.
pub const MIN_BLOB_CHUNK_BYTES: usize = 1024;

/// Maximum permitted `chunk_bytes` when parsing/decrypting untrusted pointers (1 MiB).
pub const MAX_BLOB_CHUNK_BYTES: usize = 1_048_576;

/// Default hard cap on blob ciphertext size (`1525 * 65_536 = 99_942_400` bytes, cleanly under
/// Cloudflare Free/Pro's `100_000_000`-byte decimal edge request body limit while remaining an
/// exact multiple of `DEFAULT_BLOB_CHUNK_BYTES`).
pub const MAX_BLOB_CIPHERTEXT_BYTES: u64 = 99_942_400;

/// Length of the random key in bytes (256-bit ChaCha20-Poly1305 key).
pub const BLOB_KEY_LEN: usize = 32;

/// Length of the random per-blob nonce prefix in bytes (4-byte prefix + 8-byte BE counter = 12 B).
pub const BLOB_NONCE_PREFIX_LEN: usize = 4;

/// Poly1305 authentication tag length in bytes.
pub const BLOB_TAG_LEN: usize = 16;

/// Inner chunk length-prefix length (`real_len: u32 LE`).
pub const BLOB_CHUNK_LEN_PREFIX: usize = 4;

/// Total per-chunk framing overhead (`real_len` + Poly1305 tag).
pub const BLOB_CHUNK_OVERHEAD: usize = BLOB_CHUNK_LEN_PREFIX + BLOB_TAG_LEN;

/// Domain-separation prefix for per-chunk AEAD associated data.
const BLOB_AAD_DOMAIN: &[u8] = b"layr0-blob-v1\0";

/// Coarse ciphertext size buckets (each an exact multiple of `65_536` bytes, including `10 MiB`
/// for the free relay tier and capped at `99_942_400` under the 100 MB decimal edge limit).
pub const BLOB_SIZE_BUCKETS: [u64; 8] = [
    64 * 1024,        // 64 KiB
    256 * 1024,       // 256 KiB
    1024 * 1024,      // 1 MiB
    4 * 1024 * 1024,  // 4 MiB
    10 * 1024 * 1024, // 10 MiB (fits free relay cap without jumping to 16 MiB)
    16 * 1024 * 1024, // 16 MiB
    64 * 1024 * 1024, // 64 MiB
    99_942_400,       // 1525 * 64 KiB (< 100_000_000 decimal edge cap)
];

/// Errors returned by `layr0-blob-v1` crypto, framing, and pointer validation.
#[derive(Debug, Error)]
pub enum BlobError {
    #[error("invalid blob pointer: {0}")]
    InvalidPointer(String),

    #[error("unsafe blob filename rejected: {0}")]
    UnsafeFilename(String),

    #[error("blob size {actual} bytes exceeds cap {max} bytes")]
    SizeLimitExceeded { actual: u64, max: u64 },

    #[error("blob ciphertext length mismatch: expected {expected} bytes, got {actual}")]
    CiphertextLengthMismatch { expected: u64, actual: u64 },

    #[error("blob ciphertext SHA-256 verification failed")]
    CiphertextDigestMismatch,

    #[error("blob plaintext length mismatch: expected {expected} bytes, got {actual}")]
    PlaintextLengthMismatch { expected: u64, actual: u64 },

    #[error("blob plaintext SHA-256 verification failed")]
    PlaintextDigestMismatch,

    #[error("blob chunk {chunk_index} AEAD authentication or framing failed")]
    ChunkAuthenticationFailed { chunk_index: u64 },

    #[error("blob chunk index overflow")]
    ChunkIndexOverflow,

    #[error("blob crypto error: {0}")]
    Crypto(String),

    #[error("blob I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Cryptographic material and digests produced by encrypting a blob.
#[derive(Clone)]
pub struct EncryptedBlobMeta {
    pub aead: String,
    pub chunk_bytes: usize,
    pub key: Zeroizing<[u8; BLOB_KEY_LEN]>,
    pub nonce_prefix: [u8; BLOB_NONCE_PREFIX_LEN],
    pub ciphertext_bytes: u64,
    pub ciphertext_sha256: [u8; 32],
    pub plaintext_bytes: u64,
    pub plaintext_sha256: [u8; 32],
}

impl fmt::Debug for EncryptedBlobMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedBlobMeta")
            .field("aead", &self.aead)
            .field("chunk_bytes", &self.chunk_bytes)
            .field("key", &"<redacted>")
            .field("nonce_prefix", &hex::encode(self.nonce_prefix))
            .field("ciphertext_bytes", &self.ciphertext_bytes)
            .field("ciphertext_sha256", &hex::encode(self.ciphertext_sha256))
            .field("plaintext_bytes", &self.plaintext_bytes)
            .field("plaintext_sha256", &hex::encode(self.plaintext_sha256))
            .finish()
    }
}

impl EncryptedBlobMeta {
    /// Lowercase 64-hex `ciphertext_sha256`.
    pub fn ciphertext_sha256_hex(&self) -> String {
        hex::encode(self.ciphertext_sha256)
    }

    /// Lowercase 64-hex `plaintext_sha256`.
    pub fn plaintext_sha256_hex(&self) -> String {
        hex::encode(self.plaintext_sha256)
    }

    /// Build a [`BlobPointerV1`] once the relay has assigned `blob_id` and `expires_at`.
    pub fn into_pointer(
        self,
        blob_id: String,
        relay_url: String,
        filename: String,
        media_type: String,
        expires_at: String,
        caption: Option<String>,
    ) -> Result<BlobPointerV1, BlobError> {
        let safe_filename = validate_safe_filename(&filename)?;
        validate_blob_id(&blob_id)?;
        validate_media_type(&media_type)?;
        let pointer = BlobPointerV1 {
            pointer_type: BLOB_POINTER_TYPE_V1.to_string(),
            blob_id,
            relay_url,
            aead: self.aead,
            chunk_bytes: self.chunk_bytes,
            key_b64: Zeroizing::new(BASE64_URL_SAFE_NO_PAD.encode(*self.key)),
            nonce_prefix_b64: BASE64_URL_SAFE_NO_PAD.encode(self.nonce_prefix),
            ciphertext_bytes: self.ciphertext_bytes,
            ciphertext_sha256: hex::encode(self.ciphertext_sha256),
            plaintext_bytes: self.plaintext_bytes,
            plaintext_sha256: hex::encode(self.plaintext_sha256),
            filename: safe_filename,
            media_type,
            expires_at,
            caption,
        };
        Ok(pointer)
    }
}

/// Wire JSON representation of a `layr0-blob-v1` E2E-encrypted blob pointer.
///
/// The symmetric key `key_b64` is wrapped in [`Zeroizing`] and redacted in [`fmt::Debug`].
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPointerV1 {
    #[serde(rename = "type")]
    pub pointer_type: String,
    pub blob_id: String,
    pub relay_url: String,
    pub aead: String,
    pub chunk_bytes: usize,
    #[serde(
        serialize_with = "serialize_zeroizing_string",
        deserialize_with = "deserialize_zeroizing_string"
    )]
    pub key_b64: Zeroizing<String>,
    pub nonce_prefix_b64: String,
    pub ciphertext_bytes: u64,
    pub ciphertext_sha256: String,
    pub plaintext_bytes: u64,
    pub plaintext_sha256: String,
    pub filename: String,
    pub media_type: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
}

impl fmt::Debug for BlobPointerV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobPointerV1")
            .field("pointer_type", &self.pointer_type)
            .field("blob_id", &self.blob_id)
            .field("relay_url", &self.relay_url)
            .field("aead", &self.aead)
            .field("chunk_bytes", &self.chunk_bytes)
            .field("key_b64", &"<redacted>")
            .field("nonce_prefix_b64", &self.nonce_prefix_b64)
            .field("ciphertext_bytes", &self.ciphertext_bytes)
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("plaintext_bytes", &self.plaintext_bytes)
            .field("plaintext_sha256", &self.plaintext_sha256)
            .field("filename", &self.filename)
            .field("media_type", &self.media_type)
            .field("expires_at", &self.expires_at)
            .field("caption", &self.caption)
            .finish()
    }
}

/// Decoded, validated cryptographic parameters extracted from a [`BlobPointerV1`].
pub struct ValidatedBlobPointer {
    pub pointer: BlobPointerV1,
    pub key: Zeroizing<[u8; BLOB_KEY_LEN]>,
    pub nonce_prefix: [u8; BLOB_NONCE_PREFIX_LEN],
    pub ciphertext_sha256: [u8; 32],
    pub plaintext_sha256: [u8; 32],
    pub safe_filename: String,
}

impl BlobPointerV1 {
    /// Validate all structural, cryptographic-parameter, size-cap, and filename invariants
    /// (excluding network/SSRF validation of `relay_url`, which belongs to the HTTP layer).
    pub fn validate(&self, max_ciphertext_bytes: u64) -> Result<ValidatedBlobPointer, BlobError> {
        if self.pointer_type != BLOB_POINTER_TYPE_V1 {
            return Err(BlobError::InvalidPointer(format!(
                "unsupported pointer type '{}', expected '{BLOB_POINTER_TYPE_V1}'",
                self.pointer_type
            )));
        }
        validate_blob_id(&self.blob_id)?;
        if self.aead != BLOB_AEAD_CHACHA20_POLY1305 {
            return Err(BlobError::InvalidPointer(format!(
                "unsupported AEAD '{}', expected '{BLOB_AEAD_CHACHA20_POLY1305}'",
                self.aead
            )));
        }
        if !(MIN_BLOB_CHUNK_BYTES..=MAX_BLOB_CHUNK_BYTES).contains(&self.chunk_bytes) {
            return Err(BlobError::InvalidPointer(format!(
                "chunk_bytes {} out of allowed range {}..={}",
                self.chunk_bytes, MIN_BLOB_CHUNK_BYTES, MAX_BLOB_CHUNK_BYTES
            )));
        }
        if self.ciphertext_bytes == 0 {
            return Err(BlobError::InvalidPointer(
                "ciphertext_bytes must be non-zero".to_string(),
            ));
        }
        if self.ciphertext_bytes > max_ciphertext_bytes {
            return Err(BlobError::SizeLimitExceeded {
                actual: self.ciphertext_bytes,
                max: max_ciphertext_bytes,
            });
        }
        let chunk_u64 = self.chunk_bytes as u64;
        if self.ciphertext_bytes % chunk_u64 != 0 {
            return Err(BlobError::InvalidPointer(format!(
                "ciphertext_bytes {} is not a multiple of chunk_bytes {}",
                self.ciphertext_bytes, self.chunk_bytes
            )));
        }
        let chunk_count = self.ciphertext_bytes / chunk_u64;
        let max_data_per_chunk = (self.chunk_bytes - BLOB_CHUNK_OVERHEAD) as u64;
        let max_possible_plaintext = chunk_count.saturating_mul(max_data_per_chunk);
        if self.plaintext_bytes > max_possible_plaintext {
            return Err(BlobError::InvalidPointer(format!(
                "plaintext_bytes {} exceeds maximum capacity {} for {} chunks",
                self.plaintext_bytes, max_possible_plaintext, chunk_count
            )));
        }

        let key_vec = Zeroizing::new(
            BASE64_URL_SAFE_NO_PAD
                .decode(self.key_b64.as_bytes())
                .map_err(|_| BlobError::InvalidPointer("invalid base64url key_b64".to_string()))?,
        );
        if key_vec.len() != BLOB_KEY_LEN {
            return Err(BlobError::InvalidPointer(format!(
                "key_b64 decoded to {} bytes, expected {BLOB_KEY_LEN}",
                key_vec.len()
            )));
        }
        let mut key = Zeroizing::new([0u8; BLOB_KEY_LEN]);
        key.copy_from_slice(&key_vec);

        let nonce_vec = BASE64_URL_SAFE_NO_PAD
            .decode(self.nonce_prefix_b64.as_bytes())
            .map_err(|_| {
                BlobError::InvalidPointer("invalid base64url nonce_prefix_b64".to_string())
            })?;
        if nonce_vec.len() != BLOB_NONCE_PREFIX_LEN {
            return Err(BlobError::InvalidPointer(format!(
                "nonce_prefix_b64 decoded to {} bytes, expected {BLOB_NONCE_PREFIX_LEN}",
                nonce_vec.len()
            )));
        }
        let mut nonce_prefix = [0u8; BLOB_NONCE_PREFIX_LEN];
        nonce_prefix.copy_from_slice(&nonce_vec);

        let ciphertext_sha256 = parse_hex_sha256(&self.ciphertext_sha256, "ciphertext_sha256")?;
        let plaintext_sha256 = parse_hex_sha256(&self.plaintext_sha256, "plaintext_sha256")?;
        let safe_filename = validate_safe_filename(&self.filename)?;
        validate_media_type(&self.media_type)?;

        Ok(ValidatedBlobPointer {
            pointer: self.clone(),
            key,
            nonce_prefix,
            ciphertext_sha256,
            plaintext_sha256,
            safe_filename,
        })
    }
}

/// Parse a [`BlobPointerV1`] from either a direct `layr0-blob-v1` JSON object or a
/// received-message JSON wrapper emitted by `layr0 receive --json` / `layr0 wait --json`
/// (`{"message": {"untrusted_peer_data": {"text": "<pointer json>"}}}` or
/// `{"message": {"text": "<pointer json>"}}`).
pub fn parse_blob_pointer_json(raw: &str) -> Result<BlobPointerV1, BlobError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BlobError::InvalidPointer("empty pointer JSON".to_string()));
    }
    let val: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| BlobError::InvalidPointer(format!("malformed JSON: {e}")))?;

    if val.get("type").and_then(serde_json::Value::as_str) == Some(BLOB_POINTER_TYPE_V1) {
        return serde_json::from_value(val)
            .map_err(|e| BlobError::InvalidPointer(format!("invalid layr0-blob-v1 fields: {e}")));
    }

    // Unwrap `layr0 receive --json` / `layr0 wait --json` envelopes
    // (`{"message": {"provenance": "untrusted_peer_data", "data": {"text": "..."}}}`
    // or `{"message": {"untrusted_peer_data": {"text": "..."}}}` or `{"message": {"text": "..."}}`).
    let nested_text = val
        .get("message")
        .and_then(|m| {
            m.get("data")
                .and_then(|d| d.get("text"))
                .or_else(|| m.get("untrusted_peer_data").and_then(|u| u.get("text")))
                .or_else(|| m.get("text"))
        })
        .and_then(serde_json::Value::as_str);

    if let Some(inner) = nested_text {
        return serde_json::from_str(inner.trim()).map_err(|e| {
            BlobError::InvalidPointer(format!(
                "message payload is not a valid layr0-blob-v1 JSON pointer: {e}"
            ))
        });
    }

    Err(BlobError::InvalidPointer(
        "JSON input is neither a layr0-blob-v1 pointer nor a received message containing one"
            .to_string(),
    ))
}

/// Validate a relay-assigned `blob_id`: strictly 32 lowercase hexadecimal characters.
pub fn validate_blob_id(blob_id: &str) -> Result<(), BlobError> {
    if blob_id.len() != 32
        || !blob_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(BlobError::InvalidPointer(
            "blob_id must match ^[0-9a-f]{32}$".to_string(),
        ));
    }
    Ok(())
}

/// Strictly validate an untrusted peer-supplied filename as a safe single basename.
///
/// Fail-closed: rejects empty names, path separators (`/` or `\`), traversal sequences (`..`),
/// NUL/control/bidi characters, leading dots (`.hidden`), trailing dots/spaces, names over
/// 255 bytes, and Windows reserved device names.
pub fn validate_safe_filename(raw: &str) -> Result<String, BlobError> {
    if raw.is_empty() {
        return Err(BlobError::UnsafeFilename("filename is empty".to_string()));
    }
    if raw.len() > 255 {
        return Err(BlobError::UnsafeFilename(
            "filename exceeds 255 bytes".to_string(),
        ));
    }
    if raw.starts_with('.') {
        return Err(BlobError::UnsafeFilename(
            "filename must not start with '.'".to_string(),
        ));
    }
    if raw.ends_with('.') || raw.ends_with(' ') || raw.starts_with(' ') {
        return Err(BlobError::UnsafeFilename(
            "filename must not start or end with whitespace or '.'".to_string(),
        ));
    }
    if raw.contains("..") {
        return Err(BlobError::UnsafeFilename(
            "filename must not contain '..'".to_string(),
        ));
    }
    for ch in raw.chars() {
        if matches!(ch, '/' | '\\' | '\0' | ':') || ch.is_control() || is_bidi_or_format_control(ch)
        {
            return Err(BlobError::UnsafeFilename(
                "filename contains forbidden path separator or control character".to_string(),
            ));
        }
    }
    let stem = raw.split('.').next().unwrap_or(raw).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(BlobError::UnsafeFilename(
            "filename uses a reserved OS device name".to_string(),
        ));
    }
    Ok(raw.to_string())
}

/// Produce a safe outgoing filename from a local path's basename, stripping unsafe characters
/// or falling back to `"blob.bin"` if the local basename is not safe for transmission.
pub fn sanitize_outgoing_filename(raw: &str) -> String {
    if let Ok(ok) = validate_safe_filename(raw) {
        return ok;
    }
    let mut cleaned = String::with_capacity(raw.len().min(255));
    for ch in raw.chars() {
        if cleaned.len() >= 200 {
            break;
        }
        if matches!(ch, '/' | '\\' | '\0' | ':') || ch.is_control() || is_bidi_or_format_control(ch)
        {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == ' ');
    validate_safe_filename(trimmed).unwrap_or_else(|_| "blob.bin".to_string())
}

fn is_bidi_or_format_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{061C}'
            | '\u{FEFF}'
    )
}

/// Validate a `media_type` value on both send and receive paths.
pub fn validate_media_type(raw: &str) -> Result<(), BlobError> {
    if raw.is_empty() || raw.len() > 255 || raw.chars().any(char::is_control) {
        return Err(BlobError::InvalidPointer(
            "invalid media_type header value".to_string(),
        ));
    }
    Ok(())
}

/// Compute the coarse bucketed total ciphertext length for `plaintext_bytes` and `chunk_bytes`.
pub fn bucketed_ciphertext_bytes(
    plaintext_bytes: u64,
    chunk_bytes: usize,
) -> Result<u64, BlobError> {
    if !(MIN_BLOB_CHUNK_BYTES..=MAX_BLOB_CHUNK_BYTES).contains(&chunk_bytes) {
        return Err(BlobError::InvalidPointer(format!(
            "chunk_bytes {} out of allowed range {}..={}",
            chunk_bytes, MIN_BLOB_CHUNK_BYTES, MAX_BLOB_CHUNK_BYTES
        )));
    }
    let chunk_u64 = chunk_bytes as u64;
    let max_data = (chunk_bytes - BLOB_CHUNK_OVERHEAD) as u64;
    let min_chunks = if plaintext_bytes == 0 {
        1
    } else {
        plaintext_bytes.div_ceil(max_data)
    };
    let min_ciphertext = min_chunks.saturating_mul(chunk_u64);
    if chunk_bytes == DEFAULT_BLOB_CHUNK_BYTES {
        for bucket in BLOB_SIZE_BUCKETS {
            if min_ciphertext <= bucket {
                return Ok(bucket);
            }
        }
    }
    Ok(min_ciphertext)
}

/// Build the per-chunk 12-byte AEAD nonce: `nonce_prefix[0..4] || chunk_index_u64_be`.
pub fn build_chunk_nonce(
    nonce_prefix: &[u8; BLOB_NONCE_PREFIX_LEN],
    chunk_index: u64,
) -> Result<Nonce, BlobError> {
    if chunk_index == u64::MAX {
        return Err(BlobError::ChunkIndexOverflow);
    }
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[0..4].copy_from_slice(nonce_prefix);
    nonce_bytes[4..12].copy_from_slice(&chunk_index.to_be_bytes());
    Ok(Nonce::assume_unique_for_key(nonce_bytes))
}

/// Build the per-chunk AEAD associated data binding protocol version, unpadded plaintext digest,
/// recipient DID, chunk sequence index, and stream-end flag.
pub fn build_chunk_aad(
    plaintext_sha256: &[u8; 32],
    recipient_did: &str,
    chunk_index: u64,
    is_final: bool,
) -> Result<Vec<u8>, BlobError> {
    let did_bytes = recipient_did.as_bytes();
    let did_len = u32::try_from(did_bytes.len())
        .map_err(|_| BlobError::InvalidPointer("recipient_did too long".to_string()))?;
    let mut aad = Vec::with_capacity(BLOB_AAD_DOMAIN.len() + 32 + 4 + did_bytes.len() + 8 + 1);
    aad.extend_from_slice(BLOB_AAD_DOMAIN);
    aad.extend_from_slice(plaintext_sha256);
    aad.extend_from_slice(&did_len.to_be_bytes());
    aad.extend_from_slice(did_bytes);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(u8::from(is_final));
    Ok(aad)
}

/// Compute `(plaintext_bytes, plaintext_sha256)` over an arbitrary reader in constant memory.
pub fn hash_reader<R: Read>(reader: &mut R) -> Result<(u64, [u8; 32]), BlobError> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; DEFAULT_BLOB_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| BlobError::InvalidPointer("plaintext size overflow".to_string()))?;
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((total, digest))
}

/// Stream-encrypt plaintext into `ciphertext_out` using `layr0-blob-v1`, returning the fresh
/// symmetric key, nonce prefix, and exact plaintext/ciphertext digests.
///
/// Caller passes the pre-computed `plaintext_bytes` and `plaintext_sha256` (e.g. from
/// [`hash_reader`]) so per-chunk AAD binds `plaintext_sha256` in a single encryption pass with
/// `O(chunk_bytes)` RAM. Verifies that `plaintext_in` actually yields the exact expected length
/// and digest (fail-closed against concurrent file modification TOCTOU!).
pub fn encrypt_blob_stream<R: Read, W: Write>(
    plaintext_in: &mut R,
    ciphertext_out: &mut W,
    recipient_did: &str,
    plaintext_bytes: u64,
    plaintext_sha256: [u8; 32],
    chunk_bytes: usize,
    max_ciphertext_bytes: u64,
) -> Result<EncryptedBlobMeta, BlobError> {
    if !(MIN_BLOB_CHUNK_BYTES..=MAX_BLOB_CHUNK_BYTES).contains(&chunk_bytes) {
        return Err(BlobError::InvalidPointer(format!(
            "chunk_bytes {} out of allowed range {}..={}",
            chunk_bytes, MIN_BLOB_CHUNK_BYTES, MAX_BLOB_CHUNK_BYTES
        )));
    }
    if recipient_did.is_empty() {
        return Err(BlobError::InvalidPointer(
            "recipient_did must not be empty".to_string(),
        ));
    }

    let target_ciphertext_bytes = bucketed_ciphertext_bytes(plaintext_bytes, chunk_bytes)?;
    if target_ciphertext_bytes > max_ciphertext_bytes {
        return Err(BlobError::SizeLimitExceeded {
            actual: target_ciphertext_bytes,
            max: max_ciphertext_bytes,
        });
    }
    let total_chunks = target_ciphertext_bytes / (chunk_bytes as u64);
    let max_data_per_chunk = chunk_bytes - BLOB_CHUNK_OVERHEAD;
    let inner_frame_len = chunk_bytes - BLOB_TAG_LEN;

    let mut key = Zeroizing::new([0u8; BLOB_KEY_LEN]);
    let mut nonce_prefix = [0u8; BLOB_NONCE_PREFIX_LEN];
    OsRng.fill_bytes(&mut *key);
    OsRng.fill_bytes(&mut nonce_prefix);

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*key)
        .map_err(|_| BlobError::Crypto("failed to initialize ChaCha20-Poly1305 key".to_string()))?;
    let cipher = LessSafeKey::new(unbound);

    let mut ct_hasher = Sha256::new();
    let mut pt_verify_hasher = Sha256::new();
    let mut total_pt_read: u64 = 0;
    let mut frame = Zeroizing::new(vec![0u8; chunk_bytes]);

    for chunk_index in 0..total_chunks {
        let is_final = chunk_index + 1 == total_chunks;
        frame.fill(0);
        let read_len = read_up_to(
            plaintext_in,
            &mut frame[BLOB_CHUNK_LEN_PREFIX..BLOB_CHUNK_LEN_PREFIX + max_data_per_chunk],
        )?;
        if read_len > 0 {
            pt_verify_hasher
                .update(&frame[BLOB_CHUNK_LEN_PREFIX..BLOB_CHUNK_LEN_PREFIX + read_len]);
            total_pt_read = total_pt_read.saturating_add(read_len as u64);
        }
        let real_len_u32 = u32::try_from(read_len)
            .map_err(|_| BlobError::InvalidPointer("chunk length overflow".to_string()))?;
        frame[0..BLOB_CHUNK_LEN_PREFIX].copy_from_slice(&real_len_u32.to_le_bytes());

        let nonce = build_chunk_nonce(&nonce_prefix, chunk_index)?;
        let aad_bytes = build_chunk_aad(&plaintext_sha256, recipient_did, chunk_index, is_final)?;
        let tag = cipher
            .seal_in_place_separate_tag(nonce, Aad::from(&aad_bytes), &mut frame[..inner_frame_len])
            .map_err(|_| BlobError::Crypto("AEAD seal failed".to_string()))?;
        frame[inner_frame_len..chunk_bytes].copy_from_slice(tag.as_ref());

        ciphertext_out.write_all(&frame[..chunk_bytes])?;
        ct_hasher.update(&frame[..chunk_bytes]);
    }

    // Ensure no trailing bytes remain in the input (detects file growth during read).
    let mut extra = [0u8; 1];
    if plaintext_in.read(&mut extra)? != 0 || total_pt_read != plaintext_bytes {
        return Err(BlobError::PlaintextLengthMismatch {
            expected: plaintext_bytes,
            actual: total_pt_read,
        });
    }
    let observed_pt_sha256: [u8; 32] = pt_verify_hasher.finalize().into();
    if !bool::from(observed_pt_sha256.ct_eq(&plaintext_sha256)) {
        return Err(BlobError::PlaintextDigestMismatch);
    }

    let ciphertext_sha256: [u8; 32] = ct_hasher.finalize().into();
    Ok(EncryptedBlobMeta {
        aead: BLOB_AEAD_CHACHA20_POLY1305.to_string(),
        chunk_bytes,
        key,
        nonce_prefix,
        ciphertext_bytes: target_ciphertext_bytes,
        ciphertext_sha256,
        plaintext_bytes,
        plaintext_sha256,
    })
}

/// Convenience in-memory helper to encrypt a byte slice into `(ciphertext, EncryptedBlobMeta)`.
pub fn encrypt_blob_bytes(
    plaintext: &[u8],
    recipient_did: &str,
    chunk_bytes: usize,
) -> Result<(Vec<u8>, EncryptedBlobMeta), BlobError> {
    let plaintext_sha256: [u8; 32] = Sha256::digest(plaintext).into();
    let plaintext_bytes = plaintext.len() as u64;
    let target = bucketed_ciphertext_bytes(plaintext_bytes, chunk_bytes)?;
    let mut ct = Vec::with_capacity(usize::try_from(target).unwrap_or(0));
    let mut cursor = std::io::Cursor::new(plaintext);
    let meta = encrypt_blob_stream(
        &mut cursor,
        &mut ct,
        recipient_did,
        plaintext_bytes,
        plaintext_sha256,
        chunk_bytes,
        MAX_BLOB_CIPHERTEXT_BYTES,
    )?;
    Ok((ct, meta))
}

/// Stream-decrypt ciphertext from `ciphertext_in` into `plaintext_out`, verifying:
/// 1. Exact `ciphertext_bytes` length and constant-time `ciphertext_sha256` digest
/// 2. Every chunk's ChaCha20-Poly1305 tag + per-chunk AAD (`plaintext_sha256 || recipient_did || chunk_index || is_final`)
/// 3. Canonical zero-byte padding (no non-zero pad bytes and no data after a partial/empty chunk)
/// 4. Exact `plaintext_bytes` length and constant-time `plaintext_sha256` digest
///
/// **IMPORTANT:** Callers writing to disk MUST write `plaintext_out` into an unexposed `0600`
/// temporary file and delete it immediately if this function returns `Err`, committing/publishing
/// the output file ONLY after `Ok(())` returns.
pub fn decrypt_blob_stream<R: Read, W: Write>(
    ciphertext_in: &mut R,
    plaintext_out: &mut W,
    validated: &ValidatedBlobPointer,
    recipient_did: &str,
) -> Result<(), BlobError> {
    let chunk_bytes = validated.pointer.chunk_bytes;
    let total_chunks = validated.pointer.ciphertext_bytes / (chunk_bytes as u64);
    let max_data_per_chunk = chunk_bytes - BLOB_CHUNK_OVERHEAD;
    let inner_frame_len = chunk_bytes - BLOB_TAG_LEN;

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*validated.key)
        .map_err(|_| BlobError::Crypto("failed to initialize ChaCha20-Poly1305 key".to_string()))?;
    let cipher = LessSafeKey::new(unbound);

    let mut ct_hasher = Sha256::new();
    let mut pt_hasher = Sha256::new();
    let mut total_ct_read: u64 = 0;
    let mut total_pt_written: u64 = 0;
    let mut saw_partial_chunk = false;
    let mut buf = Zeroizing::new(vec![0u8; chunk_bytes]);

    for chunk_index in 0..total_chunks {
        let is_final = chunk_index + 1 == total_chunks;
        let read_n = read_up_to(ciphertext_in, &mut buf[..chunk_bytes])?;
        total_ct_read = total_ct_read.saturating_add(read_n as u64);
        if read_n != chunk_bytes {
            return Err(BlobError::CiphertextLengthMismatch {
                expected: validated.pointer.ciphertext_bytes,
                actual: total_ct_read,
            });
        }
        ct_hasher.update(&buf[..chunk_bytes]);

        let nonce = build_chunk_nonce(&validated.nonce_prefix, chunk_index)?;
        let aad_bytes = build_chunk_aad(
            &validated.plaintext_sha256,
            recipient_did,
            chunk_index,
            is_final,
        )?;
        let opened = cipher
            .open_in_place(nonce, Aad::from(&aad_bytes), &mut buf[..chunk_bytes])
            .map_err(|_| BlobError::ChunkAuthenticationFailed { chunk_index })?;
        if opened.len() != inner_frame_len {
            return Err(BlobError::ChunkAuthenticationFailed { chunk_index });
        }

        let mut len_bytes = [0u8; BLOB_CHUNK_LEN_PREFIX];
        len_bytes.copy_from_slice(&opened[0..BLOB_CHUNK_LEN_PREFIX]);
        let real_len = u32::from_le_bytes(len_bytes) as usize;
        if real_len > max_data_per_chunk {
            return Err(BlobError::ChunkAuthenticationFailed { chunk_index });
        }
        if saw_partial_chunk && real_len > 0 {
            return Err(BlobError::ChunkAuthenticationFailed { chunk_index });
        }
        if real_len < max_data_per_chunk {
            saw_partial_chunk = true;
        }
        // Reject any non-zero padding byte (canonical padding invariant).
        if opened[BLOB_CHUNK_LEN_PREFIX + real_len..inner_frame_len]
            .iter()
            .any(|&b| b != 0)
        {
            return Err(BlobError::ChunkAuthenticationFailed { chunk_index });
        }

        if real_len > 0 {
            let data = &opened[BLOB_CHUNK_LEN_PREFIX..BLOB_CHUNK_LEN_PREFIX + real_len];
            plaintext_out.write_all(data)?;
            pt_hasher.update(data);
            total_pt_written = total_pt_written.saturating_add(real_len as u64);
        }
    }

    // Fail closed if extra trailing bytes exist after the expected ciphertext stream.
    let mut extra = [0u8; 1];
    if ciphertext_in.read(&mut extra)? != 0 {
        return Err(BlobError::CiphertextLengthMismatch {
            expected: validated.pointer.ciphertext_bytes,
            actual: total_ct_read.saturating_add(1),
        });
    }

    let computed_ct_sha256: [u8; 32] = ct_hasher.finalize().into();
    if !bool::from(computed_ct_sha256.ct_eq(&validated.ciphertext_sha256)) {
        return Err(BlobError::CiphertextDigestMismatch);
    }

    if total_pt_written != validated.pointer.plaintext_bytes {
        return Err(BlobError::PlaintextLengthMismatch {
            expected: validated.pointer.plaintext_bytes,
            actual: total_pt_written,
        });
    }

    let computed_pt_sha256: [u8; 32] = pt_hasher.finalize().into();
    if !bool::from(computed_pt_sha256.ct_eq(&validated.plaintext_sha256)) {
        return Err(BlobError::PlaintextDigestMismatch);
    }

    Ok(())
}

/// Convenience in-memory helper to decrypt and fully verify a blob ciphertext slice.
pub fn decrypt_blob_bytes(
    ciphertext: &[u8],
    pointer: &BlobPointerV1,
    recipient_did: &str,
    max_ciphertext_bytes: u64,
) -> Result<Vec<u8>, BlobError> {
    let validated = pointer.validate(max_ciphertext_bytes)?;
    // Verify ciphertext length and digest up front before touching AEAD.
    if ciphertext.len() as u64 != validated.pointer.ciphertext_bytes {
        return Err(BlobError::CiphertextLengthMismatch {
            expected: validated.pointer.ciphertext_bytes,
            actual: ciphertext.len() as u64,
        });
    }
    let observed_ct: [u8; 32] = Sha256::digest(ciphertext).into();
    if !bool::from(observed_ct.ct_eq(&validated.ciphertext_sha256)) {
        return Err(BlobError::CiphertextDigestMismatch);
    }

    let mut pt =
        Vec::with_capacity(usize::try_from(validated.pointer.plaintext_bytes).unwrap_or(0));
    let mut cursor = std::io::Cursor::new(ciphertext);
    decrypt_blob_stream(&mut cursor, &mut pt, &validated, recipient_did)?;
    Ok(pt)
}

fn read_up_to<R: Read>(reader: &mut R, dst: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < dst.len() {
        match reader.read(&mut dst[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn parse_hex_sha256(raw: &str, field: &str) -> Result<[u8; 32], BlobError> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(BlobError::InvalidPointer(format!(
            "{field} must be 64 lowercase hex characters"
        )));
    }
    let bytes = hex::decode(raw)
        .map_err(|_| BlobError::InvalidPointer(format!("invalid hex in {field}")))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn serialize_zeroizing_string<S>(val: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(val.as_str())
}

fn deserialize_zeroizing_string<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut s = String::deserialize(deserializer)?;
    let out = Zeroizing::new(s.clone());
    s.zeroize();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const ALICE_DID: &str = "did:webvh:QmTestScid123:directory.layr0.dev:agents:alice";
    const BOB_DID: &str = "did:webvh:QmTestScid456:directory.layr0.dev:agents:bob";
    const TEST_BLOB_ID: &str = "0123456789abcdef0123456789abcdef";

    fn encrypt_with_pointer(plaintext: &[u8], recipient_did: &str) -> (Vec<u8>, BlobPointerV1) {
        let (ct, meta) =
            encrypt_blob_bytes(plaintext, recipient_did, DEFAULT_BLOB_CHUNK_BYTES).unwrap();
        let ptr = meta
            .into_pointer(
                TEST_BLOB_ID.to_string(),
                "https://relay.layr0.dev".to_string(),
                "firmware.bin".to_string(),
                "application/octet-stream".to_string(),
                "2027-01-01T00:00:00Z".to_string(),
                None,
            )
            .unwrap();
        (ct, ptr)
    }

    #[test]
    fn round_trip_canonical_sizes_and_coarse_buckets() {
        let cases: &[(usize, u64)] = &[
            (0, 64 * 1024),
            (1, 64 * 1024),
            (65_516, 64 * 1024),
            (65_536, 256 * 1024),
            (200_000, 256 * 1024),
            (994_304, 1024 * 1024), // 971 KiB -> exact 1 MiB bucket
        ];
        for &(len, expected_bucket) in cases {
            let plaintext: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
                .collect();
            let (ct, ptr) = encrypt_with_pointer(&plaintext, BOB_DID);
            assert_eq!(ct.len() as u64, expected_bucket, "len={len}");
            assert_eq!(ptr.ciphertext_bytes, expected_bucket, "len={len}");
            assert_eq!(ptr.plaintext_bytes, len as u64, "len={len}");
            let decrypted =
                decrypt_blob_bytes(&ct, &ptr, BOB_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap();
            assert_eq!(decrypted, plaintext, "len={len}");
        }
    }

    #[test]
    fn ciphertext_bit_flip_fails_closed() {
        let plaintext = vec![0x42u8; 70_000];
        let (mut ct, ptr) = encrypt_with_pointer(&plaintext, BOB_DID);
        // 1. Flip a bit without updating ciphertext_sha256 -> digest mismatch.
        ct[123] ^= 0x01;
        let err = decrypt_blob_bytes(&ct, &ptr, BOB_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap_err();
        assert!(matches!(err, BlobError::CiphertextDigestMismatch), "{err}");

        // 2. Even if an attacker also rewrites ciphertext_sha256 in a tampered pointer -> AEAD fails.
        let mut forged = ptr.clone();
        forged.ciphertext_sha256 = hex::encode(Sha256::digest(&ct));
        let err = decrypt_blob_bytes(&ct, &forged, BOB_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap_err();
        assert!(
            matches!(err, BlobError::ChunkAuthenticationFailed { chunk_index: 0 }),
            "{err}"
        );
    }

    #[test]
    fn chunk_swap_reordering_fails_closed() {
        let plaintext = vec![0x5Au8; 100_000]; // 256 KiB bucket (4 chunks)
        let (mut ct, mut ptr) = encrypt_with_pointer(&plaintext, BOB_DID);
        let c0 = ct[0..DEFAULT_BLOB_CHUNK_BYTES].to_vec();
        let c1 = ct[DEFAULT_BLOB_CHUNK_BYTES..2 * DEFAULT_BLOB_CHUNK_BYTES].to_vec();
        ct[0..DEFAULT_BLOB_CHUNK_BYTES].copy_from_slice(&c1);
        ct[DEFAULT_BLOB_CHUNK_BYTES..2 * DEFAULT_BLOB_CHUNK_BYTES].copy_from_slice(&c0);
        // Even with recomputed ciphertext_sha256, chunk AAD & nonce index reject reordering.
        ptr.ciphertext_sha256 = hex::encode(Sha256::digest(&ct));
        let err = decrypt_blob_bytes(&ct, &ptr, BOB_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap_err();
        assert!(
            matches!(err, BlobError::ChunkAuthenticationFailed { chunk_index: 0 }),
            "{err}"
        );
    }

    #[test]
    fn chunk_truncation_of_trailing_padding_chunk_fails_closed_via_is_final_aad() {
        // 65_536 bytes of plaintext occupies 2 data chunks + 2 zero-padding chunks (4 chunks total).
        // Truncating the final zero-padding chunk leaves all plaintext bytes intact, so ONLY the
        // `is_final` flag in chunk AAD prevents a valid-looking truncated stream!
        let plaintext = vec![0x33u8; 65_536];
        let (ct, mut ptr) = encrypt_with_pointer(&plaintext, BOB_DID);
        assert_eq!(ct.len(), 4 * DEFAULT_BLOB_CHUNK_BYTES);
        let truncated = &ct[..3 * DEFAULT_BLOB_CHUNK_BYTES];
        ptr.ciphertext_bytes = truncated.len() as u64;
        ptr.ciphertext_sha256 = hex::encode(Sha256::digest(truncated));
        let err =
            decrypt_blob_bytes(truncated, &ptr, BOB_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap_err();
        assert!(
            matches!(err, BlobError::ChunkAuthenticationFailed { chunk_index: 2 }),
            "{err}"
        );
    }

    #[test]
    fn aad_binds_chunk_index_and_is_final_distinctly() {
        let digest = [0xABu8; 32];
        let aad0 = build_chunk_aad(&digest, BOB_DID, 0, false).unwrap();
        let aad1 = build_chunk_aad(&digest, BOB_DID, 1, false).unwrap();
        let aad0_final = build_chunk_aad(&digest, BOB_DID, 0, true).unwrap();
        assert_ne!(aad0, aad1, "AAD must bind chunk_index");
        assert_ne!(aad0, aad0_final, "AAD must bind is_final");
    }

    #[test]
    fn wrong_recipient_did_aad_fails_closed() {
        let plaintext = b"top secret firmware image";
        let (ct, ptr) = encrypt_with_pointer(plaintext, BOB_DID);
        let err = decrypt_blob_bytes(&ct, &ptr, ALICE_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap_err();
        assert!(
            matches!(err, BlobError::ChunkAuthenticationFailed { chunk_index: 0 }),
            "{err}"
        );
    }

    #[test]
    fn plaintext_sha256_tamper_fails_closed() {
        let plaintext = b"hello blob world";
        let (ct, mut ptr) = encrypt_with_pointer(plaintext, BOB_DID);
        ptr.plaintext_sha256 = "0".repeat(64);
        let err = decrypt_blob_bytes(&ct, &ptr, BOB_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap_err();
        assert!(
            matches!(
                err,
                BlobError::ChunkAuthenticationFailed { .. } | BlobError::PlaintextDigestMismatch
            ),
            "{err}"
        );
    }

    #[test]
    fn debug_redacts_key_b64() {
        let (_, ptr) = encrypt_with_pointer(b"secret", BOB_DID);
        let dbg = format!("{ptr:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains(ptr.key_b64.as_str()), "{dbg}");
    }

    #[test]
    fn filename_sanitization_rejects_traversal_and_unsafe_names_fail_closed() {
        for ok in [
            "firmware.bin",
            "report-2026_v1.tar.gz",
            "a",
            "my file (1).txt",
        ] {
            assert_eq!(validate_safe_filename(ok).unwrap(), ok);
        }
        for bad in [
            "",
            ".",
            "..",
            "../secret",
            "../../etc/passwd",
            "/abs/path",
            "/etc/passwd",
            "a/b",
            "a\\b",
            "sub\\..\\file",
            "foo\0bar",
            "line\nbreak.txt",
            "tab\tname.txt",
            ".bashrc",
            ".env",
            "foo..bar",
            "trailing.",
            "trailing ",
            " leading",
            "C:evil.exe",
            "CON.txt",
            "nul",
            "bidi\u{202E}txt.exe",
            &"a".repeat(256),
        ] {
            assert!(
                validate_safe_filename(bad).is_err(),
                "expected filename {bad:?} to be rejected fail-closed"
            );
        }
    }

    proptest! {
        #[test]
        fn proptest_round_trip_any_small_or_multi_chunk_payload(
            data in proptest::collection::vec(any::<u8>(), 0..140_000)
        ) {
            let (ct, meta) = encrypt_blob_bytes(&data, BOB_DID, DEFAULT_BLOB_CHUNK_BYTES).unwrap();
            prop_assert_eq!(ct.len() as u64, meta.ciphertext_bytes);
            prop_assert!(BLOB_SIZE_BUCKETS.contains(&meta.ciphertext_bytes));
            let ptr = meta.into_pointer(
                TEST_BLOB_ID.to_string(),
                "https://relay.layr0.dev".to_string(),
                "payload.bin".to_string(),
                "application/octet-stream".to_string(),
                "2027-01-01T00:00:00Z".to_string(),
                None,
            ).unwrap();
            let recovered = decrypt_blob_bytes(&ct, &ptr, BOB_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap();
            prop_assert_eq!(recovered, data);
        }
    }

    #[test]
    fn padding_buckets_fit_free_10mib_and_edge_100mb_caps() {
        for &bucket in &BLOB_SIZE_BUCKETS {
            assert_eq!(bucket % (DEFAULT_BLOB_CHUNK_BYTES as u64), 0);
            assert!(bucket <= MAX_BLOB_CIPHERTEXT_BYTES);
            assert!(bucket <= 100_000_000);
        }
        // 5 MiB plaintext must land in the 10 MiB bucket (not 16 MiB).
        let five_mib = 5 * 1024 * 1024;
        assert_eq!(
            bucketed_ciphertext_bytes(five_mib, DEFAULT_BLOB_CHUNK_BYTES).unwrap(),
            10 * 1024 * 1024
        );
        // 65 MiB plaintext must pad cleanly under the 100,000,000-byte decimal edge limit.
        let sixty_five_mib = 65 * 1024 * 1024;
        let top = bucketed_ciphertext_bytes(sixty_five_mib, DEFAULT_BLOB_CHUNK_BYTES).unwrap();
        assert_eq!(top, 99_942_400);
        assert!(top <= 100_000_000);
        assert_eq!(top % (DEFAULT_BLOB_CHUNK_BYTES as u64), 0);
    }

    #[test]
    fn invalid_chunk_bytes_and_media_type_fail_closed_without_panicking() {
        for bad_chunk in [0, 1, 19, 20, 1023, MAX_BLOB_CHUNK_BYTES + 1] {
            assert!(matches!(
                bucketed_ciphertext_bytes(10, bad_chunk),
                Err(BlobError::InvalidPointer(_))
            ));
            assert!(matches!(
                encrypt_blob_bytes(b"hello", BOB_DID, bad_chunk),
                Err(BlobError::InvalidPointer(_))
            ));
        }

        let (_, meta) = encrypt_blob_bytes(b"hello", BOB_DID, DEFAULT_BLOB_CHUNK_BYTES).unwrap();
        for bad_mt in ["", "text/plain\r\nX-Injected: 1", &"a".repeat(256)] {
            assert!(matches!(
                meta.clone().into_pointer(
                    TEST_BLOB_ID.to_string(),
                    "https://relay.layr0.dev".to_string(),
                    "ok.txt".to_string(),
                    bad_mt.to_string(),
                    "2027-01-01T00:00:00Z".to_string(),
                    None,
                ),
                Err(BlobError::InvalidPointer(_))
            ));
        }
    }

    #[test]
    fn chunks_use_distinct_nonces_with_be_counter() {
        // Known-answer 2+ chunk check: independently decrypt chunk 1 using explicit
        // `nonce_prefix || 1u64.to_be_bytes()`. Forcing the chunk counter to 0 fails closed.
        let plaintext = vec![0x00u8; 70_000];
        let (ct, meta) = encrypt_blob_bytes(&plaintext, BOB_DID, DEFAULT_BLOB_CHUNK_BYTES).unwrap();
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*meta.key).unwrap();
        let cipher = LessSafeKey::new(unbound);

        let mut chunk1 = ct[DEFAULT_BLOB_CHUNK_BYTES..2 * DEFAULT_BLOB_CHUNK_BYTES].to_vec();
        let aad1 = build_chunk_aad(&meta.plaintext_sha256, BOB_DID, 1, false).unwrap();

        // Opening chunk 1 with counter 0 MUST fail.
        let mut wrong_nonce_bytes = [0u8; 12];
        wrong_nonce_bytes[0..4].copy_from_slice(&meta.nonce_prefix);
        wrong_nonce_bytes[4..12].copy_from_slice(&0u64.to_be_bytes());
        let mut chunk1_wrong = chunk1.clone();
        assert!(cipher
            .open_in_place(
                Nonce::assume_unique_for_key(wrong_nonce_bytes),
                Aad::from(&aad1),
                &mut chunk1_wrong,
            )
            .is_err());

        // Opening chunk 1 with exact counter 1 MUST succeed and recover the expected length.
        let mut right_nonce_bytes = [0u8; 12];
        right_nonce_bytes[0..4].copy_from_slice(&meta.nonce_prefix);
        right_nonce_bytes[4..12].copy_from_slice(&1u64.to_be_bytes());
        let opened = cipher
            .open_in_place(
                Nonce::assume_unique_for_key(right_nonce_bytes),
                Aad::from(&aad1),
                &mut chunk1,
            )
            .unwrap();
        let expected_rem =
            (plaintext.len() - (DEFAULT_BLOB_CHUNK_BYTES - BLOB_CHUNK_OVERHEAD)) as u32;
        assert_eq!(&opened[0..4], &expected_rem.to_le_bytes());
    }

    /// Seal arbitrary inner frames (`chunk_bytes - 16` bytes each) with valid AEAD tags and
    /// matching AADs to simulate a malicious sender forging framing invariants inside valid AEAD.
    fn seal_forged_blob(
        advertised_plaintext_bytes: u64,
        advertised_plaintext_sha256: [u8; 32],
        frames: &[Vec<u8>],
    ) -> (Vec<u8>, BlobPointerV1) {
        let chunk_bytes = DEFAULT_BLOB_CHUNK_BYTES;
        let inner_len = chunk_bytes - BLOB_TAG_LEN;
        let key = [0x11u8; BLOB_KEY_LEN];
        let nonce_prefix = [0x22u8; BLOB_NONCE_PREFIX_LEN];
        let cipher = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key).unwrap());

        let mut ct = Vec::with_capacity(frames.len() * chunk_bytes);
        for (i, frame) in frames.iter().enumerate() {
            assert_eq!(frame.len(), inner_len);
            let mut buf = frame.clone();
            let is_final = i + 1 == frames.len();
            let nonce = build_chunk_nonce(&nonce_prefix, i as u64).unwrap();
            let aad =
                build_chunk_aad(&advertised_plaintext_sha256, BOB_DID, i as u64, is_final).unwrap();
            let tag = cipher
                .seal_in_place_separate_tag(nonce, Aad::from(&aad), &mut buf)
                .unwrap();
            ct.extend_from_slice(&buf);
            ct.extend_from_slice(tag.as_ref());
        }

        let ptr = BlobPointerV1 {
            pointer_type: BLOB_POINTER_TYPE_V1.to_string(),
            blob_id: TEST_BLOB_ID.to_string(),
            relay_url: "https://relay.layr0.dev".to_string(),
            aead: BLOB_AEAD_CHACHA20_POLY1305.to_string(),
            chunk_bytes,
            key_b64: Zeroizing::new(BASE64_URL_SAFE_NO_PAD.encode(key)),
            nonce_prefix_b64: BASE64_URL_SAFE_NO_PAD.encode(nonce_prefix),
            ciphertext_bytes: ct.len() as u64,
            ciphertext_sha256: hex::encode(Sha256::digest(&ct)),
            plaintext_bytes: advertised_plaintext_bytes,
            plaintext_sha256: hex::encode(advertised_plaintext_sha256),
            filename: "forged.bin".to_string(),
            media_type: "application/octet-stream".to_string(),
            expires_at: "2027-01-01T00:00:00Z".to_string(),
            caption: None,
        };
        (ct, ptr)
    }

    fn make_inner_frame(real_len: u32, payload: &[u8]) -> Vec<u8> {
        let inner_len = DEFAULT_BLOB_CHUNK_BYTES - BLOB_TAG_LEN;
        let mut frame = vec![0u8; inner_len];
        frame[0..4].copy_from_slice(&real_len.to_le_bytes());
        frame[4..4 + payload.len()].copy_from_slice(payload);
        frame
    }

    #[test]
    fn forged_sender_false_plaintext_sha256_fails_closed() {
        let data = b"hello forged digest";
        let frame = make_inner_frame(data.len() as u32, data);
        let fake_digest = [0xAAu8; 32];
        let (ct, ptr) = seal_forged_blob(data.len() as u64, fake_digest, &[frame]);
        let err = decrypt_blob_bytes(&ct, &ptr, BOB_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap_err();
        assert!(matches!(err, BlobError::PlaintextDigestMismatch), "{err}");
    }

    #[test]
    fn forged_sender_false_plaintext_bytes_fails_closed() {
        let data = b"hello forged len";
        let frame = make_inner_frame(data.len() as u32, data);
        let real_digest: [u8; 32] = Sha256::digest(data).into();
        let (ct, ptr) = seal_forged_blob((data.len() + 1) as u64, real_digest, &[frame]);
        let err = decrypt_blob_bytes(&ct, &ptr, BOB_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap_err();
        assert!(
            matches!(
                err,
                BlobError::PlaintextLengthMismatch {
                    expected: 17,
                    actual: 16
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn forged_sender_out_of_range_real_len_fails_closed() {
        let max_data = (DEFAULT_BLOB_CHUNK_BYTES - BLOB_CHUNK_OVERHEAD) as u32;
        for bad_len in [max_data + 1, u32::MAX] {
            let frame = make_inner_frame(bad_len, &[]);
            let digest: [u8; 32] = Sha256::digest(b"").into();
            let (ct, ptr) = seal_forged_blob(0, digest, &[frame]);
            let err =
                decrypt_blob_bytes(&ct, &ptr, BOB_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap_err();
            assert!(
                matches!(err, BlobError::ChunkAuthenticationFailed { chunk_index: 0 }),
                "bad_len={bad_len}: {err}"
            );
        }
    }

    #[test]
    fn forged_sender_nonzero_padding_fails_closed() {
        let data = b"hello";
        let mut frame = make_inner_frame(data.len() as u32, data);
        let last = frame.len() - 1;
        frame[last] = 0x01; // covert non-zero padding byte inside valid AEAD
        let digest: [u8; 32] = Sha256::digest(data).into();
        let (ct, ptr) = seal_forged_blob(data.len() as u64, digest, &[frame]);
        let err = decrypt_blob_bytes(&ct, &ptr, BOB_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap_err();
        assert!(
            matches!(err, BlobError::ChunkAuthenticationFailed { chunk_index: 0 }),
            "{err}"
        );
    }

    #[test]
    fn forged_sender_data_after_partial_chunk_fails_closed() {
        let f0 = make_inner_frame(5, b"hello");
        let f1 = make_inner_frame(5, b"world");
        let digest: [u8; 32] = Sha256::digest(b"helloworld").into();
        let (ct, ptr) = seal_forged_blob(10, digest, &[f0, f1]);
        let err = decrypt_blob_bytes(&ct, &ptr, BOB_DID, MAX_BLOB_CIPHERTEXT_BYTES).unwrap_err();
        assert!(
            matches!(err, BlobError::ChunkAuthenticationFailed { chunk_index: 1 }),
            "{err}"
        );
    }
}
