//! MultiMail v2 `X-MM-Proof` chunked CBOR proof bundle codec & verifier (R21, R22, R23).
//!
//! Fits dual ML-DSA-65 COSE proofs (`service claim` + `agent delegation` + optional
//! `agent ML-DSA-65 pk`) cleanly inside Cloudflare Email Service custom-header limits:
//! - Outbound `X-MM-Proof` v4 chunks are encoded at `<= 980` base64url chars
//!   (`len("X-MM-Proof-16: ") + 980 = 995 <= 998` RFC 5322 §2.1.1 hard line cap), while
//!   decoding accepts up to `1,900` base64url chars per chunk (`<= 2,048 B` per-header value cap).
//! - Total custom header bytes (conservatively counting header names, `": "`, values,
//!   and `"\r\n"`) are capped at `16,384 B`. When extra custom headers would push the
//!   total over `16,384 B`, the encoder automatically drops the optional `agent pk`
//!   (setting `pk=0` in the manifest for online resolution) and NEVER truncates a signature.
//!
//! # Security Invariants
//! 1. **Chunk completeness & uniqueness:** Missing, extra (`> n` or `0`), or duplicate
//!    `X-MM-Proof-k` headers are rejected fail-closed (`Invalid`, never "first wins" or partial).
//! 2. **Whole-bundle integrity:** Manifest `h=` equals `base64url(SHA-256(reassembled_bundle))`
//!    checked in constant time; truncation or reordering fails immediately.
//! 3. **Message binding (`msg`):** Service claim `msg` equals `SHA-256` over canonical
//!    `layr0-mm-msg-v1` (Message-ID, normalized From, Date, sorted normalized To, Subject, body-sha256).
//! 4. **Triple `From` agreement:** `From` addr-spec == `service_claim.from` == `pol.from`.
//! 5. **Delegation issuer & capability binding:** Leaf delegation `iss == manifest.agent_did`
//!    and `cmd` authorizes `/email/send` (or the caller-supplied `required_cmd`).
//! 6. **Typestate output:** [`VerifiedProofBundle`] can only be constructed by
//!    [`verify_mm_proof_headers`] or [`verify_mm_proof_headers_with_cmd`].

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Cursor;

use base64::prelude::*;
use ciborium::Value as CborValue;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use layr0_core::auth::Capability;
use layr0_core::identity::{KeyIdMultihash, MlDsa65KeyPair, MlDsa65PublicKey};

use crate::cose::{
    parse_cose, sign1_mldsa65, verify_sign1_mldsa65, IssuerKeySet, ParsedCose, TYP_LAYR0_MM_SERVICE,
};
use crate::delegation_v2::{
    compute_proof_multihash, normalize_addr_spec, verify_delegation_chain_v2, DelegationV2Error,
    PolicyContext, ProofMultihash, VerifiedDelegation, CLOCK_SKEW_SECS,
    DEFAULT_EMAIL_DELEGATION_TTL_SECS,
};
use crate::error::{Result, SdkError};

/// `X-MM-Proof` manifest format version (`v=3`).
pub const MM_PROOF_VERSION: u8 = 3;

/// `X-MM-Proof` manifest format version (`v=4`, Cloudflare Email Service structured `send()`).
pub const MM_PROOF_VERSION_V4: u8 = 4;

/// Maximum base64url characters per `X-MM-Proof-k` chunk header value accepted during decoding.
pub const MM_PROOF_CHUNK_MAX_CHARS: usize = 1_900;

/// Outbound `X-MM-Proof-k` v4 chunk size in base64url characters so every emitted unfolded
/// header line fits within RFC 5322 §2.1.1's hard 998-octet line cap:
/// `len("X-MM-Proof-16: ") + 980 = 15 + 980 = 995 <= 998`.
pub const MM_PROOF_ENCODE_CHUNK_CHARS: usize = 980;

/// Maximum number of `X-MM-Proof-1..n` chunks allowed in a manifest.
const MAX_MM_PROOF_CHUNKS: usize = 16;

/// Cloudflare Email Service per-`X-`-header value cap (2,048 bytes).
pub const CF_MAX_HEADER_VALUE_BYTES: usize = 2_048;

/// Cloudflare Email Service combined custom-headers cap (16,384 bytes).
pub const CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES: usize = 16_384;

/// Maximum bundle raw byte size accepted during decode (16 KiB).
pub const MAX_MM_BUNDLE_RAW_BYTES: usize = 16_384;

/// Domain separation label for the MultiMail v2 (`X-MM-Proof` v3) canonical message binding hash (R22).
pub const MM_MSG_DOMAIN_LABEL: &str = "layr0-mm-msg-v1";

/// Domain separation label for the MultiMail v2 canonical MIME leaf body hash (`mm-body-v1`, §5.4).
pub const MM_BODY_DOMAIN_LABEL_V1: &str = "layr0-mm-body-v1";

/// Domain separation label for the MultiMail v2 (`X-MM-Proof` v4) canonical message binding hash (§5.6).
pub const MM_MSG_DOMAIN_LABEL_V2: &str = "layr0-mm-msg-v2";

/// Default UCAN capability required on the agent delegation for MultiMail v2 email sending.
pub const DEFAULT_MM_REQUIRED_CMD: &str = "/email/send";

/// CTE-decoded MIME leaf part for `mm-body-v1` canonical body hashing (§5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalMimeLeaf {
    /// Declared `Content-Type` (`type/subtype`; optional `; params` stripped).
    pub content_type: String,
    /// Optional declared `charset` parameter (only used when `content_type` starts with `text/`).
    pub charset: Option<String>,
    /// CTE-decoded leaf content bytes.
    pub content: Vec<u8>,
}

/// Compute the `mm-body-v1` canonical body hash over CTE-decoded MIME leaf parts in
/// depth-first document order (§5.4).
///
/// - Rejects zero-leaf messages (`EmptyBodyLeaves`).
/// - Rejects malformed/control-char `Content-Type` or `multipart/*` containers.
/// - For `text/*` leaves: transcodes from allowlisted charset (`utf-8`, `us-ascii`,
///   `iso-8859-1`, `windows-1252`; default `utf-8` when `None`) to UTF-8, normalizes
///   `\r\n`/`\r`/`\n` to `\r\n`, strips trailing SP/HTAB per line, removes trailing
///   empty lines, and terminates non-empty text with a single `\r\n`.
/// - For non-`text/*` leaves: hashes CTE-decoded bytes verbatim.
/// - `leaf_i = SHA-256("layr0-mm-body-v1\n" || ct || "\n" || bytes)`
/// - `body_hash = SHA-256(leaf_1 || leaf_2 || ... || leaf_n)`
pub fn canonical_body_hash(leaves: &[CanonicalMimeLeaf]) -> Result<[u8; 32]> {
    if leaves.is_empty() {
        return Err(MmProofError::EmptyBodyLeaves.into());
    }

    let mut aggregate = Sha256::new();
    for leaf in leaves {
        let ct = canonicalize_content_type(&leaf.content_type)?;
        let bytes: Cow<'_, [u8]> = if ct.starts_with("text/") {
            let charset = match leaf.charset.as_deref() {
                None => "utf-8".to_string(),
                Some(raw_cs) => {
                    if raw_cs.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(MmProofError::UnsupportedCharset(raw_cs.to_string()).into());
                    }
                    trim_sp_htab(raw_cs).to_ascii_lowercase()
                }
            };
            let decoded = transcode_to_utf8(&charset, &leaf.content)?;
            Cow::Owned(canonicalize_text_body(&decoded))
        } else {
            Cow::Borrowed(leaf.content.as_slice())
        };

        let mut leaf_hasher = Sha256::new();
        leaf_hasher.update(MM_BODY_DOMAIN_LABEL_V1.as_bytes());
        leaf_hasher.update(b"\n");
        leaf_hasher.update(ct.as_bytes());
        leaf_hasher.update(b"\n");
        leaf_hasher.update(bytes.as_ref());
        let leaf_digest = leaf_hasher.finalize();
        aggregate.update(leaf_digest);
    }

    let final_digest = aggregate.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&final_digest);
    Ok(out)
}

/// Unfold RFC 5322 CRLF+WSP and decode RFC 2047 encoded-words in a `Subject` header (§5.5).
///
/// 1. Rejects NUL (`\0`) in raw input.
/// 2. Removes `\r\n` immediately followed by SP (`0x20`) or HTAB (`0x09`), preserving the WSP.
/// 3. Decodes RFC 2047 `=?charset?B|Q?text?=` tokens (`utf-8`, `us-ascii`, `iso-8859-1`,
///    `windows-1252`), collapsing linear whitespace strictly between adjacent encoded-words.
/// 4. Trims leading and trailing SP and HTAB only.
/// 5. Fails closed if the decoded subject contains `\r`, `\n`, or `\0`.
pub fn decode_subject(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(MmProofError::MalformedSubject("raw subject contains NUL".into()).into());
    }

    let unfolded = unfold_crlf_wsp(raw);

    enum Segment<'a> {
        Wsp(&'a str),
        Plain(&'a str),
        Encoded(String),
    }

    let mut segments: Vec<Segment<'_>> = Vec::new();
    let bytes = unfolded.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b' ' | b'\t') {
            let start = i;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            segments.push(Segment::Wsp(&unfolded[start..i]));
        } else {
            let start = i;
            while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            let tok = &unfolded[start..i];
            if tok.len() >= 7 && tok.starts_with("=?") && tok.ends_with("?=") {
                let decoded = decode_rfc2047_word(tok)?;
                segments.push(Segment::Encoded(decoded));
            } else {
                segments.push(Segment::Plain(tok));
            }
        }
    }

    let mut out = String::with_capacity(unfolded.len());
    for (idx, seg) in segments.iter().enumerate() {
        match seg {
            Segment::Plain(s) => out.push_str(s),
            Segment::Encoded(s) => out.push_str(s),
            Segment::Wsp(ws) => {
                let prev_is_enc = idx > 0 && matches!(segments[idx - 1], Segment::Encoded(_));
                let next_is_enc =
                    idx + 1 < segments.len() && matches!(segments[idx + 1], Segment::Encoded(_));
                if !(prev_is_enc && next_is_enc) {
                    out.push_str(ws);
                }
            }
        }
    }

    let trimmed = trim_sp_htab(&out);
    if trimmed.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(MmProofError::MalformedSubject(
            "decoded subject contains CR, LF, or NUL".into(),
        )
        .into());
    }

    Ok(trimmed.to_string())
}

fn unfold_crlf_wsp(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len()
            && bytes[i] == b'\r'
            && bytes[i + 1] == b'\n'
            && matches!(bytes[i + 2], b' ' | b'\t')
        {
            i += 2;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("removing ASCII CRLF from valid UTF-8 preserves UTF-8")
}

fn decode_rfc2047_word(tok: &str) -> std::result::Result<String, MmProofError> {
    let inner = &tok[2..tok.len() - 2];
    let mut parts = inner.split('?');
    let charset_raw = parts
        .next()
        .ok_or_else(|| MmProofError::MalformedSubject("missing charset in encoded-word".into()))?;
    let encoding = parts
        .next()
        .ok_or_else(|| MmProofError::MalformedSubject("missing encoding in encoded-word".into()))?;
    let encoded_text = parts
        .next()
        .ok_or_else(|| MmProofError::MalformedSubject("missing text in encoded-word".into()))?;
    if parts.next().is_some() {
        return Err(MmProofError::MalformedSubject(
            "unexpected '?' inside RFC 2047 encoded-word".into(),
        ));
    }

    if charset_raw.is_empty() || charset_raw.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(MmProofError::UnsupportedCharset(charset_raw.to_string()));
    }
    let charset = charset_raw.to_ascii_lowercase();

    if encoded_text
        .bytes()
        .any(|b| !(0x21..=0x7e).contains(&b) || b == b'?')
    {
        return Err(MmProofError::MalformedSubject(
            "invalid characters in RFC 2047 encoded-text".into(),
        ));
    }

    let decoded_bytes = match encoding {
        "B" | "b" => BASE64_STANDARD.decode(encoded_text).map_err(|_| {
            MmProofError::MalformedSubject("invalid RFC 2047 B-encoding base64".into())
        })?,
        "Q" | "q" => decode_rfc2047_q(encoded_text)?,
        other => {
            return Err(MmProofError::MalformedSubject(format!(
                "unsupported RFC 2047 encoding '{other}'"
            )));
        }
    };

    transcode_to_utf8(&charset, &decoded_bytes)
}

fn decode_rfc2047_q(text: &str) -> std::result::Result<Vec<u8>, MmProofError> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'_' => {
                out.push(b' ');
                i += 1;
            }
            b'=' => {
                if i + 2 >= bytes.len() {
                    return Err(MmProofError::MalformedSubject(
                        "truncated '=' escape in RFC 2047 Q-encoding".into(),
                    ));
                }
                let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                    MmProofError::MalformedSubject(
                        "invalid hex digit in RFC 2047 Q-encoding".into(),
                    )
                })?;
                let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                    MmProofError::MalformedSubject(
                        "invalid hex digit in RFC 2047 Q-encoding".into(),
                    )
                })?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(out)
}

fn canonicalize_content_type(raw: &str) -> std::result::Result<String, MmProofError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(MmProofError::InvalidContentType(
            "content-type contains control character".into(),
        ));
    }
    let media = trim_sp_htab(raw.split(';').next().unwrap_or("")).to_ascii_lowercase();
    let Some((ty, sub)) = media.split_once('/') else {
        return Err(MmProofError::InvalidContentType(format!(
            "missing '/' in content-type '{raw}'"
        )));
    };
    if sub.contains('/') || !is_rfc2045_token(ty) || !is_rfc2045_token(sub) {
        return Err(MmProofError::InvalidContentType(format!(
            "malformed type/subtype '{raw}'"
        )));
    }
    if ty == "multipart" {
        return Err(MmProofError::InvalidContentType(
            "multipart/* containers must not be hashed as MIME leaf parts".into(),
        ));
    }
    Ok(format!("{ty}/{sub}"))
}

fn is_rfc2045_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            (0x21..=0x7e).contains(&b)
                && !matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                )
        })
}

fn transcode_to_utf8(charset: &str, bytes: &[u8]) -> std::result::Result<String, MmProofError> {
    match charset {
        "utf-8" => std::str::from_utf8(bytes).map(str::to_string).map_err(|e| {
            MmProofError::InvalidCharsetBytes {
                charset: "utf-8".into(),
                detail: e.to_string(),
            }
        }),
        "us-ascii" => {
            if let Some((idx, &b)) = bytes.iter().enumerate().find(|(_, &b)| b > 0x7f) {
                return Err(MmProofError::InvalidCharsetBytes {
                    charset: "us-ascii".into(),
                    detail: format!("non-ASCII byte 0x{b:02x} at offset {idx}"),
                });
            }
            Ok(std::str::from_utf8(bytes)
                .expect("all bytes <= 0x7f are valid UTF-8")
                .to_string())
        }
        "iso-8859-1" => Ok(bytes.iter().map(|&b| char::from(b)).collect()),
        "windows-1252" => {
            let mut out = String::with_capacity(bytes.len());
            for &b in bytes {
                let ch = if (0x80..=0x9f).contains(&b) {
                    WINDOWS_1252_C1[(b - 0x80) as usize]
                } else {
                    char::from(b)
                };
                out.push(ch);
            }
            Ok(out)
        }
        other => Err(MmProofError::UnsupportedCharset(other.to_string())),
    }
}

/// WHATWG / Microsoft CP1252 mapping for bytes `0x80..=0x9F`.
const WINDOWS_1252_C1: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

/// Normalize `\r\n`/`\r`/`\n` -> `\r\n`, strip trailing SP/HTAB per line, remove trailing
/// empty lines, and emit empty bytes for empty text or a single trailing `\r\n` for non-empty text.
fn canonicalize_text_body(text: &str) -> Vec<u8> {
    let mut normalized = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                normalized.push_str("\r\n");
            }
            '\n' => normalized.push_str("\r\n"),
            other => normalized.push(other),
        }
    }

    let mut lines: Vec<&str> = normalized
        .split("\r\n")
        .map(|line| line.trim_end_matches([' ', '\t']))
        .collect();
    while matches!(lines.last(), Some(&"")) {
        lines.pop();
    }

    if lines.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(normalized.len() + 2);
    for line in lines {
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn trim_sp_htab(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Compute SHA-256 digest of a canonical email body (P2-9).
pub fn compute_body_sha256(body: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(body);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Canonical email envelope/header/body fields bound into the service claim's `msg` hash (R22, P2-9).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmailMessageHeaders {
    pub message_id: String,
    pub from: String,
    pub date: String,
    pub to: Vec<String>,
    /// Email `Subject` header (trimmed; must not contain CR/LF).
    pub subject: String,
    /// SHA-256 hash of the canonicalized email body.
    #[serde(with = "serde_hex_32")]
    pub body_sha256: [u8; 32],
}

/// Compute `msg = SHA-256` over canonical
/// `(Message-ID, From addr-spec, Date, sorted lowercased To, Subject, body-sha256)`.
///
/// Rejects embedded CR/LF inside any field to prevent header-injection ambiguity.
pub fn compute_message_binding_hash(
    headers: &EmailMessageHeaders,
) -> std::result::Result<[u8; 32], MmProofError> {
    let msg_id = headers.message_id.trim();
    let from = normalize_addr_spec(&headers.from);
    let date = headers.date.trim();
    let subject = headers.subject.trim();

    if msg_id.is_empty() || from.is_empty() || date.is_empty() || headers.to.is_empty() {
        return Err(MmProofError::MalformedEmailHeaders(
            "message_id, from, date, and to must be non-empty".into(),
        ));
    }
    for field in [msg_id, from.as_str(), date, subject] {
        if field.contains('\r') || field.contains('\n') {
            return Err(MmProofError::MalformedEmailHeaders(
                "email header field contains CR/LF".into(),
            ));
        }
    }

    let mut sorted_to: Vec<String> = headers
        .to
        .iter()
        .map(|addr| normalize_addr_spec(addr))
        .collect();
    for addr in &sorted_to {
        if addr.is_empty() || addr.contains('\r') || addr.contains('\n') || addr.contains(',') {
            return Err(MmProofError::MalformedEmailHeaders(
                "invalid recipient addr-spec in To".into(),
            ));
        }
    }
    sorted_to.sort();

    let body_sha256_hex = hex_encode_lower(&headers.body_sha256);
    let canonical = format!(
        "{MM_MSG_DOMAIN_LABEL}\nmessage-id={msg_id}\nfrom={from}\ndate={date}\nto={}\nsubject={subject}\nbody-sha256={body_sha256_hex}\n",
        sorted_to.join(",")
    );
    let digest = Sha256::digest(canonical.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Canonical email envelope/header/body fields bound into `X-MM-Proof` v4 (`layr0-mm-msg-v2`, §5.6).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmailMessageHeadersV4 {
    /// MultiMail-minted `X-MM-Msg-Id` (`<ulid>@<domain>`).
    pub mm_msg_id: String,
    /// Sender `From` addr-spec.
    pub from: String,
    /// `To` recipient addr-specs.
    pub to: Vec<String>,
    /// `Cc` recipient addr-specs (may be empty).
    #[serde(default)]
    pub cc: Vec<String>,
    /// Decoded `Subject` (per §5.5 `decode_subject`; must not contain CR, LF, or NUL).
    pub subject: String,
    /// Service claim issued-at Unix timestamp in seconds (must equal `service_claim.iat`).
    pub iat: u64,
    /// `mm-body-v1` SHA-256 hash of the canonicalized MIME leaf body parts (§5.4).
    #[serde(with = "serde_hex_32")]
    pub body_sha256: [u8; 32],
}

/// Compute `msg = SHA-256` over canonical `layr0-mm-msg-v2` (§5.6):
/// `(X-MM-Msg-Id, normalized From, sorted normalized To, sorted normalized Cc,
/// decoded Subject, decimal iat, lowercase hex mm-body-v1)`.
///
/// Rejects `\r`, `\n`, and `\0` in all string fields (before trimming) and `,` in any
/// `to`/`cc` element so the canonical preimage is provably prefix-free / injective.
pub fn compute_message_hash_v4(
    headers: &EmailMessageHeadersV4,
) -> std::result::Result<[u8; 32], MmProofError> {
    for raw in [
        headers.mm_msg_id.as_str(),
        headers.from.as_str(),
        headers.subject.as_str(),
    ] {
        if raw.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
            return Err(MmProofError::MalformedEmailHeaders(
                "email header field contains CR, LF, or NUL".into(),
            ));
        }
    }

    let mm_msg_id = trim_sp_htab(&headers.mm_msg_id);
    let from = trim_sp_htab(&headers.from).to_ascii_lowercase();
    let subject = trim_sp_htab(&headers.subject);

    if mm_msg_id.is_empty() || from.is_empty() {
        return Err(MmProofError::MalformedEmailHeaders(
            "mm_msg_id and from must be non-empty".into(),
        ));
    }

    let mut sorted_to = normalize_recipient_list(&headers.to, "To")?;
    let mut sorted_cc = normalize_recipient_list(&headers.cc, "Cc")?;
    if sorted_to.is_empty() && sorted_cc.is_empty() {
        return Err(MmProofError::MalformedEmailHeaders(
            "at least one recipient in To or Cc is required".into(),
        ));
    }
    sorted_to.sort();
    sorted_cc.sort();

    let body_hex = hex_encode_lower(&headers.body_sha256);
    let canonical = format!(
        "{MM_MSG_DOMAIN_LABEL_V2}\nmm-msg-id={mm_msg_id}\nfrom={from}\nto={}\ncc={}\nsubject={subject}\niat={}\nbody={body_hex}\n",
        sorted_to.join(","),
        sorted_cc.join(","),
        headers.iat,
    );
    let digest = Sha256::digest(canonical.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn normalize_recipient_list(
    addrs: &[String],
    field_name: &str,
) -> std::result::Result<Vec<String>, MmProofError> {
    let mut out = Vec::with_capacity(addrs.len());
    for raw in addrs {
        if raw
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b','))
        {
            return Err(MmProofError::MalformedEmailHeaders(format!(
                "invalid recipient addr-spec in {field_name}"
            )));
        }
        let norm = trim_sp_htab(raw).to_ascii_lowercase();
        if norm.is_empty() {
            return Err(MmProofError::MalformedEmailHeaders(format!(
                "empty recipient addr-spec in {field_name}"
            )));
        }
        out.push(norm);
    }
    Ok(out)
}

/// Service claim payload signed by the MultiMail sending service (`alg = -49`,
/// `typ = "application/layr0-mm-svc+cbor"`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceClaimPayload {
    /// MultiMail sending service `did:webvh`.
    pub iss: String,
    /// Sending agent `did:webvh`.
    pub agent: String,
    /// Envelope/header `From` addr-spec attested by the service.
    pub from: String,
    /// Canonical `msg` SHA-256 hash binding Message-ID, From, Date, sorted To.
    #[serde(with = "serde_fixed_32")]
    pub msg: [u8; 32],
    /// `sha2-256` multihash of the agent delegation COSE bytes.
    #[serde(with = "serde_fixed_34")]
    pub dlg_hash: ProofMultihash,
    /// Issued-at Unix timestamp (seconds).
    pub iat: u64,
    /// Expiration Unix timestamp (seconds).
    pub exp: u64,
}

impl ServiceClaimPayload {
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).map_err(|e| {
            SdkError::Serialization(format!("service claim CBOR encode failed: {e}"))
        })?;
        Ok(buf)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(bytes);
        let claim: Self = ciborium::from_reader(&mut cursor).map_err(|e| {
            SdkError::Deserialization(format!("service claim CBOR decode failed: {e}"))
        })?;
        if cursor.position() as usize != bytes.len() {
            return Err(SdkError::Deserialization(
                "trailing bytes after service claim CBOR".into(),
            ));
        }
        Ok(claim)
    }
}

/// Sign a MultiMail v2 service claim as a `COSE_Sign1` (`alg = -49`, `typ = application/layr0-mm-svc+cbor`).
pub fn sign_service_claim(
    claim: &ServiceClaimPayload,
    service_keypair: &MlDsa65KeyPair,
) -> Result<Vec<u8>> {
    let payload = claim.to_cbor()?;
    sign1_mldsa65(service_keypair, TYP_LAYR0_MM_SERVICE, &payload, b"")
}

/// Parsed `X-MM-Proof` manifest header fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MmProofManifest {
    pub version: u8,
    pub chunk_count: usize,
    pub includes_pk: bool,
    pub bundle_sha256: [u8; 32],
    pub svc_did: String,
    pub agent_did: String,
}

impl MmProofManifest {
    pub fn serialize_value(&self) -> String {
        let pk_flag = if self.includes_pk { 1 } else { 0 };
        format!(
            "v={}; n={}; pk={}; h={}; svc={}; agent={}",
            self.version,
            self.chunk_count,
            pk_flag,
            BASE64_URL_SAFE_NO_PAD.encode(self.bundle_sha256),
            self.svc_did,
            self.agent_did,
        )
    }

    pub fn parse_value(raw: &str) -> std::result::Result<Self, MmProofError> {
        Self::parse_value_for_version(raw, MM_PROOF_VERSION)
    }

    pub fn parse_value_for_version(
        raw: &str,
        expected_version: u8,
    ) -> std::result::Result<Self, MmProofError> {
        if raw.contains('\0') {
            return Err(MmProofError::MalformedManifest(
                "manifest contains NUL".into(),
            ));
        }
        let unfolded = unfold_crlf_wsp(raw);
        if unfolded.contains('\r') || unfolded.contains('\n') {
            return Err(MmProofError::MalformedManifest(
                "manifest contains bare CR/LF".into(),
            ));
        }

        let mut version: Option<u8> = None;
        let mut chunk_count: Option<usize> = None;
        let mut includes_pk: Option<bool> = None;
        let mut bundle_sha256: Option<[u8; 32]> = None;
        let mut svc_did: Option<String> = None;
        let mut agent_did: Option<String> = None;
        let mut seen_keys = HashSet::new();

        for part in unfolded.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (k, v) = trimmed
                .split_once('=')
                .ok_or_else(|| MmProofError::MalformedManifest(format!("bad pair '{trimmed}'")))?;
            let k = k.trim();
            let v = v.trim();
            if !seen_keys.insert(k.to_string()) {
                return Err(MmProofError::MalformedManifest(format!(
                    "duplicate manifest key '{k}'"
                )));
            }
            match k {
                "v" => {
                    let parsed = v
                        .parse::<u8>()
                        .map_err(|_| MmProofError::MalformedManifest(format!("invalid v '{v}'")))?;
                    if v != parsed.to_string() {
                        return Err(MmProofError::MalformedManifest(format!(
                            "non-canonical v '{v}'"
                        )));
                    }
                    version = Some(parsed);
                }
                "n" => {
                    let parsed = v
                        .parse::<usize>()
                        .map_err(|_| MmProofError::MalformedManifest(format!("invalid n '{v}'")))?;
                    if v != parsed.to_string() {
                        return Err(MmProofError::MalformedManifest(format!(
                            "non-canonical n '{v}'"
                        )));
                    }
                    chunk_count = Some(parsed);
                }
                "pk" => match v {
                    "1" => includes_pk = Some(true),
                    "0" => includes_pk = Some(false),
                    _ => {
                        return Err(MmProofError::MalformedManifest(format!(
                            "invalid pk flag '{v}'"
                        )));
                    }
                },
                "h" => {
                    let bytes = BASE64_URL_SAFE_NO_PAD.decode(v).map_err(|_| {
                        MmProofError::MalformedManifest("invalid base64url in h".into())
                    })?;
                    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                        MmProofError::MalformedManifest("h must decode to 32 bytes".into())
                    })?;
                    bundle_sha256 = Some(arr);
                }
                "svc" => {
                    if v.is_empty() {
                        return Err(MmProofError::MalformedManifest("empty svc".into()));
                    }
                    svc_did = Some(v.to_string());
                }
                "agent" => {
                    if v.is_empty() {
                        return Err(MmProofError::MalformedManifest("empty agent".into()));
                    }
                    agent_did = Some(v.to_string());
                }
                other => {
                    return Err(MmProofError::MalformedManifest(format!(
                        "unknown manifest key '{other}'"
                    )));
                }
            }
        }

        let version = version.ok_or_else(|| MmProofError::MalformedManifest("missing v".into()))?;
        if version != expected_version {
            return Err(MmProofError::UnsupportedVersion(version));
        }
        let chunk_count =
            chunk_count.ok_or_else(|| MmProofError::MalformedManifest("missing n".into()))?;
        if chunk_count == 0 || chunk_count > MAX_MM_PROOF_CHUNKS {
            return Err(MmProofError::MalformedManifest(format!(
                "invalid chunk count n={chunk_count}"
            )));
        }

        let includes_pk = if expected_version >= MM_PROOF_VERSION_V4 {
            includes_pk.ok_or_else(|| MmProofError::MalformedManifest("missing pk".into()))?
        } else {
            includes_pk.unwrap_or(true)
        };

        Ok(Self {
            version,
            chunk_count,
            includes_pk,
            bundle_sha256: bundle_sha256
                .ok_or_else(|| MmProofError::MalformedManifest("missing h".into()))?,
            svc_did: svc_did
                .ok_or_else(|| MmProofError::MalformedManifest("missing svc".into()))?,
            agent_did: agent_did
                .ok_or_else(|| MmProofError::MalformedManifest("missing agent".into()))?,
        })
    }
}

/// Encoded `X-MM-Proof` + `X-MM-Proof-1..k` headers and byte accounting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedMmProof {
    pub headers: Vec<(String, String)>,
    pub includes_pk: bool,
    pub raw_bundle_bytes: usize,
    pub proof_headers_bytes: usize,
    pub total_custom_headers_bytes: usize,
}

/// Typed errors for `X-MM-Proof` encoding and verification (all yield `Invalid`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MmProofError {
    #[error("missing X-MM-Proof manifest header")]
    MissingManifest,
    #[error("duplicate X-MM-Proof manifest header")]
    DuplicateManifest,
    #[error("malformed X-MM-Proof manifest: {0}")]
    MalformedManifest(String),
    #[error("unsupported X-MM-Proof version {0}")]
    UnsupportedVersion(u8),
    #[error("missing proof chunk X-MM-Proof-{0}")]
    MissingChunk(usize),
    #[error("duplicate proof chunk X-MM-Proof-{0}")]
    DuplicateChunk(usize),
    #[error("unexpected or extra proof chunk header '{0}'")]
    ExtraChunk(String),
    #[error("chunk header '{name}' value length {len} exceeds {max} bytes")]
    ChunkTooLarge {
        name: String,
        len: usize,
        max: usize,
    },
    #[error("custom headers total {total} bytes exceeds Cloudflare 16,384-byte cap")]
    HeaderBudgetExceeded { total: usize },
    #[error("invalid base64url in reassembled bundle")]
    InvalidBase64,
    #[error("reassembled bundle SHA-256 does not match manifest h=")]
    BundleHashMismatch,
    #[error("malformed bundle CBOR: {0}")]
    MalformedBundle(String),
    #[error("malformed email headers: {0}")]
    MalformedEmailHeaders(String),
    #[error("body has zero MIME leaf parts")]
    EmptyBodyLeaves,
    #[error("invalid MIME content-type: {0}")]
    InvalidContentType(String),
    #[error("unsupported or invalid charset: {0}")]
    UnsupportedCharset(String),
    #[error("invalid byte sequence for charset '{charset}': {detail}")]
    InvalidCharsetBytes { charset: String, detail: String },
    #[error("malformed Subject header: {0}")]
    MalformedSubject(String),
    #[error("service claim COSE verification failed: {0}")]
    ServiceClaimInvalid(String),
    #[error("service claim expired or not yet valid")]
    ServiceClaimTimeInvalid,
    #[error("service claim iss/agent disagrees with X-MM-Proof manifest")]
    ManifestClaimMismatch,
    #[error("service claim msg hash does not match email headers")]
    MessageHashMismatch,
    #[error("service claim dlg_hash does not match agent delegation bytes")]
    DelegationHashMismatch,
    #[error("embedded agent pk does not match delegation kid or resolved key")]
    AgentKeyMismatch,
    #[error("agent delegation verification failed: {0}")]
    DelegationInvalid(#[from] DelegationV2Error),
    #[error("leaf delegation issuer '{actual}' does not match manifest agent DID '{expected}'")]
    DelegationIssuerMismatch { expected: String, actual: String },
    #[error("delegation capability '{granted}' does not authorize required '{required}'")]
    InsufficientCapability { required: String, granted: String },
    #[error(
        "triple From mismatch: header='{header_from}', claim='{claim_from}', pol='{pol_from:?}'"
    )]
    FromMismatch {
        header_from: String,
        claim_from: String,
        pol_from: Option<String>,
    },
}

/// Typestate proof that an `X-MM-Proof` header bundle passed every integrity,
/// cryptographic, message-binding, and policy check.
#[derive(Clone, Debug)]
pub struct VerifiedProofBundle {
    manifest: MmProofManifest,
    service_claim: ServiceClaimPayload,
    delegation: VerifiedDelegation,
    agent_pk: MlDsa65PublicKey,
    verified_offline_pk: bool,
}

impl VerifiedProofBundle {
    pub fn manifest(&self) -> &MmProofManifest {
        &self.manifest
    }

    pub fn service_claim(&self) -> &ServiceClaimPayload {
        &self.service_claim
    }

    pub fn delegation(&self) -> &VerifiedDelegation {
        &self.delegation
    }

    pub fn agent_pk(&self) -> &MlDsa65PublicKey {
        &self.agent_pk
    }

    pub fn verified_offline_pk(&self) -> bool {
        self.verified_offline_pk
    }
}

/// Measure conservative total bytes for a list of custom `X-*` headers
/// (`name.len() + ": ".len() + value.len() + "\r\n".len()` per header).
pub fn measure_custom_headers_bytes(headers: &[(String, String)]) -> usize {
    headers.iter().map(|(k, v)| k.len() + 2 + v.len() + 2).sum()
}

/// Encode `[service_cose, delegation_cose, agent_pk?]` into `X-MM-Proof` + `X-MM-Proof-1..k` headers.
///
/// Includes `agent_pk` by default (`pk=1`) for offline verification. If including `agent_pk`
/// would cause `other_custom_headers_bytes + proof_headers_bytes > 16,384`, automatically drops
/// `agent_pk` (`pk=0`, online resolution) and NEVER truncates a signature (R21).
pub fn encode_mm_proof_headers(
    svc_did: &str,
    agent_did: &str,
    service_cose: &[u8],
    delegation_cose: &[u8],
    agent_pk: Option<&MlDsa65PublicKey>,
    other_custom_headers_bytes: usize,
) -> std::result::Result<EncodedMmProof, MmProofError> {
    encode_mm_proof_headers_for_version(
        MM_PROOF_VERSION,
        svc_did,
        agent_did,
        service_cose,
        delegation_cose,
        agent_pk,
        other_custom_headers_bytes,
    )
}

/// Encode `[service_cose, delegation_cose, agent_pk?]` into `X-MM-Proof` (`v=4`) +
/// `X-MM-Proof-1..k` headers (§5.6).
///
/// Includes `agent_pk` by default (`pk=1`) for offline verification. If including `agent_pk`
/// would cause `other_custom_headers_bytes + proof_headers_bytes > 16,384`, automatically drops
/// `agent_pk` (`pk=0`, online resolution) and NEVER truncates a signature.
pub fn encode_mm_proof_headers_v4(
    svc_did: &str,
    agent_did: &str,
    service_cose: &[u8],
    delegation_cose: &[u8],
    agent_pk: Option<&MlDsa65PublicKey>,
    other_custom_headers_bytes: usize,
) -> std::result::Result<EncodedMmProof, MmProofError> {
    encode_mm_proof_headers_for_version(
        MM_PROOF_VERSION_V4,
        svc_did,
        agent_did,
        service_cose,
        delegation_cose,
        agent_pk,
        other_custom_headers_bytes,
    )
}

fn encode_mm_proof_headers_for_version(
    version: u8,
    svc_did: &str,
    agent_did: &str,
    service_cose: &[u8],
    delegation_cose: &[u8],
    agent_pk: Option<&MlDsa65PublicKey>,
    other_custom_headers_bytes: usize,
) -> std::result::Result<EncodedMmProof, MmProofError> {
    if let Some(pk) = agent_pk {
        let with_pk = encode_bundle_variant(
            version,
            svc_did,
            agent_did,
            service_cose,
            delegation_cose,
            Some(pk),
            other_custom_headers_bytes,
        )?;
        if with_pk.total_custom_headers_bytes <= CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES
            && with_pk.headers.len().saturating_sub(1) <= MAX_MM_PROOF_CHUNKS
        {
            return Ok(with_pk);
        }
    }

    // Fallback: drop optional agent pk (online resolution), NEVER truncate signatures.
    let without_pk = encode_bundle_variant(
        version,
        svc_did,
        agent_did,
        service_cose,
        delegation_cose,
        None,
        other_custom_headers_bytes,
    )?;
    if without_pk.total_custom_headers_bytes > CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES
        || without_pk.headers.len().saturating_sub(1) > MAX_MM_PROOF_CHUNKS
    {
        return Err(MmProofError::HeaderBudgetExceeded {
            total: without_pk.total_custom_headers_bytes,
        });
    }
    Ok(without_pk)
}

fn encode_bundle_variant(
    version: u8,
    svc_did: &str,
    agent_did: &str,
    service_cose: &[u8],
    delegation_cose: &[u8],
    agent_pk: Option<&MlDsa65PublicKey>,
    other_custom_headers_bytes: usize,
) -> std::result::Result<EncodedMmProof, MmProofError> {
    for (label, val) in [("svc_did", svc_did), ("agent_did", agent_did)] {
        if val.is_empty()
            || val
                .bytes()
                .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b';'))
        {
            return Err(MmProofError::MalformedManifest(format!(
                "invalid {label} in manifest"
            )));
        }
    }

    let mut elements = vec![
        CborValue::Bytes(service_cose.to_vec()),
        CborValue::Bytes(delegation_cose.to_vec()),
    ];
    let includes_pk = if let Some(pk) = agent_pk {
        elements.push(CborValue::Bytes(pk.as_bytes().to_vec()));
        true
    } else {
        false
    };

    let mut raw_bundle = Vec::new();
    ciborium::into_writer(&CborValue::Array(elements), &mut raw_bundle)
        .map_err(|e| MmProofError::MalformedBundle(e.to_string()))?;

    let bundle_hash_digest = Sha256::digest(&raw_bundle);
    let mut bundle_sha256 = [0u8; 32];
    bundle_sha256.copy_from_slice(&bundle_hash_digest);

    let chunk_max_chars = if version >= MM_PROOF_VERSION_V4 {
        MM_PROOF_ENCODE_CHUNK_CHARS
    } else {
        MM_PROOF_CHUNK_MAX_CHARS
    };

    let b64 = BASE64_URL_SAFE_NO_PAD.encode(&raw_bundle);
    let chunks: Vec<&str> = b64
        .as_bytes()
        .chunks(chunk_max_chars)
        .map(|c| std::str::from_utf8(c).expect("base64url is ASCII"))
        .collect();

    let manifest = MmProofManifest {
        version,
        chunk_count: chunks.len(),
        includes_pk,
        bundle_sha256,
        svc_did: svc_did.to_string(),
        agent_did: agent_did.to_string(),
    };

    let manifest_val = manifest.serialize_value();
    if manifest_val.len() > CF_MAX_HEADER_VALUE_BYTES {
        return Err(MmProofError::ChunkTooLarge {
            name: "X-MM-Proof".into(),
            len: manifest_val.len(),
            max: CF_MAX_HEADER_VALUE_BYTES,
        });
    }

    let mut headers = Vec::with_capacity(1 + chunks.len());
    headers.push(("X-MM-Proof".to_string(), manifest_val));
    for (idx, chunk) in chunks.iter().enumerate() {
        let name = format!("X-MM-Proof-{}", idx + 1);
        debug_assert!(chunk.len() <= chunk_max_chars);
        debug_assert!(chunk.len() <= CF_MAX_HEADER_VALUE_BYTES);
        headers.push((name, (*chunk).to_string()));
    }

    let proof_headers_bytes = measure_custom_headers_bytes(&headers);
    let total_custom_headers_bytes = other_custom_headers_bytes.saturating_add(proof_headers_bytes);

    Ok(EncodedMmProof {
        headers,
        includes_pk,
        raw_bundle_bytes: raw_bundle.len(),
        proof_headers_bytes,
        total_custom_headers_bytes,
    })
}

/// Parse and verify all `X-MM-Proof` headers against email headers, service key, and
/// trusted delegation roots (R21, R22), requiring the default `/email/send` capability.
#[allow(clippy::too_many_arguments)]
pub fn verify_mm_proof_headers<F>(
    raw_headers: &[(String, String)],
    email_headers: &EmailMessageHeaders,
    service_pk: &MlDsa65PublicKey,
    resolve_issuer_keys: &F,
    trusted_roots: &HashSet<String>,
    parent_store: &HashMap<ProofMultihash, Vec<u8>>,
    now_unix_secs: u64,
) -> std::result::Result<VerifiedProofBundle, MmProofError>
where
    F: Fn(&str) -> Option<IssuerKeySet>,
{
    verify_mm_proof_headers_with_cmd(
        raw_headers,
        email_headers,
        service_pk,
        resolve_issuer_keys,
        trusted_roots,
        parent_store,
        now_unix_secs,
        DEFAULT_MM_REQUIRED_CMD,
    )
}

/// Parse and verify all `X-MM-Proof` headers against email headers, service key, trusted
/// delegation roots, and a caller-specified required UCAN capability (default `/email/send`).
#[allow(clippy::too_many_arguments)]
pub fn verify_mm_proof_headers_with_cmd<F>(
    raw_headers: &[(String, String)],
    email_headers: &EmailMessageHeaders,
    service_pk: &MlDsa65PublicKey,
    resolve_issuer_keys: &F,
    trusted_roots: &HashSet<String>,
    parent_store: &HashMap<ProofMultihash, Vec<u8>>,
    now_unix_secs: u64,
    required_cmd: &str,
) -> std::result::Result<VerifiedProofBundle, MmProofError>
where
    F: Fn(&str) -> Option<IssuerKeySet>,
{
    // 1. Extract manifest and chunks strictly (reject duplicates, extras, missing, oversized).
    let mut manifest_raw: Option<&str> = None;
    let mut chunks_by_index: BTreeMap<usize, String> = BTreeMap::new();

    for (name, value) in raw_headers {
        if name.eq_ignore_ascii_case("X-MM-Proof") {
            if manifest_raw.is_some() {
                return Err(MmProofError::DuplicateManifest);
            }
            if value.len() > CF_MAX_HEADER_VALUE_BYTES {
                return Err(MmProofError::ChunkTooLarge {
                    name: name.clone(),
                    len: value.len(),
                    max: CF_MAX_HEADER_VALUE_BYTES,
                });
            }
            manifest_raw = Some(value.as_str());
        } else if let Some(suffix) = strip_prefix_ignore_ascii_case(name, "X-MM-Proof-") {
            if value.len() > CF_MAX_HEADER_VALUE_BYTES {
                return Err(MmProofError::ChunkTooLarge {
                    name: name.clone(),
                    len: value.len(),
                    max: CF_MAX_HEADER_VALUE_BYTES,
                });
            }
            let idx: usize = suffix
                .parse()
                .map_err(|_| MmProofError::ExtraChunk(name.clone()))?;
            if idx == 0 {
                return Err(MmProofError::ExtraChunk(name.clone()));
            }
            if chunks_by_index.contains_key(&idx) {
                return Err(MmProofError::DuplicateChunk(idx));
            }
            // Strip RFC 5322 folding whitespace (CR, LF, SP, HTAB) at arbitrary positions.
            let unfolded: String = value
                .chars()
                .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
                .collect();
            chunks_by_index.insert(idx, unfolded);
        }
    }

    let manifest_str = manifest_raw.ok_or(MmProofError::MissingManifest)?;
    let manifest = MmProofManifest::parse_value(manifest_str)?;

    // Reject any extra chunk index > manifest.chunk_count.
    for &idx in chunks_by_index.keys() {
        if idx > manifest.chunk_count {
            return Err(MmProofError::ExtraChunk(format!("X-MM-Proof-{idx}")));
        }
    }

    // Reassemble chunks 1..=n in strict sequence; any gap is MissingChunk.
    let mut b64_reassembled = String::new();
    for idx in 1..=manifest.chunk_count {
        let part = chunks_by_index
            .get(&idx)
            .ok_or(MmProofError::MissingChunk(idx))?;
        b64_reassembled.push_str(part);
    }

    let raw_bundle = BASE64_URL_SAFE_NO_PAD
        .decode(&b64_reassembled)
        .map_err(|_| MmProofError::InvalidBase64)?;
    if raw_bundle.len() > MAX_MM_BUNDLE_RAW_BYTES {
        return Err(MmProofError::MalformedBundle(
            "decoded bundle exceeds 16 KiB limit".into(),
        ));
    }

    // 2. Verify SHA-256(reassembled_bundle) == manifest.h in constant time.
    let actual_digest = Sha256::digest(&raw_bundle);
    if !bool::from(actual_digest.as_slice().ct_eq(&manifest.bundle_sha256)) {
        return Err(MmProofError::BundleHashMismatch);
    }

    // 3. Decode CBOR array `[service_cose, delegation_cose, agent_pk?]`.
    let mut cursor = Cursor::new(raw_bundle.as_slice());
    let val: CborValue = ciborium::from_reader(&mut cursor)
        .map_err(|e| MmProofError::MalformedBundle(e.to_string()))?;
    if cursor.position() as usize != raw_bundle.len() {
        return Err(MmProofError::MalformedBundle(
            "trailing bytes after bundle CBOR array".into(),
        ));
    }
    let items = match val {
        CborValue::Array(arr) => arr,
        _ => {
            return Err(MmProofError::MalformedBundle(
                "bundle must be a CBOR array".into(),
            ));
        }
    };
    let expected_len = if manifest.includes_pk { 3 } else { 2 };
    if items.len() != expected_len {
        return Err(MmProofError::MalformedBundle(format!(
            "manifest pk={} expects {expected_len} bundle elements, got {}",
            manifest.includes_pk as u8,
            items.len()
        )));
    }

    let mut it = items.into_iter();
    let service_cose = extract_bstr(it.next().unwrap(), "service_cose")?;
    let delegation_cose = extract_bstr(it.next().unwrap(), "delegation_cose")?;
    let embedded_pk = match it.next() {
        Some(v) => {
            let pk_bytes = extract_bstr(v, "agent_pk")?;
            let pk = MlDsa65PublicKey::from_bytes(&pk_bytes)
                .map_err(|e| MmProofError::MalformedBundle(e.to_string()))?;
            Some(pk)
        }
        None => None,
    };

    // 4. Verify service claim COSE_Sign1 (`alg = -49`, `typ = application/layr0-mm-svc+cbor`).
    let verified_svc =
        verify_sign1_mldsa65(&service_cose, service_pk, Some(TYP_LAYR0_MM_SERVICE), b"")
            .map_err(|e| MmProofError::ServiceClaimInvalid(e.to_string()))?;

    let service_claim = ServiceClaimPayload::from_cbor(verified_svc.payload())
        .map_err(|e| MmProofError::ServiceClaimInvalid(e.to_string()))?;

    if now_unix_secs > service_claim.exp.saturating_add(CLOCK_SKEW_SECS)
        || now_unix_secs.saturating_add(CLOCK_SKEW_SECS) < service_claim.iat
    {
        return Err(MmProofError::ServiceClaimTimeInvalid);
    }

    if service_claim.iss != manifest.svc_did || service_claim.agent != manifest.agent_did {
        return Err(MmProofError::ManifestClaimMismatch);
    }

    // 5. Verify canonical message binding hash (`msg`).
    let expected_msg_hash = compute_message_binding_hash(email_headers)?;
    if !bool::from(service_claim.msg.ct_eq(&expected_msg_hash)) {
        return Err(MmProofError::MessageHashMismatch);
    }

    // 6. Verify delegation digest binding (`dlg_hash`).
    let actual_dlg_hash = compute_proof_multihash(&delegation_cose);
    if !bool::from(service_claim.dlg_hash.ct_eq(&actual_dlg_hash)) {
        return Err(MmProofError::DelegationHashMismatch);
    }

    // 7. Offline anchor check (`H(embedded_pk) == kid`) and issuer key resolution.
    let parsed_dlg =
        parse_cose(&delegation_cose).map_err(|e| MmProofError::MalformedBundle(e.to_string()))?;
    let dlg_kid_raw = match &parsed_dlg {
        ParsedCose::Sign1(s1) => s1.protected.kid.as_deref(),
        ParsedCose::Sign(ms) => ms
            .signatures
            .iter()
            .find(|s| s.protected.alg == Some(crate::cose::CoseAlg::MlDsa65))
            .and_then(|s| s.protected.kid.as_deref()),
    };

    if let Some(ref pk) = embedded_pk {
        let kid_raw = dlg_kid_raw.ok_or(MmProofError::AgentKeyMismatch)?;
        let parsed_kid =
            KeyIdMultihash::from_bytes(kid_raw).map_err(|_| MmProofError::AgentKeyMismatch)?;
        if !parsed_kid.matches_public_key(pk) {
            return Err(MmProofError::AgentKeyMismatch);
        }
        // If caller also resolves the agent's DID online, verify embedded pk matches.
        if let Some(resolved) = resolve_issuer_keys(&manifest.agent_did) {
            if let Some(ref resolved_pk) = resolved.mldsa65 {
                if resolved_pk != pk {
                    return Err(MmProofError::AgentKeyMismatch);
                }
            }
        }
    }

    let combined_resolver = |iss: &str| -> Option<IssuerKeySet> {
        if iss == manifest.agent_did {
            if let Some(ref pk) = embedded_pk {
                let mut set = resolve_issuer_keys(iss).unwrap_or_default();
                if set.mldsa65.is_none() {
                    set.mldsa65 = Some(pk.clone());
                }
                return Some(set);
            }
        }
        resolve_issuer_keys(iss)
    };

    // 8. Verify agent delegation chain with PolicyContext { from = email From }.
    let header_from_norm = normalize_addr_spec(&email_headers.from);
    let claim_from_norm = normalize_addr_spec(&service_claim.from);
    let policy_ctx = PolicyContext {
        from: Some(header_from_norm.clone()),
    };

    let verified_dlg = verify_delegation_chain_v2(
        &delegation_cose,
        parent_store,
        &combined_resolver,
        trusted_roots,
        Some(&manifest.svc_did),
        None,
        &policy_ctx,
        now_unix_secs,
        None,
    )?;

    // 9. P1-3: Require leaf delegation issuer == manifest.agent_did.
    if verified_dlg.payload().iss != manifest.agent_did {
        return Err(MmProofError::DelegationIssuerMismatch {
            expected: manifest.agent_did.clone(),
            actual: verified_dlg.payload().iss.clone(),
        });
    }

    // 10. P1-2: Require delegation capability authorizes `required_cmd` (default `/email/send`)
    //     and enforce the 24-hour email TTL ceiling even for wildcard `/` delegations.
    let required_cap =
        Capability::new(required_cmd).map_err(|_| MmProofError::InsufficientCapability {
            required: required_cmd.to_string(),
            granted: verified_dlg.capability().command().to_string(),
        })?;
    if !required_cap.is_subset_of(verified_dlg.capability()) {
        return Err(MmProofError::InsufficientCapability {
            required: required_cmd.to_string(),
            granted: verified_dlg.capability().command().to_string(),
        });
    }
    let dlg_ttl = match verified_dlg.payload().nbf {
        Some(nbf) => verified_dlg.payload().exp.saturating_sub(nbf),
        None => verified_dlg.payload().exp.saturating_sub(now_unix_secs),
    };
    if dlg_ttl > DEFAULT_EMAIL_DELEGATION_TTL_SECS {
        return Err(MmProofError::DelegationInvalid(
            DelegationV2Error::EmailTtlExceeded {
                ttl_secs: dlg_ttl,
                max_secs: DEFAULT_EMAIL_DELEGATION_TTL_SECS,
            },
        ));
    }

    // 11. Enforce triple `From` invariant (R22): Header From == Claim From == pol.from.
    let pol_from = verified_dlg.enforced_from().map(str::to_string);
    if header_from_norm != claim_from_norm || pol_from.as_deref() != Some(header_from_norm.as_str())
    {
        return Err(MmProofError::FromMismatch {
            header_from: header_from_norm,
            claim_from: claim_from_norm,
            pol_from,
        });
    }

    // 12. P1-3: Derive `agent_pk` strictly from the verified ML-DSA-65 key matched by the leaf
    //     delegation's `kid` during cryptographic verification (never an unverified lookup).
    let resolved_agent_pk = verified_dlg
        .verified_mldsa65_pk()
        .cloned()
        .ok_or(MmProofError::AgentKeyMismatch)?;
    if let Some(ref pk) = embedded_pk {
        if pk != &resolved_agent_pk {
            return Err(MmProofError::AgentKeyMismatch);
        }
    }

    Ok(VerifiedProofBundle {
        manifest,
        service_claim,
        delegation: verified_dlg,
        agent_pk: resolved_agent_pk,
        verified_offline_pk: embedded_pk.is_some(),
    })
}

/// Parse and verify `X-MM-Proof` v4 (`v=4`) headers against [`EmailMessageHeadersV4`],
/// service key, and trusted delegation roots (§5.6), requiring the default `/email/send`
/// capability.
#[allow(clippy::too_many_arguments)]
pub fn verify_mm_proof_headers_v4<F>(
    raw_headers: &[(String, String)],
    email_headers: &EmailMessageHeadersV4,
    service_pk: &MlDsa65PublicKey,
    resolve_issuer_keys: &F,
    trusted_roots: &HashSet<String>,
    parent_store: &HashMap<ProofMultihash, Vec<u8>>,
    now_unix_secs: u64,
) -> std::result::Result<VerifiedProofBundle, MmProofError>
where
    F: Fn(&str) -> Option<IssuerKeySet>,
{
    verify_mm_proof_headers_v4_with_cmd(
        raw_headers,
        email_headers,
        service_pk,
        resolve_issuer_keys,
        trusted_roots,
        parent_store,
        now_unix_secs,
        DEFAULT_MM_REQUIRED_CMD,
    )
}

/// Parse and verify `X-MM-Proof` v4 (`v=4`) headers against [`EmailMessageHeadersV4`],
/// service key, trusted delegation roots, and a caller-specified required UCAN capability (§5.6).
///
/// Enforces:
/// - `v=4` manifest with mandatory `pk=0|1`, canonical positive decimal `v`/`n`, exact
///   chunk indices `1..=n` (no duplicates, no `0`, no leading zeros, no `> n`), bare
///   CR/LF rejected in chunks, per-header value `<= 2,048 B`, and proof custom header
///   budget `sum(len(name) + 2 + len(value) + 2) <= 16,384 B`.
/// - Constant-time `SHA-256(bundle) == h` before CBOR decode.
/// - Pure ML-DSA-65 `COSE_Sign1 (-49)` with `ctx = ""` for BOTH service claim and agent
///   delegation (`COSE_Sign` overlap is rejected in v4).
/// - Mandatory single `X-MM-Msg-Id` header matching `email_headers.mm_msg_id`, `Cc` binding,
///   `service_claim.iat == email_headers.iat`, `layr0-mm-msg-v2` message hash, `dlg_hash`,
///   offline `H(pk) == kid`, `delegation.iss == manifest.agent`, `required_cmd`,
///   `TTL <= 86,400 s`, and triple `From` equality.
#[allow(clippy::too_many_arguments)]
pub fn verify_mm_proof_headers_v4_with_cmd<F>(
    raw_headers: &[(String, String)],
    email_headers: &EmailMessageHeadersV4,
    service_pk: &MlDsa65PublicKey,
    resolve_issuer_keys: &F,
    trusted_roots: &HashSet<String>,
    parent_store: &HashMap<ProofMultihash, Vec<u8>>,
    now_unix_secs: u64,
    required_cmd: &str,
) -> std::result::Result<VerifiedProofBundle, MmProofError>
where
    F: Fn(&str) -> Option<IssuerKeySet>,
{
    // 1. Extract manifest, optional X-MM-Msg-Id, and chunks strictly.
    let mut manifest_raw: Option<&str> = None;
    let mut header_msg_id: Option<&str> = None;
    let mut chunks_by_index: BTreeMap<usize, String> = BTreeMap::new();
    let mut proof_headers_bytes: usize = 0;

    for (name, value) in raw_headers {
        if name.eq_ignore_ascii_case("X-MM-Proof") {
            if manifest_raw.is_some() {
                return Err(MmProofError::DuplicateManifest);
            }
            if value.len() > CF_MAX_HEADER_VALUE_BYTES {
                return Err(MmProofError::ChunkTooLarge {
                    name: name.clone(),
                    len: value.len(),
                    max: CF_MAX_HEADER_VALUE_BYTES,
                });
            }
            proof_headers_bytes =
                proof_headers_bytes.saturating_add(name.len() + 2 + value.len() + 2);
            manifest_raw = Some(value.as_str());
        } else if name.eq_ignore_ascii_case("X-MM-Msg-Id") {
            if header_msg_id.is_some() {
                return Err(MmProofError::MalformedEmailHeaders(
                    "duplicate X-MM-Msg-Id header".into(),
                ));
            }
            if value.len() > CF_MAX_HEADER_VALUE_BYTES {
                return Err(MmProofError::ChunkTooLarge {
                    name: name.clone(),
                    len: value.len(),
                    max: CF_MAX_HEADER_VALUE_BYTES,
                });
            }
            proof_headers_bytes =
                proof_headers_bytes.saturating_add(name.len() + 2 + value.len() + 2);
            header_msg_id = Some(value.as_str());
        } else if let Some(suffix) = strip_prefix_ignore_ascii_case(name, "X-MM-Proof-") {
            if value.len() > CF_MAX_HEADER_VALUE_BYTES {
                return Err(MmProofError::ChunkTooLarge {
                    name: name.clone(),
                    len: value.len(),
                    max: CF_MAX_HEADER_VALUE_BYTES,
                });
            }
            let idx: usize = suffix
                .parse()
                .map_err(|_| MmProofError::ExtraChunk(name.clone()))?;
            if idx == 0 || suffix != idx.to_string() {
                return Err(MmProofError::ExtraChunk(name.clone()));
            }
            if chunks_by_index.contains_key(&idx) {
                return Err(MmProofError::DuplicateChunk(idx));
            }
            proof_headers_bytes =
                proof_headers_bytes.saturating_add(name.len() + 2 + value.len() + 2);
            if value.contains('\0') {
                return Err(MmProofError::InvalidBase64);
            }
            let unfolded_crlf = unfold_crlf_wsp(value);
            if unfolded_crlf.contains('\r') || unfolded_crlf.contains('\n') {
                return Err(MmProofError::InvalidBase64);
            }
            let unfolded: String = unfolded_crlf
                .chars()
                .filter(|c| !matches!(c, ' ' | '\t'))
                .collect();
            chunks_by_index.insert(idx, unfolded);
        }
    }

    if proof_headers_bytes > CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES {
        return Err(MmProofError::HeaderBudgetExceeded {
            total: proof_headers_bytes,
        });
    }

    let manifest_str = manifest_raw.ok_or(MmProofError::MissingManifest)?;
    let manifest = MmProofManifest::parse_value_for_version(manifest_str, MM_PROOF_VERSION_V4)?;

    // Require exactly one X-MM-Msg-Id header in v4 (duplicates already rejected above).
    let hdr_msg_id = header_msg_id
        .ok_or_else(|| MmProofError::MalformedEmailHeaders("missing X-MM-Msg-Id header".into()))?;
    if hdr_msg_id
        .bytes()
        .any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
    {
        return Err(MmProofError::MalformedEmailHeaders(
            "X-MM-Msg-Id header contains CR, LF, or NUL".into(),
        ));
    }

    // Reject any extra chunk index > manifest.chunk_count.
    for &idx in chunks_by_index.keys() {
        if idx > manifest.chunk_count {
            return Err(MmProofError::ExtraChunk(format!("X-MM-Proof-{idx}")));
        }
    }

    // Reassemble chunks 1..=n in strict sequence; any gap is MissingChunk.
    let mut b64_reassembled = String::new();
    for idx in 1..=manifest.chunk_count {
        let part = chunks_by_index
            .get(&idx)
            .ok_or(MmProofError::MissingChunk(idx))?;
        b64_reassembled.push_str(part);
    }

    let raw_bundle = BASE64_URL_SAFE_NO_PAD
        .decode(&b64_reassembled)
        .map_err(|_| MmProofError::InvalidBase64)?;
    if raw_bundle.len() > MAX_MM_BUNDLE_RAW_BYTES {
        return Err(MmProofError::MalformedBundle(
            "decoded bundle exceeds 16 KiB limit".into(),
        ));
    }

    // 2. Verify SHA-256(reassembled_bundle) == manifest.h in constant time.
    let actual_digest = Sha256::digest(&raw_bundle);
    if !bool::from(actual_digest.as_slice().ct_eq(&manifest.bundle_sha256)) {
        return Err(MmProofError::BundleHashMismatch);
    }

    // 3. Decode CBOR array `[service_cose, delegation_cose, agent_pk?]`.
    let mut cursor = Cursor::new(raw_bundle.as_slice());
    let val: CborValue = ciborium::from_reader(&mut cursor)
        .map_err(|e| MmProofError::MalformedBundle(e.to_string()))?;
    if cursor.position() as usize != raw_bundle.len() {
        return Err(MmProofError::MalformedBundle(
            "trailing bytes after bundle CBOR array".into(),
        ));
    }
    let items = match val {
        CborValue::Array(arr) => arr,
        _ => {
            return Err(MmProofError::MalformedBundle(
                "bundle must be a CBOR array".into(),
            ));
        }
    };
    let expected_len = if manifest.includes_pk { 3 } else { 2 };
    if items.len() != expected_len {
        return Err(MmProofError::MalformedBundle(format!(
            "manifest pk={} expects {expected_len} bundle elements, got {}",
            manifest.includes_pk as u8,
            items.len()
        )));
    }

    let mut it = items.into_iter();
    let service_cose = extract_bstr(it.next().unwrap(), "service_cose")?;
    let delegation_cose = extract_bstr(it.next().unwrap(), "delegation_cose")?;
    let embedded_pk = match it.next() {
        Some(v) => {
            let pk_bytes = extract_bstr(v, "agent_pk")?;
            let pk = MlDsa65PublicKey::from_bytes(&pk_bytes)
                .map_err(|e| MmProofError::MalformedBundle(e.to_string()))?;
            Some(pk)
        }
        None => None,
    };

    // 4. Verify service claim COSE_Sign1 (`alg = -49`, `typ = application/layr0-mm-svc+cbor`).
    let verified_svc =
        verify_sign1_mldsa65(&service_cose, service_pk, Some(TYP_LAYR0_MM_SERVICE), b"")
            .map_err(|e| MmProofError::ServiceClaimInvalid(e.to_string()))?;

    let service_claim = ServiceClaimPayload::from_cbor(verified_svc.payload())
        .map_err(|e| MmProofError::ServiceClaimInvalid(e.to_string()))?;

    if service_claim.iat > service_claim.exp
        || now_unix_secs > service_claim.exp.saturating_add(CLOCK_SKEW_SECS)
        || now_unix_secs.saturating_add(CLOCK_SKEW_SECS) < service_claim.iat
    {
        return Err(MmProofError::ServiceClaimTimeInvalid);
    }

    if service_claim.iss != manifest.svc_did || service_claim.agent != manifest.agent_did {
        return Err(MmProofError::ManifestClaimMismatch);
    }

    // 5. Verify X-MM-Msg-Id header consistency, iat match, and v4 `msg` hash.
    if trim_sp_htab(hdr_msg_id) != trim_sp_htab(&email_headers.mm_msg_id) {
        return Err(MmProofError::MessageHashMismatch);
    }

    if service_claim.iat != email_headers.iat {
        return Err(MmProofError::MessageHashMismatch);
    }

    let expected_msg_hash = compute_message_hash_v4(email_headers)?;
    if !bool::from(service_claim.msg.ct_eq(&expected_msg_hash)) {
        return Err(MmProofError::MessageHashMismatch);
    }

    // 6. Verify delegation digest binding (`dlg_hash`).
    let actual_dlg_hash = compute_proof_multihash(&delegation_cose);
    if !bool::from(service_claim.dlg_hash.ct_eq(&actual_dlg_hash)) {
        return Err(MmProofError::DelegationHashMismatch);
    }

    // 7. v4 requires pure ML-DSA-65 COSE_Sign1 (-49) delegation (reject COSE_Sign overlap).
    let parsed_dlg =
        parse_cose(&delegation_cose).map_err(|e| MmProofError::MalformedBundle(e.to_string()))?;
    let dlg_kid_raw = match &parsed_dlg {
        ParsedCose::Sign1(s1) if s1.protected.alg == Some(crate::cose::CoseAlg::MlDsa65) => {
            s1.protected.kid.as_deref()
        }
        ParsedCose::Sign1(_) => {
            return Err(MmProofError::MalformedBundle(
                "v4 delegation COSE_Sign1 must use alg -49 (ML-DSA-65)".into(),
            ));
        }
        ParsedCose::Sign(_) => {
            return Err(MmProofError::MalformedBundle(
                "v4 rejects COSE_Sign overlap; pure ML-DSA-65 COSE_Sign1 (-49) is required".into(),
            ));
        }
    };

    if let Some(ref pk) = embedded_pk {
        let kid_raw = dlg_kid_raw.ok_or(MmProofError::AgentKeyMismatch)?;
        let parsed_kid =
            KeyIdMultihash::from_bytes(kid_raw).map_err(|_| MmProofError::AgentKeyMismatch)?;
        if !parsed_kid.matches_public_key(pk) {
            return Err(MmProofError::AgentKeyMismatch);
        }
        if let Some(resolved) = resolve_issuer_keys(&manifest.agent_did) {
            if let Some(ref resolved_pk) = resolved.mldsa65 {
                if resolved_pk != pk {
                    return Err(MmProofError::AgentKeyMismatch);
                }
            }
        }
    }

    let combined_resolver = |iss: &str| -> Option<IssuerKeySet> {
        if iss == manifest.agent_did {
            if let Some(ref pk) = embedded_pk {
                let mut set = resolve_issuer_keys(iss).unwrap_or_default();
                if set.mldsa65.is_none() {
                    set.mldsa65 = Some(pk.clone());
                }
                return Some(set);
            }
        }
        resolve_issuer_keys(iss)
    };

    // 8. Verify agent delegation chain with PolicyContext { from = email From }.
    let header_from_norm = trim_sp_htab(&email_headers.from).to_ascii_lowercase();
    let policy_ctx = PolicyContext {
        from: Some(header_from_norm.clone()),
    };

    let verified_dlg = verify_delegation_chain_v2(
        &delegation_cose,
        parent_store,
        &combined_resolver,
        trusted_roots,
        Some(&manifest.svc_did),
        None,
        &policy_ctx,
        now_unix_secs,
        None,
    )?;

    // 9. Require leaf delegation issuer == manifest.agent_did.
    if verified_dlg.payload().iss != manifest.agent_did {
        return Err(MmProofError::DelegationIssuerMismatch {
            expected: manifest.agent_did.clone(),
            actual: verified_dlg.payload().iss.clone(),
        });
    }

    // 10. Require delegation capability authorizes `required_cmd` and TTL <= 86,400 s.
    let required_cap =
        Capability::new(required_cmd).map_err(|_| MmProofError::InsufficientCapability {
            required: required_cmd.to_string(),
            granted: verified_dlg.capability().command().to_string(),
        })?;
    if !required_cap.is_subset_of(verified_dlg.capability()) {
        return Err(MmProofError::InsufficientCapability {
            required: required_cmd.to_string(),
            granted: verified_dlg.capability().command().to_string(),
        });
    }
    let dlg_ttl = match verified_dlg.payload().nbf {
        Some(nbf) => verified_dlg.payload().exp.saturating_sub(nbf),
        None => verified_dlg.payload().exp.saturating_sub(now_unix_secs),
    };
    if dlg_ttl > DEFAULT_EMAIL_DELEGATION_TTL_SECS {
        return Err(MmProofError::DelegationInvalid(
            DelegationV2Error::EmailTtlExceeded {
                ttl_secs: dlg_ttl,
                max_secs: DEFAULT_EMAIL_DELEGATION_TTL_SECS,
            },
        ));
    }

    // 11. Enforce triple `From` invariant: Header From == Claim From == pol.from.
    if service_claim
        .from
        .bytes()
        .any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
    {
        return Err(MmProofError::MalformedEmailHeaders(
            "service claim from contains CR, LF, or NUL".into(),
        ));
    }
    let claim_from_norm = trim_sp_htab(&service_claim.from).to_ascii_lowercase();
    let pol_from = verified_dlg.enforced_from().map(str::to_string);
    if header_from_norm != claim_from_norm || pol_from.as_deref() != Some(header_from_norm.as_str())
    {
        return Err(MmProofError::FromMismatch {
            header_from: header_from_norm,
            claim_from: claim_from_norm,
            pol_from,
        });
    }

    // 12. Derive `agent_pk` strictly from the verified ML-DSA-65 key matched by the leaf
    //     delegation's `kid` during cryptographic verification.
    let resolved_agent_pk = verified_dlg
        .verified_mldsa65_pk()
        .cloned()
        .ok_or(MmProofError::AgentKeyMismatch)?;
    if let Some(ref pk) = embedded_pk {
        if pk != &resolved_agent_pk {
            return Err(MmProofError::AgentKeyMismatch);
        }
    }

    Ok(VerifiedProofBundle {
        manifest,
        service_claim,
        delegation: verified_dlg,
        agent_pk: resolved_agent_pk,
        verified_offline_pk: embedded_pk.is_some(),
    })
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn extract_bstr(val: CborValue, field: &str) -> std::result::Result<Vec<u8>, MmProofError> {
    match val {
        CborValue::Bytes(b) => Ok(b),
        _ => Err(MmProofError::MalformedBundle(format!(
            "expected CBOR byte string for {field}"
        ))),
    }
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

mod serde_hex_32 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::hex_encode_lower(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let hex_str = String::deserialize(d)?;
        if hex_str.len() != 64 {
            return Err(serde::de::Error::custom("expected 64-char hex SHA-256"));
        }
        let mut out = [0u8; 32];
        for (i, chunk) in hex_str.as_bytes().chunks_exact(2).enumerate() {
            let hi = super::hex_nibble(chunk[0])
                .ok_or_else(|| serde::de::Error::custom("invalid hex"))?;
            let lo = super::hex_nibble(chunk[1])
                .ok_or_else(|| serde::de::Error::custom("invalid hex"))?;
            out[i] = (hi << 4) | lo;
        }
        Ok(out)
    }
}

mod serde_fixed_32 {
    use serde::{Deserializer, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let v: Vec<u8> = super::deserialize_bytes_flex(d)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}

mod serde_fixed_34 {
    use serde::{Deserializer, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8; 34], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 34], D::Error> {
        let v: Vec<u8> = super::deserialize_bytes_flex(d)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("expected 34 bytes"))
    }
}

fn deserialize_bytes_flex<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<u8>, D::Error> {
    struct Vis;
    impl<'de> serde::de::Visitor<'de> for Vis {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("byte string")
        }
        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> std::result::Result<Self::Value, E> {
            Ok(v.to_vec())
        }
        fn visit_byte_buf<E: serde::de::Error>(
            self,
            v: Vec<u8>,
        ) -> std::result::Result<Self::Value, E> {
            Ok(v)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(b) = seq.next_element::<u8>()? {
                out.push(b);
            }
            Ok(out)
        }
    }
    d.deserialize_any(Vis)
}
