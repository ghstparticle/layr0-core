//! RFC 9421 HTTP Message Signatures + C2SP `httpsig-pq` v1.0.1 (`ml-dsa-65` & `ed25519`).
//!
//! Implements R14:
//! - Dual-label overlap signing:
//!   - `sig1`: `alg="ed25519"`, `keyid` = RFC 7638 JWK thumbprint (Web Bot Auth / Cloudflare).
//!   - `sig2`: `alg="ml-dsa-65"` per C2SP `httpsig-pq` v1.0.1 (pure ML-DSA-65, empty ctx,
//!     unhashed signature base), `keyid` = base58btc multihash `kid`.
//! - Covered components: `@method`, `@target-uri`, `content-digest`, `date` (plus arbitrary
//!   RFC 9421 component sets for general verification such as the C2SP conformance vector).
//! - Verbatim `@signature-params` preservation on verification (RFC 9421 §3.2): unknown
//!   parameters such as `tag="web-bot-auth"` and original parameter ordering are preserved
//!   byte-for-byte when reconstructing the signature base.
//! - Strip-resistant [`verify_http_request`]: whenever `issuer_keys.mldsa65.is_some()`, a
//!   valid `sig2` (`ml-dsa-65`) is mandatory (`sig1`-only fails closed; P1-4).
//! - Strict C2SP Algorithm Binding: `alg` parameter MUST agree with the verifying key type.

use std::collections::{BTreeMap, HashSet};

use base64::prelude::*;
use ed25519_dalek::Signature as Ed25519Signature;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use layr0_core::identity::{
    KeyAlgorithm, KeyIdMultihash, MlDsa65KeyPair, MlDsa65PublicKey, SigningIdentity,
    VerifyingKeyAny,
};

use crate::cose::IssuerKeySet;
use crate::error::{Result, SdkError};
use crate::signer::MlDsa65Signer;

/// IANA HTTP Message Signature algorithm name for pure ML-DSA-65 (C2SP httpsig-pq v1.0.1).
pub const HTTPSIG_ALG_ML_DSA_65: &str = "ml-dsa-65";

/// IANA HTTP Message Signature algorithm name for Ed25519.
pub const HTTPSIG_ALG_ED25519: &str = "ed25519";

/// Standard well-known path for HTTP Message Signatures JWKS directory (R14).
pub const WELL_KNOWN_HTTPSIG_DIRECTORY: &str = "/.well-known/http-message-signatures-directory";

/// Maximum allowed future skew on `created` timestamp and max HTTP request TTL (5 minutes).
pub const HTTPSIG_MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Maximum allowed `expires - created` lifetime for strict [`verify_http_request`] (5 minutes).
pub const HTTPSIG_MAX_REQUEST_TTL_SECS: u64 = 300;

/// Minimum allowed `nonce` length (MultiMail v2 R-O1).
pub const HTTPSIG_MIN_NONCE_LEN: usize = 8;

/// Maximum allowed `nonce` length (MultiMail v2 R-O1).
pub const HTTPSIG_MAX_NONCE_LEN: usize = 128;

/// Canonical lowercase HTTP header carrying the caller's `did:webvh` identifier.
pub const HEADER_LAYR0_DID: &str = "layr0-did";

/// Canonical lowercase HTTP header carrying the daemon-owned ULID session ID.
pub const HEADER_LAYR0_SESSION: &str = "layr0-session";

/// Maximum allowed `layr0-session` header length (MultiMail v2 R-O1).
pub const MAX_LAYR0_SESSION_LEN: usize = 128;

/// Supported RFC 9421 signature algorithms in Layr0 v2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HttpSigAlg {
    Ed25519,
    MlDsa65,
}

impl HttpSigAlg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => HTTPSIG_ALG_ED25519,
            Self::MlDsa65 => HTTPSIG_ALG_ML_DSA_65,
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            HTTPSIG_ALG_ED25519 => Ok(Self::Ed25519),
            HTTPSIG_ALG_ML_DSA_65 => Ok(Self::MlDsa65),
            other => Err(SdkError::Deserialization(format!(
                "unsupported RFC 9421 alg '{other}'"
            ))),
        }
    }

    pub const fn key_algorithm(self) -> KeyAlgorithm {
        match self {
            Self::Ed25519 => KeyAlgorithm::Ed25519,
            Self::MlDsa65 => KeyAlgorithm::MlDsa65,
        }
    }
}

/// Parameters for one RFC 9421 signature entry (`Signature-Input` dictionary member).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureParams {
    pub label: String,
    pub covered_components: Vec<String>,
    pub created: Option<u64>,
    pub expires: Option<u64>,
    pub nonce: Option<String>,
    pub keyid: Option<String>,
    pub alg: Option<String>,
    /// Exact verbatim received `@signature-params` value from `Signature-Input` (RFC 9421 §3.2).
    /// When `Some`, [`build_signature_base`] uses these exact bytes instead of re-serializing,
    /// preserving parameter ordering and extension params such as `tag="web-bot-auth"`.
    pub raw_params: Option<String>,
}

impl SignatureParams {
    /// Serialize the RFC 9421 `@signature-params` value (without the `"@signature-params": ` prefix
    /// and without `<label>=`). Uses verbatim received bytes when present.
    pub fn serialize_params_value(&self) -> String {
        if let Some(ref raw) = self.raw_params {
            return raw.clone();
        }
        let mut out = String::from("(");
        for (i, comp) in self.covered_components.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push('"');
            out.push_str(comp);
            out.push('"');
        }
        out.push(')');
        if let Some(created) = self.created {
            use std::fmt::Write as _;
            let _ = write!(out, ";created={created}");
        }
        if let Some(expires) = self.expires {
            use std::fmt::Write as _;
            let _ = write!(out, ";expires={expires}");
        }
        if let Some(ref nonce) = self.nonce {
            out.push_str(";nonce=\"");
            out.push_str(&escape_sf_string(nonce));
            out.push('"');
        }
        if let Some(ref keyid) = self.keyid {
            out.push_str(";keyid=\"");
            out.push_str(&escape_sf_string(keyid));
            out.push('"');
        }
        if let Some(ref alg) = self.alg {
            out.push_str(";alg=\"");
            out.push_str(&escape_sf_string(alg));
            out.push('"');
        }
        out
    }

    /// Serialize as one RFC 9421 `Signature-Input` dictionary member (`<label>=<params>`).
    pub fn to_signature_input_member(&self) -> String {
        format!("{}={}", self.label, self.serialize_params_value())
    }
}

/// Outbound HTTP headers generated by [`sign_http_request`] and
/// [`sign_http_request_with_extra_headers`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpSigHeaders {
    pub content_digest: String,
    pub date: String,
    pub signature_input: String,
    pub signature: String,
    pub signature_agent: Option<String>,
    /// Additional signed, covered lowercase HTTP headers (e.g. `("layr0-did", ...)`,
    /// `("layr0-session", ...)`).
    pub extra_headers: Vec<(String, String)>,
}

impl HttpSigHeaders {
    /// Look up an extra covered header value by case-insensitive header name.
    pub fn extra_header(&self, name: &str) -> Option<&str> {
        self.extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Typestate proof returned by [`verify_http_request`] confirming strip-resistant
/// RFC 9421 verification, freshness bounds, and mandatory component coverage.
#[derive(Clone, Debug)]
pub struct VerifiedHttpRequest {
    sig1_verified: bool,
    sig2_verified: bool,
    mldsa65_kid: Option<KeyIdMultihash>,
}

impl VerifiedHttpRequest {
    pub fn sig1_verified(&self) -> bool {
        self.sig1_verified
    }

    pub fn sig2_verified(&self) -> bool {
        self.sig2_verified
    }

    pub fn mldsa65_kid(&self) -> Option<KeyIdMultihash> {
        self.mldsa65_kid
    }
}

/// Request metadata used for constructing or verifying an RFC 9421 signature base.
#[derive(Clone, Debug)]
pub struct HttpRequestComponents {
    pub method: String,
    pub target_uri: String,
    /// Lowercase header name -> value map (e.g. `"host"`, `"date"`, `"content-digest"`).
    pub headers: BTreeMap<String, String>,
}

impl HttpRequestComponents {
    pub fn new(method: &str, target_uri: &str) -> Self {
        Self {
            method: method.to_uppercase(),
            target_uri: target_uri.to_string(),
            headers: BTreeMap::new(),
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers
            .insert(name.to_ascii_lowercase(), value.trim().to_string());
        self
    }

    /// Resolve a single RFC 9421 component value (`@method`, `@target-uri`, `@authority`,
    /// `@path`, `@query`, or lowercase HTTP field name), rejecting embedded CR/LF.
    pub fn resolve_component(&self, name: &str) -> Result<String> {
        reject_crlf(name, "component name")?;
        let val = match name {
            "@method" => self.method.clone(),
            "@target-uri" => self.target_uri.clone(),
            "@authority" => {
                if let Some(host) = self.headers.get("host") {
                    host.clone()
                } else {
                    let after_scheme = self
                        .target_uri
                        .split_once("://")
                        .map_or(self.target_uri.as_str(), |(_, rest)| rest);
                    after_scheme.split('/').next().unwrap_or("").to_string()
                }
            }
            "@path" => {
                let after_scheme = self
                    .target_uri
                    .split_once("://")
                    .map_or(self.target_uri.as_str(), |(_, rest)| rest);
                let path_and_query = after_scheme
                    .find('/')
                    .map_or("/", |idx| &after_scheme[idx..]);
                path_and_query
                    .split_once('?')
                    .map_or(path_and_query, |(p, _)| p)
                    .to_string()
            }
            "@query" => {
                let q = self
                    .target_uri
                    .split_once('?')
                    .map_or("?", |(_, rest)| rest);
                if q == "?" {
                    "?".to_string()
                } else {
                    format!("?{q}")
                }
            }
            other => {
                let lower = other.to_ascii_lowercase();
                self.headers.get(&lower).cloned().ok_or_else(|| {
                    SdkError::Deserialization(format!(
                        "missing covered RFC 9421 component '{other}'"
                    ))
                })?
            }
        };
        reject_crlf(&val, name)?;
        Ok(val)
    }
}

/// Format an RFC 9530 `Content-Digest` header value from a precomputed SHA-256 digest:
/// `sha-256=:<base64(digest)>:`.
pub fn format_content_digest_sha256(digest: &[u8; 32]) -> String {
    format!("sha-256=:{}:", BASE64_STANDARD.encode(digest))
}

/// Compute RFC 9530 `Content-Digest` header value: `sha-256=:<base64(SHA-256(body))>:`.
pub fn compute_content_digest(body: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(body).into();
    format_content_digest_sha256(&digest)
}

/// Compute the RFC 7638 JWK thumbprint (`base64url(SHA-256(canonical_jwk))`) for an Ed25519 key.
pub fn ed25519_jwk_thumbprint(public_key_bytes: &[u8; 32]) -> String {
    let x = BASE64_URL_SAFE_NO_PAD.encode(public_key_bytes);
    // RFC 7638 lexicographical order for OKP: crv, kty, x
    let canonical = format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{x}\"}}");
    BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// Build the `/.well-known/http-message-signatures-directory` JWKS document (R14)
/// containing OKP (Ed25519) and/or AKP (ML-DSA-65, RFC 9964) public keys.
pub fn build_http_signatures_jwks(
    mldsa65_pk: Option<&MlDsa65PublicKey>,
    ed25519_pk: Option<&[u8; 32]>,
) -> Value {
    let mut keys = Vec::new();
    if let Some(pk) = mldsa65_pk {
        keys.push(json!({
            "kty": "AKP",
            "alg": "ML-DSA-65",
            "kid": pk.key_id().to_base58(),
            "pub": BASE64_URL_SAFE_NO_PAD.encode(pk.as_bytes()),
        }));
    }
    if let Some(ed) = ed25519_pk {
        keys.push(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "Ed25519",
            "kid": ed25519_jwk_thumbprint(ed),
            "x": BASE64_URL_SAFE_NO_PAD.encode(ed),
        }));
    }
    json!({ "keys": keys })
}

/// Build the exact RFC 9421 §2.5 signature base bytes (LF-delimited, NO trailing LF).
pub fn build_signature_base(
    req: &HttpRequestComponents,
    params: &SignatureParams,
) -> Result<Vec<u8>> {
    let mut seen_comps = HashSet::with_capacity(params.covered_components.len());
    let mut base = String::new();
    for comp in &params.covered_components {
        if !seen_comps.insert(comp.as_str()) {
            return Err(SdkError::Deserialization(format!(
                "duplicate covered RFC 9421 component '{comp}'"
            )));
        }
        let val = req.resolve_component(comp)?;
        base.push('"');
        base.push_str(comp);
        base.push_str("\": ");
        base.push_str(&val);
        base.push('\n');
    }
    let sig_params_val = params.serialize_params_value();
    reject_crlf(&sig_params_val, "@signature-params")?;
    base.push_str("\"@signature-params\": ");
    base.push_str(&sig_params_val);
    Ok(base.into_bytes())
}

/// Format a Unix timestamp as an IMF-fixdate HTTP `Date` header (RFC 9110 §5.6.7).
pub fn format_http_date(unix_secs: u64) -> String {
    let secs_i64 = unix_secs as i64;
    let days = secs_i64.div_euclid(86_400);
    let sod = secs_i64.rem_euclid(86_400);
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // 1970-01-01 was Thursday (index 4).
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let wday = WDAYS[((days + 4).rem_euclid(7)) as usize];

    // Howard Hinnant civil-from-days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!(
        "{wday}, {day:02} {} {year:04} {hour:02}:{min:02}:{sec:02} GMT",
        MONTHS[(month - 1) as usize]
    )
}

/// Sign an HTTP request with RFC 9421 `sig1` (`ed25519`) and/or `sig2` (`ml-dsa-65`).
///
/// Covers `@method`, `@target-uri`, `content-digest`, `date` with `created`, `expires`,
/// `nonce`, `keyid`, `alg` (R14).
#[allow(clippy::too_many_arguments)]
pub fn sign_http_request(
    method: &str,
    target_uri: &str,
    body: &[u8],
    created: u64,
    ttl_secs: u64,
    nonce: &str,
    ed25519: Option<&SigningIdentity>,
    mldsa65: Option<&MlDsa65KeyPair>,
    signature_agent_url: Option<&str>,
) -> Result<HttpSigHeaders> {
    sign_http_request_with_signer(
        method,
        target_uri,
        body,
        created,
        ttl_secs,
        nonce,
        ed25519,
        mldsa65.map(|k| k as &dyn MlDsa65Signer),
        signature_agent_url,
    )
}

/// Hardware-agnostic variant of [`sign_http_request`] taking any [`MlDsa65Signer`].
#[allow(clippy::too_many_arguments)]
pub fn sign_http_request_with_signer(
    method: &str,
    target_uri: &str,
    body: &[u8],
    created: u64,
    ttl_secs: u64,
    nonce: &str,
    ed25519: Option<&SigningIdentity>,
    mldsa65: Option<&dyn MlDsa65Signer>,
    signature_agent_url: Option<&str>,
) -> Result<HttpSigHeaders> {
    sign_http_request_with_extra_headers(
        method,
        target_uri,
        body,
        created,
        ttl_secs,
        nonce,
        ed25519,
        mldsa65,
        signature_agent_url,
        &[],
    )
}

/// Sign an HTTP request with RFC 9421 `sig1` (`ed25519`) and/or `sig2` (`ml-dsa-65`),
/// additionally including and covering caller-specified `extra_headers` (such as
/// `("layr0-did", ...)` and `("layr0-session", ...)` for MultiMail v2 R-O1).
///
/// Covered components are `("@method" "@target-uri" "content-digest" "date" ...extra_headers)`.
/// All `extra_headers` are validated, lowercased, included in the signature base, and
/// returned in [`HttpSigHeaders::extra_headers`] so callers forward exact signed values.
#[allow(clippy::too_many_arguments)]
pub fn sign_http_request_with_extra_headers(
    method: &str,
    target_uri: &str,
    body: &[u8],
    created: u64,
    ttl_secs: u64,
    nonce: &str,
    ed25519: Option<&SigningIdentity>,
    mldsa65: Option<&dyn MlDsa65Signer>,
    signature_agent_url: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Result<HttpSigHeaders> {
    let digest: [u8; 32] = Sha256::digest(body).into();
    sign_http_request_with_content_digest(
        method,
        target_uri,
        &digest,
        created,
        ttl_secs,
        nonce,
        ed25519,
        mldsa65,
        signature_agent_url,
        extra_headers,
    )
}

/// Sign an HTTP request with RFC 9421 `sig1` (`ed25519`) and/or `sig2` (`ml-dsa-65`) using a
/// precomputed 32-byte SHA-256 body digest so large uploads (such as `/v2/blobs/<id>`) can be
/// signed without transferring multi-megabyte bodies across IPC boundaries.
#[allow(clippy::too_many_arguments)]
pub fn sign_http_request_with_content_digest(
    method: &str,
    target_uri: &str,
    body_sha256: &[u8; 32],
    created: u64,
    ttl_secs: u64,
    nonce: &str,
    ed25519: Option<&SigningIdentity>,
    mldsa65: Option<&dyn MlDsa65Signer>,
    signature_agent_url: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Result<HttpSigHeaders> {
    if ed25519.is_none() && mldsa65.is_none() {
        return Err(SdkError::Serialization(
            "sign_http_request requires at least one signing key".into(),
        ));
    }
    reject_crlf(method, "method")?;
    reject_crlf(target_uri, "target_uri")?;
    reject_crlf(nonce, "nonce")?;
    if let Some(u) = signature_agent_url {
        reject_crlf(u, "signature_agent_url")?;
    }

    let content_digest = format_content_digest_sha256(body_sha256);
    let date = format_http_date(created);
    let expires = created.saturating_add(ttl_secs);

    let mut req = HttpRequestComponents::new(method, target_uri)
        .with_header("content-digest", &content_digest)
        .with_header("date", &date);

    let mut covered = vec![
        "@method".to_string(),
        "@target-uri".to_string(),
        "content-digest".to_string(),
        "date".to_string(),
    ];
    let mut seen_extra: HashSet<String> = HashSet::with_capacity(extra_headers.len() + 2);
    seen_extra.insert("content-digest".to_string());
    seen_extra.insert("date".to_string());

    let mut out_extra_headers = Vec::with_capacity(extra_headers.len());
    for (raw_name, raw_val) in extra_headers {
        let name = raw_name.trim().to_ascii_lowercase();
        if name.is_empty()
            || name.starts_with('@')
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
        {
            return Err(SdkError::Serialization(format!(
                "invalid RFC 9421 extra header name '{raw_name}'"
            )));
        }
        if matches!(
            name.as_str(),
            "signature" | "signature-input" | "authorization" | "proxy-authorization"
        ) {
            return Err(SdkError::Serialization(format!(
                "forbidden RFC 9421 extra header name '{name}'"
            )));
        }
        if !seen_extra.insert(name.clone()) {
            return Err(SdkError::Serialization(format!(
                "duplicate RFC 9421 covered header '{name}'"
            )));
        }
        let val = raw_val.trim();
        if val.is_empty() {
            return Err(SdkError::Serialization(format!(
                "empty RFC 9421 extra header value for '{name}'"
            )));
        }
        reject_crlf(val, &name)?;
        if name == HEADER_LAYR0_SESSION
            && (val.len() > MAX_LAYR0_SESSION_LEN
                || !val.bytes().all(|b| (0x21..=0x7e).contains(&b)))
        {
            return Err(SdkError::Serialization(
                "layr0-session header must be 1..=128 visible ASCII characters".into(),
            ));
        }
        req = req.with_header(&name, val);
        covered.push(name.clone());
        out_extra_headers.push((name, val.to_string()));
    }

    let mut sig_inputs = Vec::new();
    let mut sig_values = Vec::new();

    if let Some(ed) = ed25519 {
        let params = SignatureParams {
            label: "sig1".to_string(),
            covered_components: covered.clone(),
            created: Some(created),
            expires: Some(expires),
            nonce: Some(nonce.to_string()),
            keyid: Some(ed25519_jwk_thumbprint(ed.verifying_key_bytes())),
            alg: Some(HTTPSIG_ALG_ED25519.to_string()),
            raw_params: None,
        };
        let base = build_signature_base(&req, &params)?;
        let sig = ed.sign(&base);
        sig_inputs.push(params.to_signature_input_member());
        sig_values.push(format!("sig1=:{}:", BASE64_STANDARD.encode(sig.to_bytes())));
    }

    if let Some(pq) = mldsa65 {
        let params = SignatureParams {
            label: "sig2".to_string(),
            covered_components: covered,
            created: Some(created),
            expires: Some(expires),
            nonce: Some(nonce.to_string()),
            keyid: Some(pq.key_id().to_base58()),
            alg: Some(HTTPSIG_ALG_ML_DSA_65.to_string()),
            raw_params: None,
        };
        let base = build_signature_base(&req, &params)?;
        let sig = pq.sign(&base)?;
        sig_inputs.push(params.to_signature_input_member());
        sig_values.push(format!("sig2=:{}:", BASE64_STANDARD.encode(sig.as_bytes())));
    }

    Ok(HttpSigHeaders {
        content_digest,
        date,
        signature_input: sig_inputs.join(", "),
        signature: sig_values.join(", "),
        signature_agent: signature_agent_url.map(|u| format!("\"{}\"", escape_sf_string(u))),
        extra_headers: out_extra_headers,
    })
}

/// Parse an RFC 9421 `Signature-Input` header value into a map of `label -> SignatureParams`,
/// preserving the exact verbatim `@signature-params` substring, respecting quotes/escapes,
/// and rejecting CR/LF, duplicate labels, duplicate covered components, and duplicate params.
pub fn parse_signature_input(header_value: &str) -> Result<BTreeMap<String, SignatureParams>> {
    reject_crlf(header_value, "Signature-Input")?;
    let mut out = BTreeMap::new();
    for member in split_sf_dictionary(header_value)? {
        let member = member.trim();
        if member.is_empty() {
            continue;
        }
        let (label, rest) = member.split_once('=').ok_or_else(|| {
            SdkError::Deserialization(format!("malformed Signature-Input member '{member}'"))
        })?;
        let label = label.trim().to_string();
        if label.is_empty() {
            return Err(SdkError::Deserialization(
                "empty Signature-Input label".into(),
            ));
        }
        let rest = rest.trim();
        let after_open = rest.strip_prefix('(').ok_or_else(|| {
            SdkError::Deserialization(format!(
                "Signature-Input '{label}' missing opening '(' for covered components"
            ))
        })?;
        let close_idx = find_closing_paren_respecting_quotes(after_open).ok_or_else(|| {
            SdkError::Deserialization(format!(
                "Signature-Input '{label}' missing closing ')' for covered components"
            ))
        })?;
        let inner_comps = &after_open[..close_idx];
        let params_tail = &after_open[close_idx + 1..];

        let covered_components = parse_inner_list_components(inner_comps)?;

        let mut seen_params = HashSet::new();
        let mut created = None;
        let mut expires = None;
        let mut nonce = None;
        let mut keyid = None;
        let mut alg = None;

        for param in split_sf_params(params_tail)? {
            let param = param.trim();
            if param.is_empty() {
                continue;
            }
            let (pk, pv) = match param.split_once('=') {
                Some((k, v)) => (k.trim(), Some(v.trim())),
                None => (param, None), // bare SF boolean true parameter
            };
            if pk.is_empty() {
                return Err(SdkError::Deserialization(format!(
                    "empty parameter key in Signature-Input '{label}'"
                )));
            }
            if !seen_params.insert(pk.to_string()) {
                return Err(SdkError::Deserialization(format!(
                    "duplicate Signature-Input param '{pk}' in '{label}'"
                )));
            }
            match pk {
                "created" => {
                    let v = pv.ok_or_else(|| {
                        SdkError::Deserialization("created param missing value".into())
                    })?;
                    created = Some(v.parse::<u64>().map_err(|_| {
                        SdkError::Deserialization(format!("invalid created '{v}'"))
                    })?);
                }
                "expires" => {
                    let v = pv.ok_or_else(|| {
                        SdkError::Deserialization("expires param missing value".into())
                    })?;
                    expires = Some(v.parse::<u64>().map_err(|_| {
                        SdkError::Deserialization(format!("invalid expires '{v}'"))
                    })?);
                }
                "nonce" => {
                    let v = pv.ok_or_else(|| {
                        SdkError::Deserialization("nonce param missing value".into())
                    })?;
                    nonce = Some(parse_sf_string(v)?);
                }
                "keyid" => {
                    let v = pv.ok_or_else(|| {
                        SdkError::Deserialization("keyid param missing value".into())
                    })?;
                    keyid = Some(parse_sf_string(v)?);
                }
                "alg" => {
                    let v = pv.ok_or_else(|| {
                        SdkError::Deserialization("alg param missing value".into())
                    })?;
                    alg = Some(parse_sf_string(v)?);
                }
                _ => {
                    // Extension parameters (e.g. `tag="web-bot-auth"`): validate quoted string
                    // syntax if quoted, and keep preserved verbatim via `raw_params`.
                    if let Some(v) = pv {
                        if v.starts_with('"') {
                            let _ = parse_sf_string(v)?;
                        }
                    }
                }
            }
        }

        if out.contains_key(&label) {
            return Err(SdkError::Deserialization(format!(
                "duplicate Signature-Input label '{label}'"
            )));
        }
        out.insert(
            label.clone(),
            SignatureParams {
                label,
                covered_components,
                created,
                expires,
                nonce,
                keyid,
                alg,
                raw_params: Some(rest.to_string()),
            },
        );
    }
    Ok(out)
}

/// Parse an RFC 9421 `Signature` header value into a map of `label -> raw_signature_bytes`.
pub fn parse_signature_header(header_value: &str) -> Result<BTreeMap<String, Vec<u8>>> {
    reject_crlf(header_value, "Signature")?;
    let mut out = BTreeMap::new();
    for member in header_value.split(',') {
        let member = member.trim();
        if member.is_empty() {
            continue;
        }
        let (label, rest) = member.split_once('=').ok_or_else(|| {
            SdkError::Deserialization(format!("malformed Signature member '{member}'"))
        })?;
        let label = label.trim().to_string();
        let b64 = rest
            .trim()
            .strip_prefix(':')
            .and_then(|s| s.strip_suffix(':'))
            .ok_or_else(|| {
                SdkError::Deserialization(format!(
                    "Signature '{label}' must be an SF Byte Sequence (:<base64>:)"
                ))
            })?;
        let bytes = BASE64_STANDARD.decode(b64).map_err(|e| {
            SdkError::Deserialization(format!("invalid base64 in Signature '{label}': {e}"))
        })?;
        if out.contains_key(&label) {
            return Err(SdkError::Deserialization(format!(
                "duplicate Signature label '{label}'"
            )));
        }
        out.insert(label, bytes);
    }
    Ok(out)
}

/// Strip-resistant, strict RFC 9421 HTTP request verifier (P1-4, P2-1, P2-2).
///
/// Enforces:
/// - **PQ strip resistance (P1-4):** Whenever `issuer_keys.mldsa65.is_some()`, a valid
///   `sig2` (`alg="ml-dsa-65"`) matching `issuer_keys.mldsa65` is MANDATORY (`sig1`-only
///   requests fail closed).
/// - **No silent skips (N1):** Any present `sig1` (`ed25519`) or `sig2` (`ml-dsa-65`) must
///   verify against its corresponding key in `issuer_keys`.
/// - **Mandatory coverage & freshness (P2-2):** Every verified signature MUST cover
///   `{"@method", "@target-uri", "content-digest"}`, carry `created` and `expires` with
///   `0 <= expires - created <= 300`, `created <= now + 300`, `now <= expires`, and pass
///   `Content-Digest` validation against `body`.
pub fn verify_http_request(
    req: &HttpRequestComponents,
    body: &[u8],
    signature_input_header: &str,
    signature_header: &str,
    issuer_keys: &IssuerKeySet,
    now_unix_secs: u64,
    enforce_keyid: bool,
) -> Result<VerifiedHttpRequest> {
    let inputs = parse_signature_input(signature_input_header)?;
    let sigs = parse_signature_header(signature_header)?;

    let has_sig1 = inputs.contains_key("sig1") || sigs.contains_key("sig1");
    let has_sig2 = inputs.contains_key("sig2") || sigs.contains_key("sig2");

    if !has_sig1 && !has_sig2 {
        return Err(SdkError::SignatureVerificationFailed);
    }

    // P1-4 strip resistance: if the issuer advertises an ML-DSA-65 key, `sig2` is MANDATORY.
    if issuer_keys.mldsa65.is_some() && !has_sig2 {
        return Err(SdkError::SignatureVerificationFailed);
    }

    let mut sig1_verified = false;
    let mut sig2_verified = false;
    let mut mldsa65_kid = None;

    if has_sig2 {
        let pk = issuer_keys
            .mldsa65
            .as_ref()
            .ok_or(SdkError::SignatureVerificationFailed)?;
        let key = VerifyingKeyAny::mldsa65(pk.clone());
        let params = verify_http_signature(
            "sig2",
            req,
            Some(body),
            signature_input_header,
            signature_header,
            &key,
            now_unix_secs,
            enforce_keyid,
        )?;
        enforce_strict_request_params(req, &params, HttpSigAlg::MlDsa65)?;
        sig2_verified = true;
        mldsa65_kid = Some(pk.key_id());
    }

    if has_sig1 {
        // N1: Fail closed if `sig1` is present but issuer has no Ed25519 key.
        let vk = issuer_keys
            .ed25519
            .as_ref()
            .ok_or(SdkError::SignatureVerificationFailed)?;
        let key = VerifyingKeyAny::Ed25519(*vk);
        let params = verify_http_signature(
            "sig1",
            req,
            Some(body),
            signature_input_header,
            signature_header,
            &key,
            now_unix_secs,
            enforce_keyid,
        )?;
        enforce_strict_request_params(req, &params, HttpSigAlg::Ed25519)?;
        sig1_verified = true;
    }

    Ok(VerifiedHttpRequest {
        sig1_verified,
        sig2_verified,
        mldsa65_kid,
    })
}

fn enforce_strict_request_params(
    req: &HttpRequestComponents,
    params: &SignatureParams,
    expected_alg: HttpSigAlg,
) -> Result<()> {
    // Explicit alg binding required on strict Layr0 HTTP requests.
    match params.alg.as_deref() {
        Some(a) if HttpSigAlg::parse(a)? == expected_alg => {}
        _ => return Err(SdkError::SignatureVerificationFailed),
    }

    // Both `created` and `expires` are mandatory, with `expires - created <= 300 s`.
    let created = params
        .created
        .ok_or(SdkError::SignatureVerificationFailed)?;
    let expires = params
        .expires
        .ok_or(SdkError::SignatureVerificationFailed)?;
    if expires < created || expires.saturating_sub(created) > HTTPSIG_MAX_REQUEST_TTL_SECS {
        return Err(SdkError::SignatureVerificationFailed);
    }

    // Required covered components: `@method`, `@target-uri`, `content-digest`.
    for required in ["@method", "@target-uri", "content-digest"] {
        if !params
            .covered_components
            .iter()
            .any(|c| c.eq_ignore_ascii_case(required))
        {
            return Err(SdkError::SignatureVerificationFailed);
        }
    }

    // MultiMail v2 R-O1 binding: whenever `layr0-did` or `layr0-session` is present
    // on the request, it MUST be covered by the signature so an attacker cannot
    // attach or substitute uncovered identity/session headers.
    for sensitive in [HEADER_LAYR0_DID, HEADER_LAYR0_SESSION] {
        if req.headers.contains_key(sensitive)
            && !params
                .covered_components
                .iter()
                .any(|c| c.eq_ignore_ascii_case(sensitive))
        {
            return Err(SdkError::SignatureVerificationFailed);
        }
    }
    Ok(())
}

/// Low-level single-label RFC 9421 signature verifier (used both by [`verify_http_request`]
/// and raw C2SP `httpsig-pq` v1.0.1 conformance vectors).
///
/// Enforces:
/// - Verbatim `@signature-params` signature base reconstruction (RFC 9421 §3.2).
/// - C2SP `httpsig-pq` v1.0.1 **Algorithm Binding**: `alg` (when present) MUST agree with `key`.
/// - `expires` enforcement (`now_unix_secs <= expires`) and `created` future skew (`<= now + 300`).
/// - `content-digest` verification against `body` (when `body` is supplied and covered).
/// - Strict `keyid` check when `enforce_keyid == true` (fails closed if `keyid` is missing!).
/// - Strict Ed25519 (`verify_strict`) and pure ML-DSA-65 empty-context verification.
#[allow(clippy::too_many_arguments)]
pub fn verify_http_signature(
    label: &str,
    req: &HttpRequestComponents,
    body: Option<&[u8]>,
    signature_input_header: &str,
    signature_header: &str,
    key: &VerifyingKeyAny,
    now_unix_secs: u64,
    enforce_keyid: bool,
) -> Result<SignatureParams> {
    let inputs = parse_signature_input(signature_input_header)?;
    let sigs = parse_signature_header(signature_header)?;

    let params = inputs
        .get(label)
        .ok_or_else(|| SdkError::Deserialization(format!("missing Signature-Input '{label}'")))?;
    let sig_bytes = sigs
        .get(label)
        .ok_or_else(|| SdkError::Deserialization(format!("missing Signature '{label}'")))?;

    // C2SP httpsig-pq v1.0.1 Algorithm Binding: `alg` MUST agree with verifying key type.
    if let Some(ref alg_str) = params.alg {
        let alg = HttpSigAlg::parse(alg_str)?;
        if alg.key_algorithm() != key.algorithm() {
            return Err(SdkError::SignatureVerificationFailed);
        }
    }

    // Time bounds: reject expired or far-future `created`.
    if let Some(exp) = params.expires {
        if now_unix_secs > exp {
            return Err(SdkError::SignatureVerificationFailed);
        }
    }
    if let Some(created) = params.created {
        if created > now_unix_secs.saturating_add(HTTPSIG_MAX_CLOCK_SKEW_SECS) {
            return Err(SdkError::SignatureVerificationFailed);
        }
    }

    // Check `content-digest` matches body when covered.
    if let Some(body_bytes) = body {
        if params
            .covered_components
            .iter()
            .any(|c| c.eq_ignore_ascii_case("content-digest"))
        {
            let expected = compute_content_digest(body_bytes);
            let actual = req.resolve_component("content-digest")?;
            if actual != expected {
                return Err(SdkError::SignatureVerificationFailed);
            }
        }
    }

    // Strict `keyid` check: when `enforce_keyid` is true, missing `keyid` fails closed (P2-2).
    if enforce_keyid {
        let kid = params
            .keyid
            .as_deref()
            .ok_or(SdkError::SignatureVerificationFailed)?;
        match key {
            VerifyingKeyAny::MlDsa65(pk) => {
                let parsed = KeyIdMultihash::from_base58(kid)
                    .map_err(|_| SdkError::SignatureVerificationFailed)?;
                if !parsed.matches_public_key(pk) {
                    return Err(SdkError::SignatureVerificationFailed);
                }
            }
            VerifyingKeyAny::Ed25519(vk) => {
                let expected_tp = ed25519_jwk_thumbprint(vk.as_bytes());
                if kid != expected_tp {
                    return Err(SdkError::SignatureVerificationFailed);
                }
            }
        }
    }

    let base = build_signature_base(req, params)?;
    match key {
        VerifyingKeyAny::MlDsa65(pk) => pk
            .verify_slice(&base, sig_bytes)
            .map_err(|_| SdkError::SignatureVerificationFailed)?,
        VerifyingKeyAny::Ed25519(vk) => {
            let sig = Ed25519Signature::from_slice(sig_bytes)
                .map_err(|_| SdkError::SignatureVerificationFailed)?;
            vk.verify_strict(&base, &sig)
                .map_err(|_| SdkError::SignatureVerificationFailed)?;
        }
    }

    Ok(params.clone())
}

fn reject_crlf(s: &str, field: &str) -> Result<()> {
    if s.bytes()
        .any(|b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t'))
    {
        return Err(SdkError::Deserialization(format!(
            "forbidden control/newline character in RFC 9421 {field}"
        )));
    }
    Ok(())
}

fn escape_sf_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn parse_sf_string(raw: &str) -> Result<String> {
    reject_crlf(raw, "SF string")?;
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| SdkError::Deserialization(format!("expected quoted SF string: '{raw}'")))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let next = chars
                .next()
                .ok_or_else(|| SdkError::Deserialization("dangling escape in SF string".into()))?;
            if next != '"' && next != '\\' {
                return Err(SdkError::Deserialization(format!(
                    "invalid SF string escape '\\{next}'"
                )));
            }
            out.push(next);
        } else if ch == '"' {
            return Err(SdkError::Deserialization(
                "unescaped quote inside SF string".into(),
            ));
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn find_closing_paren_respecting_quotes(s: &str) -> Option<usize> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == ')' && !in_quotes {
            return Some(idx);
        }
    }
    None
}

fn parse_inner_list_components(inner: &str) -> Result<Vec<String>> {
    let mut comps = Vec::new();
    let mut seen = HashSet::new();
    let bytes = inner.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] != b'"' {
            return Err(SdkError::Deserialization(format!(
                "RFC 9421 covered component must be a quoted SF string near '{}'",
                &inner[i..]
            )));
        }
        let start = i;
        i += 1;
        let mut escaped = false;
        let mut closed = false;
        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                i += 1;
                closed = true;
                break;
            }
            i += 1;
        }
        if !closed {
            return Err(SdkError::Deserialization(
                "unterminated quoted string in Signature-Input covered components".into(),
            ));
        }
        let comp = parse_sf_string(&inner[start..i])?;
        // Skip optional RFC 9421 component parameters (e.g. `;sf`, `;bs`, `;req`) if attached,
        // without splitting on spaces inside quoted component params.
        while i < bytes.len() && bytes[i] != b' ' && bytes[i] != b'\t' {
            if bytes[i] == b'"' {
                i += 1;
                let mut esc = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            } else {
                i += 1;
            }
        }
        if !seen.insert(comp.clone()) {
            return Err(SdkError::Deserialization(format!(
                "duplicate covered component '{comp}' in Signature-Input"
            )));
        }
        comps.push(comp);
    }

    Ok(comps)
}

fn split_sf_dictionary(input: &str) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == ',' && !in_quotes {
            parts.push(&input[start..idx]);
            start = idx + 1;
        }
    }
    if in_quotes || escaped {
        return Err(SdkError::Deserialization(
            "unterminated quoted string in Signature-Input".into(),
        ));
    }
    parts.push(&input[start..]);
    Ok(parts)
}

fn split_sf_params(input: &str) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == ';' && !in_quotes {
            parts.push(&input[start..idx]);
            start = idx + 1;
        }
    }
    if in_quotes || escaped {
        return Err(SdkError::Deserialization(
            "unterminated quoted string in Signature-Input params".into(),
        ));
    }
    parts.push(&input[start..]);
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_headers_cover_layr0_did_and_session_and_detect_tampering() {
        let pq = MlDsa65KeyPair::generate().unwrap();
        let did = "did:webvh:QmTestScid:directory.layr0.dev:agents:alpha";
        let session = "01JABCDEFGHJKMNPQRSTVWXYZ0";
        let body = br#"{"to":["bob@example.com"],"subject":"Hi","text":"Hello"}"#;
        let uri = "https://api.agents.multimail.dev/v2/mailboxes/alice@example.com/messages";
        let now = 1_796_726_400;

        let signed = sign_http_request_with_extra_headers(
            "POST",
            uri,
            body,
            now,
            300,
            "nonce-12345678",
            None,
            Some(&pq),
            None,
            &[(HEADER_LAYR0_DID, did), (HEADER_LAYR0_SESSION, session)],
        )
        .expect("sign with layr0-did + layr0-session");

        assert_eq!(signed.extra_header(HEADER_LAYR0_DID), Some(did));
        assert_eq!(signed.extra_header(HEADER_LAYR0_SESSION), Some(session));
        assert_eq!(signed.content_digest, compute_content_digest(body));

        let parsed = parse_signature_input(&signed.signature_input).unwrap();
        let sig2 = parsed.get("sig2").expect("sig2 present");
        assert_eq!(
            sig2.covered_components,
            vec![
                "@method",
                "@target-uri",
                "content-digest",
                "date",
                "layr0-did",
                "layr0-session",
            ]
        );
        let created = sig2.created.expect("created");
        let expires = sig2.expires.expect("expires");
        assert!(expires > created && expires - created <= HTTPSIG_MAX_REQUEST_TTL_SECS);

        let keys = IssuerKeySet {
            mldsa65: Some(pq.public_key().clone()),
            ed25519: None,
        };
        let req = HttpRequestComponents::new("POST", uri)
            .with_header("content-digest", &signed.content_digest)
            .with_header("date", &signed.date)
            .with_header(HEADER_LAYR0_DID, did)
            .with_header(HEADER_LAYR0_SESSION, session);

        let verified = verify_http_request(
            &req,
            body,
            &signed.signature_input,
            &signed.signature,
            &keys,
            now + 5,
            true,
        )
        .expect("valid request verifies");
        assert!(verified.sig2_verified());

        // Tampering with layr0-session MUST break verification!
        let tampered_session = req
            .clone()
            .with_header(HEADER_LAYR0_SESSION, "01JZZZZZZZZZZZZZZZZZZZZZZZ");
        assert!(
            verify_http_request(
                &tampered_session,
                body,
                &signed.signature_input,
                &signed.signature,
                &keys,
                now + 5,
                true,
            )
            .is_err(),
            "tampered layr0-session must fail verification"
        );

        // Tampering with layr0-did MUST break verification!
        let tampered_did = req.clone().with_header(
            HEADER_LAYR0_DID,
            "did:webvh:QmOtherScid:directory.layr0.dev:agents:evil",
        );
        assert!(
            verify_http_request(
                &tampered_did,
                body,
                &signed.signature_input,
                &signed.signature,
                &keys,
                now + 5,
                true,
            )
            .is_err(),
            "tampered layr0-did must fail verification"
        );

        // Tampering with body MUST break Content-Digest verification!
        assert!(
            verify_http_request(
                &req,
                b"tampered body",
                &signed.signature_input,
                &signed.signature,
                &keys,
                now + 5,
                true,
            )
            .is_err(),
            "tampered body must fail verification"
        );
    }

    #[test]
    fn uncovered_layr0_session_or_did_header_is_rejected_by_verifier() {
        let pq = MlDsa65KeyPair::generate().unwrap();
        let uri = "https://api.agents.multimail.dev/v2/mailboxes/alice@example.com/messages";
        let now = 1_796_726_400;

        // Signed WITHOUT layr0-session or layr0-did
        let signed = sign_http_request(
            "GET",
            uri,
            b"",
            now,
            300,
            "nonce-12345678",
            None,
            Some(&pq),
            None,
        )
        .unwrap();
        let keys = IssuerKeySet {
            mldsa65: Some(pq.public_key().clone()),
            ed25519: None,
        };

        // Attaching an uncovered layr0-session MUST fail closed!
        let with_uncovered_session = HttpRequestComponents::new("GET", uri)
            .with_header("content-digest", &signed.content_digest)
            .with_header("date", &signed.date)
            .with_header(HEADER_LAYR0_SESSION, "01JABCDEFGHJKMNPQRSTVWXYZ0");
        assert!(verify_http_request(
            &with_uncovered_session,
            b"",
            &signed.signature_input,
            &signed.signature,
            &keys,
            now + 1,
            true,
        )
        .is_err());

        // Attaching an uncovered layr0-did MUST fail closed!
        let with_uncovered_did = HttpRequestComponents::new("GET", uri)
            .with_header("content-digest", &signed.content_digest)
            .with_header("date", &signed.date)
            .with_header(
                HEADER_LAYR0_DID,
                "did:webvh:QmTestScid:directory.layr0.dev:agents:alpha",
            );
        assert!(verify_http_request(
            &with_uncovered_did,
            b"",
            &signed.signature_input,
            &signed.signature,
            &keys,
            now + 1,
            true,
        )
        .is_err());
    }

    #[test]
    fn sign_extra_headers_rejects_invalid_duplicates_and_control_chars() {
        let pq = MlDsa65KeyPair::generate().unwrap();
        let uri = "https://api.agents.multimail.dev/v2/mailboxes/a@b.test/messages";
        let now = 1_796_726_400;

        // Duplicate extra header
        assert!(sign_http_request_with_extra_headers(
            "GET",
            uri,
            b"",
            now,
            300,
            "nonce-12345678",
            None,
            Some(&pq),
            None,
            &[("layr0-session", "abc"), ("Layr0-Session", "def")],
        )
        .is_err());

        // Duplicate of base header
        assert!(sign_http_request_with_extra_headers(
            "GET",
            uri,
            b"",
            now,
            300,
            "nonce-12345678",
            None,
            Some(&pq),
            None,
            &[("date", "Mon, 06 Jul 2026 20:00:00 GMT")],
        )
        .is_err());

        // Forbidden header
        assert!(sign_http_request_with_extra_headers(
            "GET",
            uri,
            b"",
            now,
            300,
            "nonce-12345678",
            None,
            Some(&pq),
            None,
            &[("authorization", "Bearer secret")],
        )
        .is_err());

        // CRLF / non-visible session value
        assert!(sign_http_request_with_extra_headers(
            "GET",
            uri,
            b"",
            now,
            300,
            "nonce-12345678",
            None,
            Some(&pq),
            None,
            &[("layr0-session", "abc def")],
        )
        .is_err());
    }
}
