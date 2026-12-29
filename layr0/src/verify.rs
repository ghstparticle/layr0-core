//! `layr0 verify mm-proof <file.eml>` — MultiMail v2 `X-MM-Proof` v4 `.eml` verifier.
//!
//! Parses raw RFC 5322 `.eml` headers and MIME leaf parts (`mm-body-v1`), enforces
//! strict sender/recipient parsing, service-DID trust pinning before any network I/O,
//! SSRF protection on live HTTPS fetches, key-validity-window binding under
//! `--at-signed-time`, terminal control-character sanitization, and fail-closed exit codes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Cursor, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::prelude::*;
use chrono::Utc;
use ciborium::Value as CborValue;
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use layr0_core::auth::Capability;
use layr0_core::identity::{KeyIdMultihash, MlDsa65PublicKey};
use layr0_sdk::cose::{parse_cose, CoseAlg, IssuerKeySet, ParsedCose, TYP_LAYR0_MM_SERVICE};
use layr0_sdk::delegation_v2::{
    compute_proof_multihash, verify_delegation_chain_v2, PolicyContext, CLOCK_SKEW_SECS,
    DEFAULT_EMAIL_DELEGATION_TTL_SECS,
};
use layr0_sdk::mm_proof::{
    canonical_body_hash, compute_message_hash_v4, decode_subject, verify_mm_proof_headers_v4,
    CanonicalMimeLeaf, EmailMessageHeadersV4, MmProofError, MmProofManifest, ServiceClaimPayload,
    CF_MAX_HEADER_VALUE_BYTES, CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES, DEFAULT_MM_REQUIRED_CMD,
    MAX_MM_BUNDLE_RAW_BYTES, MM_PROOF_VERSION_V4,
};
use layr0_sdk::webvh::fetch::is_forbidden_hostname;
pub use layr0_sdk::webvh::fetch::is_globally_routable_ip;
use layr0_sdk::webvh::{
    derive_sibling_witness_url, did_log_requires_witness, verify_did_log, KeyValidityWindow,
    ParsedWebvhDid, VerifiedDidLog,
};

/// Pinned production MultiMail v2 service DID used by default in `--live` mode.
pub const DEFAULT_MULTIMAIL_SERVICE_DID: &str =
    "did:webvh:QmZmmek1daAme24uWWUkuToxj6N8pyK58SpXVFijrHT7hF:directory.layr0.dev:agents:mmv2-service";

/// Distinct non-zero exit code for unauthenticated inspection modes
/// (`--offline-unauthenticated` or `--live --allow-untrusted-service`).
pub const EXIT_CODE_UNAUTHENTICATED: i32 = 2;

/// Maximum `.eml` file size loaded into memory (25 MiB).
pub const MAX_EML_BYTES: usize = 25 * 1024 * 1024;
/// Maximum RFC 5322 header section size (256 KiB).
const MAX_HEADER_BLOCK_BYTES: usize = 256 * 1024;
/// Maximum individual RFC 5322 header value size (64 KiB).
const MAX_SINGLE_HEADER_BYTES: usize = 64 * 1024;
/// Maximum `did.jsonl` response size fetched in `--live` mode (1 MiB).
pub const MAX_LIVE_DID_LOG_BYTES: usize = 1024 * 1024;
/// HTTP connect/request timeout for `--live` `did:webvh` resolution.
const LIVE_FETCH_TIMEOUT: Duration = Duration::from_secs(20);
/// Maximum MIME multipart nesting depth (DoS guard).
const MAX_MIME_DEPTH: usize = 32;
/// Maximum total MIME parts (containers + leaves) allowed in a single `.eml` (DoS guard).
const MAX_MIME_PARTS: usize = 256;

/// Prominent warning emitted whenever `--offline-unauthenticated` is used.
pub const OFFLINE_UNAUTHENTICATED_WARNING: &str =
    "UNAUTHENTICATED OFFLINE CHECK ONLY: the MultiMail service ML-DSA-65 signature was NOT \
     verified. Only bundle integrity, message/body binding, and embedded pk=1 self-consistency \
     were checked. DO NOT treat this message as authenticated or trusted; re-run with \
     --service-did-log <path> or --live.";

/// Prominent warning emitted whenever `--live --allow-untrusted-service` is used.
pub const ALLOW_UNTRUSTED_SERVICE_WARNING: &str =
    "UNPINNED SERVICE DID (--allow-untrusted-service): the service DID is NOT pinned to the \
     default MultiMail v2 service DID or a --trusted-service-did allowlist. An attacker who \
     controls the claimed domain can self-sign arbitrary mail. DO NOT treat this message as \
     authenticated or trusted.";

/// Typed error classification for live `did:webvh` HTTP fetches.
///
/// Only `Unavailable` may ever degrade to embedded `pk=1` fallback for agent keys;
/// `Integrity` errors MUST ALWAYS fail closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveFetchError {
    /// Protocol, SSRF, HTTP 3xx/4xx, oversized body, or invalid UTF-8 violation.
    /// NEVER eligible for embedded `pk=1` fallback.
    Integrity(String),
    /// Genuine transient transport/DNS/timeout or HTTP 5xx unavailability.
    Unavailable(String),
}

impl std::fmt::Display for LiveFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Integrity(msg) => write!(f, "integrity error: {msg}"),
            Self::Unavailable(msg) => write!(f, "transport unavailable: {msg}"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct VerifyMmProofArgs {
    pub eml: PathBuf,
    pub service_did_log: Option<PathBuf>,
    pub agent_did_log: Option<PathBuf>,
    pub live: bool,
    pub offline_unauthenticated: bool,
    pub trusted_service_dids: Vec<String>,
    pub require_trusted_service: bool,
    pub allow_untrusted_service: bool,
    pub at_signed_time: bool,
    pub json: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifyMmProofResult {
    /// `true` ONLY when cryptographically verified AND authenticated against a pinned service DID.
    pub valid: bool,
    /// `true` ONLY when the service signature verified against a pinned service DID.
    pub authenticated: bool,
    /// `true` when bundle integrity, message/body hash, and agent delegation checks passed.
    pub self_consistent: bool,
    pub service_signature_verified: bool,
    pub mode: String,
    pub version: u8,
    pub svc_did: String,
    pub agent_did: String,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    pub mm_msg_id: String,
    pub iat: u64,
    pub exp: u64,
    pub verified_at: u64,
    pub at_signed_time: bool,
    pub includes_pk: bool,
    pub agent_did_resolved: bool,
    pub agent_key_source: String,
    pub trusted_service: bool,
    pub body_sha256: String,
    pub mime_leaf_count: usize,
    pub warnings: Vec<String>,
}

/// Parsed RFC 5322 `.eml` headers and `mm-body-v1` MIME leaf parts.
#[derive(Clone, Debug)]
pub struct ParsedEml {
    pub raw_headers: Vec<(String, String)>,
    pub mm_msg_id: String,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    pub leaves: Vec<CanonicalMimeLeaf>,
    pub body_sha256: [u8; 32],
}

#[derive(Clone, Debug)]
struct InspectedV4Bundle {
    manifest: MmProofManifest,
    service_claim: ServiceClaimPayload,
    service_kid: Option<KeyIdMultihash>,
    delegation_cose: Vec<u8>,
    embedded_pk: Option<MlDsa65PublicKey>,
}

/// Escape ASCII/C1 control characters and Unicode bidi/line-separator overrides so
/// attacker-controlled `.eml` fields can never inject terminal escape sequences.
pub fn sanitize_terminal_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let is_bidi_or_line = matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        );
        if ch.is_control() || is_bidi_or_line {
            let code = ch as u32;
            if code <= 0xFF {
                out.push_str(&format!("\\x{code:02x}"));
            } else {
                out.push_str(&format!("\\u{{{code:04x}}}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Entrypoint for `layr0 verify mm-proof <file.eml>`.
pub async fn run_verify_mm_proof(args: VerifyMmProofArgs) -> Result<VerifyMmProofResult, String> {
    let raw_eml = read_bounded_eml_file(&args.eml)?;
    let res = verify_mm_proof_eml_bytes(&raw_eml, &args).await?;

    for warning in &res.warnings {
        eprintln!("WARNING: {}", sanitize_terminal_str(warning));
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
        );
    } else {
        println!("valid={}", res.valid);
        println!("authenticated={}", res.authenticated);
        println!("self_consistent={}", res.self_consistent);
        println!(
            "service_signature_verified={}",
            res.service_signature_verified
        );
        println!("mode={}", sanitize_terminal_str(&res.mode));
        println!("version={}", res.version);
        println!("svc_did={}", sanitize_terminal_str(&res.svc_did));
        println!("agent_did={}", sanitize_terminal_str(&res.agent_did));
        println!("from={}", sanitize_terminal_str(&res.from));
        let to_escaped: Vec<String> = res.to.iter().map(|s| sanitize_terminal_str(s)).collect();
        println!("to={}", to_escaped.join(", "));
        if !res.cc.is_empty() {
            let cc_escaped: Vec<String> = res.cc.iter().map(|s| sanitize_terminal_str(s)).collect();
            println!("cc={}", cc_escaped.join(", "));
        }
        println!("subject={}", sanitize_terminal_str(&res.subject));
        println!("mm_msg_id={}", sanitize_terminal_str(&res.mm_msg_id));
        println!("iat={}", res.iat);
        println!("exp={}", res.exp);
        println!("verified_at={}", res.verified_at);
        println!("at_signed_time={}", res.at_signed_time);
        println!("includes_pk={}", res.includes_pk);
        println!("agent_did_resolved={}", res.agent_did_resolved);
        println!(
            "agent_key_source={}",
            sanitize_terminal_str(&res.agent_key_source)
        );
        println!("trusted_service={}", res.trusted_service);
        println!("body_sha256={}", res.body_sha256);
        println!("mime_leaf_count={}", res.mime_leaf_count);
    }

    Ok(res)
}

fn read_bounded_eml_file(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take((MAX_EML_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if buf.len() > MAX_EML_BYTES {
        return Err(format!(
            ".eml file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_EML_BYTES
        ));
    }
    Ok(buf)
}

/// Verify raw RFC 5322 `.eml` bytes according to [`VerifyMmProofArgs`].
pub async fn verify_mm_proof_eml_bytes(
    raw_eml: &[u8],
    args: &VerifyMmProofArgs,
) -> Result<VerifyMmProofResult, String> {
    // 1. Validate trust/verification mode strictly (fail closed by default).
    let mode_count = usize::from(args.service_did_log.is_some())
        + usize::from(args.live)
        + usize::from(args.offline_unauthenticated);
    if mode_count == 0 {
        return Err(
            "refusing to verify without an explicit trust mode: pass --service-did-log <path>, \
             --live, or --offline-unauthenticated"
                .to_string(),
        );
    }
    if mode_count > 1 {
        return Err(
            "verification modes --service-did-log, --live, and --offline-unauthenticated are \
             mutually exclusive"
                .to_string(),
        );
    }
    if args.offline_unauthenticated && args.agent_did_log.is_some() {
        return Err(
            "--agent-did-log cannot be combined with --offline-unauthenticated \
             (use --service-did-log or --live for authenticated verification)"
                .to_string(),
        );
    }
    if args.allow_untrusted_service && !args.live {
        return Err("--allow-untrusted-service is only valid with --live".to_string());
    }
    if args.allow_untrusted_service
        && (!args.trusted_service_dids.is_empty() || args.require_trusted_service)
    {
        return Err(
            "--allow-untrusted-service cannot be combined with --trusted-service-did or \
             --require-trusted-service"
                .to_string(),
        );
    }
    if args.require_trusted_service && args.offline_unauthenticated {
        return Err(
            "--require-trusted-service cannot be satisfied in --offline-unauthenticated mode \
             because the service signature is not verified"
                .to_string(),
        );
    }
    if args.require_trusted_service
        && args.service_did_log.is_some()
        && args.trusted_service_dids.is_empty()
    {
        return Err(
            "--require-trusted-service with --service-did-log requires at least one \
             --trusted-service-did"
                .to_string(),
        );
    }
    if args.offline_unauthenticated && !args.trusted_service_dids.is_empty() {
        return Err(
            "--trusted-service-did cannot be verified in --offline-unauthenticated mode \
             (use --service-did-log or --live)"
                .to_string(),
        );
    }

    // 2. Parse RFC 5322 headers and MIME leaves (`mm-body-v1`).
    let parsed_eml = parse_eml_message(raw_eml)?;

    // 3. Pre-inspect the X-MM-Proof v4 manifest & CBOR bundle for DID routing and iat.
    let inspected = inspect_v4_bundle(&parsed_eml.raw_headers)?;

    // 4. Enforce wall-clock upper bound on `iat` (even under `--at-signed-time`!).
    let wall_now_i64 = Utc::now().timestamp();
    let wall_now_u64 = wall_now_i64.max(0) as u64;
    if inspected.service_claim.iat > wall_now_u64.saturating_add(CLOCK_SKEW_SECS) {
        return Err(format!(
            "service claim iat ({}) is in the future relative to wall-clock time ({})",
            inspected.service_claim.iat, wall_now_u64
        ));
    }

    let verify_now_u64 = if args.at_signed_time {
        inspected.service_claim.iat
    } else {
        wall_now_u64
    };

    let email_headers = EmailMessageHeadersV4 {
        mm_msg_id: parsed_eml.mm_msg_id.clone(),
        from: parsed_eml.from.clone(),
        to: parsed_eml.to.clone(),
        cc: parsed_eml.cc.clone(),
        subject: parsed_eml.subject.clone(),
        iat: inspected.service_claim.iat,
        body_sha256: parsed_eml.body_sha256,
    };

    let mut warnings: Vec<String> = Vec::new();

    if args.offline_unauthenticated {
        verify_offline_unauthenticated(&email_headers, &inspected, verify_now_u64)?;
        warnings.insert(0, OFFLINE_UNAUTHENTICATED_WARNING.to_string());
        return Ok(VerifyMmProofResult {
            valid: false,
            authenticated: false,
            self_consistent: true,
            service_signature_verified: false,
            mode: "offline-unauthenticated".to_string(),
            version: inspected.manifest.version,
            svc_did: inspected.manifest.svc_did,
            agent_did: inspected.manifest.agent_did,
            from: parsed_eml.from,
            to: parsed_eml.to,
            cc: parsed_eml.cc,
            subject: parsed_eml.subject,
            mm_msg_id: parsed_eml.mm_msg_id,
            iat: inspected.service_claim.iat,
            exp: inspected.service_claim.exp,
            verified_at: verify_now_u64,
            at_signed_time: args.at_signed_time,
            includes_pk: inspected.manifest.includes_pk,
            agent_did_resolved: false,
            agent_key_source: "embedded_pk".to_string(),
            trusted_service: false,
            body_sha256: hex::encode(parsed_eml.body_sha256),
            mime_leaf_count: parsed_eml.leaves.len(),
            warnings,
        });
    }

    // 5. Enforce service-DID trust pin BEFORE ANY network fetch (P1-1 + P2-2).
    let service_did_pinned =
        enforce_service_did_pin_pre_fetch(&inspected.manifest.svc_did, args, &mut warnings)?;

    // 6. Resolve service (and optional/live agent) did:webvh logs against current wall-clock time.
    let (mode_name, svc_log, agent_log, agent_key_source) =
        if let Some(ref svc_path) = args.service_did_log {
            let svc_jsonl = fs::read_to_string(svc_path).map_err(|e| {
                format!(
                    "failed to read --service-did-log {}: {e}",
                    svc_path.display()
                )
            })?;
            let svc_witness = read_local_sibling_witness(svc_path, &svc_jsonl)?;
            let svc_log = verify_did_log(
                &inspected.manifest.svc_did,
                &svc_jsonl,
                svc_witness.as_deref(),
                wall_now_i64,
            )
            .map_err(|e| {
                format!(
                    "service did:webvh log verification failed for '{}': {e}",
                    inspected.manifest.svc_did
                )
            })?;

            let (agent_log, key_src) = match &args.agent_did_log {
                Some(agent_path) => {
                    let agent_jsonl = fs::read_to_string(agent_path).map_err(|e| {
                        format!(
                            "failed to read --agent-did-log {}: {e}",
                            agent_path.display()
                        )
                    })?;
                    let agent_witness = read_local_sibling_witness(agent_path, &agent_jsonl)?;
                    let verified_agent = verify_did_log(
                        &inspected.manifest.agent_did,
                        &agent_jsonl,
                        agent_witness.as_deref(),
                        wall_now_i64,
                    )
                    .map_err(|e| {
                        format!(
                            "agent did:webvh log verification failed for '{}': {e}",
                            inspected.manifest.agent_did
                        )
                    })?;
                    (Some(verified_agent), "local_did_log".to_string())
                }
                None => (None, "embedded_pk".to_string()),
            };
            ("offline-did-log".to_string(), svc_log, agent_log, key_src)
        } else {
            // `--live`: fetch over HTTPS (TLS 1.3 minimum, prefers X25519MLKEM768, redirects refused, SSRF blocked).
            let (svc_jsonl, svc_witness) = fetch_live_did_log_bundle(&inspected.manifest.svc_did)
                .await
                .map_err(|e| {
                    format!(
                        "live service did:webvh fetch failed for '{}': {e}",
                        inspected.manifest.svc_did
                    )
                })?;
            let svc_log = verify_did_log(
                &inspected.manifest.svc_did,
                &svc_jsonl,
                svc_witness.as_deref(),
                wall_now_i64,
            )
            .map_err(|e| {
                format!(
                    "live service did:webvh log verification failed for '{}': {e}",
                    inspected.manifest.svc_did
                )
            })?;

            let (agent_log, key_src) = if let Some(ref agent_path) = args.agent_did_log {
                let agent_jsonl = fs::read_to_string(agent_path).map_err(|e| {
                    format!(
                        "failed to read --agent-did-log {}: {e}",
                        agent_path.display()
                    )
                })?;
                let agent_witness = read_local_sibling_witness(agent_path, &agent_jsonl)?;
                let verified_agent = verify_did_log(
                    &inspected.manifest.agent_did,
                    &agent_jsonl,
                    agent_witness.as_deref(),
                    wall_now_i64,
                )
                .map_err(|e| {
                    format!(
                        "agent did:webvh log verification failed for '{}': {e}",
                        inspected.manifest.agent_did
                    )
                })?;
                (Some(verified_agent), "local_did_log".to_string())
            } else {
                let fetch_res = fetch_live_did_log_bundle(&inspected.manifest.agent_did).await;
                resolve_live_agent_fetch_bundle_result(
                    &inspected.manifest.agent_did,
                    inspected.manifest.includes_pk,
                    fetch_res,
                    wall_now_i64,
                    &mut warnings,
                )?
            };
            let mode = if service_did_pinned {
                "live".to_string()
            } else {
                "live-untrusted-service".to_string()
            };
            (mode, svc_log, agent_log, key_src)
        };

    // 7. Resolve service & agent keys with strict `[active_from, active_until]` window enforcement (P2-3).
    let iat_i64 = i64::try_from(inspected.service_claim.iat)
        .map_err(|_| "service claim iat overflows i64".to_string())?;
    let service_pk = resolve_service_mldsa65_key(
        &svc_log,
        inspected.service_kid.as_ref(),
        iat_i64,
        args.at_signed_time,
        &mut warnings,
    )?;

    let agent_did_resolved = agent_log.is_some();
    let agent_keys = agent_log
        .as_ref()
        .map(|log| {
            extract_agent_key_set(
                log,
                &inspected.delegation_cose,
                iat_i64,
                args.at_signed_time,
                &mut warnings,
            )
        })
        .transpose()?;

    let agent_did_for_resolver = inspected.manifest.agent_did.clone();
    let resolve_issuer_keys = |iss: &str| -> Option<IssuerKeySet> {
        if iss == agent_did_for_resolver {
            return agent_keys.clone();
        }
        None
    };

    let trusted_roots = HashSet::from([inspected.manifest.agent_did.clone()]);
    let verified = verify_mm_proof_headers_v4(
        &parsed_eml.raw_headers,
        &email_headers,
        &service_pk,
        &resolve_issuer_keys,
        &trusted_roots,
        &HashMap::new(),
        verify_now_u64,
    )
    .map_err(|e| format!("X-MM-Proof v4 verification failed: {e}"))?;

    Ok(VerifyMmProofResult {
        valid: service_did_pinned,
        authenticated: service_did_pinned,
        self_consistent: true,
        service_signature_verified: true,
        mode: mode_name,
        version: verified.manifest().version,
        svc_did: verified.manifest().svc_did.clone(),
        agent_did: verified.manifest().agent_did.clone(),
        from: parsed_eml.from,
        to: parsed_eml.to,
        cc: parsed_eml.cc,
        subject: parsed_eml.subject,
        mm_msg_id: parsed_eml.mm_msg_id,
        iat: verified.service_claim().iat,
        exp: verified.service_claim().exp,
        verified_at: verify_now_u64,
        at_signed_time: args.at_signed_time,
        includes_pk: verified.manifest().includes_pk,
        agent_did_resolved,
        agent_key_source,
        trusted_service: service_did_pinned,
        body_sha256: hex::encode(parsed_eml.body_sha256),
        mime_leaf_count: parsed_eml.leaves.len(),
        warnings,
    })
}

/// Enforce the service DID trust pin BEFORE any network I/O.
///
/// Returns `Ok(true)` if the service DID is pinned (matched against `--service-did-log`,
/// explicit `--trusted-service-did`, or default MultiMail v2 service DID in `--live`),
/// `Ok(false)` ONLY when `--live --allow-untrusted-service` was explicitly passed,
/// and `Err` (hard fail closed) if the service DID does not match the active trust pin.
fn enforce_service_did_pin_pre_fetch(
    svc_did: &str,
    args: &VerifyMmProofArgs,
    warnings: &mut Vec<String>,
) -> Result<bool, String> {
    if args.service_did_log.is_some() {
        if !args.trusted_service_dids.is_empty()
            && !args
                .trusted_service_dids
                .iter()
                .any(|d| d.trim() == svc_did)
        {
            return Err(format!(
                "untrusted service DID '{svc_did}': does not match --trusted-service-did allowlist ({})",
                args.trusted_service_dids.join(", ")
            ));
        }
        return Ok(true);
    }

    // `--live` mode
    if args.allow_untrusted_service {
        warnings.push(ALLOW_UNTRUSTED_SERVICE_WARNING.to_string());
        return Ok(false);
    }

    let effective_pins: Vec<&str> = if args.trusted_service_dids.is_empty() {
        vec![DEFAULT_MULTIMAIL_SERVICE_DID]
    } else {
        args.trusted_service_dids.iter().map(|s| s.trim()).collect()
    };

    if !effective_pins.contains(&svc_did) {
        return Err(format!(
            "untrusted service DID '{svc_did}': refusing live fetch because it does not match \
             pinned trusted service DID(s) ({}); pass --trusted-service-did <did> to pin another \
             service or --service-did-log <path> for offline verification",
            effective_pins.join(", ")
        ));
    }

    Ok(true)
}

/// Apply the fail-closed live agent-log resolution policy (`P2-1`):
/// - `LiveFetchError::Integrity` ALWAYS fails closed (never falls back to `pk=1`).
/// - Invalid `did:webvh` log ALWAYS fails closed.
/// - `LiveFetchError::Unavailable` may fall back to `embedded_pk_fallback` ONLY when `pk=1`.
pub fn resolve_live_agent_fetch_result(
    agent_did: &str,
    includes_pk: bool,
    fetch_res: Result<String, LiveFetchError>,
    wall_now_i64: i64,
    warnings: &mut Vec<String>,
) -> Result<(Option<VerifiedDidLog>, String), String> {
    resolve_live_agent_fetch_bundle_result(
        agent_did,
        includes_pk,
        fetch_res.map(|jsonl| (jsonl, None)),
        wall_now_i64,
        warnings,
    )
}

fn resolve_live_agent_fetch_bundle_result(
    agent_did: &str,
    includes_pk: bool,
    fetch_res: Result<(String, Option<String>), LiveFetchError>,
    wall_now_i64: i64,
    warnings: &mut Vec<String>,
) -> Result<(Option<VerifiedDidLog>, String), String> {
    match fetch_res {
        Ok((agent_jsonl, agent_witness)) => {
            let verified_agent = verify_did_log(
                agent_did,
                &agent_jsonl,
                agent_witness.as_deref(),
                wall_now_i64,
            )
            .map_err(|e| {
                format!("live agent did:webvh log verification failed for '{agent_did}': {e}")
            })?;
            Ok((Some(verified_agent), "live_did_log".to_string()))
        }
        Err(LiveFetchError::Integrity(msg)) => Err(format!(
            "live agent did:webvh resolution failed closed for '{agent_did}' (integrity error — \
             refusing embedded pk=1 fallback): {msg}"
        )),
        Err(LiveFetchError::Unavailable(msg)) => {
            if !includes_pk {
                return Err(format!(
                    "live agent did:webvh resolution required for pk=0 failed for '{agent_did}': {msg}"
                ));
            }
            warnings.push(format!(
                "live agent did:webvh host temporarily unavailable for '{agent_did}' ({msg}); \
                 falling back to service-attested embedded pk=1 (agent_key_source=embedded_pk_fallback)"
            ));
            Ok((None, "embedded_pk_fallback".to_string()))
        }
    }
}

fn read_local_sibling_witness(did_log_path: &Path, jsonl: &str) -> Result<Option<String>, String> {
    if !did_log_requires_witness(jsonl) {
        return Ok(None);
    }
    let witness_path = did_log_path.with_file_name("did-witness.json");
    let raw = fs::read(&witness_path).map_err(|e| {
        format!(
            "did:webvh log {} activates witnesses but sibling {} could not be read: {e}",
            did_log_path.display(),
            witness_path.display()
        )
    })?;
    if raw.len() > MAX_LIVE_DID_LOG_BYTES {
        return Err(format!(
            "sibling witness file {} exceeds {MAX_LIVE_DID_LOG_BYTES}-byte limit",
            witness_path.display()
        ));
    }
    let witness_json = String::from_utf8(raw).map_err(|e| {
        format!(
            "sibling witness file {} is not valid UTF-8: {e}",
            witness_path.display()
        )
    })?;
    Ok(Some(witness_json))
}

fn select_key_window<'a>(
    windows: &'a [KeyValidityWindow],
    kid: &KeyIdMultihash,
    did: &str,
    role: &str,
    iat_i64: i64,
    at_signed_time: bool,
    warnings: &mut Vec<String>,
) -> Result<&'a KeyValidityWindow, String> {
    if windows.is_empty() {
        return Err(format!(
            "{role} signing key kid {} not found in verified did:webvh log for '{did}'",
            kid.to_base58()
        ));
    }

    let skew = CLOCK_SKEW_SECS as i64;
    if !at_signed_time {
        let current = windows.iter().find(|w| w.is_current).ok_or_else(|| {
            let last_v = windows.last().map_or(0, |w| w.last_version);
            format!(
                "{role} signing key kid {} is historical or deactivated (last active version {last_v}); \
                 pass --at-signed-time for forensic verification of archived mail",
                kid.to_base58()
            )
        })?;
        if iat_i64.saturating_add(skew) < current.active_from {
            return Err(format!(
                "{role} signing key kid {} was not yet active at iat={iat_i64} \
                 (active_from={})",
                kid.to_base58(),
                current.active_from
            ));
        }
        return Ok(current);
    }

    // Forensic `--at-signed-time`: `iat` MUST fall within a `[active_from, active_until]` window.
    let matched = windows.iter().find(|w| {
        iat_i64.saturating_add(skew) >= w.active_from
            && w.active_until.is_none_or(|until| iat_i64 <= until)
    });

    let Some(win) = matched else {
        let ranges: Vec<String> = windows
            .iter()
            .map(|w| match w.active_until {
                Some(u) => format!("[{}..{}]", w.active_from, u),
                None => format!("[{}..present]", w.active_from),
            })
            .collect();
        return Err(format!(
            "{role} signing key kid {} was NOT valid at iat={iat_i64} (valid window(s): {})",
            kid.to_base58(),
            ranges.join(", ")
        ));
    };

    if !win.is_current {
        let until_desc = win
            .active_until
            .map_or_else(|| "deactivated".to_string(), |u| u.to_string());
        warnings.push(format!(
            "{role} signing key kid {} is historical (rotated or deactivated after version {}; \
             valid [{}..{}]); accepted under forensic --at-signed-time",
            kid.to_base58(),
            win.last_version,
            win.active_from,
            until_desc
        ));
    }

    Ok(win)
}

fn resolve_service_mldsa65_key(
    svc_log: &VerifiedDidLog,
    service_kid: Option<&KeyIdMultihash>,
    iat_i64: i64,
    at_signed_time: bool,
    warnings: &mut Vec<String>,
) -> Result<MlDsa65PublicKey, String> {
    if let Some(kid) = service_kid {
        let windows = svc_log.resolve_key_windows(kid);
        let win = select_key_window(
            &windows,
            kid,
            svc_log.did(),
            "service",
            iat_i64,
            at_signed_time,
            warnings,
        )?;
        return Ok(win.key.clone());
    }

    if at_signed_time {
        return Err(
            "service COSE_Sign1 missing protected kid; cannot check historical key validity window"
                .to_string(),
        );
    }

    svc_log
        .current_mldsa65_keys()
        .into_iter()
        .next()
        .ok_or_else(|| {
            format!(
                "verified service did:webvh log for '{}' has no active ML-DSA-65 assertionMethod key",
                svc_log.did()
            )
        })
}

fn extract_agent_key_set(
    agent_log: &VerifiedDidLog,
    delegation_cose: &[u8],
    iat_i64: i64,
    at_signed_time: bool,
    warnings: &mut Vec<String>,
) -> Result<IssuerKeySet, String> {
    let parsed_dlg =
        parse_cose(delegation_cose).map_err(|e| format!("failed to parse delegation COSE: {e}"))?;
    let dlg_kid_raw = match &parsed_dlg {
        ParsedCose::Sign1(s1) => s1.protected.kid.as_deref(),
        ParsedCose::Sign(_) => {
            return Err("v4 rejects COSE_Sign overlap; pure ML-DSA-65 COSE_Sign1 required".into());
        }
    };

    let mldsa65 = if let Some(kid_raw) = dlg_kid_raw {
        let kid = KeyIdMultihash::from_bytes(kid_raw)
            .map_err(|e| format!("invalid delegation kid multihash: {e}"))?;
        let windows = agent_log.resolve_key_windows(&kid);
        let win = select_key_window(
            &windows,
            &kid,
            agent_log.did(),
            "agent",
            iat_i64,
            at_signed_time,
            warnings,
        )?;
        Some(win.key.clone())
    } else if at_signed_time {
        return Err(
            "agent delegation COSE_Sign1 missing protected kid; cannot check historical key validity window"
                .to_string(),
        );
    } else {
        agent_log.current_mldsa65_keys().into_iter().next()
    };

    Ok(IssuerKeySet {
        mldsa65,
        ed25519: agent_log.current_ed25519_keys().into_iter().next(),
    })
}

/// Build an HTTPS client enforcing TLS 1.3 minimum, preferring post-quantum `X25519MLKEM768`,
/// ignoring proxy env vars, and refusing redirects.
pub fn build_live_did_http_client() -> Result<reqwest::Client, String> {
    layr0_sdk::install_pq_tls_provider();
    reqwest::Client::builder()
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(LIVE_FETCH_TIMEOUT)
        .timeout(LIVE_FETCH_TIMEOUT)
        .build()
        .map_err(|e| format!("failed to build TLS 1.3 HTTP client: {e}"))
}

fn build_pinned_live_did_http_client(
    host: &str,
    addrs: &[SocketAddr],
) -> Result<reqwest::Client, String> {
    layr0_sdk::install_pq_tls_provider();
    reqwest::Client::builder()
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, addrs)
        .connect_timeout(LIVE_FETCH_TIMEOUT)
        .timeout(LIVE_FETCH_TIMEOUT)
        .build()
        .map_err(|e| format!("failed to build pinned TLS 1.3 HTTP client: {e}"))
}

/// Derive and validate the live HTTPS `did.jsonl` URL for a `did:webvh` identifier,
/// enforcing SSRF protections against IP literals (decimal/hex/IPv4/IPv6) and local/internal hosts.
pub fn derive_live_did_https_url(did: &str) -> Result<String, String> {
    let parsed =
        ParsedWebvhDid::parse(did).map_err(|e| format!("invalid did:webvh '{did}': {e}"))?;
    let url_str = parsed.to_https_log_url();
    let url = reqwest::Url::parse(&url_str)
        .map_err(|e| format!("invalid derived did:webvh URL '{url_str}': {e}"))?;
    if url.scheme() != "https" {
        return Err(format!("refusing non-https did:webvh URL '{url_str}'"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!(
            "refusing did:webvh URL '{url_str}' with embedded credentials"
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!(
            "refusing did:webvh URL '{url_str}' with query or fragment"
        ));
    }
    let Some(host_str) = url.host_str() else {
        return Err(format!("did:webvh URL '{url_str}' missing host"));
    };
    let host_unbracketed = host_str.trim_start_matches('[').trim_end_matches(']');
    if host_unbracketed.parse::<IpAddr>().is_ok() {
        return Err(format!(
            "refusing IP-literal did:webvh host '{host_str}' in '{url_str}' (SSRF guard)"
        ));
    }
    if is_forbidden_hostname(host_str) {
        return Err(format!(
            "refusing local/internal did:webvh host '{host_str}' (SSRF guard)"
        ));
    }
    Ok(url.into())
}

async fn resolve_public_socket_addrs(
    url: &reqwest::Url,
) -> Result<Vec<SocketAddr>, LiveFetchError> {
    let host = url
        .host_str()
        .ok_or_else(|| LiveFetchError::Integrity("missing host in URL".to_string()))?;
    let port = url.port_or_known_default().unwrap_or(443);

    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| LiveFetchError::Unavailable(format!("DNS resolution failed for {host}: {e}")))?
        .collect();

    if resolved.is_empty() {
        return Err(LiveFetchError::Unavailable(format!(
            "DNS returned no addresses for {host}"
        )));
    }
    for addr in &resolved {
        if !is_globally_routable_ip(addr.ip()) {
            return Err(LiveFetchError::Integrity(format!(
                "refusing SSRF target: host '{host}' resolved to non-public address {}",
                addr.ip()
            )));
        }
    }
    Ok(resolved)
}

async fn fetch_live_did_log_bundle(did: &str) -> Result<(String, Option<String>), LiveFetchError> {
    let url_str = derive_live_did_https_url(did).map_err(LiveFetchError::Integrity)?;
    let url = reqwest::Url::parse(&url_str)
        .map_err(|e| LiveFetchError::Integrity(format!("invalid URL '{url_str}': {e}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| LiveFetchError::Integrity("missing host in URL".to_string()))?;
    let addrs = resolve_public_socket_addrs(&url).await?;
    let client =
        build_pinned_live_did_http_client(host, &addrs).map_err(LiveFetchError::Integrity)?;
    fetch_did_log_and_witness_from_url(&client, &url_str).await
}

/// Fetch a `did.jsonl` payload over HTTP(S) using `client`, and lazily fetch its sibling
/// `did-witness.json` under the same client and guards only if the log activates `parameters.witness`.
///
/// Once `did.jsonl` activates a witness policy, ANY failure retrieving the required sibling
/// `did-witness.json` (including HTTP 5xx or transport errors) is returned as
/// [`LiveFetchError::Integrity`] so callers fail closed and never fall back to embedded `pk=1`.
pub async fn fetch_did_log_and_witness_from_url(
    client: &reqwest::Client,
    url: &str,
) -> Result<(String, Option<String>), LiveFetchError> {
    let jsonl = fetch_did_jsonl_from_url(client, url).await?;
    if !did_log_requires_witness(&jsonl) {
        return Ok((jsonl, None));
    }
    let witness_url = derive_sibling_witness_url(url).ok_or_else(|| {
        LiveFetchError::Integrity(format!(
            "cannot derive sibling did-witness.json URL from '{url}'"
        ))
    })?;
    let witness_json =
        fetch_bounded_utf8_from_url(client, &witness_url, "did-witness.json", "application/json")
            .await
            .map_err(|e| {
                LiveFetchError::Integrity(format!(
                    "required did-witness.json fetch failed (prohibiting key fallback): {e}"
                ))
            })?;
    Ok((jsonl, Some(witness_json)))
}

/// Fetch a `did.jsonl` payload over HTTP(S) using `client`, classifying protocol/integrity
/// violations (`3xx`, `4xx`, `> 1 MiB`, invalid UTF-8) as [`LiveFetchError::Integrity`] and
/// transient transport/5xx errors as [`LiveFetchError::Unavailable`].
pub async fn fetch_did_jsonl_from_url(
    client: &reqwest::Client,
    url: &str,
) -> Result<String, LiveFetchError> {
    fetch_bounded_utf8_from_url(
        client,
        url,
        "did.jsonl",
        "application/jsonl+json, text/plain",
    )
    .await
}

async fn fetch_bounded_utf8_from_url(
    client: &reqwest::Client,
    url: &str,
    label: &str,
    accept: &str,
) -> Result<String, LiveFetchError> {
    let mut resp = client
        .get(url)
        .header("Accept", accept)
        .send()
        .await
        .map_err(|e| LiveFetchError::Unavailable(format!("GET {url} failed: {e}")))?;

    let status = resp.status();
    if status.is_redirection() {
        return Err(LiveFetchError::Integrity(format!(
            "refusing HTTP redirect ({}) while fetching {url}",
            status.as_u16()
        )));
    }
    if status.is_client_error() {
        return Err(LiveFetchError::Integrity(format!(
            "GET {url} returned HTTP client error {}",
            status.as_u16()
        )));
    }
    if status.is_server_error() {
        return Err(LiveFetchError::Unavailable(format!(
            "GET {url} returned HTTP server error {}",
            status.as_u16()
        )));
    }
    if status != reqwest::StatusCode::OK {
        return Err(LiveFetchError::Integrity(format!(
            "GET {url} returned non-200 HTTP status {} (expected 200 OK)",
            status.as_u16()
        )));
    }
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_LIVE_DID_LOG_BYTES as u64)
    {
        return Err(LiveFetchError::Integrity(format!(
            "{label} from {url} exceeds {MAX_LIVE_DID_LOG_BYTES}-byte limit"
        )));
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| LiveFetchError::Unavailable(format!("failed reading body from {url}: {e}")))?
    {
        if chunk.len() > MAX_LIVE_DID_LOG_BYTES.saturating_sub(bytes.len()) {
            return Err(LiveFetchError::Integrity(format!(
                "{label} from {url} exceeds {MAX_LIVE_DID_LOG_BYTES}-byte limit"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }

    String::from_utf8(bytes).map_err(|e| {
        LiveFetchError::Integrity(format!("{label} from {url} is not valid UTF-8: {e}"))
    })
}

/// Perform full structural/self-consistency inspection without verifying the service signature.
///
/// Requires `pk=1` (embedded agent ML-DSA-65 public key).
fn verify_offline_unauthenticated(
    email_headers: &EmailMessageHeadersV4,
    inspected: &InspectedV4Bundle,
    verify_now_u64: u64,
) -> Result<(), String> {
    let embedded_pk = inspected.embedded_pk.as_ref().ok_or_else(|| {
        "offline-unauthenticated mode requires an embedded agent public key (pk=1); \
         this proof has pk=0 — use --service-did-log + --agent-did-log or --live"
            .to_string()
    })?;

    let claim = &inspected.service_claim;
    if claim.iat > claim.exp
        || verify_now_u64 > claim.exp.saturating_add(CLOCK_SKEW_SECS)
        || verify_now_u64.saturating_add(CLOCK_SKEW_SECS) < claim.iat
    {
        return Err(MmProofError::ServiceClaimTimeInvalid.to_string());
    }

    if claim.iss != inspected.manifest.svc_did || claim.agent != inspected.manifest.agent_did {
        return Err(MmProofError::ManifestClaimMismatch.to_string());
    }

    let expected_msg_hash = compute_message_hash_v4(email_headers).map_err(|e| e.to_string())?;
    if !bool::from(claim.msg.ct_eq(&expected_msg_hash)) {
        return Err(MmProofError::MessageHashMismatch.to_string());
    }

    let actual_dlg_hash = compute_proof_multihash(&inspected.delegation_cose);
    if !bool::from(claim.dlg_hash.ct_eq(&actual_dlg_hash)) {
        return Err(MmProofError::DelegationHashMismatch.to_string());
    }

    let parsed_dlg = parse_cose(&inspected.delegation_cose)
        .map_err(|e| MmProofError::MalformedBundle(e.to_string()).to_string())?;
    let dlg_kid_raw = match &parsed_dlg {
        ParsedCose::Sign1(s1) if s1.protected.alg == Some(CoseAlg::MlDsa65) => {
            s1.protected.kid.as_deref()
        }
        ParsedCose::Sign1(_) => {
            return Err("v4 delegation COSE_Sign1 must use alg -49 (ML-DSA-65)".into());
        }
        ParsedCose::Sign(_) => {
            return Err(
                "v4 rejects COSE_Sign overlap; pure ML-DSA-65 COSE_Sign1 (-49) is required".into(),
            );
        }
    };

    let kid_raw = dlg_kid_raw.ok_or_else(|| MmProofError::AgentKeyMismatch.to_string())?;
    let parsed_kid = KeyIdMultihash::from_bytes(kid_raw)
        .map_err(|_| MmProofError::AgentKeyMismatch.to_string())?;
    if !parsed_kid.matches_public_key(embedded_pk) {
        return Err(MmProofError::AgentKeyMismatch.to_string());
    }

    let agent_did = inspected.manifest.agent_did.clone();
    let resolver = |iss: &str| -> Option<IssuerKeySet> {
        if iss == agent_did {
            Some(IssuerKeySet {
                mldsa65: Some(embedded_pk.clone()),
                ed25519: None,
            })
        } else {
            None
        }
    };
    let trusted_roots = HashSet::from([inspected.manifest.agent_did.clone()]);
    let header_from_norm = email_headers
        .from
        .trim_matches([' ', '\t'])
        .to_ascii_lowercase();
    let policy_ctx = PolicyContext {
        from: Some(header_from_norm.clone()),
    };

    let verified_dlg = verify_delegation_chain_v2(
        &inspected.delegation_cose,
        &HashMap::new(),
        &resolver,
        &trusted_roots,
        Some(&inspected.manifest.svc_did),
        None,
        &policy_ctx,
        verify_now_u64,
        None,
    )
    .map_err(|e| MmProofError::DelegationInvalid(e).to_string())?;

    if verified_dlg.payload().iss != inspected.manifest.agent_did {
        return Err(MmProofError::DelegationIssuerMismatch {
            expected: inspected.manifest.agent_did.clone(),
            actual: verified_dlg.payload().iss.clone(),
        }
        .to_string());
    }

    let required_cap = Capability::new(DEFAULT_MM_REQUIRED_CMD).map_err(|e| e.to_string())?;
    if !required_cap.is_subset_of(verified_dlg.capability()) {
        return Err(MmProofError::InsufficientCapability {
            required: DEFAULT_MM_REQUIRED_CMD.to_string(),
            granted: verified_dlg.capability().command().to_string(),
        }
        .to_string());
    }
    let dlg_ttl = match verified_dlg.payload().nbf {
        Some(nbf) => verified_dlg.payload().exp.saturating_sub(nbf),
        None => verified_dlg.payload().exp.saturating_sub(verify_now_u64),
    };
    if dlg_ttl > DEFAULT_EMAIL_DELEGATION_TTL_SECS {
        return Err(format!(
            "delegation TTL {dlg_ttl}s exceeds email maximum {DEFAULT_EMAIL_DELEGATION_TTL_SECS}s"
        ));
    }

    let claim_from_norm = claim.from.trim_matches([' ', '\t']).to_ascii_lowercase();
    let pol_from = verified_dlg.enforced_from().map(str::to_string);
    if header_from_norm != claim_from_norm || pol_from.as_deref() != Some(header_from_norm.as_str())
    {
        return Err(MmProofError::FromMismatch {
            header_from: header_from_norm,
            claim_from: claim_from_norm,
            pol_from,
        }
        .to_string());
    }

    Ok(())
}

/// Strictly parse the `X-MM-Proof` v4 manifest, chunks, bundle hash, CBOR array, and
/// unverified `ServiceClaimPayload` (for DID routing and `iat` extraction).
fn inspect_v4_bundle(raw_headers: &[(String, String)]) -> Result<InspectedV4Bundle, String> {
    let mut manifest_raw: Option<&str> = None;
    let mut header_msg_id: Option<&str> = None;
    let mut chunks_by_index: BTreeMap<usize, String> = BTreeMap::new();
    let mut proof_headers_bytes: usize = 0;

    for (name, value) in raw_headers {
        if name.eq_ignore_ascii_case("X-MM-Proof") {
            if manifest_raw.is_some() {
                return Err(MmProofError::DuplicateManifest.to_string());
            }
            if value.len() > CF_MAX_HEADER_VALUE_BYTES {
                return Err(MmProofError::ChunkTooLarge {
                    name: name.clone(),
                    len: value.len(),
                    max: CF_MAX_HEADER_VALUE_BYTES,
                }
                .to_string());
            }
            proof_headers_bytes =
                proof_headers_bytes.saturating_add(name.len() + 2 + value.len() + 2);
            manifest_raw = Some(value.as_str());
        } else if name.eq_ignore_ascii_case("X-MM-Msg-Id") {
            if header_msg_id.is_some() {
                return Err(MmProofError::MalformedEmailHeaders(
                    "duplicate X-MM-Msg-Id header".into(),
                )
                .to_string());
            }
            if value.len() > CF_MAX_HEADER_VALUE_BYTES {
                return Err(MmProofError::ChunkTooLarge {
                    name: name.clone(),
                    len: value.len(),
                    max: CF_MAX_HEADER_VALUE_BYTES,
                }
                .to_string());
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
                }
                .to_string());
            }
            let idx: usize = suffix
                .parse()
                .map_err(|_| MmProofError::ExtraChunk(name.clone()).to_string())?;
            if idx == 0 || suffix != idx.to_string() {
                return Err(MmProofError::ExtraChunk(name.clone()).to_string());
            }
            if chunks_by_index.contains_key(&idx) {
                return Err(MmProofError::DuplicateChunk(idx).to_string());
            }
            proof_headers_bytes =
                proof_headers_bytes.saturating_add(name.len() + 2 + value.len() + 2);
            if value.contains('\0') {
                return Err(MmProofError::InvalidBase64.to_string());
            }
            let unfolded_crlf = unfold_crlf_wsp(value);
            if unfolded_crlf.contains('\r') || unfolded_crlf.contains('\n') {
                return Err(MmProofError::InvalidBase64.to_string());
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
        }
        .to_string());
    }

    let manifest_str = manifest_raw.ok_or_else(|| MmProofError::MissingManifest.to_string())?;
    let manifest = MmProofManifest::parse_value_for_version(manifest_str, MM_PROOF_VERSION_V4)
        .map_err(|e| e.to_string())?;

    if header_msg_id.is_none() {
        return Err(
            MmProofError::MalformedEmailHeaders("missing X-MM-Msg-Id header".into()).to_string(),
        );
    }

    for &idx in chunks_by_index.keys() {
        if idx > manifest.chunk_count {
            return Err(MmProofError::ExtraChunk(format!("X-MM-Proof-{idx}")).to_string());
        }
    }

    let mut b64_reassembled = String::new();
    for idx in 1..=manifest.chunk_count {
        let part = chunks_by_index
            .get(&idx)
            .ok_or_else(|| MmProofError::MissingChunk(idx).to_string())?;
        b64_reassembled.push_str(part);
    }

    let raw_bundle = BASE64_URL_SAFE_NO_PAD
        .decode(&b64_reassembled)
        .map_err(|_| MmProofError::InvalidBase64.to_string())?;
    if raw_bundle.len() > MAX_MM_BUNDLE_RAW_BYTES {
        return Err("decoded X-MM-Proof bundle exceeds 16 KiB limit".to_string());
    }

    let actual_digest = Sha256::digest(&raw_bundle);
    if !bool::from(actual_digest.as_slice().ct_eq(&manifest.bundle_sha256)) {
        return Err(MmProofError::BundleHashMismatch.to_string());
    }

    let mut cursor = Cursor::new(raw_bundle.as_slice());
    let val: CborValue =
        ciborium::from_reader(&mut cursor).map_err(|e| format!("malformed bundle CBOR: {e}"))?;
    if cursor.position() as usize != raw_bundle.len() {
        return Err("trailing bytes after bundle CBOR array".to_string());
    }
    let CborValue::Array(items) = val else {
        return Err("bundle must be a CBOR array".to_string());
    };
    let expected_len = if manifest.includes_pk { 3 } else { 2 };
    if items.len() != expected_len {
        return Err(format!(
            "manifest pk={} expects {expected_len} bundle elements, got {}",
            u8::from(manifest.includes_pk),
            items.len()
        ));
    }

    let mut it = items.into_iter();
    let service_cose = extract_cbor_bstr(it.next().unwrap(), "service_cose")?;
    let delegation_cose = extract_cbor_bstr(it.next().unwrap(), "delegation_cose")?;
    let embedded_pk = match it.next() {
        Some(v) => {
            let pk_bytes = extract_cbor_bstr(v, "agent_pk")?;
            let pk = MlDsa65PublicKey::from_bytes(&pk_bytes)
                .map_err(|e| format!("invalid embedded agent_pk: {e}"))?;
            Some(pk)
        }
        None => None,
    };

    let parsed_svc =
        parse_cose(&service_cose).map_err(|e| format!("malformed service_cose: {e}"))?;
    let ParsedCose::Sign1(svc_sign1) = parsed_svc else {
        return Err("service_cose must be a COSE_Sign1".to_string());
    };
    if svc_sign1.protected.alg != Some(CoseAlg::MlDsa65) {
        return Err("service_cose must use alg -49 (ML-DSA-65)".to_string());
    }
    if svc_sign1.protected.typ.as_deref() != Some(TYP_LAYR0_MM_SERVICE) {
        return Err(format!(
            "service_cose typ mismatch (expected '{TYP_LAYR0_MM_SERVICE}')"
        ));
    }
    let service_kid = match svc_sign1.protected.kid.as_deref() {
        Some(kid_bytes) => Some(
            KeyIdMultihash::from_bytes(kid_bytes)
                .map_err(|e| format!("invalid service_cose kid multihash: {e}"))?,
        ),
        None => None,
    };
    let service_claim = ServiceClaimPayload::from_cbor(&svc_sign1.payload)
        .map_err(|e| format!("malformed service claim payload: {e}"))?;

    Ok(InspectedV4Bundle {
        manifest,
        service_claim,
        service_kid,
        delegation_cose,
        embedded_pk,
    })
}

fn extract_cbor_bstr(val: CborValue, field: &str) -> Result<Vec<u8>, String> {
    match val {
        CborValue::Bytes(b) => Ok(b),
        _ => Err(format!("expected CBOR byte string for {field}")),
    }
}

// ---------------------------------------------------------------------------
// Strict RFC 5322 + MIME leaf parser (`mm-body-v1`)
// ---------------------------------------------------------------------------

/// Parse a raw RFC 5322 `.eml` message into headers, bound MultiMail v2 fields,
/// and depth-first CTE-decoded MIME leaves (`mm-body-v1`).
pub fn parse_eml_message(raw: &[u8]) -> Result<ParsedEml, String> {
    if raw.len() > MAX_EML_BYTES {
        return Err(format!(
            ".eml input size {} exceeds maximum allowed {} bytes",
            raw.len(),
            MAX_EML_BYTES
        ));
    }
    let (header_bytes, body_bytes) = split_headers_and_body(raw, false)?;
    let raw_headers = parse_rfc5322_headers(header_bytes)?;

    let mut mm_msg_id: Option<String> = None;
    let mut from_raw: Option<String> = None;
    let mut to_addrs: Vec<String> = Vec::new();
    let mut cc_addrs: Vec<String> = Vec::new();
    let mut subject_raw: Option<String> = None;

    for (name, value) in &raw_headers {
        if name.eq_ignore_ascii_case("X-MM-Msg-Id") {
            if mm_msg_id.is_some() {
                return Err("duplicate X-MM-Msg-Id header".to_string());
            }
            mm_msg_id = Some(value.trim_matches([' ', '\t']).to_string());
        } else if name.eq_ignore_ascii_case("From") {
            if from_raw.is_some() {
                return Err("duplicate From header".to_string());
            }
            from_raw = Some(value.clone());
        } else if name.eq_ignore_ascii_case("To") {
            to_addrs.extend(parse_recipient_address_list(value)?);
        } else if name.eq_ignore_ascii_case("Cc") {
            cc_addrs.extend(parse_recipient_address_list(value)?);
        } else if name.eq_ignore_ascii_case("Subject") {
            if subject_raw.is_some() {
                return Err("duplicate Subject header".to_string());
            }
            subject_raw = Some(value.clone());
        }
    }

    let mm_msg_id = mm_msg_id.ok_or_else(|| "missing X-MM-Msg-Id header".to_string())?;
    let from_hdr = from_raw.ok_or_else(|| "missing From header".to_string())?;
    let from = parse_single_from_mailbox(&from_hdr)?;

    let subject = match subject_raw {
        Some(raw_subj) => {
            decode_subject(&raw_subj).map_err(|e| format!("invalid Subject header: {e}"))?
        }
        None => String::new(),
    };

    let mut leaves = Vec::new();
    let mut part_count = 0usize;
    collect_mime_leaves(
        &raw_headers,
        body_bytes,
        false,
        0,
        &mut part_count,
        &mut leaves,
    )?;
    let body_sha256 = canonical_body_hash(&leaves)
        .map_err(|e| format!("failed to compute mm-body-v1 canonical body hash: {e}"))?;

    Ok(ParsedEml {
        raw_headers,
        mm_msg_id,
        from,
        to: to_addrs,
        cc: cc_addrs,
        subject,
        leaves,
        body_sha256,
    })
}

fn split_headers_and_body(raw: &[u8], allow_empty_part: bool) -> Result<(&[u8], &[u8]), String> {
    if allow_empty_part && raw.is_empty() {
        return Ok((b"", b""));
    }
    let mut pos = 0usize;
    while pos < raw.len() {
        let line_start = pos;
        let line_end = match raw[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel,
            None => raw.len(),
        };
        let content_end = if line_end > line_start && raw[line_end - 1] == b'\r' {
            line_end - 1
        } else {
            line_end
        };
        if content_end == line_start {
            let body_start = if line_end < raw.len() {
                line_end + 1
            } else {
                raw.len()
            };
            return Ok((&raw[..line_start], &raw[body_start..]));
        }
        pos = if line_end < raw.len() {
            line_end + 1
        } else {
            raw.len()
        };
    }
    // P3-1: A MIME part with headers and an empty body directly before `--boundary`
    // (`--b\r\nContent-Type: text/plain\r\n\r\n--b`) has its blank separator CRLF consumed
    // as the boundary's leading CRLF, leaving pure headers with an empty body.
    if allow_empty_part && (raw.ends_with(b"\r\n") || raw.ends_with(b"\n")) {
        return Ok((raw, b""));
    }
    Err("malformed .eml: missing blank line separating headers from body".to_string())
}

fn reject_bare_cr_and_nul(bytes: &[u8], context: &str) -> Result<(), String> {
    for (i, &b) in bytes.iter().enumerate() {
        if b == 0 {
            return Err(format!("{context} contains NUL byte"));
        }
        if b == b'\r' && bytes.get(i + 1) != Some(&b'\n') {
            return Err(format!("{context} contains bare CR"));
        }
    }
    Ok(())
}

fn parse_rfc5322_headers(header_bytes: &[u8]) -> Result<Vec<(String, String)>, String> {
    if header_bytes.len() > MAX_HEADER_BLOCK_BYTES {
        return Err(format!(
            "RFC 5322 header section ({} bytes) exceeds maximum {} bytes",
            header_bytes.len(),
            MAX_HEADER_BLOCK_BYTES
        ));
    }
    // R2-P1-2: Reject ANY bare CR or NUL anywhere in top-level or MIME part header blocks.
    reject_bare_cr_and_nul(header_bytes, "RFC 5322 header section")?;
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    let mut pos = 0usize;

    while pos < header_bytes.len() {
        let line_start = pos;
        let line_end = match header_bytes[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel,
            None => header_bytes.len(),
        };
        let content_end = if line_end > line_start && header_bytes[line_end - 1] == b'\r' {
            line_end - 1
        } else {
            line_end
        };
        let line = &header_bytes[line_start..content_end];
        pos = if line_end < header_bytes.len() {
            line_end + 1
        } else {
            header_bytes.len()
        };

        if line.is_empty() {
            continue;
        }
        if matches!(line[0], b' ' | b'\t') {
            let Some((_, prev_val)) = headers.last_mut() else {
                return Err(
                    "malformed RFC 5322 headers: continuation line before first header".to_string(),
                );
            };
            if prev_val.len().saturating_add(2 + line.len()) > MAX_SINGLE_HEADER_BYTES {
                return Err(format!(
                    "RFC 5322 header value exceeds maximum {MAX_SINGLE_HEADER_BYTES} bytes"
                ));
            }
            // Preserve RFC 5322 CRLF+WSP folding so downstream unfolders (`decode_subject`,
            // `verify_mm_proof_headers_v4`) handle both CRLF and LF-saved `.eml` files cleanly.
            prev_val.extend_from_slice(b"\r\n");
            prev_val.extend_from_slice(line);
        } else {
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                return Err("malformed RFC 5322 header line missing ':'".to_string());
            };
            let name_bytes = &line[..colon];
            if name_bytes.is_empty()
                || name_bytes
                    .iter()
                    .any(|&b| !(0x21..=0x7e).contains(&b) || b == b':')
            {
                return Err("malformed RFC 5322 header field name".to_string());
            }
            let name = std::str::from_utf8(name_bytes)
                .map_err(|_| "non-ASCII header field name".to_string())?
                .to_string();
            let mut val = &line[colon + 1..];
            while let Some(&first) = val.first() {
                if matches!(first, b' ' | b'\t') {
                    val = &val[1..];
                } else {
                    break;
                }
            }
            if val.len() > MAX_SINGLE_HEADER_BYTES {
                return Err(format!(
                    "RFC 5322 header '{name}' exceeds maximum {MAX_SINGLE_HEADER_BYTES} bytes"
                ));
            }
            headers.push((name, val.to_vec()));
        }
    }

    let mut out = Vec::with_capacity(headers.len());
    for (name, val_bytes) in headers {
        let is_strict = name.eq_ignore_ascii_case("X-MM-Proof")
            || strip_prefix_ignore_ascii_case(&name, "X-MM-Proof-").is_some()
            || name.eq_ignore_ascii_case("X-MM-Msg-Id")
            || name.eq_ignore_ascii_case("From")
            || name.eq_ignore_ascii_case("To")
            || name.eq_ignore_ascii_case("Cc")
            || name.eq_ignore_ascii_case("Subject")
            || name.eq_ignore_ascii_case("Content-Type")
            || name.eq_ignore_ascii_case("Content-Transfer-Encoding");
        let val = if is_strict {
            String::from_utf8(val_bytes)
                .map_err(|e| format!("header '{name}' contains invalid UTF-8: {e}"))?
        } else {
            String::from_utf8_lossy(&val_bytes).into_owned()
        };
        out.push((name, val));
    }
    Ok(out)
}

/// Strict single-mailbox parser for `From:` (`P1-2`).
///
/// Rejects multiple mailboxes, RFC 5322 group syntax (`: ... ;`), multiple `<...>` angle-addrs,
/// trailing tokens after `>`, unquoted `@` in display-name, and obsolete source routes `<@route:addr>`.
pub fn parse_single_from_mailbox(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("From header contains NUL".to_string());
    }
    let unfolded = unfold_crlf_wsp(raw);
    if unfolded.contains('\r') || unfolded.contains('\n') {
        return Err("From header contains bare CR/LF".to_string());
    }
    let cleaned = strip_rfc5322_comments(&unfolded)?;
    if find_top_level_char(&cleaned, ',')?.is_some() {
        return Err(
            "From header must contain exactly one mailbox (multiple addresses rejected)"
                .to_string(),
        );
    }
    if find_top_level_char(&cleaned, ':')?.is_some()
        || find_top_level_char(&cleaned, ';')?.is_some()
    {
        return Err("From header must not use RFC 5322 group syntax".to_string());
    }
    parse_strict_mailbox(&cleaned)
}

/// Strict non-recursive address-list parser for `To:` and `Cc:` (`P1-2` + `P2-4`).
///
/// Supports top-level RFC 5322 groups (`Name: a@x, b@y;`) in a single iterative pass with
/// ZERO recursion, rejecting nested groups (`:`) as forbidden by RFC 5322 §3.4.
pub fn parse_recipient_address_list(raw: &str) -> Result<Vec<String>, String> {
    if raw.contains('\0') {
        return Err("recipient header contains NUL".to_string());
    }
    let unfolded = unfold_crlf_wsp(raw);
    if unfolded.contains('\r') || unfolded.contains('\n') {
        return Err("recipient header contains bare CR/LF".to_string());
    }
    let cleaned = strip_rfc5322_comments(&unfolded)?;

    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut angle_depth = 0usize;
    let mut in_group = false;
    let mut expect_comma_or_eof = false;

    for (idx, ch) in cleaned.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }
        if expect_comma_or_eof {
            if matches!(ch, ' ' | '\t') {
                continue;
            }
            if ch == ',' {
                expect_comma_or_eof = false;
                start = idx + 1;
                continue;
            }
            return Err("unexpected token after RFC 5322 group ';'".to_string());
        }

        match ch {
            '"' => in_quotes = true,
            '<' => angle_depth += 1,
            '>' => {
                if angle_depth == 0 {
                    return Err("unmatched '>' in RFC 5322 recipient header".to_string());
                }
                angle_depth -= 1;
            }
            ':' if angle_depth == 0 => {
                if in_group {
                    return Err("nested RFC 5322 group syntax is forbidden".to_string());
                }
                let group_name = cleaned[start..idx].trim();
                if group_name.is_empty() {
                    return Err("empty RFC 5322 group display-name before ':'".to_string());
                }
                validate_display_name_prefix(group_name)?;
                in_group = true;
                start = idx + 1;
            }
            ';' if angle_depth == 0 => {
                if !in_group {
                    return Err("unexpected ';' outside RFC 5322 group address".to_string());
                }
                let tail = cleaned[start..idx].trim();
                if !tail.is_empty() {
                    out.push(parse_strict_mailbox(tail)?);
                }
                in_group = false;
                expect_comma_or_eof = true;
                start = idx + 1;
            }
            ',' if angle_depth == 0 => {
                let seg = cleaned[start..idx].trim();
                if !seg.is_empty() {
                    out.push(parse_strict_mailbox(seg)?);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }

    if in_quotes || escaped || angle_depth != 0 {
        return Err("unbalanced delimiters in RFC 5322 recipient header".to_string());
    }
    if in_group {
        return Err("malformed RFC 5322 group address missing terminating ';'".to_string());
    }
    if !expect_comma_or_eof {
        let tail = cleaned[start..].trim();
        if !tail.is_empty() {
            out.push(parse_strict_mailbox(tail)?);
        }
    }
    Ok(out)
}

fn parse_strict_mailbox(cleaned_mailbox: &str) -> Result<String, String> {
    let trimmed = cleaned_mailbox.trim();
    if trimmed.is_empty() {
        return Err("empty RFC 5322 mailbox address".to_string());
    }

    // Scan angle brackets outside double-quoted strings; reject nested or multiple `<...>`.
    let mut in_quotes = false;
    let mut escaped = false;
    let mut open_pos: Option<usize> = None;
    let mut angle_span: Option<(usize, usize)> = None;

    for (idx, ch) in trimmed.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '<' => {
                if open_pos.is_some() || angle_span.is_some() {
                    return Err(format!(
                        "malformed mailbox '{trimmed}': multiple or nested '<...>' angle-addrs"
                    ));
                }
                open_pos = Some(idx);
            }
            '>' => {
                let Some(start) = open_pos.take() else {
                    return Err(format!("malformed mailbox '{trimmed}': unmatched '>'"));
                };
                angle_span = Some((start, idx));
            }
            _ => {}
        }
    }
    if in_quotes || escaped {
        return Err(format!("malformed mailbox '{trimmed}': unterminated quote"));
    }
    if open_pos.is_some() {
        return Err(format!("malformed mailbox '{trimmed}': unclosed '<'"));
    }

    if let Some((start, end)) = angle_span {
        let prefix = trimmed[..start].trim();
        let suffix = trimmed[end + 1..].trim();
        if !suffix.is_empty() {
            return Err(format!(
                "malformed mailbox '{trimmed}': trailing tokens after '>'"
            ));
        }
        // Validate display-name prefix: outside quotes, reject specials (`@`, `<`, `>`, `:`, `;`, `,`, `[`, `]`, `\`).
        validate_display_name_prefix(prefix)?;

        let inside = trimmed[start + 1..end].trim();
        if inside.starts_with('@') || inside.contains(':') || inside.contains(',') {
            return Err(format!(
                "malformed mailbox '{trimmed}': obsolete source routes and multi-address angle-addrs are rejected"
            ));
        }
        validate_addr_spec(inside)
    } else {
        if trimmed.contains('"') {
            return Err(format!(
                "malformed bare mailbox '{trimmed}': unexpected quote without '<addr>'"
            ));
        }
        validate_addr_spec(trimmed)
    }
}

fn validate_display_name_prefix(prefix: &str) -> Result<(), String> {
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in prefix.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '@' | '<' | '>' | ':' | ';' | ',' | '[' | ']' | '\\' => {
                return Err(format!(
                    "malformed display-name '{prefix}': unquoted special '{ch}' before '<addr>'"
                ));
            }
            _ => {}
        }
    }
    if in_quotes || escaped {
        return Err(format!(
            "unterminated quoted string in display-name '{prefix}'"
        ));
    }
    Ok(())
}

fn validate_addr_spec(raw_spec: &str) -> Result<String, String> {
    let Some((local, domain)) = raw_spec.split_once('@') else {
        return Err(format!("invalid RFC 5322 addr-spec '{raw_spec}'"));
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(format!("invalid RFC 5322 addr-spec '{raw_spec}'"));
    }
    if raw_spec.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(
                b,
                b'<' | b'>' | b'(' | b')' | b'[' | b']' | b':' | b';' | b',' | b'\\' | b'"'
            )
    }) {
        return Err(format!("invalid RFC 5322 addr-spec '{raw_spec}'"));
    }
    Ok(raw_spec.to_ascii_lowercase())
}

fn strip_rfc5322_comments(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut in_quotes = false;
    let mut escaped = false;
    let mut comment_depth = 0usize;

    for ch in s.chars() {
        if escaped {
            if comment_depth == 0 {
                out.push(ch);
            }
            escaped = false;
            continue;
        }
        if comment_depth > 0 {
            match ch {
                '\\' => escaped = true,
                '(' => comment_depth += 1,
                ')' => comment_depth -= 1,
                _ => {}
            }
            continue;
        }
        if in_quotes {
            out.push(ch);
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => {
                in_quotes = true;
                out.push(ch);
            }
            '(' => comment_depth = 1,
            ')' => return Err("unmatched ')' in RFC 5322 header".to_string()),
            _ => out.push(ch),
        }
    }
    if comment_depth != 0 {
        return Err("unclosed '(' comment in RFC 5322 header".to_string());
    }
    if in_quotes || escaped {
        return Err("unclosed '\"' quoted string in RFC 5322 header".to_string());
    }
    Ok(out)
}

fn find_top_level_char(s: &str, target: char) -> Result<Option<usize>, String> {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut angle_depth = 0usize;

    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '<' => angle_depth += 1,
            '>' => {
                if angle_depth == 0 {
                    return Err("unmatched '>' in RFC 5322 header".to_string());
                }
                angle_depth -= 1;
            }
            c if c == target && angle_depth == 0 => return Ok(Some(idx)),
            _ => {}
        }
    }
    if in_quotes || escaped || angle_depth != 0 {
        return Err("unbalanced delimiters in RFC 5322 header".to_string());
    }
    Ok(None)
}

fn collect_mime_leaves(
    headers: &[(String, String)],
    body: &[u8],
    parent_is_digest: bool,
    depth: usize,
    part_count: &mut usize,
    out: &mut Vec<CanonicalMimeLeaf>,
) -> Result<(), String> {
    if depth > MAX_MIME_DEPTH {
        return Err(format!("MIME nesting depth exceeds {MAX_MIME_DEPTH}"));
    }
    *part_count = part_count.saturating_add(1);
    if *part_count > MAX_MIME_PARTS {
        return Err(format!("MIME part count exceeds maximum {MAX_MIME_PARTS}"));
    }

    // P2-5: Reject duplicate Content-Type or Content-Transfer-Encoding headers fail-closed.
    let mut ct_raw: Option<&str> = None;
    let mut cte_raw: Option<&str> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("Content-Type") {
            if ct_raw.is_some() {
                return Err("duplicate Content-Type header".to_string());
            }
            ct_raw = Some(v.as_str());
        } else if k.eq_ignore_ascii_case("Content-Transfer-Encoding") {
            if cte_raw.is_some() {
                return Err("duplicate Content-Transfer-Encoding header".to_string());
            }
            cte_raw = Some(v.as_str());
        }
    }

    let (media_type, params) = match ct_raw {
        Some(raw) => parse_content_type_header(raw)?,
        None => {
            let default_ct = if parent_is_digest {
                "message/rfc822"
            } else {
                "text/plain"
            };
            (default_ct.to_string(), Vec::new())
        }
    };

    if media_type.starts_with("multipart/") {
        let boundary = params
            .iter()
            .find(|(k, _)| k == "boundary")
            .map(|(_, v)| v.as_str())
            .filter(|b| !b.is_empty())
            .ok_or_else(|| {
                format!("multipart content-type '{media_type}' missing boundary parameter")
            })?;
        let child_is_digest = media_type == "multipart/digest";
        let parts = split_multipart_body(body, boundary)?;
        for part in parts {
            let (part_hdr_bytes, part_body) = split_headers_and_body(part, true)?;
            let part_headers = parse_rfc5322_headers(part_hdr_bytes)?;
            collect_mime_leaves(
                &part_headers,
                part_body,
                child_is_digest,
                depth + 1,
                part_count,
                out,
            )?;
        }
        return Ok(());
    }

    // Leaf part (note: per §5.4, message/rfc822 and message/global are opaque leaf parts).
    let cte = cte_raw
        .map(unfold_crlf_wsp)
        .unwrap_or_else(|| "7bit".to_string());
    let cte_norm = cte.trim().to_ascii_lowercase();
    let decoded = decode_content_transfer_encoding(&cte_norm, body)?;
    let charset = params
        .into_iter()
        .find(|(k, _)| k == "charset")
        .map(|(_, v)| v);

    out.push(CanonicalMimeLeaf {
        content_type: media_type,
        charset,
        content: decoded,
    });
    Ok(())
}

/// Strict RFC 2045/2046 `Content-Type` parser (`R2-P1-1`, `R3-P1-1`).
///
/// - Splits parameters on `;` with double-quote awareness ONLY (no `<...>` nesting).
/// - Rejects `(` and `)` outside quotes rather than stripping comments.
/// - Requires unquoted parameter values to be strict RFC 2045 tokens and rejects trailing
///   non-whitespace characters after a closing `"`.
/// - For `multipart/*`: rejects `\` in every parameter value, `*` in every parameter name,
///   and `=?` in every parameter value.
/// - For non-multipart: still rejects RFC 2231 `*` forms for `boundary` and `charset`.
/// - Validates `boundary` is 1..=70 RFC 2046 `bcharsnospace` (no spaces, tabs, folding, or `\`).
fn parse_content_type_header(raw: &str) -> Result<(String, Vec<(String, String)>), String> {
    if raw.contains('\0') {
        return Err("Content-Type header contains NUL".to_string());
    }
    let unfolded = unfold_crlf_wsp(raw);
    if unfolded.contains('\r') || unfolded.contains('\n') {
        return Err("Content-Type header contains bare CR/LF".to_string());
    }

    let mut segments = split_mime_content_type_segments(&unfolded)?.into_iter();
    let media_raw = segments
        .next()
        .unwrap_or("")
        .trim_matches([' ', '\t'])
        .to_ascii_lowercase();
    let Some((ty, sub)) = media_raw.split_once('/') else {
        return Err(format!("malformed Content-Type header '{raw}'"));
    };
    if !is_rfc2045_token(ty) || !is_rfc2045_token(sub) {
        return Err(format!("malformed Content-Type media type '{media_raw}'"));
    }
    let is_multipart = ty == "multipart";

    // R4 fuzzer rule: for multipart/* headers, reject any byte outside printable ASCII
    // (`0x20..=0x7E`) and TAB (`0x09`), closing U+2028/U+2029 line-separator desyncs.
    if is_multipart
        && unfolded
            .bytes()
            .any(|b| !(0x20..=0x7e).contains(&b) && b != b'\t')
    {
        return Err("multipart Content-Type header contains non-ASCII or control byte".to_string());
    }

    // R3-P1-1: For multipart/* headers, reject backslashes anywhere in the parameter list
    // before quote-splitting can be desynced across parsers (e.g. `x="\\"; ...`).
    if is_multipart && unfolded.contains('\\') {
        return Err("backslash is forbidden in multipart Content-Type parameters".to_string());
    }

    let mut params = Vec::new();
    let mut seen_keys = HashSet::new();
    for seg in segments {
        let trimmed = seg.trim_matches([' ', '\t']);
        if trimmed.is_empty() {
            continue;
        }
        let Some((k_raw, v_raw)) = trimmed.split_once('=') else {
            return Err(format!(
                "malformed Content-Type parameter '{trimmed}' in '{raw}'"
            ));
        };
        let key = k_raw.trim_matches([' ', '\t']).to_ascii_lowercase();
        if !is_rfc2045_token(&key) {
            return Err(format!(
                "malformed Content-Type parameter name '{key}' in '{raw}'"
            ));
        }
        // R3-P1-1 / R2-P1-1: Reject `*` in every parameter name for multipart/*, and for
        // boundary/charset on all content types.
        if key.contains('*')
            && (is_multipart || key.starts_with("boundary") || key.starts_with("charset"))
        {
            return Err(format!(
                "RFC 2231 parameter '{key}' is forbidden in Content-Type"
            ));
        }
        // P2-5: Reject duplicate Content-Type parameters (especially boundary / charset).
        if !seen_keys.insert(key.clone()) {
            return Err(format!(
                "duplicate Content-Type parameter '{key}' in '{raw}'"
            ));
        }

        let v_trimmed = v_raw.trim_matches([' ', '\t']);
        if v_trimmed.is_empty() {
            return Err(format!(
                "empty value for Content-Type parameter '{key}' in '{raw}'"
            ));
        }
        let val = parse_strict_mime_param_value(&key, v_trimmed, is_multipart)?;
        // R3-P1-1: Reject RFC 2047 encoded-word markers (`=?`) in all multipart/* parameter values.
        if is_multipart && (v_trimmed.contains("=?") || val.contains("=?")) {
            return Err(format!(
                "RFC 2047 encoded-word marker '=?' is forbidden in multipart Content-Type parameter '{key}'"
            ));
        }
        if key == "boundary" {
            validate_rfc2046_boundary(&val)?;
        }
        params.push((key, val));
    }
    Ok((media_raw, params))
}

fn split_mime_content_type_segments(s: &str) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '(' | ')' => {
                return Err("comments '(' / ')' are forbidden in Content-Type header".to_string());
            }
            ';' => {
                parts.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes || escaped {
        return Err("unterminated quoted string in Content-Type header".to_string());
    }
    parts.push(&s[start..]);
    Ok(parts)
}

fn parse_strict_mime_param_value(
    key: &str,
    v_trimmed: &str,
    forbid_backslash: bool,
) -> Result<String, String> {
    if let Some(rest) = v_trimmed.strip_prefix('"') {
        let mut out = String::with_capacity(rest.len());
        let mut escaped = false;
        let mut closed_at: Option<usize> = None;

        for (idx, ch) in rest.char_indices() {
            if escaped {
                out.push(ch);
                escaped = false;
                continue;
            }
            match ch {
                '\\' => {
                    if forbid_backslash || key == "boundary" {
                        return Err(format!(
                            "backslash escape is forbidden inside Content-Type parameter '{key}'"
                        ));
                    }
                    escaped = true;
                }
                '"' => {
                    closed_at = Some(idx);
                    break;
                }
                _ => out.push(ch),
            }
        }
        let Some(end_idx) = closed_at else {
            return Err(format!(
                "unterminated quoted value for Content-Type parameter '{key}'"
            ));
        };
        if end_idx + 1 != rest.len() {
            return Err(format!(
                "trailing characters after closing quote in Content-Type parameter '{key}'"
            ));
        }
        Ok(out)
    } else {
        if !is_rfc2045_token(v_trimmed) {
            return Err(format!(
                "unquoted value '{v_trimmed}' for Content-Type parameter '{key}' is not a valid RFC 2045 token"
            ));
        }
        Ok(v_trimmed.to_string())
    }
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

fn validate_rfc2046_boundary(b: &str) -> Result<(), String> {
    if b.is_empty() || b.len() > 70 {
        return Err(format!(
            "invalid MIME boundary length {} (RFC 2046 requires 1..=70 chars)",
            b.len()
        ));
    }
    if b.ends_with("--") {
        return Err("MIME boundary must not end with '--'".to_string());
    }
    // R3-P1-1 & R4 fuzzer rule: restrict to `bcharsnospace` without `'` (apostrophe),
    // rejecting spaces, tabs, folded whitespace, and apostrophe-induced parser desyncs.
    let valid_bchars = b.bytes().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'(' | b')' | b'+' | b'_' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
            )
    });
    if !valid_bchars {
        return Err(format!(
            "MIME boundary '{b}' contains invalid RFC 2046 bchars or disallowed character"
        ));
    }
    Ok(())
}

fn reject_dash_prefixed_lines(bytes: &[u8], context: &str) -> Result<(), String> {
    for line in bytes.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b"--") {
            return Err(format!(
                "{context} contains forbidden '--'-prefixed line (potential smuggled MIME boundary)"
            ));
        }
    }
    Ok(())
}

fn split_multipart_body<'a>(body: &'a [u8], boundary: &str) -> Result<Vec<&'a [u8]>, String> {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let close_delim = format!("--{boundary}--");
    let close_bytes = close_delim.as_bytes();

    let mut parts: Vec<&'a [u8]> = Vec::new();
    let mut current_part_start: Option<usize> = None;
    let mut first_boundary_start: Option<usize> = None;
    let mut close_epilogue_start: Option<usize> = None;
    let mut pos = 0usize;

    while pos < body.len() {
        let line_start = pos;
        let line_end = match body[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel,
            None => body.len(),
        };
        let has_cr = line_end > line_start && body[line_end - 1] == b'\r';
        let content_end = if has_cr { line_end - 1 } else { line_end };
        let line = &body[line_start..content_end];
        let next_pos = if line_end < body.len() {
            line_end + 1
        } else {
            body.len()
        };

        let line_trimmed = trim_trailing_sp_htab(line);
        let is_close = line_trimmed == close_bytes;
        let is_open = !is_close && line_trimmed == delim_bytes;

        if is_open || is_close {
            // R2-P1-2: Reject bare CR or NUL on boundary framing lines themselves.
            reject_bare_cr_and_nul(&body[line_start..next_pos], "multipart boundary framing")?;
            if first_boundary_start.is_none() {
                first_boundary_start = Some(line_start);
            }
            if let Some(start) = current_part_start {
                // Per RFC 2046 §5.1.1, the CRLF (or LF) immediately preceding the boundary
                // delimiter belongs to the boundary, not to the preceding body part.
                let part_end = strip_one_preceding_eol(body, start, line_start);
                parts.push(&body[start..part_end]);
                if parts.len() > MAX_MIME_PARTS {
                    return Err(format!("MIME part count exceeds maximum {MAX_MIME_PARTS}"));
                }
            }
            if is_close {
                close_epilogue_start = Some(next_pos);
                break;
            }
            current_part_start = Some(next_pos);
        }
        pos = next_pos;
    }

    if let Some(preamble_end) = first_boundary_start {
        // R2-P1-2 & R3-P1-1: Reject bare CR, NUL, or `--`-prefixed lines in multipart preamble.
        reject_bare_cr_and_nul(&body[..preamble_end], "multipart preamble")?;
        reject_dash_prefixed_lines(&body[..preamble_end], "multipart preamble")?;
    } else {
        return Err(format!(
            "multipart boundary '--{boundary}' not found in body"
        ));
    }

    if let Some(epilogue_start) = close_epilogue_start {
        // R2-P1-2 & R3-P1-1: Reject bare CR, NUL, or `--`-prefixed lines in multipart epilogue.
        reject_bare_cr_and_nul(&body[epilogue_start..], "multipart epilogue")?;
        reject_dash_prefixed_lines(&body[epilogue_start..], "multipart epilogue")?;
    } else if let Some(start) = current_part_start {
        parts.push(&body[start..]);
        if parts.len() > MAX_MIME_PARTS {
            return Err(format!("MIME part count exceeds maximum {MAX_MIME_PARTS}"));
        }
    }

    Ok(parts)
}

fn trim_trailing_sp_htab(mut s: &[u8]) -> &[u8] {
    while let Some(&last) = s.last() {
        if matches!(last, b' ' | b'\t') {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn strip_one_preceding_eol(body: &[u8], start: usize, boundary_line_start: usize) -> usize {
    if boundary_line_start >= start + 2
        && body[boundary_line_start - 2] == b'\r'
        && body[boundary_line_start - 1] == b'\n'
    {
        boundary_line_start - 2
    } else if boundary_line_start > start && body[boundary_line_start - 1] == b'\n' {
        boundary_line_start - 1
    } else {
        boundary_line_start
    }
}

fn decode_content_transfer_encoding(cte: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    match cte {
        "" | "7bit" | "8bit" | "binary" => Ok(body.to_vec()),
        "base64" => {
            let cleaned: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .collect();
            if cleaned.is_empty() {
                return Ok(Vec::new());
            }
            if cleaned.contains(&b'=') {
                BASE64_STANDARD
                    .decode(&cleaned)
                    .map_err(|e| format!("invalid base64 MIME part: {e}"))
            } else {
                BASE64_STANDARD_NO_PAD
                    .decode(&cleaned)
                    .map_err(|e| format!("invalid base64 MIME part: {e}"))
            }
        }
        "quoted-printable" => decode_quoted_printable(body),
        other => Err(format!("unsupported Content-Transfer-Encoding '{other}'")),
    }
}

fn decode_quoted_printable(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(body.len());
    let mut pos = 0usize;

    while pos < body.len() {
        let line_start = pos;
        let line_end = match body[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel,
            None => body.len(),
        };
        let has_lf = line_end < body.len();
        let has_cr = line_end > line_start && body[line_end - 1] == b'\r';
        let content_end = if has_cr { line_end - 1 } else { line_end };
        // RFC 2045 §6.7 Rule 3: trailing SP/HTAB on an encoded line MUST be deleted.
        let line = trim_trailing_sp_htab(&body[line_start..content_end]);
        pos = if has_lf { line_end + 1 } else { body.len() };

        let mut i = 0usize;
        let mut soft_break = false;
        while i < line.len() {
            if line[i] == b'=' {
                if i + 1 == line.len() {
                    soft_break = true;
                    break;
                }
                if i + 2 < line.len() {
                    if let (Some(hi), Some(lo)) = (hex_nibble(line[i + 1]), hex_nibble(line[i + 2]))
                    {
                        out.push((hi << 4) | lo);
                        i += 3;
                        continue;
                    }
                }
                return Err("malformed '=' escape in quoted-printable MIME part".to_string());
            }
            out.push(line[i]);
            i += 1;
        }

        if has_lf && !soft_break {
            if has_cr {
                out.push(b'\r');
            }
            out.push(b'\n');
        }
    }

    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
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
