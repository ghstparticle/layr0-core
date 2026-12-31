//! Bounded, SSRF-guarded retrieval of `did:webvh` logs.
//!
//! [`fetch_active_did_log`] is the client-side path from a peer DID to its current keys: it
//! derives the log URL from the DID, fetches it, and returns only a log that verifies, is not
//! deactivated, and still names the requested DID.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::egress::{EgressPolicy, EndpointTrust, ProxyResolveError};
use crate::error::SdkError;
use crate::peer_did::ValidatedPeerDid;
use crate::transport::{bounded_body_typed, install_pq_tls_provider, BoundedBodyError};
use crate::webvh::{did_log_requires_witness, verify_did_log, VerifiedDidLog};

pub const MAX_DID_LOG_BYTES: usize = 1024 * 1024;
const MAX_DID_WITNESS_BYTES: usize = MAX_DID_LOG_BYTES;
pub const MAX_DID_LOG_ENTRIES: usize = 100;
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
/// Default total budget for one log and its witness file.
pub const DID_LOG_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Hard cap on caller-supplied fetch timeouts so huge values (e.g. `Duration::MAX`) never
/// overflow `Instant::checked_add` or disable outbound request timeouts.
const MAX_FETCH_TIMEOUT: Duration = Duration::from_secs(300);

fn shared_fetch_deadline(
    now: tokio::time::Instant,
    fetch_timeout: Duration,
) -> (Duration, tokio::time::Instant) {
    let bounded = fetch_timeout.min(MAX_FETCH_TIMEOUT);
    let deadline = now.checked_add(bounded).unwrap_or(now);
    (bounded, deadline)
}

/// Why a peer's log could not be used.
///
/// The variants separate "nothing was learned" from "the answer was bad or witness-gated",
/// because a caller holding pinned keys may proceed only when `did.jsonl` itself could not be
/// reached, and MUST fail closed on invalid logs or any failure to fetch required witness proofs.
#[derive(Debug, Error)]
pub enum DidLogFetchError {
    /// Local policy refused the target. No request was sent.
    #[error("did:webvh log fetch refused: {0}")]
    Blocked(String),
    /// The host could not be reached, or answered with a server error while fetching `did.jsonl`.
    #[error("did:webvh log unavailable: {0}")]
    Unavailable(String),
    /// `did.jsonl` declared an active witness policy, and fetching the required sibling
    /// `did-witness.json` hit a transient network/timeout/5xx error.
    /// Callers MUST NOT fall back to pinned/embedded keys, but MAY leave inbound mail
    /// unacknowledged for bounded retry.
    #[error("did:webvh required witness temporarily unavailable: {0}")]
    WitnessUnavailable(String),
    /// `did.jsonl` declared an active witness policy, and fetching the required sibling
    /// `did-witness.json` failed permanently (404, 4xx, non-200 2xx, redirect, oversize, non-UTF-8).
    /// Callers MUST fail closed and MUST NOT fall back to caller-supplied or embedded keys.
    #[error("did:webvh required witness fetch failed: {0}")]
    WitnessFetchFailed(String),
    /// The host answered, and the answer is not an active, verifiable log for this DID.
    #[error("did:webvh log rejected: {0}")]
    Invalid(String),
}

impl DidLogFetchError {
    /// Return `true` when falling back to pinned, cached, or embedded keys is prohibited.
    ///
    /// Both invalid/tampered/deactivated logs AND any failure (transient or permanent)
    /// fetching a required `did-witness.json` forbid key fallback.
    pub fn prohibits_fallback(&self) -> bool {
        matches!(
            self,
            Self::Invalid(_) | Self::WitnessFetchFailed(_) | Self::WitnessUnavailable(_)
        )
    }

    /// Return `true` when the failure is a transient transport/timeout/5xx outage that may
    /// succeed on retry (without ever permitting key fallback when `prohibits_fallback()` is true).
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Unavailable(_) | Self::WitnessUnavailable(_))
    }
}

impl From<ProxyResolveError> for DidLogFetchError {
    fn from(e: ProxyResolveError) -> Self {
        match e {
            ProxyResolveError::Blocked(m) => Self::Blocked(m),
            ProxyResolveError::Unavailable(m) => Self::Unavailable(m),
        }
    }
}

impl From<DidLogFetchError> for SdkError {
    fn from(e: DidLogFetchError) -> Self {
        match e {
            DidLogFetchError::Invalid(_)
            | DidLogFetchError::WitnessFetchFailed(_)
            | DidLogFetchError::WitnessUnavailable(_) => SdkError::InvalidAgentCard(e.to_string()),
            _ => SdkError::DaemonError(e.to_string()),
        }
    }
}

/// A verified `did:webvh` log together with the exact raw `did.jsonl` (and optional
/// `did-witness.json`) payloads that verified it, so a custody daemon can independently
/// re-verify and bind derived keys and log-tip pins atomically.
#[derive(Clone, Debug)]
pub struct FetchedDidLog {
    pub log: VerifiedDidLog,
    pub did_jsonl: String,
    pub witness_json: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct LogTarget {
    url: String,
    host: String,
    port: u16,
    loopback: bool,
}

/// Derive the sibling `did-witness.json` URL from an already-validated `did.jsonl` URL
/// by strictly replacing the trailing `/did.jsonl` path segment.
pub fn derive_sibling_witness_url(did_log_url: &str) -> Option<String> {
    let prefix = did_log_url.strip_suffix("/did.jsonl")?;
    Some(format!("{prefix}/did-witness.json"))
}

/// Map a DID to its log URL, applying the host policy.
fn log_target(did: &ValidatedPeerDid, allow_loopback_http: bool) -> Result<LogTarget, String> {
    let parsed = did.as_webvh().ok_or("not a did:webvh")?;
    let https_url = parsed.to_https_log_url();
    // Classify the host as the HTTP client will see it: the URL parser turns spellings such as
    // `0x7f.1` and `2130706433` into the IPv4 address they denote.
    let url = reqwest::Url::parse(&https_url).map_err(|e| format!("invalid log URL: {e}"))?;
    let host = url.host_str().ok_or("log URL has no host")?.to_string();
    let host_ip_str = host.trim_start_matches('[').trim_end_matches(']');
    let port = url.port_or_known_default().unwrap_or(443);
    match host_ip_str.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() && allow_loopback_http => Ok(LogTarget {
            url: https_url.replacen("https://", "http://", 1),
            host,
            port,
            loopback: true,
        }),
        Ok(_) => Err(format!("IP address host '{host}'")),
        Err(_) if is_forbidden_hostname(&host) => Err(format!("local or internal host '{host}'")),
        Err(_) => Ok(LogTarget {
            url: https_url,
            host,
            port,
            loopback: false,
        }),
    }
}

/// Resolve the target and refuse it if any answer is an address that `trust` does not permit.
async fn resolve_permitted(
    target: &LogTarget,
    trust: &EndpointTrust<'_>,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, DidLogFetchError> {
    let unavailable = |m: &str| DidLogFetchError::Unavailable(format!("{m} for {}", target.host));
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(timeout, lookup_host(&target.host, target.port))
            .await
            .map_err(|_| unavailable("DNS lookup timed out"))?
            .map_err(|_| unavailable("DNS lookup failed"))?;
    if addrs.is_empty() {
        return Err(unavailable("DNS returned no addresses"));
    }
    if addrs.iter().any(|a| !trust.permits_ip(a.ip())) {
        return Err(DidLogFetchError::Blocked(format!(
            "{} resolved to a non-public address",
            target.host
        )));
    }
    #[cfg(test)]
    let addrs = egress_support::stand_in(&target.host, addrs);
    Ok(addrs)
}

async fn lookup_host(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    #[cfg(test)]
    if let Some(ip) = egress_support::fake_dns(host) {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    Ok(tokio::net::lookup_host((host, port)).await?.collect())
}

/// Fetch and cryptographically verify the log for `did`, lazily fetching sibling
/// `did-witness.json` when any log entry activates `parameters.witness`.
///
/// HTTPS with TLS 1.3, no proxy, no redirects, 1 MiB and 100 entries at most. DNS answers
/// must all be public, and the connection is pinned to them. A single default 5-second total
/// timeout budget is shared across DNS lookup, `did.jsonl`, and any required sibling
/// `did-witness.json` fetch. Unwitnessed logs make zero extra HTTP requests.
///
/// Returns both active and deactivated logs so historical verification callers (such as
/// delegation chains) can observe deactivation fail-closed. Callers requiring a live peer
/// should use [`fetch_active_did_log`].
///
/// `allow_loopback_http` permits plain HTTP to a loopback IP address and nothing else. It
/// exists for local tests; production callers pass `false`.
pub async fn fetch_verified_did_log(
    did: &ValidatedPeerDid,
    allow_loopback_http: bool,
) -> Result<VerifiedDidLog, DidLogFetchError> {
    fetch_verified_did_log_with_timeout(did, allow_loopback_http, DID_LOG_FETCH_TIMEOUT).await
}

/// Like [`fetch_verified_did_log`], enforcing a caller-chosen total timeout budget shared across
/// DNS lookup, `did.jsonl`, and any required sibling `did-witness.json` fetch (clamped at 300 s
/// so huge durations such as `Duration::MAX` never overflow or panic).
pub async fn fetch_verified_did_log_with_timeout(
    did: &ValidatedPeerDid,
    allow_loopback_http: bool,
    fetch_timeout: Duration,
) -> Result<VerifiedDidLog, DidLogFetchError> {
    fetch_verified_did_log_with_egress(
        did,
        allow_loopback_http,
        &EgressPolicy::default(),
        fetch_timeout,
    )
    .await
    .map(|f| f.log)
}

/// Like [`fetch_verified_did_log`], returning the exact raw `did.jsonl` and optional
/// `did-witness.json` alongside the verified log (including deactivated logs so daemon-backed
/// clients can forward verified disabling evidence to the custody daemon before returning an
/// eligibility error). Uses the default 5-second total timeout budget shared across DNS lookup,
/// `did.jsonl`, and any required `did-witness.json`.
pub async fn fetch_verified_did_log_with_raw(
    did: &ValidatedPeerDid,
    allow_loopback_http: bool,
) -> Result<FetchedDidLog, DidLogFetchError> {
    fetch_verified_did_log_with_egress(
        did,
        allow_loopback_http,
        &EgressPolicy::default(),
        DID_LOG_FETCH_TIMEOUT,
    )
    .await
}

/// Like [`fetch_verified_did_log_with_raw`], with the operator's [`EgressPolicy`] and a
/// caller-chosen timeout.
///
/// A peer picks the host in its own DID, so the policy applies only if that host and port are
/// exactly an endpoint the operator listed, such as the directory. All other hosts keep the
/// public-address rule and are never fetched through the proxy.
pub async fn fetch_verified_did_log_with_egress(
    did: &ValidatedPeerDid,
    allow_loopback_http: bool,
    egress: &EgressPolicy,
    fetch_timeout: Duration,
) -> Result<FetchedDidLog, DidLogFetchError> {
    let target = log_target(did, allow_loopback_http).map_err(DidLogFetchError::Blocked)?;

    // Share one total deadline across DNS lookup, `did.jsonl`, and any required
    // `did-witness.json` so a slow host cannot multiply the per-fetch stall budget.
    let (bounded_timeout, deadline) =
        shared_fetch_deadline(tokio::time::Instant::now(), fetch_timeout);

    install_pq_tls_provider();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(bounded_timeout)
        .timeout(bounded_timeout);
    if !target.loopback {
        let dns_budget =
            DNS_TIMEOUT.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        builder = builder
            .https_only(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_3);
        let trust = egress.trust_for(&target.host, target.port);
        builder = if let Some(proxy) = trust.https_proxy() {
            proxy
                .resolve(dns_budget, lookup_host)
                .await?
                .apply(builder)
                .map_err(|e| DidLogFetchError::Unavailable(format!("https_proxy: {e}")))?
        } else {
            let addrs = resolve_permitted(&target, &trust, dns_budget).await?;
            builder.resolve_to_addrs(&target.host, &addrs)
        };
        #[cfg(test)]
        {
            builder = egress_support::trust_test_ca(builder);
        }
    }
    let client = builder
        .build()
        .map_err(|e| DidLogFetchError::Unavailable(format!("HTTP client: {e}")))?;

    let jsonl = tokio::time::timeout_at(
        deadline,
        fetch_bounded_utf8(
            &client,
            &target.url,
            "application/jsonl+json, text/plain",
            MAX_DID_LOG_BYTES,
            "did.jsonl",
        ),
    )
    .await
    .map_err(|_| DidLogFetchError::Unavailable("did.jsonl fetch timed out".into()))??;

    if jsonl.lines().filter(|l| !l.trim().is_empty()).count() > MAX_DID_LOG_ENTRIES {
        return Err(DidLogFetchError::Invalid(format!(
            "more than {MAX_DID_LOG_ENTRIES} entries"
        )));
    }

    let witness_json = if did_log_requires_witness(&jsonl) {
        let witness_url = derive_sibling_witness_url(&target.url).ok_or_else(|| {
            DidLogFetchError::WitnessFetchFailed(
                "cannot derive sibling did-witness.json URL from did.jsonl URL".into(),
            )
        })?;
        // Once `did.jsonl` declares an active witness policy, ANY failure retrieving the
        // required sibling `did-witness.json` prohibits key fallback, while preserving the
        // distinction between transient outages (5xx/timeout -> `WitnessUnavailable`, retryable)
        // and permanent rejections (404/201/302/oversize -> `WitnessFetchFailed`).
        let raw_witness = tokio::time::timeout_at(
            deadline,
            fetch_bounded_utf8(
                &client,
                &witness_url,
                "application/json",
                MAX_DID_WITNESS_BYTES,
                "did-witness.json",
            ),
        )
        .await
        .map_err(|_| {
            DidLogFetchError::WitnessUnavailable("did-witness.json fetch timed out".into())
        })?
        .map_err(|e| match e {
            DidLogFetchError::Unavailable(m) => DidLogFetchError::WitnessUnavailable(m),
            other => DidLogFetchError::WitnessFetchFailed(other.to_string()),
        })?;
        Some(raw_witness)
    } else {
        None
    };

    let did_str = did.as_str().to_string();
    let jsonl_for_verify = jsonl.clone();
    let witness_for_verify = witness_json.clone();
    // Verification hashes and checks signatures for every entry; keep it off the async workers.
    let log = tokio::task::spawn_blocking(move || {
        verify_log(&did_str, &jsonl_for_verify, witness_for_verify.as_deref())
    })
    .await
    .map_err(|e| DidLogFetchError::Invalid(format!("verification aborted: {e}")))?
    .map_err(DidLogFetchError::Invalid)?;

    Ok(FetchedDidLog {
        log,
        did_jsonl: jsonl,
        witness_json,
    })
}

async fn fetch_bounded_utf8(
    client: &reqwest::Client,
    url: &str,
    accept: &str,
    max_bytes: usize,
    label: &str,
) -> Result<String, DidLogFetchError> {
    let response = client
        .get(url)
        .header("Accept", accept)
        .send()
        .await
        .map_err(|e| DidLogFetchError::Unavailable(format!("{label} request failed: {e}")))?;
    let status = response.status();
    if status.is_redirection() {
        return Err(DidLogFetchError::Invalid(format!(
            "{label} returned forbidden redirect HTTP {status}"
        )));
    }
    if status.is_server_error() {
        return Err(DidLogFetchError::Unavailable(format!(
            "{label} HTTP {status}"
        )));
    }
    if status != reqwest::StatusCode::OK {
        return Err(DidLogFetchError::Invalid(format!(
            "{label} HTTP {status} (expected 200 OK)"
        )));
    }
    let raw = bounded_body_typed(response, max_bytes, label)
        .await
        .map_err(|e| match e {
            BoundedBodyError::Transport(msg) => DidLogFetchError::Unavailable(msg),
            BoundedBodyError::Oversized(msg) => DidLogFetchError::Invalid(msg),
        })?;
    String::from_utf8(raw).map_err(|_| DidLogFetchError::Invalid(format!("{label} is not UTF-8")))
}

/// Fetch and verify the log for `did`, requiring an active DID.
///
/// HTTPS with TLS 1.3, no proxy, no redirects, exact HTTP 200 OK, 1 MiB and 100 entries at most.
/// DNS answers must all be public, and the connection is pinned to them. A single default 5-second
/// total timeout budget is shared across DNS lookup, `did.jsonl`, and any required sibling
/// `did-witness.json` fetch. When the log activates `parameters.witness`, the sibling
/// `did-witness.json` is fetched lazily under the same SSRF, TLS, redirect, and size-cap guards;
/// unwitnessed logs make zero extra HTTP requests.
///
/// `allow_loopback_http` permits plain HTTP to a loopback IP address and nothing else. It
/// exists for local tests; production callers pass `false`.
pub async fn fetch_active_did_log(
    did: &ValidatedPeerDid,
    allow_loopback_http: bool,
) -> Result<VerifiedDidLog, DidLogFetchError> {
    fetch_active_did_log_with_raw(did, allow_loopback_http)
        .await
        .map(|f| f.log)
}

/// Like [`fetch_active_did_log`], with the operator's [`EgressPolicy`]. See
/// [`fetch_verified_did_log_with_egress`] for what it applies to.
pub async fn fetch_active_did_log_with_egress(
    did: &ValidatedPeerDid,
    allow_loopback_http: bool,
    egress: &EgressPolicy,
) -> Result<VerifiedDidLog, DidLogFetchError> {
    let fetched =
        fetch_verified_did_log_with_egress(did, allow_loopback_http, egress, DID_LOG_FETCH_TIMEOUT)
            .await?;
    require_active(did, fetched).map(|f| f.log)
}

/// Like [`fetch_active_did_log`], returning the exact raw `did.jsonl` and optional
/// `did-witness.json` alongside the verified log.
pub async fn fetch_active_did_log_with_raw(
    did: &ValidatedPeerDid,
    allow_loopback_http: bool,
) -> Result<FetchedDidLog, DidLogFetchError> {
    let fetched = fetch_verified_did_log_with_raw(did, allow_loopback_http).await?;
    require_active(did, fetched)
}

fn require_active(
    did: &ValidatedPeerDid,
    fetched: FetchedDidLog,
) -> Result<FetchedDidLog, DidLogFetchError> {
    let did_str = did.as_str();
    if fetched.log.is_deactivated() {
        return Err(DidLogFetchError::Invalid(format!(
            "DID '{did_str}' is deactivated"
        )));
    }
    // A portable log verifies for every DID it has ever carried. Only the current one is live.
    let current = fetched
        .log
        .latest_document()
        .get("id")
        .and_then(|v| v.as_str());
    if current != Some(did_str) {
        return Err(DidLogFetchError::Invalid(format!(
            "DID '{did_str}' has moved to '{}'",
            current.unwrap_or("")
        )));
    }
    Ok(fetched)
}

fn verify_log(
    did: &str,
    jsonl: &str,
    witness_json: Option<&str>,
) -> Result<VerifiedDidLog, String> {
    if jsonl.lines().filter(|l| !l.trim().is_empty()).count() > MAX_DID_LOG_ENTRIES {
        return Err(format!("more than {MAX_DID_LOG_ENTRIES} entries"));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before 1970")?
        .as_secs() as i64;
    verify_did_log(did, jsonl, witness_json, now).map_err(|e| e.to_string())
}

/// Return `true` iff `ip` is a globally routable public address (rejecting loopback, RFC 1918
/// private, link-local, CGNAT, ULA, multicast, unspecified, documentation, and reserved ranges).
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_globally_routable_v4(v4),
        IpAddr::V6(v6) => is_globally_routable_v6(v6),
    }
}

fn is_globally_routable_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if a == 0 {
        return false;
    }
    // 100.64.0.0/10 (Shared Address Space / CGNAT, RFC 6598)
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // 192.0.0.0/24 (IETF Protocol Assignments)
    if a == 192 && b == 0 && c == 0 {
        return false;
    }
    // 192.88.99.0/24 (6to4 Relay Anycast, RFC 3068 / deprecated RFC 7526)
    if a == 192 && b == 88 && c == 99 {
        return false;
    }
    // 198.18.0.0/15 (Benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // 240.0.0.0/4 (Reserved for future use)
    if a >= 240 {
        return false;
    }
    true
}

fn is_globally_routable_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    // Strict 2000::/3 Global Unicast allowlist (excludes ::/128, ::1, ::ffff:0:0/96,
    // ::ffff:0:0:0/96 IPv4-translated, 64:ff9b::/96 NAT64, 64:ff9b:1::/48 local NAT64,
    // 100::/64 discard, 5f00::/16 SRv6 SIDs, fc00::/7 ULA, fe80::/10 link-local,
    // fec0::/10 site-local, ff00::/8 multicast, and all unallocated ranges).
    if (segs[0] & 0xe000) != 0x2000 {
        return false;
    }
    // Teredo 2001::/32 (RFC 4380)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return false;
    }
    // Benchmarking 2001:2::/48 (RFC 5180)
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000 {
        return false;
    }
    // ORCHID 2001:10::/28 (RFC 4843) and ORCHIDv2 2001:20::/28 (RFC 7343)
    if segs[0] == 0x2001 && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020) {
        return false;
    }
    // Documentation 2001:db8::/32 (RFC 3849)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    // 6to4 2002::/16 (RFC 3056, embeds arbitrary IPv4)
    if segs[0] == 0x2002 {
        return false;
    }
    // Documentation 3fff::/20 (RFC 9637)
    if segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000 {
        return false;
    }
    true
}

/// Return `true` for empty, single-label, and local or internal hostnames that must never be
/// fetched on behalf of a remote identifier.
pub fn is_forbidden_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || !lower.contains('.') {
        // Reject empty and single-label hosts (e.g. `localhost`, `metadata`, `intranet`).
        return true;
    }
    matches!(
        lower.as_str(),
        "localhost" | "ip6-localhost" | "ip6-loopback" | "metadata.google.internal"
    ) || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower.ends_with(".localdomain")
}

#[cfg(test)]
#[path = "../../tests/support/egress.rs"]
mod egress_support;

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::egress_support::{ok_response, ConnectProxy, Gateway, REDIRECT};
    use super::*;
    use crate::webvh::{
        create_initial_entry, serialize_did_jsonl, sha256_multihash_b58, PreRotatedUpdateKey,
    };

    fn target(host: &str, allow_loopback: bool) -> Result<LogTarget, String> {
        let did = format!("did:webvh:{}:{host}:agents:a", sha256_multihash_b58(b"t"));
        log_target(&ValidatedPeerDid::parse(&did).unwrap(), allow_loopback)
    }

    #[test]
    fn public_host_maps_to_https() {
        let t = target("directory.example.com%3A8443", true).unwrap();
        assert_eq!(
            t.url,
            "https://directory.example.com:8443/agents/a/did.jsonl"
        );
        assert!(!t.loopback);
    }

    #[test]
    fn loopback_needs_the_explicit_flag() {
        assert!(target("127.0.0.1%3A9000", false).is_err());
        let t = target("127.0.0.1%3A9000", true).unwrap();
        assert_eq!(t.url, "http://127.0.0.1:9000/agents/a/did.jsonl");
        assert!(t.loopback);
    }

    #[test]
    fn internal_hosts_and_ip_literals_are_refused_even_with_the_flag() {
        for host in [
            "10.0.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "8.8.8.8",
            "0xa9fea9fe",
            "2852039166",
            "localhost",
            "metadata",
            "metadata.google.internal",
            "printer.local",
        ] {
            assert!(target(host, true).is_err(), "{host}");
        }
        // Numeric spellings of loopback are loopback, not hostnames.
        assert!(target("2130706433", false).is_err());
    }

    #[tokio::test]
    async fn blocked_targets_are_reported_as_blocked() {
        let did = format!("did:webvh:{}:127.0.0.1%3A1:a", sha256_multihash_b58(b"t"));
        let did = ValidatedPeerDid::parse(&did).unwrap();
        let err = fetch_active_did_log(&did, false).await.unwrap_err();
        assert!(matches!(err, DidLogFetchError::Blocked(_)), "{err}");
        let err = fetch_active_did_log(&did, true).await.unwrap_err();
        assert!(matches!(err, DidLogFetchError::Unavailable(_)), "{err}");
    }

    #[tokio::test]
    async fn huge_fetch_timeout_does_not_panic() {
        let now = tokio::time::Instant::now();
        let (bounded, deadline) = shared_fetch_deadline(now, Duration::MAX);
        assert_eq!(bounded, MAX_FETCH_TIMEOUT);
        assert!(deadline >= now);

        let did = format!("did:webvh:{}:127.0.0.1%3A1:a", sha256_multihash_b58(b"t"));
        let did = ValidatedPeerDid::parse(&did).unwrap();
        let err = fetch_verified_did_log_with_timeout(&did, true, Duration::MAX)
            .await
            .unwrap_err();
        assert!(matches!(err, DidLogFetchError::Unavailable(_)), "{err}");
    }

    /// A DID whose log is served by `host`, and that log.
    fn hosted_did(host: &str, port: u16) -> (ValidatedPeerDid, String) {
        let state = serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": format!("did:webvh:{{SCID}}:{host}%3A{port}:agents:alice"),
        });
        let (did, entry, _) = create_initial_entry(
            &state,
            PreRotatedUpdateKey::generate(),
            &PreRotatedUpdateKey::generate(),
            "2026-12-08T10:00:00Z",
            false,
            None,
        )
        .unwrap();
        (
            ValidatedPeerDid::parse(&did).unwrap(),
            serialize_did_jsonl(&[entry]).unwrap(),
        )
    }

    fn listed(host: &str, port: u16, proxy: Option<&str>) -> EgressPolicy {
        EgressPolicy::new(&[format!("{host}:{port}")], proxy).unwrap()
    }

    async fn fetch(
        did: &ValidatedPeerDid,
        egress: &EgressPolicy,
    ) -> Result<FetchedDidLog, DidLogFetchError> {
        fetch_verified_did_log_with_egress(did, false, egress, DID_LOG_FETCH_TIMEOUT).await
    }

    #[tokio::test]
    async fn a_private_address_is_reached_only_for_a_listed_host() {
        for host in [
            "rfc1918.dns.example.com",
            "cgnat.dns.example.com",
            "ula.dns.example.com",
        ] {
            let gateway = Gateway::bind(host).await;
            let port = gateway.port;
            let (did, jsonl) = hosted_did(host, port);
            let connections = gateway.respond(ok_response(&jsonl));

            let err = fetch(&did, &EgressPolicy::default()).await.unwrap_err();
            assert!(matches!(err, DidLogFetchError::Blocked(_)), "{host}: {err}");
            let err = fetch_active_did_log(&did, false).await.unwrap_err();
            assert!(matches!(err, DidLogFetchError::Blocked(_)), "{host}: {err}");
            assert_eq!(connections.load(Ordering::SeqCst), 0);

            let fetched = fetch(&did, &listed(host, port, None)).await.unwrap();
            assert_eq!(fetched.did_jsonl, jsonl);
        }
    }

    #[tokio::test]
    async fn a_peer_cannot_borrow_the_trust_of_a_listed_host() {
        let host = "rfc1918.dns.example.com";
        let gateway = Gateway::bind(host).await;
        let port = gateway.port;
        let connections = gateway.respond(ok_response(""));
        let proxy = ConnectProxy::start(port).await;
        for egress in [
            listed(host, port, None),
            listed(host, port, Some(&proxy.url)),
        ] {
            for (peer_host, peer_port) in [
                ("cgnat.dns.example.com", port),
                ("loopback.dns.example.com", port),
                ("evil-rfc1918.dns.example.com", port),
                ("rfc1918.dns.example.com.evil.test", port),
                ("rfc1918.dns.example.com.", port),
                // The listed host, but another service on it.
                (host, port.wrapping_add(1).max(1024)),
            ] {
                let did = format!(
                    "did:webvh:{}:{peer_host}%3A{peer_port}:agents:a",
                    sha256_multihash_b58(b"t")
                );
                // A DID that does not even parse cannot be fetched.
                let Ok(did) = ValidatedPeerDid::parse(&did) else {
                    continue;
                };
                let err = fetch(&did, &egress).await.unwrap_err();
                assert!(
                    matches!(err, DidLogFetchError::Blocked(_)),
                    "{peer_host}:{peer_port}: {err}"
                );
            }
        }
        assert_eq!(connections.load(Ordering::SeqCst), 0);
        assert!(proxy.requests().is_empty());
    }

    #[tokio::test]
    async fn a_listed_host_never_reaches_local_or_metadata_addresses() {
        for host in [
            "loopback.dns.example.com",
            "metadata.dns.example.com",
            "link-local.dns.example.com",
        ] {
            let gateway = Gateway::bind(host).await;
            let port = gateway.port;
            let (did, jsonl) = hosted_did(host, port);
            let connections = gateway.respond(ok_response(&jsonl));
            let err = fetch(&did, &listed(host, port, None)).await.unwrap_err();
            assert!(matches!(err, DidLogFetchError::Blocked(_)), "{host}: {err}");
            assert_eq!(connections.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn a_listed_host_still_needs_its_own_certificate_and_tls_1_3() {
        let host = "rfc1918.dns.example.com";
        for gateway in [
            Gateway::bind("other.dns.example.com").await,
            Gateway::bind_version(host, &rustls::version::TLS12).await,
        ] {
            let port = gateway.port;
            let (did, jsonl) = hosted_did(host, port);
            let connections = gateway.respond(ok_response(&jsonl));
            let proxy = ConnectProxy::start(port).await;
            for proxy in [None, Some(proxy.url.as_str())] {
                let err = fetch(&did, &listed(host, port, proxy)).await.unwrap_err();
                assert!(matches!(err, DidLogFetchError::Unavailable(_)), "{err}");
            }
            assert_eq!(connections.load(Ordering::SeqCst), 2);
        }
    }

    #[tokio::test]
    async fn redirects_from_a_listed_host_are_refused() {
        let host = "cgnat.dns.example.com";
        let gateway = Gateway::bind(host).await;
        let port = gateway.port;
        let connections = gateway.respond(REDIRECT.to_string());
        let (did, _) = hosted_did(host, port);
        let proxy = ConnectProxy::start(port).await;
        for proxy in [None, Some(proxy.url.as_str())] {
            let err = fetch(&did, &listed(host, port, proxy)).await.unwrap_err();
            assert!(matches!(err, DidLogFetchError::Invalid(_)), "{err}");
        }
        assert_eq!(connections.load(Ordering::SeqCst), 2);
        // The proxy was not asked for the redirect's target.
        assert_eq!(
            proxy.requests(),
            [format!("CONNECT {host}:{port} HTTP/1.1")]
        );
    }

    #[tokio::test]
    async fn a_proxy_at_a_metadata_address_is_blocked_not_unavailable() {
        let host = "directory.example.com";
        let (did, _) = hosted_did(host, 443);
        for proxy in ["metadata.dns.example.com", "link-local.dns.example.com"] {
            let egress = listed(host, 443, Some(&format!("http://{proxy}:3128")));
            let err = fetch(&did, &egress).await.unwrap_err();
            assert!(
                matches!(err, DidLogFetchError::Blocked(_)),
                "{proxy}: {err}"
            );
        }
        let egress = listed(host, 443, Some("http://proxy.invalid:3128"));
        let err = fetch(&did, &egress).await.unwrap_err();
        assert!(matches!(err, DidLogFetchError::Unavailable(_)), "{err}");
    }

    #[tokio::test]
    async fn the_proxy_carries_tls_to_a_listed_host() {
        // The local resolver knows no address for this name; the proxy does.
        let host = "directory.example.com";
        let gateway = Gateway::bind(host).await;
        let port = gateway.port;
        let (did, jsonl) = hosted_did(host, port);
        gateway.respond(ok_response(&jsonl));
        let proxy = ConnectProxy::start(port).await;
        let fetched = fetch(&did, &listed(host, port, Some(&proxy.url)))
            .await
            .unwrap();
        assert_eq!(fetched.did_jsonl, jsonl);
        assert_eq!(
            proxy.requests(),
            [format!("CONNECT {host}:{port} HTTP/1.1")]
        );
    }
}
