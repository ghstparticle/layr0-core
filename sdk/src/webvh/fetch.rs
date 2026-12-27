//! Bounded, SSRF-guarded retrieval of `did:webvh` logs.
//!
//! [`fetch_active_did_log`] is the client-side path from a peer DID to its current keys: it
//! derives the log URL from the DID, fetches it, and returns only a log that verifies, is not
//! deactivated, and still names the requested DID.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::error::SdkError;
use crate::peer_did::ValidatedPeerDid;
use crate::transport::{bounded_body, install_pq_tls_provider};
use crate::webvh::{verify_did_log, VerifiedDidLog};

const MAX_DID_LOG_BYTES: usize = 256 * 1024;
const MAX_DID_LOG_ENTRIES: usize = 100;
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a peer's log could not be used.
///
/// The variants separate "nothing was learned" from "the answer was bad", because a caller
/// holding pinned keys may proceed in the first case and must not in the second.
#[derive(Debug, Error)]
pub enum DidLogFetchError {
    /// Local policy refused the target. No request was sent.
    #[error("did:webvh log fetch refused: {0}")]
    Blocked(String),
    /// The host could not be reached, or answered with a server error.
    #[error("did:webvh log unavailable: {0}")]
    Unavailable(String),
    /// The host answered, and the answer is not an active, verifiable log for this DID.
    #[error("did:webvh log rejected: {0}")]
    Invalid(String),
}

impl From<DidLogFetchError> for SdkError {
    fn from(e: DidLogFetchError) -> Self {
        match e {
            DidLogFetchError::Invalid(_) => SdkError::InvalidAgentCard(e.to_string()),
            _ => SdkError::DaemonError(e.to_string()),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct LogTarget {
    url: String,
    host: String,
    port: u16,
    loopback: bool,
}

/// Map a DID to its log URL, applying the host policy.
fn log_target(did: &ValidatedPeerDid, allow_loopback_http: bool) -> Result<LogTarget, String> {
    let parsed = did.as_webvh().ok_or("not a did:webvh")?;
    let https_url = parsed.to_https_log_url();
    // Classify the host as the HTTP client will see it: the URL parser turns spellings such as
    // `0x7f.1` and `2130706433` into the IPv4 address they denote.
    let url = reqwest::Url::parse(&https_url).map_err(|e| format!("invalid log URL: {e}"))?;
    let host = url.host_str().ok_or("log URL has no host")?.to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    match host.parse::<IpAddr>() {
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

async fn resolve_public(target: &LogTarget) -> Result<Vec<SocketAddr>, DidLogFetchError> {
    let unavailable = |m: &str| DidLogFetchError::Unavailable(format!("{m} for {}", target.host));
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        DNS_TIMEOUT,
        tokio::net::lookup_host((target.host.as_str(), target.port)),
    )
    .await
    .map_err(|_| unavailable("DNS lookup timed out"))?
    .map_err(|_| unavailable("DNS lookup failed"))?
    .collect();
    if addrs.is_empty() {
        return Err(unavailable("DNS returned no addresses"));
    }
    if addrs.iter().any(|a| !is_globally_routable_ip(a.ip())) {
        return Err(DidLogFetchError::Blocked(format!(
            "{} resolved to a non-public address",
            target.host
        )));
    }
    Ok(addrs)
}

/// Fetch and verify the log for `did`, requiring an active DID.
///
/// HTTPS with TLS 1.3, no proxy, no redirects, 256 KiB and 100 entries at most. DNS answers
/// must all be public, and the connection is pinned to them. A log with an active witness
/// policy is rejected because witness proofs are not fetched here.
///
/// `allow_loopback_http` permits plain HTTP to a loopback IP address and nothing else. It
/// exists for local tests; production callers pass `false`.
pub async fn fetch_active_did_log(
    did: &ValidatedPeerDid,
    allow_loopback_http: bool,
) -> Result<VerifiedDidLog, DidLogFetchError> {
    let target = log_target(did, allow_loopback_http).map_err(DidLogFetchError::Blocked)?;

    install_pq_tls_provider();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(FETCH_TIMEOUT);
    if !target.loopback {
        let addrs = resolve_public(&target).await?;
        builder = builder
            .https_only(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .resolve_to_addrs(&target.host, &addrs);
    }
    let client = builder
        .build()
        .map_err(|e| DidLogFetchError::Unavailable(format!("HTTP client: {e}")))?;

    let response = client
        .get(&target.url)
        .header("Accept", "application/jsonl+json, text/plain")
        .send()
        .await
        .map_err(|e| DidLogFetchError::Unavailable(format!("request failed: {e}")))?;
    let status = response.status();
    if status.is_server_error() {
        return Err(DidLogFetchError::Unavailable(format!("HTTP {status}")));
    }
    if !status.is_success() {
        return Err(DidLogFetchError::Invalid(format!("HTTP {status}")));
    }
    let raw = bounded_body(response, MAX_DID_LOG_BYTES, "did.jsonl")
        .await
        .map_err(|e| DidLogFetchError::Invalid(e.to_string()))?;
    let jsonl = String::from_utf8(raw)
        .map_err(|_| DidLogFetchError::Invalid("did.jsonl is not UTF-8".into()))?;

    let did = did.as_str().to_string();
    // Verification hashes and checks signatures for every entry; keep it off the async workers.
    tokio::task::spawn_blocking(move || verify_active(&did, &jsonl))
        .await
        .map_err(|e| DidLogFetchError::Invalid(format!("verification aborted: {e}")))?
        .map_err(DidLogFetchError::Invalid)
}

fn verify_active(did: &str, jsonl: &str) -> Result<VerifiedDidLog, String> {
    if jsonl.lines().filter(|l| !l.trim().is_empty()).count() > MAX_DID_LOG_ENTRIES {
        return Err(format!("more than {MAX_DID_LOG_ENTRIES} entries"));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before 1970")?
        .as_secs() as i64;
    let log = verify_did_log(did, jsonl, None, now).map_err(|e| e.to_string())?;
    if log.is_deactivated() {
        return Err(format!("DID '{did}' is deactivated"));
    }
    // A portable log verifies for every DID it has ever carried. Only the current one is live.
    let current = log.latest_document().get("id").and_then(|v| v.as_str());
    if current != Some(did) {
        return Err(format!(
            "DID '{did}' has moved to '{}'",
            current.unwrap_or("")
        ));
    }
    Ok(log)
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
mod tests {
    use super::*;
    use crate::webvh::sha256_multihash_b58;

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
}
