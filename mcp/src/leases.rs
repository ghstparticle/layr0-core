//! Expiring peer leases: the `[peer_leases."<did>"]` tables of `<state_dir>/policy.toml`.
//!
//! ```toml
//! [peer_leases."did:webvh:<scid>:example.com:agents:bob"]
//! expires_at = "2027-01-28T12:00:00Z"
//! on_expiry = "deny"
//! ```
//!
//! `layr0 agent` enforces `"deny"` by refusing the peer, and this crate enforces both kinds by
//! withholding trust. `examples/orca-wake/layr0-orca-wake.py` parses the same tables and must
//! accept and refuse exactly the same text, so the accepted timestamp format is narrow on purpose.

use std::collections::BTreeMap;
use std::path::Path;

use chrono::{DateTime, SecondsFormat, Utc};
use layr0_sdk::egress::EgressPolicy;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::aliases::has_did_prefix;

/// Longest lease that can be granted: ten years.
pub const MAX_LEASE_SECS: u64 = 3650 * 86_400;

/// What happens to a peer once its lease has expired.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnExpiry {
    /// The peer may still exchange messages, but its trust level is `untrusted`.
    Demote,
    /// The peer is refused and its session is closed.
    #[default]
    Deny,
}

impl OnExpiry {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Demote => "demote",
            Self::Deny => "deny",
        }
    }
}

impl std::fmt::Display for OnExpiry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for OnExpiry {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text {
            "demote" => Ok(Self::Demote),
            "deny" => Ok(Self::Deny),
            _ => Err("must be \"demote\" or \"deny\"".to_string()),
        }
    }
}

/// A point in time in whole Unix seconds, written as `YYYY-MM-DDTHH:MM:SSZ`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp(pub i64);

impl std::fmt::Display for Timestamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match DateTime::<Utc>::from_timestamp(self.0, 0) {
            Some(time) => f.write_str(&time.to_rfc3339_opts(SecondsFormat::Secs, true)),
            None => write!(f, "{}", self.0),
        }
    }
}

impl std::str::FromStr for Timestamp {
    type Err = String;

    /// RFC 3339 with whole seconds and `Z` or a numeric offset. Leap seconds are refused, because
    /// Python's `datetime` cannot represent them.
    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || {
            "must be an RFC 3339 time with whole seconds, such as 2027-01-28T12:00:00Z".to_string()
        };
        let bytes = text.as_bytes();
        let shape = |pattern: &[u8], bytes: &[u8]| {
            pattern.len() == bytes.len()
                && pattern.iter().zip(bytes).all(|(p, b)| match p {
                    b'0' => b.is_ascii_digit(),
                    b'+' => matches!(b, b'+' | b'-'),
                    _ => p == b,
                })
        };
        if !shape(b"0000-00-00T00:00:00Z", bytes) && !shape(b"0000-00-00T00:00:00+00:00", bytes) {
            return Err(bad());
        }
        // The text is ASCII from here on, so byte offsets are character offsets.
        if &text[..4] < "1970" || &text[17..19] == "60" {
            return Err(bad());
        }
        if text.len() > 20 && (&text[20..22] > "23" || &text[23..25] > "59") {
            return Err(bad());
        }
        DateTime::parse_from_rfc3339(text)
            .map(|time| Self(time.timestamp()))
            .map_err(|_| bad())
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(|e| serde::de::Error::custom(format!("expires_at {e}")))
    }
}

/// One `[peer_leases."<did>"]` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerLease {
    pub expires_at: Timestamp,
    #[serde(default)]
    pub on_expiry: OnExpiry,
}

impl PeerLease {
    pub fn is_expired(&self, now: i64) -> bool {
        now >= self.expires_at.0
    }
}

/// Leases by peer DID.
pub type PeerLeases = BTreeMap<String, PeerLease>;

/// Parse a duration such as `90s`, `30m`, `24h`, `30d`, or `2w` into seconds.
pub fn parse_duration_secs(text: &str) -> Result<u64, String> {
    let bad = || "must be a whole number and a unit: s, m, h, d or w (for example 30d)".to_string();
    let unit = match text.as_bytes().last() {
        Some(b's') => 1,
        Some(b'm') => 60,
        Some(b'h') => 3_600,
        Some(b'd') => 86_400,
        Some(b'w') => 7 * 86_400,
        _ => return Err(bad()),
    };
    let digits = &text[..text.len() - 1];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let secs = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .filter(|secs| *secs <= MAX_LEASE_SECS)
        .ok_or("must not be longer than 3650d")?;
    if secs == 0 {
        return Err("must be longer than zero".to_string());
    }
    Ok(secs)
}

/// Who may exchange messages with this daemon (`peer_mode` in `policy.toml`).
///
/// Any other string fails to parse, so a typo stops the daemon instead of opening it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerMode {
    /// Every peer DID is admitted. `allowed_peers` must be empty.
    Open,
    /// Only DIDs in `allowed_peers` are admitted. An empty list admits nobody.
    Allowlist,
}

impl PeerMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Allowlist => "allowlist",
        }
    }
}

impl std::fmt::Display for PeerMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Refuse peer settings that would silently have no effect.
pub fn check_peer_settings(
    peer_mode: PeerMode,
    allowed_peers: &[String],
    peer_leases: &PeerLeases,
) -> Result<(), String> {
    if peer_mode == PeerMode::Open && !allowed_peers.is_empty() {
        return Err(
            "peer_mode = \"open\" admits every peer, but allowed_peers is not empty; set \
             peer_mode = \"allowlist\" to enforce the list, or empty allowed_peers"
                .to_string(),
        );
    }
    if allowed_peers.iter().any(|did| did.trim().is_empty()) {
        return Err("allowed_peers has an empty entry".to_string());
    }
    if let Some(key) = peer_leases.keys().find(|key| !has_did_prefix(key)) {
        return Err(format!("peer_leases.{key:?} is not a DID"));
    }
    Ok(())
}

/// The keys of `policy.toml` and their types, as in `PolicyConfig` of the `layr0` crate, which
/// this crate cannot depend on. A test there fails when a key is missing here.
#[derive(Default, Deserialize)]
#[serde(default)]
#[allow(dead_code)] // Most keys are read only to refuse a wrong type, as the daemon does.
struct PolicyFile {
    peer_mode: Option<PeerMode>,
    allowed_peers: Vec<String>,
    allowed_uids: Vec<u32>,
    allowed_gids: Vec<u32>,
    operator_uids: Vec<u32>,
    allowed_cmd_prefixes: Vec<String>,
    allowed_audiences: Vec<String>,
    max_ttl_secs: u64,
    bound_from: Option<String>,
    allowed_mailboxes: Vec<String>,
    multimail_service_did: Option<String>,
    allowed_http_hosts: Vec<String>,
    allowed_relay_urls: Vec<String>,
    allow_private_dns_endpoints: Vec<String>,
    https_proxy: Option<String>,
    approval_timeout_secs: u64,
    allow_sealed_fallback: bool,
    trusted_owner_roots: Vec<String>,
    allow_inline_did_logs: bool,
    peer_leases: PeerLeases,
}

/// Read the leases from `policy.toml` text, refusing every text that `layr0 agent` refuses.
fn parse_leases(text: &str) -> Result<PeerLeases, String> {
    let policy: PolicyFile = toml::from_str(text).map_err(|e| e.to_string())?;
    // Without `peer_mode`, a list with entries is an allowlist.
    let peer_mode = policy.peer_mode.unwrap_or(PeerMode::Allowlist);
    check_peer_settings(peer_mode, &policy.allowed_peers, &policy.peer_leases)?;
    Ok(policy.peer_leases)
}

/// Read `allow_private_dns_endpoints` and `https_proxy` from `<state_dir>/policy.toml`.
///
/// Without a file that can be read and that is valid, no endpoint is trusted.
pub fn load_egress_policy(state_dir: &Path) -> EgressPolicy {
    let path = state_dir.join("policy.toml");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return EgressPolicy::default();
    };
    toml::from_str::<PolicyFile>(&text)
        .map_err(|e| e.message().to_string())
        .and_then(|p| EgressPolicy::new(&p.allow_private_dns_endpoints, p.https_proxy.as_deref()))
        .unwrap_or_else(|e| {
            tracing::warn!(path = %path.display(), error = %e, "ignoring invalid egress settings");
            EgressPolicy::default()
        })
}

/// Whether an expired lease in `<state_dir>/policy.toml` withholds trust from `did`.
///
/// Read from disk on every call, so expiry and renewal need no restart. A `policy.toml` that
/// cannot be read, or that `layr0 agent` would refuse, withholds trust.
pub fn lease_withholds_trust(state_dir: &Path, did: &str, now: i64) -> bool {
    match std::fs::read_to_string(state_dir.join("policy.toml")) {
        Ok(text) => parse_leases(&text).map_or(true, |leases| {
            leases.get(did).is_some_and(|l| l.is_expired(now))
        }),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_accept_one_narrow_format() {
        let noon = "2027-01-28T12:00:00Z".parse::<Timestamp>().unwrap();
        assert_eq!(noon.to_string(), "2027-01-28T12:00:00Z");
        assert_eq!("2027-01-28T14:00:00+02:00".parse(), Ok(noon));
        for text in [
            "",
            "2027-01-28",
            "2027-01-28T12:00:00",
            "2027-01-28 12:00:00Z",
            "2027-01-28t12:00:00z",
            "2027-01-28T12:00:00.5Z",
            "2027-02-30T12:00:00Z",
            "2027-01-28T24:00:00Z",
            "2027-01-28T12:00:60Z",
            "2027-01-28T12:00:00+24:00",
            "2027-01-28T12:00:00+02:60",
            "1969-12-31T23:59:59Z",
            "２027-01-28T12:00:00Z",
        ] {
            assert!(text.parse::<Timestamp>().is_err(), "{text}");
        }
    }

    #[test]
    fn durations_need_a_unit_and_stay_in_bounds() {
        assert_eq!(parse_duration_secs("30m"), Ok(1_800));
        assert_eq!(parse_duration_secs("24h"), Ok(86_400));
        assert_eq!(parse_duration_secs("30d"), Ok(2_592_000));
        assert_eq!(parse_duration_secs("2w"), Ok(1_209_600));
        for text in [
            "", "d", "30", "0d", "-1d", "+1d", "1.5h", "3651d", "1 d", "1é",
        ] {
            assert!(parse_duration_secs(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_lease_ends_at_its_expiry_second() {
        let lease = PeerLease {
            expires_at: Timestamp(100),
            on_expiry: OnExpiry::Demote,
        };
        assert!(!lease.is_expired(99));
        assert!(lease.is_expired(100));
    }

    /// `layr0 agent` and the wake script run the same file; see its `about`.
    #[test]
    fn policy_vectors_withhold_trust_like_the_daemon() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/orca-wake/policy_vectors.json");
        let vectors: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let peer = vectors["peer"].as_str().unwrap();
        let now = vectors["now"].as_i64().unwrap();
        let dir = std::env::temp_dir().join(format!("layr0-leases-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        for case in vectors["cases"].as_array().unwrap() {
            let text = case["toml"].as_str().unwrap().replace("PEER", peer);
            std::fs::write(dir.join("policy.toml"), text).unwrap();
            let withheld = case["trust_withheld"].as_bool().expect("trust_withheld");
            assert_eq!(
                lease_withholds_trust(&dir, peer, now),
                withheld,
                "{}",
                case["name"]
            );
            assert!(withheld || !case["admitted"].is_null(), "{}", case["name"]);
        }
        std::fs::write(dir.join("policy.toml"), [0xff]).unwrap();
        assert!(lease_withholds_trust(&dir, peer, now));
        std::fs::remove_file(dir.join("policy.toml")).unwrap();
        assert!(!lease_withholds_trust(&dir, peer, now));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn egress_settings_need_a_valid_file() {
        let dir = std::env::temp_dir().join(format!("layr0-egress-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_egress_policy(&dir), EgressPolicy::default());
        for text in [
            "",
            "allow_private_dns_endpoints = [\"*\"]",
            "allow_private_dns_endpoints = [\"relay.example.com\", \"*.example.com\"]",
            "allow_private_dns_endpoints = true",
            "allow_private_dns_endpoints = [\"relay.example.com\"]\nmax_ttl_secs = \"x\"",
            "https_proxy = \"http://proxy.corp.internal:3128\"",
        ] {
            std::fs::write(dir.join("policy.toml"), text).unwrap();
            assert_eq!(load_egress_policy(&dir), EgressPolicy::default(), "{text}");
        }
        let text = "allow_private_dns_endpoints = [\"relay.example.com\"]";
        std::fs::write(dir.join("policy.toml"), text).unwrap();
        let expected = EgressPolicy::new(&["relay.example.com".to_string()], None).unwrap();
        assert_eq!(load_egress_policy(&dir), expected);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
