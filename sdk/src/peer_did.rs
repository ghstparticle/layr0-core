//! The one syntactic gate for peer DIDs supplied by callers, tools, and policy files.

use std::fmt;

use crate::webvh::ParsedWebvhDid;

/// Upper bound for a `did:webvh` identifier.
const MAX_WEBVH_DID_LEN: usize = 1024;
/// Upper bound for a `did:key` identifier. An ML-DSA-65 `did:key` is about 2,700 characters.
const MAX_DID_KEY_LEN: usize = 4096;
/// Shortest accepted `did:key` identifier, prefix included.
const MIN_DID_KEY_LEN: usize = 20;

/// A rejected peer DID. The message carries an escaped, truncated copy of the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidPeerDid(String);

impl InvalidPeerDid {
    fn new(did: &str, reason: &str) -> Self {
        // `escape_debug` keeps control characters out of logs and tool output.
        let shown: String = did.chars().take(50).flat_map(char::escape_debug).collect();
        Self(format!(
            "invalid DID format: {reason}; expected 'did:webvh:<scid>:<domain>[:<path>...]' or \
             'did:key:z...', got '{shown}'"
        ))
    }
}

impl fmt::Display for InvalidPeerDid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InvalidPeerDid {}

/// A syntactically valid `did:webvh` or `did:key` peer identifier.
///
/// Holding one proves syntax only. It says nothing about whether the DID exists, is active,
/// or belongs to the peer; that takes a verified log or a verified card.
///
/// Accepted forms:
/// - `did:webvh:<SCID>:<domain>[%3A<port>][:<path>...]`: at most 1,024 characters, a
///   sha2-256 multihash SCID, a DNS-style ASCII host, and path segments made of
///   `A-Z a-z 0-9 . - _` and percent-escapes of non-ASCII bytes. An escape that decodes to
///   ASCII (`%2e`, `%2f`, `%00`, ...) is rejected, as are empty, `.` and `..` segments.
/// - `did:key:z<base58btc>`: 20 to 4,096 characters. The key itself is not decoded here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPeerDid {
    did: String,
    webvh: Option<ParsedWebvhDid>,
}

impl ValidatedPeerDid {
    /// Validate `did` without trimming or normalizing it.
    pub fn parse(did: &str) -> Result<Self, InvalidPeerDid> {
        let webvh = if did.starts_with("did:webvh:") {
            Some(parse_webvh(did).map_err(|reason| InvalidPeerDid::new(did, reason))?)
        } else if let Some(encoded) = did.strip_prefix("did:key:z") {
            check_did_key(did, encoded).map_err(|reason| InvalidPeerDid::new(did, reason))?;
            None
        } else {
            return Err(InvalidPeerDid::new(did, "unsupported DID method"));
        };
        Ok(Self {
            did: did.to_string(),
            webvh,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.did
    }

    /// The parsed components when this is a `did:webvh`.
    pub fn as_webvh(&self) -> Option<&ParsedWebvhDid> {
        self.webvh.as_ref()
    }

    pub fn is_webvh(&self) -> bool {
        self.webvh.is_some()
    }
}

impl fmt::Display for ValidatedPeerDid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.did)
    }
}

fn check_did_key(did: &str, encoded: &str) -> Result<(), &'static str> {
    if !(MIN_DID_KEY_LEN..=MAX_DID_KEY_LEN).contains(&did.len()) {
        return Err("did:key length is out of range");
    }
    let base58 = |b: u8| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l');
    if !encoded.bytes().all(base58) {
        return Err("did:key is not base58btc");
    }
    Ok(())
}

fn parse_webvh(did: &str) -> Result<ParsedWebvhDid, &'static str> {
    if did.len() > MAX_WEBVH_DID_LEN {
        return Err("did:webvh is too long");
    }
    let parsed =
        ParsedWebvhDid::parse(did).map_err(|_| "did:webvh SCID, host, or path is malformed")?;
    check_host(&parsed.host_encoded)?;
    for segment in &parsed.path_segments {
        check_path_segment(segment)?;
    }
    Ok(parsed)
}

fn check_host(encoded: &str) -> Result<(), &'static str> {
    let lower = encoded.to_ascii_lowercase();
    let host = match lower.split_once("%3a") {
        Some((host, port)) => {
            let canonical = port
                .parse::<u16>()
                .is_ok_and(|p| p != 0 && p.to_string() == port);
            if !canonical {
                return Err("did:webvh port is invalid");
            }
            host
        }
        None => lower.as_str(),
    };
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if host.len() > 253 || !host.split('.').all(label_ok) {
        return Err("did:webvh host is invalid");
    }
    Ok(())
}

fn check_path_segment(segment: &str) -> Result<(), &'static str> {
    if segment.contains("..") {
        return Err("did:webvh path traversal is forbidden");
    }
    let mut bytes = segment.bytes();
    while let Some(b) = bytes.next() {
        let ok = match b {
            b'%' => {
                // A high nibble of 8 or more means the escape decodes to a non-ASCII byte.
                let high = bytes
                    .next()
                    .is_some_and(|h| matches!(h, b'8' | b'9' | b'a'..=b'f' | b'A'..=b'F'));
                high && bytes.next().is_some_and(|l| l.is_ascii_hexdigit())
            }
            _ => b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'),
        };
        if !ok {
            return Err("did:webvh path contains a forbidden character");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webvh::sha256_multihash_b58;

    fn webvh(rest: &str) -> String {
        format!("did:webvh:{}:{rest}", sha256_multihash_b58(b"peer"))
    }

    #[test]
    fn accepts_both_methods() {
        for did in [
            webvh("directory.example.com:agents:alice"),
            webvh("example.com"),
            webvh("127.0.0.1%3A8443:agents:alice_1.v2"),
            webvh("example.com:caf%C3%A9"),
            layr0_core::identity::SigningIdentity::generate().to_did_key(),
        ] {
            let parsed = ValidatedPeerDid::parse(&did).unwrap();
            assert_eq!(parsed.as_str(), did);
            assert_eq!(parsed.is_webvh(), did.starts_with("did:webvh:"));
        }
        let mldsa = layr0_core::identity::MlDsa65KeyPair::generate().unwrap();
        let did = format!("did:key:{}", mldsa.public_key().to_multibase());
        assert!(ValidatedPeerDid::parse(&did).is_ok(), "{} chars", did.len());
    }

    #[test]
    fn rejects_malformed_and_injected_dids() {
        let key = layr0_core::identity::SigningIdentity::generate().to_did_key();
        let bad = [
            String::new(),
            "did:web:example.com".into(),
            "did:webvh:".into(),
            "did:webvh:notascid:example.com".into(),
            format!("did:webvh:{}", sha256_multihash_b58(b"peer")),
            webvh(""),
            webvh(":alice"),
            webvh("example.com:"),
            webvh("example.com::alice"),
            webvh("example.com:.:alice"),
            webvh("example.com:..:alice"),
            webvh("example.com:a..b"),
            webvh("example.com:%2e%2e:alice"),
            webvh("example.com:a%2Fb"),
            webvh("example.com:a%5cb"),
            webvh("example.com:a%00b"),
            webvh("example.com:a%25b"),
            webvh("example.com:a%"),
            webvh("example.com:a%C"),
            webvh("example.com:a%zz"),
            webvh("example.com:a/b"),
            webvh("example.com:a\\b"),
            webvh("example.com:alice?x=1"),
            webvh("example.com:alice#key"),
            webvh("example.com:alice bob"),
            webvh("example.com:alice\n"),
            webvh("example.com:alice\0"),
            webvh("example.com:al\u{200b}ice"),
            webvh("user@example.com:alice"),
            webvh("user%40example.com:alice"),
            webvh("example.com%3A0:alice"),
            webvh("example.com%3A99999:alice"),
            webvh("example.com%3A+80:alice"),
            webvh("example.com%3A80%3A81:alice"),
            webvh("example..com:alice"),
            webvh("example.com.:alice"),
            webvh("-example.com:alice"),
            webvh("ex\u{e4}mple.com:alice"),
            webvh(&format!("example.com:{}", "a".repeat(1024))),
            format!(" {}", webvh("example.com")),
            format!("{} ", webvh("example.com")),
            webvh("example.com").replace("did:webvh", "DID:webvh"),
            "did:key:z".into(),
            "did:key:zshort".into(),
            key.replacen("key:z", "key:x", 1),
            format!("{key}#frag"),
            format!("{key}\n"),
            format!("{key}0"),
            format!("did:key:z{}", "a".repeat(5000)),
        ];
        for did in bad {
            let err = ValidatedPeerDid::parse(&did).expect_err(&did).to_string();
            assert!(err.starts_with("invalid DID format"), "{err}");
            assert!(!err.chars().any(char::is_control), "{err:?}");
        }
    }

    #[test]
    fn multibyte_input_is_truncated_without_panicking() {
        let did = "\u{1f980}".repeat(80);
        assert!(ValidatedPeerDid::parse(&did).is_err());
    }
}
