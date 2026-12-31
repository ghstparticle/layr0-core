//! Operator opt-in for reaching configured endpoints through private DNS or an HTTPS proxy.
//!
//! Outbound fetches refuse every host that resolves to a non-public address. Some sandboxes and
//! corporate networks answer DNS for a public service, such as the relay, with the private
//! address of a transparent egress gateway, or only let traffic out through a proxy. An operator
//! can name those services in an [`EgressPolicy`].
//!
//! [`EgressPolicy::trust_for`] is the only way to get [`EndpointTrust::ConfiguredEgress`], and it
//! returns it only for a host and port the operator listed. Every other target, including any
//! other host that a peer's `did:webvh` names, is an [`EndpointTrust::UntrustedPeer`] and keeps
//! the public-address rule.
//!
//! The opt-in changes which addresses may be dialed. It never changes TLS: the certificate must
//! still chain to a public WebPKI root and match the endpoint's own hostname.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::webvh::fetch::{is_forbidden_hostname, is_globally_routable_ip};

/// Longest response head accepted from a proxy that answers `CONNECT`.
const MAX_CONNECT_RESPONSE_BYTES: usize = 8 * 1024;

/// Endpoints the operator trusts to resolve privately, and the proxy that reaches them.
///
/// The default lists nothing, which keeps every target on the public-address rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgressPolicy {
    endpoints: Vec<(String, u16)>,
    https_proxy: Option<HttpsProxy>,
}

impl EgressPolicy {
    /// Validate `allow_private_dns_endpoints` and `https_proxy` from `policy.toml`.
    ///
    /// Each endpoint is an exact `host` (port 443) or `host:port`. Wildcards, URLs, IP addresses,
    /// trailing dots and local names are errors, as is a proxy without any endpoint to use it.
    pub fn new(endpoints: &[String], https_proxy: Option<&str>) -> Result<Self, String> {
        let endpoints = endpoints
            .iter()
            .map(|entry| {
                parse_endpoint(entry)
                    .map_err(|e| format!("allow_private_dns_endpoints entry {entry:?} {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        // The value may hold a password by mistake, so the error does not repeat it.
        let https_proxy = https_proxy
            .map(HttpsProxy::parse)
            .transpose()
            .map_err(|e| format!("https_proxy {e}"))?;
        if https_proxy.is_some() && endpoints.is_empty() {
            return Err(
                "https_proxy is used only for allow_private_dns_endpoints, which is empty"
                    .to_string(),
            );
        }
        Ok(Self {
            endpoints,
            https_proxy,
        })
    }

    /// Classify a target by the exact host and port that will be dialed.
    pub fn trust_for(&self, host: &str, port: u16) -> EndpointTrust<'_> {
        let listed = self
            .endpoints
            .iter()
            .any(|(h, p)| *p == port && h.eq_ignore_ascii_case(host));
        if listed {
            EndpointTrust::ConfiguredEgress(ConfiguredEgress { policy: self })
        } else {
            EndpointTrust::UntrustedPeer
        }
    }
}

/// How far a target's DNS answers are trusted.
#[derive(Clone, Copy, Debug)]
pub enum EndpointTrust<'p> {
    /// Any host the operator did not list. Only public addresses may be dialed, directly.
    UntrustedPeer,
    /// A host and port the operator listed.
    ConfiguredEgress(ConfiguredEgress<'p>),
}

/// Proof that the operator listed an endpoint. Only [`EgressPolicy::trust_for`] creates it.
#[derive(Clone, Copy, Debug)]
pub struct ConfiguredEgress<'p> {
    policy: &'p EgressPolicy,
}

impl<'p> EndpointTrust<'p> {
    /// Whether a DNS answer for this target may be dialed.
    ///
    /// A configured endpoint may also resolve to RFC 1918, CGNAT, and IPv6 unique local
    /// addresses. Loopback, link-local, cloud metadata, multicast, and reserved addresses stay
    /// refused for every target.
    pub fn permits_ip(&self, ip: IpAddr) -> bool {
        is_globally_routable_ip(ip)
            || (matches!(self, Self::ConfiguredEgress(_)) && is_private_network_ip(ip))
    }

    /// The proxy to reach this target through. Always `None` for an untrusted target.
    pub fn https_proxy(&self) -> Option<&'p HttpsProxy> {
        match self {
            Self::UntrustedPeer => None,
            Self::ConfiguredEgress(configured) => configured.policy.https_proxy.as_ref(),
        }
    }
}

/// Why [`HttpsProxy::resolve`] gave no proxy to connect to.
///
/// Callers may treat an outage as temporary and use other key sources. They must not do that
/// for a refused address.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProxyResolveError {
    /// The proxy's name resolved to an address that is never dialed.
    #[error("{0}")]
    Blocked(String),
    /// The proxy's name could not be resolved.
    #[error("{0}")]
    Unavailable(String),
}

/// An HTTP proxy that tunnels TLS with `CONNECT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsProxy {
    /// Without the brackets of an IPv6 address.
    host: String,
    port: u16,
}

impl HttpsProxy {
    fn parse(raw: &str) -> Result<Self, String> {
        let url = reqwest::Url::parse(raw).map_err(|e| format!("is not a URL: {e}"))?;
        if url.scheme() != "http" {
            return Err("must be an http:// URL; TLS to the endpoint runs inside it".to_string());
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("must not contain credentials; they are not supported".to_string());
        }
        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err("must be only http://host:port".to_string());
        }
        let port = url.port_or_known_default().unwrap_or(80);
        if port == 0 {
            return Err("has an invalid port".to_string());
        }
        let host = url.host_str().ok_or("has no host")?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = host.parse() {
            if !is_proxy_ip(ip) {
                return Err(format!("must not be at {ip}"));
            }
        }
        Ok(Self {
            host: host.to_string(),
            port,
        })
    }

    /// Resolve the proxy once, so that every connection goes to the addresses checked here.
    ///
    /// The operator chose this host, so private and loopback addresses are fine. Link-local and
    /// metadata addresses are not. `lookup` is the caller's resolver; every answer is checked.
    pub async fn resolve<'a, F, Fut>(
        &'a self,
        timeout: Duration,
        lookup: F,
    ) -> Result<PinnedProxy, ProxyResolveError>
    where
        F: FnOnce(&'a str, u16) -> Fut,
        Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
    {
        let unavailable =
            |m: String| ProxyResolveError::Unavailable(format!("https_proxy DNS lookup {m}"));
        let addrs = tokio::time::timeout(timeout, lookup(&self.host, self.port))
            .await
            .map_err(|_| unavailable("timed out".to_string()))?
            .map_err(|e| unavailable(format!("failed: {e}")))?;
        if addrs.is_empty() {
            return Err(unavailable("returned no addresses".to_string()));
        }
        if let Some(addr) = addrs.iter().find(|a| !is_proxy_ip(a.ip())) {
            return Err(ProxyResolveError::Blocked(format!(
                "https_proxy resolved to {}",
                addr.ip()
            )));
        }
        Ok(PinnedProxy {
            proxy: self.clone(),
            addrs,
        })
    }
}

/// A proxy with its checked addresses.
#[derive(Clone, Debug)]
pub struct PinnedProxy {
    proxy: HttpsProxy,
    addrs: Vec<SocketAddr>,
}

impl PinnedProxy {
    /// Send every request of the client through this proxy, ignoring proxy variables in the
    /// environment. The proxy resolves the endpoint's name; TLS still ends at the endpoint.
    pub fn apply(
        &self,
        builder: reqwest::ClientBuilder,
    ) -> reqwest::Result<reqwest::ClientBuilder> {
        let HttpsProxy { host, port } = &self.proxy;
        let url = if host.contains(':') {
            format!("http://[{host}]:{port}")
        } else {
            format!("http://{host}:{port}")
        };
        Ok(builder
            .no_proxy()
            .proxy(reqwest::Proxy::all(url)?)
            .resolve_to_addrs(host, &self.addrs))
    }

    /// Open a `CONNECT` tunnel to `host:port`, for protocols other than plain HTTP requests.
    ///
    /// `host` must be a DNS name without a trailing dot, as every configured endpoint is.
    /// Anything else is refused before the proxy is dialed.
    pub async fn connect(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        if !is_dns_name(host) || port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid host or port for CONNECT",
            ));
        }
        let mut stream = TcpStream::connect(&self.addrs[..]).await?;
        let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;

        // Read byte by byte: whatever follows the blank line belongs to the tunnel.
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() == MAX_CONNECT_RESPONSE_BYTES {
                return Err(io::Error::other("proxy CONNECT response is too long"));
            }
            head.push(stream.read_u8().await?);
        }
        let status = connect_status(&head)
            .ok_or_else(|| io::Error::other("proxy sent a malformed CONNECT response"))?;
        if !(200..300).contains(&status) {
            return Err(io::Error::other(format!(
                "proxy refused CONNECT with HTTP {status}"
            )));
        }
        Ok(stream)
    }
}

/// The status code in the first line of a proxy's response head, if that line is well formed.
fn connect_status(head: &[u8]) -> Option<u16> {
    let line = std::str::from_utf8(head).ok()?.split("\r\n").next()?;
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))?;
    let code = rest.split(' ').next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok()
}

/// Whether `name` is dot-separated labels of ASCII letters, digits, and inner hyphens.
fn is_dns_name(name: &str) -> bool {
    name.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn parse_endpoint(entry: &str) -> Result<(String, u16), String> {
    let (name, port) = match entry.split_once(':') {
        // `u16::from_str` alone would accept a leading `+`.
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => {
            (name, port.parse().unwrap_or(0))
        }
        Some((name, _)) => (name, 0),
        None => (entry, 443),
    };
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-');
    if name.is_empty() || !name.bytes().all(plain) {
        return Err("must be an exact host or host:port, without a scheme or wildcard".to_string());
    }
    if port == 0 {
        return Err("has an invalid port".to_string());
    }
    if name.ends_with('.') {
        return Err("must not end the host with a dot".to_string());
    }
    if !is_dns_name(name) {
        return Err("has an empty label or one that starts or ends with a hyphen".to_string());
    }
    // Targets are compared as the URL parser spells them. It also turns numeric spellings such
    // as `0x7f.1` into the address they denote.
    let url = reqwest::Url::parse(&format!("https://{name}"))
        .map_err(|e| format!("is not a valid host: {e}"))?;
    let host = url.host_str().ok_or("has no host")?;
    if host.parse::<IpAddr>().is_ok() {
        return Err("must be a hostname, not an IP address".to_string());
    }
    if is_forbidden_hostname(host) {
        return Err("is a local or internal name, which cannot have a public certificate".into());
    }
    Ok((host.to_string(), port))
}

/// RFC 1918, CGNAT (RFC 6598), and IPv6 unique local (RFC 4193) addresses, except the ones cloud
/// providers use for instance metadata.
fn is_private_network_ip(ip: IpAddr) -> bool {
    let private = match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    };
    private && !is_metadata_ip(ip)
}

/// Metadata services outside the link-local ranges.
fn is_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets() == [100, 100, 100, 200],
        // fd00:ec2::/32 and fd20:ce::/32
        IpAddr::V6(v6) => matches!(v6.segments(), [0xfd00, 0x0ec2, ..] | [0xfd20, 0x00ce, ..]),
    }
}

fn is_proxy_ip(ip: IpAddr) -> bool {
    ip.is_loopback() || is_private_network_ip(ip) || is_globally_routable_ip(ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn policy(endpoints: &[&str], proxy: Option<&str>) -> Result<EgressPolicy, String> {
        let endpoints: Vec<String> = endpoints.iter().map(|e| e.to_string()).collect();
        EgressPolicy::new(&endpoints, proxy)
    }

    fn opted_in() -> EgressPolicy {
        policy(&["relay.example.com", "directory.example.com:8443"], None).unwrap()
    }

    const PRIVATE: [&str; 8] = [
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "100.64.0.10",
        "100.127.255.255",
        "fc00::1",
        "fd12:3456:789a::1",
    ];

    /// Refused for every target, listed or not.
    const NEVER: [&str; 21] = [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "169.254.0.1",
        "fe80::1",
        "fec0::1",
        "fd00:ec2::254",
        "fd20:ce::254",
        "100.100.100.200",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "240.0.0.1",
        "192.0.0.192",
        "198.18.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::a00:1",
        "2002:a00:1::1",
    ];

    fn never() -> impl Iterator<Item = IpAddr> {
        NEVER.iter().map(|ip| ip.parse().unwrap())
    }

    #[test]
    fn nothing_is_configured_by_default() {
        let strict = EgressPolicy::default();
        assert_eq!(policy(&[], None).unwrap(), strict);
        let trust = strict.trust_for("relay.example.com", 443);
        assert!(matches!(trust, EndpointTrust::UntrustedPeer));
        assert!(trust.https_proxy().is_none());
        for ip in PRIVATE.iter().map(|ip| ip.parse().unwrap()).chain(never()) {
            assert!(!trust.permits_ip(ip), "{ip}");
        }
        assert!(trust.permits_ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn a_listed_endpoint_may_resolve_privately_but_never_to_local_or_metadata_addresses() {
        let policy = opted_in();
        let trust = policy.trust_for("relay.example.com", 443);
        for ip in PRIVATE {
            assert!(trust.permits_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(trust.permits_ip("1.1.1.1".parse().unwrap()));
        for ip in never() {
            assert!(!trust.permits_ip(ip), "{ip}");
        }
    }

    #[test]
    fn only_the_exact_host_and_port_match() {
        let policy = opted_in();
        for (host, port) in [
            ("relay.example.com", 443),
            ("RELAY.Example.COM", 443),
            ("directory.example.com", 8443),
        ] {
            assert!(
                matches!(
                    policy.trust_for(host, port),
                    EndpointTrust::ConfiguredEgress(_)
                ),
                "{host}:{port}"
            );
        }
        for (host, port) in [
            ("evil-relay.example.com", 443),
            ("evil.relay.example.com", 443),
            ("relay.example.com.evil.test", 443),
            ("relay.example.com.", 443),
            ("relay.example.com..", 443),
            (".relay.example.com", 443),
            ("example.com", 443),
            ("relay.example.co", 443),
            ("relay-example.com", 443),
            ("relay.example.com", 8443),
            ("relay.example.com", 80),
            ("directory.example.com", 443),
            ("", 443),
        ] {
            let trust = policy.trust_for(host, port);
            assert!(
                matches!(trust, EndpointTrust::UntrustedPeer),
                "{host}:{port}"
            );
            assert!(!trust.permits_ip("10.0.0.1".parse().unwrap()));
        }
    }

    #[test]
    fn endpoints_must_be_exact_public_hostnames() {
        for entry in [
            "",
            "*",
            "*.example.com",
            "https://relay.example.com",
            "relay.example.com/",
            "relay.example.com/x",
            "relay.example.com:443/x",
            "relay.example.com:443?x",
            "relay.example.com:443#x",
            "relay.example.com:0",
            "relay.example.com:99999",
            "relay.example.com:x",
            "relay.example.com:",
            "relay.example.com:+443",
            "relay.example.com:-443",
            ".example.com",
            "relay..example.com",
            "-relay.example.com",
            "relay-.example.com",
            "relay.-example.com",
            "relay.example.com-",
            "user@relay.example.com",
            "relay.example.com:x@evil.test",
            "relay.example.com.",
            " relay.example.com",
            "rélay.example.com",
            "10.0.0.1",
            "0x7f.1",
            "2130706433",
            "[fc00::1]",
            "fc00::1",
            "localhost",
            "intranet",
            "relay.corp.internal",
            "printer.local",
            "metadata.google.internal",
        ] {
            assert!(policy(&[entry], None).is_err(), "{entry:?}");
        }
        assert_eq!(
            policy(&["Relay.Example.COM"], None),
            policy(&["relay.example.com:443"], None)
        );
    }

    #[test]
    fn the_proxy_must_be_a_plain_url_and_have_endpoints() {
        let with = |proxy| policy(&["relay.example.com"], Some(proxy));
        for proxy in [
            "",
            "proxy.corp.internal:3128",
            "https://proxy.corp.internal:3128",
            "socks5://proxy.corp.internal:1080",
            "http://proxy.corp.internal:3128/x",
            "http://proxy.corp.internal:3128?x",
            "http://169.254.169.254:80",
            "http://[fe80::1]:80",
            "http://[fd00:ec2::254]:80",
            "http://0.0.0.0:80",
            "http://proxy.corp.internal:0",
        ] {
            assert!(with(proxy).is_err(), "{proxy:?}");
        }
        let err = with("http://user:hunter2@proxy.corp.internal:3128").unwrap_err();
        assert!(!err.contains("hunter2"), "{err}");
        for proxy in [
            "http://proxy.corp.internal:3128",
            "http://100.64.0.10:3128",
            "http://127.0.0.1:3128",
            "http://[fc00::1]:3128",
        ] {
            assert!(with(proxy).is_ok(), "{proxy}");
        }
        assert!(policy(&[], Some("http://proxy.corp.internal:3128")).is_err());
    }

    #[test]
    fn only_a_listed_endpoint_uses_the_proxy() {
        let policy = policy(
            &["relay.example.com"],
            Some("http://proxy.corp.internal:3128"),
        )
        .unwrap();
        assert!(policy
            .trust_for("relay.example.com", 443)
            .https_proxy()
            .is_some());
        for (host, port) in [("evil-relay.example.com", 443), ("relay.example.com", 8443)] {
            assert!(policy.trust_for(host, port).https_proxy().is_none());
        }
    }

    async fn system_dns(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        Ok(tokio::net::lookup_host((host, port)).await?.collect())
    }

    #[tokio::test]
    async fn a_refused_proxy_address_differs_from_a_dns_outage() {
        let proxy = HttpsProxy::parse("http://proxy.example.com:3128").unwrap();
        let timeout = Duration::from_secs(5);
        let addr = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 3128);

        for ip in ["169.254.169.254", "fe80::1", "fd00:ec2::254", "0.0.0.0"] {
            // One bad answer is enough.
            let answer = vec![addr("10.0.0.1"), addr(ip)];
            let err = proxy.resolve(timeout, |_, _| async { Ok(answer) }).await;
            assert!(matches!(err, Err(ProxyResolveError::Blocked(_))), "{ip}");
        }
        let failed = proxy.resolve(timeout, |_, _| async { Err(io::Error::other("x")) });
        let empty = proxy.resolve(timeout, |_, _| async { Ok(Vec::new()) });
        let slow = proxy.resolve(Duration::ZERO, |_, _| std::future::pending());
        for result in [failed.await, empty.await, slow.await] {
            assert!(
                matches!(result, Err(ProxyResolveError::Unavailable(_))),
                "{result:?}"
            );
        }
    }

    /// Answer one `CONNECT` with `response` and return what the client sent.
    async fn tunnel(response: &'static [u8]) -> (io::Result<TcpStream>, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            // The client may hang up early on a bad answer.
            let _ = stream.write_all(response).await;
            String::from_utf8(request).unwrap()
        });
        let proxy = HttpsProxy::parse(&format!("http://{addr}")).unwrap();
        let pinned = proxy
            .resolve(Duration::from_secs(5), system_dns)
            .await
            .unwrap();
        let result = pinned.connect("relay.example.com", 443).await;
        (result, server.await.unwrap())
    }

    #[tokio::test]
    async fn connect_leaves_the_tunnel_bytes_unread() {
        let (stream, request) =
            tunnel(b"HTTP/1.1 200 Connection established\r\nVia: x\r\n\r\ntls").await;
        assert_eq!(
            request,
            "CONNECT relay.example.com:443 HTTP/1.1\r\nHost: relay.example.com:443\r\n\r\n"
        );
        let mut rest = String::new();
        stream.unwrap().read_to_string(&mut rest).await.unwrap();
        assert_eq!(rest, "tls");
    }

    #[tokio::test]
    async fn connect_refuses_an_invalid_target_without_dialing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy = HttpsProxy::parse(&format!("http://{addr}")).unwrap();
        let pinned = proxy
            .resolve(Duration::from_secs(5), system_dns)
            .await
            .unwrap();
        for (host, port) in [
            ("relay.example.com", 0),
            ("", 443),
            ("relay.example.com:443 HTTP/1.1\r\nX: y\r\n\r\n", 443),
            ("relay.example.com\r", 443),
            ("relay.example.com\n", 443),
            ("relay.example.com\0", 443),
            ("relay.example.com\t", 443),
            ("relay example.com", 443),
            ("relay.example.com/x", 443),
            ("user@relay.example.com", 443),
            ("relay.example.com?x", 443),
            ("relay.example.com#x", 443),
            ("relay.example.com:80", 443),
            ("relay..example.com", 443),
            ("r\u{e9}lay.example.com", 443),
        ] {
            let err = pinned.connect(host, port).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{host:?}:{port}");
        }
        let accepted = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(accepted.is_err(), "the proxy was dialed");
    }

    #[test]
    fn the_connect_status_comes_from_a_strict_first_line() {
        for (head, status) in [
            ("HTTP/1.1 200 Connection established\r\n\r\n", 200),
            ("HTTP/1.0 200 OK\r\nVia: x\r\n\r\n", 200),
            ("HTTP/1.1 200\r\n\r\n", 200),
            ("HTTP/1.1 204 \r\n\r\n", 204),
            ("HTTP/1.1 407 Denied\r\n\r\n", 407),
        ] {
            assert_eq!(connect_status(head.as_bytes()), Some(status), "{head:?}");
        }
        for head in [
            "HTTP/1.1\r\n200\r\n\r\n",
            "HTTP/1.99 200 OK\r\n\r\n",
            "HTTP/1.1  200 OK\r\n\r\n",
            "HTTP/1.1\t200 OK\r\n\r\n",
            "HTTP/1.1 +20 OK\r\n\r\n",
            "HTTP/1.1 0200 OK\r\n\r\n",
            "HTTP/1.1 20 OK\r\n\r\n",
            "HTTP/1.1 200\tOK\r\n\r\n",
            "HTTP/1.1 200\nOK\r\n\r\n",
            "HTTP/2 200 OK\r\n\r\n",
            "http/1.1 200 OK\r\n\r\n",
            " HTTP/1.1 200 OK\r\n\r\n",
            "\r\nHTTP/1.1 200 OK\r\n\r\n",
        ] {
            assert_eq!(connect_status(head.as_bytes()), None, "{head:?}");
        }
    }

    #[tokio::test]
    async fn connect_fails_on_any_other_answer() {
        static LONG: [u8; MAX_CONNECT_RESPONSE_BYTES + 1] = [b'x'; MAX_CONNECT_RESPONSE_BYTES + 1];
        for response in [
            &b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"[..],
            b"HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/\r\n\r\n",
            b"SSH-2.0 200\r\n\r\n",
            b"HTTP/1.1\r\n\r\n",
            b"HTTP/1.1\r\n200\r\n\r\n",
            b"HTTP/1.99 200 OK\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n",
            b"",
            &LONG,
        ] {
            let (result, _) = tunnel(response).await;
            assert!(result.is_err(), "{:?}", String::from_utf8_lossy(response));
        }
    }
}
