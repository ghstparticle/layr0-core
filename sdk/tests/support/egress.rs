//! Stand-ins for private DNS, an egress gateway, and an HTTPS proxy. Included with `#[path]` by
//! the unit tests of `layr0-sdk` and `layr0`, whose resolvers and TLS clients consult it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use rustls::SupportedProtocolVersion;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

#[path = "test_ca.rs"]
mod test_ca;
use test_ca::TestCa;

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// The one authority that TLS clients under test trust besides the WebPKI roots.
static CA: LazyLock<TestCa> = LazyLock::new(TestCa::new);

pub(crate) fn trust_test_ca(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder.add_root_certificate(reqwest::Certificate::from_der(&CA.cert).unwrap())
}

/// Used by the WebSocket client, which only `layr0` has.
#[allow(dead_code)]
pub(crate) fn add_test_ca(roots: &mut rustls::RootCertStore) {
    roots.add(CA.cert.clone()).unwrap();
}

/// The answer for `<kind>.dns.example.com`, also with an attacker's prefix or suffix.
pub(crate) fn fake_dns(host: &str) -> Option<IpAddr> {
    let host = host.trim_end_matches('.');
    let host = host.strip_suffix(".evil.test").unwrap_or(host);
    let host = host.strip_prefix("evil-").unwrap_or(host);
    let ip = match host.strip_suffix(".dns.example.com")? {
        "rfc1918" => "10.0.0.1",
        "cgnat" => "100.64.0.1",
        "ula" => "fd12:3456:789a::1",
        "loopback" => "127.0.0.1",
        "metadata" => "169.254.169.254",
        "link-local" => "fe80::1",
        _ => return None,
    };
    Some(ip.parse().unwrap())
}

/// Dial this machine in place of a private address, after the address was permitted.
pub(crate) fn stand_in(host: &str, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if fake_dns(host).is_none() {
        return addrs;
    }
    addrs
        .iter()
        .map(|a| SocketAddr::new(LOOPBACK, a.port()))
        .collect()
}

/// A TLS listener whose certificate names `cert_name`.
pub(crate) struct Gateway {
    pub listener: TcpListener,
    pub acceptor: TlsAcceptor,
    pub port: u16,
}

impl Gateway {
    pub async fn bind(cert_name: &str) -> Self {
        Self::bind_version(cert_name, &rustls::version::TLS13).await
    }

    pub async fn bind_version(cert_name: &str, version: &'static SupportedProtocolVersion) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let (cert, key) = CA.issue(cert_name);
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        Self {
            listener,
            acceptor: TlsAcceptor::from(Arc::new(config)),
            port,
        }
    }

    /// Give every HTTP request the same response. Returns the number of TCP connections so far.
    pub fn respond(self, response: String) -> Arc<AtomicUsize> {
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&connections);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = self.listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let Ok(mut tls) = self.acceptor.accept(tcp).await else {
                    continue;
                };
                let _ = tls.read(&mut [0u8; 4096]).await;
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            }
        });
        connections
    }
}

pub(crate) fn ok_response(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

pub(crate) const REDIRECT: &str = "HTTP/1.1 302 Found\r\nLocation: https://rfc1918.dns.example.com/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// A `CONNECT` proxy that sends every tunnel to one local port.
pub(crate) struct ConnectProxy {
    pub url: String,
    targets: Arc<Mutex<Vec<String>>>,
}

impl ConnectProxy {
    pub async fn start(port: u16) -> Self {
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let targets = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&targets);
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(byte) = client.read_u8().await else {
                        break;
                    };
                    head.push(byte);
                }
                let line = String::from_utf8_lossy(&head);
                let line = line.lines().next().unwrap_or_default().to_string();
                seen.lock().unwrap().push(line);
                tokio::spawn(async move {
                    let mut upstream = TcpStream::connect((LOOPBACK, port)).await.unwrap();
                    let _ = client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        Self { url, targets }
    }

    /// The request line of every connection.
    pub fn requests(&self) -> Vec<String> {
        self.targets.lock().unwrap().clone()
    }
}
