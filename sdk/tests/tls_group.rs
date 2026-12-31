//! PQ TLS negotiated key-exchange group verification (U5, R6, KTD12).
//!
//! Verifies against local `rustls` TLS 1.3 servers (with ephemeral runtime-
//! generated self-signed Ed25519 certificates — no static keys committed) that:
//! 1. The SDK client completes a handshake with a server offering ONLY
//!    `X25519MLKEM768`.
//! 2. Against a server offering both `X25519MLKEM768` and classical `X25519`,
//!    the negotiated group reported by the client connection is
//!    `NamedGroup::X25519MLKEM768`.
//! 3. `reqwest::Client` using the installed default provider negotiates
//!    `X25519MLKEM768` over HTTPS against an `X25519MLKEM768`-only server.

use std::sync::Arc;

use layr0_sdk::{install_pq_tls_provider, pq_tls_client_config};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{NamedGroup, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[path = "support/test_ca.rs"]
mod test_ca;
use test_ca::TestCa;

fn server_config_with_groups(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> Arc<ServerConfig> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = kx_groups;
    let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 supported")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("valid ephemeral Ed25519 cert");
    Arc::new(cfg)
}

#[tokio::test]
async fn sdk_client_handshakes_with_x25519mlkem768_only_server() {
    install_pq_tls_provider();
    let ca = TestCa::new();
    let ca_cert = ca.cert.clone();
    let (leaf_cert, key) = ca.issue("localhost");
    let server_cfg =
        server_config_with_groups(leaf_cert, key, vec![aws_lc_rs::kx_group::X25519MLKEM768]);
    let acceptor = TlsAcceptor::from(server_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Handle two connections: (1) direct rustls SDK ClientConfig, (2) reqwest HTTPS GET.
    let server_task = tokio::spawn(async move {
        // Connection 1: raw TLS stream verifying negotiated group.
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let server_group = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name();
        assert_eq!(server_group, NamedGroup::X25519MLKEM768);
        tls.write_all(b"pq-ok").await.unwrap();
        tls.shutdown().await.unwrap();

        // Connection 2: reqwest HTTP/1.1 GET over TLS 1.3 X25519MLKEM768-only server.
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let server_group2 = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name();
        assert_eq!(server_group2, NamedGroup::X25519MLKEM768);
        let mut req_buf = [0u8; 1024];
        let _ = tls.read(&mut req_buf).await.unwrap();
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        tls.shutdown().await.unwrap();
    });

    // 1. Direct rustls client from SDK's pq_tls_client_config.
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.clone()).unwrap();
    let client_cfg = Arc::new(pq_tls_client_config(roots));
    let connector = TlsConnector::from(client_cfg);

    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("handshake with X25519MLKEM768-only server must succeed");
    let client_group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("negotiated group present")
        .name();
    assert_eq!(client_group, NamedGroup::X25519MLKEM768);
    let mut reply = Vec::new();
    tls.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"pq-ok");

    // 2. reqwest client using the process-installed aws-lc-rs PQ provider.
    let reqwest_cert = reqwest::Certificate::from_der(ca_cert.as_ref()).unwrap();
    let http = reqwest::Client::builder()
        .add_root_certificate(reqwest_cert)
        .resolve("localhost", addr)
        .build()
        .unwrap();
    let resp = http
        .get(format!("https://localhost:{}/health", addr.port()))
        .send()
        .await
        .expect("reqwest HTTPS GET against X25519MLKEM768-only server must succeed");
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "ok");

    server_task.await.unwrap();
}

#[tokio::test]
async fn sdk_client_negotiates_x25519mlkem768_against_dual_group_server() {
    install_pq_tls_provider();
    let ca = TestCa::new();
    let ca_cert = ca.cert.clone();
    let (leaf_cert, key) = ca.issue("localhost");
    // Place classical X25519 FIRST on the server so negotiating X25519MLKEM768
    // genuinely proves the SDK client prefers PQ over classical.
    let server_cfg = server_config_with_groups(
        leaf_cert,
        key,
        vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::X25519MLKEM768,
        ],
    );
    let acceptor = TlsAcceptor::from(server_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let group = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name();
        assert_eq!(group, NamedGroup::X25519MLKEM768);
        tls.shutdown().await.unwrap();
    });

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).unwrap();
    let connector = TlsConnector::from(Arc::new(pq_tls_client_config(roots)));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("handshake with dual-group server must succeed");

    let negotiated = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("negotiated group present")
        .name();
    assert_eq!(
        negotiated,
        NamedGroup::X25519MLKEM768,
        "SDK client must negotiate X25519MLKEM768 when server offers both PQ and classical"
    );

    server_task.await.unwrap();
}
