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

use ed25519_dalek::{Signer, SigningKey};
use layr0_sdk::{install_pq_tls_provider, pq_tls_client_config};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{NamedGroup, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

// --- Minimal DER encoder for an ephemeral self-signed Ed25519 X.509 v3 cert ---

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // zero unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

/// Generate an ephemeral Ed25519 root CA + leaf certificate for `localhost`
/// (with Subject Alternative Name `DNS:localhost`) and the leaf PKCS#8 v1 key.
fn ephemeral_localhost_ed25519_cert() -> (
    CertificateDer<'static>,
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
) {
    let ca_key = SigningKey::generate(&mut rand::rngs::OsRng);
    let leaf_key = SigningKey::generate(&mut rand::rngs::OsRng);

    // OID 1.3.101.112 (id-Ed25519)
    let ed25519_oid = der_tlv(0x06, &[0x2B, 0x65, 0x70]);
    let alg_id = der_seq(&[&ed25519_oid]);

    // PKCS#8 v1 PrivateKeyInfo for leaf key
    let version_0 = der_tlv(0x02, &[0x00]);
    let inner_seed = der_tlv(0x04, &leaf_key.to_bytes());
    let pkcs8_key_octet = der_tlv(0x04, &inner_seed);
    let pkcs8_der = der_seq(&[&version_0, &alg_id, &pkcs8_key_octet]);

    let make_name = |cn: &[u8]| {
        let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let cn_val = der_tlv(0x0C, cn);
        let atv = der_seq(&[&cn_oid, &cn_val]);
        let rdn = der_tlv(0x31, &atv);
        der_seq(&[&rdn])
    };
    let ca_name = make_name(b"layr0-test-ca");
    let leaf_name = make_name(b"localhost");

    let x509_v3 = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
    let not_before = der_tlv(0x18, b"20200101000000Z");
    let not_after = der_tlv(0x18, b"20991231235959Z");
    let validity = der_seq(&[&not_before, &not_after]);

    // 1. Self-signed CA certificate (BasicConstraints CA=true)
    let ca_serial = der_tlv(0x02, &[0x01]);
    let ca_spki = der_seq(&[&alg_id, &der_bit_string(&ca_key.verifying_key().to_bytes())]);
    let bc_oid = der_tlv(0x06, &[0x55, 0x1D, 0x13]);
    let bc_crit = der_tlv(0x01, &[0xFF]);
    let bc_true_val = der_tlv(0x04, &der_seq(&[&der_tlv(0x01, &[0xFF])]));
    let ca_bc_ext = der_seq(&[&bc_oid, &bc_crit, &bc_true_val]);
    let ca_exts = der_tlv(0xA3, &der_seq(&[&ca_bc_ext]));
    let ca_tbs = der_seq(&[
        &x509_v3, &ca_serial, &alg_id, &ca_name, &validity, &ca_name, &ca_spki, &ca_exts,
    ]);
    let ca_sig = ca_key.sign(&ca_tbs);
    let ca_cert = CertificateDer::from(der_seq(&[
        &ca_tbs,
        &alg_id,
        &der_bit_string(&ca_sig.to_bytes()),
    ]));

    // 2. End-entity leaf certificate signed by CA (BasicConstraints CA=false, SAN=DNS:localhost)
    let leaf_serial = der_tlv(0x02, &[0x02]);
    let leaf_spki = der_seq(&[
        &alg_id,
        &der_bit_string(&leaf_key.verifying_key().to_bytes()),
    ]);
    let bc_false_val = der_tlv(0x04, &der_seq(&[])); // default cA=FALSE
    let leaf_bc_ext = der_seq(&[&bc_oid, &bc_crit, &bc_false_val]);
    let san_oid = der_tlv(0x06, &[0x55, 0x1D, 0x11]);
    let dns_localhost = der_tlv(0x82, b"localhost");
    let san_val = der_tlv(0x04, &der_seq(&[&dns_localhost]));
    let san_ext = der_seq(&[&san_oid, &san_val]);
    let leaf_exts = der_tlv(0xA3, &der_seq(&[&leaf_bc_ext, &san_ext]));
    let leaf_tbs = der_seq(&[
        &x509_v3,
        &leaf_serial,
        &alg_id,
        &ca_name,
        &validity,
        &leaf_name,
        &leaf_spki,
        &leaf_exts,
    ]);
    let leaf_sig = ca_key.sign(&leaf_tbs);
    let leaf_cert = CertificateDer::from(der_seq(&[
        &leaf_tbs,
        &alg_id,
        &der_bit_string(&leaf_sig.to_bytes()),
    ]));

    (
        ca_cert,
        leaf_cert,
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der)),
    )
}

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
    let (ca_cert, leaf_cert, key) = ephemeral_localhost_ed25519_cert();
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
    let (ca_cert, leaf_cert, key) = ephemeral_localhost_ed25519_cert();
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
