//! The relay's HTTP and WebSocket clients with `allow_private_dns_endpoints` and `https_proxy`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use layr0_sdk::egress::EgressPolicy;
use tokio::sync::{watch, RwLock};

use super::*;
use crate::agent::relay_ws::{run_ws_session, WsSessionHooks, WsSessionOutcome};
use crate::agent::socket::PeerCredentials;
use crate::agent::{AgentDaemon, AgentDaemonConfig, AgentResponse};
use crate::custody::{InitIdentityOptions, StateDirLock};

#[path = "../../../../sdk/tests/support/egress.rs"]
mod support;
pub(crate) use support::{add_test_ca, fake_dns, stand_in, trust_test_ca};
use support::{ok_response, ConnectProxy, Gateway, REDIRECT};

const HEALTHY: &str = "{\"status\":\"ok\"}";

fn listed(host: &str, port: u16, proxy: Option<&str>) -> EgressPolicy {
    EgressPolicy::new(&[format!("{host}:{port}")], proxy).unwrap()
}

async fn connect(host: &str, port: u16, egress: &EgressPolicy) -> Result<(), RelayClientError> {
    DaemonRelayClient::connect(&format!("https://{host}:{port}"), false, egress)
        .await
        .map(|_| ())
}

#[tokio::test]
async fn a_relay_at_a_private_address_needs_the_opt_in() {
    for host in [
        "rfc1918.dns.example.com",
        "cgnat.dns.example.com",
        "ula.dns.example.com",
    ] {
        let gateway = Gateway::bind(host).await;
        let port = gateway.port;
        let connections = gateway.respond(ok_response(HEALTHY));

        for egress in [
            EgressPolicy::default(),
            listed("other.example.com", port, None),
            listed(host, 443, None),
        ] {
            let err = connect(host, port, &egress).await.unwrap_err();
            assert!(
                matches!(err, RelayClientError::SsrfBlocked(_)),
                "{host}: {err}"
            );
        }
        assert_eq!(connections.load(Ordering::SeqCst), 0);

        let egress = listed(host, port, None);
        connect(host, port, &egress).await.unwrap();
        // Hostnames are not case-sensitive, so this is the same relay.
        connect(&host.to_uppercase(), port, &egress).await.unwrap();
    }
}

#[tokio::test]
async fn local_metadata_and_lookalike_hosts_stay_blocked() {
    for host in [
        "loopback.dns.example.com",
        "metadata.dns.example.com",
        "link-local.dns.example.com",
    ] {
        for egress in [EgressPolicy::default(), listed(host, 443, None)] {
            let err = connect(host, 443, &egress).await.unwrap_err();
            assert!(
                matches!(err, RelayClientError::SsrfBlocked(_)),
                "{host}: {err}"
            );
        }
    }
    let proxy = ConnectProxy::start(1).await;
    for egress in [
        listed("rfc1918.dns.example.com", 443, None),
        listed("rfc1918.dns.example.com", 443, Some(&proxy.url)),
    ] {
        for host in [
            "evil-rfc1918.dns.example.com",
            "rfc1918.dns.example.com.evil.test",
            "rfc1918.dns.example.com.",
            "cgnat.dns.example.com",
            "10.0.0.1",
            "169.254.169.254",
        ] {
            let err = connect(host, 443, &egress).await.unwrap_err();
            assert!(
                matches!(err, RelayClientError::SsrfBlocked(_)),
                "{host}: {err}"
            );
        }
        let plaintext = DaemonRelayClient::connect("http://rfc1918.dns.example.com", true, &egress);
        assert!(matches!(
            plaintext.await,
            Err(RelayClientError::SsrfBlocked(_))
        ));
    }
    assert!(proxy.requests().is_empty());
}

#[tokio::test]
async fn a_listed_relay_still_needs_its_own_certificate_and_tls_1_3() {
    let host = "rfc1918.dns.example.com";
    for gateway in [
        Gateway::bind("other.dns.example.com").await,
        Gateway::bind_version(host, &rustls::version::TLS12).await,
    ] {
        let port = gateway.port;
        let connections = gateway.respond(ok_response(HEALTHY));
        let proxy = ConnectProxy::start(port).await;
        for proxy in [None, Some(proxy.url.as_str())] {
            let err = connect(host, port, &listed(host, port, proxy))
                .await
                .unwrap_err();
            assert!(matches!(err, RelayClientError::Transport(_)), "{err}");
        }
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn redirects_from_a_listed_relay_are_refused() {
    let host = "cgnat.dns.example.com";
    let gateway = Gateway::bind(host).await;
    let port = gateway.port;
    let connections = gateway.respond(REDIRECT.to_string());
    let proxy = ConnectProxy::start(port).await;
    for proxy in [None, Some(proxy.url.as_str())] {
        let err = connect(host, port, &listed(host, port, proxy))
            .await
            .unwrap_err();
        assert!(matches!(err, RelayClientError::SsrfBlocked(_)), "{err}");
    }
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_proxy_at_a_metadata_address_is_blocked_not_a_transport_error() {
    let identity = identity();
    let host = "relay.example.com";
    for proxy in ["metadata.dns.example.com", "link-local.dns.example.com"] {
        let egress = listed(host, 443, Some(&format!("http://{proxy}:3128")));
        let err = connect(host, 443, &egress).await.unwrap_err();
        assert!(
            matches!(err, RelayClientError::SsrfBlocked(_)),
            "{proxy}: {err}"
        );
        assert_eq!(err.daemon_error_code(), "ssrf_blocked");
        let reason = ws_connects(&identity, host, 443, &egress)
            .await
            .unwrap_err();
        assert!(reason.contains("SSRF policy"), "{reason}");
    }
    let egress = listed(host, 443, Some("http://proxy.invalid:3128"));
    let err = connect(host, 443, &egress).await.unwrap_err();
    assert!(matches!(err, RelayClientError::Transport(_)), "{err}");
    assert_eq!(err.daemon_error_code(), "relay_error");
}

#[tokio::test]
async fn the_proxy_carries_tls_to_a_listed_relay() {
    let host = "relay.example.com";
    let gateway = Gateway::bind(host).await;
    let port = gateway.port;
    gateway.respond(ok_response(HEALTHY));
    let proxy = ConnectProxy::start(port).await;
    connect(host, port, &listed(host, port, Some(&proxy.url)))
        .await
        .unwrap();
    assert_eq!(
        proxy.requests(),
        [format!("CONNECT {host}:{port} HTTP/1.1")]
    );
}

#[derive(Default)]
struct Connected(AtomicUsize);

impl WsSessionHooks for Connected {
    fn on_connected(&self, _: &str) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn on_connected_empty(&self, _: &str) {}
    fn on_push_wake(&self) {}
}

/// A state directory with a new identity.
fn state_dir() -> tempfile::TempDir {
    std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
    let dir = tempfile::TempDir::new().unwrap();
    let lock = StateDirLock::acquire(dir.path()).unwrap();
    let options = InitIdentityOptions {
        host: "example.test".to_string(),
        path_segments: vec!["agents".to_string(), "egress".to_string()],
        with_legacy_ed25519: false,
        accept_weak_custody: true,
        force: true,
        allowed_client_uids: Vec::new(),
    };
    CustodyIdentity::create_and_persist(&lock, &options).unwrap();
    dir
}

fn identity() -> RwLock<CustodyIdentity> {
    let dir = state_dir();
    let lock = StateDirLock::acquire(dir.path()).unwrap();
    RwLock::new(CustodyIdentity::load(&lock, true, &[]).unwrap())
}

async fn start_daemon(policy: &str) -> Result<(tempfile::TempDir, Arc<AgentDaemon>), String> {
    let dir = state_dir();
    std::fs::write(dir.path().join("policy.toml"), policy).unwrap();
    let mut config = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    config.accept_weak_custody = true;
    let daemon = AgentDaemon::start(config)
        .await
        .map_err(|e| e.to_string())?;
    Ok((dir, daemon))
}

#[tokio::test]
async fn the_daemon_reads_the_policy_file() {
    let host = "relay.example.com";
    let gateway = Gateway::bind(host).await;
    let port = gateway.port;
    gateway.respond(ok_response(HEALTHY));
    let proxy = ConnectProxy::start(port).await;
    let policy = format!(
        "peer_mode = \"open\"\n\
         allowed_relay_urls = [\"https://{host}:{port}\", \"https://rfc1918.dns.example.com\"]\n\
         allow_private_dns_endpoints = [\"{host}:{port}\"]\n\
         https_proxy = \"{}\"\n",
        proxy.url
    );
    let (_dir, daemon) = start_daemon(&policy).await.unwrap();
    let creds = PeerCredentials {
        pid: 1,
        uid: 1,
        gid: 1,
    };

    let answer = daemon
        .op_connect_relay(creds, format!("https://{host}:{port}"))
        .await;
    assert!(
        matches!(answer, AgentResponse::RelayConnected { .. }),
        "{answer:?}"
    );
    // Allowed as a relay, but not listed for private DNS.
    let answer = daemon
        .op_connect_relay(creds, "https://rfc1918.dns.example.com".to_string())
        .await;
    assert!(
        matches!(&answer, AgentResponse::Error { code, .. } if code == "ssrf_blocked"),
        "{answer:?}"
    );
    assert_eq!(proxy.requests().len(), 1);

    // Fetches of DID logs use it too: the listed host through the proxy, a peer's host never.
    // The SDK does not trust the test certificate here, so neither fetch succeeds.
    let scid = layr0_sdk::webvh::sha256_multihash_b58(b"egress");
    for (peer_host, tunnels) in [(host, 2), ("peer.invalid", 2)] {
        let did = format!("did:webvh:{scid}:{peer_host}%3A{port}:agents:a");
        assert!(daemon.fetch_verified_did_log(&did).await.is_err());
        assert_eq!(proxy.requests().len(), tunnels, "{peer_host}");
    }
}

#[tokio::test]
async fn the_daemon_refuses_to_start_with_invalid_settings() {
    for policy in [
        "allow_private_dns_endpoints = [\"*\"]\n",
        "allow_private_dns_endpoints = [\"10.0.0.1\"]\n",
        "https_proxy = \"http://proxy.corp.internal:3128\"\n",
    ] {
        let err = start_daemon(policy).await.err().expect(policy);
        assert!(err.contains("invalid policy.toml"), "{err}");
    }
}

/// Accept WebSockets and close each at once. Returns the number of TCP connections so far.
fn accept_websockets(gateway: Gateway) -> Arc<AtomicUsize> {
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = gateway.listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let Ok(tls) = gateway.acceptor.accept(tcp).await else {
                continue;
            };
            if let Ok(mut ws) = tokio_tungstenite::accept_async(tls).await {
                let _ = ws.close(None).await;
            }
        }
    });
    connections
}

/// Whether a WebSocket session with the relay got past the upgrade.
async fn ws_connects(
    identity: &RwLock<CustodyIdentity>,
    host: &str,
    port: u16,
    egress: &EgressPolicy,
) -> Result<(), String> {
    let (_stop, mut shutdown) = watch::channel(false);
    let (_change, mut relay_gen) = watch::channel(0);
    let hooks = Connected::default();
    let outcome = run_ws_session(
        &format!("https://{host}:{port}"),
        false,
        egress,
        Duration::from_secs(30),
        identity,
        &hooks,
        &mut shutdown,
        &mut relay_gen,
    )
    .await;
    match outcome {
        _ if hooks.0.load(Ordering::SeqCst) == 1 => Ok(()),
        WsSessionOutcome::Error { reason, .. } => Err(reason),
        _ => Err("ended without connecting".to_string()),
    }
}

#[tokio::test]
async fn the_websocket_follows_the_same_policy() {
    let identity = identity();
    let host = "cgnat.dns.example.com";
    let gateway = Gateway::bind(host).await;
    let port = gateway.port;
    let connections = accept_websockets(gateway);
    let proxy = ConnectProxy::start(port).await;

    let refused = |reason: String| assert!(reason.contains("SSRF policy"), "{reason}");
    refused(
        ws_connects(&identity, host, port, &EgressPolicy::default())
            .await
            .unwrap_err(),
    );
    let other = listed("rfc1918.dns.example.com", port, Some(&proxy.url));
    refused(
        ws_connects(&identity, host, port, &other)
            .await
            .unwrap_err(),
    );
    let metadata = "metadata.dns.example.com";
    refused(
        ws_connects(&identity, metadata, port, &listed(metadata, port, None))
            .await
            .unwrap_err(),
    );
    assert_eq!(connections.load(Ordering::SeqCst), 0);
    assert!(proxy.requests().is_empty());

    ws_connects(&identity, host, port, &listed(host, port, None))
        .await
        .unwrap();
    ws_connects(&identity, host, port, &listed(host, port, Some(&proxy.url)))
        .await
        .unwrap();
    assert_eq!(
        proxy.requests(),
        [format!("CONNECT {host}:{port} HTTP/1.1")]
    );
}

#[tokio::test]
async fn the_websocket_checks_the_certificate_of_a_listed_relay() {
    let identity = identity();
    let host = "rfc1918.dns.example.com";
    let gateway = Gateway::bind("other.dns.example.com").await;
    let port = gateway.port;
    accept_websockets(gateway);
    let proxy = ConnectProxy::start(port).await;
    for proxy in [None, Some(proxy.url.as_str())] {
        let reason = ws_connects(&identity, host, port, &listed(host, port, proxy))
            .await
            .unwrap_err();
        assert!(reason.contains("certificate"), "{reason}");
    }
}

#[tokio::test]
async fn the_websocket_does_not_follow_redirects() {
    let identity = identity();
    let host = "cgnat.dns.example.com";
    let gateway = Gateway::bind(host).await;
    let port = gateway.port;
    let connections = gateway.respond(REDIRECT.to_string());
    let proxy = ConnectProxy::start(port).await;
    for proxy in [None, Some(proxy.url.as_str())] {
        let reason = ws_connects(&identity, host, port, &listed(host, port, proxy))
            .await
            .unwrap_err();
        assert!(reason.contains("HTTP 302"), "{reason}");
    }
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    // The proxy was not asked for the redirect's target.
    assert_eq!(
        proxy.requests(),
        [format!("CONNECT {host}:{port} HTTP/1.1")]
    );
}

#[tokio::test]
async fn the_websocket_refuses_tls_1_2() {
    let identity = identity();
    let host = "rfc1918.dns.example.com";
    let gateway = Gateway::bind_version(host, &rustls::version::TLS12).await;
    let port = gateway.port;
    let connections = accept_websockets(gateway);
    let proxy = ConnectProxy::start(port).await;
    for proxy in [None, Some(proxy.url.as_str())] {
        let reason = ws_connects(&identity, host, port, &listed(host, port, proxy))
            .await
            .unwrap_err();
        assert!(reason.contains("ProtocolVersion"), "{reason}");
    }
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}
