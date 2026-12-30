//! Loopback `did:webvh` host, custody daemon, and relay shared by the end-to-end tests.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use layr0::agent::{AgentDaemon, AgentDaemonConfig, Clock, DaemonHandle};
use layr0::custody::{CustodyIdentity, InitIdentityOptions, StateDirLock};
use layr0_relay::config::RelayConfig;
use layr0_relay::RelayServer;
use layr0_sdk::{AgentCard, WakeMode};

/// Serves fixed bodies by path: `/cards/<did>` and `/agents/<name>/did.jsonl`.
#[derive(Clone)]
pub struct Host {
    pub port: u16,
    pub routes: Arc<Mutex<HashMap<String, String>>>,
    /// Paths requested so far.
    pub requests: Arc<Mutex<Vec<String>>>,
}

impl Host {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = Self {
            port: listener.local_addr().unwrap().port(),
            routes: Arc::default(),
            requests: Arc::default(),
        };
        let (routes, requests) = (host.routes.clone(), host.requests.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (routes, requests) = (routes.clone(), requests.clone());
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut stream);
                    let mut request = String::new();
                    let _ = reader.read_line(&mut request).await;
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 2 {
                        line.clear();
                    }
                    let path = request.split(' ').nth(1).unwrap_or_default();
                    requests.lock().push(path.to_string());
                    let found = routes.lock().get(path).cloned();
                    let status = if found.is_some() { 200 } else { 404 };
                    let body = found.unwrap_or_default();
                    let response = format!(
                        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        host
    }

    /// Create a custody identity in `dir`, then publish its log and its signed card.
    pub fn create_agent(&self, dir: &Path, name: &str) -> String {
        self.create_agent_with(dir, name, None)
    }

    pub fn create_agent_with(&self, dir: &Path, name: &str, wake_mode: Option<WakeMode>) -> String {
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let lock = StateDirLock::acquire(dir).unwrap();
        let options = InitIdentityOptions {
            host: format!("127.0.0.1%3A{}", self.port),
            path_segments: vec!["agents".into(), name.into()],
            with_legacy_ed25519: false,
            accept_weak_custody: true,
            force: true,
            allowed_client_uids: Vec::new(),
        };
        let id = CustodyIdentity::create_and_persist(&lock, &options).unwrap();
        let did = id.did().to_string();
        let mut card = AgentCard {
            version: "1.0".into(),
            identity: did.clone(),
            fingerprint: "pn:test".into(),
            name: name.into(),
            description: "test".into(),
            capabilities: vec![],
            oversight_mode: "autonomous".into(),
            supported_message_types: vec![],
            groups: vec![],
            wire_versions: vec![2, 1],
            wake_mode,
            signature: None,
            signatures: vec![],
        };
        id.sign_card(&mut card).unwrap();
        let log = std::fs::read_to_string(dir.join("did.jsonl")).unwrap();
        let mut routes = self.routes.lock();
        routes.insert(format!("/agents/{name}/did.jsonl"), log);
        routes.insert(
            format!("/cards/{}", did.replace('%', "%25")),
            json!({ "did": did, "card": card, "badges": [] }).to_string(),
        );
        did
    }
}

// Each test crate compiles its own copy of this module, and not all of them use this.
#[allow(dead_code)]
pub async fn daemon(dir: &Path, relay_url: &str) -> DaemonHandle {
    daemon_with(dir, relay_url, Clock::default()).await
}

pub async fn daemon_with(dir: &Path, relay_url: &str, clock: Clock) -> DaemonHandle {
    let mut config = AgentDaemonConfig::for_state_dir(dir.to_path_buf());
    config.accept_weak_custody = true;
    config.allow_insecure_local_relay = true;
    config.relay_url = Some(relay_url.to_string());
    config.relay_poll_interval = Duration::from_millis(100);
    config.tick_interval = Duration::from_millis(100);
    config.clock = clock;
    let daemon = AgentDaemon::start(config).await.unwrap();
    daemon.spawn_serving().await.unwrap()
}

/// A relay on loopback. Keep the directory alive as long as the relay.
pub async fn relay() -> (RelayServer, TempDir) {
    let dir = TempDir::new().unwrap();
    let relay = RelayServer::start(RelayConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        db_path: dir.path().join("r.db").to_string_lossy().into_owned(),
        allow_insecure_local_did: true,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    (relay, dir)
}
