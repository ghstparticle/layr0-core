//! Loopback `did:webvh` host, custody daemon, and relay shared by the end-to-end tests.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use layr0::agent::{AgentDaemon, AgentDaemonConfig, Clock, DaemonHandle};
use layr0::custody::{CustodyIdentity, InitIdentityOptions, StateDirLock};
use layr0_core::identity::keypair::{IdentityKeypair, SigningIdentity};
use layr0_core::identity::MlDsa65KeyPair;
use layr0_relay::config::RelayConfig;
use layr0_relay::RelayServer;
use layr0_sdk::identity_v2::IdentityV2;
use layr0_sdk::webvh::{compute_jcs_entry_hash, PreRotatedUpdateKey};
use layr0_sdk::{AgentCard, WakeMode};

/// What the host does with a posted DID log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OnPost {
    /// Store it if it continues the stored one, as the directory does.
    #[default]
    Append,
    /// Answer 503 and store nothing.
    #[allow(dead_code)]
    Refuse,
    /// Store it, but answer 502.
    #[allow(dead_code)]
    LoseAnswer,
}

/// Serves bodies by path: `/cards/<did>` and `/agents/<name>/did.jsonl`.
#[derive(Clone)]
pub struct Host {
    pub port: u16,
    pub routes: Arc<Mutex<HashMap<String, String>>>,
    /// Paths requested so far.
    pub requests: Arc<Mutex<Vec<String>>>,
    /// Answer everything with 503.
    pub down: Arc<AtomicBool>,
    pub on_post: Arc<Mutex<OnPost>>,
}

impl Host {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = Self {
            port: listener.local_addr().unwrap().port(),
            routes: Arc::default(),
            requests: Arc::default(),
            down: Arc::default(),
            on_post: Arc::default(),
        };
        let this = host.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let host = this.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut stream);
                    let mut request = String::new();
                    let _ = reader.read_line(&mut request).await;
                    let mut line = String::new();
                    let mut length = 0;
                    while reader.read_line(&mut line).await.unwrap_or(0) > 2 {
                        if let Some((name, value)) = line.split_once(':') {
                            if name.eq_ignore_ascii_case("content-length") {
                                length = value.trim().parse().unwrap();
                            }
                        }
                        line.clear();
                    }
                    let path = request.split(' ').nth(1).unwrap_or_default();
                    if request.starts_with("POST ") {
                        let mut body = vec![0; length];
                        reader.read_exact(&mut body).await.unwrap();
                        let status = host.post(path, String::from_utf8(body).unwrap());
                        let response = format!(
                            "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        return;
                    }
                    host.requests.lock().push(path.to_string());
                    let down = host.down.load(Ordering::SeqCst);
                    let found = host.routes.lock().get(path).cloned().filter(|_| !down);
                    let status = match found {
                        Some(_) => 200,
                        None if down => 503,
                        None => 404,
                    };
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

    fn post(&self, path: &str, log: String) -> u16 {
        let on_post = *self.on_post.lock();
        if on_post == OnPost::Refuse || self.down.load(Ordering::SeqCst) {
            return 503;
        }
        let mut routes = self.routes.lock();
        if let Some(stored) = routes.get(path) {
            if !log.starts_with(stored.as_str()) || log.len() == stored.len() {
                return 409;
            }
        }
        routes.insert(path.to_string(), log);
        match on_post {
            OnPost::LoseAnswer => 502,
            _ => 201,
        }
    }

    /// Create a custody identity in `dir`, then publish its log and its signed card.
    pub fn create_agent(&self, dir: &Path, name: &str) -> String {
        self.create_agent_with(dir, name, None)
    }

    /// Publish a DID whose verified log ends in a deactivation. Returns the DID and its log from
    /// before that.
    #[allow(dead_code)]
    pub fn deactivated_did(&self) -> (String, String) {
        let next = SigningIdentity::generate();
        let next_key = || {
            let copy = SigningIdentity::from_base64(&next.signing_key_base64()).unwrap();
            PreRotatedUpdateKey::from_signing_identity(copy)
        };
        let id = IdentityV2::create_with_keys_and_mlkem(
            &format!("127.0.0.1%3A{}", self.port),
            &["agents", "gone"],
            MlDsa65KeyPair::generate().unwrap(),
            IdentityKeypair::generate(),
            None,
            None,
            PreRotatedUpdateKey::generate(),
            next_key(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        let log = id.did_jsonl().unwrap();
        let first: Value = serde_json::from_str(log.trim()).unwrap();
        let time = "2026-01-02T00:00:00Z";
        let mut last = json!({
            "versionId": first["versionId"],
            "versionTime": time,
            "parameters": { "updateKeys": [next_key().multikey()], "deactivated": true },
            "state": first["state"],
        });
        last["versionId"] = json!(format!("2-{}", compute_jcs_entry_hash(&last).unwrap()));
        let proof = next_key().consume_to_sign(&last, time).unwrap();
        last["proof"] = json!([proof]);
        let path = "/agents/gone/did.jsonl".to_string();
        self.routes.lock().insert(path, format!("{log}{last}\n"));
        (id.did().to_string(), log)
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
///
/// Raises `max_reads_per_minute` above the 300/min production default because test daemons
/// run with fast `100ms` background polling alongside test poll loops and can otherwise
/// trip HTTP 429 under 2-vCPU CI contention (rate-limit tests construct their own
/// `RelayConfig` with explicit bounds).
pub async fn relay() -> (RelayServer, TempDir) {
    let dir = TempDir::new().unwrap();
    let relay = RelayServer::start(RelayConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        db_path: dir.path().join("r.db").to_string_lossy().into_owned(),
        allow_insecure_local_did: true,
        max_reads_per_minute: 6_000,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    (relay, dir)
}
