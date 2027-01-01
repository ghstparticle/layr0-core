//! `layr0 rotate`, `revoke`, and `recover` through the real binary, with custody daemons, a relay,
//! and a loopback directory that accepts DID logs as the real one does.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use base64::prelude::*;
use serde_json::Value;
use tempfile::TempDir;
use tokio::process::Command;

use common::{daemon, relay, Host, OnPost};
use layr0::agent::ops::{AgentOp, AgentResponse, LifecycleRequest};
use layr0::agent::socket::AgentClient;
use layr0::agent::DaemonHandle;
use layr0::custody::{CustodyIdentity, StateDirLock};
use layr0_core::crypto::sealed::{seal_envelope, SealedRecipient, SEALED_PQ_V1_RELAY_TYPE};
use layr0_core::identity::MlDsa65KeyPair;
use layr0_relay::store::{NewMessage, StorageLimits};
use layr0_relay::RelayServer;
use layr0_sdk::webvh::{verify_did_log, VerifiedDidLog};

const LOCAL_DID: &str = "--allow-insecure-local-did";

struct Net {
    host: Host,
    relay: RelayServer,
    _relay_dir: TempDir,
}

struct Agent {
    name: String,
    dir: TempDir,
    did: String,
    directory: String,
    relay_url: String,
    daemon: Option<DaemonHandle>,
}

/// The public keys that `layr0 status` reports.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Keys {
    signing: String,
    x25519: String,
    mlkem: String,
}

impl Net {
    async fn start() -> Self {
        let (relay, relay_dir) = relay().await;
        Self {
            host: Host::start().await,
            relay,
            _relay_dir: relay_dir,
        }
    }

    fn directory(&self) -> String {
        format!("http://127.0.0.1:{}", self.host.port)
    }

    async fn agent(&self, name: &str) -> Agent {
        let dir = TempDir::new().unwrap();
        let did = self.host.create_agent(dir.path(), name);
        self.start_in(dir, name, did).await
    }

    async fn start_in(&self, dir: TempDir, name: &str, did: String) -> Agent {
        let mut agent = Agent {
            name: name.to_string(),
            dir,
            did,
            directory: self.directory(),
            relay_url: self.relay.base_url(),
            daemon: None,
        };
        agent.start().await;
        agent
    }

    /// Two agents that know each other and share a live Wire v2 session.
    async fn pair(&self) -> (Agent, Agent) {
        let (alice, bob) = (self.agent("alice").await, self.agent("bob").await);
        bob.send(&alice.did, "hello", false).await;
        alice.send(&bob.did, "hello", false).await;
        alice.receives(&["hello"]).await;
        bob.receives(&["hello"]).await;
        (alice, bob)
    }

    fn log_path(name: &str) -> String {
        format!("/agents/{name}/did.jsonl")
    }

    fn served(&self, name: &str) -> String {
        self.host.routes.lock()[&Self::log_path(name)].clone()
    }

    fn serve(&self, name: &str, log: &str) {
        self.host
            .routes
            .lock()
            .insert(Self::log_path(name), log.to_string());
    }

    fn log_requests(&self, name: &str) -> usize {
        let path = Self::log_path(name);
        let requests = self.host.requests.lock();
        requests.iter().filter(|p| **p == path).count()
    }

    /// Put a message on the relay that claims to come from `from`.
    async fn inject(&self, from: &str, to: &str, kind: &str, payload: &[u8]) {
        let now = chrono::Utc::now().timestamp() as u64;
        let message = NewMessage {
            recipient_did: to.to_string(),
            sender_did: from.to_string(),
            msg_type: kind.to_string(),
            payload: BASE64_STANDARD.encode(payload),
            receiver_index: None,
            setup_mac: None,
            created_at: now,
            expires_at: now + 3600,
        };
        let limits = StorageLimits {
            max_inbox_depth: 1000,
            max_total_messages: 50_000,
            max_total_bytes: 64 * 1024 * 1024,
            max_sender_bytes: 16 * 1024 * 1024,
        };
        let store = &self.relay.state().store;
        store.enqueue_message(message, limits, now).await.unwrap();
    }

    async fn queued(&self, agent: &Agent) -> usize {
        let now = chrono::Utc::now().timestamp() as u64;
        let store = &self.relay.state().store;
        store
            .list_messages(agent.did.clone(), 100, 16 * 1024 * 1024, now)
            .await
            .unwrap()
            .0
            .len()
    }
}

impl Agent {
    async fn start(&mut self) {
        self.daemon = Some(daemon(self.dir.path(), &self.relay_url).await);
    }

    async fn stop(&mut self) {
        self.daemon.take().unwrap().shutdown().await;
    }

    fn path(&self, file: &str) -> PathBuf {
        self.dir.path().join(file)
    }

    async fn output(&self, args: &[&str]) -> Output {
        layr0(self.dir.path(), args).await
    }

    async fn json(&self, args: &[&str]) -> Value {
        json_of(args, self.output(args).await)
    }

    /// `rotate`, `revoke`, or `recover` against the loopback directory.
    async fn change(&self, args: &[&str]) -> Value {
        self.json(&self.change_args(args)).await
    }

    async fn change_fails(&self, args: &[&str]) -> String {
        let out = self.output(&self.change_args(args)).await;
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{args:?}");
        stderr(&out)
    }

    fn change_args<'a>(&'a self, args: &[&'a str]) -> Vec<&'a str> {
        let mut args = args.to_vec();
        args.extend(["--json", "--accept-weak-custody"]);
        if !args.contains(&"--offline") {
            args.extend(["--directory", &self.directory]);
        }
        args
    }

    async fn call(&self, op: AgentOp) -> AgentResponse {
        let socket = self.daemon.as_ref().unwrap().socket_path().to_path_buf();
        AgentClient::new(socket).call(&op).await.unwrap()
    }

    async fn send(&self, to: &str, text: &str, sealed: bool) {
        let mut args = vec!["send", to, text, "--json", LOCAL_DID];
        if sealed {
            args.push("--sealed");
        }
        self.json(&args).await;
    }

    /// Without looking the peer up first, as the command does.
    async fn send_directly(&self, to: &str, text: &str) {
        let op = AgentOp::Send {
            peer_did: to.to_string(),
            payload: text.into(),
            sealed: Some(true),
            in_reply_to: None,
            request_receipt: false,
        };
        match self.call(op).await {
            AgentResponse::Sent { sealed: true, .. } => {}
            other => panic!("expected a sealed Sent, got {other:?}"),
        }
    }

    async fn poll(&self) -> Vec<String> {
        match self.call(AgentOp::Recv { max_messages: None }).await {
            AgentResponse::Received { messages } => messages
                .into_iter()
                .map(|m| {
                    let text = String::from_utf8(m.payload).unwrap();
                    // `layr0 send` wraps the text.
                    serde_json::from_str::<Value>(&text)
                        .ok()
                        .and_then(|v| v["text"].as_str().map(str::to_string))
                        .unwrap_or(text)
                })
                .collect(),
            other => panic!("expected Received, got {other:?}"),
        }
    }

    /// Exactly these messages arrive, in any order.
    async fn receives(&self, expected: &[&str]) {
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut got = Vec::new();
        while got.len() < expected.len() && Instant::now() < deadline {
            got.extend(self.poll().await);
            if got.len() < expected.len() {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        got.sort();
        let mut expected = expected.to_vec();
        expected.sort_unstable();
        assert_eq!(got, expected, "at {}:\n{}", self.name, self.audit());
    }

    async fn keys(&self) -> Keys {
        match self.call(AgentOp::Status).await {
            AgentResponse::Status {
                mldsa65_pub_b64,
                x25519_pub_b64,
                mlkem768_pub_b64,
                ..
            } => Keys {
                signing: mldsa65_pub_b64,
                x25519: x25519_pub_b64,
                mlkem: mlkem768_pub_b64,
            },
            other => panic!("expected Status, got {other:?}"),
        }
    }

    /// The verified log of this agent, after a check that it names `keys`.
    fn check_log(&self, log: &str, keys: &Keys) -> VerifiedDidLog {
        let log = verify(&self.did, log);
        let encode = |k: &[u8]| BASE64_STANDARD.encode(k);
        assert_eq!(log.current_mldsa65_keys().len(), 1);
        assert_eq!(
            encode(log.current_mldsa65_keys()[0].as_bytes()),
            keys.signing
        );
        assert_eq!(encode(&log.current_x25519_keys()[0]), keys.x25519);
        assert_eq!(encode(&log.current_mlkem768_keys()[0][..]), keys.mlkem);
        log
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.path("audit.jsonl")).unwrap_or_default()
    }

    /// Sealed messages and `0x07` packets that were dropped for good. A late `0x08` or an empty
    /// session confirmation can be dropped in any run, and carries nothing.
    fn dropped(&self) -> usize {
        self.audit()
            .lines()
            .filter(|line| line.contains("relay_poison_dropped"))
            .filter(|line| line.contains("sealed_pq_v1") || line.contains("0x07"))
            .count()
    }

    fn holds(&self, file: &str, needle: &str) -> bool {
        let bytes = std::fs::read(self.path(file)).unwrap_or_default();
        bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
    }

    /// A sealed envelope from this DID to `to`, signed with `key`.
    async fn forge(&self, to: &Agent, key: &MlDsa65KeyPair, text: &str) -> Vec<u8> {
        let keys = to.keys().await;
        let decode = |b64: &str| BASE64_STANDARD.decode(b64).unwrap();
        let recipient = SealedRecipient {
            did: &to.did,
            x25519_pk: &decode(&keys.x25519).try_into().unwrap(),
            mlkem768_pk: &decode(&keys.mlkem).try_into().unwrap(),
        };
        let now = chrono::Utc::now().timestamp() as u64;
        seal_envelope(&self.did, key, recipient, text.as_bytes(), now, 3600)
            .unwrap()
            .to_cbor()
            .unwrap()
    }

    /// The signing key as a thief would copy it from the state directory.
    fn stolen_key(&self) -> MlDsa65KeyPair {
        #[derive(serde::Deserialize)]
        struct Bundle {
            mldsa65_seed_b64: String,
        }
        let raw = std::fs::read(self.path("keys.cbor")).unwrap();
        let bundle: Bundle = ciborium::from_reader(raw.as_slice()).unwrap();
        let seed = BASE64_STANDARD.decode(bundle.mldsa65_seed_b64).unwrap();
        MlDsa65KeyPair::from_seed_slice(&seed).unwrap()
    }
}

async fn layr0(state_dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_layr0"))
        .args(args)
        .env("LAYR0_STATE_DIR", state_dir)
        .env("HOME", state_dir)
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .env_remove("LAYR0_CONFIG_DIR")
        .env_remove("LAYR0_AGENT_SOCKET")
        .env_remove("LAYR0_OPERATOR_SOCKET")
        .env("LAYR0_DIRECTORY_URL", "http://127.0.0.1:9")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .unwrap()
}

fn json_of(args: &[&str], out: Output) -> Value {
    assert!(out.status.success(), "{args:?}: {}", stderr(&out));
    serde_json::from_slice(&out.stdout).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn verify(did: &str, log: &str) -> VerifiedDidLog {
    verify_did_log(did, log, None, chrono::Utc::now().timestamp()).unwrap()
}

fn copy_dir(from: &Path) -> TempDir {
    let copy = TempDir::new().unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), copy.path().join(entry.file_name())).unwrap();
        }
    }
    copy
}

/// The running agent switches keys, its peer follows, and messages keep arriving in both
/// directions: sealed ones to the old encryption keys, live ones from the old session, and
/// everything sent after the switch.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_agent_rotates_without_losing_a_message() {
    let net = Net::start().await;
    let (alice, bob) = net.pair().await;
    let old = alice.keys().await;
    let entries = verify(&alice.did, &net.served("alice")).latest_version_num();

    // On its way when the keys change.
    bob.send(&alice.did, "sealed before", true).await;
    alice.send(&bob.did, "live before", false).await;

    let done = alice.change(&["rotate"]).await;
    assert_eq!(done["action"], "rotate");
    assert_eq!(done["did"], alice.did);
    assert_eq!(done["running_agent_updated"], true);
    assert_eq!(done["published"], true);
    let new = alice.keys().await;
    assert_ne!(new.signing, old.signing);
    assert_ne!(new.x25519, old.x25519);
    assert_ne!(new.mlkem, old.mlkem);
    let log = alice.check_log(&net.served("alice"), &new);
    assert_eq!(log.latest_version_num(), entries + 1);
    assert_eq!(done["version_id"], log.latest_version_id());
    let local = std::fs::read_to_string(alice.path("did.jsonl")).unwrap();
    assert_eq!(local, net.served("alice"));
    assert!(!alice.path("pending").exists());

    alice.send_directly(&bob.did, "sealed after").await;
    alice.send(&bob.did, "live after", false).await;
    bob.receives(&["live before", "sealed after", "live after"])
        .await;
    assert!(bob.holds("peers.cbor", &new.x25519));

    bob.send(&alice.did, "sealed reply", true).await;
    bob.send(&alice.did, "live reply", false).await;
    alice
        .receives(&["sealed before", "sealed reply", "live reply"])
        .await;
    assert_eq!((alice.dropped(), bob.dropped()), (0, 0));

    // The new update key works too. The relay reads a log again at most every 5 seconds.
    tokio::time::sleep(Duration::from_secs(5)).await;
    alice.change(&["rotate", "--sign-only"]).await;
    let third = alice.keys().await;
    assert_ne!(third.signing, new.signing);
    assert_eq!((&third.x25519, &third.mlkem), (&new.x25519, &new.mlkem));
    alice.check_log(&net.served("alice"), &third);
    alice.send_directly(&bob.did, "third key").await;
    bob.receives(&["third key"]).await;
}

/// Bob holds the old keys and gets a new handshake first, not a sealed message.
#[tokio::test(flavor = "multi_thread")]
async fn a_handshake_under_a_rotated_key_is_accepted() {
    let net = Net::start().await;
    let (alice, bob) = net.pair().await;
    alice.change(&["rotate", "--kem-only"]).await;
    let new = alice.keys().await;
    // The renewed session is started by the rotation itself. Bob learns the key from it.
    let deadline = Instant::now() + Duration::from_secs(20);
    while !bob.holds("peers.cbor", &new.x25519) {
        assert!(Instant::now() < deadline, "{}", bob.audit());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    alice.send(&bob.did, "live", false).await;
    bob.receives(&["live"]).await;
    bob.send(&alice.did, "back", false).await;
    alice.receives(&["back"]).await;
    assert_eq!(
        (alice.dropped(), bob.dropped()),
        (0, 0),
        "ALICE\n{}\nBOB\n{}",
        alice.audit(),
        bob.audit()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_agent_rotates_locally_and_still_opens_queued_mail() {
    let net = Net::start().await;
    let (mut alice, bob) = net.pair().await;
    let old = alice.keys().await;
    alice.stop().await;
    bob.send(&alice.did, "to the old key", true).await;

    let done = alice.change(&["rotate", "--kem-only", "--offline"]).await;
    assert_eq!(done["running_agent_updated"], false);
    assert_eq!(done["published"], false);
    let before = net.served("alice");
    assert_ne!(
        std::fs::read_to_string(alice.path("did.jsonl")).unwrap(),
        before
    );
    // A second change continues the unpublished one, and publishes both.
    alice.change(&["rotate", "--kem-only"]).await;
    assert!(net.served("alice").starts_with(&before));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(alice.path("keys.cbor")).unwrap();
        assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    }
    alice.start().await;
    let new = alice.keys().await;
    assert_eq!(new.signing, old.signing);
    assert_ne!(new.mlkem, old.mlkem);
    alice.check_log(&net.served("alice"), &new);
    alice.receives(&["to the old key"]).await;
}

/// Bob cannot read Alice's log when her new key first shows up. The message has to survive that.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_log_never_costs_a_message() {
    let net = Net::start().await;
    let (alice, bob) = net.pair().await;
    alice.change(&["rotate", "--sign-only"]).await;
    // The relay has to learn the new key before the host goes away.
    alice.send_directly(&bob.did, "first").await;
    alice.send_directly(&bob.did, "second").await;
    net.host.down.store(true, Ordering::SeqCst);
    for _ in 0..10 {
        assert!(bob.poll().await.is_empty());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(net.queued(&bob).await, 2);
    assert_eq!(bob.dropped(), 0);
    net.host.down.store(false, Ordering::SeqCst);
    bob.receives(&["first", "second"]).await;
    assert_eq!(net.queued(&bob).await, 0);
}

/// The same for a handshake: Bob starts with the old keys and cannot read the log.
#[tokio::test(flavor = "multi_thread")]
async fn a_handshake_waits_for_an_unreachable_log() {
    let net = Net::start().await;
    let (alice, mut bob) = net.pair().await;
    bob.stop().await;
    alice.change(&["rotate", "--kem-only"]).await;
    let new = alice.keys().await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while net.queued(&bob).await == 0 {
        assert!(Instant::now() < deadline, "no handshake was sent");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    net.host.down.store(true, Ordering::SeqCst);
    bob.start().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(net.queued(&bob).await, 1);
    assert_eq!(bob.dropped(), 0);
    assert!(!bob.holds("peers.cbor", &new.x25519));

    net.host.down.store(false, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(60);
    while net.queued(&bob).await > 0 {
        assert!(Instant::now() < deadline, "{}", bob.audit());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(bob.dropped(), 0, "{}", bob.audit());
    assert!(bob.holds("peers.cbor", &new.x25519));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_the_log_does_not_name_is_dropped_after_one_look() {
    let net = Net::start().await;
    let (alice, bob) = net.pair().await;
    let before = net.log_requests("alice");
    let mallory = MlDsa65KeyPair::generate().unwrap();
    for i in 0..5 {
        let forged = alice.forge(&bob, &mallory, &format!("forged {i}")).await;
        net.inject(&alice.did, &bob.did, SEALED_PQ_V1_RELAY_TYPE, &forged)
            .await;
    }
    alice.send_directly(&bob.did, "genuine").await;
    bob.receives(&["genuine"]).await;
    assert_eq!(bob.dropped(), 5);
    assert_eq!(net.queued(&bob).await, 0);
    assert_eq!(net.log_requests("alice"), before + 1);
}

/// The host serves an older log, then one that forks from what Bob has seen.
#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_or_forked_log_changes_nothing() {
    let net = Net::start().await;
    let (mut alice, bob) = net.pair().await;
    let (stolen_dir, stolen_key) = (copy_dir(alice.dir.path()), alice.stolen_key());
    let old_log = net.served("alice");
    alice.change(&["rotate"]).await;
    let real_log = net.served("alice");
    alice.send_directly(&bob.did, "new key").await;
    bob.receives(&["new key"]).await;
    let pins = std::fs::read(bob.path("webvh_tips.cbor")).unwrap();
    alice.stop().await;

    // The thief continues the old log with the update key that Alice has used since.
    let offline = ["rotate", "--offline", "--json", "--accept-weak-custody"];
    json_of(&offline, layr0(stolen_dir.path(), &offline).await);
    let fork = std::fs::read_to_string(stolen_dir.path().join("did.jsonl")).unwrap();
    verify(&alice.did, &fork);
    let fork_key = {
        let lock = StateDirLock::acquire(stolen_dir.path()).unwrap();
        CustodyIdentity::load(&lock, true, &[]).unwrap();
        drop(lock);
        let thief = Agent {
            name: "thief".into(),
            dir: stolen_dir,
            did: alice.did.clone(),
            directory: String::new(),
            relay_url: String::new(),
            daemon: None,
        };
        thief.stolen_key()
    };
    for (log, key) in [(old_log, stolen_key), (fork, fork_key)] {
        net.serve("alice", &log);
        // Let the cooldown pass, so that this message is judged by this log.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let forged = alice.forge(&bob, &key, "stolen").await;
        let dropped = bob.dropped();
        net.inject(&alice.did, &bob.did, SEALED_PQ_V1_RELAY_TYPE, &forged)
            .await;
        let deadline = Instant::now() + Duration::from_secs(20);
        while bob.dropped() == dropped {
            assert!(bob.poll().await.is_empty());
            assert!(Instant::now() < deadline, "{}", bob.audit());
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert_eq!(std::fs::read(bob.path("webvh_tips.cbor")).unwrap(), pins);
    }
    net.serve("alice", &real_log);
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_needs_confirmation_and_ends_everything() {
    let net = Net::start().await;
    let (mut alice, bob) = net.pair().await;
    let stolen = alice.stolen_key();
    let log = net.served("alice");

    let refused = alice.change_fails(&["revoke"]).await;
    assert!(refused.contains("--confirm-revoke"), "{refused}");
    assert_eq!(net.served("alice"), log);
    alice.send(&bob.did, "still here", false).await;
    bob.receives(&["still here"]).await;

    let done = alice.change(&["revoke", "--yes"]).await;
    assert_eq!(done["action"], "revoke");
    let ended = verify(&alice.did, &net.served("alice"));
    assert!(ended.is_deactivated());
    assert!(ended.latest().next_key_hashes().is_empty());
    assert!(!alice.path("keys.cbor").exists());

    // The running agent neither signs nor sends any more.
    let send = AgentOp::Send {
        peer_did: bob.did.clone(),
        payload: "no".into(),
        sealed: Some(true),
        in_reply_to: None,
        request_receipt: false,
    };
    for op in [send, AgentOp::GetOwnerDelegation] {
        match alice.call(op).await {
            AgentResponse::Error { code, .. } => assert_eq!(code, "identity_revoked"),
            other => panic!("expected an error, got {other:?}"),
        }
    }
    assert!(alice.change_fails(&["rotate"]).await.contains("revoked"));
    // Repeating it is harmless.
    assert_eq!(alice.change(&["revoke", "--yes"]).await["ok"], true);

    // Bob looks at the log when he writes, closes the session, and forgets the keys.
    let out = bob
        .output(&["send", &alice.did, "hi", "--json", LOCAL_DID])
        .await;
    assert!(!out.status.success());
    let forged = alice.forge(&bob, &stolen, "from the thief").await;
    net.inject(&alice.did, &bob.did, SEALED_PQ_V1_RELAY_TYPE, &forged)
        .await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while net.queued(&bob).await > 0 {
        assert!(bob.poll().await.is_empty());
        assert!(Instant::now() < deadline, "{}", bob.audit());
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(bob.dropped(), 1, "{}", bob.audit());

    // It does not come back after a restart either.
    alice.stop().await;
    let out = alice
        .output(&["agent", "--accept-weak-custody", "--non-interactive"])
        .await;
    assert!(!out.status.success());
    assert!(stderr(&out).contains("revoked"), "{}", stderr(&out));
    let status = alice.json(&["status", "--json"]).await;
    assert_eq!(status["revoked"], true);
}

/// A thief has a full copy of the state directory. The owner has the recovery key file.
#[tokio::test(flavor = "multi_thread")]
async fn recovery_takes_the_did_back_on_a_new_host() {
    let net = Net::start().await;
    let (alice, bob) = net.pair().await;
    let keys = TempDir::new().unwrap();
    let file = |name: &str| keys.path().join(name).display().to_string();
    let (first, second, third) = (file("first"), file("second"), file("third"));
    alice
        .change(&["rotate", "--recovery-key-out", &first])
        .await;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&first).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Later rotations keep the commitment to it.
    alice.change(&["rotate"]).await;
    let thief_key = alice.stolen_key();

    let empty = TempDir::new().unwrap();
    let home = net.host.clone();
    let args = |key: &str, out: &str| {
        let list: Vec<String> = [
            "recover",
            "--recovery-key",
            key,
            "--recovery-key-out",
            out,
            "--directory",
            &format!("http://127.0.0.1:{}", home.port),
            "--accept-weak-custody",
            "--json",
        ]
        .map(str::to_string)
        .to_vec();
        list
    };
    let recover = |dir: &Path, key: &str, out: &str| {
        let (dir, args) = (dir.to_path_buf(), args(key, out));
        async move {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            layr0(&dir, &args).await
        }
    };
    let done = json_of(&["recover"], recover(empty.path(), &first, &second).await);
    assert_eq!(done["did"], alice.did);
    assert_eq!(done["recovery_key"], second);

    // The compromised agent has lost the DID.
    let refused = alice.change_fails(&["rotate"]).await;
    assert!(refused.contains("did not write"), "{refused}");

    let new = net.start_in(empty, "recovered", alice.did.clone()).await;
    let log = new.check_log(&net.served("alice"), &new.keys().await);
    let old_pub = thief_key.public_key();
    assert!(!log.current_mldsa65_keys().contains(old_pub));
    // The relay reads a log again at most every 5 seconds.
    tokio::time::sleep(Duration::from_secs(5)).await;
    new.send(&bob.did, "me again", true).await;
    bob.receives(&["me again"]).await;
    let before = bob.dropped();
    let forged = alice.forge(&bob, &thief_key, "from the thief").await;
    net.inject(&alice.did, &bob.did, SEALED_PQ_V1_RELAY_TYPE, &forged)
        .await;
    // `bob.receives(&["me again"])` just refreshed Alice's pinned log, starting the
    // 5-second `PINNED_REFRESH_COOLDOWN`. Poll at 250ms while waiting out the cooldown
    // so the test does not spin or churn relay reads under 2-vCPU CI load.
    let deadline = Instant::now() + Duration::from_secs(30);
    while net.queued(&bob).await > 0 {
        assert!(bob.poll().await.is_empty());
        assert!(Instant::now() < deadline, "{}", bob.audit());
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(bob.dropped(), before + 1, "{}", bob.audit());

    // The used key is worthless, and a failed attempt leaves no key file behind.
    let out = recover(new.dir.path(), &first, &third).await;
    assert!(stderr(&out).contains("does not commit"), "{}", stderr(&out));
    assert!(!Path::new(&third).exists());
    // An existing file is never overwritten.
    let out = recover(new.dir.path(), &second, &first).await;
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    // Recovery of a running agent.
    let done = json_of(&["recover"], recover(new.dir.path(), &second, &third).await);
    assert_eq!(done["running_agent_updated"], true);
    new.check_log(&net.served("alice"), &new.keys().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn init_can_create_the_recovery_key() {
    let net = Net::start().await;
    let (dir, keys) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let host = format!("127.0.0.1:{}", net.host.port);
    let file = |name: &str| keys.path().join(name).display().to_string();
    let (first, second) = (file("first"), file("second"));
    let init = [
        "init",
        "--host",
        &host,
        "--path",
        "agents/carol",
        "--accept-weak-custody",
        "--recovery-key-out",
        &first,
        "--json",
    ];
    let made = json_of(&init, layr0(dir.path(), &init).await);
    let log = std::fs::read_to_string(dir.path().join("did.jsonl")).unwrap();
    let genesis: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    assert_eq!(genesis["proof"][0]["cryptosuite"], "mldsa65-jcs-2026");
    net.serve("carol", &log);
    let key: Value = serde_json::from_str(&std::fs::read_to_string(&first).unwrap()).unwrap();
    assert_eq!(key["did"], made["did"]);
    assert_eq!(key["type"], "layr0-recovery-key-mldsa65-v1");

    // The host is lost with everything on it.
    let fresh = TempDir::new().unwrap();
    let recover = [
        "recover",
        "--recovery-key",
        &first,
        "--recovery-key-out",
        &second,
        "--directory",
        &net.directory(),
        "--accept-weak-custody",
        "--json",
    ];
    let done = json_of(&recover, layr0(fresh.path(), &recover).await);
    assert_eq!(done["did"], made["did"]);
    let verified = verify(made["did"].as_str().unwrap(), &net.served("carol"));
    assert!(verified.uses_pq_update_keys());
    let second_key: Value =
        serde_json::from_str(&std::fs::read_to_string(&second).unwrap()).unwrap();
    assert_eq!(second_key["type"], "layr0-recovery-key-mldsa65-v1");

    // Passing `--pq-update-keys` explicitly to `layr0 init` stays cleanly accepted (idempotent).
    let pq_dir = TempDir::new().unwrap();
    let pq_rec = file("pq-explicit");
    let pq_init = [
        "init",
        "--host",
        &host,
        "--path",
        "agents/carol-pq",
        "--accept-weak-custody",
        "--pq-update-keys",
        "--recovery-key-out",
        &pq_rec,
        "--json",
    ];
    let pq_made = json_of(&pq_init, layr0(pq_dir.path(), &pq_init).await);
    let pq_log = std::fs::read_to_string(pq_dir.path().join("did.jsonl")).unwrap();
    let pq_genesis: Value = serde_json::from_str(pq_log.lines().next().unwrap()).unwrap();
    assert_eq!(pq_genesis["proof"][0]["cryptosuite"], "mldsa65-jcs-2026");
    assert!(verify(pq_made["did"].as_str().unwrap(), &pq_log).uses_pq_update_keys());
    let pq_key: Value = serde_json::from_str(&std::fs::read_to_string(&pq_rec).unwrap()).unwrap();
    assert_eq!(pq_key["type"], "layr0-recovery-key-mldsa65-v1");

    // A failed `init` removes the key file that it wrote.
    let mut again = init.to_vec();
    let third = file("third");
    again[7] = &third;
    let out = layr0(dir.path(), &again).await;
    assert!(!out.status.success());
    assert!(!Path::new(&third).exists());
}

/// The directory refuses the log, or stores it and the answer is lost.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_change_is_finished_by_running_it_again() {
    let net = Net::start().await;
    let (mut alice, bob) = net.pair().await;
    let old = alice.keys().await;

    *net.host.on_post.lock() = OnPost::Refuse;
    let error = alice.change_fails(&["rotate"]).await;
    assert!(error.contains("old keys are still in use"), "{error}");
    assert_eq!(alice.keys().await, old);
    alice.send(&bob.did, "still the old key", true).await;
    bob.receives(&["still the old key"]).await;
    let staged = std::fs::read_to_string(alice.path("pending/did.jsonl")).unwrap();

    // It survives a restart, and nothing else may touch the log meanwhile.
    alice.stop().await;
    alice.start().await;
    assert_eq!(alice.keys().await, old);

    *net.host.on_post.lock() = OnPost::LoseAnswer;
    alice.change_fails(&["rotate"]).await;
    assert_eq!(net.served("alice"), staged);
    let done = alice.change(&["rotate"]).await;
    assert_eq!(done["resumed"], true);
    assert_eq!(net.served("alice"), staged);
    let new = alice.keys().await;
    assert_ne!(new, old);
    alice.check_log(&staged, &new);

    // A pending rotation does not stand in the way of a revocation.
    *net.host.on_post.lock() = OnPost::Refuse;
    alice.change_fails(&["rotate"]).await;
    *net.host.on_post.lock() = OnPost::Append;
    alice.change(&["revoke", "--yes"]).await;
    assert!(verify(&alice.did, &net.served("alice")).is_deactivated());
}

/// Erasing the keys fails while the agent runs. It stops using them all the same, and the next
/// attempt erases them.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_revocation_stops_the_agent_and_can_be_repeated() {
    let net = Net::start().await;
    let (alice, bob) = net.pair().await;
    let (keys, aside) = (alice.path("keys.cbor"), alice.path("aside"));
    std::fs::rename(&keys, &aside).unwrap();
    std::fs::create_dir(&keys).unwrap();
    for _ in 0..2 {
        let error = alice.change_fails(&["revoke", "--yes"]).await;
        assert!(error.contains("--confirm-revoke` again"), "{error}");
        let send = AgentOp::Send {
            peer_did: bob.did.clone(),
            payload: "no".into(),
            sealed: Some(true),
            in_reply_to: None,
            request_receipt: false,
        };
        match alice.call(send).await {
            AgentResponse::Error { code, .. } => assert_eq!(code, "identity_revoked"),
            other => panic!("expected an error, got {other:?}"),
        }
        assert!(alice.path("pending").exists());
    }
    std::fs::remove_dir(&keys).unwrap();
    std::fs::rename(&aside, &keys).unwrap();
    let done = alice.change(&["revoke", "--yes"]).await;
    assert_eq!(done["resumed"], true);
    assert!(!keys.exists());
    assert!(!alice.path("pending").exists());
}

/// The record says "revoked" while the commit is unfinished and the keys are still there.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_record_does_not_hide_an_unfinished_revocation() {
    let net = Net::start().await;
    for (name, running) in [("alice", true), ("bob", false)] {
        let mut agent = net.agent(name).await;
        *net.host.on_post.lock() = OnPost::Refuse;
        agent.change_fails(&["revoke", "--yes"]).await;
        *net.host.on_post.lock() = OnPost::Append;
        if !running {
            agent.stop().await;
        }
        std::fs::write(agent.path("pending/commit"), b"").unwrap();
        std::fs::copy(
            agent.path("pending/identity.cbor"),
            agent.path("identity.cbor"),
        )
        .unwrap();
        assert!(agent.path("keys.cbor").exists());

        let done = agent.change(&["revoke", "--confirm-revoke"]).await;
        assert_eq!(done["resumed"], true);
        assert!(!agent.path("keys.cbor").exists());
        assert!(!agent.path("pending").exists());
        assert!(verify(&agent.did, &net.served(name)).is_deactivated());
        if running {
            match agent.call(AgentOp::GetOwnerDelegation).await {
                AgentResponse::Error { code, .. } => assert_eq!(code, "identity_revoked"),
                other => panic!("expected an error, got {other:?}"),
            }
        }
    }
}

/// Neither the directory nor the given log knows about the revocation, so only the state directory
/// can refuse.
#[tokio::test(flavor = "multi_thread")]
async fn recovery_does_not_undo_an_offline_revocation() {
    let net = Net::start().await;
    let mut alice = net.agent("alice").await;
    let files = TempDir::new().unwrap();
    let file = |name: &str| files.path().join(name).display().to_string();
    let (key, next) = (file("key"), file("next"));
    alice.change(&["rotate", "--recovery-key-out", &key]).await;
    alice.stop().await;
    alice.change(&["revoke", "--yes", "--offline"]).await;
    let before = std::fs::read(alice.path("identity.cbor")).unwrap();

    let published = file("published");
    std::fs::write(&published, net.served("alice")).unwrap();
    let mut recover = vec![
        "recover",
        "--recovery-key",
        &key,
        "--recovery-key-out",
        &next,
    ];
    recover.extend(["--log", &published]);
    let error = alice.change_fails(&recover).await;
    assert!(error.contains("revoked"), "{error}");
    assert_eq!(std::fs::read(alice.path("identity.cbor")).unwrap(), before);
    assert!(!alice.path("keys.cbor").exists());
    assert!(!Path::new(&next).exists());
}

/// Only `operator.sock` takes these requests, and no MCP tool offers them.
#[tokio::test(flavor = "multi_thread")]
async fn agent_clients_cannot_change_the_identity() {
    let net = Net::start().await;
    let alice = net.agent("alice").await;
    let keys = alice.keys().await;
    for request in [
        LifecycleRequest::Inspect,
        LifecycleRequest::StageRevoke,
        LifecycleRequest::Commit {
            version_id: "3-x".into(),
        },
    ] {
        let op = AgentOp::Lifecycle {
            request,
            operator_secret: None,
        };
        match alice.call(op).await {
            AgentResponse::Error { code, .. } => assert_eq!(code, "operator_channel_required"),
            other => panic!("expected an error, got {other:?}"),
        }
    }
    assert_eq!(alice.keys().await, keys);
    assert!(!alice.path("pending").exists());
}

/// Each command changes the identity it was pointed at, and no other.
#[tokio::test(flavor = "multi_thread")]
async fn the_state_directory_selects_the_identity() {
    let net = Net::start().await;
    let (alice, bob) = (net.agent("alice").await, net.agent("bob").await);
    let (alice_keys, bob_keys) = (alice.keys().await, bob.keys().await);
    let bob_dir = bob.dir.path().display().to_string();
    alice.change(&["rotate", "--state-dir", &bob_dir]).await;
    assert_eq!(alice.keys().await, alice_keys);
    assert_ne!(bob.keys().await, bob_keys);

    let socket = alice.path("operator.sock").display().to_string();
    let crossed = [
        "rotate",
        "--state-dir",
        &bob_dir,
        "--operator-socket",
        &socket,
    ];
    let error = alice.change_fails(&crossed).await;
    assert!(error.contains("not"), "{error}");
    assert_eq!(alice.keys().await, alice_keys);

    let used: BTreeSet<String> = [alice_keys, bob_keys, bob.keys().await]
        .into_iter()
        .map(|k| k.signing)
        .collect();
    assert_eq!(used.len(), 3);
}
