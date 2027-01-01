//! `layr0 peer` and invites through the real binary, with custody daemons in same-UID mode, a
//! relay, and a loopback `did:webvh` host.

mod common;

use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::process::Command;

use common::{daemon_with, relay, Host};
use layr0::agent::ops::{AgentOp, AgentResponse, LivePeer};
use layr0::agent::policy::{PeerMode, PolicyConfig, PolicyDecision};
use layr0::agent::socket::{read_cbor_frame, write_cbor_frame, AgentClient};
use layr0::agent::{Clock, DaemonHandle};
use layr0_relay::RelayServer;

const LOCAL_DID: &str = "--allow-insecure-local-did";
const EMPTY_ALLOWLIST: &str = "# keep me\npeer_mode = \"allowlist\"\nallowed_peers = []\n";
const DAY: i64 = 86_400;

/// Seconds the daemon's lease clock runs ahead of real time.
#[derive(Clone, Default)]
struct Ahead(Arc<AtomicI64>);

impl Ahead {
    fn set(&self, secs: i64) {
        self.0.store(secs, Ordering::SeqCst);
    }

    fn clock(&self) -> Clock {
        let ahead = self.0.clone();
        Clock::new(move || chrono::Utc::now().timestamp() + ahead.load(Ordering::SeqCst))
    }
}

struct Net {
    host: Host,
    relay: RelayServer,
    _relay_dir: TempDir,
}

struct Agent {
    dir: TempDir,
    did: String,
    relay_url: String,
    ahead: Ahead,
    daemon: Option<DaemonHandle>,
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

    /// An agent with this `policy.toml`, or the default one.
    async fn agent(&self, name: &str, policy: Option<&str>) -> Agent {
        let dir = TempDir::new().unwrap();
        let did = self.host.create_agent(dir.path(), name);
        if let Some(policy) = policy {
            std::fs::write(dir.path().join("policy.toml"), policy).unwrap();
        }
        let mut agent = Agent {
            dir,
            did,
            relay_url: self.relay.base_url(),
            ahead: Ahead::default(),
            daemon: None,
        };
        agent.start().await;
        agent
    }

    fn log_requests(&self, name: &str) -> usize {
        let path = format!("/agents/{name}/did.jsonl");
        let requests = self.host.requests.lock();
        requests.iter().filter(|p| **p == path).count()
    }
}

impl Agent {
    async fn start(&mut self) {
        let daemon = daemon_with(self.dir.path(), &self.relay_url, self.ahead.clock()).await;
        self.daemon = Some(daemon);
    }

    async fn stop(&mut self) {
        self.daemon.take().unwrap().shutdown().await;
    }

    async fn output(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_layr0"))
            .args(args)
            .env("LAYR0_STATE_DIR", self.dir.path())
            .env("HOME", self.dir.path())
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

    /// Run a command that must succeed, and return its stdout as JSON.
    async fn json(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.push("--json");
        let out = self.output(&args).await;
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        serde_json::from_slice(&out.stdout).unwrap()
    }

    /// Run a command that must fail, and return its stderr.
    async fn fails(&self, args: &[&str]) -> String {
        let out = self.output(args).await;
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{args:?}");
        stderr(&out)
    }

    async fn add(&self, peer: &str, more: &[&str]) -> Value {
        let mut args = vec!["peer", "add", peer, "--yes", LOCAL_DID];
        args.extend(more);
        self.json(&args).await
    }

    async fn invite(&self, more: &[&str]) -> Value {
        let mut args = vec!["peer", "invite", LOCAL_DID];
        args.extend(more);
        self.json(&args).await
    }

    async fn send(&self, to: &Agent, message: &str, sealed: bool) {
        let mut args = vec!["send", &to.did, message, LOCAL_DID];
        if sealed {
            args.push("--sealed");
        }
        self.json(&args).await;
    }

    /// The next message, or `None` if none arrives in time.
    async fn wait(&self, secs: &str) -> Option<Value> {
        let out = self.output(&["wait", "--json", "--timeout", secs]).await;
        match out.status.code() {
            Some(0) => Some(serde_json::from_slice(&out.stdout).unwrap()),
            Some(3) => None,
            other => panic!("{other:?}: {}", stderr(&out)),
        }
    }

    async fn call(&self, op: AgentOp) -> AgentResponse {
        let daemon = self.daemon.as_ref().unwrap();
        let client = AgentClient::new(daemon.operator_socket_path());
        client.call(&op).await.unwrap()
    }

    async fn live(&self) -> (PeerMode, Vec<LivePeer>) {
        match self.call(AgentOp::ListPeers).await {
            AgentResponse::Peers {
                peer_mode, peers, ..
            } => (peer_mode, peers),
            other => panic!("expected Peers, got {other:?}"),
        }
    }

    async fn live_peer(&self, did: &str) -> Option<LivePeer> {
        self.live().await.1.into_iter().find(|p| p.did == did)
    }

    /// Wait until `did` is pinned in the running daemon.
    async fn pinned(&self, did: &str) -> bool {
        for _ in 0..100 {
            if self.live_peer(did).await.is_some_and(|p| p.pinned) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    async fn notices(&self) -> Vec<String> {
        let status = self.json(&["status"]).await;
        serde_json::from_value(status["owner_notices"].clone()).unwrap()
    }

    fn policy(&self) -> PolicyConfig {
        PolicyConfig::load_or_default(self.dir.path()).unwrap()
    }

    fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.dir.path().join(file)).unwrap_or_default()
    }

    /// Wait until the audit log has `count` lines with `needle`.
    async fn audited(&self, needle: &str, count: usize) {
        for _ in 0..100 {
            if self.read("audit.jsonl").matches(needle).count() >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no {count} x {needle} in {}", self.read("audit.jsonl"));
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn token(link: &str) -> &str {
    link.rsplit_once('.').unwrap().1
}

/// No file below `dir` contains `needle`.
fn assert_not_on_disk(dir: &Path, needle: &str) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_not_on_disk(&path, needle);
        } else if path.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            let found = bytes
                .windows(needle.len())
                .any(|window| window == needle.as_bytes());
            assert!(!found, "{} holds the secret", path.display());
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_pin_is_explicit_and_the_last_removal_never_opens_the_daemon() {
    let net = Net::start().await;
    let mut alice = net.agent("alice", None).await;
    let bob = net.agent("bob", None).await;
    let carol = net.agent("carol", None).await;

    // Without --pin an open agent stays open, and says so.
    let added = alice.add(&bob.did, &["--as", "bob"]).await;
    assert_eq!(added["peer_mode"], "open");
    assert_eq!(added["pinned"], false);
    assert_eq!(added["alias"], "bob");
    assert!(added["warnings"][0].as_str().unwrap().contains("--pin"));
    carol.send(&alice, "still welcome", true).await;
    let got = alice.wait("20").await.unwrap();
    assert_eq!(got["message"]["data"]["text"], "still welcome");

    let added = alice.add("bob", &["--pin"]).await;
    assert_eq!(added["peer_mode"], "allowlist");
    assert_eq!(added["pinned"], true);
    assert!(added["warnings"][0]
        .as_str()
        .unwrap()
        .contains("every peer not on it is refused"));
    let (mode, peers) = alice.live().await;
    assert_eq!(mode, PeerMode::Allowlist);
    assert!(peers.iter().all(|p| p.did == bob.did));

    let removed = alice.json(&["peer", "rm", "bob", "--yes"]).await;
    assert_eq!(removed["peer_mode"], "allowlist");
    assert_eq!(removed["alias"], Value::Null);
    assert_eq!(alice.live().await, (PeerMode::Allowlist, vec![]));
    alice.stop().await;
    alice.start().await;
    assert_eq!(alice.live().await, (PeerMode::Allowlist, vec![]));
    let policy = alice.policy();
    assert_eq!(policy.peer_mode, PeerMode::Allowlist);
    assert!(policy.allowed_peers.is_empty());
    for did in [&bob.did, &carol.did] {
        assert!(matches!(
            policy.evaluate_peer(did),
            PolicyDecision::Denied(_)
        ));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_added_peer_is_admitted_at_once_and_wakes_the_bot() {
    let net = Net::start().await;
    let alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let bob = net.agent("bob", None).await;

    bob.send(&alice, "too early", true).await;
    assert!(alice.wait("2").await.is_none());

    let added = alice.add(&bob.did, &["--as", "bob", "--ttl", "30d"]).await;
    assert_eq!(added["status"], "added");
    assert_eq!(added["applied"], "now");
    assert_eq!(added["lease"]["on_expiry"], "deny");
    assert!(alice.read("policy.toml").starts_with("# keep me\n"));
    bob.send(&alice, "now", true).await;

    // The wake script reads the same policy.toml.
    let orca = alice.dir.path().join("fake-orca");
    std::fs::write(&orca, "#!/bin/sh\necho woken >> \"$0.log\"\n").unwrap();
    std::fs::set_permissions(&orca, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/orca-wake/layr0-orca-wake.py");
    let wake = Command::new("python3")
        .arg(script)
        .args(["--once", "--cooldown", "0", "--to", "bot:test"])
        .arg("--state-dir")
        .arg(alice.dir.path())
        .arg("--state-file")
        .arg(alice.dir.path().join("wake/state.json"))
        .env("LAYR0_BIN", env!("CARGO_BIN_EXE_layr0"))
        .env("ORCA_BIN", &orca)
        .env("HOME", alice.dir.path())
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(wake.status.success(), "{}", stderr(&wake));
    assert!(stderr(&wake).contains("woke: count=1"), "{}", stderr(&wake));
    assert_eq!(alice.read("fake-orca.log"), "woken\n");

    let got = alice.wait("20").await.unwrap();
    assert_eq!(got["message"]["data"]["text"], "now");
    assert_eq!(got["trust_level"], "untrusted");

    let listed = alice.json(&["peer", "list"]).await;
    assert_eq!(listed["drift"], json!([]));
    let row = &listed["peers"][0];
    assert_eq!(row["alias"], "bob");
    assert_eq!(row["trust"], "untrusted");
    assert_eq!(row["lease"]["expired"], false);
    assert_eq!(listed["peers"].as_array().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_a_peer_ends_its_live_session() {
    let net = Net::start().await;
    let alice = net.agent("alice", None).await;
    let bob = net.agent("bob", None).await;
    alice.add(&bob.did, &["--pin"]).await;
    bob.send(&alice, "one", true).await;
    alice.send(&bob, "two", true).await;
    bob.send(&alice, "live", false).await;
    let mut texts = vec![];
    for _ in 0..2 {
        texts.push(alice.wait("20").await.unwrap()["message"]["data"]["text"].clone());
    }
    assert!(texts.contains(&json!("live")), "{texts:?}");
    assert!(alice.live_peer(&bob.did).await.unwrap().session);

    let removed = alice.json(&["peer", "rm", &bob.did, "--yes"]).await;
    assert_eq!(removed["disconnected"], json!([bob.did]));
    assert_eq!(alice.live_peer(&bob.did).await, None);
    let AgentResponse::Status { peer_count, .. } = alice.call(AgentOp::Status).await else {
        panic!("expected Status");
    };
    assert_eq!(peer_count, 0);
    // Bob still holds his half of the session. It opens nothing any more.
    let _ = bob.output(&["send", &alice.did, "after", LOCAL_DID]).await;
    assert!(alice.wait("2").await.is_none());

    let err = alice.fails(&["peer", "rm", &bob.did, "--yes"]).await;
    assert!(err.contains("is not a peer"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn strangers_cost_nothing_unless_an_open_invite_could_be_theirs() {
    let net = Net::start().await;
    let alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let bob = net.agent("bob", None).await;
    let mallory = net.agent("mallory", None).await;
    let eve = net.agent("eve", None).await;
    // The relay reads a sender's log too, but only when the sender first connects. A receive
    // settles everything that is waiting before it returns.
    mallory.send(&alice, "one", true).await;
    let before = net.log_requests("mallory");
    assert!(alice.wait("1").await.is_none());
    alice.audited("sender denied by allowed_peers", 1).await;
    assert_eq!(net.log_requests("mallory"), before);

    // An invite for Bob changes nothing for Mallory.
    alice.invite(&["--for", &bob.did]).await;
    mallory.send(&alice, "two", true).await;
    assert!(alice.wait("1").await.is_none());
    assert_eq!(net.log_requests("mallory"), before);

    // With an invite for anyone the daemon looks, but not into an envelope that is too large to
    // be an answer. Nothing is delivered either way.
    let invite = alice.invite(&[]).await;
    eve.send(&alice, &"x".repeat(8 * 1024), true).await;
    let eve_before = net.log_requests("eve");
    for text in [
        "three",
        r#"{"type":"layr0-pair-accept-v1","token":"guess"}"#,
    ] {
        mallory.send(&alice, text, true).await;
    }
    alice.audited("invite answer refused", 1).await;
    assert_eq!(net.log_requests("mallory"), before + 1);
    assert_eq!(net.log_requests("eve"), eve_before);
    assert!(alice.wait("2").await.is_none());
    assert!(!alice.pinned_now(&mallory.did).await);
    let tips = std::fs::read(alice.dir.path().join("webvh_tips.cbor")).unwrap_or_default();
    assert!(!String::from_utf8_lossy(&tips).contains("mallory"));
    let invites = alice.json(&["peer", "invite", "--list"]).await;
    assert_eq!(invites["invites"].as_array().unwrap().len(), 2);

    let id = invite["id"].as_str().unwrap();
    alice.json(&["peer", "invite", "--revoke", id]).await;
    let err = alice.fails(&["peer", "invite", "--revoke", id]).await;
    assert!(err.contains("no open invite"), "{err}");
}

impl Agent {
    async fn pinned_now(&self, did: &str) -> bool {
        self.live_peer(did).await.is_some_and(|p| p.pinned)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invite_pairs_both_sides_and_works_once() {
    let net = Net::start().await;
    let mut alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let bob = net.agent("bob", Some(EMPTY_ALLOWLIST)).await;
    let carol = net.agent("carol", Some(EMPTY_ALLOWLIST)).await;

    // Trust from an earlier acquaintance must not come back with the invite.
    let trusted = |did: &str| json!({ "did": did, "name": null, "trust_tier": "trusted" });
    let entries = json!([trusted(&bob.did), trusted(&carol.did)]);
    std::fs::write(alice.dir.path().join("allowlist.json"), entries.to_string()).unwrap();

    let invite = alice
        .invite(&[
            "--as",
            "friend",
            "--peer-ttl",
            "7d",
            "--on-expiry",
            "demote",
        ])
        .await;
    let link = invite["link"].as_str().unwrap().to_string();
    assert_eq!(
        link,
        format!("https://layr0.dev/pair#{}.{}", alice.did, token(&link))
    );
    assert_eq!(token(&link).len(), 43);
    let mode = std::fs::metadata(alice.dir.path().join("invites.json")).unwrap();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777,
        0o600
    );

    // Both answer at the same time.
    let more = ["--as", "alice"];
    let (to_bob, to_carol) = tokio::join!(bob.add(&link, &more), carol.add(&link, &more));
    for answer in [&to_bob, &to_carol] {
        assert_eq!(answer["status"], "answered");
        assert_eq!(answer["pinned"], true);
    }
    alice.audited("\"invite_redeem\"", 1).await;
    assert!(alice.wait("1").await.is_none());
    let peers = alice.policy().allowed_peers;
    assert_eq!(peers.len(), 1, "{peers:?}");
    let (winner, loser) = match peers[0] == bob.did {
        true => (&bob, &carol),
        false => (&carol, &bob),
    };
    assert_eq!(peers[0], winner.did);

    let listed = alice.json(&["peer", "list"]).await;
    let row = &listed["peers"][0];
    assert_eq!(
        (&row["alias"], &row["trust"], &row["lease"]["on_expiry"]),
        (&json!("friend"), &json!("untrusted"), &json!("demote"))
    );
    let remaining = row["lease"]["remaining_secs"].as_i64().unwrap();
    assert!((7 * DAY - 120..=7 * DAY).contains(&remaining));
    let notices = alice.notices().await;
    assert_eq!(notices.len(), 1, "{notices:?}");
    for part in [
        "friend",
        winner.did.as_str(),
        "127.0.0.1:",
        "untrusted",
        "demote",
    ] {
        assert!(notices[0].contains(part), "{part} in {notices:?}");
    }

    // The token is spent, also after a restart.
    alice.stop().await;
    alice.start().await;
    alice.invite(&[]).await;
    loser.add(&link, &[]).await;
    alice.audited("invite answer refused", 1).await;
    assert!(!alice.pinned_now(&loser.did).await);
    assert!(alice.wait("1").await.is_none());

    // The winner can talk to Alice, and Alice to the winner.
    winner.send(&alice, "hello", true).await;
    let got = alice.wait("20").await.unwrap();
    assert_eq!(got["message"]["data"]["text"], "hello");
    assert_eq!(got["trust_level"], "untrusted");
    alice.send(winner, "hi", true).await;
    assert!(winner.wait("20").await.is_some());

    for agent in [&alice, &bob, &carol] {
        assert_not_on_disk(agent.dir.path(), token(&link));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_and_misdirected_invites_are_refused() {
    let net = Net::start().await;
    let alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let bob = net.agent("bob", None).await;
    let carol = net.agent("carol", None).await;

    let for_bob = alice.invite(&["--for", &bob.did, "--ttl", "2h"]).await;
    let link = for_bob["link"].as_str().unwrap();
    carol.add(link, &[]).await;
    assert!(alice.wait("1").await.is_none());
    assert!(!alice.pinned_now(&carol.did).await);

    alice.ahead.set(2 * 3600 + 1);
    // A second invite keeps the daemon looking, so the first is refused for its age alone.
    alice.invite(&[]).await;
    bob.add(link, &[]).await;
    alice.audited("invite answer refused", 1).await;
    assert!(!alice.pinned_now(&bob.did).await);

    alice.ahead.set(0);
    let for_bob = alice.invite(&["--for", &bob.did]).await;
    bob.add(for_bob["link"].as_str().unwrap(), &[]).await;
    assert!(alice.pinned(&bob.did).await);
    assert_eq!(alice.policy().allowed_peers, [bob.did.as_str()]);
}

/// With a separate user for the daemon, the operator may use `operator.sock` but not `agent.sock`.
#[tokio::test(flavor = "multi_thread")]
async fn an_operator_who_may_not_use_the_agent_socket_can_answer_an_invite() {
    let net = Net::start().await;
    let alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let own_uid = std::os::unix::fs::MetadataExt::uid(&alice.dir.path().metadata().unwrap());
    let policy = format!("{EMPTY_ALLOWLIST}allowed_uids = [{}]\n", own_uid + 1);
    let bob = net.agent("bob", Some(&policy)).await;
    let agent_socket = AgentClient::new(bob.daemon.as_ref().unwrap().socket_path());
    match agent_socket.call(&AgentOp::Status).await.unwrap() {
        AgentResponse::Error { code, .. } => assert_eq!(code, "unauthorized"),
        other => panic!("expected an error, got {other:?}"),
    }

    let invite = alice.invite(&["--as", "bob"]).await;
    let link = invite["link"].as_str().unwrap();
    let answer = bob.add(link, &["--as", "alice"]).await;
    assert_eq!(answer["status"], "answered");
    assert!(alice.pinned(&bob.did).await);
    assert!(bob.pinned(&alice.did).await);
    for agent in [&alice, &bob] {
        assert_not_on_disk(agent.dir.path(), token(link));
    }
}

/// An agent that cannot answer the invite says so before the peer is admitted.
#[tokio::test(flavor = "multi_thread")]
async fn an_invite_that_cannot_be_answered_changes_nothing() {
    let net = Net::start().await;
    let alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let policy = format!(
        "{EMPTY_ALLOWLIST}allowed_relay_urls = [\"{}\"]\n",
        net.relay.base_url()
    );
    let bob = net.agent("bob", Some(&policy)).await;
    let invite = alice.invite(&[]).await;
    let link = invite["link"].as_str().unwrap();
    let args = ["peer", "add", link, "--as", "alice", "--yes", LOCAL_DID];

    let elsewhere = [&args[..], &["--relay", "http://127.0.0.1:9"]].concat();
    bob.fails(&elsewhere).await;
    assert_eq!(bob.read("policy.toml"), policy);
    assert_eq!(bob.read("aliases.toml"), "");

    // The daemon applies its own blocklist, whatever the caller checked.
    let entry =
        json!([{ "did": alice.did, "name": null, "rejected_at": "", "reason": null }]).to_string();
    std::fs::write(bob.dir.path().join("blocklist.json"), entry).unwrap();
    let check = AgentOp::AnswerInvite {
        peer_did: alice.did.clone(),
        token: None,
        wait_timeout_ms: None,
    };
    match bob.call(check).await {
        AgentResponse::Error { code, .. } => assert_eq!(code, "peer_blocked"),
        other => panic!("expected an error, got {other:?}"),
    }
}

/// Answering an invite is one more way to learn that a registered peer's DID was deactivated. Its
/// old keys must not come back afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn answering_a_deactivated_peer_retires_its_registration() {
    let net = Net::start().await;
    let alice = net.agent("alice", None).await;
    let (gone, active_log) = net.host.deactivated_did();
    let path = "/agents/gone/did.jsonl".to_string();
    let deactivated_log = net
        .host
        .routes
        .lock()
        .insert(path.clone(), active_log.clone())
        .unwrap();
    // This registers the peer, although nobody answers.
    let send = ["send", &gone, "x", LOCAL_DID];
    let registered = stderr(&alice.output(&send).await);
    assert!(!registered.contains("webvh_pin_violation"), "{registered}");
    assert!(alice.live_peer(&gone).await.is_some());

    net.host.routes.lock().insert(path.clone(), deactivated_log);
    let answer = AgentOp::AnswerInvite {
        peer_did: gone.clone(),
        token: None,
        wait_timeout_ms: None,
    };
    match alice.call(answer).await {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, "peer_keys_unavailable");
            assert!(message.contains("deactivated"), "{message}");
        }
        other => panic!("expected an error, got {other:?}"),
    }

    net.host.routes.lock().insert(path, active_log);
    let replayed = stderr(&alice.output(&send).await);
    assert!(replayed.contains("webvh_pin_violation"), "{replayed}");
}

/// A daemon that was not restarted after an upgrade does not know `AnswerInvite`.
#[tokio::test(flavor = "multi_thread")]
async fn a_daemon_that_does_not_know_how_to_answer_changes_nothing() {
    let net = Net::start().await;
    let alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let bob = net.agent("bob", Some(EMPTY_ALLOWLIST)).await;
    let invite = alice.invite(&[]).await;
    let link = invite["link"].as_str().unwrap();

    // Everything but `AnswerInvite` goes to Bob's daemon.
    let old = bob.dir.path().join("old.sock");
    let listener = tokio::net::UnixListener::bind(&old).unwrap();
    let real = AgentClient::new(bob.daemon.as_ref().unwrap().operator_socket_path());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let request = read_cbor_frame(&mut stream).await.unwrap();
            let mut answer = Vec::new();
            match ciborium::from_reader(&request[..]).unwrap() {
                AgentOp::AnswerInvite { .. } => {
                    let refusal = AgentResponse::Error {
                        code: "invalid_op".into(),
                        message: "unknown variant".into(),
                    };
                    ciborium::into_writer(&refusal, &mut answer).unwrap();
                }
                _ => answer = real.call_raw_cbor(&request).await.unwrap(),
            }
            write_cbor_frame(&mut stream, &answer).await.unwrap();
        }
    });

    let socket = old.to_str().unwrap();
    let mut args = vec!["peer", "add", link, "--yes", LOCAL_DID];
    args.extend(["--operator-socket", socket]);
    let err = bob.fails(&args).await;
    assert!(err.contains("restart `layr0 agent`"), "{err}");
    assert_eq!(bob.read("policy.toml"), EMPTY_ALLOWLIST);
}

/// While an invite is open the daemon looks through sealed mail for the answer. Mail from a peer
/// whose DID host is down must still be there when somebody asks for it.
#[tokio::test(flavor = "multi_thread")]
async fn looking_for_invite_answers_never_drops_unread_mail() {
    let net = Net::start().await;
    let bob = net.agent("bob", None).await;
    let policy = format!(
        "peer_mode = \"allowlist\"\nallowed_peers = [\"{}\"]\n",
        bob.did
    );
    let mut alice = net.agent("alice", Some(&policy)).await;
    bob.send(&alice, "unread", true).await;

    let before = net.log_requests("bob");
    net.host.down.store(true, Ordering::SeqCst);
    alice.invite(&[]).await;
    for _ in 0..100 {
        if net.log_requests("bob") > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(net.log_requests("bob") > before, "no sweep looked");
    // Several more sweeps follow.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!alice.read("audit.jsonl").contains("unavailable"));

    // A restart forgets that the host was down.
    net.host.down.store(false, Ordering::SeqCst);
    alice.stop().await;
    alice.start().await;
    let got = alice.wait("20").await.expect("the mail was dropped");
    assert_eq!(got["message"]["data"]["text"], "unread");
}

/// The invite is consumed on disk before the peer is pinned. A daemon that stops in between
/// finishes the pairing when it starts again, and pre-registers the peer's verified Wire v2 keys
/// so its first live message works without hitting `unregistered sender 0x07`.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_pairing_is_finished_after_a_restart() {
    let net = Net::start().await;
    let mut alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let bob_policy = "peer_mode = \"open\"\nallow_sealed_fallback = false\n";
    let bob = net.agent("bob", Some(bob_policy)).await;
    alice.stop().await;
    let pairing = json!({
        "did": bob.did, "alias": "bob", "pinned": false,
        "paired_at": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    });
    let store = json!({ "invites": [], "pairings": [pairing] });
    std::fs::write(alice.dir.path().join("invites.json"), store.to_string()).unwrap();
    alice.start().await;
    assert!(alice.pinned(&bob.did).await);

    // P2-2 #2: `finish_pairings` must also pre-register Bob in Alice's peer book so Bob's
    // immediate live Wire v2 send (`allow_sealed_fallback = false`) succeeds without 0x07 drop.
    let mut registered = false;
    for _ in 0..50 {
        if let AgentResponse::Status { peer_count, .. } = alice.call(AgentOp::Status).await {
            if peer_count == 1 {
                registered = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        registered,
        "finish_pairings must pre-register the crash-recovered peer in peers_by_did"
    );
    let sent = bob
        .json(&["send", &alice.did, "after crash recovery", LOCAL_DID])
        .await;
    assert_eq!(sent["mode"], "wire-v2", "{sent}");
    let got = alice.wait("20").await.expect("alice must receive message");
    assert_eq!(got["message"]["data"]["text"], "after crash recovery");
    assert_eq!(
        alice
            .read("audit.jsonl")
            .matches("\"invite_redeem\"")
            .count(),
        1,
        "crash-recovered pairing must be audited exactly once"
    );

    // Removing the peer also forgets the pairing.
    alice.json(&["peer", "rm", "bob", "--yes"]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!alice.pinned_now(&bob.did).await);
    assert!(alice.notices().await.is_empty());
}

/// An unfinished pairing waits while the blocklist cannot be read, and is dropped if the owner
/// blocked the peer in the meantime.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_blocked_before_it_was_pinned_is_not_pinned() {
    let net = Net::start().await;
    let mut alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let bob = net.agent("bob", None).await;
    alice.stop().await;
    let pairing = json!({
        "did": bob.did, "pinned": false,
        "paired_at": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    });
    let store = json!({ "invites": [], "pairings": [pairing] });
    std::fs::write(alice.dir.path().join("invites.json"), store.to_string()).unwrap();
    let blocklist = alice.dir.path().join("blocklist.json");
    std::fs::write(&blocklist, "not json").unwrap();
    alice.start().await;
    let notices = alice.notices().await;
    assert!(notices[0].contains("not pinned yet"), "{notices:?}");

    let blocked = json!([{ "did": bob.did, "name": null, "rejected_at": "", "reason": null }]);
    let new = alice.dir.path().join("blocklist.new");
    std::fs::write(&new, blocked.to_string()).unwrap();
    std::fs::rename(&new, &blocklist).unwrap();
    alice.audited("denied_blocklist", 1).await;
    assert!(alice.notices().await.is_empty());

    // Unblocking does not bring the spent invite back.
    std::fs::remove_file(&blocklist).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!alice.pinned_now(&bob.did).await);
    assert!(alice.policy().allowed_peers.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pinned_peer_that_redeems_an_invite_keeps_its_trust_and_the_notice_says_so() {
    let net = Net::start().await;
    let alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let bob = net.agent("bob", None).await;
    alice.add(&bob.did, &[]).await;
    let trust = json!([{ "did": bob.did, "name": null, "trust_tier": "trusted" }]);
    std::fs::write(alice.dir.path().join("allowlist.json"), trust.to_string()).unwrap();

    let invite = alice.invite(&[]).await;
    bob.add(invite["link"].as_str().unwrap(), &[]).await;
    alice.audited("\"invite_redeem\"", 1).await;
    let notices = alice.notices().await;
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(
        notices[0].contains("Its trust level is trusted."),
        "{notices:?}"
    );
    assert!(!notices[0].contains("untrusted"), "{notices:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_operator_socket_manages_peers() {
    let net = Net::start().await;
    let alice = net.agent("alice", None).await;
    let agent_socket = AgentClient::new(alice.daemon.as_ref().unwrap().socket_path());
    let create = AgentOp::CreateInvite {
        token_sha256: "00".repeat(32),
        ttl_secs: 3600,
        alias: None,
        bound_did: None,
        peer_ttl_secs: None,
        on_expiry: Default::default(),
    };
    let id = "inv-00000000".to_string();
    for op in [
        AgentOp::ListPeers,
        AgentOp::ReloadPeers { disconnect: None },
        create.clone(),
        AgentOp::ListInvites,
        AgentOp::RevokeInvite { id },
        AgentOp::AnswerInvite {
            peer_did: alice.did.clone(),
            token: None,
            wait_timeout_ms: None,
        },
    ] {
        match agent_socket.call(&op).await.unwrap() {
            AgentResponse::Error { code, .. } => assert_eq!(code, "operator_channel_required"),
            other => panic!("expected an error, got {other:?}"),
        }
    }
    assert!(!alice.dir.path().join("invites.json").exists());

    // No more than 16 can be open.
    for _ in 0..16 {
        let made = alice.call(create.clone()).await;
        assert!(matches!(made, AgentResponse::Invites { .. }), "{made:?}");
    }
    assert!(matches!(
        alice.call(create).await,
        AgentResponse::Error { .. }
    ));

    let tools = layr0_mcp::tools::tool_list();
    let tools = tools.as_array().unwrap();
    assert!(!tools.is_empty());
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        for word in [
            "invite", "pair", "lease", "renew", "peer_add", "peer_rm", "policy",
        ] {
            assert!(!name.contains(word), "{name}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_deny_lease_ends_the_session_until_it_is_renewed() {
    let net = Net::start().await;
    let alice = net.agent("alice", None).await;
    let bob = net.agent("bob", None).await;
    alice
        .add(&bob.did, &["--pin", "--as", "bob", "--ttl", "30d"])
        .await;
    alice.send(&bob, "hello", true).await;
    assert!(alice.live_peer(&bob.did).await.unwrap().admitted);
    assert!(alice.notices().await.is_empty());

    alice.ahead.set(30 * DAY);
    alice.audited("\"peer_evict\"", 1).await;
    let peer = alice.live_peer(&bob.did).await.unwrap();
    assert!(peer.pinned && !peer.admitted && !peer.session);
    bob.send(&alice, "refused", true).await;
    assert!(alice.wait("2").await.is_none());
    let notices = alice.notices().await;
    assert_eq!(notices.len(), 1);
    assert!(notices[0].contains("bob") && notices[0].contains("layr0 peer renew"));
    // Many ticks have passed. The expiry is on record once.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let expiries = alice.read("audit.jsonl").matches("\"peer_lease\"").count();
    assert_eq!(expiries, 1);

    let renewed = alice.json(&["peer", "renew", "bob", "--ttl", "60d"]).await;
    assert_eq!(renewed["status"], "renewed");
    assert_eq!(renewed["lease"]["on_expiry"], "deny");
    assert!(alice.notices().await.is_empty());
    assert!(alice.live_peer(&bob.did).await.unwrap().admitted);
    bob.send(&alice, "welcome back", true).await;
    let got = alice.wait("20").await.unwrap();
    assert_eq!(got["message"]["data"]["text"], "welcome back");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_demote_lease_keeps_the_peer_but_not_its_trust() {
    let net = Net::start().await;
    let alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let bob = net.agent("bob", None).await;
    let trusted = json!([{
        "did": bob.did, "name": null, "trust_tier": "trusted"
    }]);
    std::fs::write(alice.dir.path().join("allowlist.json"), trusted.to_string()).unwrap();
    alice
        .add(&bob.did, &["--ttl", "1h", "--on-expiry", "demote"])
        .await;
    bob.send(&alice, "before", true).await;
    assert_eq!(alice.wait("20").await.unwrap()["trust_level"], "trusted");

    // `layr0 wait` judges trust by its own clock, so move the lease instead of the clock.
    let policy = alice.read("policy.toml");
    let (head, tail) = policy.split_once("expires_at = \"").unwrap();
    let past = format!("{head}expires_at = \"2026-01-01T00:00:00Z{}", &tail[20..]);
    std::fs::write(alice.dir.path().join("policy.toml"), past).unwrap();
    let listed = alice.json(&["peer", "list"]).await;
    assert_eq!(listed["drift"].as_array().unwrap().len(), 1, "{listed}");
    alice.json(&["peer", "reload"]).await;

    bob.send(&alice, "after", true).await;
    let got = alice.wait("20").await.unwrap();
    assert_eq!(got["message"]["data"]["text"], "after");
    assert_eq!(got["trust_level"], "untrusted");
    let listed = alice.json(&["peer", "list"]).await;
    let row = &listed["peers"][0];
    assert_eq!(
        (&row["trust"], &row["admitted"], &row["lease"]["expired"]),
        (&json!("untrusted"), &json!(true), &json!(true))
    );
    assert!(alice.notices().await[0].contains("it is untrusted"));

    alice
        .json(&["peer", "renew", &bob.did, "--clear-expiry"])
        .await;
    let listed = alice.json(&["peer", "list"]).await;
    let row = &listed["peers"][0];
    assert_eq!(
        (&row["trust"], &row["lease"]),
        (&json!("trusted"), &Value::Null)
    );
    assert!(alice.notices().await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn hand_edits_show_as_drift_until_they_are_applied() {
    let net = Net::start().await;
    let mut alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let bob = net.agent("bob", None).await;
    let path = alice.dir.path().join("policy.toml");
    let edited = format!(
        "peer_mode = \"allowlist\"\nallowed_peers = [\"{}\"]\n",
        bob.did
    );
    std::fs::write(&path, &edited).unwrap();
    let listed = alice.json(&["peer", "list"]).await;
    assert_eq!(listed["drift"].as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(listed["peers"][0]["pinned"], true);
    assert_eq!(listed["peers"][0]["admitted"], false);

    alice.json(&["peer", "reload"]).await;
    let listed = alice.json(&["peer", "list"]).await;
    assert_eq!(listed["drift"], json!([]));
    assert_eq!(listed["peers"][0]["admitted"], true);

    // A broken or missing file leaves the peers in force alone.
    std::fs::write(&path, "peer_mode = \"opne\"\n").unwrap();
    alice.fails(&["peer", "reload"]).await;
    let listed = alice.json(&["peer", "list"]).await;
    assert_eq!(listed["drift"].as_array().unwrap().len(), 1, "{listed}");
    std::fs::remove_file(&path).unwrap();
    let err = alice.fails(&["peer", "reload"]).await;
    assert!(err.contains("is missing"), "{err}");
    assert_eq!(alice.live().await.0, PeerMode::Allowlist);
    assert!(alice.pinned_now(&bob.did).await);

    // Without a daemon the file is edited all the same.
    std::fs::write(&path, &edited).unwrap();
    alice.stop().await;
    let removed = alice.json(&["peer", "rm", &bob.did, "--yes"]).await;
    assert_eq!(removed["applied"], "at_next_start");
    let listed = alice.json(&["peer", "list"]).await;
    assert_eq!(
        (&listed["running"], &listed["peers"]),
        (&json!(false), &json!([]))
    );
    let err = alice.fails(&["peer", "invite"]).await;
    assert!(err.contains("start `layr0 agent`"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_add_works_without_yes_on_non_tty_while_peer_rm_requires_yes() {
    let net = Net::start().await;
    let alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let bob = net.agent("bob", Some(EMPTY_ALLOWLIST)).await;
    let carol = net.agent("carol", None).await;

    // Raw DID: `peer add` succeeds on non-TTY / closed stdin WITHOUT `--yes`, still verifies the
    // DID log, prints Host/SCID/DID summary to stderr, and pins as `untrusted`.
    let raw_out = alice
        .output(&["peer", "add", &bob.did, "--as", "bob", LOCAL_DID, "--json"])
        .await;
    assert!(raw_out.status.success(), "{}", stderr(&raw_out));
    let raw_err = stderr(&raw_out);
    assert!(raw_err.contains("Host"), "{raw_err}");
    assert!(raw_err.contains("SCID"), "{raw_err}");
    assert!(raw_err.contains(&bob.did), "{raw_err}");
    let raw_json: Value = serde_json::from_slice(&raw_out.stdout).unwrap();
    assert_eq!(raw_json["status"], "added");
    assert_eq!(raw_json["pinned"], true);
    let listed = alice.json(&["peer", "list"]).await;
    assert_eq!(listed["peers"][0]["trust"], "untrusted");

    // Invite link: `peer add '<link>'` succeeds on non-TTY / closed stdin WITHOUT `--yes`,
    // verifies the inviter's DID log, prints summary, and pairs both sides as `untrusted`.
    let invite = alice.invite(&["--as", "carol"]).await;
    let link = invite["link"].as_str().unwrap();
    let inv_out = carol
        .output(&["peer", "add", link, "--as", "alice", LOCAL_DID, "--json"])
        .await;
    assert!(inv_out.status.success(), "{}", stderr(&inv_out));
    let inv_err = stderr(&inv_out);
    assert!(inv_err.contains("Host"), "{inv_err}");
    assert!(inv_err.contains("SCID"), "{inv_err}");
    assert!(inv_err.contains(&alice.did), "{inv_err}");
    let inv_json: Value = serde_json::from_slice(&inv_out.stdout).unwrap();
    assert_eq!(inv_json["status"], "answered");
    assert!(alice.pinned(&carol.did).await);

    // `-y` and `--yes` both remain accepted on `peer add` as backward-compatible no-ops.
    for flag in ["-y", "--yes"] {
        let compat = alice
            .output(&["peer", "add", &bob.did, flag, LOCAL_DID, "--json"])
            .await;
        assert!(compat.status.success(), "{flag}: {}", stderr(&compat));
    }

    // Destructive `peer rm` WITHOUT `--yes` on non-TTY / closed stdin fails immediately (never
    // hangs) with a clear message and changes nothing.
    let rm_err = alice.fails(&["peer", "rm", "bob"]).await;
    assert!(rm_err.contains("pass --yes to confirm removal"), "{rm_err}");
    assert!(alice.pinned_now(&bob.did).await);

    // `peer rm --yes` removes the peer cleanly.
    let removed = alice.json(&["peer", "rm", "bob", "--yes"]).await;
    assert_eq!(removed["status"], "removed");
    assert!(!alice.pinned_now(&bob.did).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn unsafe_or_unclear_requests_change_nothing() {
    let net = Net::start().await;
    let alice = net.agent("alice", Some(EMPTY_ALLOWLIST)).await;
    let bob = net.agent("bob", None).await;
    let link = alice.invite(&[]).await["link"]
        .as_str()
        .unwrap()
        .to_string();
    let missing = bob.did.replace("agents:bob", "agents:nobody");
    let cases: &[(&[&str], &str)] = &[
        (&["peer", "rm", &bob.did], "pass --yes to confirm removal"),
        (&["peer", "add", &missing, LOCAL_DID], "cannot verify"),
        (&["peer", "add", &alice.did, LOCAL_DID], "this agent itself"),
        (&["peer", "add", &link, LOCAL_DID], "your own invite"),
        (
            &["peer", "add", &link[..link.len() - 2], LOCAL_DID],
            "cut off",
        ),
        (
            &[
                "peer",
                "add",
                &bob.did,
                LOCAL_DID,
                "--expires",
                "2020-01-01T00:00:00Z",
            ],
            "in the past",
        ),
        (
            &["peer", "add", &bob.did, LOCAL_DID, "--on-expiry", "deny"],
            "needs --ttl",
        ),
        (&["peer", "renew", &bob.did, "--ttl", "1d"], "is not a peer"),
    ];
    for (args, reason) in cases {
        let err = alice.fails(args).await;
        assert!(err.contains(reason), "{args:?}: {err}");
        assert!(!err.contains(&token(&link)[..20]), "{err}");
    }
    let entry = json!([{ "did": bob.did, "name": null, "rejected_at": "2026-01-01T00:00:00Z", "reason": null }]);
    std::fs::write(alice.dir.path().join("blocklist.json"), entry.to_string()).unwrap();
    let err = alice
        .fails(&["peer", "add", &bob.did, "--yes", LOCAL_DID])
        .await;
    assert!(err.contains("blocklist"), "{err}");
    // An invite does not get past the blocklist either.
    bob.add(&link, &[]).await;
    assert!(alice.wait("1").await.is_none());
    assert_eq!(alice.read("policy.toml"), EMPTY_ALLOWLIST);
}

/// `examples/orca-wake/test_orca_wake.py` runs the same cases with both of its parsers.
#[test]
fn policy_vectors_match_the_wake_script_and_the_mcp_server() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/orca-wake/policy_vectors.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let peer = vectors["peer"].as_str().unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() > 40);
    for case in cases {
        let text = case["toml"].as_str().unwrap().replace("PEER", peer);
        let admitted = PolicyConfig::from_toml(&text).ok().map(|(policy, _)| {
            let now = vectors["now"].as_i64().unwrap();
            policy.evaluate_peer_at(peer, now) == PolicyDecision::Allowed
        });
        assert_eq!(json!(admitted), case["admitted"], "{}", case["name"]);
        let trust_withheld = PolicyConfig::from_toml(&text).map_or(true, |(policy, _)| {
            let now = vectors["now"].as_i64().unwrap();
            let lease = policy.peer_leases.get(peer);
            lease.is_some_and(|lease| lease.is_expired(now))
        });
        assert_eq!(
            json!(trust_withheld),
            case["trust_withheld"],
            "{}",
            case["name"]
        );
    }
}

/// `layr0-mcp` and the wake script each have a list of the keys in `policy.toml`. A key that is
/// added to `PolicyConfig` alone fails here.
#[test]
fn every_policy_key_is_type_checked_by_all_three_readers() {
    let peer = "did:key:z6MkPeer";
    let every_key = PolicyConfig {
        bound_from: Some(String::new()),
        multimail_service_did: Some(String::new()),
        https_proxy: Some(String::new()),
        peer_leases: [(
            peer.to_string(),
            layr0_mcp::leases::PeerLease {
                expires_at: layr0_mcp::leases::Timestamp(0),
                on_expiry: Default::default(),
            },
        )]
        .into(),
        ..PolicyConfig::default()
    };
    let keys = serde_json::to_value(every_key).unwrap();
    let script = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/orca-wake/layr0-orca-wake.py"),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    for key in keys.as_object().unwrap().keys() {
        // No key holds a date-time.
        let text = format!("{key} = 2030-01-01T00:00:00Z\n");
        assert!(PolicyConfig::from_toml(&text).is_err(), "{key}");
        std::fs::write(dir.path().join("policy.toml"), text).unwrap();
        assert!(
            layr0_mcp::leases::lease_withholds_trust(dir.path(), peer, 0),
            "{key} is missing in mcp/src/leases.rs"
        );
        assert!(
            script.contains(&format!("\"{key}\"")),
            "{key} is missing in the wake script"
        );
    }
}

/// Start a tiny HTTP relay proxy in front of `upstream_url` that suppresses
/// `GET /v2/messages?...type=sealed_pq_v1` (used by `sweep_invites`) while
/// `hold_invite_sweep` is `true`, forwarding all other requests (including
/// `session_setup` `0x07` packets!) directly to `upstream_url`.
async fn start_delayed_invite_relay_with_proxy(
    hold_invite_sweep: Arc<AtomicBool>,
) -> (RelayServer, TempDir, String) {
    use axum::body::{to_bytes, Body};
    use axum::extract::State;
    use axum::http::{Request, Response, StatusCode};
    use axum::Router;
    use layr0_relay::config::RelayConfig;

    #[derive(Clone)]
    struct ProxyState {
        upstream: String,
        hold: Arc<AtomicBool>,
        client: reqwest::Client,
    }

    async fn forward(State(state): State<ProxyState>, req: Request<Body>) -> Response<Body> {
        let path_and_query = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        if req.method() == axum::http::Method::GET
            && path_and_query.starts_with("/v2/messages")
            && path_and_query.contains("type=sealed_pq_v1")
            && state.hold.load(Ordering::SeqCst)
        {
            return Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"messages":[],"has_more":false}"#))
                .unwrap();
        }

        let target = format!("{}{}", state.upstream, path_and_query);
        let method = req.method().clone();
        let headers = req.headers().clone();
        let body = to_bytes(req.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap_or_default();

        let mut out = state.client.request(method, target).body(body);
        for (name, value) in &headers {
            if name != axum::http::header::HOST {
                out = out.header(name, value);
            }
        }
        match out.send().await {
            Ok(resp) => {
                let status = resp.status();
                let resp_headers = resp.headers().clone();
                let bytes = resp.bytes().await.unwrap_or_default();
                let mut builder = Response::builder().status(status);
                for (name, value) in &resp_headers {
                    if name != axum::http::header::TRANSFER_ENCODING {
                        builder = builder.header(name, value);
                    }
                }
                builder.body(Body::from(bytes)).unwrap()
            }
            Err(_) => Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Body::empty())
                .unwrap(),
        }
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let proxy_url = format!("http://{proxy_addr}");

    let relay_dir = TempDir::new().unwrap();
    let relay = RelayServer::start(RelayConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        db_path: relay_dir.path().join("r.db").to_string_lossy().into_owned(),
        public_url: Some(proxy_url.clone()),
        allow_insecure_local_did: true,
        ..RelayConfig::default()
    })
    .await
    .unwrap();

    let state = ProxyState {
        upstream: relay.base_url(),
        hold: hold_invite_sweep,
        client: reqwest::Client::new(),
    };
    let app = Router::new().fallback(forward).with_state(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (relay, relay_dir, proxy_url)
}

/// Regression test for the post-invite `unregistered sender 0x07` race:
/// 1. Normal `peer add <invite>` waits for inviter registration & Wire v2 readiness, so the
///    first message delivers cleanly over forward-secret Wire v2 with zero `0x07` drops.
/// 2. Even when the invitee uses `--no-wait` and sends immediately while a slow inviter daemon
///    actively drops the early `0x07` and only processes the invite-accept ~400 ms AFTER the
///    first send starts, bounded post-pairing retry STILL delivers the first message over
///    forward-secret Wire v2 (`allow_sealed_fallback = false`, `mode == "wire-v2"`).
#[tokio::test(flavor = "multi_thread")]
async fn post_invite_delayed_inviter_still_delivers_first_wire_v2_message() {
    let net = Net::start().await;

    // Part 1: live inviter + default `peer add <invite>` confirms Wire v2 readiness before returning.
    let alice_fast = net.agent("alicefast", Some(EMPTY_ALLOWLIST)).await;
    let bob_fast_policy = format!("{EMPTY_ALLOWLIST}allow_sealed_fallback = false\n");
    let bob_fast = net.agent("bobfast", Some(&bob_fast_policy)).await;
    let fast_invite = alice_fast.invite(&["--as", "bobfast"]).await;
    let fast_link = fast_invite["link"].as_str().unwrap();

    let answered = bob_fast.add(fast_link, &["--as", "alicefast"]).await;
    assert_eq!(answered["status"], "answered");
    assert_eq!(answered["session_ready"], true, "{answered}");

    // Inviter must have pre-registered the invitee in its peer book (never left at peers=0).
    let alice_fast_status = AgentClient::new(alice_fast.daemon.as_ref().unwrap().socket_path())
        .call(&AgentOp::Status)
        .await
        .unwrap();
    match alice_fast_status {
        AgentResponse::Status { peer_count, .. } => {
            assert_eq!(
                peer_count, 1,
                "invite_redeem -> paired must register invitee in inviter peer book"
            );
        }
        other => panic!("unexpected alice_fast status: {other:?}"),
    }

    let fast_sent = bob_fast
        .json(&["send", "alicefast", "hello fast wire-v2", LOCAL_DID])
        .await;
    assert_eq!(fast_sent["mode"], "wire-v2", "{fast_sent}");
    let got_fast = alice_fast.wait("20").await.unwrap_or_else(|| {
        panic!(
            "alice_fast did not receive fast wire-v2 message!\nalice audit:\n{}\nbob audit:\n{}",
            alice_fast.read("audit.jsonl"),
            bob_fast.read("audit.jsonl"),
        )
    });
    assert_eq!(got_fast["message"]["data"]["text"], "hello fast wire-v2");
    let alice_fast_audit = alice_fast.read("audit.jsonl");
    assert!(
        !alice_fast_audit.contains("unregistered sender 0x07 dropped"),
        "fast post-invite path must not drop unregistered 0x07: {alice_fast_audit}"
    );
    assert!(
        !alice_fast_audit.contains("sender denied by allowed_peers"),
        "fast post-invite path must not emit premature 0x07 before pair-accept: {alice_fast_audit}"
    );
    assert_eq!(
        alice_fast_audit.matches("\"invite_redeem\"").count(),
        1,
        "fast post-invite path must redeem invite exactly once: {alice_fast_audit}"
    );
    let bob_fast_audit = bob_fast.read("audit.jsonl");
    assert!(
        !bob_fast_audit.contains("peer not found for receiver index"),
        "fast post-invite path must not orphan an in-flight 0x08 receiver index: {bob_fast_audit}"
    );

    // Part 2: slow inviter daemon whose invite sweep is held back until 400 ms AFTER the
    // invitee starts sending its first Wire v2 message (so Alice actively drops Bob's early
    // 0x07 before redeeming the invite!).
    let hold_invite_sweep = Arc::new(AtomicBool::new(true));
    let (_delayed_relay, _delayed_relay_dir, proxy_url) =
        start_delayed_invite_relay_with_proxy(hold_invite_sweep.clone()).await;

    let spawn_on_proxy = |name: &str, policy: &str| {
        let dir = TempDir::new().unwrap();
        let did = net.host.create_agent(dir.path(), name);
        std::fs::write(dir.path().join("policy.toml"), policy).unwrap();
        let ahead = Ahead::default();
        let proxy = proxy_url.clone();
        async move {
            let mut cfg = layr0::agent::AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
            cfg.accept_weak_custody = true;
            cfg.allow_insecure_local_relay = true;
            cfg.relay_url = Some(proxy.clone());
            cfg.relay_ws_enabled = false;
            cfg.relay_poll_interval = Duration::from_millis(80);
            cfg.relay_idle_poll_interval = Duration::from_millis(80);
            cfg.tick_interval = Duration::from_millis(100);
            cfg.clock = ahead.clock();
            let daemon = layr0::agent::AgentDaemon::start(cfg)
                .await
                .unwrap()
                .spawn_serving()
                .await
                .unwrap();
            Agent {
                dir,
                did,
                relay_url: proxy,
                ahead,
                daemon: Some(daemon),
            }
        }
    };

    let alice = spawn_on_proxy("aliceslow", EMPTY_ALLOWLIST).await;
    let bob_policy = format!("{EMPTY_ALLOWLIST}allow_sealed_fallback = false\n");
    let bob = spawn_on_proxy("bobslow", &bob_policy).await;

    let invite = alice.invite(&["--as", "bobslow"]).await;
    let link = invite["link"].as_str().unwrap();

    // Invitee answers with `--no-wait` so it returns immediately while inviter has NOT yet
    // processed the invite-accept.
    let ans = bob.add(link, &["--as", "aliceslow", "--no-wait"]).await;
    assert_eq!(ans["status"], "answered");
    assert_eq!(ans["session_ready"], false, "{ans}");

    // Invitee immediately sends its first live Wire v2 message via `AgentOp::Send` (as `layr0 mcp`
    // and daemon clients do, with `sealed: Some(false)` and `allow_sealed_fallback = false`).
    // Release the inviter's invite sweep 400 ms AFTER the send starts (by which time Alice's
    // 80 ms poller has already dropped Bob's first 0x07!).
    let hold_release = hold_invite_sweep.clone();
    let release_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        hold_release.store(false, Ordering::SeqCst);
    });

    let bob_agent = AgentClient::new(bob.daemon.as_ref().unwrap().socket_path());
    let send_resp = bob_agent
        .call(&AgentOp::Send {
            peer_did: alice.did.clone(),
            payload: b"first delayed post-invite message".to_vec(),
            sealed: Some(false),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    release_task.await.unwrap();
    match send_resp {
        AgentResponse::Sent {
            sealed: false,
            wire_version: 2,
            ..
        } => {}
        other => {
            panic!("delayed post-invite Wire v2 AgentOp::Send must succeed cleanly, got: {other:?}")
        }
    }

    let got = alice
        .wait("20")
        .await
        .expect("inviter must receive first message");
    assert_eq!(
        got["message"]["data"]["text"],
        "first delayed post-invite message"
    );
    let bob_slow_audit = bob.read("audit.jsonl");
    assert!(
        !bob_slow_audit.contains("peer not found for receiver index"),
        "post-invite 0x07 retry must keep receiver index alive for in-flight 0x08: {bob_slow_audit}"
    );
}

/// Fail-closed security invariant: a genuinely unauthorized/unpaired sender MUST still be
/// rejected fail-closed on `0x07` (both in allowlist mode and in open mode when unregistered)
/// without hanging or bypassing admission.
#[tokio::test(flavor = "multi_thread")]
async fn unauthorized_unpaired_sender_still_rejected_fail_closed_with_0x07() {
    let net = Net::start().await;

    // 1. Allowlist mode: unpaired Mallory is rejected with `sender denied by allowed_peers`.
    let alice_allowlist = net.agent("aliceallow", Some(EMPTY_ALLOWLIST)).await;
    let mallory_policy = "peer_mode = \"open\"\nallow_sealed_fallback = false\n";
    let mallory = net.agent("mallory07", Some(mallory_policy)).await;

    let started = std::time::Instant::now();
    let err = mallory
        .fails(&["send", &alice_allowlist.did, "intrusion", LOCAL_DID])
        .await;
    assert!(
        started.elapsed() < Duration::from_secs(12),
        "unauthorized send must fail in bounded time, took {:?}",
        started.elapsed()
    );
    assert!(
        err.contains("encrypt_failed") || err.contains("not ready"),
        "{err}"
    );
    assert!(alice_allowlist.wait("1").await.is_none());
    alice_allowlist
        .audited("sender denied by allowed_peers", 1)
        .await;

    // 2. Open mode without prior registration: Mallory's `0x07` is still rejected fail-closed
    //    with `unregistered sender 0x07 dropped` and never bypasses admission.
    let alice_open = net.agent("aliceopen", None).await;
    // Give alice_open an unrelated peer so its background poller actively drains `session_setup`.
    let dummy = net.agent("dummypeer", None).await;
    alice_open.send(&dummy, "prime", true).await;

    let started = std::time::Instant::now();
    let err = mallory
        .fails(&["send", &alice_open.did, "unregistered 0x07", LOCAL_DID])
        .await;
    assert!(
        started.elapsed() < Duration::from_secs(12),
        "unregistered open-mode send must fail in bounded time, took {:?}",
        started.elapsed()
    );
    assert!(
        err.contains("encrypt_failed") || err.contains("not ready"),
        "{err}"
    );
    alice_open
        .audited("unregistered sender 0x07 dropped", 1)
        .await;
    assert!(alice_open.wait("1").await.is_none());
}

/// Regression test (P1-1): when Alice removes Bob (`peer rm`) and later invites Bob again, Bob
/// still holds his old local Wire v2 session. Answering the new invite MUST retire that stale
/// session instead of falsely reporting `session_ready: true` on a dead session and silently
/// losing the next message (tested for both default wait and `--no-wait`).
#[tokio::test(flavor = "multi_thread")]
async fn peer_rm_then_reinvite_reestablishes_live_session_and_delivers_message() {
    let net = Net::start().await;
    let alice = net.agent("aliceremove", Some(EMPTY_ALLOWLIST)).await;
    let bob_policy = format!("{EMPTY_ALLOWLIST}allow_sealed_fallback = false\n");
    let bob = net.agent("bobremove", Some(&bob_policy)).await;

    // 1. Initial invite pairing + first live Wire v2 message.
    let inv1 = alice.invite(&["--as", "bobremove"]).await;
    let ans1 = bob
        .add(inv1["link"].as_str().unwrap(), &["--as", "aliceremove"])
        .await;
    assert_eq!(ans1["status"], "answered");
    assert_eq!(ans1["session_ready"], true, "{ans1}");

    let sent1 = bob.json(&["send", "aliceremove", "one", LOCAL_DID]).await;
    assert_eq!(sent1["mode"], "wire-v2", "{sent1}");
    let got1 = alice.wait("20").await.expect("alice must receive one");
    assert_eq!(got1["message"]["data"]["text"], "one");

    // 2. Alice removes Bob; Bob still holds his dead local upgraded session.
    let removed = alice.json(&["peer", "rm", "bobremove", "--yes"]).await;
    assert_eq!(removed["status"], "removed");
    assert!(!alice.pinned_now(&bob.did).await);

    // 3. Alice invites Bob again; Bob re-answers (default wait) and sends `two`.
    let inv2 = alice.invite(&["--as", "bobremove"]).await;
    let ans2 = bob
        .add(inv2["link"].as_str().unwrap(), &["--as", "aliceremove"])
        .await;
    assert_eq!(ans2["status"], "answered");
    assert_eq!(ans2["session_ready"], true, "{ans2}");

    let sent2 = bob.json(&["send", "aliceremove", "two", LOCAL_DID]).await;
    assert_eq!(sent2["mode"], "wire-v2", "{sent2}");
    let got2 = alice.wait("20").await.unwrap_or_else(|| {
        panic!(
            "alice must receive `two` after peer rm + re-invite!\nalice audit:\n{}\nbob audit:\n{}",
            alice.read("audit.jsonl"),
            bob.read("audit.jsonl"),
        )
    });
    assert_eq!(got2["message"]["data"]["text"], "two");

    // 4. Repeat with `--no-wait` so stale local session retirement is also proven without waiting.
    alice.json(&["peer", "rm", "bobremove", "--yes"]).await;
    let inv3 = alice.invite(&["--as", "bobremove"]).await;
    let ans3 = bob
        .add(
            inv3["link"].as_str().unwrap(),
            &["--as", "aliceremove", "--no-wait"],
        )
        .await;
    assert_eq!(ans3["status"], "answered");
    assert_eq!(ans3["session_ready"], false, "{ans3}");

    let sent3 = bob.json(&["send", "aliceremove", "three", LOCAL_DID]).await;
    assert_eq!(sent3["mode"], "wire-v2", "{sent3}");
    let got3 = alice
        .wait("20")
        .await
        .expect("alice must receive `three` after peer rm + --no-wait re-invite");
    assert_eq!(got3["message"]["data"]["text"], "three");
}

/// Regression test (P2-2 #3): when an inviter already holds a live Wire v2 session with a peer
/// and redeems a second invite from that same peer (invoking `register_invited_peer` ->
/// `op_ensure_peer_quiet`), `reuse_if_unchanged` MUST preserve the live session instead of
/// retiring it and causing the peer's next packet to fail with `peer not found for receiver index`.
#[tokio::test(flavor = "multi_thread")]
async fn re_redeeming_invite_with_live_session_preserves_session_on_inviter() {
    let net = Net::start().await;
    let alice = net.agent("alicereuse", Some(EMPTY_ALLOWLIST)).await;
    let bob_policy = format!("{EMPTY_ALLOWLIST}allow_sealed_fallback = false\n");
    let bob = net.agent("bobreuse", Some(&bob_policy)).await;

    // 1. Pair via invite #1 and confirm live Wire v2 session works.
    let inv1 = alice.invite(&["--as", "bobreuse"]).await;
    let ans1 = bob
        .add(inv1["link"].as_str().unwrap(), &["--as", "alicereuse"])
        .await;
    assert_eq!(ans1["session_ready"], true, "{ans1}");

    let sent1 = bob
        .json(&["send", "alicereuse", "before re-redeem", LOCAL_DID])
        .await;
    assert_eq!(sent1["mode"], "wire-v2", "{sent1}");
    assert_eq!(
        alice.wait("20").await.unwrap()["message"]["data"]["text"],
        "before re-redeem"
    );
    assert!(alice.live_peer(&bob.did).await.unwrap().session);

    // 2. Alice opens invite #2; Bob sends the raw `layr0-pair-accept-v1` sealed message WITHOUT
    //    resetting Bob's live Wire v2 session, forcing Alice to run `register_invited_peer` while
    //    her live session with Bob is active.
    let inv2 = alice.invite(&[]).await;
    let tok2 = token(inv2["link"].as_str().unwrap()).to_string();
    let raw_accept = json!({ "type": "layr0-pair-accept-v1", "token": tok2 }).to_string();
    let bob_agent = AgentClient::new(bob.daemon.as_ref().unwrap().socket_path());
    match bob_agent
        .call(&AgentOp::Send {
            peer_did: alice.did.clone(),
            payload: raw_accept.into_bytes(),
            sealed: Some(true),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap()
    {
        AgentResponse::Sent { sealed: true, .. } => {}
        other => panic!("expected sealed pair-accept send, got {other:?}"),
    }

    // Wait for Alice to redeem invite #2 AND finish `register_invited_peer` (`connect` #2).
    alice.audited("\"invite_redeem\"", 2).await;
    alice.audited("\"op\":\"connect\"", 2).await;

    // 3. Alice's live session with Bob MUST still be intact, and Bob's next packet under the
    //    existing Wire v2 session MUST decrypt cleanly on Alice!
    assert!(
        alice.live_peer(&bob.did).await.unwrap().session,
        "register_invited_peer with unchanged verified keys must keep Alice's live session intact"
    );
    match bob_agent
        .call(&AgentOp::Send {
            peer_did: alice.did.clone(),
            payload: b"after re-redeem".to_vec(),
            sealed: Some(false),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap()
    {
        AgentResponse::Sent {
            sealed: false,
            wire_version: 2,
            ..
        } => {}
        other => panic!("expected live Wire v2 send, got {other:?}"),
    }
    let got2 = alice.wait("20").await.unwrap_or_else(|| {
        panic!(
            "alice dropped packet after re-redeem (session clobbered)!\nalice audit:\n{}",
            alice.read("audit.jsonl")
        )
    });
    assert_eq!(got2["message"]["data"]["text"], "after re-redeem");
}

/// Regression test (Round 2 P1-1): when Alice and Bob are already paired with a live 0s-idle
/// Wire v2 session, Alice creates a second invite, Bob runs `layr0 peer add <link>` (both
/// default wait AND `--no-wait`), and **Alice (inviter) speaks first** immediately, Bob MUST
/// keep the pre-invite session draining for inbound decryption so Alice's message is delivered
/// cleanly with zero `decrypt failed` audit entries, and Bob's subsequent reply also delivers.
#[tokio::test(flavor = "multi_thread")]
async fn second_invite_on_live_session_delivers_when_inviter_speaks_first() {
    let net = Net::start().await;
    let strict_policy = format!("{EMPTY_ALLOWLIST}allow_sealed_fallback = false\n");
    let alice = net.agent("alicelivereinv", Some(&strict_policy)).await;
    let bob = net.agent("boblivereinv", Some(&strict_policy)).await;

    // 1. Initial pairing + live traffic so Alice's session freshness mark is 0s old.
    let inv1 = alice.invite(&["--as", "boblivereinv"]).await;
    let ans1 = bob
        .add(inv1["link"].as_str().unwrap(), &["--as", "alicelivereinv"])
        .await;
    assert_eq!(ans1["status"], "answered");
    assert_eq!(ans1["session_ready"], true, "{ans1}");

    let seed = bob
        .json(&["send", "alicelivereinv", "seed-live", LOCAL_DID])
        .await;
    assert_eq!(seed["mode"], "wire-v2", "{seed}");
    assert_eq!(
        alice.wait("20").await.unwrap()["message"]["data"]["text"],
        "seed-live"
    );

    // 2. Part A (default wait): Alice creates a second invite, Bob answers with default wait,
    //    and Alice speaks first immediately under her kept 0s-idle Wire v2 session.
    let inv2 = alice.invite(&[]).await;
    let ans2 = bob.add(inv2["link"].as_str().unwrap(), &[]).await;
    assert_eq!(ans2["status"], "answered");
    assert_eq!(ans2["session_ready"], true, "{ans2}");

    let alice_sent_a = alice
        .json(&[
            "send",
            "boblivereinv",
            "alice speaks first default",
            LOCAL_DID,
        ])
        .await;
    assert_eq!(alice_sent_a["mode"], "wire-v2", "{alice_sent_a}");
    let bob_got_a = bob.wait("20").await.unwrap_or_else(|| {
        panic!(
            "bob lost inviter message after second invite (default wait)!\nalice audit:\n{}\nbob audit:\n{}",
            alice.read("audit.jsonl"),
            bob.read("audit.jsonl"),
        )
    });
    assert_eq!(
        bob_got_a["message"]["data"]["text"],
        "alice speaks first default"
    );
    let bob_audit_a = bob.read("audit.jsonl");
    assert!(
        !bob_audit_a.contains("decrypt failed"),
        "bob must not log decrypt failed on live re-invite (default wait): {bob_audit_a}"
    );

    // Bob replies to Alice (also refreshing Alice's 0s-idle freshness mark for Part B).
    let bob_reply_a = bob
        .json(&["send", "alicelivereinv", "bob replies default", LOCAL_DID])
        .await;
    assert_eq!(bob_reply_a["mode"], "wire-v2", "{bob_reply_a}");
    assert_eq!(
        alice.wait("20").await.unwrap()["message"]["data"]["text"],
        "bob replies default"
    );

    // 3. Part B (`--no-wait`): Alice creates a third invite, Bob answers with `--no-wait`,
    //    and Alice speaks first immediately under her kept 0s-idle Wire v2 session.
    let inv3 = alice.invite(&[]).await;
    let ans3 = bob
        .add(inv3["link"].as_str().unwrap(), &["--no-wait"])
        .await;
    assert_eq!(ans3["status"], "answered");
    assert_eq!(ans3["session_ready"], false, "{ans3}");

    let alice_sent_b = alice
        .json(&[
            "send",
            "boblivereinv",
            "alice speaks first no-wait",
            LOCAL_DID,
        ])
        .await;
    assert_eq!(alice_sent_b["mode"], "wire-v2", "{alice_sent_b}");
    let bob_got_b = bob.wait("20").await.unwrap_or_else(|| {
        panic!(
            "bob lost inviter message after second invite (--no-wait)!\nalice audit:\n{}\nbob audit:\n{}",
            alice.read("audit.jsonl"),
            bob.read("audit.jsonl"),
        )
    });
    assert_eq!(
        bob_got_b["message"]["data"]["text"],
        "alice speaks first no-wait"
    );
    let bob_audit_b = bob.read("audit.jsonl");
    assert!(
        !bob_audit_b.contains("decrypt failed"),
        "bob must not log decrypt failed on live re-invite (--no-wait): {bob_audit_b}"
    );

    // Bob can still reply after `--no-wait` (establishing a fresh Wire v2 session cleanly).
    let bob_reply_b = bob
        .json(&["send", "alicelivereinv", "bob replies no-wait", LOCAL_DID])
        .await;
    assert_eq!(bob_reply_b["mode"], "wire-v2", "{bob_reply_b}");
    assert_eq!(
        alice.wait("20").await.unwrap()["message"]["data"]["text"],
        "bob replies no-wait"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn init_doctor_and_open_invite_surface_pairing_and_allowlist_guidance() {
    // 1. `layr0 init` human output guides pairing + allowlist without breaking `--json`.
    let init_human_dir = TempDir::new().unwrap();
    let human_out = Command::new(env!("CARGO_BIN_EXE_layr0"))
        .args([
            "init",
            "--state-dir",
            init_human_dir.path().to_str().unwrap(),
            "--name",
            "pairing-test",
            "--accept-weak-custody",
        ])
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(
        human_out.status.success(),
        "layr0 init failed: {}",
        stderr(&human_out)
    );
    let human_err = stderr(&human_out);
    assert!(
        human_err.contains("layr0 peer invite")
            && human_err.contains("layr0 peer invite --qr")
            && human_err.contains("layr0 peer add '<link>'")
            && human_err.contains("peer_mode = \"allowlist\""),
        "init stderr missing pairing/allowlist guidance:\n{human_err}"
    );

    let init_json_dir = TempDir::new().unwrap();
    let json_out = Command::new(env!("CARGO_BIN_EXE_layr0"))
        .args([
            "init",
            "--state-dir",
            init_json_dir.path().to_str().unwrap(),
            "--name",
            "pairing-json",
            "--accept-weak-custody",
            "--json",
        ])
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(
        json_out.status.success(),
        "layr0 init --json failed: {}",
        stderr(&json_out)
    );
    let parsed_init: Value = serde_json::from_slice(&json_out.stdout).expect("valid init JSON");
    assert!(parsed_init["did"]
        .as_str()
        .unwrap()
        .starts_with("did:webvh:"));

    // 2. `layr0 doctor` human output includes pairing tip without breaking `--json`.
    let doc_human = Command::new(env!("CARGO_BIN_EXE_layr0"))
        .args([
            "doctor",
            "--state-dir",
            init_human_dir.path().to_str().unwrap(),
        ])
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .env("LAYR0_DIRECTORY_URL", "http://127.0.0.1:9")
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    let doc_stdout = String::from_utf8_lossy(&doc_human.stdout);
    assert!(
        doc_stdout.contains("layr0 peer invite")
            && doc_stdout.contains("layr0 peer invite --qr")
            && doc_stdout.contains("layr0 peer add '<link>'"),
        "doctor stdout missing pairing tip:\n{doc_stdout}"
    );

    let doc_json = Command::new(env!("CARGO_BIN_EXE_layr0"))
        .args([
            "doctor",
            "--state-dir",
            init_human_dir.path().to_str().unwrap(),
            "--json",
        ])
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .env("LAYR0_DIRECTORY_URL", "http://127.0.0.1:9")
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    let parsed_doc: Value = serde_json::from_slice(&doc_json.stdout).expect("valid doctor JSON");
    assert!(parsed_doc.get("healthy").is_some());
    assert!(parsed_doc["checks"].is_array());

    // 3. `layr0 peer invite` in `open` mode gives actionable allowlist guidance in both human and JSON output.
    let net = Net::start().await;
    let alice = net.agent("alice-open", None).await;
    let open_invite = alice.invite(&[]).await;
    let warnings = open_invite["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| {
            let s = w.as_str().unwrap_or("");
            s.contains("peer_mode = \"allowlist\"") && s.contains("layr0 peer reload")
        }),
        "open-mode invite warning must explain switching to allowlist: {warnings:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn layr0_mcp_daemon_mode_stdio_and_http_end_to_end_ux() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let net = Net::start().await;
    let mut alice = net.agent("alice-mcp", Some(EMPTY_ALLOWLIST)).await;
    let bob = net.agent("bob-mcp", Some(EMPTY_ALLOWLIST)).await;

    // Pin Bob on Alice via operator CLI so Alice has 1 pinned peer in allowlist mode.
    alice.add(&bob.did, &["--as", "bob", "--pin"]).await;

    // Verify `AgentOp::PeerSummary` works read-only on `agent.sock` while `ListPeers` stays operator-only.
    let agent_sock = alice.daemon.as_ref().unwrap().socket_path().to_path_buf();
    let agent_client = AgentClient::new(&agent_sock);
    match agent_client.call(&AgentOp::ListPeers).await.unwrap() {
        AgentResponse::Error { code, .. } => assert_eq!(code, "operator_channel_required"),
        other => panic!("ListPeers must remain operator-only, got {other:?}"),
    }
    match agent_client.call(&AgentOp::PeerSummary).await.unwrap() {
        AgentResponse::PeerSummary { peer_mode, peers } => {
            assert_eq!(peer_mode, PeerMode::Allowlist);
            assert_eq!(peers.len(), 1);
            assert_eq!(peers[0].did, bob.did);
            assert!(peers[0].pinned && peers[0].admitted);
        }
        other => panic!("PeerSummary failed on agent.sock: {other:?}"),
    }

    // 1. Drive real `layr0 mcp` over stdio against Alice's live custody daemon.
    let mut stdio_child = Command::new(env!("CARGO_BIN_EXE_layr0"))
        .args([
            "mcp",
            "--state-dir",
            alice.dir.path().to_str().unwrap(),
            "--socket",
            agent_sock.to_str().unwrap(),
        ])
        .env("HOME", alice.dir.path())
        .env_remove("LAYR0_CONFIG_DIR")
        .env_remove("LAYR0_AGENT_SOCKET")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn layr0 mcp stdio");

    let mut stdin = stdio_child.stdin.take().unwrap();
    let mut stdout_lines = BufReader::new(stdio_child.stdout.take().unwrap()).lines();

    async fn send_stdio(stdin: &mut tokio::process::ChildStdin, msg: Value) {
        stdin
            .write_all(format!("{msg}\n").as_bytes())
            .await
            .unwrap();
        stdin.flush().await.unwrap();
    }

    // initialize
    send_stdio(
        &mut stdin,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    )
    .await;
    let init_resp: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    let instructions = init_resp["result"]["instructions"]
        .as_str()
        .expect("stdio initialize must include instructions");
    assert!(
        instructions.contains("custody-daemon mode"),
        "{instructions}"
    );
    assert!(
        instructions.contains("layr0 peer invite --qr"),
        "{instructions}"
    );
    assert!(instructions.contains("layr0_status"), "{instructions}");
    assert!(instructions.contains("layr0_list_peers"), "{instructions}");
    assert!(instructions.contains("policy.toml"), "{instructions}");

    // tools/list — daemon mode omits the 5 standalone-only tools and includes layr0_status & layr0_list_peers.
    send_stdio(
        &mut stdin,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    )
    .await;
    let list_resp: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    let tool_names: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(tool_names.len(), 23, "daemon tools/list: {tool_names:?}");
    assert!(tool_names.contains(&"layr0_status"));
    assert!(tool_names.contains(&"layr0_list_peers"));
    for omitted in layr0_mcp::tools::STANDALONE_ONLY_TOOLS {
        assert!(
            !tool_names.contains(omitted),
            "daemon tools/list must omit {omitted}"
        );
    }

    // tools/call layr0_status
    send_stdio(
        &mut stdin,
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "layr0_status", "arguments": {}}}),
    )
    .await;
    let status_resp: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_ne!(status_resp["result"]["isError"], json!(true));
    let status_body: Value = serde_json::from_str(
        status_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(status_body["did"], alice.did);
    assert_eq!(status_body["custody_mode"], "daemon");
    assert_eq!(status_body["daemon_connected"], true);
    assert_eq!(status_body["peer_mode"], "allowlist");
    assert_eq!(status_body["allowed_peers_count"], 1);
    assert!(status_body["require_pq"].is_boolean());

    // tools/call layr0_list_peers
    send_stdio(
        &mut stdin,
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "layr0_list_peers", "arguments": {}}}),
    )
    .await;
    let peers_resp: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_ne!(peers_resp["result"]["isError"], json!(true));
    let peers_body: Value =
        serde_json::from_str(peers_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(peers_body["custody_mode"], "daemon");
    assert_eq!(peers_body["policy_admission"]["peer_mode"], "allowlist");
    assert_eq!(peers_body["policy_admission"]["source"], "daemon");
    assert_eq!(peers_body["policy_admission"]["allowed_peers_count"], 1);
    assert_eq!(peers_body["policy_admission"]["peers"][0]["did"], bob.did);
    assert_eq!(peers_body["policy_admission"]["peers"][0]["alias"], "bob");
    assert_eq!(
        peers_body["policy_admission"]["peers"][0]["policy_admitted"],
        true
    );

    // Direct tools/call to filtered standalone tool still fails closed cleanly.
    send_stdio(
        &mut stdin,
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "layr0_create_identity", "arguments": {}}}),
    )
    .await;
    let create_resp: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(create_resp["result"]["isError"], json!(true));
    let create_err = create_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(create_err.contains("layr0 init"), "{create_err}");

    drop(stdin);
    let _ = stdio_child.wait().await;

    // 2. Drive real `layr0 mcp --http` against Alice's live custody daemon (Streamable HTTP).
    let http_state_dir = TempDir::new().unwrap();
    let mut http_child = Command::new(env!("CARGO_BIN_EXE_layr0"))
        .args([
            "mcp",
            "--http",
            "--port",
            "0",
            "--state-dir",
            http_state_dir.path().to_str().unwrap(),
            "--socket",
            agent_sock.to_str().unwrap(),
        ])
        .env("HOME", http_state_dir.path())
        .env_remove("LAYR0_CONFIG_DIR")
        .env_remove("LAYR0_AGENT_SOCKET")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn layr0 mcp --http");

    let mut port = None;
    let mut token = None;
    for _ in 0..100 {
        if let (Ok(p), Ok(t)) = (
            std::fs::read_to_string(http_state_dir.path().join("port")),
            std::fs::read_to_string(http_state_dir.path().join("api-token")),
        ) {
            if let Ok(parsed) = p.trim().parse::<u16>() {
                if t.trim().len() == 64 {
                    port = Some(parsed);
                    token = Some(t.trim().to_string());
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let port = port.expect("layr0 mcp --http wrote port file");
    let token = token.expect("layr0 mcp --http wrote api-token");

    let http = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{port}/mcp");
    let http_init: Value = http
        .post(&url)
        .header("authorization", format!("Bearer {token}"))
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let http_instr = http_init["result"]["instructions"]
        .as_str()
        .expect("HTTP initialize must include instructions");
    assert!(http_instr.contains("custody-daemon mode"), "{http_instr}");
    assert!(
        http_instr.contains("layr0 peer invite --qr"),
        "{http_instr}"
    );

    let http_list: Value = http
        .post(&url)
        .header("authorization", format!("Bearer {token}"))
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(http_list["result"]["tools"].as_array().unwrap().len(), 23);

    // P2-1 regression: stop Alice's daemon and verify `layr0_status` returns sanitized
    // `"daemon_error": "daemon_unreachable"` with ZERO local state-dir or socket path leakage!
    alice.stop().await;
    let stopped_status_resp: Value = http
        .post(&url)
        .header("authorization", format!("Bearer {token}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "layr0_status", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(stopped_status_resp["result"]["isError"], json!(true));
    let stopped_text = stopped_status_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    let stopped_body: Value = serde_json::from_str(stopped_text).unwrap();
    assert_eq!(stopped_body["custody_mode"], "daemon");
    assert_eq!(stopped_body["daemon_connected"], false);
    assert_eq!(stopped_body["daemon_error"], "daemon_unreachable");
    let alice_dir_str = alice.dir.path().to_str().unwrap();
    assert!(
        !stopped_text.contains(alice_dir_str) && !stopped_text.contains("agent.sock"),
        "stopped-daemon layr0_status MUST NOT leak temp state-dir or socket path: {stopped_text}"
    );

    let _ = http_child.kill().await;
}
