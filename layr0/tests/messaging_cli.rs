//! `send`, `ask`, `wait`, `doctor`, and MCP push through the real `layr0` binary, with custody
//! daemons, a relay, and a loopback `did:webvh` host. Peers are named by DID only: no command
//! here is given a public key.

mod common;

use std::path::Path;
use std::process::{Output, Stdio};
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdout, Command};

use common::{daemon, relay, Host};
use layr0::agent::ops::{AgentOp, AgentResponse, DaemonInboxMessage};
use layr0::agent::socket::{read_cbor_frame, write_cbor_frame, AgentClient};
use layr0::agent::DaemonHandle;
use layr0_core::identity::keypair::{IdentityKeypair, SigningIdentity};
use layr0_core::identity::MlDsa65KeyPair;
use layr0_relay::RelayServer;
use layr0_sdk::identity_v2::IdentityV2;
use layr0_sdk::webvh::{compute_jcs_entry_hash, PreRotatedUpdateKey};
use layr0_sdk::WakeMode;

const LOCAL_DID: &str = "--allow-insecure-local-did";

struct Agent {
    dir: TempDir,
    did: String,
    daemon: DaemonHandle,
}

impl Agent {
    fn run(&self, args: &[&str]) -> Command {
        layr0(self.dir.path(), args)
    }

    async fn output(&self, args: &[&str]) -> Output {
        self.run(args).output().await.unwrap()
    }

    /// Run a command that must succeed, and return its stdout as JSON.
    async fn json(&self, args: &[&str]) -> Value {
        let out = self.output(args).await;
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        serde_json::from_slice(&out.stdout).unwrap()
    }

    async fn call(&self, op: AgentOp) -> AgentResponse {
        let client = AgentClient::new(self.daemon.socket_path());
        client.call(&op).await.unwrap()
    }

    async fn send(&self, to: &str, message: &str) {
        self.json(&["send", to, message, "--json", LOCAL_DID]).await;
    }

    /// Leave `count` sealed envelopes for `to` on the relay.
    async fn send_sealed(&self, to: &str, message: &str, count: usize) {
        // The command registers the peer's keys with the daemon, which is then called directly.
        self.json(&["send", to, message, "--sealed", "--json", LOCAL_DID])
            .await;
        for _ in 1..count {
            let op = AgentOp::Send {
                peer_did: to.to_string(),
                payload: message.into(),
                sealed: Some(true),
            };
            match self.call(op).await {
                AgentResponse::Sent { sealed: true, .. } => {}
                other => panic!("expected a sealed Sent, got {other:?}"),
            }
        }
    }
}

struct Net {
    host: Host,
    relay: RelayServer,
    _relay_dir: TempDir,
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

    async fn agent(&self, name: &str) -> Agent {
        self.agent_with(name, None).await
    }

    async fn agent_with(&self, name: &str, wake_mode: Option<WakeMode>) -> Agent {
        let dir = TempDir::new().unwrap();
        let did = self.host.create_agent_with(dir.path(), name, wake_mode);
        let daemon = daemon(dir.path(), &self.relay.base_url()).await;
        Agent { dir, did, daemon }
    }
}

fn layr0(state_dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_layr0"));
    cmd.args(args)
        .env("LAYR0_STATE_DIR", state_dir)
        .env("HOME", state_dir)
        .env_remove("LAYR0_CONFIG_DIR")
        .env_remove("LAYR0_AGENT_SOCKET")
        // Never the public directory. Nothing listens here, so lookups fail at once.
        .env("LAYR0_DIRECTORY_URL", "http://127.0.0.1:9")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("killed by a signal")
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn block(dir: &Path, did: &str) {
    let entry = json!([{ "did": did, "name": null, "rejected_at": "2026-01-01T00:00:00Z", "reason": null }]);
    std::fs::write(dir.join("blocklist.json"), entry.to_string()).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn ask_gets_the_reply_by_did_only() {
    let net = Net::start().await;
    let (alice, bob) = (net.agent("alice").await, net.agent("bob").await);

    // Something Bob said before must not be taken for the answer.
    bob.send(&alice.did, "unrelated").await;

    let ask = alice
        .run(&["ask", &bob.did, "what is up?", LOCAL_DID])
        .output();
    let answer = async {
        let got = bob.json(&["wait", "--json", "--timeout", "20"]).await;
        assert_eq!(got["from"], alice.did);
        assert_eq!(got["trust_level"], "untrusted");
        assert_eq!(got["message"]["provenance"], "untrusted_peer_data");
        assert_eq!(got["message"]["data"]["text"], "what is up?");
        bob.send(&alice.did, "line one\nline\x1b[2J two").await;
    };
    let (asked, ()) = tokio::join!(ask, answer);
    let asked = asked.unwrap();
    assert_eq!(code(&asked), 0, "{}", stderr(&asked));
    // Only the peer's text is on stdout, with terminal control escaped.
    assert_eq!(stdout(&asked), "line one\nline\\x1b[2J two\n");
    let notes = stderr(&asked);
    assert!(notes.contains("unrelated"), "{notes}");
    assert!(notes.contains("not trusted"), "{notes}");
}

/// Both sides know each other, so the exchange runs over one live Wire v2 session.
#[tokio::test(flavor = "multi_thread")]
async fn known_peers_use_wire_v2_and_sealed_is_opt_in() {
    let net = Net::start().await;
    let (alice, bob) = (net.agent("alice").await, net.agent("bob").await);
    bob.send(&alice.did, "register alice").await;

    let sent = alice
        .json(&["send", &bob.did, "live", "--json", LOCAL_DID])
        .await;
    assert_eq!(sent["mode"], "wire-v2");
    let sources = json!({ "x25519": "did_log", "mlkem768": "did_log", "mldsa65": "did_log" });
    assert_eq!(sent["peer_keys"], sources);
    let got = bob.json(&["wait", "--json", "--timeout", "10"]).await;
    assert_eq!(got["message"]["data"]["text"], "live");
    assert_eq!(
        (&got["wire_version"], &got["sealed"]),
        (&json!(2), &json!(false))
    );

    // Bob confirmed the session, so naming him again must not replace it.
    let AgentResponse::Status {
        x25519_pub_b64,
        mlkem768_pub_b64,
        mldsa65_pub_b64,
        ..
    } = bob.call(AgentOp::Status).await
    else {
        panic!("expected Status");
    };
    let ensure = AgentOp::EnsurePeer {
        peer_did: bob.did.clone(),
        peer_x25519_pub_b64: x25519_pub_b64,
        peer_mlkem768_pub_b64: Some(mlkem768_pub_b64),
        peer_mldsa65_pub_b64: Some(mldsa65_pub_b64),
    };
    let mut sessions = Vec::new();
    for _ in 0..2 {
        match alice.call(ensure.clone()).await {
            AgentResponse::Connected {
                peer_id,
                session_ready,
                ..
            } => {
                assert!(session_ready);
                sessions.push(peer_id);
            }
            other => panic!("expected Connected, got {other:?}"),
        }
    }
    assert_eq!(sessions[0], sessions[1]);

    let sent = alice
        .json(&["send", &bob.did, "later", "--sealed", "--json", LOCAL_DID])
        .await;
    assert_eq!(sent["mode"], "sealed-pq-v1");
    let got = bob.json(&["wait", "--json", "--timeout", "10"]).await;
    assert_eq!(got["message"]["data"]["text"], "later");
    assert_eq!(got["sealed"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn ask_times_out_and_the_late_reply_is_kept() {
    let net = Net::start().await;
    let (alice, bob) = (net.agent("alice").await, net.agent("bob").await);
    let args = [
        "ask",
        &bob.did,
        "hello?",
        "--timeout",
        "1",
        "--json",
        LOCAL_DID,
    ];
    let out = alice.output(&args).await;
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "timeout");
    assert_eq!(report["reply"], Value::Null);

    bob.send(&alice.did, "sorry, late").await;
    let got = alice
        .json(&["wait", "--from", &bob.did, "--json", "--timeout", "10"])
        .await;
    assert_eq!(got["message"]["data"]["text"], "sorry, late");
}

#[tokio::test(flavor = "multi_thread")]
async fn ask_says_why_a_sleeping_peer_is_silent() {
    let net = Net::start().await;
    let alice = net.agent("alice").await;
    let scheduled = WakeMode::Scheduled { interval_secs: 900 };
    let bob = net.agent_with("bob", Some(scheduled)).await;
    let carol = net.agent("carol").await;
    let directory = format!("http://127.0.0.1:{}", net.host.port);
    let expected = "peer wakes on a 900s schedule; use --sealed or a longer --timeout";
    let ask = |did: &str, url: &str, extra: &[&str]| {
        let mut args = vec!["ask", did, "hello?", "--timeout", "4", LOCAL_DID];
        args.extend(extra);
        let mut cmd = alice.run(&args);
        cmd.env("LAYR0_DIRECTORY_URL", url);
        cmd
    };

    let out = ask(&bob.did, &directory, &[]).output().await.unwrap();
    assert_eq!(code(&out), 3);
    assert!(stderr(&out).contains(expected), "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    let out = ask(&bob.did, &directory, &["--json"]).output().await;
    let report: Value = serde_json::from_slice(&out.unwrap().stdout).unwrap();
    assert_eq!(report["status"], "timeout");
    assert_eq!(report["wake_hint"], expected);

    // No hint for a card without a wake mode, or when the directory is down.
    for (did, url) in [(&carol.did, &*directory), (&bob.did, "http://127.0.0.1:9")] {
        let out = ask(did, url, &["--json"]).output().await.unwrap();
        assert_eq!(code(&out), 3, "{}", stderr(&out));
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["wake_hint"], Value::Null);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn peek_reports_mail_without_taking_or_showing_it() {
    let net = Net::start().await;
    let (alice, bob) = (net.agent("alice").await, net.agent("bob").await);
    let mallory = net.agent("mallory").await;
    block(alice.dir.path(), &mallory.did);

    let peek = |args: &[&str]| {
        let mut all = vec!["wait", "--peek", "--json", "--timeout"];
        all.extend(args);
        alice.run(&all)
    };
    let out = peek(&["0"]).output().await.unwrap();
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    let empty: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(empty, json!({ "seq": 0, "pending": [] }));

    mallory.send(&alice.did, "blocked text").await;
    let mut waiting = Running::start(peek(&["20"]));
    bob.send(&alice.did, "secret text").await;
    let seen = waiting.next(20).await.expect("no line");
    assert_eq!(seen["pending"], json!([{ "from": bob.did, "count": 1 }]));
    assert!(!seen.to_string().contains("text"));

    // Known mail is skipped, and a number from before a daemon restart starts over.
    let seq = seen["seq"].to_string();
    let out = peek(&["1", "--after-seq", &seq]).output().await.unwrap();
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    let out = peek(&["1", "--after-seq", "9999"]).output().await.unwrap();
    assert_eq!(code(&out), 0, "{}", stderr(&out));

    let got = alice.json(&["wait", "--json", "--timeout", "10"]).await;
    assert_eq!(got["message"]["data"]["text"], "secret text");
}

/// More sealed envelopes than one peek used to list, all from a sender Alice does not want.
#[tokio::test(flavor = "multi_thread")]
async fn peek_finds_mail_behind_a_flood_from_an_unwanted_sender() {
    let net = Net::start().await;
    let (bob, mallory) = (net.agent("bob").await, net.agent("mallory").await);
    let peek = ["wait", "--peek", "--json", "--timeout", "10"];

    let blocking = net.agent("blocking").await;
    block(blocking.dir.path(), &mallory.did);

    let dir = TempDir::new().unwrap();
    let did = net.host.create_agent(dir.path(), "allowing");
    let policy = format!("allowed_peers = [\"{}\"]\n", bob.did);
    std::fs::write(dir.path().join("policy.toml"), policy).unwrap();
    let daemon = daemon(dir.path(), &net.relay.base_url()).await;
    let allowing = Agent { dir, did, daemon };

    for alice in [blocking, allowing] {
        mallory.send_sealed(&alice.did, "flood", 25).await;
        bob.send_sealed(&alice.did, "hello", 1).await;
        let seen = alice.json(&peek).await;
        assert_eq!(seen["pending"], json!([{ "from": bob.did, "count": 1 }]));
    }
}

/// A stand-in for the custody daemon that holds one earlier message from `peer`. It answers
/// `Send` with `on_send`, or never when that is `None`.
struct FakeDaemon {
    dir: TempDir,
    send_seen: tokio::sync::mpsc::Receiver<()>,
}

impl FakeDaemon {
    fn start(peer: &str, on_send: Option<AgentResponse>) -> Self {
        let dir = TempDir::new().unwrap();
        let listener = tokio::net::UnixListener::bind(dir.path().join("agent.sock")).unwrap();
        let (send_tx, send_seen) = tokio::sync::mpsc::channel(1);
        let mut earlier = vec![DaemonInboxMessage {
            from_did: peer.to_string(),
            payload: b"said before".to_vec(),
            received_at: "2026-01-01T00:00:00Z".into(),
            wire_version: 2,
            sealed: false,
            owner_auth_json: None,
        }];
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let frame = read_cbor_frame(&mut stream).await.unwrap();
                let answer = match ciborium::from_reader(frame.as_slice()).unwrap() {
                    AgentOp::Status => status(),
                    AgentOp::EnsurePeer { peer_did, .. } => AgentResponse::Connected {
                        peer_did,
                        peer_id: 1,
                        wire_version: 2,
                        session_ready: true,
                    },
                    AgentOp::RecvFrom { .. } => AgentResponse::Received {
                        messages: std::mem::take(&mut earlier),
                    },
                    AgentOp::Send { .. } => {
                        send_tx.send(()).await.unwrap();
                        match &on_send {
                            Some(answer) => answer.clone(),
                            None => std::future::pending().await,
                        }
                    }
                    other => panic!("unexpected {other:?}"),
                };
                let mut frame = Vec::new();
                ciborium::into_writer(&answer, &mut frame).unwrap();
                write_cbor_frame(&mut stream, &frame).await.unwrap();
            }
        });
        Self { dir, send_seen }
    }

    fn ask(&self, peer: &str, extra: &[&str]) -> Command {
        let mut args = vec!["ask", peer, "hello?", LOCAL_DID];
        args.extend(extra);
        layr0(self.dir.path(), &args)
    }
}

fn status() -> AgentResponse {
    serde_json::from_value(json!({
        "type": "status",
        "did": "did:key:z6MkAAAAAAAAAAAAAAAA",
        "kid": "",
        "legacy_did": null,
        "mldsa65_pub_b64": "",
        "x25519_pub_b64": "",
        "legacy_ed25519_pub_b64": null,
        "custody_level": "weak",
        "wire_versions": [2],
        "require_pq": false,
        "listen_addr": "",
        "peer_count": 0,
        "pinned_v2_peers": 0,
        "pending_approvals": [],
        "protocol_version": 1,
        "relay_url": "https://relay.example",
    }))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn ask_json_reports_earlier_messages_when_the_send_fails() {
    let host = Host::start().await;
    let peer_dir = TempDir::new().unwrap();
    let peer = host.create_agent(peer_dir.path(), "bob");
    let daemon = FakeDaemon::start(
        &peer,
        Some(AgentResponse::Error {
            code: "relay_send_failed".into(),
            message: "relay is down".into(),
        }),
    );

    let out = daemon.ask(&peer, &["--json"]).output().await.unwrap();
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "error");
    assert_eq!(report["error"], "relay_send_failed: relay is down");
    assert_eq!(report["sent"], Value::Null);
    let earlier = report["earlier_messages"].as_array().unwrap();
    assert_eq!(earlier.len(), 1);
    assert_eq!(earlier[0]["message"]["data"]["text"], "said before");
}

#[tokio::test(flavor = "multi_thread")]
async fn ask_reports_earlier_messages_when_interrupted_during_the_send() {
    let host = Host::start().await;
    let peer_dir = TempDir::new().unwrap();
    let peer = host.create_agent(peer_dir.path(), "bob");
    for extra in [&["--json"][..], &[]] {
        let mut daemon = FakeDaemon::start(&peer, None);
        let ask = daemon.ask(&peer, extra).spawn().unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(20), daemon.send_seen.recv()).await;
        seen.expect("ask never sent").unwrap();
        let pid = ask.id().unwrap() as libc::pid_t;
        // SAFETY: plain signal to a child process this test owns and has not reaped.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);
        let out = tokio::time::timeout(Duration::from_secs(10), ask.wait_with_output()).await;
        let out = out.expect("ask ignored the signal").unwrap();
        assert_eq!(code(&out), 130, "{}", stderr(&out));

        if extra.is_empty() {
            assert!(out.stdout.is_empty());
            let notes = stderr(&out);
            assert!(notes.contains("said before"), "{notes}");
            assert!(notes.contains("may or may not have been sent"), "{notes}");
            continue;
        }
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["status"], "interrupted");
        assert_eq!(report["sent"], Value::Null);
        assert!(report["error"].as_str().unwrap().contains("interrupted"));
        let earlier = &report["earlier_messages"][0];
        assert_eq!(earlier["message"]["data"]["text"], "said before");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn blocked_peer_is_refused_and_never_shown() {
    let net = Net::start().await;
    let (alice, bob) = (net.agent("alice").await, net.agent("bob").await);
    let carol = net.agent("carol").await;
    // The entry names Bob's SCID at another host: a moved DID stays blocked.
    let scid = bob.did.split(':').nth(2).unwrap();
    block(alice.dir.path(), &format!("did:webvh:{scid}:old.example"));

    for args in [
        vec!["send", &bob.did, "x", LOCAL_DID],
        vec!["ask", &bob.did, "x", LOCAL_DID],
        vec!["wait", "--from", &bob.did, "--timeout", "1"],
    ] {
        let out = alice.output(&args).await;
        assert_eq!(code(&out), 1, "{args:?}");
        assert!(stderr(&out).contains("blocklist"), "{}", stderr(&out));
        assert!(out.stdout.is_empty());
    }

    bob.send(&alice.did, "let me in").await;
    carol.send(&alice.did, "hi").await;
    let got = alice.json(&["wait", "--json", "--timeout", "10"]).await;
    assert_eq!(got["from"], carol.did);
    let out = alice.output(&["wait", "--timeout", "2"]).await;
    assert_eq!(code(&out), 3);
    assert!(out.stdout.is_empty() && !stderr(&out).contains("let me in"));

    // A blocklist that cannot be read blocks everyone.
    std::fs::write(alice.dir.path().join("blocklist.json"), "{").unwrap();
    let out = alice.output(&["send", &carol.did, "x", LOCAL_DID]).await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("invalid blocklist"),
        "{}",
        stderr(&out)
    );
}

/// Publish a DID whose verified log ends in a deactivation.
fn deactivated_did(host: &Host) -> String {
    let next = SigningIdentity::generate();
    let next_key = || {
        let copy = SigningIdentity::from_base64(&next.signing_key_base64()).unwrap();
        PreRotatedUpdateKey::from_signing_identity(copy)
    };
    let id = IdentityV2::create_with_keys_and_mlkem(
        &format!("127.0.0.1%3A{}", host.port),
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
    host.routes.lock().insert(path, format!("{log}{last}\n"));
    id.did().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn unusable_dids_fail_closed() {
    let net = Net::start().await;
    let alice = net.agent("alice").await;
    let gone = deactivated_did(&net.host);
    let unpublished = gone.replace(":gone", ":nobody");
    for (did, reason) in [
        ("did:web:example.com", "invalid DID"),
        (gone.as_str(), "deactivated"),
        (unpublished.as_str(), "log rejected"),
    ] {
        for command in ["send", "ask"] {
            let out = alice.output(&[command, did, "x", LOCAL_DID]).await;
            assert_eq!(code(&out), 1, "{command} {did}");
            assert!(stderr(&out).contains(reason), "{}", stderr(&out));
        }
    }
    // Loopback hosts are refused without the test-only flag.
    let out = alice.output(&["send", &gone, "x"]).await;
    assert!(stderr(&out).contains("refused"), "{}", stderr(&out));
}

#[tokio::test(flavor = "multi_thread")]
async fn no_daemon_is_a_clear_error() {
    let dir = TempDir::new().unwrap();
    let out = layr0(dir.path(), &["wait", "--timeout", "1"])
        .output()
        .await
        .unwrap();
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("layr0 agent"), "{}", stderr(&out));
}

struct Running {
    child: Child,
    lines: Lines<BufReader<ChildStdout>>,
}

impl Running {
    fn start(mut cmd: Command) -> Self {
        let mut child = cmd.stderr(Stdio::null()).spawn().unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        Self { child, lines }
    }

    /// The next stdout line, which must be JSON. `None` if there is none within `secs`.
    async fn next(&mut self, secs: u64) -> Option<Value> {
        let line = tokio::time::timeout(Duration::from_secs(secs), self.lines.next_line()).await;
        let line = line.ok()?.unwrap().expect("stdout closed");
        Some(serde_json::from_str(&line).expect("stdout line is not JSON"))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn follow_streams_one_sender_and_stops_cleanly_on_a_signal() {
    let net = Net::start().await;
    let (alice, bob) = (net.agent("alice").await, net.agent("bob").await);
    let carol = net.agent("carol").await;
    let mut follow = Running::start(alice.run(&["wait", "--follow", "--from", &bob.did]));

    carol.send(&alice.did, "from carol").await;
    for text in ["one", "two", "three"] {
        bob.send(&alice.did, text).await;
        let got = follow.next(15).await.expect("no line");
        assert_eq!(got["from"], bob.did);
        assert_eq!(got["message"]["data"]["text"], text);
    }

    let pid = follow.child.id().unwrap() as libc::pid_t;
    // SAFETY: plain signal to a child process this test owns and has not reaped.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    let status = tokio::time::timeout(Duration::from_secs(10), follow.child.wait()).await;
    assert_eq!(status.unwrap().unwrap().code(), Some(0));

    // Carol's message was left alone.
    let got = alice.json(&["wait", "--json", "--timeout", "10"]).await;
    assert_eq!(got["message"]["data"]["text"], "from carol");
}

fn check<'a>(report: &'a Value, name: &str) -> &'a Value {
    let checks = report["checks"].as_array().unwrap();
    checks.iter().find(|c| c["name"] == name).unwrap()
}

async fn doctor(agent_dir: &Path, directory: &str, extra: &[&str]) -> (i32, Value) {
    let mut args = vec!["doctor", "--json", "--directory", directory, LOCAL_DID];
    args.push("--allow-insecure-local-relay");
    args.extend(extra);
    let bin_dir = Path::new(env!("CARGO_BIN_EXE_layr0")).parent().unwrap();
    let out = layr0(agent_dir, &args)
        .env("PATH", bin_dir)
        .output()
        .await
        .unwrap();
    let report = serde_json::from_slice(&out.stdout).expect("doctor --json prints JSON");
    (code(&out), report)
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_reports_healthy_then_names_what_broke() {
    let net = Net::start().await;
    let alice = net.agent("alice").await;
    let directory = format!("http://127.0.0.1:{}", net.host.port);

    let (exit, report) = doctor(alice.dir.path(), &directory, &[]).await;
    assert_eq!(exit, 0, "{report:#}");
    assert_eq!(report["healthy"], true);
    assert_eq!(report["did"], alice.did);
    for c in report["checks"].as_array().unwrap() {
        assert_eq!(c["status"], "ok", "{c}");
    }
    assert_eq!(report["checks"].as_array().unwrap().len(), 6);
    assert_eq!(report["wake_mode"], Value::Null);

    let mode = WakeMode::Scheduled { interval_secs: 900 };
    let nightly = net.agent_with("nightly", Some(mode)).await;
    let (_, report) = doctor(nightly.dir.path(), &directory, &[]).await;
    assert_eq!(report["wake_mode"], "scheduled:900");
    let detail = check(&report, "directory-card")["detail"].as_str().unwrap();
    assert!(detail.ends_with("wake mode scheduled:900"), "{detail}");

    // An old card, then a missing one, is a warning and does not fail the run.
    let card_path = format!("/cards/{}", alice.did.replace('%', "%25"));
    let mut entry: Value = serde_json::from_str(&net.host.routes.lock()[&card_path]).unwrap();
    entry["last_seen"] = json!("2026-01-01T00:00:00Z");
    let entry = entry.to_string();
    net.host.routes.lock().insert(card_path.clone(), entry);
    let (exit, report) = doctor(alice.dir.path(), &directory, &[]).await;
    assert_eq!(
        (exit, &check(&report, "directory-card")["status"]),
        (0, &json!("warn"))
    );
    net.host.routes.lock().remove(&card_path);
    let (exit, report) = doctor(alice.dir.path(), &directory, &[]).await;
    assert_eq!(
        (exit, &check(&report, "directory-card")["status"]),
        (0, &json!("warn"))
    );

    // Another agent's keys are published under Alice's path.
    let other = TempDir::new().unwrap();
    net.host.create_agent(other.path(), "alice");
    let (exit, report) = doctor(alice.dir.path(), &directory, &[]).await;
    assert_eq!(exit, 1);
    assert_eq!(check(&report, "published-keys")["status"], "fail");

    // Everything is down.
    let dir = alice.dir;
    alice.daemon.shutdown().await;
    let dead_relay = net.relay.base_url();
    net.relay.shutdown().await.unwrap();
    net.host.routes.lock().clear();
    let (exit, report) = doctor(dir.path(), &directory, &["--relay", &dead_relay]).await;
    assert_eq!(exit, 1);
    assert_eq!(report["healthy"], false);
    assert_eq!(check(&report, "identity")["status"], "ok");
    for name in ["daemon", "published-keys", "relay"] {
        let c = check(&report, name);
        assert_eq!(c["status"], "fail", "{c}");
        assert!(c["remediation"].is_string(), "{c}");
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn doctor_flags_readable_keys_and_a_missing_identity() {
    use std::os::unix::fs::PermissionsExt;
    let host = Host::start().await;
    let directory = format!("http://127.0.0.1:{}", host.port);
    let dead = ["--relay", "http://127.0.0.1:9"];

    let empty = TempDir::new().unwrap();
    let (exit, report) = doctor(empty.path(), &directory, &dead).await;
    assert_eq!(exit, 1);
    let identity = check(&report, "identity");
    assert!(identity["remediation"]
        .as_str()
        .unwrap()
        .contains("layr0 init"));
    assert_eq!(check(&report, "published-keys")["status"], "skip");

    let dir = TempDir::new().unwrap();
    host.create_agent(dir.path(), "alice");
    let keys = dir.path().join("keys.cbor");
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (_, report) = doctor(dir.path(), &directory, &dead).await;
    let identity = check(&report, "identity");
    assert_eq!(identity["status"], "fail");
    assert!(identity["remediation"]
        .as_str()
        .unwrap()
        .contains("chmod 600"));
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_client_is_told_about_messages_but_not_their_text() {
    let net = Net::start().await;
    let (alice, bob) = (net.agent("alice").await, net.agent("bob").await);
    let mallory = net.agent("mallory").await;
    let mcp_dir = TempDir::new().unwrap();
    block(mcp_dir.path(), &mallory.did);

    let mut cmd = layr0(mcp_dir.path(), &["mcp"]);
    cmd.env("LAYR0_AGENT_SOCKET", alice.daemon.socket_path())
        .stdin(Stdio::piped());
    let mut mcp = Running::start(cmd);
    let mut stdin = mcp.child.stdin.take().unwrap();
    for message in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    ] {
        let line = format!("{message}\n");
        stdin.write_all(line.as_bytes()).await.unwrap();
    }
    let init = mcp.next(15).await.unwrap();
    assert_eq!(init["result"]["capabilities"]["logging"], json!({}));

    // More than one peek used to list, so Bob's mail must be found behind it.
    mallory.send_sealed(&alice.did, "attack text", 25).await;
    bob.send(&alice.did, "secret text").await;
    let pushed = mcp.next(20).await.expect("no notification");
    assert_eq!(pushed["method"], "notifications/message");
    assert!(pushed.get("id").is_none());
    let data = &pushed["params"]["data"];
    assert_eq!(
        (&data["from"], &data["pending"]),
        (&json!(bob.did), &json!(1))
    );
    assert!(!pushed.to_string().contains("text"), "{pushed}");
    assert_eq!(mcp.next(5).await, None, "one notification per arrival");

    // The message is still there to be received, and stdout still carries whole responses.
    let receive = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"layr0_receive","arguments":{}}});
    let line = format!("{receive}\n");
    stdin.write_all(line.as_bytes()).await.unwrap();
    let response = mcp.next(15).await.unwrap();
    assert_eq!(response["id"], 2);
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("secret text") && !text.contains("attack text"),
        "{text}"
    );
    drop(stdin);
}
