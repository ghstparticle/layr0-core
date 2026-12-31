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
use layr0_core::identity::keypair::IdentityKeypair;
use layr0_core::identity::MlDsa65KeyPair;
use layr0_relay::RelayServer;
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
                in_reply_to: None,
                request_receipt: false,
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
        peer_webvh_log: None,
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
    assert_eq!(empty["seq"], json!(0));
    assert_eq!(empty["pending"], json!([]));
    let boot_id = empty["daemon_boot_id"]
        .as_str()
        .expect("daemon_boot_id must be emitted in wait --peek --json");
    assert_eq!(boot_id.len(), 32);

    mallory.send(&alice.did, "blocked text").await;
    let mut waiting = Running::start(peek(&["20"]));
    bob.send(&alice.did, "secret text").await;
    let seen = waiting.next(20).await.expect("no line");
    assert_eq!(seen["pending"], json!([{ "from": bob.did, "count": 1 }]));
    assert_eq!(seen["daemon_boot_id"], json!(boot_id));
    assert!(!seen.to_string().contains("text"));

    // Known mail is skipped, and a number or boot_id from before a daemon restart starts over.
    let seq = seen["seq"].to_string();
    let out = peek(&["1", "--after-seq", &seq, "--after-boot-id", boot_id])
        .output()
        .await
        .unwrap();
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    let out = peek(&[
        "1",
        "--after-seq",
        &seq,
        "--after-boot-id",
        "00000000000000000000000000000000",
    ])
    .output()
    .await
    .unwrap();
    assert_eq!(code(&out), 0, "{}", stderr(&out));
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
            contract: Default::default(),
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

#[tokio::test(flavor = "multi_thread")]
async fn unusable_dids_fail_closed() {
    let net = Net::start().await;
    let alice = net.agent("alice").await;
    let (gone, _) = net.host.deactivated_did();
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

/// Asks for the receipt of `id` until it is there.
async fn receipt(agent: &Agent, id: &str) -> Value {
    for _ in 0..200 {
        let status = agent.json(&["receipts", id, "--json"]).await;
        if !status["receipt"].is_null() {
            return status["receipt"]["status"].clone();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no receipt for {id}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_leased_message_is_completed_and_the_sender_learns_of_it() {
    let net = Net::start().await;
    let (alice, bob) = (net.agent("alice").await, net.agent("bob").await);
    let send = [
        "send",
        &bob.did,
        "task",
        "--request-receipt",
        "--json",
        LOCAL_DID,
    ];
    let sent = alice.json(&send).await;
    let id = sent["message_id"].as_str().unwrap();
    // First contact by sealed mail: Alice cannot know yet what Bob understands, and says so.
    let warning = sent["contract_warning"].as_str().unwrap_or_default();
    assert!(warning.contains("not known"), "{sent}");

    // Looking at it changes nothing. The wake script relies on this form of `wait`.
    let peek = ["wait", "--peek", "--json", "--timeout", "20"];
    assert_eq!(bob.json(&peek).await["pending"][0]["count"], 1);
    let peeked = bob.json(&["receive", "--peek", "--json"]).await;
    assert_eq!(
        (&peeked["message_id"], &peeked["message"]["data"]["text"]),
        (&json!(id), &json!("task"))
    );
    assert!(peeked.get("lease_token").is_none());

    let first = bob.json(&["receive", "--lease", "1", "--json"]).await;
    assert_eq!(first["delivery_count"], 1);
    assert_eq!(first["receipt_requested"], true);
    // Nobody completed it, so it comes back.
    let again = ["wait", "--lease", "600", "--json", "--timeout", "20"];
    let second = bob.json(&again).await;
    assert_eq!(second["message_id"], first["message_id"]);
    assert_eq!(second["delivery_count"], 2);
    let empty = bob.output(&["receive", "--json"]).await;
    assert_eq!((code(&empty), empty.stdout.len()), (3, 0));

    let answer = [
        "send",
        &alice.did,
        "done",
        "--in-reply-to",
        id,
        "--json",
        LOCAL_DID,
    ];
    let answered = bob.json(&answer).await;
    assert!(answered.get("contract_warning").is_none(), "{answered}");
    let stale = first["lease_token"].as_str().unwrap();
    let out = bob.output(&["complete", id, "--lease-token", stale]).await;
    assert!(code(&out) != 0 && stderr(&out).contains("lease_lost"));
    let token = second["lease_token"].as_str().unwrap();
    let complete = ["complete", id, "--lease-token", token, "--json"];
    let done = bob.json(&complete).await;
    assert_eq!(done["already_completed"], false);
    assert_eq!(done["receipt"], "queued");
    let done = bob.json(&complete).await;
    assert_eq!(done["already_completed"], true);

    assert_eq!(receipt(&alice, id).await, "completed");
    let reply = alice.json(&["wait", "--json", "--timeout", "20"]).await;
    assert_eq!(reply["message"]["data"]["text"], "done");
    assert_eq!(reply["in_reply_to"], id);
    // The receipt is not a message.
    assert_eq!(code(&alice.output(&["receive"]).await), 3);

    for bad in [
        &["complete", "../x"][..],
        &["receive", "--lease", "0"],
        &["receive", "--lease", "5", "--peek"],
        &["receive", "--dead-letters"],
    ] {
        assert_eq!(code(&bob.output(bad).await), 2, "{bad:?}");
    }
}

struct McpClient {
    process: Running,
    stdin: tokio::process::ChildStdin,
    last_id: u64,
}

impl McpClient {
    async fn start(agent: &Agent) -> Self {
        let mut cmd = agent.run(&["mcp"]);
        cmd.env("LAYR0_AGENT_SOCKET", agent.daemon.socket_path())
            .stdin(Stdio::piped());
        let mut process = Running::start(cmd);
        let stdin = process.child.stdin.take().unwrap();
        let mut this = Self {
            process,
            stdin,
            last_id: 0,
        };
        let params = json!({"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}});
        this.request("initialize", params).await;
        this
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        self.last_id += 1;
        let request = json!({"jsonrpc":"2.0","id":self.last_id,"method":method,"params":params});
        let line = format!("{request}\n");
        self.stdin.write_all(line.as_bytes()).await.unwrap();
        loop {
            let message = self.process.next(20).await.expect("no response");
            if message["id"] == self.last_id {
                return message["result"].clone();
            }
        }
    }

    /// Calls a tool. Returns its text, and whether it is an error.
    async fn call(&mut self, tool: &str, arguments: Value) -> (String, bool) {
        let params = json!({"name":tool,"arguments":arguments});
        let result = self.request("tools/call", params).await;
        let text = result["content"][0]["text"].as_str().unwrap();
        (text.to_string(), result["isError"] == true)
    }

    async fn ok(&mut self, tool: &str, arguments: Value) -> Value {
        let (text, is_error) = self.call(tool, arguments).await;
        assert!(!is_error, "{tool}: {text}");
        let value: Value = serde_json::from_str(&text).unwrap();
        // Peer data is wrapped to mark it as untrusted.
        value.get("data").cloned().unwrap_or(value)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_tools_lease_reply_complete_and_show_the_receipt() {
    let net = Net::start().await;
    let (alice, bob) = (net.agent("alice").await, net.agent("bob").await);
    // Registers the keys of the peers.
    alice.send(&bob.did, "hello").await;
    bob.send(&alice.did, "hello").await;
    let mut a = McpClient::start(&alice).await;
    let mut b = McpClient::start(&bob).await;
    a.ok("layr0_receive", json!({})).await;
    b.ok("layr0_receive", json!({})).await;

    let send = json!({"peer_did":bob.did,"message":"question","request_receipt":true});
    let sent = a.ok("layr0_send", send).await;
    let id = sent["message_id"].clone();
    bob.json(&["wait", "--peek", "--json", "--timeout", "20"])
        .await;
    let peeked = b.ok("layr0_receive", json!({"peek":true})).await;
    assert_eq!(peeked["messages"][0]["message_id"], id);
    let leased = b.ok("layr0_receive", json!({"lease_secs":600})).await;
    let message = &leased["messages"][0];
    assert_eq!(message["message_id"], id);
    assert_eq!(message["delivery_count"], 1);
    let token = message["lease_token"].clone();
    assert!(token.is_string());
    let hidden = b.ok("layr0_receive", json!({"lease_secs":600})).await;
    assert_eq!(hidden["messages"], json!([]));

    let nack = json!({"message_id":id,"lease_token":token});
    assert_eq!(b.ok("layr0_nack", nack).await["status"], "queued");
    let leased = b.ok("layr0_receive", json!({"lease_secs":600})).await;
    assert_eq!(leased["messages"][0]["delivery_count"], 2);
    let token = leased["messages"][0]["lease_token"].clone();

    let answer = json!({"peer_did":alice.did,"message":"answer","in_reply_to":id});
    b.ok("layr0_send", answer).await;
    let complete = json!({"message_id":id,"lease_token":token});
    let done = b.ok("layr0_complete", complete.clone()).await;
    assert_eq!(done["already_completed"], false);
    let done = b.ok("layr0_complete", complete).await;
    assert_eq!(done["already_completed"], true);

    assert_eq!(receipt(&alice, id.as_str().unwrap()).await, "completed");
    let status = json!({"message_id":id});
    let status = a.ok("layr0_message_status", status).await;
    assert_eq!(status["messages"][0]["receipt"]["status"], "completed");
    alice
        .json(&["wait", "--peek", "--json", "--timeout", "20"])
        .await;
    let received = a.ok("layr0_receive", json!({})).await;
    assert_eq!(received["messages"][0]["in_reply_to"], id);
    assert_eq!(received["count"], 1);

    for (tool, arguments) in [
        ("layr0_complete", json!({})),
        ("layr0_complete", json!({"message_id":"nope"})),
        ("layr0_nack", json!({"message_id":id})),
        ("layr0_receive", json!({"lease_secs":0})),
        ("layr0_receive", json!({"lease_secs":5,"peek":true})),
        ("layr0_receive", json!({"dead_letters":true})),
        (
            "layr0_send",
            json!({"peer_did":bob.did,"message":"x","in_reply_to":"XYZ"}),
        ),
    ] {
        let (text, is_error) = b.call(tool, arguments.clone()).await;
        assert!(is_error, "{tool} {arguments}: {text}");
    }
}

/// Mail of a blocked peer must not come back with each expired lease.
#[tokio::test(flavor = "multi_thread")]
async fn leased_mail_of_a_blocked_peer_is_removed_unseen() {
    let net = Net::start().await;
    let (alice, mallory) = (net.agent("alice").await, net.agent("mallory").await);
    let send = [
        "send",
        &alice.did,
        "attack text",
        "--request-receipt",
        "--json",
        LOCAL_DID,
    ];
    let sent = mallory.json(&send).await;
    alice
        .json(&["wait", "--peek", "--json", "--timeout", "20"])
        .await;
    block(alice.dir.path(), &mallory.did);
    let out = alice.output(&["receive", "--lease", "1", "--json"]).await;
    assert_eq!((code(&out), out.stdout.len()), (3, 0));
    tokio::time::sleep(Duration::from_secs(2)).await;
    match alice
        .call(AgentOp::PeekInbox {
            from_did: None,
            max_messages: None,
            dead_letters: false,
        })
        .await
    {
        AgentResponse::Received { messages } => assert!(messages.is_empty()),
        other => panic!("{other:?}"),
    }
    let status = mallory
        .json(&["receipts", sent["message_id"].as_str().unwrap(), "--json"])
        .await;
    assert_eq!(
        status["receipt"],
        Value::Null,
        "a blocked peer gets no receipt"
    );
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

/// P1 #1 Round-4 regression test (CLI): `layr0 send` MUST submit verified v2 deactivation and
/// final X25519 withdrawal to the custody daemon via `ObserveWebvhLog` BEFORE returning the
/// eligibility error so replaying signed v1 fails closed before and after daemon restart.
#[tokio::test(flavor = "multi_thread")]
async fn cli_send_commits_v2_deactivation_and_x25519_withdrawal_and_blocks_v1_replay() {
    use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
    use layr0_sdk::webvh::{
        create_initial_entry, create_update_entry, serialize_did_jsonl, WebvhLogEntry,
        WebvhParameters,
    };

    let net = Net::start().await;
    let alice = net.agent("alice-cli-r4").await;

    // Peer A: v1 active -> v2 deactivated.
    let xa = *IdentityKeypair::generate().public_key();
    let mldsa_a = MlDsa65KeyPair::generate().unwrap();
    let ka1 = PreRotatedUpdateKey::generate();
    let ka2 = PreRotatedUpdateKey::generate();
    let state_a1 = build_v2_did_document_from_pubkeys_with_mlkem(
        &format!(
            "did:webvh:{{SCID}}:127.0.0.1%3A{}:agents:cli-deact",
            net.host.port
        ),
        mldsa_a.public_key(),
        xa.as_bytes(),
        None,
        None,
        None,
        &[2, 1],
    );
    let (did_a, ea1, _) =
        create_initial_entry(&state_a1, ka1, &ka2, "2026-12-08T10:00:00Z", false, None).unwrap();
    let deact_params = WebvhParameters {
        method: None,
        scid: None,
        update_keys: Some(vec![ka2.multikey()]),
        next_key_hashes: Some(vec![]),
        witness: None,
        watchers: None,
        portable: None,
        deactivated: Some(true),
        ttl: None,
    };
    let hash_doc = json!({
        "versionId": ea1.version_id,
        "versionTime": "2026-12-08T10:05:00Z",
        "parameters": deact_params,
        "state": ea1.state,
    });
    let deact_vid = format!("2-{}", compute_jcs_entry_hash(&hash_doc).unwrap());
    let sign_doc = json!({
        "versionId": deact_vid,
        "versionTime": "2026-12-08T10:05:00Z",
        "parameters": deact_params,
        "state": ea1.state,
    });
    let deact_proof = serde_json::to_value(
        ka2.consume_to_sign(&sign_doc, "2026-12-08T10:05:00Z")
            .unwrap(),
    )
    .unwrap();
    let ea2 = WebvhLogEntry {
        version_id: deact_vid,
        version_time: "2026-12-08T10:05:00Z".to_string(),
        parameters: deact_params,
        state: ea1.state.clone(),
        proof: vec![deact_proof],
    };
    let jsonl_a1 = serialize_did_jsonl(std::slice::from_ref(&ea1)).unwrap();
    let jsonl_a2 = serialize_did_jsonl(&[ea1.clone(), ea2]).unwrap();

    // Peer B: v1 active -> v2 final X25519 withdrawal.
    let xb = *IdentityKeypair::generate().public_key();
    let mldsa_b = MlDsa65KeyPair::generate().unwrap();
    let kb1 = PreRotatedUpdateKey::generate();
    let kb2 = PreRotatedUpdateKey::generate();
    let kb3 = PreRotatedUpdateKey::generate();
    let state_b1 = build_v2_did_document_from_pubkeys_with_mlkem(
        &format!(
            "did:webvh:{{SCID}}:127.0.0.1%3A{}:agents:cli-nox",
            net.host.port
        ),
        mldsa_b.public_key(),
        xb.as_bytes(),
        None,
        None,
        None,
        &[2, 1],
    );
    let (did_b, eb1, _) =
        create_initial_entry(&state_b1, kb1, &kb2, "2026-12-08T10:00:00Z", false, None).unwrap();
    let mut state_b2 = eb1.state.clone();
    if let Some(vms) = state_b2
        .get_mut("verificationMethod")
        .and_then(|v| v.as_array_mut())
    {
        vms.retain(|vm| {
            vm.get("id").and_then(|v| v.as_str()) != Some(&format!("{did_b}#key-x25519"))
        });
    }
    if let Some(obj) = state_b2.as_object_mut() {
        obj.insert("keyAgreement".to_string(), json!([]));
    }
    let eb2 = create_update_entry(
        &eb1.version_id,
        &state_b2,
        kb2,
        &kb3,
        "2026-12-08T10:05:00Z",
    )
    .unwrap();
    let jsonl_b1 = serialize_did_jsonl(std::slice::from_ref(&eb1)).unwrap();
    let jsonl_b2 = serialize_did_jsonl(&[eb1.clone(), eb2]).unwrap();

    // 1. Register signed v1 for both peers via `layr0 send` (EnsurePeer registers v1 even when
    //    the peer has no active responder online; we verify the peer is persisted in peers.cbor).
    net.host
        .routes
        .lock()
        .insert("/agents/cli-deact/did.jsonl".into(), jsonl_a1.clone());
    net.host
        .routes
        .lock()
        .insert("/agents/cli-nox/did.jsonl".into(), jsonl_b1.clone());
    let _ = alice.output(&["send", &did_a, "v1-a", LOCAL_DID]).await;
    let _ = alice.output(&["send", &did_b, "v1-b", LOCAL_DID]).await;

    // 2. Serve v2 deactivation / v2 final X25519 withdrawal -> `layr0 send` MUST fail AND
    //    commit both retirements to the daemon via `ObserveWebvhLog`!
    net.host
        .routes
        .lock()
        .insert("/agents/cli-deact/did.jsonl".into(), jsonl_a2);
    net.host
        .routes
        .lock()
        .insert("/agents/cli-nox/did.jsonl".into(), jsonl_b2);
    let out_a = alice.output(&["send", &did_a, "v2-a", LOCAL_DID]).await;
    assert_ne!(code(&out_a), 0);
    assert!(
        stderr(&out_a).contains("deactivated"),
        "expected deactivated error, got: {}",
        stderr(&out_a)
    );
    let out_b = alice.output(&["send", &did_b, "v2-b", LOCAL_DID]).await;
    assert_ne!(code(&out_b), 0);
    assert!(
        stderr(&out_b).contains("no active X25519"),
        "expected no active X25519 error, got: {}",
        stderr(&out_b)
    );

    // 3. Replay signed v1 via `layr0 send` before AND after daemon restart -> MUST fail with
    //    `webvh_pin_violation` (never re-registering v1)!
    net.host
        .routes
        .lock()
        .insert("/agents/cli-deact/did.jsonl".into(), jsonl_a1.clone());
    net.host
        .routes
        .lock()
        .insert("/agents/cli-nox/did.jsonl".into(), jsonl_b1.clone());
    let replay_a = alice.output(&["send", &did_a, "replay-a", LOCAL_DID]).await;
    assert_ne!(code(&replay_a), 0);
    assert!(
        stderr(&replay_a).contains("webvh_pin_violation"),
        "replaying v1 after CLI deactivation must fail with webvh_pin_violation, got: {}",
        stderr(&replay_a)
    );
    let replay_b = alice.output(&["send", &did_b, "replay-b", LOCAL_DID]).await;
    assert_ne!(code(&replay_b), 0);
    assert!(
        stderr(&replay_b).contains("webvh_pin_violation"),
        "replaying v1 after CLI X25519 withdrawal must fail with webvh_pin_violation, got: {}",
        stderr(&replay_b)
    );

    // Restart daemon and confirm v1 replay STILL fails closed!
    let alice_dir = alice.dir;
    alice.daemon.shutdown().await;
    let alice_daemon2 = daemon(alice_dir.path(), &net.relay.base_url()).await;
    let replay_a2 = layr0(alice_dir.path(), &["send", &did_a, "replay-a2", LOCAL_DID])
        .output()
        .await
        .unwrap();
    assert_ne!(code(&replay_a2), 0);
    assert!(
        stderr(&replay_a2).contains("webvh_pin_violation"),
        "{}",
        stderr(&replay_a2)
    );
    let replay_b2 = layr0(alice_dir.path(), &["send", &did_b, "replay-b2", LOCAL_DID])
        .output()
        .await
        .unwrap();
    assert_ne!(code(&replay_b2), 0);
    assert!(
        stderr(&replay_b2).contains("webvh_pin_violation"),
        "{}",
        stderr(&replay_b2)
    );

    alice_daemon2.shutdown().await;
}

/// P1 #1 Round-5 regression test (CLI): when verified v2 keeps X25519 and withdraws the last
/// ML-DSA-65 signing key, `layr0 send` MUST submit v2 via `ObserveWebvhLog` BEFORE returning
/// the missing-signing-key error so the daemon clears the stored ML-DSA-65 key, rejects stale
/// v1-signed sealed mail after restart, and recovers cleanly on verified v3.
#[tokio::test(flavor = "multi_thread")]
async fn cli_send_commits_mldsa_withdrawal_rejects_stale_sealed_mail_and_recovers_on_v3() {
    use base64::prelude::*;
    use layr0_core::crypto::pq::MlKem768DecapsulationKey;
    use layr0_core::crypto::sealed::{
        seal_envelope, SealedRecipient, DEFAULT_SEALED_TTL_SECS, SEALED_PQ_V1_RELAY_TYPE,
    };
    use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys_with_mlkem;
    use layr0_sdk::webvh::{create_initial_entry, create_update_entry, serialize_did_jsonl};

    let net = Net::start().await;
    let alice = net.agent("alice-cli-mldsa").await;

    let x_peer = *IdentityKeypair::generate().public_key();
    let (_, mlkem_peer) = MlKem768DecapsulationKey::generate().unwrap();
    let mldsa_v1 = MlDsa65KeyPair::generate().unwrap();
    let mldsa_v3 = MlDsa65KeyPair::generate().unwrap();
    let k1 = PreRotatedUpdateKey::generate();
    let k2 = PreRotatedUpdateKey::generate();
    let k3 = PreRotatedUpdateKey::generate();
    let k4 = PreRotatedUpdateKey::generate();

    let state1 = build_v2_did_document_from_pubkeys_with_mlkem(
        &format!(
            "did:webvh:{{SCID}}:127.0.0.1%3A{}:agents:cli-mldsa-w",
            net.host.port
        ),
        mldsa_v1.public_key(),
        x_peer.as_bytes(),
        Some(&mlkem_peer),
        None,
        None,
        &[2, 1],
    );
    let (peer_did, e1, _) =
        create_initial_entry(&state1, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();

    // v2 keeps X25519 and removes the ML-DSA-65 signing key.
    let mut state2 = e1.state.clone();
    if let Some(vms) = state2
        .get_mut("verificationMethod")
        .and_then(|v| v.as_array_mut())
    {
        vms.retain(|vm| {
            !vm.get("id")
                .and_then(|v| v.as_str())
                .is_some_and(|id| id.contains("#key-mldsa"))
        });
    }
    if let Some(obj) = state2.as_object_mut() {
        obj.insert("authentication".to_string(), json!([]));
        obj.insert("assertionMethod".to_string(), json!([]));
    }
    let e2 = create_update_entry(&e1.version_id, &state2, k2, &k3, "2026-12-08T10:05:00Z").unwrap();

    // v3 restores a fresh ML-DSA-65 key.
    let state3 = build_v2_did_document_from_pubkeys_with_mlkem(
        &peer_did,
        mldsa_v3.public_key(),
        x_peer.as_bytes(),
        Some(&mlkem_peer),
        None,
        None,
        &[2, 1],
    );
    let e3 = create_update_entry(&e2.version_id, &state3, k3, &k4, "2026-12-08T10:10:00Z").unwrap();

    let jsonl_v1 = serialize_did_jsonl(std::slice::from_ref(&e1)).unwrap();
    let jsonl_v2 = serialize_did_jsonl(&[e1.clone(), e2.clone()]).unwrap();
    let jsonl_v3 = serialize_did_jsonl(&[e1, e2, e3]).unwrap();

    // 1. Register signed v1 via `layr0 send --sealed`.
    net.host
        .routes
        .lock()
        .insert("/agents/cli-mldsa-w/did.jsonl".into(), jsonl_v1);
    alice
        .json(&["send", &peer_did, "v1", "--sealed", "--json", LOCAL_DID])
        .await;

    // 2. Serve v2 (ML-DSA-65 withdrawn) -> `layr0 send` MUST fail AND commit v2 via ObserveWebvhLog!
    net.host
        .routes
        .lock()
        .insert("/agents/cli-mldsa-w/did.jsonl".into(), jsonl_v2);
    let out_v2 = alice
        .output(&["send", &peer_did, "v2", "--sealed", LOCAL_DID])
        .await;
    assert_ne!(code(&out_v2), 0);
    assert!(
        stderr(&out_v2).contains("no active ML-DSA-65"),
        "expected missing ML-DSA-65 error, got: {}",
        stderr(&out_v2)
    );

    // 3. Restart daemon and deliver a fresh sealed envelope signed by withdrawn v1 key ->
    //    MUST deliver 0 messages!
    let alice_dir = alice.dir;
    let alice_did = alice.did;
    let alice_jsonl = std::fs::read_to_string(alice_dir.path().join("did.jsonl")).unwrap();
    let alice_log = layr0_sdk::webvh::verify_did_log(
        &alice_did,
        &alice_jsonl,
        None,
        chrono::Utc::now().timestamp(),
    )
    .unwrap();
    let alice_x = alice_log.current_x25519_keys()[0];
    let alice_mlkem = alice_log.current_mlkem768_keys()[0];

    alice.daemon.shutdown().await;
    let alice_daemon2 = daemon(alice_dir.path(), &net.relay.base_url()).await;
    let client2 = AgentClient::new(alice_daemon2.socket_path());

    let store =
        layr0_relay::store::RelayStore::open(&net._relay_dir.path().join("r.db").to_string_lossy())
            .unwrap();
    let limits = layr0_relay::store::StorageLimits {
        max_inbox_depth: 1000,
        max_total_messages: 50_000,
        max_total_bytes: 64 * 1024 * 1024,
        max_sender_bytes: 16 * 1024 * 1024,
    };
    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    let stale_env = seal_envelope(
        &peer_did,
        &mldsa_v1,
        SealedRecipient {
            did: &alice_did,
            x25519_pk: &alice_x,
            mlkem768_pk: &alice_mlkem,
        },
        b"cli-stale-v1-signed",
        now_secs,
        DEFAULT_SEALED_TTL_SECS,
    )
    .unwrap();
    store
        .enqueue_message(
            layr0_relay::store::NewMessage {
                recipient_did: alice_did.clone(),
                sender_did: peer_did.clone(),
                msg_type: SEALED_PQ_V1_RELAY_TYPE.to_string(),
                payload: BASE64_STANDARD.encode(stale_env.to_cbor().unwrap()),
                receiver_index: None,
                setup_mac: None,
                created_at: now_secs,
                expires_at: now_secs + DEFAULT_SEALED_TTL_SECS,
            },
            limits,
            now_secs,
        )
        .await
        .unwrap();

    let recv1 = client2
        .call(&AgentOp::Recv {
            max_messages: Some(10),
        })
        .await
        .unwrap();
    assert!(
        matches!(&recv1, AgentResponse::Received { messages } if messages.is_empty()),
        "stale v1-signed mail after CLI ML-DSA-65 withdrawal must be rejected, got {recv1:?}"
    );

    // 4. Serve v3 restoring fresh ML-DSA-65 key -> CLI `send --sealed` succeeds and v3-signed
    //    sealed mail delivers once!
    net.host
        .routes
        .lock()
        .insert("/agents/cli-mldsa-w/did.jsonl".into(), jsonl_v3);
    let out_v3 = layr0(
        alice_dir.path(),
        &["send", &peer_did, "v3", "--sealed", "--json", LOCAL_DID],
    )
    .output()
    .await
    .unwrap();
    assert_eq!(code(&out_v3), 0, "v3 send failed: {}", stderr(&out_v3));

    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    let fresh_env = seal_envelope(
        &peer_did,
        &mldsa_v3,
        SealedRecipient {
            did: &alice_did,
            x25519_pk: &alice_x,
            mlkem768_pk: &alice_mlkem,
        },
        b"cli-fresh-v3-signed",
        now_secs,
        DEFAULT_SEALED_TTL_SECS,
    )
    .unwrap();
    store
        .enqueue_message(
            layr0_relay::store::NewMessage {
                recipient_did: alice_did.clone(),
                sender_did: peer_did.clone(),
                msg_type: SEALED_PQ_V1_RELAY_TYPE.to_string(),
                payload: BASE64_STANDARD.encode(fresh_env.to_cbor().unwrap()),
                receiver_index: None,
                setup_mac: None,
                created_at: now_secs,
                expires_at: now_secs + DEFAULT_SEALED_TTL_SECS,
            },
            limits,
            now_secs,
        )
        .await
        .unwrap();
    let mut delivered = Vec::new();
    for _ in 0..30 {
        let recv2 = client2
            .call(&AgentOp::Recv {
                max_messages: Some(10),
            })
            .await
            .unwrap();
        if let AgentResponse::Received { messages } = recv2 {
            if !messages.is_empty() {
                delivered = messages;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (remaining_msgs, _) = store
        .list_messages_filtered(alice_did.clone(), 20, 4 * 1024 * 1024, 0, None, None)
        .await
        .unwrap();
    assert_eq!(
        delivered.len(),
        1,
        "remaining_on_relay={:?} v3_send_stderr={} audit={}",
        remaining_msgs
            .iter()
            .map(|m| (&m.id, &m.msg_type, &m.from))
            .collect::<Vec<_>>(),
        stderr(&out_v3),
        std::fs::read_to_string(alice_dir.path().join("audit.jsonl")).unwrap_or_default()
    );
    assert_eq!(delivered[0].payload, b"cli-fresh-v3-signed");

    alice_daemon2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn alias_cli_roundtrip_and_messaging_resolution() {
    let net = Net::start().await;
    let (alice, bob) = (net.agent("alice").await, net.agent("bob").await);

    // 1. Set two aliases for Bob (verify 0600 permissions + deterministic reverse lookup).
    let set1 = layr0(
        alice.dir.path(),
        &["alias", "set", "z-bob", &bob.did, "--json"],
    )
    .output()
    .await
    .unwrap();
    assert_eq!(code(&set1), 0, "{}", stderr(&set1));
    let set2 = layr0(
        alice.dir.path(),
        &["alias", "set", "a-bob", &bob.did, "--json"],
    )
    .output()
    .await
    .unwrap();
    assert_eq!(code(&set2), 0, "{}", stderr(&set2));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(alice.dir.path().join("aliases.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Also bind alice alias on Bob's side for peek/wait annotation checks.
    let set_alice = layr0(
        bob.dir.path(),
        &["alias", "set", "alice-peer", &alice.did, "--json"],
    )
    .output()
    .await
    .unwrap();
    assert_eq!(code(&set_alice), 0, "{}", stderr(&set_alice));

    // Reject invalid alias names (`did:` prefix, uppercase, whitespace).
    for bad in [
        "did:key:z6MkInvalid",
        "DID:webvh:x",
        "BadUpper",
        "has space",
    ] {
        let out = layr0(alice.dir.path(), &["alias", "set", bad, &bob.did])
            .output()
            .await
            .unwrap();
        assert_ne!(code(&out), 0, "must reject alias {bad:?}");
    }

    // List aliases as JSON.
    let list = layr0(alice.dir.path(), &["alias", "list", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(code(&list), 0, "{}", stderr(&list));
    let list_json: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["count"], 2);
    assert_eq!(list_json["aliases"]["a-bob"], bob.did);
    assert_eq!(list_json["aliases"]["z-bob"], bob.did);

    // Unknown alias fails closed on send and wait --from.
    let unknown_send = layr0(alice.dir.path(), &["send", "no-such-peer", "hi", LOCAL_DID])
        .output()
        .await
        .unwrap();
    assert_ne!(code(&unknown_send), 0);
    assert!(
        stderr(&unknown_send).contains("unknown peer alias 'no-such-peer'"),
        "{}",
        stderr(&unknown_send)
    );

    let unknown_wait = layr0(
        bob.dir.path(),
        &["wait", "--from", "no-such-peer", "--timeout", "1"],
    )
    .output()
    .await
    .unwrap();
    assert_ne!(code(&unknown_wait), 0);
    assert!(
        stderr(&unknown_wait).contains("unknown peer alias 'no-such-peer'"),
        "{}",
        stderr(&unknown_wait)
    );

    // 2. Send using alias -> receipt preserves canonical `to` DID and annotates `peer_alias`.
    let sent = layr0(
        alice.dir.path(),
        &[
            "send",
            "z-bob",
            "hello via alias",
            "--sealed",
            "--json",
            LOCAL_DID,
        ],
    )
    .output()
    .await
    .unwrap();
    assert_eq!(code(&sent), 0, "{}", stderr(&sent));
    let sent_json: Value = serde_json::from_slice(&sent.stdout).unwrap();
    assert_eq!(sent_json["to"], bob.did);
    assert_eq!(sent_json["peer_alias"], "a-bob");

    // 3. Peek on Bob -> emits `daemon_boot_id` + canonical `from` + `peer_alias`.
    let peek = layr0(
        bob.dir.path(),
        &[
            "wait",
            "--peek",
            "--from",
            "alice-peer",
            "--timeout",
            "10",
            "--json",
        ],
    )
    .output()
    .await
    .unwrap();
    assert_eq!(code(&peek), 0, "{}", stderr(&peek));
    let peek_json: Value = serde_json::from_slice(&peek.stdout).unwrap();
    let boot_id = peek_json["daemon_boot_id"]
        .as_str()
        .expect("daemon_boot_id must be present in wait --peek --json");
    assert_eq!(boot_id.len(), 32);
    assert_eq!(peek_json["pending"][0]["from"], alice.did);
    assert_eq!(peek_json["pending"][0]["peer_alias"], "alice-peer");

    // 4. Wait using `--from alice-peer --json` -> preserves canonical `from` + `peer_alias`.
    let waited = layr0(
        bob.dir.path(),
        &["wait", "--from", "alice-peer", "--timeout", "10", "--json"],
    )
    .output()
    .await
    .unwrap();
    assert_eq!(code(&waited), 0, "{}", stderr(&waited));
    let waited_json: Value = serde_json::from_slice(&waited.stdout).unwrap();
    assert_eq!(waited_json["from"], alice.did);
    assert_eq!(waited_json["peer_alias"], "alice-peer");
    assert_eq!(waited_json["message"]["data"]["text"], "hello via alias");

    // 5. Remove alias and verify removal fails closed on second rm.
    let rm = layr0(alice.dir.path(), &["alias", "rm", "a-bob", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(code(&rm), 0, "{}", stderr(&rm));
    let rm_again = layr0(alice.dir.path(), &["alias", "rm", "a-bob"])
        .output()
        .await
        .unwrap();
    assert_ne!(code(&rm_again), 0);
}
