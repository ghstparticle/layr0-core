//! `layr0 agent --profiles-config` through the real binary: isolation between profiles, IPC
//! tokens, reload, and shutdown.

mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use common::{relay, Host};
use layr0::agent::ipc_token::IpcToken;
use layr0::agent::ops::{AgentOp, AgentResponse, Outcome};
use layr0::agent::socket::AgentClient;
use layr0::custody::StateDirLock;
use layr0_core::message::contract::MessageId;
use layr0_relay::RelayServer;

struct World {
    /// Short path: a Unix socket path must fit in about 100 bytes.
    root: TempDir,
    host: Host,
    relay: RelayServer,
    _relay_dir: TempDir,
}

struct Daemon {
    child: Child,
    log: Arc<Mutex<String>>,
}

impl World {
    async fn new() -> Self {
        let (relay, relay_dir) = relay().await;
        Self {
            root: tempfile::Builder::new()
                .prefix("mp")
                .tempdir_in("/tmp")
                .unwrap(),
            host: Host::start().await,
            relay,
            _relay_dir: relay_dir,
        }
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn config(&self) -> PathBuf {
        self.root.path().join("profiles.toml")
    }

    /// Create an identity. Returns its DID.
    fn identity(&self, name: &str) -> String {
        fs::create_dir_all(self.dir(name)).unwrap();
        self.host.create_agent(&self.dir(name), name)
    }

    /// Write `profiles.toml` with one entry for each `(name, extra lines)`.
    fn write_config(&self, profiles: &[(&str, &str)]) {
        let mut text = "version = 1\n".to_string();
        for (name, extra) in profiles {
            text += &format!(
                "[[profiles]]\nname = \"{name}\"\nstate_dir = \"{}\"\n{extra}\n",
                self.dir(name).display()
            );
        }
        self.write_raw_config(&text);
    }

    fn write_raw_config(&self, text: &str) {
        fs::write(self.config(), text).unwrap();
        fs::set_permissions(self.config(), fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_layr0"));
        cmd.args(args)
            .env("HOME", self.root.path())
            .env("LAYR0_SKIP_KEYCHAIN", "1")
            .env("LAYR0_DIRECTORY_URL", "http://127.0.0.1:9")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for var in [
            "LAYR0_STATE_DIR",
            "LAYR0_CONFIG_DIR",
            "LAYR0_AGENT_SOCKET",
            "LAYR0_OPERATOR_SOCKET",
            "LAYR0_RELAY_URL",
            "LAYR0_IPC_TOKEN",
            "LAYR0_IPC_TOKEN_FILE",
        ] {
            cmd.env_remove(var);
        }
        cmd
    }

    fn agent_command(&self) -> Command {
        self.command(&[
            "agent",
            "--profiles-config",
            self.config().to_str().unwrap(),
            "--relay-url",
            &self.relay.base_url(),
            "--accept-weak-custody",
            "--allow-insecure-local-relay",
        ])
    }

    fn start(&self) -> Daemon {
        let mut child = self.agent_command().spawn().unwrap();
        let log = Arc::new(Mutex::new(String::new()));
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let sink = Arc::clone(&log);
        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                *sink.lock() += &(line + "\n");
            }
        });
        Daemon { child, log }
    }

    async fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().await.unwrap()
    }

    /// `layr0 agent status --json`.
    async fn status(&self) -> Value {
        let config = self.config();
        let out = self
            .run(&[
                "agent",
                "status",
                "--profiles-config",
                config.to_str().unwrap(),
                "--json",
            ])
            .await;
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null)
    }

    /// Wait until each profile has the given state, and return the status.
    async fn wait_for(&self, states: &[(&str, &str)]) -> Value {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let status = self.status().await;
            let found: Vec<(String, String)> = status["profiles"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|p| (text(&p["name"]), text(&p["state"])))
                .collect();
            let wanted = states.iter().map(|(n, s)| (n.to_string(), s.to_string()));
            if found == wanted.collect::<Vec<_>>() {
                return status;
            }
            assert!(Instant::now() < deadline, "wanted {states:?}, got {status}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn client(&self, name: &str) -> AgentClient {
        AgentClient::new(self.dir(name).join("agent.sock"))
    }

    fn token(&self, name: &str) -> IpcToken {
        IpcToken::load(&self.dir(name).join("ipc.token")).unwrap()
    }

    async fn send(&self, from: &str, to: &str, message: &str) {
        let dir = self.dir(from);
        let dir = dir.to_str().unwrap();
        let out = self
            .run(&[
                "send",
                to,
                message,
                "--state-dir",
                dir,
                "--json",
                "--allow-insecure-local-did",
            ])
            .await;
        assert!(out.status.success(), "{}", stderr(&out));
    }

    async fn wait_message(&self, name: &str) -> String {
        let dir = self.dir(name);
        let dir = dir.to_str().unwrap();
        let out = self
            .run(&["wait", "--state-dir", dir, "--json", "--timeout", "20"])
            .await;
        assert!(out.status.success(), "{}", stderr(&out));
        String::from_utf8(out.stdout).unwrap()
    }

    fn sockets_exist(&self, name: &str) -> bool {
        ["agent.sock", "operator.sock"]
            .iter()
            .any(|socket| self.dir(name).join(socket).exists())
    }
}

impl Daemon {
    fn signal(&self, signal: i32) {
        let pid = self.child.id().unwrap() as i32;
        assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
    }

    async fn wait_log(&self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !self.log.lock().contains(needle) {
            let log = self.log.lock().clone();
            assert!(Instant::now() < deadline, "no {needle:?} in:\n{log}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn reload(&self, needle: &str) {
        self.log.lock().clear();
        self.signal(libc::SIGHUP);
        self.wait_log(needle).await;
    }

    async fn stop(mut self) {
        self.signal(libc::SIGTERM);
        let status = tokio::time::timeout(Duration::from_secs(15), self.child.wait())
            .await
            .expect("the daemon must stop on SIGTERM")
            .unwrap();
        assert_eq!(status.code(), Some(0));
    }
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn boot_id(status: &Value, name: &str) -> String {
    let profiles = status["profiles"].as_array().unwrap();
    let profile = profiles.iter().find(|p| p["name"] == name).unwrap();
    text(&profile["daemon_boot_id"])
}

fn error_code(response: AgentResponse) -> String {
    match response {
        AgentResponse::Error { code, .. } => code,
        other => panic!("expected an error, got {other:?}"),
    }
}

async fn did_of(client: &AgentClient) -> String {
    match client.call(&AgentOp::Status).await.unwrap() {
        AgentResponse::Status { did, .. } => did,
        other => panic!("expected a status, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn profiles_exchange_messages_and_share_nothing() {
    let world = World::new().await;
    let alpha = world.identity("alpha");
    let beta = world.identity("beta");
    world.write_config(&[("alpha", ""), ("beta", "")]);
    let daemon = world.start();
    world
        .wait_for(&[("alpha", "running"), ("beta", "running")])
        .await;

    // Each socket is one identity, with its own peers.
    assert_eq!(did_of(&world.client("alpha")).await, alpha);
    assert_eq!(did_of(&world.client("beta")).await, beta);
    for (from, to, message) in [
        ("alpha", &beta, "to-beta-one"),
        ("beta", &alpha, "to-alpha-one"),
    ] {
        world.send(from, to, message).await;
        let receiver = if from == "alpha" { "beta" } else { "alpha" };
        // The sender's own inbox does not get it.
        match world
            .client(from)
            .call(&AgentOp::Recv { max_messages: None })
            .await
            .unwrap()
        {
            AgentResponse::Received { messages, .. } => assert!(messages.is_empty()),
            other => panic!("{other:?}"),
        }
        let received = world.wait_message(receiver).await;
        assert!(received.contains(message), "{received}");
    }

    // A signature made on one socket names that identity only.
    let sign = AgentOp::SignCard {
        name: "card".into(),
        description: "card".into(),
        capabilities: vec![],
        oversight_mode: None,
        supported_message_types: vec![],
        groups: vec![],
        wake_mode: None,
    };
    match world.client("alpha").call(&sign).await.unwrap() {
        AgentResponse::CardSigned { card_json } => {
            assert!(card_json.contains(&alpha) && !card_json.contains(&beta));
        }
        other => panic!("{other:?}"),
    }

    // The control socket reports counts, never messages.
    let status = world.status().await;
    assert_eq!(status["profiles"][0]["peer_count"], 1);
    assert!(!status.to_string().contains("to-beta-one"));
    let mode = |path: PathBuf| fs::metadata(path).unwrap().mode() & 0o777;
    assert_eq!(mode(world.dir("alpha").join("agent.sock")), 0o600);
    assert_eq!(mode(world.dir("alpha").join("operator.sock")), 0o600);
    assert_eq!(mode(world.root.path().join("daemon.sock")), 0o600);

    daemon.stop().await;
    assert!(!world.sockets_exist("alpha") && !world.sockets_exist("beta"));
    assert!(!world.root.path().join("daemon.sock").exists());
    StateDirLock::acquire(&world.dir("alpha")).unwrap();
}

/// One daemon process serves both profiles, but a message, its lease and its receipt belong to one.
#[tokio::test(flavor = "multi_thread")]
async fn a_lease_exists_in_one_profile_only() {
    let world = World::new().await;
    world.identity("alpha");
    let beta = world.identity("beta");
    world.write_config(&[("alpha", ""), ("beta", "")]);
    let daemon = world.start();
    world
        .wait_for(&[("alpha", "running"), ("beta", "running")])
        .await;
    let layr0 = |name: &str, args: &[&str]| {
        let dir = world.dir(name);
        let args = [args, &["--json", "--state-dir", dir.to_str().unwrap()]].concat();
        let mut command = world.command(&args);
        async move { command.output().await.unwrap() }
    };
    let json = |out: &Output| -> Value {
        assert!(out.status.success(), "{}", stderr(out));
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let insecure = "--allow-insecure-local-did";
    let send = ["send", &beta, "for beta", "--request-receipt", insecure];
    let sent = json(&layr0("alpha", &send).await);
    let id = text(&sent["message_id"]);
    let wait = ["wait", "--lease", "600", "--timeout", "20"];
    let leased = json(&layr0("beta", &wait).await);
    assert_eq!(leased["message_id"], sent["message_id"]);
    let token = text(&leased["lease_token"]);

    let file = |name: &str| world.dir(name).join(format!("inbox/{id}.cbor"));
    assert!(file("beta").exists() && !file("alpha").exists());
    assert_eq!(fs::metadata(file("beta")).unwrap().mode() & 0o777, 0o600);
    let inbox = world.dir("beta").join("inbox");
    assert_eq!(fs::metadata(inbox).unwrap().mode() & 0o777, 0o700);

    // The other profile cannot see or settle it, not even with the token.
    assert_eq!(
        layr0("alpha", &["receive", "--peek"]).await.status.code(),
        Some(3)
    );
    for command in ["complete", "nack"] {
        let out = layr0("alpha", &[command, &id, "--lease-token", &token]).await;
        assert!(!out.status.success());
        assert!(stderr(&out).contains("unknown_message"), "{}", stderr(&out));
    }
    assert!(file("beta").exists());
    // Beta did not send it.
    let out = layr0("beta", &["receipts", &id]).await;
    assert!(stderr(&out).contains("unknown_message"), "{}", stderr(&out));

    let done = json(&layr0("beta", &["complete", &id, "--lease-token", &token]).await);
    assert_eq!(done["receipt"], "queued");
    assert!(!file("beta").exists());
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status = json(&layr0("alpha", &["receipts", &id]).await);
        if status["receipt"]["status"] == "completed" {
            break;
        }
        assert!(Instant::now() < deadline, "no receipt: {status}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_opens_only_its_own_agent_socket() {
    let world = World::new().await;
    let alpha = world.identity("alpha");
    world.identity("beta");
    world.identity("gamma");
    let token = "ipc_auth = \"token\"";
    world.write_config(&[("alpha", token), ("beta", token), ("gamma", "")]);
    let daemon = world.start();
    world
        .wait_for(&[
            ("alpha", "running"),
            ("beta", "running"),
            ("gamma", "running"),
        ])
        .await;
    let file = world.dir("alpha").join("ipc.token");
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);

    let status = |client: AgentClient| async move { client.call(&AgentOp::Status).await.unwrap() };
    let (a, b) = (world.token("alpha"), world.token("beta"));
    let wrong = IpcToken::parse(&"0".repeat(64)).unwrap();
    assert_eq!(
        did_of(&world.client("alpha").with_token(a.clone())).await,
        alpha
    );
    for client in [
        world.client("alpha"),
        world.client("alpha").with_token(wrong),
        world.client("alpha").with_token(b),
        world.client("beta").with_token(a.clone()),
    ] {
        assert_eq!(error_code(status(client).await), "unauthorized");
    }

    // operator.sock takes no agent token, and is no way around it either.
    let operator = || AgentClient::new(world.dir("alpha").join("operator.sock"));
    let list = operator().with_token(a.clone());
    let list = list.call(&AgentOp::ListPeers).await.unwrap();
    assert_eq!(error_code(list), "unauthorized");
    let recv = AgentOp::Recv { max_messages: None };
    let recv = operator().call(&recv).await.unwrap();
    assert_eq!(error_code(recv), "agent_channel_required");
    let message_id = MessageId::generate(false);
    for op in [
        AgentOp::LeaseInbox {
            from_did: None,
            max_messages: None,
            lease_secs: 60,
        },
        AgentOp::PeekInbox {
            from_did: None,
            max_messages: None,
            dead_letters: false,
        },
        AgentOp::CompleteMessage {
            message_id,
            lease_token: None,
            outcome: Outcome::Completed,
            receipt: Some(true),
        },
        AgentOp::NackMessage {
            message_id,
            lease_token: None,
        },
        AgentOp::MessageStatus { message_id: None },
    ] {
        let response = operator().call(&op).await.unwrap();
        assert_eq!(error_code(response), "agent_channel_required", "{op:?}");
    }
    let list = operator().call(&AgentOp::ListPeers).await.unwrap();
    assert!(!matches!(list, AgentResponse::Error { .. }), "{list:?}");
    let list = world.client("alpha").with_token(a.clone());
    let list = list.call(&AgentOp::ListPeers).await.unwrap();
    assert_eq!(error_code(list), "operator_channel_required");

    // A profile without tokens says so instead of ignoring one.
    let error = world.client("gamma").with_token(a);
    let error = error.call(&AgentOp::Status).await.unwrap_err();
    assert!(error.contains("does not use IPC tokens"), "{error}");
    // `layr0 status` reports either mismatch instead of a stopped daemon.
    for (name, token, expected) in [
        ("gamma", Some(&file), "does not use IPC tokens"),
        ("alpha", None, "IPC token"),
    ] {
        let socket = world.dir(name).join("agent.sock");
        let state_dir = world.dir(name);
        let mut args = vec!["status", "--state-dir", state_dir.to_str().unwrap()];
        args.extend(["--socket", socket.to_str().unwrap()]);
        if let Some(token) = token {
            args.extend(["--ipc-token-file", token.to_str().unwrap()]);
        }
        let out = world.command(&args).output().await.unwrap();
        assert!(!out.status.success(), "{name}");
        assert!(stderr(&out).contains(expected), "{}", stderr(&out));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("stopped"));
    }

    // The command line takes the token from the flag or the environment, and never prints it.
    let secret = fs::read_to_string(&file).unwrap();
    let socket = world.dir("alpha").join("agent.sock");
    let args = ["card", "--socket", socket.to_str().unwrap()];
    let flag = [&args[..], &["--ipc-token-file", file.to_str().unwrap()]].concat();
    let other_file = world.dir("beta").join("ipc.token");
    let mut runs = vec![
        (world.command(&flag), true),
        (world.command(&args), false),
        (world.command(&args), true),
        (world.command(&args), true),
        (world.command(&args), false),
        // The flag wins over a variable that the shell already exports.
        (world.command(&flag), true),
    ];
    runs[2].0.env("LAYR0_IPC_TOKEN", &secret);
    runs[3].0.env("LAYR0_IPC_TOKEN_FILE", &file);
    runs[4].0.env("LAYR0_IPC_TOKEN_FILE", &other_file);
    runs[5].0.env("LAYR0_IPC_TOKEN_FILE", &other_file);
    for (index, (mut command, ok)) in runs.into_iter().enumerate() {
        let out = command.output().await.unwrap();
        assert_eq!(out.status.success(), ok, "{index}: {}", stderr(&out));
        let printed = String::from_utf8_lossy(&out.stdout).into_owned() + &stderr(&out);
        assert!(!printed.contains(&secret), "{index}");
    }
    let audit = fs::read_to_string(world.dir("alpha").join("audit.jsonl")).unwrap();
    assert!(audit.contains("denied_missing_ipc_token") && audit.contains("denied_wrong_ipc_token"));
    assert!(!audit.contains(&secret) && !daemon.log.lock().contains(&secret));
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_configuration_starts_nothing() {
    let world = World::new().await;
    world.identity("alpha");
    world.identity("beta");
    std::os::unix::fs::symlink(world.dir("alpha"), world.dir("link")).unwrap();
    let valid = |other: &str| {
        format!(
            "version = 1\n[[profiles]]\nname = \"alpha\"\nstate_dir = \"{}\"\n\
             [[profiles]]\nname = \"{other}\"\nstate_dir = \"{}\"\n",
            world.dir("alpha").display(),
            world.dir(other).display()
        )
    };
    let refused = |expected: &'static str| {
        let mut command = world.agent_command();
        async move {
            let run = tokio::time::timeout(Duration::from_secs(10), command.output());
            let out = run.await.expect("must exit").unwrap();
            assert_eq!(out.status.code(), Some(1));
            assert!(stderr(&out).contains(expected), "{}", stderr(&out));
        }
    };

    world.write_raw_config(&valid("alpha"));
    refused("this name").await;
    world.write_raw_config(&valid("link"));
    refused("this state_dir").await;
    world.write_raw_config("version = 1\n[[profiles]\n");
    refused("profiles.toml").await;
    world.write_raw_config(&valid("beta"));
    fs::set_permissions(world.config(), fs::Permissions::from_mode(0o666)).unwrap();
    refused("insecure permissions").await;

    // A copied state directory is the same identity twice.
    fs::copy(
        world.dir("alpha").join("identity.cbor"),
        world.dir("beta").join("identity.cbor"),
    )
    .unwrap();
    world.write_raw_config(&valid("beta"));
    refused("this DID").await;
    assert!(!world.sockets_exist("alpha"));
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_adds_and_removes_profiles_without_touching_the_others() {
    let world = World::new().await;
    world.identity("alpha");
    let beta = world.identity("beta");
    let gamma = world.identity("gamma");
    world.write_config(&[("alpha", ""), ("beta", "")]);
    let daemon = world.start();
    let both = [("alpha", "running"), ("beta", "running")];
    let before = world.wait_for(&both).await;
    world.send("alpha", &beta, "before").await;
    assert!(world.wait_message("beta").await.contains("before"));
    // Open during every reload below. A restart of beta would end it.
    let beta_client = world.client("beta");
    let waiting = tokio::spawn(async move {
        let op = AgentOp::WaitInbox {
            from_did: None,
            after_seq: None,
            after_boot_id: None,
            timeout_ms: 30_000,
        };
        beta_client.call(&op).await
    });

    world.write_config(&[("alpha", ""), ("beta", ""), ("gamma", "")]);
    daemon.reload("added [\"gamma\"]").await;
    let three = [both[0], both[1], ("gamma", "running")];
    let after = world.wait_for(&three).await;
    let unchanged = |status: &Value| {
        for name in ["alpha", "beta"] {
            assert_eq!(boot_id(status, name), boot_id(&before, name));
        }
    };
    unchanged(&after);
    assert_eq!(did_of(&world.client("gamma")).await, gamma);

    // A broken file changes nothing.
    world.write_raw_config("version = 1\n[[profiles]]\nname = \"alpha\"\n");
    daemon.reload("reload refused").await;
    fs::set_permissions(world.config(), fs::Permissions::from_mode(0o666)).unwrap();
    daemon.reload("reload refused").await;
    world.write_config(&[("alpha", ""), ("beta", ""), ("gamma", "")]);
    let kept = world.wait_for(&three).await;
    unchanged(&kept);
    assert_eq!(boot_id(&kept, "gamma"), boot_id(&after, "gamma"));

    // Removing gamma frees its lock and its sockets, even with a request in progress.
    let gamma_client = world.client("gamma");
    let open = tokio::spawn(async move {
        let op = AgentOp::WaitInbox {
            from_did: None,
            after_seq: None,
            after_boot_id: None,
            timeout_ms: 30_000,
        };
        gamma_client.call(&op).await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    world.write_config(&[("alpha", ""), ("beta", "")]);
    daemon.reload("removed [\"gamma\"]").await;
    unchanged(&world.wait_for(&both).await);
    assert!(open.await.unwrap().is_err());
    assert!(!world.sockets_exist("gamma"));
    drop(StateDirLock::acquire(&world.dir("gamma")).expect("gamma's lock must be free"));

    // The session from before the reloads still works, and beta answers the request it held.
    world.send("alpha", &beta, "after").await;
    match waiting.await.unwrap().expect("beta kept the connection") {
        AgentResponse::Inbox { pending, .. } => assert_eq!(pending.len(), 1),
        other => panic!("{other:?}"),
    }
    assert!(world.wait_message("beta").await.contains("after"));

    // A changed entry restarts that profile only.
    world.write_config(&[("alpha", ""), ("beta", "require_pq = true")]);
    daemon.reload("restarted [\"beta\"]").await;
    let changed = world.wait_for(&both).await;
    assert_eq!(boot_id(&changed, "alpha"), boot_id(&before, "alpha"));
    assert_ne!(boot_id(&changed, "beta"), boot_id(&before, "beta"));
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_profile_does_not_affect_the_others() {
    let world = World::new().await;
    let alpha = world.identity("alpha");
    world.identity("beta");
    world.identity("gamma");
    world.identity("delta");
    // Accepts connections and never answers.
    let tarpit = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = format!(
        "relay_url = \"http://127.0.0.1:{}\"",
        tarpit.local_addr().unwrap().port()
    );
    let policy = world.dir("gamma").join("policy.toml");
    fs::write(&policy, "peer_mode = [broken").unwrap();
    world.write_config(&[
        ("alpha", ""),
        ("beta", &relay),
        ("delta", ""),
        ("gamma", ""),
    ]);
    let daemon = world.start();
    daemon.wait_log("profile gamma is not running").await;
    daemon.wait_log("profile alpha listening").await;
    daemon.wait_log("profile delta listening").await;

    let started = Instant::now();
    for _ in 0..20 {
        assert_eq!(did_of(&world.client("alpha")).await, alpha);
    }
    assert!(started.elapsed() < Duration::from_secs(2));
    world.send("delta", &alpha, "past the tarpit").await;
    let received = world.wait_message("alpha").await;
    assert!(received.contains("past the tarpit"));
    let status = world.status().await;
    let state = |status: &Value, name: &str| {
        let profiles = status["profiles"].as_array().unwrap();
        text(&profiles.iter().find(|p| p["name"] == name).unwrap()["state"])
    };
    assert_ne!(state(&status, "beta"), "running");
    assert_eq!(state(&status, "gamma"), "failed");

    // It recovers by itself once the file is repaired.
    fs::write(&policy, "peer_mode = \"open\"\n").unwrap();
    daemon.wait_log("profile gamma listening").await;
    assert_eq!(boot_id(&world.status().await, "alpha").len(), 32);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_leaves_a_socket_that_another_process_bound() {
    let world = World::new().await;
    world.identity("alpha");
    world.write_config(&[("alpha", "")]);
    let daemon = world.start();
    world.wait_for(&[("alpha", "running")]).await;

    // A second daemon on the same file must not take over the control socket.
    let out = world.agent_command().output().await.unwrap();
    assert!(stderr(&out).contains("already serves"), "{}", stderr(&out));
    world.wait_for(&[("alpha", "running")]).await;

    let socket = world.dir("alpha").join("agent.sock");
    let replace = |path: &Path| {
        // Bound elsewhere first, so that the inode cannot be the one just freed.
        let other = world.root.path().join("other.sock");
        let listener = std::os::unix::net::UnixListener::bind(&other).unwrap();
        fs::rename(&other, path).unwrap();
        listener
    };
    let _listener = replace(&socket);
    daemon.stop().await;
    assert!(socket.exists());
    assert!(!world.dir("alpha").join("operator.sock").exists());
}
