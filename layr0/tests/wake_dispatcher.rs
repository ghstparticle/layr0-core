//! End-to-end integration tests for the native operator-configured `[wake]` dispatcher in
//! `layr0 agent`.
//!
//! Covers:
//! - Default-off no-op when `[wake]` is absent or `enabled = false` (kills M15)
//! - Fail-closed rejection of group/world-writable `policy.toml` when `[wake]` is enabled
//! - `mode = "command"` wake on inbound Wire v2 mail with zero message body / peer DID leakage
//! - Coalescing / debounce under a burst of 25 inbound messages
//! - Concurrency = 1 (zero overlap) and coalesced follow-up wake for mail arriving mid-wake (kills M9, M10)
//! - Hard timeout killing a hung wake command and its grandchild process group (`decision = "timeout"`)
//! - Clean `DaemonHandle::shutdown` killing an in-flight wake child and immediately releasing `StateDirLock`
//! - `mode = "webhook"` loopback HTTP POST with Bearer token, metadata-only JSON, `302` redirect refusal (`denied_ssrf`), and `503`-then-`200` retry backoff (kills P2-1)
//! - Real `RelayServer`-backed HTTP-poll (`LAYR0_RELAY_WS=0`) wake for: (a) second sealed envelope while first is unread, and (b) sealed envelope after an unadmitted sender drops a `type=junk` envelope (kills P2-2, M13)

mod common;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use base64::prelude::*;
use parking_lot::Mutex;
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpListener;

use layr0::agent::audit::AuditLog;
use layr0::agent::ops::{AgentOp, AgentResponse};
use layr0::agent::socket::AgentClient;
use layr0::agent::wake::WAKE_EVENT_NAME;
use layr0::agent::{AgentDaemon, AgentDaemonConfig, DaemonHandle};
use layr0::custody::{CustodyIdentity, InitIdentityOptions, StateDirLock};
use layr0_core::identity::MlDsa65KeyPair;
use layr0_relay::client::RelayHttpClient;
use layr0_sdk::identity_v2::IdentityV2;

fn init_identity(dir: &Path, name: &str) -> CustodyIdentity {
    std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
    let lock = StateDirLock::acquire(dir).expect("acquire lock");
    let opts = InitIdentityOptions {
        host: "example.test".to_string(),
        path_segments: vec!["agents".to_string(), name.to_string()],
        with_legacy_ed25519: false,
        accept_weak_custody: true,
        force: true,
        allowed_client_uids: Vec::new(),
    };
    CustodyIdentity::create_and_persist(&lock, &opts).expect("create identity")
}

fn write_policy_0600(dir: &Path, policy_toml: &str) {
    let path = dir.join("policy.toml");
    fs::write(&path, policy_toml).expect("write policy.toml");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

async fn start_daemon(dir: &Path) -> DaemonHandle {
    let mut cfg = AgentDaemonConfig::for_state_dir(dir.to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.relay_ws_enabled = false;
    let daemon = AgentDaemon::start(cfg).await.expect("start daemon");
    daemon.spawn_serving().await.expect("spawn serving")
}

async fn connect_pair(
    alice_id: &CustodyIdentity,
    alice_handle: &DaemonHandle,
    bob_id: &CustodyIdentity,
    bob_handle: &DaemonHandle,
) {
    let alice_client = AgentClient::new(alice_handle.socket_path());
    let bob_client = AgentClient::new(bob_handle.socket_path());

    // Register Alice on Bob first so Bob recognizes Alice's UDP handshake.
    let reg_bob = bob_client
        .call(&AgentOp::EnsurePeer {
            peer_did: alice_id.did().to_string(),
            peer_x25519_pub_b64: BASE64_STANDARD.encode(alice_id.x25519_public_bytes()),
            peer_mlkem768_pub_b64: Some(BASE64_STANDARD.encode(alice_id.mlkem768_public_bytes())),
            peer_mldsa65_pub_b64: Some(
                BASE64_STANDARD.encode(alice_id.mldsa65_public_key().as_bytes()),
            ),
            peer_webvh_log: None,
        })
        .await
        .expect("bob ensure alice");
    assert!(
        matches!(reg_bob, AgentResponse::Connected { .. }),
        "unexpected bob EnsurePeer: {reg_bob:?}"
    );

    // Connect Alice -> Bob directly over loopback UDP.
    let conn = alice_client
        .call(&AgentOp::Connect {
            peer_did: bob_id.did().to_string(),
            peer_x25519_pub_b64: BASE64_STANDARD.encode(bob_id.x25519_public_bytes()),
            peer_wire_versions: vec![2],
            peer_addr: Some(bob_handle.listen_addr().to_string()),
            peer_mlkem768_pub_b64: Some(BASE64_STANDARD.encode(bob_id.mlkem768_public_bytes())),
            peer_mldsa65_pub_b64: Some(
                BASE64_STANDARD.encode(bob_id.mldsa65_public_key().as_bytes()),
            ),
            peer_webvh_log: None,
        })
        .await
        .expect("alice connect bob");
    assert!(
        matches!(conn, AgentResponse::Connected { .. }),
        "unexpected alice Connect: {conn:?}"
    );
}

async fn send_wire_v2(alice_handle: &DaemonHandle, bob_did: &str, payload: &[u8]) {
    let alice_client = AgentClient::new(alice_handle.socket_path());
    let resp = alice_client
        .call(&AgentOp::Send {
            peer_did: bob_did.to_string(),
            payload: payload.to_vec(),
            sealed: Some(false),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .expect("alice send");
    assert!(
        matches!(resp, AgentResponse::Sent { .. }),
        "unexpected Send response: {resp:?}"
    );
}

#[cfg(unix)]
fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, body).expect("write script");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    path
}

async fn wait_for_condition(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    pred()
}

#[cfg(unix)]
fn pid_is_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 checks process existence without sending a signal.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[tokio::test]
async fn wake_default_off_and_disabled_are_noops() {
    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let marker = bob_dir.path().join("should-never-exist");

    let alice_id = init_identity(alice_dir.path(), "alice-noop");
    let bob_id = init_identity(bob_dir.path(), "bob-noop");

    write_policy_0600(alice_dir.path(), "peer_mode = \"open\"\n");
    write_policy_0600(
        bob_dir.path(),
        &format!(
            r#"
peer_mode = "allowlist"
allowed_peers = ["{}"]

[wake]
enabled = false
mode = "command"
debounce_ms = 20
command = ["/usr/bin/touch", "{}"]
"#,
            alice_id.did(),
            marker.display()
        ),
    );

    let alice = start_daemon(alice_dir.path()).await;
    let bob = start_daemon(bob_dir.path()).await;
    assert!(!bob.daemon.wake_enabled());

    connect_pair(&alice_id, &alice, &bob_id, &bob).await;
    send_wire_v2(&alice, bob_id.did(), b"hello while wake is disabled").await;

    // Wait well past debounce_ms (20ms) so removing the `enabled` gate deterministically fails.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !marker.exists(),
        "disabled [wake] must never execute wake command"
    );
    let entries = AuditLog::read_all(&bob_dir.path().join("audit.jsonl")).unwrap();
    assert!(
        entries.iter().all(|e| e.op != "wake"),
        "disabled [wake] must emit zero wake audit entries"
    );

    // Mail is still delivered normally.
    let bob_client = AgentClient::new(bob.socket_path());
    let recv = bob_client
        .call(&AgentOp::Recv {
            max_messages: Some(4),
        })
        .await
        .unwrap();
    match recv {
        AgentResponse::Received { messages } => {
            assert_eq!(messages.len(), 1);
            assert_eq!(messages[0].payload, b"hello while wake is disabled");
        }
        other => panic!("unexpected Recv response: {other:?}"),
    }

    alice.shutdown().await;
    bob.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn wake_refuses_group_or_world_writable_policy_toml() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let _id = init_identity(dir.path(), "bob-perms");
    let policy_path = dir.path().join("policy.toml");
    fs::write(
        &policy_path,
        r#"
peer_mode = "allowlist"
allowed_peers = []

[wake]
enabled = true
mode = "command"
command = ["/usr/bin/true"]
"#,
    )
    .unwrap();
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o664)).unwrap();

    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.relay_ws_enabled = false;
    let err = AgentDaemon::start(cfg)
        .await
        .err()
        .expect("group-writable policy.toml with [wake] enabled must fail closed");
    assert!(
        err.to_string().contains("insecure permissions"),
        "unexpected error: {err}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn wake_command_fires_with_metadata_only_and_zero_peer_body_leakage() {
    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();

    let alice_id = init_identity(alice_dir.path(), "alice-cmd");
    let bob_id = init_identity(bob_dir.path(), "bob-cmd");

    let argv_file = out_dir.path().join("argv.txt");
    let env_file = out_dir.path().join("env.txt");
    let stdin_file = out_dir.path().join("stdin.json");
    let done_file = out_dir.path().join("done");

    let script = write_executable_script(
        out_dir.path(),
        "wake_capture.sh",
        &format!(
            r#"#!/bin/sh
set -eu
printf '%s\n' "$@" > "{argv}"
env > "{env}"
cat > "{stdin}"
touch "{done}"
"#,
            argv = argv_file.display(),
            env = env_file.display(),
            stdin = stdin_file.display(),
            done = done_file.display(),
        ),
    );

    write_policy_0600(alice_dir.path(), "peer_mode = \"open\"\n");
    write_policy_0600(
        bob_dir.path(),
        &format!(
            r#"
peer_mode = "allowlist"
allowed_peers = ["{}"]

[wake]
enabled = true
mode = "command"
debounce_ms = 50
timeout_ms = 5000
stdin_json = true
command = ["{}", "--fixed-flag", "fixed-value"]
"#,
            alice_id.did(),
            script.display(),
        ),
    );

    let alice = start_daemon(alice_dir.path()).await;
    let bob = start_daemon(bob_dir.path()).await;
    assert!(bob.daemon.wake_enabled());

    connect_pair(&alice_id, &alice, &bob_id, &bob).await;

    let canary = "SECRET_PEER_BODY_CANARY_$(id); rm -rf /";
    send_wire_v2(&alice, bob_id.did(), canary.as_bytes()).await;

    assert!(
        wait_for_condition(Duration::from_secs(5), || done_file.exists()).await,
        "wake command did not execute in time"
    );

    // Verify fixed argv only.
    let argv_text = fs::read_to_string(&argv_file).unwrap();
    assert_eq!(argv_text, "--fixed-flag\nfixed-value\n");

    // Verify bounded env metadata and zero peer body / peer DID leakage.
    let env_text = fs::read_to_string(&env_file).unwrap();
    assert!(env_text.contains(&format!("LAYR0_WAKE_EVENT={WAKE_EVENT_NAME}")));
    assert!(env_text.contains("LAYR0_WAKE_COUNT=1"));
    assert!(env_text.contains("LAYR0_WAKE_SEQ="));
    assert!(env_text.contains(&format!("LAYR0_WAKE_BOOT_ID={}", bob.daemon.boot_id())));
    assert!(env_text.contains(&format!(
        "LAYR0_WAKE_STATE_DIR={}",
        bob.daemon.state_dir().display()
    )));
    assert!(
        !env_text.contains(canary),
        "peer body leaked into child env"
    );
    assert!(
        !env_text.contains(alice_id.did()),
        "sender DID leaked into child env"
    );

    // Verify stdin JSON contains strictly bounded metadata.
    let stdin_raw = fs::read_to_string(&stdin_file).unwrap();
    assert!(
        !stdin_raw.contains(canary),
        "peer body leaked into stdin JSON"
    );
    assert!(
        !stdin_raw.contains(alice_id.did()),
        "sender DID leaked into stdin JSON"
    );
    let stdin_json: Value = serde_json::from_str(stdin_raw.trim()).unwrap();
    assert_eq!(stdin_json["event"], WAKE_EVENT_NAME);
    assert_eq!(stdin_json["count"], 1);
    assert!(stdin_json["seq"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(stdin_json["daemon_boot_id"], bob.daemon.boot_id());

    // Verify audit log entry (`op: "wake"`, `decision: "allowed"`) has zero body/DID.
    assert!(
        wait_for_condition(Duration::from_secs(2), || {
            AuditLog::read_all(&bob_dir.path().join("audit.jsonl"))
                .unwrap_or_default()
                .iter()
                .any(|e| e.op == "wake" && e.decision == "allowed")
        })
        .await,
        "expected allowed wake audit entry"
    );
    let audit_raw = fs::read_to_string(bob_dir.path().join("audit.jsonl")).unwrap();
    assert!(!audit_raw.contains(canary));

    // Verify wake did NOT consume the message from Bob's inbox.
    let bob_client = AgentClient::new(bob.socket_path());
    let recv = bob_client
        .call(&AgentOp::Recv {
            max_messages: Some(4),
        })
        .await
        .unwrap();
    match recv {
        AgentResponse::Received { messages } => {
            assert_eq!(messages.len(), 1);
            assert_eq!(messages[0].payload, canary.as_bytes());
        }
        other => panic!("unexpected Recv: {other:?}"),
    }

    alice.shutdown().await;
    bob.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn wake_command_coalesces_burst_with_debounce() {
    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();

    let alice_id = init_identity(alice_dir.path(), "alice-burst");
    let bob_id = init_identity(bob_dir.path(), "bob-burst");

    let log_file = out_dir.path().join("invocations.log");
    let script = write_executable_script(
        out_dir.path(),
        "wake_count.sh",
        &format!(
            r#"#!/bin/sh
set -eu
printf '%s %s\n' "$LAYR0_WAKE_COUNT" "$LAYR0_WAKE_SEQ" >> "{log}"
"#,
            log = log_file.display()
        ),
    );

    write_policy_0600(alice_dir.path(), "peer_mode = \"open\"\n");
    write_policy_0600(
        bob_dir.path(),
        &format!(
            r#"
peer_mode = "allowlist"
allowed_peers = ["{}"]

[wake]
enabled = true
mode = "command"
debounce_ms = 800
cooldown_ms = 0
timeout_ms = 5000
command = ["{}"]
"#,
            alice_id.did(),
            script.display(),
        ),
    );

    let alice = start_daemon(alice_dir.path()).await;
    let bob = start_daemon(bob_dir.path()).await;
    connect_pair(&alice_id, &alice, &bob_id, &bob).await;

    // Fire a burst of 25 messages rapidly.
    const BURST: usize = 25;
    for i in 0..BURST {
        send_wire_v2(&alice, bob_id.did(), format!("burst-msg-{i}").as_bytes()).await;
    }

    // Wait for debounce window + script execution.
    assert!(
        wait_for_condition(Duration::from_secs(5), || {
            fs::read_to_string(&log_file)
                .ok()
                .is_some_and(|s| !s.trim().is_empty())
        })
        .await,
        "coalesced wake did not fire"
    );
    // Wait a little extra to confirm no extra duplicate invocations arrive.
    tokio::time::sleep(Duration::from_millis(450)).await;

    let lines: Vec<String> = fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "burst of {BURST} messages must coalesce into 1 wake invocation, got {}: {lines:?}",
        lines.len()
    );
    let parts: Vec<&str> = lines[0].split_whitespace().collect();
    assert_eq!(
        parts[0],
        BURST.to_string(),
        "coalesced wake must report all {BURST} waiting messages: {lines:?}"
    );

    alice.shutdown().await;
    bob.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn wake_command_timeout_kills_hung_process_group_and_audits_timeout() {
    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();

    let alice_id = init_identity(alice_dir.path(), "alice-timeout");
    let bob_id = init_identity(bob_dir.path(), "bob-timeout");

    let pids_file = out_dir.path().join("pids.txt");
    let script = write_executable_script(
        out_dir.path(),
        "wake_hang.sh",
        &format!(
            r#"#!/bin/sh
sleep 30 &
child_pid=$!
printf '%s %s\n' "$$" "$child_pid" > "{pids}.tmp"
mv "{pids}.tmp" "{pids}"
wait "$child_pid"
"#,
            pids = pids_file.display()
        ),
    );

    write_policy_0600(alice_dir.path(), "peer_mode = \"open\"\n");
    write_policy_0600(
        bob_dir.path(),
        &format!(
            r#"
peer_mode = "allowlist"
allowed_peers = ["{}"]

[wake]
enabled = true
mode = "command"
debounce_ms = 20
timeout_ms = 300
stdin_json = false
command = ["{}"]
"#,
            alice_id.did(),
            script.display(),
        ),
    );

    let alice = start_daemon(alice_dir.path()).await;
    let bob = start_daemon(bob_dir.path()).await;
    connect_pair(&alice_id, &alice, &bob_id, &bob).await;

    let started = Instant::now();
    send_wire_v2(&alice, bob_id.did(), b"trigger hung wake").await;

    assert!(
        wait_for_condition(Duration::from_secs(5), || {
            AuditLog::read_all(&bob_dir.path().join("audit.jsonl"))
                .unwrap_or_default()
                .iter()
                .any(|e| e.op == "wake" && e.decision == "timeout")
        })
        .await,
        "expected timeout audit record"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "hung wake must be killed near timeout_ms, not wait 30s"
    );

    // Give the OS a moment to finalize process-group teardown and verify both parent & grandchild are dead.
    let pids_raw = fs::read_to_string(&pids_file).expect("pids file written");
    let pids: Vec<i32> = pids_raw
        .split_whitespace()
        .map(|s| s.parse::<i32>().expect("pid"))
        .collect();
    assert_eq!(pids.len(), 2);
    assert!(
        wait_for_condition(Duration::from_secs(2), || {
            pids.iter().all(|&pid| !pid_is_alive(pid))
        })
        .await,
        "hung wake process group leaked live PIDs: {pids:?}"
    );

    alice.shutdown().await;
    bob.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_shutdown_kills_inflight_wake_and_releases_state_dir_lock() {
    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();

    let alice_id = init_identity(alice_dir.path(), "alice-shutdown");
    let bob_id = init_identity(bob_dir.path(), "bob-shutdown");

    let pid_file = out_dir.path().join("inflight.pid");
    let script = write_executable_script(
        out_dir.path(),
        "wake_inflight.sh",
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$$" > "{pid}.tmp"
mv "{pid}.tmp" "{pid}"
exec sleep 30
"#,
            pid = pid_file.display()
        ),
    );

    write_policy_0600(alice_dir.path(), "peer_mode = \"open\"\n");
    write_policy_0600(
        bob_dir.path(),
        &format!(
            r#"
peer_mode = "allowlist"
allowed_peers = ["{}"]

[wake]
enabled = true
mode = "command"
debounce_ms = 20
timeout_ms = 30000
stdin_json = false
command = ["{}"]
"#,
            alice_id.did(),
            script.display(),
        ),
    );

    let alice = start_daemon(alice_dir.path()).await;
    let bob = start_daemon(bob_dir.path()).await;
    connect_pair(&alice_id, &alice, &bob_id, &bob).await;

    send_wire_v2(&alice, bob_id.did(), b"start inflight wake").await;
    assert!(
        wait_for_condition(Duration::from_secs(5), || pid_file.exists()).await,
        "in-flight wake child never started"
    );
    let child_pid: i32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(pid_is_alive(child_pid), "wake child should be in-flight");

    let shutdown_started = Instant::now();
    bob.shutdown().await;
    assert!(
        shutdown_started.elapsed() < Duration::from_secs(3),
        "DaemonHandle::shutdown must not block for 30s on an in-flight wake"
    );

    assert!(
        wait_for_condition(Duration::from_secs(2), || !pid_is_alive(child_pid)).await,
        "in-flight wake child {child_pid} survived daemon shutdown"
    );

    // StateDirLock must be immediately acquirable after shutdown.
    let _lock = StateDirLock::acquire(bob_dir.path())
        .expect("StateDirLock must be released cleanly after shutdown with in-flight wake");

    alice.shutdown().await;
}

#[derive(Clone)]
struct WebhookHit {
    auth: Option<String>,
    body: Value,
}

#[derive(Clone, Default)]
struct WebhookCapture {
    hits: Arc<Mutex<Vec<WebhookHit>>>,
    redirect_target_hits: Arc<Mutex<usize>>,
    flaky_hits: Arc<AtomicUsize>,
}

async fn handle_wake_ok(
    State(state): State<WebhookCapture>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    state.hits.lock().push(WebhookHit { auth, body });
    StatusCode::OK
}

async fn handle_wake_redirect() -> impl IntoResponse {
    (
        StatusCode::FOUND,
        [(axum::http::header::LOCATION, "/redirect-target")],
    )
}

async fn handle_redirect_target(State(state): State<WebhookCapture>) -> impl IntoResponse {
    *state.redirect_target_hits.lock() += 1;
    StatusCode::OK
}

async fn handle_wake_flaky(
    State(state): State<WebhookCapture>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let n = state.flaky_hits.fetch_add(1, Ordering::AcqRel) + 1;
    state.hits.lock().push(WebhookHit { auth: None, body });
    if n == 1 {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    }
}

async fn spawn_webhook_server() -> (SocketAddr, WebhookCapture, tokio::task::JoinHandle<()>) {
    let capture = WebhookCapture::default();
    let app = Router::new()
        .route("/wake", post(handle_wake_ok))
        .route("/redirect", post(handle_wake_redirect))
        .route("/flaky", post(handle_wake_flaky))
        .route(
            "/redirect-target",
            post(handle_redirect_target).get(handle_redirect_target),
        )
        .with_state(capture.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, capture, task)
}

#[tokio::test]
async fn wake_webhook_posts_metadata_only_with_bearer_and_refuses_redirects() {
    let (addr, capture, server_task) = spawn_webhook_server().await;

    // Part 1: Valid loopback webhook POST with Bearer token and metadata-only payload.
    let token_env = "LAYR0_TEST_NATIVE_WAKE_BEARER_TOKEN";
    let token_secret = "test-bearer-secret-99887766";
    std::env::set_var(token_env, token_secret);

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let alice_id = init_identity(alice_dir.path(), "alice-wh");
    let bob_id = init_identity(bob_dir.path(), "bob-wh");

    write_policy_0600(alice_dir.path(), "peer_mode = \"open\"\n");
    write_policy_0600(
        bob_dir.path(),
        &format!(
            r#"
peer_mode = "allowlist"
allowed_peers = ["{}"]

[wake]
enabled = true
mode = "webhook"
debounce_ms = 30
timeout_ms = 5000
url = "http://{addr}/wake"
bearer_token_env = "{token_env}"
"#,
            alice_id.did()
        ),
    );

    let alice = start_daemon(alice_dir.path()).await;
    let bob = start_daemon(bob_dir.path()).await;
    connect_pair(&alice_id, &alice, &bob_id, &bob).await;

    let canary = "SECRET_WEBHOOK_BODY_CANARY";
    send_wire_v2(&alice, bob_id.did(), canary.as_bytes()).await;

    assert!(
        wait_for_condition(Duration::from_secs(5), || !capture.hits.lock().is_empty()).await,
        "webhook did not receive POST"
    );
    let hits = capture.hits.lock().clone();
    assert_eq!(hits.len(), 1);
    assert_eq!(
        hits[0].auth.as_deref(),
        Some("Bearer test-bearer-secret-99887766")
    );
    let body = &hits[0].body;
    let body_str = body.to_string();
    assert!(!body_str.contains(canary), "peer body leaked to webhook");
    assert!(
        !body_str.contains(alice_id.did()),
        "sender DID leaked to webhook"
    );
    assert_eq!(body["event"], WAKE_EVENT_NAME);
    assert_eq!(body["count"], 1);
    assert!(body["seq"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(body["daemon_boot_id"], bob.daemon.boot_id());

    // Audit entry must record status=200 and NEVER leak the bearer token or message body.
    assert!(
        wait_for_condition(Duration::from_secs(2), || {
            AuditLog::read_all(&bob_dir.path().join("audit.jsonl"))
                .unwrap_or_default()
                .iter()
                .any(|e| e.op == "wake" && e.decision == "allowed")
        })
        .await
    );
    let audit_raw = fs::read_to_string(bob_dir.path().join("audit.jsonl")).unwrap();
    assert!(!audit_raw.contains(token_secret));
    assert!(!audit_raw.contains(canary));

    alice.shutdown().await;
    bob.shutdown().await;
    std::env::remove_var(token_env);

    // Part 2: HTTP 302 redirect MUST NOT be followed and MUST audit `denied_ssrf`.
    let alice2_dir = TempDir::new().unwrap();
    let bob2_dir = TempDir::new().unwrap();
    let alice2_id = init_identity(alice2_dir.path(), "alice-redir");
    let bob2_id = init_identity(bob2_dir.path(), "bob-redir");

    write_policy_0600(alice2_dir.path(), "peer_mode = \"open\"\n");
    write_policy_0600(
        bob2_dir.path(),
        &format!(
            r#"
peer_mode = "allowlist"
allowed_peers = ["{}"]

[wake]
enabled = true
mode = "webhook"
debounce_ms = 30
timeout_ms = 5000
url = "http://{addr}/redirect"
"#,
            alice2_id.did()
        ),
    );

    let alice2 = start_daemon(alice2_dir.path()).await;
    let bob2 = start_daemon(bob2_dir.path()).await;
    connect_pair(&alice2_id, &alice2, &bob2_id, &bob2).await;

    send_wire_v2(&alice2, bob2_id.did(), b"trigger redirect").await;

    assert!(
        wait_for_condition(Duration::from_secs(5), || {
            AuditLog::read_all(&bob2_dir.path().join("audit.jsonl"))
                .unwrap_or_default()
                .iter()
                .any(|e| {
                    e.op == "wake"
                        && e.decision == "denied_ssrf"
                        && e.detail
                            .as_deref()
                            .is_some_and(|d| d.contains("redirect_blocked"))
                })
        })
        .await,
        "expected denied_ssrf redirect_blocked audit entry"
    );
    assert_eq!(
        *capture.redirect_target_hits.lock(),
        0,
        "webhook redirect target must NEVER be followed"
    );

    alice2.shutdown().await;
    bob2.shutdown().await;
    server_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn wake_never_fires_for_denied_unpinned_peer() {
    let mallory_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let marker = bob_dir.path().join("mallory-woke-bob");

    let mallory_id = init_identity(mallory_dir.path(), "mallory-denied");
    let bob_id = init_identity(bob_dir.path(), "bob-allowlist");

    write_policy_0600(mallory_dir.path(), "peer_mode = \"open\"\n");
    write_policy_0600(
        bob_dir.path(),
        &format!(
            r#"
peer_mode = "allowlist"
allowed_peers = []

[wake]
enabled = true
mode = "command"
debounce_ms = 20
timeout_ms = 5000
command = ["/usr/bin/touch", "{}"]
"#,
            marker.display()
        ),
    );

    let mallory = start_daemon(mallory_dir.path()).await;
    let bob = start_daemon(bob_dir.path()).await;

    // Mallory tries to initiate a Wire v2 handshake directly over UDP to Bob.
    let mallory_client = AgentClient::new(mallory.socket_path());
    let _ = mallory_client
        .call(&AgentOp::Connect {
            peer_did: bob_id.did().to_string(),
            peer_x25519_pub_b64: BASE64_STANDARD.encode(bob_id.x25519_public_bytes()),
            peer_wire_versions: vec![2],
            peer_addr: Some(bob.listen_addr().to_string()),
            peer_mlkem768_pub_b64: Some(BASE64_STANDARD.encode(bob_id.mlkem768_public_bytes())),
            peer_mldsa65_pub_b64: Some(
                BASE64_STANDARD.encode(bob_id.mldsa65_public_key().as_bytes()),
            ),
            peer_webvh_log: None,
        })
        .await;

    // Wait well past debounce_ms and assert zero wake invocations occurred.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !marker.exists(),
        "unpinned peer {did} must never trigger [wake]",
        did = mallory_id.did()
    );
    let entries = AuditLog::read_all(&bob_dir.path().join("audit.jsonl")).unwrap();
    assert!(
        entries.iter().all(|e| e.op != "wake"),
        "denied unpinned peer must emit zero wake audit records"
    );

    mallory.shutdown().await;
    bob.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn wake_command_enforces_concurrency_one_and_triggers_followup_for_inflight_mail() {
    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();

    let alice_id = init_identity(alice_dir.path(), "alice-conc");
    let bob_id = init_identity(bob_dir.path(), "bob-conc");

    let lock_dir = out_dir.path().join("active.lock");
    let overlap_file = out_dir.path().join("overlap.log");
    let started_file = out_dir.path().join("started");
    let log_file = out_dir.path().join("invocations.log");

    let script = write_executable_script(
        out_dir.path(),
        "wake_conc.sh",
        &format!(
            r#"#!/bin/sh
set -eu
if ! mkdir "{lock}" 2>/dev/null; then
  printf 'OVERLAP\n' >> "{overlap}"
fi
if [ ! -f "{started}" ]; then
  printf '1\n' > "{started}.tmp"
  mv "{started}.tmp" "{started}"
fi
sleep 0.35
printf '%s %s\n' "$LAYR0_WAKE_COUNT" "$LAYR0_WAKE_SEQ" >> "{log}"
rmdir "{lock}" 2>/dev/null || true
"#,
            lock = lock_dir.display(),
            overlap = overlap_file.display(),
            started = started_file.display(),
            log = log_file.display(),
        ),
    );

    write_policy_0600(alice_dir.path(), "peer_mode = \"open\"\n");
    write_policy_0600(
        bob_dir.path(),
        &format!(
            r#"
peer_mode = "allowlist"
allowed_peers = ["{}"]

[wake]
enabled = true
mode = "command"
debounce_ms = 20
cooldown_ms = 0
timeout_ms = 5000
stdin_json = false
command = ["{}"]
"#,
            alice_id.did(),
            script.display(),
        ),
    );

    let alice = start_daemon(alice_dir.path()).await;
    let bob = start_daemon(bob_dir.path()).await;
    connect_pair(&alice_id, &alice, &bob_id, &bob).await;

    // Trigger wake #1 and wait until it is actively running in-flight.
    send_wire_v2(&alice, bob_id.did(), b"first-msg").await;
    assert!(
        wait_for_condition(Duration::from_secs(5), || started_file.exists()).await,
        "first wake never started"
    );

    // Send 10 more messages while wake #1 is sleeping in-flight.
    for i in 0..10 {
        send_wire_v2(&alice, bob_id.did(), format!("inflight-msg-{i}").as_bytes()).await;
    }

    // Wait for wake #1 + coalesced follow-up wake #2 to finish.
    assert!(
        wait_for_condition(Duration::from_secs(5), || {
            fs::read_to_string(&log_file)
                .ok()
                .is_some_and(|s| s.lines().count() >= 2)
        })
        .await,
        "expected follow-up wake for mail arriving during in-flight wake"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert!(
        !overlap_file.exists(),
        "concurrency = 1 violated: overlapping wake processes ran concurrently"
    );
    let lines: Vec<String> = fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        lines.len(),
        2,
        "expected wake #1 + exactly one follow-up wake, got: {lines:?}"
    );
    let second_count: usize = lines[1].split_whitespace().next().unwrap().parse().unwrap();
    assert_eq!(
        second_count, 11,
        "follow-up wake must report all 11 unread messages: {lines:?}"
    );

    alice.shutdown().await;
    bob.shutdown().await;
}

#[tokio::test]
async fn wake_webhook_retries_503_then_200_with_backoff_and_resets() {
    let (addr, capture, server_task) = spawn_webhook_server().await;

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let alice_id = init_identity(alice_dir.path(), "alice-retry");
    let bob_id = init_identity(bob_dir.path(), "bob-retry");

    write_policy_0600(alice_dir.path(), "peer_mode = \"open\"\n");
    write_policy_0600(
        bob_dir.path(),
        &format!(
            r#"
peer_mode = "allowlist"
allowed_peers = ["{}"]

[wake]
enabled = true
mode = "webhook"
debounce_ms = 20
cooldown_ms = 0
retry_base_ms = 100
timeout_ms = 5000
url = "http://{addr}/flaky"
"#,
            alice_id.did()
        ),
    );

    let alice = start_daemon(alice_dir.path()).await;
    let bob = start_daemon(bob_dir.path()).await;
    connect_pair(&alice_id, &alice, &bob_id, &bob).await;

    send_wire_v2(&alice, bob_id.did(), b"retry-after-503").await;

    // Attempt #1 gets 503; retry after ~100ms gets 200 and stops retrying.
    assert!(
        wait_for_condition(Duration::from_secs(5), || {
            capture.flaky_hits.load(Ordering::Acquire) >= 2
        })
        .await,
        "failed wake (503) was not retried"
    );
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        capture.flaky_hits.load(Ordering::Acquire),
        2,
        "dispatcher must stop retrying once 200 succeeds"
    );

    let entries = AuditLog::read_all(&bob_dir.path().join("audit.jsonl")).unwrap();
    assert!(
        entries.iter().any(|e| {
            e.op == "wake"
                && e.decision == "error"
                && e.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("status=503"))
        }),
        "expected error status=503 audit entry: {entries:?}"
    );
    assert!(
        entries.iter().any(|e| {
            e.op == "wake"
                && e.decision == "allowed"
                && e.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("status=200"))
        }),
        "expected allowed status=200 retry audit entry: {entries:?}"
    );

    alice.shutdown().await;
    bob.shutdown().await;
    server_task.abort();
}

async fn start_relay_http_daemon(dir: &Path, relay_url: &str) -> DaemonHandle {
    let mut cfg = AgentDaemonConfig::for_state_dir(dir.to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.allow_insecure_local_relay = true;
    cfg.relay_ws_enabled = false;
    cfg.relay_url = Some(relay_url.to_string());
    cfg.relay_poll_interval = Duration::from_millis(100);
    cfg.relay_idle_poll_interval = Duration::from_millis(200);
    cfg.tick_interval = Duration::from_millis(100);
    let daemon = AgentDaemon::start(cfg).await.expect("start relay daemon");
    daemon.spawn_serving().await.expect("spawn serving")
}

#[cfg(unix)]
#[tokio::test]
async fn wake_relay_http_polling_wakes_second_sealed_and_after_unadmitted_junk() {
    let host = common::Host::start().await;
    let (relay_server, _relay_db) = common::relay().await;
    let relay_url = relay_server.base_url();

    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let bob2_dir = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();

    let alice_did = host.create_agent(alice_dir.path(), "wake-alice");
    let bob_did = host.create_agent(bob_dir.path(), "wake-bob");
    let bob2_did = host.create_agent(bob2_dir.path(), "wake-bob2");

    let bob_pub = CustodyIdentity::read_public_record(bob_dir.path()).unwrap();
    let bob2_pub = CustodyIdentity::read_public_record(bob2_dir.path()).unwrap();

    let log_a = out_dir.path().join("relay_a.log");
    let script_a = write_executable_script(
        out_dir.path(),
        "wake_relay_a.sh",
        &format!(
            "#!/bin/sh\nprintf '%s %s\\n' \"$LAYR0_WAKE_COUNT\" \"$LAYR0_WAKE_SEQ\" >> \"{}\"\n",
            log_a.display()
        ),
    );
    let log_b = out_dir.path().join("relay_b.log");
    let script_b = write_executable_script(
        out_dir.path(),
        "wake_relay_b.sh",
        &format!(
            "#!/bin/sh\nprintf '%s %s\\n' \"$LAYR0_WAKE_COUNT\" \"$LAYR0_WAKE_SEQ\" >> \"{}\"\n",
            log_b.display()
        ),
    );

    write_policy_0600(alice_dir.path(), "peer_mode = \"open\"\n");
    write_policy_0600(
        bob_dir.path(),
        &format!(
            r#"
peer_mode = "allowlist"
allowed_peers = ["{alice_did}"]

[wake]
enabled = true
mode = "command"
debounce_ms = 30
cooldown_ms = 0
timeout_ms = 5000
stdin_json = false
command = ["{}"]
"#,
            script_a.display()
        ),
    );
    write_policy_0600(
        bob2_dir.path(),
        &format!(
            r#"
peer_mode = "allowlist"
allowed_peers = ["{alice_did}"]

[wake]
enabled = true
mode = "command"
debounce_ms = 30
cooldown_ms = 0
timeout_ms = 5000
stdin_json = false
command = ["{}"]
"#,
            script_b.display()
        ),
    );

    // Note: Bob and Bob2 start with ZERO registered peers, ZERO WaitInbox clients, and WS OFF
    // (`relay_ws_enabled = false`), directly exercising `wake_enabled()` poller interest (M13)
    // and TTL-based sealed peek under HTTP polling (P2-2).
    let alice = start_relay_http_daemon(alice_dir.path(), &relay_url).await;
    let bob = start_relay_http_daemon(bob_dir.path(), &relay_url).await;
    let bob2 = start_relay_http_daemon(bob2_dir.path(), &relay_url).await;

    let alice_client = AgentClient::new(alice.socket_path());
    for (did, pub_rec) in [(&bob_did, &bob_pub), (&bob2_did, &bob2_pub)] {
        let resp = alice_client
            .call(&AgentOp::EnsurePeer {
                peer_did: did.clone(),
                peer_x25519_pub_b64: pub_rec.x25519_pub_b64.clone(),
                peer_mlkem768_pub_b64: pub_rec.mlkem768_pub_b64.clone(),
                peer_mldsa65_pub_b64: Some(pub_rec.mldsa65_pub_b64.clone()),
                peer_webvh_log: None,
            })
            .await
            .unwrap();
        assert!(matches!(resp, AgentResponse::Connected { .. }), "{resp:?}");
    }

    // --- Scenario A: Second sealed message while first is still unread (WS off) ---
    let sent1 = alice_client
        .call(&AgentOp::Send {
            peer_did: bob_did.clone(),
            payload: b"sealed-1".to_vec(),
            sealed: Some(true),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    assert!(matches!(sent1, AgentResponse::Sent { sealed: true, .. }));

    assert!(
        wait_for_condition(Duration::from_secs(6), || {
            fs::read_to_string(&log_a)
                .ok()
                .is_some_and(|s| s.lines().count() >= 1)
        })
        .await,
        "first sealed message did not wake Bob over HTTP polling with 0 registered peers"
    );

    // Leave sealed-1 unread on the relay and send sealed-2.
    let sent2 = alice_client
        .call(&AgentOp::Send {
            peer_did: bob_did.clone(),
            payload: b"sealed-2".to_vec(),
            sealed: Some(true),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    assert!(matches!(sent2, AgentResponse::Sent { sealed: true, .. }));

    assert!(
        wait_for_condition(Duration::from_secs(8), || {
            fs::read_to_string(&log_a)
                .ok()
                .is_some_and(|s| s.lines().count() >= 2)
        })
        .await,
        "second sealed message while first is unread failed to wake Bob under WS-off HTTP polling"
    );
    let lines_a: Vec<String> = fs::read_to_string(&log_a)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert!(
        lines_a.last().unwrap().starts_with("2 "),
        "second wake should report count=2, got: {lines_a:?}"
    );

    // --- Scenario B: Unadmitted DID sends `type=junk`, then allowed Alice sends sealed mail ---
    let mallory_host = format!("127.0.0.1%3A{}", host.port);
    let mallory = IdentityV2::create(
        &mallory_host,
        &["agents", "wake-mallory"],
        None,
        "2026-12-09T12:00:00Z",
    )
    .unwrap();
    host.routes.lock().insert(
        "/agents/wake-mallory/did.jsonl".to_string(),
        mallory.did_jsonl().unwrap(),
    );
    let mallory_signer =
        Arc::new(MlDsa65KeyPair::from_seed(&mallory.mldsa65().seed_bytes()).unwrap());
    let mallory_relay = RelayHttpClient::builder(&relay_url, mallory.did(), mallory_signer)
        .allow_insecure_http(true)
        .build()
        .unwrap();
    mallory_relay
        .send(&bob2_did, "anVuay1wYXlsb2Fk", "junk")
        .await
        .unwrap();

    // Let Bob2's background poll observe the `type=junk` envelope and switch to typed reads.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        !log_b.exists(),
        "unadmitted type=junk envelope must never wake Bob2"
    );

    // Now allowed Alice sends a sealed message to Bob2.
    let sent_b = alice_client
        .call(&AgentOp::Send {
            peer_did: bob2_did.clone(),
            payload: b"sealed-after-junk".to_vec(),
            sealed: Some(true),
            in_reply_to: None,
            request_receipt: false,
        })
        .await
        .unwrap();
    assert!(matches!(sent_b, AgentResponse::Sent { sealed: true, .. }));

    assert!(
        wait_for_condition(Duration::from_secs(8), || {
            fs::read_to_string(&log_b)
                .ok()
                .is_some_and(|s| !s.trim().is_empty())
        })
        .await,
        "sealed mail from allowed Alice failed to wake Bob2 after unadmitted type=junk under WS-off HTTP polling"
    );
    let lines_b: Vec<String> = fs::read_to_string(&log_b)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert!(
        lines_b[0].starts_with("1 "),
        "expected count=1 wake after junk envelope, got: {lines_b:?}"
    );

    alice.shutdown().await;
    bob.shutdown().await;
    bob2.shutdown().await;
    relay_server.shutdown().await.unwrap();
}
