//! U9 (GHST-1154): exclusive ownership of one DID state directory, proven
//! against the real `layr0-mcp` binary. The lock is `<state_dir>/owner.lock`,
//! an exclusive advisory flock acquired at startup before identity load,
//! relay login, or tool dispatch — a local-filesystem guard, not distributed
//! fencing. See `mcp/src/ownership.rs` for the concurrency walk.
#![cfg(unix)]

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_layr0-mcp");

fn temp_state_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "layr0-owner-excl-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Spawn the server (no relay, so it never talks to the network) against a
/// dedicated state dir. stdio mode keeps it alive until stdin closes.
fn spawn_stdio_server(state_dir: &Path) -> Child {
    Command::new(BIN)
        .env("LAYR0_CONFIG_DIR", state_dir)
        .env("HOME", state_dir)
        .env("RUST_LOG", "info")
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn layr0-mcp --stdio")
}

/// Spawn an HTTP-mode server (port 0 = auto-assign) against a state dir.
fn spawn_http_server(state_dir: &Path) -> Child {
    Command::new(BIN)
        .env("LAYR0_CONFIG_DIR", state_dir)
        .env("HOME", state_dir)
        .env("RUST_LOG", "info")
        .args(["--port", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn layr0-mcp http")
}

/// Wait until the running owner has written its diagnostic pid line into
/// owner.lock — the observable signal that acquisition completed.
fn wait_for_lock_claim(state_dir: &Path, pid: u32) {
    let path = state_dir.join("owner.lock");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(content) = fs::read_to_string(&path) {
            if content.contains(&format!("pid={pid}")) {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "owner.lock never claimed by pid {pid} in {}",
            state_dir.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Wait for a child to exit, with a timeout.
fn wait_with_timeout(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("child did not exit within {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn assert_still_running(child: &mut Child, label: &str) {
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "{label} exited unexpectedly"
    );
}

fn read_stderr(child: &mut Child) -> String {
    let mut buf = String::new();
    child
        .stderr
        .take()
        .expect("stderr piped")
        .read_to_string(&mut buf)
        .expect("read stderr");
    buf
}

/// Happy path: owners of *different* state directories run concurrently.
#[test]
fn distinct_state_dirs_run_concurrently() {
    let dir_a = temp_state_dir("distinct-a");
    let dir_b = temp_state_dir("distinct-b");
    let mut a = spawn_stdio_server(&dir_a);
    let mut b = spawn_stdio_server(&dir_b);
    wait_for_lock_claim(&dir_a, a.id());
    wait_for_lock_claim(&dir_b, b.id());
    assert_still_running(&mut a, "owner A (dir A)");
    assert_still_running(&mut b, "owner B (dir B)");
    let _ = a.kill();
    let _ = b.kill();
    let _ = a.wait();
    let _ = b.wait();
}

/// R12: a second process against the same state directory fails closed —
/// non-zero exit, operator error naming the (advisory) holder, and it never
/// binds its HTTP endpoint or reaches dispatch.
#[test]
fn second_owner_for_same_did_fails_closed() {
    let dir = temp_state_dir("second");
    let mut first = spawn_stdio_server(&dir);
    wait_for_lock_claim(&dir, first.id());

    let mut second = spawn_http_server(&dir);
    let status = wait_with_timeout(&mut second, Duration::from_secs(15));
    let stderr = read_stderr(&mut second);

    assert!(
        !status.success(),
        "second owner must exit non-zero, got {status:?}; stderr: {stderr}"
    );
    assert!(
        stderr.contains("already owned"),
        "stderr must name the ownership conflict: {stderr}"
    );
    assert!(
        stderr.contains(&format!("pid={}", first.id())),
        "stderr must name the advisory holder pid: {stderr}"
    );
    // RUST_LOG=info is set, so a bound HTTP endpoint would have logged its
    // address; its absence proves the loser exited before binding/serving.
    assert!(
        !stderr.contains("MCP endpoint"),
        "second owner must never bind its endpoint: {stderr}"
    );

    assert_still_running(&mut first, "first owner");
    let _ = first.kill();
    let _ = first.wait();
}

/// Stale-lock recovery: after the owner dies uncleanly (SIGKILL), the kernel
/// releases the flock, so a successor acquires safely — the leftover file
/// content is only advisory.
#[test]
fn successor_acquires_after_unclean_death() {
    let dir = temp_state_dir("sigkill");
    let mut first = spawn_stdio_server(&dir);
    wait_for_lock_claim(&dir, first.id());

    first.kill().expect("SIGKILL first owner");
    first.wait().expect("reap first owner");

    let mut successor = spawn_stdio_server(&dir);
    wait_for_lock_claim(&dir, successor.id());
    assert_still_running(&mut successor, "successor after SIGKILL");
    let _ = successor.kill();
    let _ = successor.wait();
}

/// R19: graceful handover for upgrade/rollback — drain (close stdin, let the
/// old owner finish and exit cleanly, releasing the lock), then start the
/// replacement, which acquires without overlap.
#[test]
fn exclusive_owner_upgrade_and_rollback_handoff() {
    let dir = temp_state_dir("handoff");
    let mut old = spawn_stdio_server(&dir);
    wait_for_lock_claim(&dir, old.id());

    // Drain: closing stdin ends the stdio loop; the process exits cleanly
    // and its lock is released on fd close.
    drop(old.stdin.take());
    let status = wait_with_timeout(&mut old, Duration::from_secs(15));
    assert!(
        status.success(),
        "graceful shutdown must exit zero: {status:?}"
    );

    // Replacement (upgrade — and the same sequence covers rollback) starts
    // only after the old owner released; it acquires and stays up.
    let mut new = spawn_stdio_server(&dir);
    wait_for_lock_claim(&dir, new.id());
    assert_still_running(&mut new, "replacement owner");
    let _ = new.kill();
    let _ = new.wait();
}
