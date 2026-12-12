#![cfg(unix)]

use std::fs;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

#[test]
fn corrupt_policy_stops_before_identity_or_relay_and_offline_repair_recovers() {
    let dir = std::env::temp_dir().join(format!(
        "layr0-blocklist-startup-{}-{}-{}",
        std::process::id(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let policy = dir.join("blocklist.json");
    fs::write(&policy, b"{truncated").unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_layr0-mcp"));
    cmd.env("LAYR0_CONFIG_DIR", &dir)
        .env("HOME", &dir)
        .env_remove("PROOFNET_SIGNING_KEY")
        .env_remove("LAYR0_EPHEMERAL_IDENTITY")
        .env_remove("CI")
        .arg("--stdio")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd
        .arg("--relay")
        .arg(format!("http://{}", listener.local_addr().unwrap()))
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            child.kill().unwrap();
            panic!("corrupt policy did not stop startup");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid blocklist"));
    assert_eq!(fs::read(&policy).unwrap(), b"{truncated");
    assert!(!dir.join("identity.key").exists());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    // Explicit offline repair restores operation; startup never erases evidence.
    fs::write(&policy, b"[]").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_layr0-mcp"))
        .env("LAYR0_CONFIG_DIR", &dir)
        .env("HOME", &dir)
        .env_remove("PROOFNET_SIGNING_KEY")
        .env_remove("LAYR0_EPHEMERAL_IDENTITY")
        .env_remove("CI")
        .arg("--stdio")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(fs::read(policy).unwrap(), b"[]");
    fs::remove_dir_all(dir).unwrap();
}
