//! `PROOFNET_SIGNING_KEY` env-seam contract, proven against the REAL binary
//! with the variable pre-exported in the child's environment (Sharp
//! Directive: env-var seams need a test that runs with the var pre-set).
//!
//! Precedence through `resolve_identity` (tier 1 > tier 2 > tier 3):
//! - pre-exported VALID key beats an existing on-disk `identity.key`;
//! - pre-exported INVALID key FAILS CLOSED: the on-disk key is NOT adopted and
//!   no identity is auto-generated (round-7 hardening — an explicitly
//!   configured but broken key must never silently pick a different DID).

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_layr0-mcp");

fn temp_state_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "layr0-id-env-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Spawn `layr0-mcp --stdio` with `PROOFNET_SIGNING_KEY` pre-set (or
/// explicitly unset) in the child's environment, against a private state dir.
fn spawn_with_env_key(state_dir: &Path, key: Option<&str>) -> Child {
    spawn_with_env_key_os(state_dir, key.map(std::ffi::OsStr::new))
}

/// Same, but the value is an arbitrary `OsStr` (may be non-UTF-8 on unix).
fn spawn_with_env_key_os(state_dir: &Path, key: Option<&std::ffi::OsStr>) -> Child {
    let mut cmd = Command::new(BIN);
    cmd.env("LAYR0_CONFIG_DIR", state_dir)
        .env("HOME", state_dir)
        .env("RUST_LOG", "info")
        .env_remove("CI")
        .env_remove("LAYR0_EPHEMERAL_IDENTITY")
        .env_remove("LAYR0_AGENT_SOCKET")
        .env_remove("LAYR0_SIGNING_KEY")
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match key {
        Some(k) => cmd.env("PROOFNET_SIGNING_KEY", k),
        None => cmd.env_remove("PROOFNET_SIGNING_KEY"),
    };
    cmd.spawn().expect("spawn layr0-mcp --stdio")
}

/// Wait until the owner lock is claimed (server finished identity resolution
/// and startup), then close stdin so the process exits and return stderr.
fn run_to_startup_and_collect_stderr(state_dir: &Path, mut child: Child) -> String {
    let lock = state_dir.join("owner.lock");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(c) = fs::read_to_string(&lock) {
            if c.contains(&format!("pid={}", child.id())) {
                break;
            }
        }
        if let Ok(Some(_)) = child.try_wait() {
            break; // exited early — still collect stderr below
        }
        assert!(Instant::now() < deadline, "server never reached startup");
        std::thread::sleep(Duration::from_millis(50));
    }
    // Close stdin → stdio server exits.
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"");
        drop(stdin);
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while child.try_wait().ok().flatten().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut buf = String::new();
    child
        .stderr
        .take()
        .expect("stderr piped")
        .read_to_string(&mut buf)
        .expect("read stderr");
    buf
}

/// Write a valid on-disk identity and return its base64 key.
fn seed_identity_file(state_dir: &Path) -> String {
    let si = layr0_core::identity::SigningIdentity::generate();
    let key = si.signing_key_base64();
    fs::write(state_dir.join("identity.key"), &key).unwrap();
    key
}

#[test]
fn preset_invalid_env_key_fails_closed_and_ignores_disk_identity() {
    let dir = temp_state_dir("invalid");
    let disk_key = seed_identity_file(&dir);

    let child = spawn_with_env_key(&dir, Some("definitely-not-a-valid-signing-key!!"));
    let stderr = run_to_startup_and_collect_stderr(&dir, child);

    assert!(
        stderr.contains("PROOFNET_SIGNING_KEY is set but invalid"),
        "must log the fail-closed error; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("identity loaded from file"),
        "must NOT fall through to the on-disk identity; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("auto-generated new identity"),
        "must NOT auto-generate a replacement identity; stderr:\n{stderr}"
    );
    // The on-disk key is untouched.
    assert_eq!(
        fs::read_to_string(dir.join("identity.key")).unwrap(),
        disk_key
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn preset_valid_env_key_takes_precedence_over_disk_identity() {
    let dir = temp_state_dir("valid");
    let _disk_key = seed_identity_file(&dir);
    let env_si = layr0_core::identity::SigningIdentity::generate();

    let child = spawn_with_env_key(&dir, Some(&env_si.signing_key_base64()));
    let stderr = run_to_startup_and_collect_stderr(&dir, child);

    assert!(
        stderr.contains("identity loaded from PROOFNET_SIGNING_KEY env var"),
        "env key must win; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("identity loaded from file"),
        "on-disk identity must not be consulted when env key is valid; stderr:\n{stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unset_env_key_falls_through_to_disk_identity() {
    let dir = temp_state_dir("unset");
    let _disk_key = seed_identity_file(&dir);

    let child = spawn_with_env_key(&dir, None);
    let stderr = run_to_startup_and_collect_stderr(&dir, child);

    assert!(
        stderr.contains("identity loaded from file"),
        "with no env key the on-disk identity is used; stderr:\n{stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Round-8: a PRESENT but non-UTF-8 value is "set and invalid" — it must fail
/// closed exactly like an invalid UTF-8 value, not be treated as unset.
#[cfg(unix)]
#[test]
fn preset_non_utf8_env_key_fails_closed_and_ignores_disk_identity() {
    use std::os::unix::ffi::OsStrExt;
    let dir = temp_state_dir("nonutf8");
    let disk_key = seed_identity_file(&dir);

    let raw = std::ffi::OsStr::from_bytes(b"bad\xffkey");
    let child = spawn_with_env_key_os(&dir, Some(raw));
    let stderr = run_to_startup_and_collect_stderr(&dir, child);

    assert!(
        stderr.contains("PROOFNET_SIGNING_KEY is set but invalid"),
        "non-UTF-8 value must fail closed; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("identity loaded from file"),
        "must NOT fall through to the on-disk identity; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("auto-generated new identity"),
        "must NOT auto-generate; stderr:\n{stderr}"
    );
    assert_eq!(
        fs::read_to_string(dir.join("identity.key")).unwrap(),
        disk_key
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn layr0_signing_key_alone_works_silently_and_conflict_fails_closed() {
    let dir_new = temp_state_dir("layr0-new");
    let si1 = layr0_core::identity::SigningIdentity::generate();
    let si2 = layr0_core::identity::SigningIdentity::generate();
    let k1 = si1.signing_key_base64();
    let k2 = si2.signing_key_base64();

    // 1. LAYR0_SIGNING_KEY alone -> works silently (no deprecation warning).
    let mut cmd = Command::new(BIN);
    cmd.env("LAYR0_CONFIG_DIR", &dir_new)
        .env("HOME", &dir_new)
        .env("RUST_LOG", "info")
        .env("LAYR0_SIGNING_KEY", &k1)
        .env_remove("PROOFNET_SIGNING_KEY")
        .env_remove("LAYR0_AGENT_SOCKET")
        .env_remove("CI")
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd.spawn().expect("spawn layr0-mcp");
    let stderr_new = run_to_startup_and_collect_stderr(&dir_new, child);
    assert!(
        stderr_new.contains("identity loaded from LAYR0_SIGNING_KEY env var"),
        "stderr:\n{stderr_new}"
    );
    assert!(
        !stderr_new.contains("deprecated"),
        "LAYR0_SIGNING_KEY alone must be silent; stderr:\n{stderr_new}"
    );
    let _ = fs::remove_dir_all(&dir_new);

    // 2. Both LAYR0_SIGNING_KEY and PROOFNET_SIGNING_KEY set & EQUAL -> silent!
    let dir_eq = temp_state_dir("layr0-eq");
    let mut cmd_eq = Command::new(BIN);
    cmd_eq
        .env("LAYR0_CONFIG_DIR", &dir_eq)
        .env("HOME", &dir_eq)
        .env("RUST_LOG", "info")
        .env("LAYR0_SIGNING_KEY", &k1)
        .env("PROOFNET_SIGNING_KEY", &k1)
        .env_remove("LAYR0_AGENT_SOCKET")
        .env_remove("CI")
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child_eq = cmd_eq.spawn().expect("spawn layr0-mcp equal");
    let stderr_eq = run_to_startup_and_collect_stderr(&dir_eq, child_eq);
    assert!(
        stderr_eq.contains("identity loaded from LAYR0_SIGNING_KEY env var"),
        "stderr:\n{stderr_eq}"
    );
    assert!(
        !stderr_eq.contains("deprecated"),
        "both equal must be silent; stderr:\n{stderr_eq}"
    );
    let _ = fs::remove_dir_all(&dir_eq);

    // 3. Both set & DIFFERENT -> FAIL CLOSED with non-zero exit!
    let dir_diff = temp_state_dir("layr0-diff");
    let out = Command::new(BIN)
        .env("LAYR0_CONFIG_DIR", &dir_diff)
        .env("HOME", &dir_diff)
        .env("RUST_LOG", "info")
        .env("LAYR0_SIGNING_KEY", &k1)
        .env("PROOFNET_SIGNING_KEY", &k2)
        .env_remove("LAYR0_AGENT_SOCKET")
        .env_remove("CI")
        .arg("--stdio")
        .stdin(Stdio::null())
        .output()
        .expect("run layr0-mcp conflicting");
    assert!(
        !out.status.success(),
        "conflicting LAYR0_SIGNING_KEY vs PROOFNET_SIGNING_KEY must exit non-zero!"
    );
    let stderr_diff = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_diff.contains("conflicting environment variables"),
        "stderr:\n{stderr_diff}"
    );
    let _ = fs::remove_dir_all(&dir_diff);
}
