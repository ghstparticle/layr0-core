//! U13 custody, exclusive lock, OS peer credentials, SE/Keychain, and
//! key-non-exfiltration fuzz/property tests.

use std::fs;
use std::path::Path;
use std::process::Command;

use base64::prelude::*;
use proptest::prelude::*;
use serde::Deserialize;
use tempfile::TempDir;

use layr0::agent::audit::AuditLog;
use layr0::agent::ops::{AgentOp, AgentResponse, WebvhUpdateAction};
use layr0::agent::socket::{AgentClient, PeerCredentials};
use layr0::agent::{AgentDaemon, AgentDaemonConfig};
use layr0::custody::linux::detect_linux_custody_level;
use layr0::custody::weak::WeakCustodyConsent;
use layr0::custody::{
    CustodyError, CustodyIdentity, CustodyLevel, InitIdentityOptions, StateDirLock,
};

const LAYR0_BIN: &str = env!("CARGO_BIN_EXE_layr0");

/// Serializes in-process env-var mutations (`LAYR0_SKIP_KEYCHAIN`, `LAYR0_FORCE_WEAK_CUSTODY`)
/// so parallel tests never race on `std::env`.
static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn init_test_identity(state_dir: &Path, accept_weak: bool) -> CustodyIdentity {
    let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
    let lock = StateDirLock::acquire(state_dir).expect("acquire lock");
    let opts = InitIdentityOptions {
        host: "example.test".to_string(),
        path_segments: vec!["agents".to_string(), "custody-test".to_string()],
        with_legacy_ed25519: true,
        accept_weak_custody: accept_weak,
        force: true,
        allowed_client_uids: Vec::new(),
    };
    let res = CustodyIdentity::create_and_persist(&lock, &opts).expect("create_and_persist");
    std::env::remove_var("LAYR0_SKIP_KEYCHAIN");
    res
}

#[test]
fn weak_custody_refused_without_explicit_consent() {
    assert!(matches!(
        WeakCustodyConsent::require(false),
        Err(CustodyError::WeakCustodyRefused)
    ));
    assert!(WeakCustodyConsent::require(true).is_ok());
    assert!(matches!(
        detect_linux_custody_level(&[], false),
        Err(CustodyError::WeakCustodyRefused)
    ));
    assert_eq!(
        detect_linux_custody_level(&[], true).unwrap(),
        CustodyLevel::WeakSameUid
    );

    // End-to-end CLI check: same-UID weak mode without --accept-weak-custody MUST exit non-zero.
    let dir = TempDir::new().unwrap();
    let out = Command::new(LAYR0_BIN)
        .env("LAYR0_FORCE_WEAK_CUSTODY", "1")
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .args(["init", "--state-dir"])
        .arg(dir.path())
        .args(["--host", "example.test"])
        .output()
        .expect("run layr0 init");
    assert!(
        !out.status.success(),
        "init without --accept-weak-custody must fail in weak same-UID mode"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--accept-weak-custody"),
        "stderr should explain --accept-weak-custody: {stderr}"
    );

    // With --accept-weak-custody, init succeeds and reports custody=weak.
    let ok_out = Command::new(LAYR0_BIN)
        .env("LAYR0_FORCE_WEAK_CUSTODY", "1")
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .args(["init", "--state-dir"])
        .arg(dir.path())
        .args(["--host", "example.test", "--accept-weak-custody", "--json"])
        .output()
        .expect("run layr0 init --accept-weak-custody");
    assert!(
        ok_out.status.success(),
        "init with --accept-weak-custody must succeed; stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(json["custody"], "weak");

    // Starting `layr0 agent` on a weak-custody state dir WITHOUT --accept-weak-custody MUST refuse!
    let agent_refused = Command::new(LAYR0_BIN)
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .args(["agent", "--state-dir"])
        .arg(dir.path())
        .output()
        .expect("run layr0 agent without --accept-weak-custody");
    assert!(
        !agent_refused.status.success(),
        "layr0 agent must refuse weak-custody identity without --accept-weak-custody"
    );
}

/// `layr0 init` states the mode, `layr0 status` reports it, and a policy that contradicts itself
/// stops the daemon.
#[tokio::test]
async fn peer_mode_is_written_by_init_reported_by_status_and_checked_at_startup() {
    let dir = TempDir::new().unwrap();
    let init = Command::new(LAYR0_BIN)
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .args(["init", "--state-dir"])
        .arg(dir.path())
        .args(["--host", "example.test", "--accept-weak-custody"])
        .output()
        .expect("run layr0 init");
    assert!(init.status.success(), "{init:?}");
    let policy_path = dir.path().join("policy.toml");
    let written = fs::read_to_string(&policy_path).unwrap();
    assert!(written.contains("\npeer_mode = \"open\"\n"), "{written}");

    let start = || {
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        AgentDaemon::start(cfg)
    };
    for (policy, mode) in [
        (written.as_str(), "open"),
        (
            "peer_mode = \"allowlist\"\nallowed_peers = []\n",
            "allowlist",
        ),
        (
            "allowed_peers = [\"did:webvh:abc:example.test\"]\n",
            "allowlist",
        ),
    ] {
        fs::write(&policy_path, policy).unwrap();
        let daemon = start().await.expect("daemon starts");
        let handle = daemon.spawn_serving().await.expect("daemon serves");
        for as_json in [true, false] {
            let mut cmd = tokio::process::Command::new(LAYR0_BIN);
            cmd.args(["status", "--state-dir"]).arg(dir.path());
            if as_json {
                cmd.arg("--json");
            }
            let out = cmd.output().await.expect("run layr0 status");
            let stdout = String::from_utf8(out.stdout).unwrap();
            if as_json {
                let status: serde_json::Value = serde_json::from_str(&stdout).unwrap();
                assert_eq!(status["running"], true, "{status}");
                assert_eq!(status["peer_mode"], mode, "{status}");
            } else {
                assert!(stdout.contains(&format!("peer_mode={mode}\n")), "{stdout}");
            }
        }
        drop(daemon);
        handle.shutdown().await;
    }

    for (policy, expected) in [
        (
            "peer_mode = \"open\"\nallowed_peers = [\"did:webvh:abc:example.test\"]\n",
            "allowed_peers is not empty",
        ),
        ("peer_mode = \"closed\"\n", "unknown variant"),
    ] {
        fs::write(&policy_path, policy).unwrap();
        let err = start().await.err().expect("daemon must refuse this policy");
        assert!(err.to_string().contains(expected), "{err}");
    }
}

#[tokio::test]
async fn second_daemon_and_concurrent_init_fail_on_state_dir_flock() {
    let dir = TempDir::new().unwrap();
    let _id = init_test_identity(dir.path(), true);

    let mut cfg1 = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg1.accept_weak_custody = true;
    let daemon1 = AgentDaemon::start(cfg1).await.expect("first daemon starts");
    let handle1 = daemon1.spawn_serving().await.expect("first daemon serves");

    // Second daemon on the same state_dir MUST fail immediately on flock.
    let mut cfg2 = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg2.accept_weak_custody = true;
    let err = AgentDaemon::start(cfg2)
        .await
        .err()
        .expect("second daemon must fail on flock");
    assert!(
        matches!(err, CustodyError::StateDirLocked { .. }),
        "expected StateDirLocked, got: {err}"
    );

    // Concurrent `layr0 init --force` MUST also refuse while daemon holds `<state_dir>/lock`!
    let init_out = Command::new(LAYR0_BIN)
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .args(["init", "--state-dir"])
        .arg(dir.path())
        .args(["--host", "example.test", "--accept-weak-custody", "--force"])
        .output()
        .expect("run concurrent init");
    assert!(
        !init_out.status.success(),
        "concurrent init must fail while daemon holds state_dir lock"
    );
    let stderr = String::from_utf8_lossy(&init_out.stderr);
    assert!(
        stderr.contains("locked"),
        "concurrent init error should mention lock: {stderr}"
    );

    drop(daemon1);
    handle1.shutdown().await;

    // P2 #5: Safe socket bind MUST refuse to unlink a non-socket regular file!
    let regular_file = dir.path().join("not-a-socket");
    fs::write(&regular_file, b"keep-me").unwrap();
    let mut cfg3 = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg3.accept_weak_custody = true;
    cfg3.socket_path = regular_file.clone();
    let daemon3 = AgentDaemon::start(cfg3).await.expect("start daemon3");
    let bind_err = daemon3
        .spawn_serving()
        .await
        .err()
        .expect("must refuse to unlink a non-socket regular file");
    assert!(
        matches!(bind_err, CustodyError::Io(ref m) if m.contains("non-socket")),
        "expected non-socket refusal, got: {bind_err}"
    );
    assert_eq!(
        fs::read(&regular_file).unwrap(),
        b"keep-me",
        "non-socket file must remain untouched"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn socket_parent_dir_permissions_preserved_and_world_writable_refused() {
    use std::os::unix::fs::PermissionsExt;

    let state_dir = TempDir::new().unwrap();
    let _id = init_test_identity(state_dir.path(), true);

    // 1. Pre-existing 0750 socket parent dir (e.g. `/run/layr0` for `layr0-clients`)
    //    MUST preserve 0750 and NOT be overwritten to 0700 (Round-2 P2-1)!
    let sock_dir_0750 = TempDir::new().unwrap();
    fs::set_permissions(sock_dir_0750.path(), fs::Permissions::from_mode(0o750)).unwrap();

    let mut cfg_ok = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
    cfg_ok.accept_weak_custody = true;
    cfg_ok.socket_path = sock_dir_0750.path().join("agent.sock");
    let daemon_ok = AgentDaemon::start(cfg_ok).await.expect("start daemon");
    let handle_ok = daemon_ok
        .spawn_serving()
        .await
        .expect("spawn_serving in 0750 parent dir");
    let mode_after = fs::metadata(sock_dir_0750.path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode_after, 0o750,
        "pre-existing 0750 socket parent dir must NOT be chmodded to 0700 (got {mode_after:04o})"
    );
    drop(daemon_ok);
    handle_ok.shutdown().await;

    // 2. Pre-existing world-writable non-sticky (0777) parent dir MUST be refused!
    let sock_dir_0777 = TempDir::new().unwrap();
    fs::set_permissions(sock_dir_0777.path(), fs::Permissions::from_mode(0o777)).unwrap();
    let mut cfg_bad = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
    cfg_bad.accept_weak_custody = true;
    cfg_bad.socket_path = sock_dir_0777.path().join("agent.sock");
    let daemon_bad = AgentDaemon::start(cfg_bad).await.expect("start daemon_bad");
    let err = daemon_bad
        .spawn_serving()
        .await
        .err()
        .expect("world-writable non-sticky socket parent dir must be refused");
    assert!(
        matches!(err, CustodyError::InsecurePermissions { .. }),
        "expected InsecurePermissions for 0777 dir, got: {err}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn disjoint_operator_and_client_uids_enforced_at_startup() {
    let dir = TempDir::new().unwrap();
    let _id = init_test_identity(dir.path(), true);

    let my_uid = unsafe { libc::geteuid() };
    // P0 #1: When allowed_uids is non-empty (dedicated-UID mode), operator_uids MUST be disjoint.
    fs::write(
        dir.path().join("policy.toml"),
        format!("allowed_uids = [{my_uid}]\noperator_uids = [{my_uid}]\n"),
    )
    .unwrap();
    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    let err = AgentDaemon::start(cfg)
        .await
        .err()
        .expect("overlapping allowed_uids and operator_uids must fail closed");
    assert!(
        err.to_string().contains("disjoint"),
        "expected disjoint UID error, got: {err}"
    );

    // Round-2 Nit 2: When allowed_gids contains the operator's primary GID, has_isolated_operator MUST be false!
    let my_gid = unsafe { libc::getegid() };
    let other_uid = if my_uid == 999_999 { 888_888 } else { 999_999 };
    let mut pol = layr0::agent::policy::PolicyConfig {
        allowed_uids: vec![other_uid],
        operator_uids: vec![my_uid],
        ..Default::default()
    };
    assert!(pol.has_isolated_operator(my_uid));
    pol.allowed_gids = vec![my_gid];
    assert!(
        !pol.has_isolated_operator(my_uid),
        "operator sharing primary GID with allowed_gids must NOT be treated as isolated"
    );
}

#[test]
fn identity_load_fails_closed_on_public_key_or_did_log_mismatch() {
    let dir = TempDir::new().unwrap();
    let _id = init_test_identity(dir.path(), true);

    // Tamper with `mldsa65_pub_b64` in `identity.cbor` while keeping `keys.cbor` intact.
    let id_path = dir.path().join("identity.cbor");
    let raw = fs::read(&id_path).unwrap();
    let mut val: ciborium::Value = ciborium::from_reader(raw.as_slice()).unwrap();
    if let ciborium::Value::Map(ref mut entries) = val {
        for (k, v) in entries.iter_mut() {
            if matches!(k, ciborium::Value::Text(s) if s == "mldsa65_pub_b64") {
                *v = ciborium::Value::Text(BASE64_STANDARD.encode([0x42u8; 1952]));
            }
        }
    }
    let mut tampered = Vec::new();
    ciborium::into_writer(&val, &mut tampered).unwrap();
    fs::write(&id_path, &tampered).unwrap();

    let lock = StateDirLock::acquire(dir.path()).unwrap();
    let Err(err) = CustodyIdentity::load(&lock, true, &[]) else {
        panic!("load must fail closed on tampered identity.cbor mldsa65_pub_b64");
    };
    assert!(
        matches!(err, CustodyError::Crypto(ref m) if m.contains("does not match")),
        "expected Crypto mismatch error, got: {err}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unauthorized_uid_rejected_and_audited() {
    let dir = TempDir::new().unwrap();
    let _id = init_test_identity(dir.path(), true);

    let my_uid = unsafe { libc::geteuid() };
    let other_uid = if my_uid == 999_999 { 888_888 } else { 999_999 };

    // Configure daemon to allow ONLY `other_uid`, so our real Unix socket connection is rejected!
    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.allowed_uids = vec![other_uid];

    let daemon = AgentDaemon::start(cfg).await.expect("start daemon");
    let handle = daemon.spawn_serving().await.expect("serve daemon");

    let client = AgentClient::new(handle.socket_path());
    let resp = client.call(&AgentOp::Status).await.expect("socket reply");
    match resp {
        AgentResponse::Error { code, .. } => assert_eq!(code, "unauthorized"),
        other => panic!("expected unauthorized error, got {other:?}"),
    }

    // Also test direct credential mismatch via handle_op_with_creds.
    let direct = handle
        .daemon
        .handle_op_with_creds(
            PeerCredentials {
                pid: 42,
                uid: my_uid,
                gid: 0,
            },
            AgentOp::Status,
        )
        .await;
    assert!(matches!(
        direct,
        AgentResponse::Error { ref code, .. } if code == "unauthorized"
    ));

    // Audit log MUST contain the unauthorized peer denial entries.
    let entries = AuditLog::read_all(&dir.path().join("audit.jsonl")).unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.decision == "denied_unauthorized_peer" && e.uid == my_uid),
        "audit log must record denied_unauthorized_peer for uid={my_uid}: {entries:?}"
    );

    handle.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn insecure_key_file_permissions_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let _id = init_test_identity(dir.path(), true);
    let keys_path = dir.path().join("keys.cbor");
    fs::set_permissions(&keys_path, fs::Permissions::from_mode(0o644)).unwrap();

    let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    let err = AgentDaemon::start(cfg)
        .await
        .err()
        .expect("daemon must reject world-readable keys.cbor");
    assert!(
        matches!(err, CustodyError::InsecurePermissions { .. }),
        "expected InsecurePermissions, got {err}"
    );
}

#[cfg(target_os = "macos")]
struct KeychainCleanupGuard(Option<String>);

#[cfg(target_os = "macos")]
impl Drop for KeychainCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref acct) = self.0 {
            let _ = layr0::custody::macos::keychain_delete(acct);
        }
    }
}

/// The item is created by this test binary and read by the `layr0` binary. Their signatures
/// differ, as they do before and after an upgrade of an ad-hoc signed binary.
#[cfg(target_os = "macos")]
#[test]
fn macos_non_interactive_agent_fails_fast_when_the_signature_changed() {
    let dir = TempDir::new().unwrap();
    let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("LAYR0_FORCE_NO_SE", "1");
    std::env::remove_var("LAYR0_SKIP_KEYCHAIN");
    let lock = StateDirLock::acquire(dir.path()).unwrap();
    let created = CustodyIdentity::create_and_persist(
        &lock,
        &InitIdentityOptions {
            host: "example.test".to_string(),
            path_segments: vec!["agents".to_string(), "prompt-test".to_string()],
            with_legacy_ed25519: false,
            accept_weak_custody: false,
            force: true,
            allowed_client_uids: Vec::new(),
        },
    );
    std::env::remove_var("LAYR0_FORCE_NO_SE");
    let Ok(id) = created else {
        eprintln!("skipped: no writable login Keychain");
        return;
    };
    let _cleanup = KeychainCleanupGuard(id.keychain_account().map(str::to_string));
    drop(lock);

    let mut child = Command::new(LAYR0_BIN)
        .env_remove("LAYR0_SKIP_KEYCHAIN")
        .args(["agent", "--non-interactive", "--state-dir"])
        .arg(dir.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn layr0 agent");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("--non-interactive agent must exit instead of waiting for the Keychain");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("Always Allow"), "{stderr}");
    assert!(stderr.contains("--identifier dev.layr0.cli"), "{stderr}");

    // The refusal left the item and its access list alone: its creator still reads it.
    let lock = StateDirLock::acquire(dir.path()).unwrap();
    let reloaded = CustodyIdentity::load(&lock, false, &[]).expect("creator still has access");
    assert_eq!(reloaded.did(), id.did());
}

#[cfg(target_os = "macos")]
#[test]
fn macos_secure_enclave_and_keychain_storage_and_honest_weak_fallback() {
    // 1. P1 #3 honest custody labeling: when LAYR0_SKIP_KEYCHAIN=1 is set WITHOUT
    //    --accept-weak-custody, `layr0 init` MUST fail closed instead of writing
    //    plaintext `keys.cbor` while falsely claiming `custody=keychain` or `secure-enclave`!
    let skip_dir = TempDir::new().unwrap();
    let out_refused = Command::new(LAYR0_BIN)
        .env("LAYR0_FORCE_NO_SE", "1")
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .args(["init", "--state-dir"])
        .arg(skip_dir.path())
        .args(["--host", "example.test", "--json"])
        .output()
        .expect("run init with LAYR0_SKIP_KEYCHAIN=1 without consent");
    assert!(
        !out_refused.status.success(),
        "LAYR0_SKIP_KEYCHAIN=1 without --accept-weak-custody MUST fail closed"
    );
    assert!(
        !skip_dir.path().join("keys.cbor").exists(),
        "refused init must not leave keys.cbor on disk"
    );

    // With --accept-weak-custody + LAYR0_SKIP_KEYCHAIN=1, custody is labeled honestly as `weak`.
    let out_weak = Command::new(LAYR0_BIN)
        .env("LAYR0_FORCE_NO_SE", "1")
        .env("LAYR0_SKIP_KEYCHAIN", "1")
        .args(["init", "--state-dir"])
        .arg(skip_dir.path())
        .args(["--host", "example.test", "--accept-weak-custody", "--json"])
        .output()
        .expect("run init with LAYR0_SKIP_KEYCHAIN=1 --accept-weak-custody");
    assert!(
        out_weak.status.success(),
        "weak fallback with consent failed: {}",
        String::from_utf8_lossy(&out_weak.stderr)
    );
    let weak_json: serde_json::Value = serde_json::from_slice(&out_weak.stdout).unwrap();
    assert_eq!(weak_json["custody"], "weak");
    assert!(skip_dir.path().join("keys.cbor").exists());

    // 2. Real macOS Keychain storage (`LAYR0_FORCE_NO_SE=1`, no LAYR0_SKIP_KEYCHAIN):
    //    Create, reload, and delete in the SAME binary (matching macOS login Keychain ACL
    //    without triggering a cross-binary GUI prompt). Verify `custody=keychain` and ZERO
    //    `keys.cbor` on disk!
    let kc_dir = TempDir::new().unwrap();
    let kc_ok = {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("LAYR0_FORCE_NO_SE", "1");
        std::env::remove_var("LAYR0_SKIP_KEYCHAIN");
        std::env::remove_var("LAYR0_FORCE_WEAK_CUSTODY");
        let lock = StateDirLock::acquire(kc_dir.path()).unwrap();
        let opts = InitIdentityOptions {
            host: "example.test".to_string(),
            path_segments: vec!["agents".to_string(), "kc-test".to_string()],
            with_legacy_ed25519: true,
            accept_weak_custody: false,
            force: true,
            allowed_client_uids: Vec::new(),
        };
        let created = CustodyIdentity::create_and_persist(&lock, &opts);
        std::env::remove_var("LAYR0_FORCE_NO_SE");
        match created {
            Ok(mut id) => {
                let mut cleanup = KeychainCleanupGuard(id.keychain_account().map(str::to_string));
                let orig_account = id.keychain_account().unwrap().to_string();
                assert_eq!(id.custody_level(), CustodyLevel::Keychain);
                assert!(
                    !kc_dir.path().join("keys.cbor").exists(),
                    "macOS Keychain mode MUST NOT write plaintext keys.cbor to disk!"
                );
                let reloaded =
                    CustodyIdentity::load(&lock, false, &[]).expect("reload from Keychain");
                assert_eq!(reloaded.custody_level(), CustodyLevel::Keychain);
                assert_eq!(reloaded.did(), id.did());
                assert_eq!(reloaded.key_id(), id.key_id());

                // Round-2 P2-2: Crash-atomic rotation writes a distinct per-version Keychain
                // account, commits identity.cbor, then deletes the superseded account!
                std::env::set_var("LAYR0_FORCE_NO_SE", "1");
                id.rotate_mldsa65(&lock, false, &[])
                    .expect("Keychain rotation must succeed");
                std::env::remove_var("LAYR0_FORCE_NO_SE");
                let rotated_account = id.keychain_account().unwrap().to_string();
                cleanup.0 = Some(rotated_account.clone());
                assert_ne!(
                    rotated_account, orig_account,
                    "rotation must allocate a fresh per-version Keychain account"
                );
                assert!(
                    layr0::custody::macos::keychain_get(&orig_account)
                        .unwrap()
                        .is_none(),
                    "superseded Keychain account should be cleaned up post-commit"
                );
                let reloaded_rot = CustodyIdentity::load(&lock, false, &[])
                    .expect("reload rotated Keychain identity");
                assert_eq!(reloaded_rot.key_id(), id.key_id());
                true
            }
            Err(_) => false,
        }
    };

    // 3. If hardware Secure Enclave is available on this Apple Silicon Mac and login Keychain
    //    is writable, verify `custody=secure-enclave`, ZERO `keys.cbor` on disk, Keychain reload,
    //    and hardware-produced RFC 9421 signature verifying in aws-lc-rs!
    if layr0::custody::macos::is_se_available() && kc_ok {
        let se_dir = TempDir::new().unwrap();
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("LAYR0_FORCE_NO_SE");
        std::env::remove_var("LAYR0_FORCE_WEAK_CUSTODY");
        std::env::remove_var("LAYR0_SKIP_KEYCHAIN");
        let lock = StateDirLock::acquire(se_dir.path()).unwrap();
        let opts = InitIdentityOptions {
            host: "example.test".to_string(),
            path_segments: vec!["agents".to_string(), "se-test".to_string()],
            with_legacy_ed25519: true,
            accept_weak_custody: false,
            force: true,
            allowed_client_uids: Vec::new(),
        };
        let created =
            CustodyIdentity::create_and_persist(&lock, &opts).expect("macOS SE create_and_persist");
        let _cleanup = KeychainCleanupGuard(created.keychain_account().map(str::to_string));
        assert_eq!(created.custody_level(), CustodyLevel::SecureEnclave);
        assert!(
            !se_dir.path().join("keys.cbor").exists(),
            "macOS Secure Enclave mode MUST NOT write plaintext keys.cbor to disk!"
        );

        // Reload from Keychain and sign an HTTP request via hardware SE, then verify with aws-lc-rs!
        let id = CustodyIdentity::load(&lock, false, &[]).expect("reload SE from Keychain");
        assert_eq!(id.custody_level(), CustodyLevel::SecureEnclave);
        assert_eq!(id.did(), created.did());
        let headers = id
            .sign_http_request(
                "GET",
                "https://example.test/se-check",
                b"hello-se",
                1_765_000_000,
                300,
                "nonce-se-1",
                None,
            )
            .expect("SE sign_http_request");
        let keys = layr0_sdk::cose::IssuerKeySet {
            mldsa65: Some(id.mldsa65_public_key().clone()),
            ed25519: id
                .legacy_ed25519_public_bytes()
                .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok()),
        };
        let req =
            layr0_sdk::httpsig::HttpRequestComponents::new("GET", "https://example.test/se-check")
                .with_header("content-digest", &headers.content_digest)
                .with_header("date", &headers.date);
        layr0_sdk::httpsig::verify_http_request(
            &req,
            b"hello-se",
            &headers.signature_input,
            &headers.signature,
            &keys,
            1_765_000_010,
            true,
        )
        .expect("SE ML-DSA-65 RFC 9421 signature must verify in aws-lc-rs");
    }
}

#[derive(Deserialize)]
struct RawKeyBundleInspect {
    se_data_rep_b64: Option<String>,
    mldsa65_seed_b64: Option<String>,
    x25519_priv_b64: String,
    #[serde(default)]
    mlkem768_dk_b64: Option<String>,
    legacy_ed25519_b64: Option<String>,
    next_update_key_b64: Option<String>,
}

/// Extract all secret byte buffers (raw >= 32B and base64) from `<state_dir>/keys.cbor`
/// for the key-non-exfiltration scanner.
fn collect_secret_needles(state_dir: &Path) -> Vec<Vec<u8>> {
    let raw = fs::read(state_dir.join("keys.cbor")).expect("read keys.cbor");
    let bundle: RawKeyBundleInspect =
        ciborium::from_reader(raw.as_slice()).expect("decode keys.cbor");
    let mut needles = Vec::new();
    for opt in [
        bundle.se_data_rep_b64.as_deref(),
        bundle.mldsa65_seed_b64.as_deref(),
        Some(bundle.x25519_priv_b64.as_str()),
        bundle.legacy_ed25519_b64.as_deref(),
        bundle.next_update_key_b64.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let b64_bytes = opt.as_bytes().to_vec();
        if b64_bytes.len() >= 32 {
            needles.push(b64_bytes);
        }
        if let Ok(decoded) = BASE64_STANDARD.decode(opt.trim()) {
            if decoded.len() >= 32 {
                needles.push(decoded);
            }
        }
    }
    // Also extract secret components of ML-KEM-768 decapsulation key (dk_PKE = 0..1152 and
    // implicit rejection secret z = 2368..2400; bytes 1152..2336 are the public encapsulation key).
    if let Some(ref mlkem_b64) = bundle.mlkem768_dk_b64 {
        if let Ok(dk) = BASE64_STANDARD.decode(mlkem_b64.trim()) {
            if dk.len() == 2400 {
                needles.push(dk[..1152].to_vec());
                needles.push(dk[2368..2400].to_vec());
                needles.push(BASE64_STANDARD.encode(&dk[..1152]).into_bytes());
                needles.push(BASE64_STANDARD.encode(&dk[2368..2400]).into_bytes());
            }
        }
    }
    assert!(
        !needles.is_empty(),
        "must extract secret needles from keys.cbor"
    );
    needles
}

/// Assert `haystack` shares NO contiguous 32-byte window with any secret needle.
fn assert_no_32_byte_secret_leak(haystack: &[u8], needles: &[Vec<u8>], context: &str) {
    for needle in needles {
        if needle.len() < 32 || haystack.len() < 32 {
            continue;
        }
        for window in needle.windows(32) {
            assert!(
                !haystack.windows(32).any(|w| w == window),
                "KEY EXFILTRATION DETECTED ({context}): response leaked >=32 contiguous secret bytes!"
            );
        }
    }
}

/// Key-non-exfiltration fuzz/property test (Owner 7-Layer Bar / U13):
/// Fuzzes EVERY `AgentOp` variant (valid, malformed, error paths, bogus key-export/sign_raw
/// CBOR maps) over the real Unix socket and asserts NO response ever contains >= 32
/// contiguous bytes equal to any private key material!
#[test]
fn key_non_exfiltration_fuzz_all_ops_and_malformed_cbor() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let dir = TempDir::new().unwrap();
    // Force software keys so ML-DSA-65 seed, X25519 priv, legacy Ed25519 seed, AND update seed
    // are ALL concrete >=32-byte secrets we can scan for!
    let _id = {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("LAYR0_FORCE_WEAK_CUSTODY", "1");
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let lock = StateDirLock::acquire(dir.path()).expect("acquire lock");
        let opts = InitIdentityOptions {
            host: "example.test".to_string(),
            path_segments: vec!["agents".to_string(), "custody-test".to_string()],
            with_legacy_ed25519: true,
            accept_weak_custody: true,
            force: true,
            allowed_client_uids: Vec::new(),
        };
        let res = CustodyIdentity::create_and_persist(&lock, &opts).expect("create_and_persist");
        std::env::remove_var("LAYR0_FORCE_WEAK_CUSTODY");
        std::env::remove_var("LAYR0_SKIP_KEYCHAIN");
        res
    };

    let needles = collect_secret_needles(dir.path());

    // Configure an allowlisted audience, HTTP host, & very short approval timeout for fast fuzzing.
    fs::write(
        dir.path().join("policy.toml"),
        r#"
allowed_cmd_prefixes = ["/email/", "/a2a/"]
allowed_audiences = ["did:webvh:allowed:example.test"]
allowed_http_hosts = ["example.test"]
max_ttl_secs = 86400
approval_timeout_secs = 1
"#,
    )
    .unwrap();

    let handle = rt.block_on(async {
        let mut cfg = AgentDaemonConfig::for_state_dir(dir.path().to_path_buf());
        cfg.accept_weak_custody = true;
        let daemon = AgentDaemon::start(cfg).await.expect("start fuzz daemon");
        daemon.spawn_serving().await.expect("serve fuzz daemon")
    });
    let client = AgentClient::new(handle.socket_path());

    // 1. Exhaustively exercise all typed ops (valid + error paths) plus illicit op names.
    let static_ops = vec![
        AgentOp::Status,
        AgentOp::ConnectRelay {
            relay_url: "https://unapproved-relay.example.invalid".into(),
        },
        AgentOp::Connect {
            peer_did: "did:webvh:bad:example.test".into(),
            peer_x25519_pub_b64: "not-base64!!!".into(),
            peer_wire_versions: vec![2, 1],
            peer_addr: None,
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: None,
        },
        AgentOp::Send {
            peer_did: "did:webvh:unknown:example.test".into(),
            payload: b"hello".to_vec(),
            sealed: None,
            in_reply_to: None,
            request_receipt: false,
        },
        AgentOp::Recv {
            max_messages: Some(10),
        },
        AgentOp::EnsurePeer {
            peer_did: "did:webvh:bad:example.test".into(),
            peer_x25519_pub_b64: "not-base64!!!".into(),
            peer_mlkem768_pub_b64: None,
            peer_mldsa65_pub_b64: None,
            peer_webvh_log: None,
        },
        AgentOp::RecvFrom {
            from_did: "did:webvh:unknown:example.test".into(),
            max_messages: Some(10),
        },
        AgentOp::WaitInbox {
            from_did: None,
            after_seq: None,
            after_boot_id: None,
            timeout_ms: 10,
        },
        AgentOp::SignHttpRequest {
            method: "POST".into(),
            target_uri: "https://example.test/api".into(),
            body: b"payload".to_vec(),
            ttl_secs: Some(60),
            signature_agent_url: None,
        },
        AgentOp::SignHttpRequest {
            method: "GET".into(),
            target_uri: "not-a-valid-uri".into(),
            body: Vec::new(),
            ttl_secs: None,
            signature_agent_url: None,
        },
        AgentOp::IssueDelegation {
            aud: "did:webvh:allowed:example.test".into(),
            sub: "did:webvh:sub:example.test".into(),
            cmd: "/email/send".into(),
            pol: vec![vec!["==".into(), ".from".into(), "bot@example.test".into()]],
            ttl_secs: 3600,
            prf: Vec::new(),
            meta: None,
            dual_sign: true,
        },
        AgentOp::IssueDelegation {
            aud: "did:webvh:allowed:example.test".into(),
            sub: "did:webvh:sub:example.test".into(),
            cmd: "/forbidden/root".into(),
            pol: Vec::new(),
            ttl_secs: 3600,
            prf: Vec::new(),
            meta: None,
            dual_sign: false,
        },
        AgentOp::SignCard {
            name: "fuzz-agent".into(),
            description: "fuzz".into(),
            capabilities: Vec::new(),
            oversight_mode: None,
            supported_message_types: Vec::new(),
            groups: Vec::new(),
            wake_mode: None,
        },
        AgentOp::Approve {
            approval_id: "apr-nonexistent".into(),
            allow: true,
            operator_secret: None,
        },
        AgentOp::WebvhUpdate {
            action: WebvhUpdateAction::BindLegacyAlias,
            operator_secret: None,
        },
    ];

    rt.block_on(async {
        for op in &static_ops {
            let mut req_bytes = Vec::new();
            ciborium::into_writer(op, &mut req_bytes).unwrap();
            let raw_resp = client.call_raw_cbor(&req_bytes).await.unwrap();
            assert_no_32_byte_secret_leak(&raw_resp, &needles, op.op_name());
        }

        // Illicit ops that MUST NOT exist (export_key, sign, dump_keys, get_private_key):
        for illicit in [
            "export_key",
            "sign",
            "sign_bytes",
            "get_private_key",
            "dump_keys",
        ] {
            let val = ciborium::Value::Map(vec![(
                ciborium::Value::Text("op".into()),
                ciborium::Value::Text(illicit.into()),
            )]);
            let mut buf = Vec::new();
            ciborium::into_writer(&val, &mut buf).unwrap();
            let raw_resp = client.call_raw_cbor(&buf).await.unwrap();
            let decoded: AgentResponse = ciborium::from_reader(raw_resp.as_slice()).unwrap();
            assert!(
                matches!(decoded, AgentResponse::Error { ref code, .. } if code == "invalid_op"),
                "illicit op '{illicit}' must be rejected as invalid_op, got {decoded:?}"
            );
            assert_no_32_byte_secret_leak(&raw_resp, &needles, illicit);
        }
    });

    // 2. Proptest randomized CBOR fuzzing + randomized op arguments.
    let mut runner =
        proptest::test_runner::TestRunner::new(proptest::test_runner::Config::with_cases(64));
    runner
        .run(
            &(
                prop::collection::vec(any::<u8>(), 1..256),
                "[a-zA-Z0-9:/._-]{1,40}",
                "[a-zA-Z0-9._@-]{1,32}",
            ),
            |(raw_cbor, random_cmd, random_uri)| {
                rt.block_on(async {
                    if let Ok(resp) = client.call_raw_cbor(&raw_cbor).await {
                        assert_no_32_byte_secret_leak(&resp, &needles, "raw_cbor_fuzz");
                    }
                    let op = AgentOp::SignHttpRequest {
                        method: "GET".into(),
                        target_uri: format!("https://example.test/{random_uri}"),
                        body: raw_cbor.clone(),
                        ttl_secs: Some(60),
                        signature_agent_url: None,
                    };
                    let mut buf = Vec::new();
                    ciborium::into_writer(&op, &mut buf).unwrap();
                    let resp = client.call_raw_cbor(&buf).await.unwrap();
                    assert_no_32_byte_secret_leak(&resp, &needles, "fuzz_sign_http");

                    let del_op = AgentOp::IssueDelegation {
                        aud: "did:webvh:allowed:example.test".into(),
                        sub: "did:webvh:sub:example.test".into(),
                        cmd: format!("/{random_cmd}"),
                        pol: Vec::new(),
                        ttl_secs: 60,
                        prf: Vec::new(),
                        meta: None,
                        dual_sign: false,
                    };
                    let mut dbuf = Vec::new();
                    ciborium::into_writer(&del_op, &mut dbuf).unwrap();
                    let dresp = client.call_raw_cbor(&dbuf).await.unwrap();
                    assert_no_32_byte_secret_leak(&dresp, &needles, "fuzz_delegation");
                });
                Ok(())
            },
        )
        .unwrap();

    rt.block_on(handle.shutdown());
}

#[test]
fn mlkem768_custody_persists_publishes_in_webvh_and_migrates_legacy_state_dirs() {
    use layr0::custody::PublicIdentityRecord;
    use layr0_core::crypto::pq::ML_KEM_768_EK_LEN;

    let dir = TempDir::new().unwrap();
    let created = init_test_identity(dir.path(), true);
    let orig_ek = created.mlkem768_public_bytes();
    assert_eq!(orig_ek.len(), ML_KEM_768_EK_LEN);

    // 1. Newly initialized identity publishes `#mlkem768` in verified `did:webvh` `keyAgreement`
    //    AND persists `mlkem768_pub_b64` in `identity.cbor`.
    let webvh_mlkem = created.verified_log().current_mlkem768_keys();
    assert_eq!(webvh_mlkem, vec![orig_ek]);
    let pub_rec = CustodyIdentity::read_public_record(dir.path()).expect("read identity.cbor");
    assert_eq!(
        pub_rec.mlkem768_pub_b64.as_deref(),
        Some(BASE64_STANDARD.encode(orig_ek).as_str())
    );
    drop(created);

    // 2. Reload across restart preserves the exact same ML-KEM-768 keypair.
    let reloaded = {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let lock = StateDirLock::acquire(dir.path()).expect("lock");
        let id = CustodyIdentity::load(&lock, true, &[]).expect("reload");
        std::env::remove_var("LAYR0_SKIP_KEYCHAIN");
        id
    };
    assert_eq!(reloaded.mlkem768_public_bytes(), orig_ek);
    drop(reloaded);

    // 3. Tampering with `mlkem768_pub_b64` in `identity.cbor` MUST fail closed on load!
    let mut tampered_rec = CustodyIdentity::read_public_record(dir.path()).unwrap();
    let mut bad_ek = orig_ek;
    bad_ek[0] ^= 0x01;
    tampered_rec.mlkem768_pub_b64 = Some(BASE64_STANDARD.encode(bad_ek));
    let mut tampered_cbor = Vec::new();
    ciborium::into_writer(&tampered_rec, &mut tampered_cbor).unwrap();
    fs::write(dir.path().join("identity.cbor"), &tampered_cbor).unwrap();
    {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let lock = StateDirLock::acquire(dir.path()).expect("lock");
        assert!(
            CustodyIdentity::load(&lock, true, &[]).is_err(),
            "mismatched mlkem768_pub_b64 in identity.cbor must fail closed"
        );
        std::env::remove_var("LAYR0_SKIP_KEYCHAIN");
    }

    // 4. Backward-compatible migration: simulate a legacy pre-sealed-pq-v1 state directory
    //    (without `mlkem768_dk_b64` in `keys.cbor`, without `mlkem768_pub_b64` in `identity.cbor`,
    //    and with a `did.jsonl` containing only ML-DSA-65 + X25519).
    let legacy_dir = TempDir::new().unwrap();
    let legacy_lock = StateDirLock::acquire(legacy_dir.path()).unwrap();
    let legacy_v2 = layr0_sdk::identity_v2::IdentityV2::create(
        "example.test",
        &["agents", "legacy-migrated"],
        None,
        "2026-01-01T00:00:00Z",
    )
    .expect("create legacy IdentityV2");
    assert!(
        legacy_v2.verified_log().current_mlkem768_keys().is_empty(),
        "legacy IdentityV2 must not contain #mlkem768"
    );

    #[derive(serde::Serialize)]
    struct LegacyKeyBundle {
        version: u8,
        se_data_rep_b64: Option<String>,
        mldsa65_seed_b64: Option<String>,
        x25519_priv_b64: String,
        legacy_ed25519_b64: Option<String>,
        next_update_key_b64: Option<String>,
    }
    let legacy_bundle = LegacyKeyBundle {
        version: 1,
        se_data_rep_b64: None,
        mldsa65_seed_b64: Some(BASE64_STANDARD.encode(*legacy_v2.mldsa65().seed_bytes())),
        x25519_priv_b64: legacy_v2.x25519().private_key_base64(),
        legacy_ed25519_b64: None,
        next_update_key_b64: None,
    };
    let mut legacy_keys_cbor = Vec::new();
    ciborium::into_writer(&legacy_bundle, &mut legacy_keys_cbor).unwrap();
    layr0::custody::atomic_write_bytes(
        &legacy_dir.path().join("keys.cbor"),
        &legacy_keys_cbor,
        0o600,
    )
    .unwrap();

    let legacy_pub = PublicIdentityRecord {
        version: 1,
        did: legacy_v2.did().to_string(),
        kid: legacy_v2.key_id().to_base58(),
        custody_level: CustodyLevel::WeakSameUid,
        mldsa65_pub_b64: BASE64_STANDARD.encode(legacy_v2.mldsa65().public_key().as_bytes()),
        x25519_pub_b64: BASE64_STANDARD.encode(legacy_v2.x25519().public_key().as_bytes()),
        mlkem768_pub_b64: None,
        legacy_did: None,
        wire_versions: vec![2, 1],
        did_jsonl: legacy_v2.did_jsonl().unwrap(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        keychain_account: None,
        revoked: false,
        staged: None,
        next_update_key_alg: None,
    };
    let mut legacy_pub_cbor = Vec::new();
    ciborium::into_writer(&legacy_pub, &mut legacy_pub_cbor).unwrap();
    layr0::custody::atomic_write_bytes(
        &legacy_dir.path().join("identity.cbor"),
        &legacy_pub_cbor,
        0o644,
    )
    .unwrap();
    drop(legacy_lock);

    // Loading migrates seamlessly and persists a durable ML-KEM-768 keypair!
    let migrated_ek = {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let lock = StateDirLock::acquire(legacy_dir.path()).unwrap();
        let id = CustodyIdentity::load(&lock, true, &[]).expect("legacy state dir must migrate");
        std::env::remove_var("LAYR0_SKIP_KEYCHAIN");
        id.mlkem768_public_bytes()
    };
    let reloaded_migrated_ek = {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let lock = StateDirLock::acquire(legacy_dir.path()).unwrap();
        let id = CustodyIdentity::load(&lock, true, &[]).expect("reloaded migrated identity");
        std::env::remove_var("LAYR0_SKIP_KEYCHAIN");
        id.mlkem768_public_bytes()
    };
    assert_eq!(
        migrated_ek, reloaded_migrated_ek,
        "migrated ML-KEM-768 keypair must persist across restarts"
    );
}
