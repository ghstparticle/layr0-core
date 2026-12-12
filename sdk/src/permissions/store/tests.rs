use super::*;
use std::os::unix::fs::PermissionsExt;

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("layr0-durable-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn store(&self) -> PathBuf {
        self.0.join("state")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn write_failures_poison_gate_and_never_lose_previously_committed_nonce() {
    for phase in ["create", "write", "file-sync", "rename", "directory-sync"] {
        for revoke in [false, true] {
            let dir = Temp::new();
            let mut store = Store::create("receiver", &dir.store()).unwrap();
            store.record([1; 32], now() + 60).unwrap();
            store.fail_at = Some(phase);
            let result = if revoke {
                store.revoke([3; 32])
            } else {
                store.record([2; 32], now() + 60)
            };
            assert!(
                matches!(result, Err(PermissionError::Storage(_))),
                "{phase}"
            );
            store.fail_at = None;
            assert!(
                store.record([4; 32], now() + 60).is_err(),
                "poison must survive {phase}"
            );
            drop(store);
            let mut reopened = Store::open("receiver", &dir.store()).unwrap();
            assert!(matches!(
                reopened.record([1; 32], now() + 60),
                Err(PermissionError::Replay)
            ));
            // Rename succeeded before the injected directory-sync failure: a
            // failed call may be consumed/revoked, but must never return permit.
            if phase == "directory-sync" {
                if revoke {
                    assert!(reopened.revoked().any(|id| id == [3; 32]));
                } else {
                    assert!(matches!(
                        reopened.record([2; 32], now() + 60),
                        Err(PermissionError::Replay)
                    ));
                }
            }
        }
    }
}

#[test]
fn missing_corrupt_mismatched_oversized_or_unsupported_state_never_initializes() {
    let dir = Temp::new();
    assert!(Store::open("receiver", &dir.store()).is_err());
    drop(Store::create("receiver", &dir.store()).unwrap());
    let original = fs::read(dir.store().join(SNAPSHOT)).unwrap();
    assert!(Store::open("other", &dir.store()).is_err());
    assert!(Store::create("receiver", &dir.store()).is_err());
    for data in [
        b"".to_vec(),
        b"{}".to_vec(),
        b"{bad JSON".to_vec(),
        vec![0; MAX_BYTES as usize + 1],
    ] {
        fs::write(dir.store().join(SNAPSHOT), data).unwrap();
        assert!(Store::open("receiver", &dir.store()).is_err());
    }
    let mut snapshot: Snapshot = serde_json::from_slice(&original).unwrap();
    snapshot.state.version = 2;
    snapshot.checksum = digest(&snapshot.state).unwrap();
    fs::write(
        dir.store().join(SNAPSHOT),
        serde_json::to_vec(&snapshot).unwrap(),
    )
    .unwrap();
    assert!(Store::open("receiver", &dir.store()).is_err());
    snapshot.state.version = 1;
    snapshot.state.revoked.push([1; 32]); // Deliberately leave checksum stale.
    fs::write(
        dir.store().join(SNAPSHOT),
        serde_json::to_vec(&snapshot).unwrap(),
    )
    .unwrap();
    assert!(Store::open("receiver", &dir.store()).is_err());
    fs::remove_file(dir.store().join(SNAPSHOT)).unwrap();
    assert!(Store::open("receiver", &dir.store()).is_err());
    assert!(!dir.store().join(SNAPSHOT).exists());
}

#[test]
fn concurrent_writer_insecure_permissions_symlinks_and_lock_loss_deny() {
    let dir = Temp::new();
    let mut store = Store::create("receiver", &dir.store()).unwrap();
    assert_eq!(
        fs::metadata(dir.store()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(dir.store().join(SNAPSHOT))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(Store::open("receiver", &dir.store()).is_err());
    fs::remove_file(dir.store().join(LOCK)).unwrap();
    assert!(store.record([1; 32], now() + 60).is_err());
    drop(store);
    fs::set_permissions(
        dir.store().join(SNAPSHOT),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(Store::open("receiver", &dir.store()).is_err());
    fs::set_permissions(
        dir.store().join(SNAPSHOT),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let link = dir.0.join("link");
    std::os::unix::fs::symlink(dir.store(), &link).unwrap();
    assert!(Store::open("receiver", &link).is_err());
    fs::rename(dir.store().join(SNAPSHOT), dir.0.join("outside")).unwrap();
    std::os::unix::fs::symlink(dir.0.join("outside"), dir.store().join(SNAPSHOT)).unwrap();
    assert!(Store::open("receiver", &dir.store()).is_err());
}

#[test]
fn capacity_expiry_and_persisted_clock_floor_fail_closed() {
    let dir = Temp::new();
    let mut store = Store::create("receiver", &dir.store()).unwrap();
    let time = now();
    let mut next = store.state.clone();
    next.nonces = (0..CAPACITY)
        .map(|id| {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&(id as u64).to_be_bytes());
            Replay {
                key,
                expires: time + 60,
            }
        })
        .collect();
    next.revoked = next.nonces.iter().map(|entry| entry.key).collect();
    store.commit(next).unwrap();
    assert!(matches!(
        store.record([255; 32], time + 60),
        Err(PermissionError::Replay)
    ));
    assert!(matches!(
        store.revoke([255; 32]),
        Err(PermissionError::Capacity)
    ));
    let mut next = store.state.clone();
    next.nonces[0].expires = time - 1;
    store.commit(next).unwrap();
    store.record([255; 32], time + 60).unwrap();
    assert_eq!(store.state.nonces.len(), CAPACITY);
    drop(store);
    let mut snapshot: Snapshot =
        serde_json::from_slice(&fs::read(dir.store().join(SNAPSHOT)).unwrap()).unwrap();
    snapshot.state.time_floor = now() + 60;
    snapshot.checksum = digest(&snapshot.state).unwrap();
    fs::write(
        dir.store().join(SNAPSHOT),
        serde_json::to_vec(&snapshot).unwrap(),
    )
    .unwrap();
    assert!(Store::open("receiver", &dir.store())
        .err()
        .unwrap()
        .to_string()
        .contains("clock"));
}
