use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

struct Fixture(std::path::PathBuf);

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "layr0-blocklist-{}-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> std::path::PathBuf {
        self.0.join("blocklist.json")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn entry() -> BlocklistEntry {
    BlocklistEntry {
        did: "did:key:zRejectedAAAAAAAA".to_string(),
        name: None,
        rejected_at: "2026-10-17T00:00:00Z".to_string(),
        reason: Some("rejected".to_string()),
    }
}

#[test]
fn only_absence_is_an_empty_policy() {
    let f = Fixture::new();
    assert!(load_blocklist_at(&f.path()).unwrap().is_empty());
    for bytes in [b"{".as_slice(), b"null", b"{}", b"[{}]", b"\xff"] {
        fs::write(f.path(), bytes).unwrap();
        assert!(load_blocklist_at(&f.path()).is_err());
        assert_eq!(fs::read(f.path()).unwrap(), bytes);
    }
    fs::remove_file(f.path()).unwrap();
    fs::create_dir(f.path()).unwrap();
    assert!(load_blocklist_at(&f.path()).is_err());
    fs::remove_dir(f.path()).unwrap();
    std::os::unix::fs::symlink(f.0.join("missing"), f.path()).unwrap();
    assert!(load_blocklist_at(&f.path()).is_err());
}

#[test]
fn atomic_replacement_is_private_and_does_not_follow_old_inode() {
    let f = Fixture::new();
    fs::write(f.path(), b"[]").unwrap();
    let old = f.0.join("old-policy");
    fs::hard_link(f.path(), &old).unwrap();
    save_blocklist_at(&f.path(), &[entry()]).unwrap();
    assert_eq!(fs::read(old).unwrap(), b"[]");
    assert_eq!(load_blocklist_at(&f.path()).unwrap()[0].did, entry().did);
    assert_eq!(
        fs::metadata(f.path()).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read_dir(&f.0).unwrap().count(), 2);
}

#[test]
fn rename_failure_preserves_policy_and_cleans_temporary_file() {
    let f = Fixture::new();
    fs::create_dir(f.path()).unwrap();
    fs::write(f.path().join("evidence"), b"retain").unwrap();
    assert!(save_blocklist_at(&f.path(), &[entry()]).is_err());
    assert_eq!(fs::read(f.path().join("evidence")).unwrap(), b"retain");
    assert_eq!(fs::read_dir(&f.0).unwrap().count(), 1);
}

#[test]
fn failed_namespace_sync_keeps_memory_blocked_and_requires_retry() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            INJECT_DIR_FSYNC_FAILURE.with(|f| f.set(false));
        }
    }
    let f = Fixture::new();
    let mut state = AgentState::test_state();
    state.blocklist.push(entry());
    let _reset = Reset;
    INJECT_DIR_FSYNC_FAILURE.with(|f| f.set(true));
    assert!(state
        .persist_blocklist_with(|e| save_blocklist_at(&f.path(), e))
        .is_err());
    assert!(state.is_blocked(&entry().did));
    assert!(state.blocklist_dirty);
    assert!(load_blocklist_at(&f.path()).is_err());
    INJECT_DIR_FSYNC_FAILURE.with(|f| f.set(false));
    state
        .persist_blocklist_with(|e| save_blocklist_at(&f.path(), e))
        .unwrap();
    assert!(!state.blocklist_dirty);
    assert_eq!(load_blocklist_at(&f.path()).unwrap().len(), 1);
}

#[tokio::test]
async fn reject_returns_save_error_cleans_local_state_and_retries_dirty_policy() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            INJECT_DIR_FSYNC_FAILURE.with(|f| f.set(false));
        }
    }
    let mut state = AgentState::test_state();
    let did = entry().did;
    state.peers.push(PeerEntry::new(did.clone(), None, None));
    let _reset = Reset;
    INJECT_DIR_FSYNC_FAILURE.with(|f| f.set(true));
    let result = handle_tool_call("layr0_reject", json!({"peer_did": did}), &mut state).await;
    assert!(result.is_err());
    assert!(state.is_blocked(&did));
    assert!(state.peers.is_empty());
    assert!(state.blocklist_dirty);

    INJECT_DIR_FSYNC_FAILURE.with(|f| f.set(false));
    let result = handle_tool_call("layr0_reject", json!({"peer_did": did}), &mut state)
        .await
        .unwrap();
    assert_eq!(result["status"], "rejected");
    assert_eq!(state.blocklist.len(), 1);
    assert!(!state.blocklist_dirty);
    let result = handle_tool_call("layr0_reject", json!({"peer_did": did}), &mut state)
        .await
        .unwrap();
    assert_eq!(result["status"], "already_blocked");
}

#[test]
fn webvh_entries_load_and_malformed_ones_stop_startup() {
    let f = Fixture::new();
    let scid = layr0_sdk::webvh::sha256_multihash_b58(b"blocked");
    let webvh = |rest: &str| BlocklistEntry {
        did: format!("did:webvh:{scid}:{rest}"),
        ..entry()
    };
    save_blocklist_at(&f.path(), &[webvh("example.com:agents:x"), entry()]).unwrap();
    let mut state = AgentState::test_state();
    state.blocklist = load_blocklist_at(&f.path()).unwrap();
    assert!(state.is_blocked(&format!("did:webvh:{scid}:example.com:agents:x")));
    assert!(state.is_blocked(&format!("did:webvh:{scid}:moved.example.org")));
    assert!(state.is_blocked(&entry().did));
    assert!(!state.is_blocked("did:webvh:other:example.com:agents:x"));
    assert!(!state.is_blocked("did:key:zSomebodyELse"));

    for bad in [webvh("example.com:.."), webvh("example.com/x"), webvh("")] {
        save_blocklist_at(&f.path(), &[entry(), bad]).unwrap();
        let err = load_blocklist_at(&f.path()).err().unwrap();
        assert!(err.contains("invalid DID in blocklist"), "{err}");
    }
}

/// Earlier releases accepted any `did:key:z` string of 20 characters or more, so an upgrade must
/// not refuse to start over one, or forget it.
#[test]
fn legacy_did_key_entries_survive_an_upgrade() {
    let f = Fixture::new();
    let legacy = BlocklistEntry {
        did: "did:key:zNotBase58lIO0".to_string(),
        ..entry()
    };
    assert!(ValidatedPeerDid::parse(&legacy.did).is_err());
    save_blocklist_at(&f.path(), &[legacy]).unwrap();
    assert_eq!(load_blocklist_at(&f.path()).unwrap().len(), 1);
}
