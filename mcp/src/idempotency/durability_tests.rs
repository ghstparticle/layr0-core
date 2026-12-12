use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

#[test]
fn exclusive_private_create_refuses_files_and_symlinks_without_modification() {
    let dir = temp_dir("exclusive");
    let victim = dir.join("victim");
    fs::write(&victim, b"unchanged").unwrap();
    assert_eq!(
        create_private_file(&victim).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    let link = dir.join("link");
    symlink(&victim, &link).unwrap();
    assert_eq!(
        create_private_file(&link).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
    let fresh = dir.join("fresh");
    let file = create_private_file(&fresh).unwrap();
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(file.metadata().unwrap().len(), 0);
    drop(file);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn replacement_is_private_before_writing_and_syncs_before_and_after_rename() {
    let dir = temp_dir("barriers");
    let path = dir.join("idempotency.jsonl");
    fs::write(&path, b"old").unwrap();
    let predictable = path.with_extension(format!("jsonl.tmp.{}", std::process::id()));
    let victim = dir.join("victim");
    fs::write(&victim, b"unchanged").unwrap();
    symlink(&victim, &predictable).unwrap();
    let mut stages = Vec::new();
    durable_replace_with(&path, b"new private outcome", |stage, temporary| {
        stages.push(stage);
        assert_ne!(temporary, predictable);
        if stage == CommitStage::Created {
            let meta = fs::metadata(temporary)?;
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            assert_eq!(meta.len(), 0, "no bytes precede private creation");
        }
        if matches!(
            stage,
            CommitStage::Created | CommitStage::Written | CommitStage::FileSynced
        ) {
            assert_eq!(fs::read(&path)?, b"old");
        } else {
            assert_eq!(fs::read(&path)?, b"new private outcome");
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(
        stages,
        [
            CommitStage::Created,
            CommitStage::Written,
            CommitStage::FileSynced,
            CommitStage::Renamed,
            CommitStage::DirectorySynced
        ]
    );
    assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn interrupted_publication_leaves_complete_old_or_new_file_and_no_owned_temporary() {
    for fault in [
        CommitStage::Created,
        CommitStage::Written,
        CommitStage::FileSynced,
        CommitStage::Renamed,
        CommitStage::DirectorySynced,
    ] {
        let dir = temp_dir(&format!("failure-{fault:?}"));
        let path = dir.join("idempotency.jsonl");
        durable_replace(&path, b"old durable ledger").unwrap();
        let result = durable_replace_with(&path, b"complete new ledger", |stage, _| {
            if stage == fault {
                Err(std::io::Error::other("injected"))
            } else {
                Ok(())
            }
        });
        assert!(result.is_err());
        let expected = if matches!(fault, CommitStage::Renamed | CommitStage::DirectorySynced) {
            b"complete new ledger".as_slice()
        } else {
            b"old durable ledger".as_slice()
        };
        assert_eq!(fs::read(&path).unwrap(), expected);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn failed_compaction_blocks_new_submissions_but_preserves_replay_and_unknown_after_reopen() {
    for fault in [
        CommitStage::Written,
        CommitStage::Renamed,
        CommitStage::DirectorySynced,
    ] {
        let dir = temp_dir(&format!("poison-{fault:?}"));
        let ledger = Ledger::open(&dir).unwrap();
        let digest = canonical_digest("send", &serde_json::json!({}));
        let Begin::Execute(done) = ledger.begin("p", "d", "send", "done", &digest) else {
            panic!("done");
        };
        ledger.complete(done, &ok_result("sent"));
        let Begin::Execute(keep) = ledger.begin("p", "d", "send", "keep", &digest) else {
            panic!("keep");
        };
        ledger.complete(keep, &ok_result("retained"));
        let Begin::Execute(pending) = ledger.begin("p", "d", "send", "pending", &digest) else {
            panic!("pending");
        };
        // A cap eviction forces the actual begin -> prune -> compaction path.
        let mut ledger = ledger;
        ledger.cap = 3;
        ledger
            .inner
            .lock()
            .unwrap()
            .records
            .get_mut(&scope_key("p", "d", "send", "done"))
            .unwrap()
            .line
            .updated_at_ms = now_ms().saturating_sub(1000);
        *ledger.compaction_fault.lock().unwrap() = Some(fault);
        match ledger.begin("p", "d", "send", "new", &digest) {
            Begin::Replay(outcome) => assert!(outcome
                .into_result()
                .unwrap_err()
                .contains("reopen required")),
            _ => panic!("failed compaction must not authorize submission"),
        }
        // The evicted completed record is unavailable in this process, but
        // neither it nor another new key may be silently executed now.
        assert!(matches!(
            ledger.begin("p", "d", "send", "another", &digest),
            Begin::Replay(_)
        ));
        match ledger.begin("p", "d", "send", "keep", &digest) {
            Begin::Replay(outcome) => assert_eq!(outcome.into_result(), ok_result("retained")),
            _ => panic!("existing outcomes must remain replayable"),
        }
        assert!(matches!(
            ledger.begin("p", "d", "send", "pending", &digest),
            Begin::Wait(_)
        ));
        ledger.abandon(pending);
        assert!(matches!(
            ledger.begin("p", "d", "send", "pending", &digest),
            Begin::OutcomeUnknown
        ));
        drop(ledger);
        let recovered = Ledger::open(&dir).unwrap();
        match recovered.begin("p", "d", "send", "keep", &digest) {
            Begin::Replay(outcome) => assert_eq!(outcome.into_result(), ok_result("retained")),
            _ => panic!("retained outcome lost on reopen"),
        }
        assert!(matches!(
            recovered.begin("p", "d", "send", "pending", &digest),
            Begin::OutcomeUnknown
        ));
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn missing_established_ledger_fails_closed_instead_of_creating_a_new_history() {
    let dir = temp_dir("removed");
    let ledger = Ledger::open(&dir).unwrap();
    let path = dir.join("idempotency.jsonl");
    assert!(
        path.is_file(),
        "open must establish the inode before append"
    );
    fs::remove_file(&path).unwrap();
    let digest = canonical_digest("send", &serde_json::json!({}));
    assert!(matches!(
        ledger.begin("p", "d", "send", "new", &digest),
        Begin::Replay(_)
    ));
    assert!(!path.exists());
    fs::remove_dir_all(dir).unwrap();
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("layr0-idem-durable-{tag}-{}", new_record_id()));
    fs::create_dir(&dir).unwrap();
    dir
}

fn ok_result(value: &str) -> Result<Value, String> {
    Ok(serde_json::json!({"value": value}))
}
