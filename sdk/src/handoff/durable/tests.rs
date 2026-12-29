use super::*;
use std::os::unix::fs::DirBuilderExt;
struct Fixture {
    path: std::path::PathBuf,
    owner: SigningIdentity,
    caller: SigningIdentity,
    receiver: SigningIdentity,
    grant: SignedUcan,
}
impl Fixture {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("layr0-durable-test-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let owner = SigningIdentity::generate();
        let caller = SigningIdentity::generate();
        let receiver = SigningIdentity::generate();
        let grant = GrantSpec {
            recipient: &caller.to_did_key(),
            resource: &receiver.to_did_key(),
            operation: HANDOFF_OPERATION,
            expires_at: now().unwrap() + 600,
        }
        .issue(&owner)
        .unwrap();
        Self {
            path,
            owner,
            caller,
            receiver,
            grant,
        }
    }
    fn policy(&self, create: bool) -> PermissionPolicy {
        let mut policy = if create {
            PermissionPolicy::create_persistent(
                &self.receiver.to_did_key(),
                self.path.join("policy"),
            )
        } else {
            PermissionPolicy::open_persistent(&self.receiver.to_did_key(), self.path.join("policy"))
        }
        .unwrap();
        policy.trust_root(&self.owner.to_did_key()).unwrap();
        policy
    }
    fn prepared(&self) -> PreparedHandoff {
        PreparedHandoff::new(
            &self.caller,
            &self.receiver.to_did_key(),
            &self.owner.to_did_key(),
            &self.grant,
            HandoffContext {
                objective: "Check selected state".into(),
                progress: vec!["Seven tasks complete".into()],
                next_steps: vec![],
            },
            now().unwrap() + 100,
        )
        .unwrap()
    }
    fn journals(
        &self,
    ) -> (
        PermissionPolicy,
        DurableCaller,
        DurableReceiver,
        TaskIdentity,
        Vec<u8>,
    ) {
        let policy = self.policy(true);
        let mut caller =
            DurableCaller::create(&self.caller.to_did_key(), self.path.join("caller")).unwrap();
        let receiver = DurableReceiver::create(&policy, self.path.join("receiver")).unwrap();
        let task = caller.prepare(&self.prepared()).unwrap();
        let bytes = caller.take_first_send(&task).unwrap();
        (policy, caller, receiver, task, bytes)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
fn output() -> HandoffOutcome {
    HandoffOutcome {
        summary: "Seven checked".into(),
        next_steps: vec![],
    }
}
fn admitted(
    policy: &mut PermissionPolicy,
    receiver: &mut DurableReceiver,
    caller: &str,
    bytes: &[u8],
) -> TaskIdentity {
    let ticket = receiver.reserve(policy, caller, bytes).unwrap();
    receiver.admit(policy, ticket).unwrap()
}
#[test]
fn restart_recovers_original_pending_and_exact_retained_result_without_resending() {
    let f = Fixture::new();
    let (mut p, c, mut r, task, bytes) = f.journals();
    admitted(&mut p, &mut r, &task.caller, &bytes);
    let execution = r.start_execution(&p, &task).unwrap();
    let response = r.complete(execution, Ok(output())).unwrap();
    drop(c);
    drop(r);
    drop(p);
    let p = f.policy(false);
    let mut c = DurableCaller::open(&task.caller, f.path.join("caller")).unwrap();
    let mut r = DurableReceiver::open(&p, f.path.join("receiver")).unwrap();
    assert_eq!(c.state(&task).unwrap(), DurableState::SendAttempted);
    assert!(c.take_first_send(&task).is_err());
    let recovered = r
        .recover(&task.caller, &c.recovery_query(&task).unwrap())
        .unwrap();
    assert_eq!(recovered, response);
    assert_eq!(
        c.accept_result(&task.receiver, &task, &recovered).unwrap(),
        HandoffResult::Completed { outcome: output() }
    );
    drop(c);
    let mut c = DurableCaller::open(&task.caller, f.path.join("caller")).unwrap();
    assert_eq!(
        c.retained_result(&task).unwrap(),
        Some(HandoffResult::Completed { outcome: output() })
    );
    assert!(c.accept_result(&task.receiver, &task, &response).is_ok());
    let receipt = c.delivery_receipt(&task).unwrap();
    let confirmation = r.recover(&task.caller, &receipt).unwrap();
    c.accept_delivery(&task.receiver, &confirmation).unwrap();
    assert_eq!(r.state(&task).unwrap(), DurableState::Delivered);
    assert_eq!(c.state(&task).unwrap(), DurableState::Delivered);
    assert_eq!(
        r.recover(&task.caller, &c.recovery_query(&task).unwrap())
            .unwrap(),
        response
    );
}
#[test]
fn recovered_admitting_and_running_are_unknown_and_never_runnable() {
    for running in [false, true] {
        let f = Fixture::new();
        let (mut p, c, mut r, task, bytes) = f.journals();
        let ticket = r.reserve(&p, &task.caller, &bytes).unwrap();
        if running {
            r.admit(&mut p, ticket).unwrap();
            let _execution = r.start_execution(&p, &task).unwrap();
        }
        drop(r);
        drop(p);
        let p = f.policy(false);
        let mut r = DurableReceiver::open(&p, f.path.join("receiver")).unwrap();
        assert_eq!(r.state(&task).unwrap(), DurableState::Unknown);
        assert!(r.start_execution(&p, &task).is_err());
        assert!(r.reserve(&p, &task.caller, &bytes).is_err());
        let control = r
            .recover(&task.caller, &c.recovery_query(&task).unwrap())
            .unwrap();
        let env = decode(&control, MessageType::TaskStatus).unwrap();
        let status: Status = serde_json::from_slice(&env.payload).unwrap();
        assert_eq!(status.state, DurableState::Unknown);
    }
}
#[test]
fn exact_task_identity_is_immutable_in_every_receiver_state() {
    for stage in 0..5 {
        let f = Fixture::new();
        let (mut p, mut c, mut r, task, bytes) = f.journals();
        let ticket = r.reserve(&p, &task.caller, &bytes).unwrap();
        if stage > 0 {
            r.admit(&mut p, ticket).unwrap();
        }
        if stage > 1 {
            let execution = r.start_execution(&p, &task).unwrap();
            if stage > 2 {
                let result = r.complete(execution, Ok(output())).unwrap();
                if stage > 3 {
                    c.accept_result(&task.receiver, &task, &result).unwrap();
                    r.recover(&task.caller, &c.delivery_receipt(&task).unwrap())
                        .unwrap();
                }
            }
        }
        let mut changed = Envelope::from_cbor(&bytes).unwrap();
        let mut body: serde_json::Value = serde_json::from_slice(&changed.payload).unwrap();
        body["context"]["objective"] = "Changed selected state".into();
        changed.payload = serde_json::to_vec(&body).unwrap();
        assert!(r
            .reserve(&p, &task.caller, &changed.to_cbor().unwrap())
            .is_err());
        let mut fresh = Envelope::from_cbor(&f.prepared().envelope_bytes().unwrap()).unwrap();
        fresh.correlation_id = task.correlation_id;
        assert!(r
            .reserve(&p, &task.caller, &fresh.to_cbor().unwrap())
            .is_err());
    }
}
#[test]
fn foreign_query_and_conflicting_result_receipts_do_not_mutate_or_disclose() {
    let f = Fixture::new();
    let (mut p, mut c, mut r, task, bytes) = f.journals();
    admitted(&mut p, &mut r, &task.caller, &bytes);
    let execution = r.start_execution(&p, &task).unwrap();
    let response = r.complete(execution, Ok(output())).unwrap();
    let query = c.recovery_query(&task).unwrap();
    assert!(r
        .recover(&SigningIdentity::generate().to_did_key(), &query)
        .is_err());
    let mut wrong = task.clone();
    wrong.request_digest[0] ^= 1;
    let unknown = r
        .recover(
            &task.caller,
            &control(
                &wrong,
                &Recovery::Query {
                    operation: RECOVERY_OPERATION.into(),
                    task: wrong.clone(),
                },
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        Envelope::from_cbor(&unknown).unwrap().msg_type,
        MessageType::TaskStatus
    );
    assert!(c
        .accept_result(&SigningIdentity::generate().to_did_key(), &task, &response)
        .is_err());
    c.accept_result(&task.receiver, &task, &response).unwrap();
    let mut conflict = Envelope::from_cbor(&response).unwrap();
    conflict.timestamp += 1;
    assert!(c
        .accept_result(&task.receiver, &task, &conflict.to_cbor().unwrap())
        .is_err());
    let invalid = control(
        &task,
        &Recovery::Receipt {
            operation: RECOVERY_OPERATION.into(),
            task: task.clone(),
            result_digest: [0; 32],
        },
    )
    .unwrap();
    assert!(r.recover(&task.caller, &invalid).is_err());
    assert_eq!(
        r.state(&task).unwrap(),
        DurableState::CompletedResultRetained
    );
    assert_eq!(r.recover(&task.caller, &query).unwrap(), response);
}
#[test]
fn revocation_blocks_accepted_resume_but_does_not_retract_retained_results() {
    let f = Fixture::new();
    let (mut p, mut c, mut r, task, bytes) = f.journals();
    admitted(&mut p, &mut r, &task.caller, &bytes);
    let execution = r.start_execution(&p, &task).unwrap();
    let response = r.complete(execution, Ok(output())).unwrap();
    let second = c.prepare(&f.prepared()).unwrap();
    let bytes = c.take_first_send(&second).unwrap();
    admitted(&mut p, &mut r, &second.caller, &bytes);
    p.revoke(&f.grant).unwrap();
    assert!(matches!(
        r.start_execution(&p, &second),
        Err(DurableError::Permission(PermissionError::Revoked))
    ));
    assert_eq!(
        r.recover(&task.caller, &c.recovery_query(&task).unwrap())
            .unwrap(),
        response
    );
}
#[test]
fn result_recovery_deadline_is_separate_and_fixed() {
    let f = Fixture::new();
    let (mut p, mut c, mut r, task, bytes) = f.journals();
    admitted(&mut p, &mut r, &task.caller, &bytes);
    let execution = r.start_execution(&p, &task).unwrap();
    let response = r.complete(execution, Ok(output())).unwrap();
    let original = r.store.state.tasks[0].retain_until;
    c.accept_result(&task.receiver, &task, &response).unwrap();
    r.recover(&task.caller, &c.delivery_receipt(&task).unwrap())
        .unwrap();
    r.recover(&task.caller, &c.delivery_receipt(&task).unwrap())
        .unwrap();
    assert_eq!(r.store.state.tasks[0].retain_until, original);
    let mut next = r.store.state.clone();
    next.tasks[0].retain_until = now().unwrap();
    r.store.commit(next).unwrap();
    let value = r
        .recover(&task.caller, &c.recovery_query(&task).unwrap())
        .unwrap();
    let status: Status =
        serde_json::from_slice(&Envelope::from_cbor(&value).unwrap().payload).unwrap();
    assert_eq!(status.state, DurableState::Unknown);
}
#[test]
fn requires_the_same_persistent_policy_store_and_missing_journal_never_initializes() {
    let f = Fixture::new();
    let (p, _c, r, _task, _bytes) = f.journals();
    assert!(DurableReceiver::create(
        &PermissionPolicy::new(&f.receiver.to_did_key()).unwrap(),
        f.path.join("memory")
    )
    .is_err());
    let other = PermissionPolicy::create_persistent(&f.receiver.to_did_key(), f.path.join("other"))
        .unwrap();
    drop(r);
    assert!(DurableReceiver::open(&other, f.path.join("receiver")).is_err());
    assert!(DurableReceiver::open(&p, f.path.join("missing")).is_err());
    assert!(!f.path.join("missing").exists());
}
#[test]
fn all_journal_write_boundaries_fail_closed_and_reopen_only_committed_state() {
    for phase in ["create", "write", "file-sync", "rename", "directory-sync"] {
        for transition in [
            "caller_prepare",
            "caller_send",
            "reserve",
            "admit",
            "running",
            "complete",
            "caller_result",
            "delivered",
        ] {
            let f = Fixture::new();
            let (mut p, mut c, mut r, task, bytes) = f.journals();
            if transition == "caller_prepare" {
                c.store.fail_at = Some(phase);
                assert!(c.prepare(&f.prepared()).is_err());
                assert!(c.tasks().is_err());
            } else if transition == "caller_send" {
                update(&mut c.store, 0, DurableState::Prepared, None).unwrap();
                c.store.fail_at = Some(phase);
                assert!(c.take_first_send(&task).is_err());
                assert!(c.tasks().is_err());
            } else if transition == "reserve" {
                r.store.fail_at = Some(phase);
                assert!(r.reserve(&p, &task.caller, &bytes).is_err());
            } else {
                let ticket = r.reserve(&p, &task.caller, &bytes).unwrap();
                if transition == "admit" {
                    r.store.fail_at = Some(phase);
                    assert!(r.admit(&mut p, ticket).is_err());
                } else {
                    r.admit(&mut p, ticket).unwrap();
                    if transition == "running" {
                        r.store.fail_at = Some(phase);
                        assert!(r.start_execution(&p, &task).is_err());
                    } else {
                        let execution = r.start_execution(&p, &task).unwrap();
                        if transition == "complete" {
                            r.store.fail_at = Some(phase);
                            assert!(r.complete(execution, Ok(output())).is_err());
                        } else {
                            let response = r.complete(execution, Ok(output())).unwrap();
                            if transition == "caller_result" {
                                c.store.fail_at = Some(phase);
                                assert!(c.accept_result(&task.receiver, &task, &response).is_err());
                                assert!(c.tasks().is_err());
                            } else {
                                c.accept_result(&task.receiver, &task, &response).unwrap();
                                r.store.fail_at = Some(phase);
                                assert!(r
                                    .recover(&task.caller, &c.delivery_receipt(&task).unwrap())
                                    .is_err());
                            }
                        }
                    }
                }
            }
            if !transition.starts_with("caller_") {
                assert!(r.tasks().is_err());
            }
            drop(c);
            drop(r);
            drop(p);
            let p = f.policy(false);
            let r = DurableReceiver::open(&p, f.path.join("receiver")).unwrap();
            let c = DurableCaller::open(&task.caller, f.path.join("caller")).unwrap();
            match transition {
                "caller_prepare" => {
                    assert!(matches!(c.tasks().unwrap().len(), 1 | 2));
                    assert_eq!(c.state(&task).unwrap(), DurableState::SendAttempted);
                }
                "caller_send" => {
                    assert!(matches!(
                        c.state(&task).unwrap(),
                        DurableState::Prepared | DurableState::SendAttempted
                    ));
                }
                "reserve" => {
                    assert!(
                        r.tasks().unwrap().is_empty()
                            || r.state(&task).unwrap() == DurableState::Unknown
                    );
                }
                "admit" => {
                    assert!(matches!(
                        r.state(&task).unwrap(),
                        DurableState::Unknown | DurableState::Accepted
                    ));
                }
                "running" => {
                    assert!(matches!(
                        r.state(&task).unwrap(),
                        DurableState::Accepted | DurableState::Unknown
                    ));
                }
                "complete" => {
                    assert!(matches!(
                        r.state(&task).unwrap(),
                        DurableState::Unknown | DurableState::CompletedResultRetained
                    ));
                }
                "caller_result" => {
                    assert!(matches!(
                        c.state(&task).unwrap(),
                        DurableState::SendAttempted | DurableState::CompletedResultRetained
                    ));
                }
                "delivered" => {
                    assert!(matches!(
                        r.state(&task).unwrap(),
                        DurableState::CompletedResultRetained | DurableState::Delivered
                    ));
                }
                _ => unreachable!(),
            }
        }
    }
}
#[test]
fn expired_admission_cannot_resume_but_an_already_retained_result_can_be_delivered() {
    let f = Fixture::new();
    let (mut p, mut c, mut r, _task, _bytes) = f.journals();
    // Far enough out that a stalled runner cannot expire the admissions below.
    const DEADLINE: u64 = 200;
    let short = || {
        PreparedHandoff::new(
            &f.caller,
            &f.receiver.to_did_key(),
            &f.owner.to_did_key(),
            &f.grant,
            HandoffContext {
                objective: "Short admission".into(),
                progress: vec![],
                next_steps: vec![],
            },
            now().unwrap() + DEADLINE,
        )
        .unwrap()
    };
    let retained = c.prepare(&short()).unwrap();
    let bytes = c.take_first_send(&retained).unwrap();
    admitted(&mut p, &mut r, &retained.caller, &bytes);
    let execution = r.start_execution(&p, &retained).unwrap();
    let result = r.complete(execution, Ok(output())).unwrap();
    let queued = c.prepare(&short()).unwrap();
    let bytes = c.take_first_send(&queued).unwrap();
    admitted(&mut p, &mut r, &queued.caller, &bytes);
    let _clock = test_clock::advance(DEADLINE);
    assert!(matches!(
        r.start_execution(&p, &queued),
        Err(DurableError::Handoff(HandoffError::Expired))
    ));
    let recovered = r
        .recover(&retained.caller, &c.recovery_query(&retained).unwrap())
        .unwrap();
    assert_eq!(recovered, result);
    assert!(c
        .accept_result(&retained.receiver, &retained, &recovered)
        .is_ok());
}
#[test]
fn nonce_admission_gap_survives_restart_without_rebinding_the_task() {
    let f = Fixture::new();
    let (mut p, c, mut r, task, bytes) = f.journals();
    let _ticket = r.reserve(&p, &task.caller, &bytes).unwrap();
    p.authorize(
        &Envelope::from_cbor(&bytes).unwrap(),
        &task.caller,
        &task.receiver,
        HANDOFF_OPERATION,
    )
    .unwrap();
    drop(r);
    drop(p);
    let mut p = f.policy(false);
    let mut r = DurableReceiver::open(&p, f.path.join("receiver")).unwrap();
    assert_eq!(r.state(&task).unwrap(), DurableState::Unknown);
    assert!(r.reserve(&p, &task.caller, &bytes).is_err());
    assert!(matches!(
        p.authorize(
            &Envelope::from_cbor(&bytes).unwrap(),
            &task.caller,
            &task.receiver,
            HANDOFF_OPERATION
        ),
        Err(PermissionError::Replay)
    ));
    assert!(r.start_execution(&p, &task).is_err());
    let response = r
        .recover(&task.caller, &c.recovery_query(&task).unwrap())
        .unwrap();
    assert_eq!(
        Envelope::from_cbor(&response).unwrap().msg_type,
        MessageType::TaskStatus
    );
}

#[test]
fn replaced_lock_and_corrupt_snapshot_deny_reads_and_reopen() {
    use std::os::unix::fs::OpenOptionsExt;
    let f = Fixture::new();
    let (_p, c, _r, task, _bytes) = f.journals();
    let lock = f.path.join("caller/writer.lock");
    std::fs::remove_file(&lock).unwrap();
    let _replacement = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock)
        .unwrap();
    assert!(c.state(&task).is_err());
    assert!(c.retained_result(&task).is_err());
    drop(c);
    assert!(lock.exists(), "drop must not remove another writer's lock");
    std::fs::remove_file(lock).unwrap();
    let snapshot = f.path.join("caller/handoff.json");
    let mut bytes = std::fs::read(&snapshot).unwrap();
    bytes[0] ^= 1;
    std::fs::write(snapshot, bytes).unwrap();
    assert!(DurableCaller::open(&task.caller, f.path.join("caller")).is_err());
    assert!(!f.path.join("caller/writer.lock").exists());
}

fn observation_scope(
    access: observations::SyntheticReadAccess,
) -> observations::SyntheticReadScope {
    observations::SyntheticReadScope::new(b"private-source-path-and-token", 100, access).unwrap()
}
fn observation_json(export: observations::ObservationExport) -> serde_json::Value {
    serde_json::to_value(export).unwrap()
}
#[test]
fn observations_are_exact_allowlisted_evidence_and_never_write_or_consume_nonce() {
    let f = Fixture::new();
    let (mut p, c, mut r, task, bytes) = f.journals();
    r.reserve(&p, &task.caller, &bytes).unwrap();
    let scope = observation_scope(observations::SyntheticReadAccess::Available);
    let before = std::fs::read(f.path.join("receiver/handoff.json")).unwrap();
    let permission_before = std::fs::read(f.path.join("policy/permissions.json")).unwrap();
    let snapshot = observation_json(r.observe_synthetic(&scope, Some(&p)));
    let text = snapshot.to_string();
    for secret in [
        &task.caller,
        &task.receiver,
        &f.owner.to_did_key(),
        "private-source-path-and-token",
        "Check selected state",
        "Seven tasks complete",
    ] {
        assert!(!text.contains(secret));
    }
    let row = &snapshot["observations"][0];
    assert_eq!(row.as_object().unwrap().len(), 14);
    assert_eq!(row["origin"], "synthetic");
    assert_eq!(row["task_authority"], "unavailable");
    assert_eq!(row["task_execution"], "unknown");
    for field in [
        "checkpoint",
        "completion_ref",
        "acceptance_ref",
        "verification_ref",
    ] {
        assert!(row[field].is_null());
    }
    assert_eq!(row["values"]["handoff_phase"], "ambiguous");
    assert!(row["values"]["children"].is_null());
    assert!(row["values"]["timestamps"]["transition_at"].is_null());
    assert_eq!(row["values"]["retry_authorized"], false);
    assert_eq!(
        row["values"]["permission_observation"],
        "scope_valid_observed"
    );
    assert_eq!(
        before,
        std::fs::read(f.path.join("receiver/handoff.json")).unwrap()
    );
    assert_eq!(
        permission_before,
        std::fs::read(f.path.join("policy/permissions.json")).unwrap()
    );
    assert!(p
        .authorize(
            &decode(&bytes, MessageType::TaskCreate).unwrap(),
            &task.caller,
            &task.receiver,
            HANDOFF_OPERATION
        )
        .is_ok());
    let duplicate = serde_json::to_string(&snapshot).unwrap();
    assert_eq!(duplicate, serde_json::to_string(&snapshot).unwrap());
    let caller = observation_json(c.observe_synthetic(&scope));
    assert_eq!(
        caller["observations"][0]["values"]["handoff_ref"],
        row["values"]["handoff_ref"]
    );
    assert_ne!(caller["observations"][0]["source_id"], row["source_id"]);
}
#[test]
fn observations_preserve_restart_uncertainty_and_bounded_delivery_evidence() {
    let f = Fixture::new();
    let (mut p, mut c, mut r, task, bytes) = f.journals();
    let scope = observation_scope(observations::SyntheticReadAccess::Available);
    admitted(&mut p, &mut r, &task.caller, &bytes);
    let accepted = observation_json(r.observe_synthetic(&scope, Some(&p)));
    assert_eq!(
        accepted["observations"][0]["values"]["handoff_phase"],
        "admission_accepted"
    );
    let execution = r.start_execution(&p, &task).unwrap();
    assert_eq!(
        observation_json(r.observe_synthetic(&scope, Some(&p)))["observations"][0]["values"]
            ["handoff_phase"],
        "running"
    );
    drop(execution);
    drop(r);
    let mut r = DurableReceiver::open(&p, f.path.join("receiver")).unwrap();
    let recovered = observation_json(r.observe_synthetic(&scope, Some(&p)));
    assert_eq!(
        recovered["observations"][0]["values"]["handoff_phase"],
        "ambiguous"
    );
    assert_eq!(
        accepted["observations"][0]["source_id"],
        recovered["observations"][0]["source_id"]
    );
    assert!(r.start_execution(&p, &task).is_err());
    let second = c.prepare(&f.prepared()).unwrap();
    let bytes = c.take_first_send(&second).unwrap();
    admitted(&mut p, &mut r, &second.caller, &bytes);
    let execution = r.start_execution(&p, &second).unwrap();
    let response = r
        .complete(
            execution,
            Ok(HandoffOutcome {
                summary: "PRIVATE RESULT SECRET".into(),
                next_steps: vec![],
            }),
        )
        .unwrap();
    p.revoke(&f.grant).unwrap();
    let retained = observation_json(r.observe_synthetic(&scope, Some(&p)));
    let row = &retained["observations"][1];
    assert_eq!(row["values"]["permission_observation"], "revoked");
    assert!(row["values"]["timestamps"]["result_created_at"].is_string());
    assert_eq!(
        row["values"]["result_evidence"]["reported_outcome"],
        "completed"
    );
    assert_eq!(row["task_authority"], "unavailable");
    assert!(!retained.to_string().contains("PRIVATE RESULT SECRET"));
    c.accept_result(&second.receiver, &second, &response)
        .unwrap();
    r.recover(&second.caller, &c.delivery_receipt(&second).unwrap())
        .unwrap();
    drop(r);
    let r = DurableReceiver::open(&p, f.path.join("receiver")).unwrap();
    let delivered = observation_json(r.observe_synthetic(&scope, Some(&p)));
    assert_eq!(
        delivered["observations"][1]["values"]["handoff_phase"],
        "delivered"
    );
    assert!(delivered["observations"][1]["values"]["result_evidence"]["receipt_ref"].is_null());
    assert!(delivered["observations"][1]["acceptance_ref"].is_null());
}
#[test]
fn observations_denied_unreachable_pairing_poison_and_bounds_hide_all_metadata() {
    let f = Fixture::new();
    let (p, c, mut r, task, bytes) = f.journals();
    r.reserve(&p, &task.caller, &bytes).unwrap();
    for access in [
        observations::SyntheticReadAccess::Denied,
        observations::SyntheticReadAccess::Unreachable,
    ] {
        let denied = observation_json(r.observe_synthetic(&observation_scope(access), Some(&p)));
        let row = &denied["observations"][0];
        assert_eq!(row["origin"], "unavailable");
        assert!(row["observed_at"].is_null());
        assert!(row["values"].as_object().unwrap().is_empty());
        assert!(!denied.to_string().contains(&observations::task_ref(&task)));
    }
    assert!(observations::SyntheticReadScope::new(
        b"source",
        101,
        observations::SyntheticReadAccess::Available
    )
    .is_err());
    assert!(observations::SyntheticReadScope::new(
        b"source",
        0,
        observations::SyntheticReadAccess::Available
    )
    .is_err());
    let bounded = observations::SyntheticReadScope::new(
        b"source",
        1,
        observations::SyntheticReadAccess::Available,
    )
    .unwrap();
    let mut c = c;
    c.prepare(&f.prepared()).unwrap();
    let too_many = observation_json(c.observe_synthetic(&bounded));
    assert_eq!(
        too_many["observations"][0]["coverage"],
        "unavailable:select_smaller_scope"
    );
    assert_eq!(too_many["observations"][0]["values"], serde_json::json!({}));
    let other = Fixture::new();
    let other_policy = other.policy(true);
    let wrong_pair = observation_json(r.observe_synthetic(&bounded, Some(&other_policy)));
    assert_eq!(wrong_pair["observations"][0]["origin"], "unavailable");
    r.store.fail_at = Some("write");
    let state = r.store.state.clone();
    assert!(r.store.commit(state).is_err());
    assert_eq!(
        observation_json(r.observe_synthetic(&bounded, None))["observations"][0]["origin"],
        "unavailable"
    );
}
#[test]
fn observations_retention_hides_outcome_and_source_clock_never_creates_history() {
    let f = Fixture::new();
    let (mut p, _c, mut r, task, bytes) = f.journals();
    admitted(&mut p, &mut r, &task.caller, &bytes);
    let execution = r.start_execution(&p, &task).unwrap();
    r.complete(execution, Err(HandoffFailure::WorkerFailed))
        .unwrap();
    let partial = observation_scope(observations::SyntheticReadAccess::Partial);
    let value = observation_json(r.observe_synthetic(&partial, Some(&p)));
    assert_eq!(
        value["observations"][0]["values"]["result_evidence"]["failure_code"],
        "worker_failed"
    );
    assert!(value["observations"][0]["coverage"]
        .as_str()
        .unwrap()
        .starts_with("partial_"));
    let mut state = r.store.state.clone();
    state.tasks[0].retain_until = now().unwrap();
    r.store.commit(state).unwrap();
    let expired = observation_json(r.observe_synthetic(&partial, Some(&p)));
    let row = &expired["observations"][0];
    assert_eq!(
        row["values"]["result_evidence"]["availability"],
        "access_expired"
    );
    assert_eq!(
        row["values"]["result_evidence"]["reported_outcome"],
        "unknown"
    );
    assert!(row["values"]["result_evidence"]["failure_code"].is_null());
    assert!(row["values"]["timestamps"]["result_created_at"].is_null());
    assert_eq!(observations::timestamp(0).unwrap(), "1970-01-01T00:00:00Z");
    assert_eq!(
        observations::timestamp(951782400).unwrap(),
        "2000-02-29T00:00:00Z"
    );
    assert!(observations::timestamp(u64::MAX).is_none());
}
