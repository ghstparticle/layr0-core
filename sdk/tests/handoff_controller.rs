#![cfg(unix)]
use layr0_core::identity::SigningIdentity;
use layr0_sdk::{
    handoff::{
        controller::HandoffController,
        durable::{DurableCaller, DurableReceiver, DurableState},
        HandoffContext, HandoffOutcome, HANDOFF_OPERATION,
    },
    permissions::{GrantSpec, PermissionPolicy},
};
use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn context() -> HandoffContext {
    HandoffContext {
        objective: "Selected synthetic message".into(),
        progress: vec![],
        next_steps: vec!["Return a bounded result".into()],
    }
}
struct Fixture {
    path: PathBuf,
    caller: SigningIdentity,
    receiver: SigningIdentity,
    authority: SigningIdentity,
}
impl Fixture {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("layr0-native-contract-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        Self {
            path,
            caller: SigningIdentity::generate(),
            receiver: SigningIdentity::generate(),
            authority: SigningIdentity::generate(),
        }
    }
    fn controller(&self) -> HandoffController<'_> {
        HandoffController::new(
            &self.caller,
            DurableCaller::create(&self.caller.to_did_key(), self.path.join("caller")).unwrap(),
        )
        .unwrap()
    }
    fn grant(&self) -> layr0_core::auth::SignedUcan {
        GrantSpec {
            recipient: &self.caller.to_did_key(),
            resource: &self.receiver.to_did_key(),
            operation: HANDOFF_OPERATION,
            expires_at: now() + 250,
        }
        .issue(&self.authority)
        .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn native_handles_are_owner_bound_and_reviews_are_exact_and_single_use() {
    let f = Fixture::new();
    let mut host = f.controller();
    let owner = host.attach_authenticated_owner().unwrap();
    let stranger = host.attach_authenticated_owner().unwrap();
    let (route, summary) = host
        .select_existing_grant(
            &owner,
            &f.authority.to_did_key(),
            &f.receiver.to_did_key(),
            f.grant(),
            1,
        )
        .unwrap();
    assert_eq!(summary.operation, HANDOFF_OPERATION);
    assert_eq!(summary.resource, f.receiver.to_did_key());
    assert!(host
        .review(&stranger, &route, context(), now() + 120)
        .is_err());
    let (review, _) = host.review(&owner, &route, context(), now() + 120).unwrap();
    assert!(host.approve(&stranger, &review).is_err());
    let task = host.approve(&owner, &review).unwrap();
    assert!(host.approve(&owner, &review).is_err());
    assert!(host.take_first_send(&stranger, &task).is_err());
    let (identity, bytes) = host.take_first_send(&owner, &task).unwrap();
    assert!(host.take_first_send(&owner, &task).is_err());
    assert_eq!(
        host.state(&owner, &task).unwrap(),
        DurableState::SendAttempted
    );
    let mut policy =
        PermissionPolicy::create_persistent(&f.receiver.to_did_key(), f.path.join("policy"))
            .unwrap();
    policy.trust_root(&f.authority.to_did_key()).unwrap();
    let mut receiver = DurableReceiver::create(&policy, f.path.join("receiver")).unwrap();
    let ticket = receiver.reserve(&policy, &identity.caller, &bytes).unwrap();
    receiver.admit(&mut policy, ticket).unwrap();
    let (_, query) = host.recovery_query(&owner, &task).unwrap();
    let status = receiver.recover(&identity.caller, &query).unwrap();
    assert!(host
        .accept_status(&stranger, &task, &identity.receiver, &status)
        .is_err());
    assert_eq!(
        host.accept_status(&owner, &task, &identity.receiver, &status)
            .unwrap(),
        DurableState::Accepted
    );
    let execution = receiver.start_execution(&policy, &identity).unwrap();
    assert_eq!(execution.context(), &context());
    let result = receiver
        .complete(
            execution,
            Ok(HandoffOutcome {
                summary: "Synthetic receipt".into(),
                next_steps: vec![],
            }),
        )
        .unwrap();
    assert!(host
        .accept_result(&stranger, &task, &identity.receiver, &result)
        .is_err());
    assert!(host
        .accept_result(&owner, &task, &identity.caller, &result)
        .is_err());
    host.accept_result(&owner, &task, &identity.receiver, &result)
        .unwrap();
    host.disable_route(&owner, &route).unwrap();
    assert!(host.retained_result(&owner, &task).unwrap().is_some());
    let (_, receipt) = host.delivery_receipt(&owner, &task).unwrap();
    let confirmation = receiver.recover(&identity.caller, &receipt).unwrap();
    assert!(host
        .accept_delivery(&owner, &task, &identity.caller, &confirmation)
        .is_err());
    host.accept_delivery(&owner, &task, &identity.receiver, &confirmation)
        .unwrap();
    assert_eq!(host.state(&owner, &task).unwrap(), DurableState::Delivered);
    assert_eq!(receiver.state(&identity).unwrap(), DurableState::Delivered);
}

#[test]
fn local_disable_blocks_queued_send_and_never_claims_receiver_revocation() {
    let f = Fixture::new();
    let mut host = f.controller();
    let owner = host.attach_authenticated_owner().unwrap();
    let (route, _) = host
        .select_existing_grant(
            &owner,
            &f.authority.to_did_key(),
            &f.receiver.to_did_key(),
            f.grant(),
            1,
        )
        .unwrap();
    let (review, _) = host.review(&owner, &route, context(), now() + 120).unwrap();
    let task = host.approve(&owner, &review).unwrap();
    host.disable_route(&owner, &route).unwrap();
    assert!(host.take_first_send(&owner, &task).is_err());
    assert_eq!(host.state(&owner, &task).unwrap(), DurableState::Prepared);
    assert!(host.review(&owner, &route, context(), now() + 120).is_err());
}

#[test]
fn restart_recovery_has_new_handles_and_never_retries_uncertain_execution() {
    let f = Fixture::new();
    let mut host = f.controller();
    let owner = host.attach_authenticated_owner().unwrap();
    let (route, _) = host
        .select_existing_grant(
            &owner,
            &f.authority.to_did_key(),
            &f.receiver.to_did_key(),
            f.grant(),
            1,
        )
        .unwrap();
    let (review, _) = host.review(&owner, &route, context(), now() + 120).unwrap();
    let task = host.approve(&owner, &review).unwrap();
    host.take_first_send(&owner, &task).unwrap();
    drop(host);
    let journal = DurableCaller::open(&f.caller.to_did_key(), f.path.join("caller")).unwrap();
    let mut host = HandoffController::new(&f.caller, journal).unwrap();
    assert!(host.state(&owner, &task).is_err());
    let fresh = host.attach_authenticated_owner().unwrap();
    let tasks = host.recover_tasks(&fresh).unwrap();
    assert_eq!(tasks.len(), 1);
    assert_eq!(host.recover_tasks(&fresh).unwrap().len(), 1);
    assert_eq!(
        host.state(&fresh, &tasks[0]).unwrap(),
        DurableState::SendAttempted
    );
    assert!(host.take_first_send(&fresh, &tasks[0]).is_err());
    assert!(host.recovery_query(&fresh, &tasks[0]).is_ok());
    host.close_session(&fresh).unwrap();
    assert!(host.recovery_query(&fresh, &tasks[0]).is_err());
}

#[test]
fn wrong_grant_signer_owner_scope_deadline_and_generation_fail_closed() {
    let f = Fixture::new();
    let stranger = SigningIdentity::generate();
    let journal =
        DurableCaller::create(&stranger.to_did_key(), f.path.join("wrong-owner")).unwrap();
    assert!(HandoffController::new(&f.caller, journal).is_err());
    let mut host = f.controller();
    let owner = host.attach_authenticated_owner().unwrap();
    assert!(host
        .select_existing_grant(
            &owner,
            &stranger.to_did_key(),
            &f.receiver.to_did_key(),
            f.grant(),
            1
        )
        .is_err());
    assert!(host
        .select_existing_grant(
            &owner,
            &f.authority.to_did_key(),
            &stranger.to_did_key(),
            f.grant(),
            1
        )
        .is_err());
    assert!(host
        .select_existing_grant(
            &owner,
            &f.authority.to_did_key(),
            &f.receiver.to_did_key(),
            f.grant(),
            0
        )
        .is_err());
    let (route, _) = host
        .select_existing_grant(
            &owner,
            &f.authority.to_did_key(),
            &f.receiver.to_did_key(),
            f.grant(),
            1,
        )
        .unwrap();
    assert!(host.review(&owner, &route, context(), now()).is_err());
    assert!(host.review(&owner, &route, context(), now() + 301).is_err());
    assert!(host.review(&owner, &route, context(), now() + 260).is_err());
    let mut oversized = context();
    oversized.objective = "x".repeat(2049);
    assert!(host.review(&owner, &route, oversized, now() + 100).is_err());
    let (review, _) = host.review(&owner, &route, context(), now() + 100).unwrap();
    host.disable_route(&owner, &route).unwrap();
    assert!(host.approve(&owner, &review).is_err());
}
