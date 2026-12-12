use layr0_core::{
    auth::{SignedUcan, UcanToken},
    identity::SigningIdentity,
    message::envelope::{Envelope, MessageType},
};
use layr0_sdk::{
    handoff::*,
    permissions::{GrantSpec, PermissionPolicy},
    StandaloneAgent,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn context() -> HandoffContext {
    HandoffContext {
        objective: "Review the synthetic report".into(),
        progress: vec!["Seven tasks completed".into()],
        next_steps: vec!["Check the totals".into()],
    }
}
fn outcome() -> HandoffOutcome {
    HandoffOutcome {
        summary: "Totals checked: seven completed tasks".into(),
        next_steps: vec!["Prepare the next review".into()],
    }
}
struct Fixture {
    owner: SigningIdentity,
    caller: SigningIdentity,
    receiver: SigningIdentity,
    parent: SignedUcan,
}
impl Fixture {
    fn new() -> Self {
        let owner = SigningIdentity::generate();
        let caller = SigningIdentity::generate();
        let receiver = SigningIdentity::generate();
        let parent = GrantSpec {
            recipient: &caller.to_did_key(),
            resource: &receiver.to_did_key(),
            operation: HANDOFF_OPERATION,
            expires_at: now() + 600,
        }
        .issue(&owner)
        .unwrap();
        Self {
            owner,
            caller,
            receiver,
            parent,
        }
    }
    fn request(&self) -> PreparedHandoff {
        PreparedHandoff::new(
            &self.caller,
            &self.receiver.to_did_key(),
            &self.owner.to_did_key(),
            &self.parent,
            context(),
            now() + 100,
        )
        .unwrap()
    }
    fn policy(&self) -> PermissionPolicy {
        let mut p = PermissionPolicy::new(&self.receiver.to_did_key()).unwrap();
        p.trust_root(&self.owner.to_did_key()).unwrap();
        p
    }
    fn serve(&self, policy: &mut PermissionPolicy, bytes: &[u8]) -> Result<Vec<u8>, HandoffError> {
        HandoffReceiver::new(&self.receiver.to_did_key())
            .unwrap()
            .receive(policy, &self.caller.to_did_key(), bytes, |received| {
                assert_eq!(received, context());
                Ok(outcome())
            })
    }
}
fn change_body(bytes: &[u8], change: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut env = Envelope::from_cbor(bytes).unwrap();
    let mut body = serde_json::from_slice(&env.payload).unwrap();
    change(&mut body);
    env.payload = serde_json::to_vec(&body).unwrap();
    env.to_cbor().unwrap()
}

#[test]
fn explicit_state_handoff_returns_correlated_result_and_replay_is_denied() {
    let f = Fixture::new();
    let mut request = f.request();
    let mut policy = f.policy();
    let bytes = request.envelope_bytes().unwrap();
    let reply = f.serve(&mut policy, &bytes).unwrap();
    assert_eq!(
        request
            .accept_response(&f.receiver.to_did_key(), &reply)
            .unwrap(),
        HandoffResult::Completed { outcome: outcome() }
    );
    assert_eq!(request.state(), HandoffState::Completed);
    assert!(matches!(
        request.accept_response(&f.receiver.to_did_key(), &reply),
        Err(HandoffError::Terminal)
    ));
    assert!(f.serve(&mut policy, &bytes).is_err());
}
#[test]
fn denied_routes_unknown_fields_versions_and_trailing_data_never_run_work_or_consume_nonce() {
    let f = Fixture::new();
    let request = f.request();
    let bytes = request.envelope_bytes().unwrap();
    let mut policy = f.policy();
    let mut version = Envelope::from_cbor(&bytes).unwrap();
    version.version += 1;
    let mut kind = Envelope::from_cbor(&bytes).unwrap();
    kind.msg_type = MessageType::Invoke;
    let mut trailing = bytes.clone();
    trailing.push(0);
    let variants = vec![
        version.to_cbor().unwrap(),
        kind.to_cbor().unwrap(),
        trailing,
        change_body(&bytes, |b| b["operation"] = "/tasks/handoff/other".into()),
        change_body(&bytes, |b| b["unexpected"] = "hidden extra context".into()),
        change_body(&bytes, |b| b["context"]["owner"] = "not shared".into()),
        change_body(&bytes, |b| b["resource"] = f.caller.to_did_key().into()),
        change_body(&bytes, |b| b["expires_at"] = (now() + 200).into()),
        change_body(&bytes, |b| b["expires_at"] = now().into()),
    ];
    for bad in variants {
        assert!(HandoffReceiver::new(&f.receiver.to_did_key())
            .unwrap()
            .receive(&mut policy, &f.caller.to_did_key(), &bad, |_| panic!(
                "denied input reached work"
            ))
            .is_err());
    }
    assert!(f.serve(&mut policy, &bytes).is_ok());
}
#[test]
fn default_deny_wrong_authenticated_sender_and_revoked_parent_do_not_run_callback() {
    let f = Fixture::new();
    let bytes = f.request().envelope_bytes().unwrap();
    let handler = HandoffReceiver::new(&f.receiver.to_did_key()).unwrap();
    let mut deny = PermissionPolicy::new(&f.receiver.to_did_key()).unwrap();
    assert!(handler
        .receive(&mut deny, &f.caller.to_did_key(), &bytes, |_| panic!(
            "no roots"
        ))
        .is_err());
    let mut policy = f.policy();
    assert!(handler
        .receive(&mut policy, &f.owner.to_did_key(), &bytes, |_| panic!(
            "wrong peer"
        ))
        .is_err());
    policy.revoke(&f.parent).unwrap();
    assert!(handler
        .receive(&mut policy, &f.caller.to_did_key(), &bytes, |_| panic!(
            "revoked parent"
        ))
        .is_err());
}
#[test]
fn policy_receiver_mismatch_denies_even_a_valid_other_audience_chain_without_consumption() {
    let f = Fixture::new();
    let other = SigningIdentity::generate();
    let mut policy = PermissionPolicy::new(&other.to_did_key()).unwrap();
    policy.trust_root(&f.owner.to_did_key()).unwrap();
    let mut env = Envelope::from_cbor(&f.request().envelope_bytes().unwrap()).unwrap();
    let leaf = UcanToken {
        iss: f.caller.to_did_key(),
        aud: other.to_did_key(),
        sub: f.receiver.to_did_key(),
        cmd: HANDOFF_OPERATION.into(),
        exp: now() + 100,
        nonce: vec![71; 32],
        pol: vec![],
        prf: vec![],
    }
    .sign(&f.caller)
    .unwrap();
    let mut proof = vec![];
    ciborium::into_writer(&vec![f.parent.to_bytes(), leaf.to_bytes()], &mut proof).unwrap();
    env.ucan_proof = Some(proof);
    assert!(HandoffReceiver::new(&f.receiver.to_did_key())
        .unwrap()
        .receive(
            &mut policy,
            &f.caller.to_did_key(),
            &env.to_cbor().unwrap(),
            |_| panic!("wrong local receiver")
        )
        .is_err());
    assert!(policy
        .authorize(
            &env,
            &f.caller.to_did_key(),
            &f.receiver.to_did_key(),
            HANDOFF_OPERATION
        )
        .is_ok());
}
#[test]
fn mismatched_responses_remain_pending_and_one_valid_result_can_still_complete() {
    let f = Fixture::new();
    let mut request = f.request();
    let reply = f
        .serve(&mut f.policy(), &request.envelope_bytes().unwrap())
        .unwrap();
    assert!(request
        .accept_response(&f.owner.to_did_key(), &reply)
        .is_err());
    let mut wrong_id = Envelope::from_cbor(&reply).unwrap();
    wrong_id.correlation_id[0] ^= 1;
    let mut wrong_type = Envelope::from_cbor(&reply).unwrap();
    wrong_type.msg_type = MessageType::TaskStatus;
    let mut with_proof = Envelope::from_cbor(&reply).unwrap();
    with_proof.ucan_proof = Some(vec![]);
    for bad in [
        wrong_id.to_cbor().unwrap(),
        wrong_type.to_cbor().unwrap(),
        with_proof.to_cbor().unwrap(),
        change_body(&reply, |b| b["receiver"] = f.owner.to_did_key().into()),
        change_body(&reply, |b| b["result"]["extra"] = "unknown".into()),
    ] {
        assert!(request
            .accept_response(&f.receiver.to_did_key(), &bad)
            .is_err());
        assert_eq!(request.state(), HandoffState::Pending);
    }
    assert!(request
        .accept_response(&f.receiver.to_did_key(), &reply)
        .is_ok());
}
#[test]
fn callback_failure_and_oversized_escaped_output_return_bounded_authenticated_failed_results() {
    let f = Fixture::new();
    let handler = HandoffReceiver::new(&f.receiver.to_did_key()).unwrap();
    for oversized in [false, true] {
        let mut request = f.request();
        let mut policy = f.policy();
        let reply = handler
            .receive(
                &mut policy,
                &f.caller.to_did_key(),
                &request.envelope_bytes().unwrap(),
                |_| {
                    if oversized {
                        Ok(HandoffOutcome {
                            summary: "valid summary".into(),
                            next_steps: vec!["\"".repeat(2048); 16],
                        })
                    } else {
                        Err(HandoffFailure::WorkerFailed)
                    }
                },
            )
            .unwrap();
        assert!(reply.len() < 2048);
        assert_eq!(
            request
                .accept_response(&f.receiver.to_did_key(), &reply)
                .unwrap(),
            HandoffResult::Failed {
                code: if oversized {
                    HandoffFailure::InvalidOutput
                } else {
                    HandoffFailure::WorkerFailed
                }
            }
        );
        assert_eq!(request.state(), HandoffState::Failed);
    }
}
#[test]
fn input_bounds_scope_and_deadlines_are_explicit() {
    let f = Fixture::new();
    let mut oversized = context();
    oversized.next_steps = vec!["a".into(); 17];
    assert!(PreparedHandoff::new(
        &f.caller,
        &f.receiver.to_did_key(),
        &f.owner.to_did_key(),
        &f.parent,
        oversized,
        now() + 100
    )
    .is_err());
    for expiry in [now(), now() + 600] {
        assert!(PreparedHandoff::new(
            &f.caller,
            &f.receiver.to_did_key(),
            &f.owner.to_did_key(),
            &f.parent,
            context(),
            expiry
        )
        .is_err());
    }
    let grant = GrantSpec {
        recipient: &f.caller.to_did_key(),
        resource: &f.receiver.to_did_key(),
        operation: "/tasks/handoffx",
        expires_at: now() + 600,
    }
    .issue(&f.owner)
    .unwrap();
    assert!(PreparedHandoff::new(
        &f.caller,
        &f.receiver.to_did_key(),
        &f.owner.to_did_key(),
        &grant,
        context(),
        now() + 100
    )
    .is_err());
    assert!(PreparedHandoff::new(
        &f.caller,
        &f.receiver.to_did_key(),
        &f.receiver.to_did_key(),
        &f.parent,
        context(),
        now() + 100
    )
    .is_err());
}
#[test]
fn local_abandonment_does_not_claim_remote_cancellation() {
    let f = Fixture::new();
    let mut request = f.request();
    let bytes = request.envelope_bytes().unwrap();
    request.abandon().unwrap();
    assert_eq!(request.state(), HandoffState::Abandoned);
    let reply = f.serve(&mut f.policy(), &bytes).unwrap();
    assert!(matches!(
        request.accept_response(&f.receiver.to_did_key(), &reply),
        Err(HandoffError::Terminal)
    ));
}

#[tokio::test]
async fn actual_encrypted_udp_handoff_moves_state_and_returns_continuation_without_human_copy() {
    let f = Fixture::new();
    let mut caller = StandaloneAgent::new(&f.caller, "127.0.0.1:0")
        .await
        .expect("loopback required, never skip");
    let mut receiver = StandaloneAgent::new(&f.receiver, "127.0.0.1:0")
        .await
        .expect("loopback required, never skip");
    let receiver_peer = caller
        .add_peer(receiver.dh_public_key(), receiver.local_addr().unwrap())
        .unwrap();
    let caller_peer = receiver
        .add_peer(caller.dh_public_key(), caller.local_addr().unwrap())
        .unwrap();
    use layr0_core::session_manager::{decode_setup_payload, SetupRole};
    let alice = caller.session_manager();
    let bob = receiver.session_manager();
    let alice_index = alice.receiver_index_for_peer(receiver_peer).unwrap();
    let bob_index = bob.receiver_index_for_peer(caller_peer).unwrap();
    let alice_eph =
        decode_setup_payload(&alice.session_setup_payload(receiver_peer).unwrap()).unwrap();
    let offer = alice
        .session_setup_mac(receiver_peer, SetupRole::Initiator, alice_index.0)
        .unwrap();
    bob.accept_peer_setup(
        caller_peer,
        SetupRole::Initiator,
        alice_eph,
        alice_index,
        &offer,
    )
    .unwrap();
    let bob_eph = decode_setup_payload(&bob.session_setup_payload(caller_peer).unwrap()).unwrap();
    let response = bob
        .session_setup_mac(caller_peer, SetupRole::Responder, bob_index.0)
        .unwrap();
    alice
        .accept_peer_setup(
            receiver_peer,
            SetupRole::Responder,
            bob_eph,
            bob_index,
            &response,
        )
        .unwrap();
    let mut request = f.request();
    caller
        .send(receiver_peer, &request.envelope_bytes().unwrap())
        .await
        .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.peer_id, caller_peer);
    let reply = f.serve(&mut f.policy(), &received.payload).unwrap();
    receiver.send(caller_peer, &reply).await.unwrap();
    let returned = tokio::time::timeout(Duration::from_secs(2), caller.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(returned.peer_id, receiver_peer);
    assert_eq!(
        request
            .accept_response(&f.receiver.to_did_key(), &returned.payload)
            .unwrap(),
        HandoffResult::Completed { outcome: outcome() }
    );
}

#[cfg(unix)]
#[test]
fn handoff_callback_crash_child() {
    use std::io::Write;
    let Ok(directory) = std::env::var("LAYR0_SYNTHETIC_HANDOFF_CRASH_DIR") else {
        return;
    };
    let receiver = std::env::var("LAYR0_SYNTHETIC_HANDOFF_RECEIVER").unwrap();
    let caller = std::env::var("LAYR0_SYNTHETIC_HANDOFF_CALLER").unwrap();
    let authority = std::env::var("LAYR0_SYNTHETIC_HANDOFF_AUTHORITY").unwrap();
    let bytes = hex::decode(std::env::var("LAYR0_SYNTHETIC_HANDOFF_REQUEST").unwrap()).unwrap();
    let path = std::path::Path::new(&directory);
    let mut policy = PermissionPolicy::create_persistent(&receiver, path.join("store")).unwrap();
    policy.trust_root(&authority).unwrap();
    let _ = HandoffReceiver::new(&receiver)
        .unwrap()
        .receive(&mut policy, &caller, &bytes, |_| {
            let mut marker = std::fs::File::create(path.join("work-entered")).unwrap();
            marker.write_all(b"synthetic work entered once").unwrap();
            marker.sync_all().unwrap();
            std::process::exit(71);
        });
    panic!("callback was not entered");
}

#[cfg(unix)]
#[test]
fn crash_inside_handoff_work_consumes_permission_before_response_and_survives_restart() {
    let f = Fixture::new();
    let request = f.request();
    let bytes = request.envelope_bytes().unwrap();
    let path = std::env::temp_dir().join(format!("layr0-handoff-crash-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&path).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "handoff_callback_crash_child", "--nocapture"])
        .env("LAYR0_SYNTHETIC_HANDOFF_CRASH_DIR", &path)
        .env("LAYR0_SYNTHETIC_HANDOFF_RECEIVER", f.receiver.to_did_key())
        .env("LAYR0_SYNTHETIC_HANDOFF_CALLER", f.caller.to_did_key())
        .env("LAYR0_SYNTHETIC_HANDOFF_AUTHORITY", f.owner.to_did_key())
        .env("LAYR0_SYNTHETIC_HANDOFF_REQUEST", hex::encode(&bytes))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(71));
    assert_eq!(
        std::fs::read(path.join("work-entered")).unwrap(),
        b"synthetic work entered once"
    );
    assert!(
        PermissionPolicy::open_persistent(&f.receiver.to_did_key(), path.join("store")).is_err()
    );
    std::fs::remove_file(path.join("store/writer.lock")).unwrap();
    let mut policy =
        PermissionPolicy::open_persistent(&f.receiver.to_did_key(), path.join("store")).unwrap();
    policy.trust_root(&f.owner.to_did_key()).unwrap();
    let denied = HandoffReceiver::new(&f.receiver.to_did_key())
        .unwrap()
        .receive(&mut policy, &f.caller.to_did_key(), &bytes, |_| {
            panic!("replayed work must not run")
        });
    assert!(matches!(
        denied,
        Err(HandoffError::Permission(
            layr0_sdk::permissions::PermissionError::Replay
        ))
    ));
    assert!(f
        .serve(&mut policy, &f.request().envelope_bytes().unwrap())
        .is_ok());
    policy.revoke(&f.parent).unwrap();
    drop(policy);
    let mut policy =
        PermissionPolicy::open_persistent(&f.receiver.to_did_key(), path.join("store")).unwrap();
    policy.trust_root(&f.owner.to_did_key()).unwrap();
    assert!(f
        .serve(&mut policy, &f.request().envelope_bytes().unwrap())
        .is_err());
    drop(policy);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn broader_authority_scope_can_handoff_but_narrower_leaf_cannot_authorize_parent_operation() {
    let mut f = Fixture::new();
    f.parent = GrantSpec {
        recipient: &f.caller.to_did_key(),
        resource: &f.receiver.to_did_key(),
        operation: "/tasks",
        expires_at: now() + 600,
    }
    .issue(&f.owner)
    .unwrap();
    let bytes = f.request().envelope_bytes().unwrap();
    let mut env = Envelope::from_cbor(&bytes).unwrap();
    let raw: Vec<Vec<u8>> =
        ciborium::from_reader(env.ucan_proof.as_ref().unwrap().as_slice()).unwrap();
    let mut leaf = SignedUcan::from_bytes(&raw[1]).unwrap().token().clone();
    leaf.cmd = "/tasks/handoff/subtask".into();
    let leaf = leaf.sign(&f.caller).unwrap();
    let mut proof = vec![];
    ciborium::into_writer(&vec![f.parent.to_bytes(), leaf.to_bytes()], &mut proof).unwrap();
    env.ucan_proof = Some(proof);
    let mut policy = f.policy();
    assert!(HandoffReceiver::new(&f.receiver.to_did_key())
        .unwrap()
        .receive(
            &mut policy,
            &f.caller.to_did_key(),
            &env.to_cbor().unwrap(),
            |_| panic!("narrow leaf cannot widen to handoff parent")
        )
        .is_err());
    assert!(f.serve(&mut policy, &bytes).is_ok());
}

#[test]
fn receiver_accepts_request_deadline_shorter_than_signed_leaf() {
    let f = Fixture::new();
    let request = f.request();
    let mut env = Envelope::from_cbor(&request.envelope_bytes().unwrap()).unwrap();
    let raw: Vec<Vec<u8>> =
        ciborium::from_reader(env.ucan_proof.as_ref().unwrap().as_slice()).unwrap();
    let mut leaf = SignedUcan::from_bytes(&raw[1]).unwrap().token().clone();
    leaf.exp = now() + 200;
    let leaf = leaf.sign(&f.caller).unwrap();
    let mut proof = vec![];
    ciborium::into_writer(&vec![f.parent.to_bytes(), leaf.to_bytes()], &mut proof).unwrap();
    env.ucan_proof = Some(proof);
    assert!(f.serve(&mut f.policy(), &env.to_cbor().unwrap()).is_ok());
}

#[cfg(unix)]
#[test]
fn handoff_storage_failure_prevents_callback_and_poisoned_policy_never_falls_back() {
    let f = Fixture::new();
    let path = std::env::temp_dir().join(format!("layr0-handoff-fault-{}", uuid::Uuid::new_v4()));
    let mut policy = PermissionPolicy::create_persistent(&f.receiver.to_did_key(), &path).unwrap();
    policy.trust_root(&f.owner.to_did_key()).unwrap();
    std::fs::create_dir(path.join("permissions.pending")).unwrap();
    let handler = HandoffReceiver::new(&f.receiver.to_did_key()).unwrap();
    let bytes = f.request().envelope_bytes().unwrap();
    assert!(handler
        .receive(&mut policy, &f.caller.to_did_key(), &bytes, |_| panic!(
            "failed storage reached callback"
        ))
        .is_err());
    std::fs::remove_dir(path.join("permissions.pending")).unwrap();
    assert!(handler
        .receive(
            &mut policy,
            &f.caller.to_did_key(),
            &f.request().envelope_bytes().unwrap(),
            |_| panic!("poisoned store fell back")
        )
        .is_err());
    drop(policy);
    let mut policy = PermissionPolicy::open_persistent(&f.receiver.to_did_key(), &path).unwrap();
    policy.trust_root(&f.owner.to_did_key()).unwrap();
    assert!(f.serve(&mut policy, &bytes).is_ok());
    drop(policy);
    std::fs::remove_dir_all(path).unwrap();
}
