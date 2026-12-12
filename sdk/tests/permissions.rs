use layr0_core::auth::{OversightAction, SignedUcan, UcanToken};
use layr0_core::identity::SigningIdentity;
use layr0_core::message::envelope::{Envelope, MessageType};
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::SessionManager;
use layr0_core::types::OversightMode;
use layr0_sdk::permissions::{GrantSpec, PermissionError, PermissionPolicy};
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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
            operation: "/reports/read",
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
    fn policy(&self) -> PermissionPolicy {
        let mut policy = PermissionPolicy::new(&self.receiver.to_did_key()).unwrap();
        policy.trust_root(&self.owner.to_did_key()).unwrap();
        policy
    }
    fn leaf(&self, nonce: u8) -> SignedUcan {
        self.leaf_for(&self.caller, nonce)
    }
    fn leaf_for(&self, caller: &SigningIdentity, nonce: u8) -> SignedUcan {
        UcanToken {
            iss: caller.to_did_key(),
            aud: self.receiver.to_did_key(),
            sub: self.receiver.to_did_key(),
            cmd: "/reports/read/weekly".into(),
            exp: now() + 100,
            nonce: vec![nonce; 32],
            pol: vec![],
            prf: vec![],
        }
        .sign(caller)
        .unwrap()
    }
    fn authorize(
        &self,
        policy: &mut PermissionPolicy,
        env: &Envelope,
    ) -> Result<layr0_sdk::permissions::PermissionSummary, PermissionError> {
        policy.authorize(
            env,
            &self.caller.to_did_key(),
            &self.receiver.to_did_key(),
            "/reports/read/weekly",
        )
    }
    fn envelope(&self, nonce: u8) -> Envelope {
        envelope(&[self.parent.clone(), self.leaf(nonce)])
    }
}
fn envelope(chain: &[SignedUcan]) -> Envelope {
    let raw: Vec<_> = chain.iter().map(|s| s.to_bytes().to_vec()).collect();
    let mut proof = vec![];
    ciborium::into_writer(&raw, &mut proof).unwrap();
    Envelope {
        version: Envelope::CURRENT_VERSION,
        msg_type: MessageType::Invoke,
        correlation_id: [0; 16],
        timestamp: now(),
        payload: b"synthetic report request".to_vec(),
        ucan_proof: Some(proof),
    }
}

#[test]
fn no_proof_no_roots_wrong_sender_resource_operation_or_audience_deny() {
    let f = Fixture::new();
    let mut policy = f.policy();
    let mut env = f.envelope(1);
    env.ucan_proof = None;
    assert!(f.authorize(&mut policy, &env).is_err());
    let mut deny = PermissionPolicy::new(&f.receiver.to_did_key()).unwrap();
    assert!(f.authorize(&mut deny, &f.envelope(1)).is_err());
    let stranger = SigningIdentity::generate().to_did_key();
    assert!(matches!(
        policy.authorize(
            &f.envelope(1),
            &stranger,
            &f.receiver.to_did_key(),
            "/reports/read/weekly"
        ),
        Err(PermissionError::Sender)
    ));
    assert!(policy
        .authorize(
            &f.envelope(1),
            &f.caller.to_did_key(),
            &stranger,
            "/reports/read/weekly"
        )
        .is_err());
    assert!(matches!(
        policy.authorize(
            &f.envelope(1),
            &f.caller.to_did_key(),
            &f.receiver.to_did_key(),
            "/reports/write"
        ),
        Err(PermissionError::Operation)
    ));
    let mut leaf = f.leaf(1).token().clone();
    leaf.aud = stranger;
    assert!(f
        .authorize(
            &mut policy,
            &envelope(&[f.parent.clone(), leaf.sign(&f.caller).unwrap()])
        )
        .is_err());
    // Earlier rejections must not consume the valid invocation.
    assert!(f.authorize(&mut policy, &f.envelope(1)).is_ok());
}

#[test]
fn invocation_replay_denied_but_parent_grant_reusable_and_receipt_clear() {
    let f = Fixture::new();
    let mut policy = f.policy();
    let env = f.envelope(1);
    let summary = f.authorize(&mut policy, &env).unwrap();
    let text = summary.to_string();
    assert!(text.contains("/reports/read/weekly"));
    assert!(text.contains(&f.receiver.to_did_key()));
    assert!(text.contains("0/0"));
    let json = serde_json::to_value(summary).unwrap();
    assert_eq!(json["caller"], f.caller.to_did_key());
    assert_eq!(json["authority"], f.owner.to_did_key());
    assert!(json.get("owner_email").is_none());
    assert!(matches!(
        f.authorize(&mut policy, &env),
        Err(PermissionError::Replay)
    ));
    assert!(f.authorize(&mut policy, &f.envelope(2)).is_ok());
}

#[test]
fn additional_delegation_requires_explicit_receiver_opt_in() {
    let f = Fixture::new();
    let delegate = SigningIdentity::generate();
    let middle = GrantSpec {
        recipient: &delegate.to_did_key(),
        resource: &f.receiver.to_did_key(),
        operation: "/reports/read/weekly",
        expires_at: now() + 200,
    }
    .issue(&f.caller)
    .unwrap();
    let env = envelope(&[f.parent.clone(), middle, f.leaf_for(&delegate, 1)]);
    let mut policy = f.policy();
    assert!(matches!(
        policy.authorize(
            &env,
            &delegate.to_did_key(),
            &f.receiver.to_did_key(),
            "/reports/read/weekly"
        ),
        Err(PermissionError::Delegation)
    ));
    policy.set_delegation_limit(1).unwrap();
    let summary = policy
        .authorize(
            &env,
            &delegate.to_did_key(),
            &f.receiver.to_did_key(),
            "/reports/read/weekly",
        )
        .unwrap();
    assert_eq!(summary.delegations_used, 1);
}

#[test]
fn revoke_ancestor_blocks_new_leaves_and_restore_carries_local_decision() {
    let f = Fixture::new();
    let mut policy = f.policy();
    assert!(f.authorize(&mut policy, &f.envelope(1)).is_ok());
    let revocation = policy.revoke(&f.parent).unwrap();
    assert!(matches!(
        f.authorize(&mut policy, &f.envelope(2)),
        Err(PermissionError::Revoked)
    ));
    let mut restarted = f.policy();
    restarted.restore_revocation(revocation).unwrap();
    assert!(matches!(
        f.authorize(&mut restarted, &f.envelope(3)),
        Err(PermissionError::Revoked)
    ));
    // Revocation is local, not a fictional broadcast or an OIDC logout.
    assert!(f.authorize(&mut f.policy(), &f.envelope(4)).is_ok());
    let mut removed = f.policy();
    assert!(removed.remove_root(&f.owner.to_did_key()));
    assert!(f.authorize(&mut removed, &f.envelope(5)).is_err());
}

#[test]
fn protected_expiry_is_exact_and_reserved_constraints_cannot_be_ignored() {
    let f = Fixture::new();
    let mut policy = f.policy();
    let mut leaf = f.leaf(1).token().clone();
    leaf.exp = now() - 1;
    assert!(matches!(
        f.authorize(
            &mut policy,
            &envelope(&[f.parent.clone(), leaf.sign(&f.caller).unwrap()])
        ),
        Err(PermissionError::Expired)
    ));
    leaf = f.leaf(2).token().clone();
    leaf.pol = vec!["human-approved".into()];
    assert!(f
        .authorize(
            &mut policy,
            &envelope(&[f.parent.clone(), leaf.sign(&f.caller).unwrap()])
        )
        .is_err());
    leaf = f.leaf(3).token().clone();
    leaf.nonce = vec![];
    assert!(f
        .authorize(
            &mut policy,
            &envelope(&[f.parent.clone(), leaf.sign(&f.caller).unwrap()])
        )
        .is_err());
    assert!(GrantSpec {
        recipient: &f.caller.to_did_key(),
        resource: &f.receiver.to_did_key(),
        operation: "/",
        expires_at: now() + 30
    }
    .issue(&f.owner)
    .is_err());
}

#[test]
fn encrypted_transport_and_protected_dispatch_work_without_oidc() {
    let f = Fixture::new();
    let mut policy = f.policy();
    let alice_key = f.caller.derive_dh_keypair();
    let bob_key = f.receiver.derive_dh_keypair();
    let alice_pub = *alice_key.public_key();
    let bob_pub = *bob_key.public_key();
    let alice = SessionManager::new(alice_key);
    let bob = SessionManager::new(bob_key);
    alice
        .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
        .unwrap();
    bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
        .unwrap();
    alice
        .set_peer_receiver_index(PeerId(1), bob.receiver_index_for_peer(PeerId(0)).unwrap())
        .unwrap();
    bob.set_peer_receiver_index(PeerId(0), alice.receiver_index_for_peer(PeerId(1)).unwrap())
        .unwrap();
    // Complete the authenticated ephemeral handshake before protected traffic.
    use layr0_core::session_manager::{decode_setup_payload, SetupRole};
    let alice_index = alice.receiver_index_for_peer(PeerId(1)).unwrap();
    let bob_index = bob.receiver_index_for_peer(PeerId(0)).unwrap();
    let alice_eph = decode_setup_payload(&alice.session_setup_payload(PeerId(1)).unwrap()).unwrap();
    let offer = alice
        .session_setup_mac(PeerId(1), SetupRole::Initiator, alice_index.0)
        .unwrap();
    assert!(!bob.verify_session_setup_mac(
        PeerId(0),
        SetupRole::Responder,
        alice_index.0,
        &alice_eph,
        &offer,
    ));
    bob.accept_peer_setup(
        PeerId(0),
        SetupRole::Initiator,
        alice_eph,
        alice_index,
        &offer,
    )
    .unwrap();
    let bob_eph = decode_setup_payload(&bob.session_setup_payload(PeerId(0)).unwrap()).unwrap();
    let response = bob
        .session_setup_mac(PeerId(0), SetupRole::Responder, bob_index.0)
        .unwrap();
    alice
        .accept_peer_setup(
            PeerId(1),
            SetupRole::Responder,
            bob_eph,
            bob_index,
            &response,
        )
        .unwrap();
    let plaintext = f.envelope(1).to_cbor().unwrap();
    let packet = alice.prepare_outbound(PeerId(1), &plaintext).unwrap();
    assert!(!packet
        .as_bytes()
        .windows(b"synthetic report request".len())
        .any(|w| w == b"synthetic report request"));
    let (peer, decrypted, oversight) = bob.process_inbound(packet.as_bytes()).unwrap();
    assert_eq!(peer, PeerId(0));
    assert_eq!(oversight, OversightAction::Allow);
    assert_eq!(decrypted, plaintext);
    let env = Envelope::from_cbor(&decrypted).unwrap();
    // This DID comes from the authenticated peer-slot mapping, not plaintext.
    assert!(f.authorize(&mut policy, &env).is_ok());
    assert!(bob.process_inbound(packet.as_bytes()).is_err());
    let mut tampered = alice
        .prepare_outbound(PeerId(1), &plaintext)
        .unwrap()
        .as_bytes()
        .to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(bob.process_inbound(&tampered).is_err());
    bob.update_oversight_mode(PeerId(0), OversightMode::Blocked)
        .unwrap();
    let blocked = alice.prepare_outbound(PeerId(1), &plaintext).unwrap();
    let (_, data, action) = bob.process_inbound(blocked.as_bytes()).unwrap();
    assert_eq!(action, OversightAction::Drop);
    assert!(data.is_empty());
}

#[test]
fn malformed_oversized_trailing_and_overdeep_proofs_fail_closed() {
    let f = Fixture::new();
    let mut policy = f.policy();
    for bad in [vec![], vec![0xff], vec![0; 65_537]] {
        let mut env = f.envelope(1);
        env.ucan_proof = Some(bad);
        assert!(f.authorize(&mut policy, &env).is_err());
    }
    let mut trailing = f.envelope(1);
    trailing.ucan_proof.as_mut().unwrap().push(0);
    assert!(f.authorize(&mut policy, &trailing).is_err());
    let overdeep = envelope(&vec![f.parent.clone(); 17]);
    assert!(f.authorize(&mut policy, &overdeep).is_err());
    assert!(f.authorize(&mut policy, &f.envelope(1)).is_ok());
}

#[test]
fn unsupported_version_denies_before_consuming_invocation_nonce() {
    let f = Fixture::new();
    let mut policy = f.policy();
    let mut env = f.envelope(250);
    env.version = Envelope::CURRENT_VERSION + 1;
    assert!(matches!(
        f.authorize(&mut policy, &env),
        Err(PermissionError::Version)
    ));
    env.version = Envelope::CURRENT_VERSION;
    assert!(f.authorize(&mut policy, &env).is_ok());
    assert!(matches!(
        f.authorize(&mut policy, &env),
        Err(PermissionError::Replay)
    ));
}

#[test]
fn invocation_nonce_boundaries_and_message_kinds_are_enforced_before_replay_commit() {
    let f = Fixture::new();
    let mut policy = f.policy();
    for length in [15usize, 16, 64, 65] {
        let mut leaf = f.leaf(length as u8).token().clone();
        leaf.nonce = vec![length as u8; length];
        let signed = leaf.sign(&f.caller).unwrap();
        let env = envelope(&[f.parent.clone(), signed]);
        assert_eq!(
            f.authorize(&mut policy, &env).is_ok(),
            matches!(length, 16 | 64)
        );
    }
    let mut env = f.envelope(121);
    env.msg_type = MessageType::TaskResult;
    assert!(matches!(
        f.authorize(&mut policy, &env),
        Err(PermissionError::MessageType)
    ));
    env.msg_type = MessageType::TaskCreate;
    assert!(f.authorize(&mut policy, &env).is_ok());
}
