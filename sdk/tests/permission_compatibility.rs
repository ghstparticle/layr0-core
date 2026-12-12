//! Public API regressions against current-main's permissive legacy validator.
//! Synthetic keys only; no provider, installation, transport or external data.
use layr0_core::{
    auth::{validate_chain, SignedUcan, UcanToken},
    identity::SigningIdentity,
    message::envelope::{Envelope, MessageType},
};
use layr0_sdk::permissions::{GrantSpec, PermissionPolicy};
use std::{
    collections::HashSet,
    time::{SystemTime, UNIX_EPOCH},
};

const READ: &str = "/reports/read/weekly";
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
struct Fixture {
    authority: SigningIdentity,
    caller: SigningIdentity,
    receiver: SigningIdentity,
}
impl Fixture {
    fn new() -> Self {
        Self {
            authority: SigningIdentity::generate(),
            caller: SigningIdentity::generate(),
            receiver: SigningIdentity::generate(),
        }
    }
    fn chain(&self, parent_exp: u64, leaf_exp: u64) -> Vec<SignedUcan> {
        let token = |issuer: &SigningIdentity, audience: String, exp, nonce| {
            UcanToken {
                iss: issuer.to_did_key(),
                aud: audience,
                sub: self.receiver.to_did_key(),
                cmd: READ.into(),
                pol: vec![],
                exp,
                nonce: vec![nonce; 32],
                prf: vec![],
            }
            .sign(issuer)
            .unwrap()
        };
        vec![
            token(&self.authority, self.caller.to_did_key(), parent_exp, 1),
            token(&self.caller, self.receiver.to_did_key(), leaf_exp, 2),
        ]
    }
    fn envelope(&self, chain: &[SignedUcan]) -> Envelope {
        let raw: Vec<Vec<u8>> = chain.iter().map(|t| t.to_bytes().to_vec()).collect();
        let mut proof = vec![];
        ciborium::into_writer(&raw, &mut proof).unwrap();
        Envelope {
            version: Envelope::CURRENT_VERSION,
            msg_type: MessageType::Invoke,
            ucan_proof: Some(proof),
            correlation_id: [7; 16],
            timestamp: now(),
            payload: vec![],
        }
    }
    fn policy(&self) -> PermissionPolicy {
        let mut p = PermissionPolicy::new(&self.receiver.to_did_key()).unwrap();
        p.trust_root(&self.authority.to_did_key()).unwrap();
        p
    }
    fn legacy_accepts(&self, chain: &[SignedUcan]) {
        assert!(validate_chain(
            chain,
            &HashSet::from([self.authority.to_did_key()]),
            Some(&self.receiver.to_did_key()),
            Some(&self.receiver.to_did_key()),
            None
        )
        .is_ok());
    }
    fn authorize(&self, p: &mut PermissionPolicy, chain: &[SignedUcan], op: &str) -> bool {
        p.authorize(
            &self.envelope(chain),
            &self.caller.to_did_key(),
            &self.receiver.to_did_key(),
            op,
        )
        .is_ok()
    }
}

#[test]
fn child_expiry_cannot_extend_parent_even_when_current_core_accepts() {
    let f = Fixture::new();
    let time = now();
    let extended = f.chain(time + 60, time + 120);
    f.legacy_accepts(&extended);
    let mut policy = f.policy();
    assert!(
        !f.authorize(&mut policy, &extended, READ),
        "SDK must reject lifetime amplification"
    );
    // A rejected scope check must not burn the unchanged leaf nonce.
    let narrowed = f.chain(time + 60, time + 30);
    assert!(f.authorize(&mut policy, &narrowed, READ));
    assert!(!f.authorize(&mut policy, &narrowed, READ));
}

#[test]
fn reserved_policy_and_embedded_proofs_are_never_ignored_by_sdk() {
    for field in ["pol", "prf"] {
        for index in [0, 1] {
            let f = Fixture::new();
            let valid = f.chain(now() + 120, now() + 60);
            let mut unsupported = valid.clone();
            let mut token = unsupported[index].token().clone();
            if field == "pol" {
                token.pol = vec!["operator-approval-required".into()];
            } else {
                token.prf = vec![vec![0x80]];
            }
            unsupported[index] = token
                .sign(if index == 0 { &f.authority } else { &f.caller })
                .unwrap();
            f.legacy_accepts(&unsupported);
            let mut policy = f.policy();
            assert!(
                !f.authorize(&mut policy, &unsupported, READ),
                "unsupported {field} at {index}"
            );
            assert!(
                f.authorize(&mut policy, &valid, READ),
                "rejection must not consume nonce"
            );
        }
    }
}

#[test]
fn sdk_enforces_exact_expiry_without_legacy_clock_skew_extension() {
    let f = Fixture::new();
    let time = now();
    let expired = f.chain(time - 1, time - 1);
    f.legacy_accepts(&expired);
    assert!(!f.authorize(&mut f.policy(), &expired, READ));
}

#[test]
fn issuing_and_authorizing_permissions_requires_canonical_narrow_commands() {
    for bad in [
        "/",
        "/reports/",
        "/reports//read",
        "/reports/./read",
        "/reports/../read",
        "/reports/%2fread",
        "/reports\\read",
        "/reports/read?all",
        "/reports/read#all",
        "/reports/read\n",
        "/reports/read space",
    ] {
        let f = Fixture::new();
        let issued = GrantSpec {
            recipient: &f.caller.to_did_key(),
            resource: &f.receiver.to_did_key(),
            operation: bad,
            expires_at: now() + 120,
        }
        .issue(&f.authority);
        assert!(issued.is_err(), "noncanonical issuer operation {bad:?}");
        if bad != "/" {
            let mut chain = f.chain(now() + 120, now() + 60);
            for (i, signer) in [&f.authority, &f.caller].into_iter().enumerate() {
                let mut token = chain[i].token().clone();
                token.cmd = bad.into();
                chain[i] = token.sign(signer).unwrap();
            }
            f.legacy_accepts(&chain);
            assert!(
                !f.authorize(&mut f.policy(), &chain, bad),
                "noncanonical permission {bad:?}"
            );
        }
    }
    let f = Fixture::new();
    let mut chain = f.chain(now() + 120, now() + 60);
    let mut wildcard = chain[0].token().clone();
    wildcard.cmd = "/".into();
    chain[0] = wildcard.sign(&f.authority).unwrap();
    f.legacy_accepts(&chain);
    assert!(
        !f.authorize(&mut f.policy(), &chain, READ),
        "SDK must reject blanket root command"
    );
}

#[cfg(unix)]
#[test]
fn durable_public_policy_keeps_replay_revocation_and_rejected_scope_unconsumed() {
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let f = Fixture::new();
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "layr0-permission-compatibility-{}",
        f.receiver.to_did_key()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let _cleanup = Cleanup(root.clone());
    let store = root.join("permissions");
    let chain = f.chain(now() + 120, now() + 60);
    let mut policy = PermissionPolicy::create_persistent(&f.receiver.to_did_key(), &store).unwrap();
    policy.trust_root(&f.authority.to_did_key()).unwrap();
    assert!(!f.authorize(&mut policy, &chain, "/reports/write/weekly"));
    assert!(
        f.authorize(&mut policy, &chain, READ),
        "failed scope must not consume valid leaf nonce"
    );
    drop(policy);
    let mut policy = PermissionPolicy::open_persistent(&f.receiver.to_did_key(), &store).unwrap();
    policy.trust_root(&f.authority.to_did_key()).unwrap();
    let replay = policy
        .authorize(
            &f.envelope(&chain),
            &f.caller.to_did_key(),
            &f.receiver.to_did_key(),
            READ,
        )
        .unwrap_err();
    assert!(replay.to_string().contains("already used"));
    policy.revoke(&chain[0]).unwrap();
    drop(policy);
    let mut fresh = chain.clone();
    let mut leaf = fresh[1].token().clone();
    leaf.nonce = vec![3; 32];
    fresh[1] = leaf.sign(&f.caller).unwrap();
    let mut policy = PermissionPolicy::open_persistent(&f.receiver.to_did_key(), &store).unwrap();
    policy.trust_root(&f.authority.to_did_key()).unwrap();
    let revoked = policy
        .authorize(
            &f.envelope(&fresh),
            &f.caller.to_did_key(),
            &f.receiver.to_did_key(),
            READ,
        )
        .unwrap_err();
    assert!(revoked.to_string().contains("revoked"));
}
