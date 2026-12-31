//! A `did:webvh` log with a second committed update key, and its deactivation.

use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
use layr0_sdk::identity_v2::build_v2_did_document_from_pubkeys;
use layr0_sdk::webvh::{
    create_deactivation_entry, create_initial_entry_with_hashes, create_update_entry,
    create_update_entry_with_hashes, parse_utc_iso8601, serialize_did_jsonl, verify_did_log,
    PreRotatedUpdateKey, WebvhLogEntry,
};

/// Two committed keys: either one can sign the next entry, a third cannot, and a deactivation
/// ends the log.
#[test]
fn second_committed_key_can_continue_the_log_and_deactivation_ends_it() {
    let recovery = SigningIdentity::generate();
    let recovery_key = || {
        PreRotatedUpdateKey::from_signing_identity(
            SigningIdentity::from_base64(&recovery.signing_key_base64()).unwrap(),
        )
    };
    let operational = PreRotatedUpdateKey::generate();
    let state = build_v2_did_document_from_pubkeys(
        "did:webvh:{SCID}:example.com",
        MlDsa65KeyPair::generate().unwrap().public_key(),
        IdentityKeypair::generate().public_key().as_bytes(),
        None,
        None,
        &[2],
    );
    let (did, first, _) = create_initial_entry_with_hashes(
        &state,
        PreRotatedUpdateKey::generate(),
        &[operational.next_key_hash(), recovery_key().next_key_hash()],
        "2026-12-08T10:00:00Z",
        false,
        None,
    )
    .unwrap();
    let now = parse_utc_iso8601("2026-12-08T10:10:00Z").unwrap();
    let verify = |entries: &[WebvhLogEntry]| {
        verify_did_log(&did, &serialize_did_jsonl(entries).unwrap(), None, now)
    };
    let next = PreRotatedUpdateKey::generate();
    let second = |key: PreRotatedUpdateKey| {
        create_update_entry_with_hashes(
            &first.version_id,
            &first.state,
            key,
            &[next.next_key_hash()],
            "2026-12-08T10:01:00Z",
        )
        .unwrap()
    };
    assert!(verify(&[first.clone(), second(operational)]).is_ok());
    assert!(verify(&[first.clone(), second(PreRotatedUpdateKey::generate())]).is_err());
    let recovered = second(recovery_key());
    assert!(verify(&[first.clone(), recovered.clone()]).is_ok());

    assert!(create_update_entry_with_hashes(
        &first.version_id,
        &first.state,
        recovery_key(),
        &[],
        "2026-12-08T10:01:00Z",
    )
    .is_err());

    let last_key = SigningIdentity::generate();
    let last = PreRotatedUpdateKey::from_signing_identity(
        SigningIdentity::from_base64(&last_key.signing_key_base64()).unwrap(),
    );
    let committed = create_update_entry(
        &first.version_id,
        &first.state,
        recovery_key(),
        &last,
        "2026-12-08T10:01:00Z",
    )
    .unwrap();
    let end = create_deactivation_entry(
        &committed.version_id,
        &committed.state,
        last,
        "2026-12-08T10:02:00Z",
    )
    .unwrap();
    let before = verify(&[first.clone(), committed.clone()]).unwrap();
    assert_eq!(before.current_mldsa65_keys().len(), 1);
    let log = verify(&[first.clone(), committed.clone(), end.clone()]).unwrap();
    assert!(log.is_deactivated());
    assert!(log.current_mldsa65_keys().is_empty());

    let after = create_update_entry(
        &end.version_id,
        &end.state,
        PreRotatedUpdateKey::from_signing_identity(last_key),
        &PreRotatedUpdateKey::generate(),
        "2026-12-08T10:03:00Z",
    )
    .unwrap();
    assert!(verify(&[first, committed, end, after]).is_err());
}
