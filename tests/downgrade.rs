//! Wire v2 version negotiation and downgrade-resistance tests (U4, R5).
//!
//! Verifies every R5 invariant:
//! 1. Peer advertising `[2, 1]` + network dropping every `0x07` -> no session,
//!    and ZERO `0x01` packets are ever emitted.
//! 2. Version list rewritten in flight (`0x07` `offered_versions` or `0x08`
//!    `selected_version`) -> `0x08` key confirmation fails, no session.
//! 3. Responder pins `min_wire = 2` per DID after first v2 handshake ->
//!    subsequent `0x01` / v1 setup is rejected (including after pin export/import).
//! 4. `require_pq = true` rejects unknown peers attempting wire v1; with
//!    `require_pq = false`, unpinned v1-only peers still succeed (v1 compat).
//! 5. A v1-only legacy client completes a v1 session against a v2-capable
//!    responder that has no pin for it (`require_pq = false`).

use layr0_core::error::ProofNetError;
use layr0_core::identity::IdentityKeypair;
use layr0_core::protocol::wire::{
    HandshakeInitPQ, WireDecode, WIRE_VERSIONS_V1_V2, WIRE_VERSION_1, WIRE_VERSION_2,
    WIRE_VERSION_BIT_V2,
};
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{
    decode_setup_payload, select_wire_version, SessionManager, SetupRole,
};
use layr0_core::types::{OversightMode, PacketType, PeerWireVersionState, VersionPinKey};

#[test]
fn peer_advertising_v2_with_dropped_0x07_never_falls_back_to_0x01() {
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let bob_pk = *bob_id.public_key();

    let alice = SessionManager::new(alice_id);
    let peer_advertised = [2u16, 1u16];

    // Initiator MUST pick wire v2 when peer advertises [2, 1].
    let selected = select_wire_version(&peer_advertised, false).unwrap();
    assert_eq!(selected, WIRE_VERSION_2);

    // Network drops every 0x07 (we record every emitted packet type).
    let mut emitted_types = Vec::new();
    let init_bytes = alice
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    emitted_types.push(init_bytes[0]);
    // Simulate drop: Bob never receives init_bytes, Alice never gets 0x08.

    // Retry (still only 0x07, never 0x01).
    let retry_bytes = alice
        .retry_v2_handshake_with_cookie(PeerId(1), [0x11; 16])
        .unwrap();
    emitted_types.push(retry_bytes[0]);

    assert!(emitted_types
        .iter()
        .all(|&t| t == PacketType::HandshakeInitPQ as u8));
    assert!(
        !emitted_types.contains(&(PacketType::DataWithEphemeral as u8)),
        "initiator must never fall back to 0x01 for a peer advertising wire >= 2"
    );

    // No session established; sending application data is refused.
    assert!(!alice.is_session_upgraded(PeerId(1)));
    assert!(matches!(
        alice.prepare_outbound(PeerId(1), b"must not send"),
        Err(ProofNetError::SessionNotEstablished(_))
    ));
}

#[test]
fn offered_versions_rewritten_in_flight_rejected_by_mac_and_0x08_confirm() {
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice_pk = *alice_id.public_key();
    let bob_pk = *bob_id.public_key();

    let alice = SessionManager::new(alice_id);
    let bob = SessionManager::new(bob_id);

    // Alice offers [2, 1] (bitmask 0x0003).
    let mut init_bytes = alice
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    assert_eq!(&init_bytes[20..22], &WIRE_VERSIONS_V1_V2.to_be_bytes());

    // Active MITM rewrites offered_versions on the wire from [2, 1] (0x0003) to [2] (0x0002).
    init_bytes[20..22].copy_from_slice(&WIRE_VERSION_BIT_V2.to_be_bytes());
    let tampered_init = HandshakeInitPQ::decode_from(&init_bytes).unwrap();
    assert_eq!(tampered_init.offered_versions, WIRE_VERSION_BIT_V2);

    // Full-prefix MAC rejects the rewritten offered_versions immediately at the responder,
    // before ML-KEM encapsulation or session allocation.
    let err = bob
        .accept_v2_handshake_init(
            &init_bytes,
            &alice_pk,
            PeerId(0),
            Some("did:key:zAlice"),
            OversightMode::Autonomous,
            None,
        )
        .unwrap_err();
    assert!(
        matches!(err, ProofNetError::InvalidSetupMac(_)),
        "in-flight offered_versions rewrite must fail full-prefix MAC, got {err:?}"
    );
    assert_eq!(bob.peer_count(), 0);
    assert!(!alice.is_session_upgraded(PeerId(1)));
}

#[test]
fn selected_version_rewritten_in_0x08_fails_confirm_without_killing_pending_session() {
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice_pk = *alice_id.public_key();
    let bob_pk = *bob_id.public_key();

    let alice = SessionManager::new(alice_id);
    let bob = SessionManager::new(bob_id);

    let init_bytes = alice
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let genuine_resp = bob
        .accept_v2_handshake_init(
            &init_bytes,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();

    // MITM rewrites selected_version in 0x08 from 2 to 1 (bytes 2..4).
    let mut forged_resp = genuine_resp.clone();
    forged_resp[2..4].copy_from_slice(&WIRE_VERSION_1.to_be_bytes());

    let err = alice
        .complete_v2_handshake_resp(&forged_resp, None)
        .unwrap_err();
    assert!(matches!(err, ProofNetError::HandshakeConfirmFailed));
    assert!(!alice.is_session_upgraded(PeerId(1)));
    // P2-1: Forged 0x08 must NOT tear down Alice's pending AwaitingConfirm session.
    assert_eq!(alice.peer_count(), 1);

    // Genuine 0x08 arriving afterward still completes the handshake cleanly.
    alice
        .complete_v2_handshake_resp(&genuine_resp, None)
        .unwrap();
    assert!(alice.is_session_upgraded(PeerId(1)));
}

#[test]
fn responder_pins_v2_per_did_and_rejects_subsequent_v1_downgrade() {
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice_pk = *alice_id.public_key();
    let bob_pk = *bob_id.public_key();
    let alice_did = "did:key:z6MkAlicePinnedV2";

    let alice = SessionManager::new(alice_id);
    let bob = SessionManager::new(bob_id);

    assert_eq!(
        bob.peer_wire_state(alice_did),
        PeerWireVersionState::Unknown
    );

    // Complete first v2 handshake.
    let init_bytes = alice
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let resp_bytes = bob
        .accept_v2_handshake_init(
            &init_bytes,
            &alice_pk,
            PeerId(0),
            Some(alice_did),
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice
        .complete_v2_handshake_resp(&resp_bytes, Some("did:key:z6MkBob"))
        .unwrap();

    // Responder has pinned Alice's DID and static key to V2Pinned.
    assert_eq!(
        bob.peer_wire_state(alice_did),
        PeerWireVersionState::V2Pinned
    );
    assert_eq!(
        bob.pubkey_wire_state(&alice_pk),
        PeerWireVersionState::V2Pinned
    );

    // Attempting a v1 handshake (0x01 / add_peer v1) from the pinned peer MUST be rejected.
    bob.remove_peer(PeerId(0)).unwrap();
    assert!(matches!(
        bob.check_v1_allowed(Some(alice_did), &alice_pk),
        Err(ProofNetError::DowngradeRejected(_))
    ));
    assert!(matches!(
        bob.add_peer(&alice_pk, PeerId(2), OversightMode::Autonomous),
        Err(ProofNetError::DowngradeRejected(_))
    ));

    // Export pins, restart responder with a fresh SessionManager, import pins:
    // BOTH DID and static-public-key pins survive restarts (KTD3, P1-A), so
    // `add_peer` rejects classical v1 downgrade across restart!
    let exported = bob.export_version_pins();
    assert!(exported.contains(&(VersionPinKey::Did(alice_did.to_string()), WIRE_VERSION_2)));
    assert!(exported.contains(&(VersionPinKey::from_public_key(&alice_pk), WIRE_VERSION_2)));

    let bob_restarted = SessionManager::new(IdentityKeypair::generate());
    bob_restarted.import_version_pins(exported);
    assert_eq!(
        bob_restarted.peer_wire_state(alice_did),
        PeerWireVersionState::V2Pinned
    );
    assert_eq!(
        bob_restarted.pubkey_wire_state(&alice_pk),
        PeerWireVersionState::V2Pinned
    );
    assert!(matches!(
        bob_restarted.add_peer(&alice_pk, PeerId(3), OversightMode::Autonomous),
        Err(ProofNetError::DowngradeRejected(_))
    ));
    let fresh_key = *IdentityKeypair::generate().public_key();
    assert!(matches!(
        bob_restarted.check_v1_allowed(Some(alice_did), &fresh_key),
        Err(ProofNetError::DowngradeRejected(_))
    ));
}

#[test]
fn require_pq_rejects_unknown_v1_peer_while_false_allows_v1_compat() {
    let legacy_client_id = IdentityKeypair::generate();
    let legacy_pk = *legacy_client_id.public_key();

    // Responder with require_pq = true rejects unknown peer attempting v1.
    let strict_responder = SessionManager::with_require_pq(IdentityKeypair::generate(), true);
    assert!(matches!(
        strict_responder.check_v1_allowed(Some("did:key:zLegacy"), &legacy_pk),
        Err(ProofNetError::DowngradeRejected(_))
    ));
    assert!(matches!(
        strict_responder.add_peer(&legacy_pk, PeerId(0), OversightMode::Autonomous),
        Err(ProofNetError::DowngradeRejected(_))
    ));
    assert!(matches!(
        select_wire_version(&[1], true),
        Err(ProofNetError::DowngradeRejected(_))
    ));

    // Responder with require_pq = false accepts an unpinned legacy v1 client!
    let compat_responder_id = IdentityKeypair::generate();
    let compat_responder_pk = *compat_responder_id.public_key();
    let compat_responder = SessionManager::with_require_pq(compat_responder_id, false);
    let legacy_client = SessionManager::new(legacy_client_id);

    assert_eq!(select_wire_version(&[1], false).unwrap(), WIRE_VERSION_1);

    // Complete full legacy v1 session setup + traffic round-trip.
    legacy_client
        .add_peer(&compat_responder_pk, PeerId(1), OversightMode::Autonomous)
        .unwrap();
    compat_responder
        .add_peer(&legacy_pk, PeerId(0), OversightMode::Autonomous)
        .unwrap();

    let legacy_idx = legacy_client.receiver_index_for_peer(PeerId(1)).unwrap();
    let legacy_mac = legacy_client
        .session_setup_mac(PeerId(1), SetupRole::Initiator, legacy_idx.0)
        .unwrap();
    let legacy_eph =
        decode_setup_payload(&legacy_client.session_setup_payload(PeerId(1)).unwrap()).unwrap();

    compat_responder
        .accept_peer_setup(
            PeerId(0),
            SetupRole::Initiator,
            legacy_eph,
            legacy_idx,
            &legacy_mac,
        )
        .unwrap();

    let resp_idx = compat_responder.receiver_index_for_peer(PeerId(0)).unwrap();
    let resp_mac = compat_responder
        .session_setup_mac(PeerId(0), SetupRole::Responder, resp_idx.0)
        .unwrap();
    let resp_eph =
        decode_setup_payload(&compat_responder.session_setup_payload(PeerId(0)).unwrap()).unwrap();

    legacy_client
        .accept_peer_setup(
            PeerId(1),
            SetupRole::Responder,
            resp_eph,
            resp_idx,
            &resp_mac,
        )
        .unwrap();

    assert_eq!(compat_responder.session_wire_version(PeerId(0)), Some(1));
    assert_eq!(
        compat_responder.pubkey_wire_state(&legacy_pk),
        PeerWireVersionState::V1Only
    );

    let pkt = legacy_client
        .prepare_outbound(PeerId(1), b"hello from legacy v1 client")
        .unwrap();
    let (from, pt, _) = compat_responder.process_inbound(pkt.as_bytes()).unwrap();
    assert_eq!(from, PeerId(0));
    assert_eq!(pt, b"hello from legacy v1 client");

    // Upgrading the same peer later to v2 transitions V1Only -> V2Pinned!
    let v2_init = legacy_client
        .initiate_v2_handshake(
            &compat_responder_pk,
            PeerId(2),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let v2_resp = compat_responder
        .accept_v2_handshake_init(
            &v2_init,
            &legacy_pk,
            PeerId(0),
            Some("did:key:zUpgraded"),
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    legacy_client
        .complete_v2_handshake_resp(&v2_resp, None)
        .unwrap();
    assert_eq!(
        compat_responder.pubkey_wire_state(&legacy_pk),
        PeerWireVersionState::V2Pinned
    );
    assert!(matches!(
        compat_responder.check_v1_allowed(Some("did:key:zUpgraded"), &legacy_pk),
        Err(ProofNetError::DowngradeRejected(_))
    ));
}
