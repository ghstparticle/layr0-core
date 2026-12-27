//! SDK-level wire v2 negotiation, Agent Card `wire_versions` signing, and
//! UDP `StandaloneAgent` downgrade-resistance tests (U4, R5).

use std::time::Duration;

use layr0_core::identity::SigningIdentity;
use layr0_core::types::{PacketType, VersionPinKey};
use layr0_sdk::agent_card::{AgentCard, Capability};
use layr0_sdk::standalone::StandaloneAgent;
use tokio::net::UdpSocket;

fn signed_card_with_versions(identity: &SigningIdentity, wire_versions: Vec<u16>) -> AgentCard {
    let mut card = AgentCard {
        version: "0.1.0".into(),
        identity: identity.to_did_key(),
        fingerprint: "pn:test12345".into(),
        name: "pq-test-agent".into(),
        description: "Wire v2 test agent".into(),
        capabilities: vec![Capability {
            command: "/echo".into(),
            description: "Echo".into(),
            input_schema: None,
        }],
        oversight_mode: "autonomous".into(),
        supported_message_types: vec!["message".into()],
        groups: vec![],
        wire_versions,
        wake_mode: None,
        signature: None,
        signatures: vec![],
    };
    card.sign(identity).unwrap();
    card
}

#[test]
fn agent_card_wire_versions_is_signature_bound_and_legacy_cards_still_verify() {
    let id = SigningIdentity::generate();

    // v2-advertising card signs and verifies; stripping wire_versions invalidates signature.
    let mut card = signed_card_with_versions(&id, vec![2, 1]);
    assert!(card.supports_wire_v2());
    assert_eq!(card.advertised_wire_versions(), &[2, 1]);
    card.verify().unwrap();

    card.wire_versions = vec![1];
    assert!(
        card.verify().is_err(),
        "tampering wire_versions must break AgentCard signature"
    );

    // Legacy v1 card without wire_versions field still deserializes and verifies.
    let legacy = signed_card_with_versions(&id, vec![]);
    let json = serde_json::to_string(&legacy).unwrap();
    assert!(!json.contains("wire_versions"));
    let parsed: AgentCard = serde_json::from_str(&json).unwrap();
    assert!(!parsed.supports_wire_v2());
    assert_eq!(parsed.advertised_wire_versions(), &[1]);
    parsed.verify().unwrap();
}

#[tokio::test]
async fn standalone_udp_v2_handshake_and_dropped_0x07_never_falls_back() {
    let alice_id = SigningIdentity::generate();
    let bob_id = SigningIdentity::generate();
    let bob_card = signed_card_with_versions(&bob_id, vec![2, 1]);

    // 1. Black-hole UDP peer dropping every 0x07: Alice emits ONLY 0x07, never 0x01.
    let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr = blackhole.local_addr().unwrap();
    let alice = StandaloneAgent::new(&alice_id, "127.0.0.1:0")
        .await
        .unwrap();
    let bob_pk = *bob_id.derive_dh_keypair().public_key();

    let dropped_peer = alice
        .initiate_handshake_udp(
            &bob_pk,
            Some(&bob_id.to_did_key()),
            blackhole_addr,
            bob_card.advertised_wire_versions(),
        )
        .await
        .unwrap();

    let mut pkt = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), blackhole.recv_from(&mut pkt))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pkt[0], PacketType::HandshakeInitPQ as u8);
    assert!(n <= 1400);
    // Never falls back to 0x01 and session is NOT ready.
    assert!(!alice.peer_session_ready(dropped_peer));

    // 2. Real v2 responder completes 1-RTT over UDP and delivers encrypted traffic.
    let mut alice2 = StandaloneAgent::new(&alice_id, "127.0.0.1:0")
        .await
        .unwrap();
    let mut bob = StandaloneAgent::new(&bob_id, "127.0.0.1:0").await.unwrap();
    let bob_addr = bob.local_addr().unwrap();
    let alice2_addr = alice2.local_addr().unwrap();

    bob.register_v2_responder_peer(
        alice2.dh_public_key(),
        Some(&alice_id.to_did_key()),
        alice2_addr,
    )
    .unwrap();

    let bob_pid = alice2
        .initiate_handshake_udp(
            bob.dh_public_key(),
            Some(&bob_id.to_did_key()),
            bob_addr,
            bob_card.advertised_wire_versions(),
        )
        .await
        .unwrap();

    // Wait briefly for the 1-RTT 0x07 -> 0x08 exchange on loopback.
    for _ in 0..40 {
        if alice2.peer_session_ready(bob_pid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(alice2.peer_session_ready(bob_pid));
    assert_eq!(
        alice2.session_manager().session_wire_version(bob_pid),
        Some(2)
    );
    let bob_pins = bob.export_version_pins();
    assert!(bob_pins.contains(&(VersionPinKey::Did(alice_id.to_did_key()), 2)));
    assert!(bob_pins.contains(&(VersionPinKey::from_public_key(alice2.dh_public_key()), 2)));

    alice2
        .send(bob_pid, b"udp-v2-hybrid-message")
        .await
        .unwrap();
    let msg = tokio::time::timeout(Duration::from_secs(2), bob.recv())
        .await
        .unwrap()
        .expect("bob should receive decrypted v2 message");
    assert_eq!(msg.payload, b"udp-v2-hybrid-message");
}

#[tokio::test]
async fn standalone_initiator_v2_pin_refuses_stale_v1_card_when_require_pq_false() {
    let alice_id = SigningIdentity::generate();
    let bob_id = SigningIdentity::generate();
    let bob_did = bob_id.to_did_key();
    let bob_v2_card = signed_card_with_versions(&bob_id, vec![2, 1]);
    let bob_stale_v1_card = signed_card_with_versions(&bob_id, vec![1]);

    // 1. Live v2 handshake pins Bob (require_pq = false on Alice).
    let alice = StandaloneAgent::new(&alice_id, "127.0.0.1:0")
        .await
        .unwrap();
    let bob = StandaloneAgent::new(&bob_id, "127.0.0.1:0").await.unwrap();
    let bob_addr = bob.local_addr().unwrap();
    let alice_addr = alice.local_addr().unwrap();

    bob.register_v2_responder_peer(
        alice.dh_public_key(),
        Some(&alice_id.to_did_key()),
        alice_addr,
    )
    .unwrap();

    let bob_pid = alice
        .initiate_handshake_udp(
            bob.dh_public_key(),
            Some(&bob_did),
            bob_addr,
            bob_v2_card.advertised_wire_versions(),
        )
        .await
        .unwrap();
    for _ in 0..40 {
        if alice.peer_session_ready(bob_pid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(alice.peer_session_ready(bob_pid));
    let exported_pins = alice.export_version_pins();
    assert!(exported_pins.contains(&(VersionPinKey::Did(bob_did.clone()), 2)));
    assert!(exported_pins.contains(&(VersionPinKey::from_public_key(bob.dh_public_key()), 2)));

    // Removing the live session and re-dialing with a stale/forged [1] card
    // MUST fail closed even though alice.require_pq() == false!
    alice.remove_peer(bob_pid).unwrap();
    let err = alice
        .initiate_handshake_udp(
            bob.dh_public_key(),
            Some(&bob_did),
            bob_addr,
            bob_stale_v1_card.advertised_wire_versions(),
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("wire version negotiation failed"),
        "expected downgrade rejection on pinned peer, got: {err}"
    );

    // 2. Fresh StandaloneAgent with imported DID pin (require_pq = false) ALSO
    // refuses a stale/forged [1] card for the pinned DID!
    let alice_restarted = StandaloneAgent::new(&alice_id, "127.0.0.1:0")
        .await
        .unwrap();
    alice_restarted.import_version_pins(exported_pins);
    // P1-A: StandaloneAgent::add_peer and add_relay_peer MUST also reject v1 downgrade after restart!
    assert!(
        alice_restarted
            .add_peer(bob.dh_public_key(), bob_addr)
            .is_err(),
        "imported pubkey pin must reject StandaloneAgent::add_peer v1 fallback after restart"
    );
    assert!(
        alice_restarted
            .add_relay_peer(bob.dh_public_key(), &bob_did)
            .is_err(),
        "imported pins must reject StandaloneAgent::add_relay_peer v1 fallback after restart"
    );
    let err2 = alice_restarted
        .initiate_handshake_udp(
            bob.dh_public_key(),
            Some(&bob_did),
            bob_addr,
            bob_stale_v1_card.advertised_wire_versions(),
        )
        .await
        .unwrap_err();
    assert!(
        err2.to_string().contains("wire version negotiation failed"),
        "imported DID pin must reject v1 fallback when require_pq == false, got: {err2}"
    );
}

#[tokio::test]
async fn standalone_udp_v2_cookie_challenge_retry_under_load() {
    let alice_id = SigningIdentity::generate();
    let bob_id = SigningIdentity::generate();
    let bob_card = signed_card_with_versions(&bob_id, vec![2, 1]);

    let mut alice = StandaloneAgent::new(&alice_id, "127.0.0.1:0")
        .await
        .unwrap();
    let mut bob = StandaloneAgent::new(&bob_id, "127.0.0.1:0").await.unwrap();
    // Enable DoS cookie challenge mode on responder.
    bob.set_under_load(true);

    let bob_addr = bob.local_addr().unwrap();
    let alice_addr = alice.local_addr().unwrap();
    bob.register_v2_responder_peer(
        alice.dh_public_key(),
        Some(&alice_id.to_did_key()),
        alice_addr,
    )
    .unwrap();

    // Alice sends 0x07 -> Bob replies 0x05 CookieChallenge -> Alice retries
    // 0x07 + cookie -> Bob verifies cookie and replies 0x08 -> session ready!
    let bob_pid = alice
        .initiate_handshake_udp(
            bob.dh_public_key(),
            Some(&bob_id.to_did_key()),
            bob_addr,
            bob_card.advertised_wire_versions(),
        )
        .await
        .unwrap();

    for _ in 0..60 {
        if alice.peer_session_ready(bob_pid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        alice.peer_session_ready(bob_pid),
        "UDP v2 handshake must complete through 0x05 cookie challenge retry under load"
    );

    alice
        .send(bob_pid, b"udp-v2-under-load-cookie-ok")
        .await
        .unwrap();
    let msg = tokio::time::timeout(Duration::from_secs(2), bob.recv())
        .await
        .unwrap()
        .expect("bob should receive decrypted message after cookie retry");
    assert_eq!(msg.payload, b"udp-v2-under-load-cookie-ok");
}

/// A removed responder peer cannot open a new session under its retired id,
/// whether or not it had completed a handshake before removal.
#[tokio::test]
async fn standalone_removed_responder_peer_cannot_handshake_again() {
    for handshake_first in [false, true] {
        let alice_id = SigningIdentity::generate();
        let bob_id = SigningIdentity::generate();
        let alice_did = alice_id.to_did_key();
        let alice = StandaloneAgent::new(&alice_id, "127.0.0.1:0")
            .await
            .unwrap();
        let bob = StandaloneAgent::new(&bob_id, "127.0.0.1:0").await.unwrap();
        let alice_pid = bob
            .register_v2_responder_peer(
                alice.dh_public_key(),
                Some(&alice_did),
                alice.local_addr().unwrap(),
            )
            .unwrap();

        if handshake_first {
            let bob_pid = alice
                .initiate_handshake_udp(
                    bob.dh_public_key(),
                    None,
                    bob.local_addr().unwrap(),
                    &[2, 1],
                )
                .await
                .unwrap();
            for _ in 0..100 {
                if alice.peer_session_ready(bob_pid) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(alice.peer_session_ready(bob_pid));
            alice.remove_peer(bob_pid).unwrap();
        }

        bob.remove_peer(alice_pid).unwrap();
        assert!(!bob.peer_dids_contains(&alice_did));

        let bob_pid = alice
            .initiate_handshake_udp(
                bob.dh_public_key(),
                None,
                bob.local_addr().unwrap(),
                &[2, 1],
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!alice.peer_session_ready(bob_pid));
        assert_eq!(bob.session_manager().peer_count(), 0);
    }
}
