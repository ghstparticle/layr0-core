//! Wire v2 hybrid X25519 + ML-KEM-768 1-RTT handshake tests (U3).
//!
//! Written HNDL-first: the core security property of PR1 is that a recorded v2
//! transcript cannot be decrypted by a harvest-now-decrypt-later attacker who
//! breaks every X25519 static and ephemeral key, AND cannot be decrypted by an
//! attacker who obtains only the ML-KEM secret without the X25519 secrets.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::BytesMut;
use x25519_dalek::{PublicKey, StaticSecret};

use layr0_core::crypto::cookie::CookieManager;
use layr0_core::crypto::kdf::{
    compute_v2_transcript_hash, derive_v2_confirm, derive_v2_handshake, derive_v2_rekey,
    dh_or_reject, V2HybridSecrets,
};
use layr0_core::crypto::pq::{
    encapsulate, MlKem768DecapsulationKey, ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN,
};
use layr0_core::crypto::session::{SessionAction, SessionConfig};
use layr0_core::crypto::{aead, mac};
use layr0_core::error::ProofNetError;
use layr0_core::identity::IdentityKeypair;
use layr0_core::protocol::wire::{
    HandshakeInitPQ, HandshakeRespPQ, TypeSixHeader, WireDecode, WireEncode,
    HANDSHAKE_CONFIRM_BLOCK_SIZE, HANDSHAKE_INIT_PQ_SIZE, HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE,
    HANDSHAKE_RESP_PQ_SIZE, TYPE_SIX_HEADER_SIZE, WIRE_VERSIONS_V1_V2, WIRE_VERSION_2,
};
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{InboundOutcome, SessionManager};
use layr0_core::types::{Counter, OversightMode, PacketType, ReceiverIndex, SignalByte};

fn deterministic_x25519(seed: u8) -> (StaticSecret, PublicKey) {
    let mut bytes = [0u8; 32];
    bytes[0] = seed;
    for (i, b) in bytes.iter_mut().enumerate().skip(1) {
        *b = seed.wrapping_mul(i as u8).wrapping_add(seed);
    }
    let sk = StaticSecret::from(bytes);
    let pk = PublicKey::from(&sk);
    (sk, pk)
}

/// HNDL negative test: an attacker recording the entire wire v2 handshake and
/// encrypted 0x06 traffic — and later recovering EVERY X25519 static and
/// ephemeral private key (a quantum adversary breaking Curve25519) — MUST NOT
/// be able to decrypt the recorded application message without the ML-KEM-768
/// decapsulation key.
#[test]
fn hndl_attacker_with_all_x25519_secrets_cannot_decrypt_v2_traffic() {
    let (alice_static_sk, alice_static_pk) = deterministic_x25519(0x11);
    let (_bob_static_sk, bob_static_pk) = deterministic_x25519(0x22);
    let (alice_eph_sk, alice_eph_pk) = deterministic_x25519(0x33);
    let (_bob_eph_sk, bob_eph_pk) = deterministic_x25519(0x44);

    // Honest v2 handshake: Alice generates ML-KEM-768 (dk, ek), Bob encapsulates.
    let (alice_dk, alice_ek) = MlKem768DecapsulationKey::generate().unwrap();
    let (mlkem_ct, bob_mlkem_ss) = encapsulate(&alice_ek).unwrap();
    let alice_mlkem_ss = alice_dk.decapsulate(&mlkem_ct).unwrap();
    assert_eq!(*alice_mlkem_ss, *bob_mlkem_ss);

    let ss = dh_or_reject(&alice_static_sk, &bob_static_pk).unwrap();
    let ee = dh_or_reject(&alice_eph_sk, &bob_eph_pk).unwrap();
    let es = dh_or_reject(&alice_eph_sk, &bob_static_pk).unwrap();
    let se = dh_or_reject(&alice_static_sk, &bob_eph_pk).unwrap();
    let hint_key = mac::compute_hint_key(&ss);

    let mut init = HandshakeInitPQ {
        signal: SignalByte::default(),
        receiver_index_hint: 0,
        receiver_index: ReceiverIndex::NONE,
        sender_index: ReceiverIndex(0x1001),
        counter: Counter(1),
        offered_versions: WIRE_VERSIONS_V1_V2,
        sender_ephemeral: alice_eph_pk.to_bytes(),
        mlkem_ek: alice_ek,
        sender_mac: [0u8; 16],
        cookie: None,
    };
    init.sender_mac = init.compute_mac(&hint_key);
    let mut resp = HandshakeRespPQ {
        signal: SignalByte::default(),
        selected_version: WIRE_VERSION_2,
        receiver_index: init.sender_index,
        sender_index: ReceiverIndex(0x2002),
        counter: Counter(1),
        sender_ephemeral: bob_eph_pk.to_bytes(),
        mlkem_ct,
        confirm_block: [0u8; HANDSHAKE_CONFIRM_BLOCK_SIZE],
    };

    let transcript = compute_v2_transcript_hash(
        &alice_static_pk,
        &bob_static_pk,
        &init.transcript_prefix(),
        &resp.aad_bytes(),
        init.offered_versions,
        resp.selected_version,
    );

    let honest_secrets = V2HybridSecrets {
        ss: &ss,
        ee: &ee,
        es: &es,
        se: &se,
        mlkem_ss: &alice_mlkem_ss,
    };
    let (confirm_key, confirm_tag) = derive_v2_confirm(&honest_secrets, &transcript);
    let mut confirm_buf = BytesMut::from(confirm_tag.as_slice());
    aead::encrypt_in_place(
        &confirm_key,
        resp.counter,
        &resp.aad_bytes(),
        &mut confirm_buf,
    )
    .unwrap();
    resp.confirm_block.copy_from_slice(&confirm_buf);

    let (alice_keys, _) = derive_v2_handshake(&honest_secrets, &transcript, true);

    // Alice encrypts a Type 0x06 application packet under the real v2 session key.
    let secret_plaintext = b"classified post-quantum agent delegation payload";
    let hdr = TypeSixHeader {
        signal: SignalByte::default(),
        receiver_index: resp.sender_index,
        counter: Counter(0),
        msg_id: 0,
        fragment: 0,
        total: 1,
    };
    let mut wire_pkt = BytesMut::with_capacity(TYPE_SIX_HEADER_SIZE + secret_plaintext.len() + 16);
    hdr.encode_into(&mut wire_pkt).unwrap();
    let aad = wire_pkt[..TYPE_SIX_HEADER_SIZE].to_vec();
    let mut ct_buf = BytesMut::from(&secret_plaintext[..]);
    aead::encrypt_in_place(&alice_keys.send, hdr.counter, &aad, &mut ct_buf).unwrap();
    wire_pkt.extend_from_slice(&ct_buf);

    // Quantum HNDL attacker holds ALL four X25519 secrets (alice_static_sk,
    // bob_static_sk, alice_eph_sk, bob_eph_sk) and the full recorded transcript,
    // but NOT alice_dk (so it must guess/substitute ML-KEM shared secret).
    let attacker_ss = dh_or_reject(&alice_static_sk, &bob_static_pk).unwrap();
    let attacker_ee = dh_or_reject(&alice_eph_sk, &bob_eph_pk).unwrap();
    let attacker_es = dh_or_reject(&alice_eph_sk, &bob_static_pk).unwrap();
    let attacker_se = dh_or_reject(&alice_static_sk, &bob_eph_pk).unwrap();
    assert_eq!(attacker_ss, ss);
    assert_eq!(attacker_ee, ee);
    assert_eq!(attacker_es, es);
    assert_eq!(attacker_se, se);

    for guessed_kem in [[0u8; 32], [0xFFu8; 32], ss, ee] {
        let attacker_secrets = V2HybridSecrets {
            ss: &attacker_ss,
            ee: &attacker_ee,
            es: &attacker_es,
            se: &attacker_se,
            mlkem_ss: &guessed_kem,
        };
        let (attacker_keys, _) = derive_v2_handshake(&attacker_secrets, &transcript, false);
        let mut attempt = BytesMut::from(&wire_pkt[TYPE_SIX_HEADER_SIZE..]);
        let res = aead::decrypt_in_place(&attacker_keys.recv, hdr.counter, &aad, &mut attempt);
        assert!(
            matches!(res, Err(ProofNetError::DecryptionFailed)),
            "HNDL attacker with all X25519 secrets must fail to decrypt without ML-KEM secret"
        );
    }

    // Sanity check: honest Bob holding both X25519 and ML-KEM secrets decrypts cleanly.
    let bob_secrets = V2HybridSecrets {
        ss: &ss,
        ee: &ee,
        es: &es,
        se: &se,
        mlkem_ss: &bob_mlkem_ss,
    };
    let (bob_keys, _) = derive_v2_handshake(&bob_secrets, &transcript, false);
    let mut honest_attempt = BytesMut::from(&wire_pkt[TYPE_SIX_HEADER_SIZE..]);
    aead::decrypt_in_place(&bob_keys.recv, hdr.counter, &aad, &mut honest_attempt).unwrap();
    assert_eq!(&honest_attempt[..], secret_plaintext);
}

/// Hybrid property negative test: an attacker holding the ML-KEM shared secret
/// (e.g., hypothetical future ML-KEM break) but NOT the X25519 private keys
/// MUST ALSO fail to decrypt recorded v2 traffic.
#[test]
fn hybrid_attacker_with_only_mlkem_secret_cannot_decrypt_v2_traffic() {
    let (alice_static_sk, alice_static_pk) = deterministic_x25519(0x51);
    let (_bob_static_sk, bob_static_pk) = deterministic_x25519(0x52);
    let (alice_eph_sk, alice_eph_pk) = deterministic_x25519(0x53);
    let (_bob_eph_sk, bob_eph_pk) = deterministic_x25519(0x54);

    let (alice_dk, alice_ek) = MlKem768DecapsulationKey::generate().unwrap();
    let (mlkem_ct, bob_mlkem_ss) = encapsulate(&alice_ek).unwrap();
    let alice_mlkem_ss = alice_dk.decapsulate(&mlkem_ct).unwrap();

    let ss = dh_or_reject(&alice_static_sk, &bob_static_pk).unwrap();
    let ee = dh_or_reject(&alice_eph_sk, &bob_eph_pk).unwrap();
    let es = dh_or_reject(&alice_eph_sk, &bob_static_pk).unwrap();
    let se = dh_or_reject(&alice_static_sk, &bob_eph_pk).unwrap();
    let hint_key = mac::compute_hint_key(&ss);

    let mut init = HandshakeInitPQ {
        signal: SignalByte::default(),
        receiver_index_hint: 0,
        receiver_index: ReceiverIndex::NONE,
        sender_index: ReceiverIndex(0x3003),
        counter: Counter(1),
        offered_versions: WIRE_VERSIONS_V1_V2,
        sender_ephemeral: alice_eph_pk.to_bytes(),
        mlkem_ek: alice_ek,
        sender_mac: [0u8; 16],
        cookie: None,
    };
    init.sender_mac = init.compute_mac(&hint_key);
    let resp = HandshakeRespPQ {
        signal: SignalByte::default(),
        selected_version: WIRE_VERSION_2,
        receiver_index: init.sender_index,
        sender_index: ReceiverIndex(0x4004),
        counter: Counter(1),
        sender_ephemeral: bob_eph_pk.to_bytes(),
        mlkem_ct,
        confirm_block: [0u8; HANDSHAKE_CONFIRM_BLOCK_SIZE],
    };
    let transcript = compute_v2_transcript_hash(
        &alice_static_pk,
        &bob_static_pk,
        &init.transcript_prefix(),
        &resp.aad_bytes(),
        init.offered_versions,
        resp.selected_version,
    );

    let honest_secrets = V2HybridSecrets {
        ss: &ss,
        ee: &ee,
        es: &es,
        se: &se,
        mlkem_ss: &alice_mlkem_ss,
    };
    let (alice_keys, _) = derive_v2_handshake(&honest_secrets, &transcript, true);

    let plaintext = b"hybrid secrecy requires both X25519 and ML-KEM-768";
    let aad = b"type6-header-aad";
    let mut ct = BytesMut::from(&plaintext[..]);
    aead::encrypt_in_place(&alice_keys.send, Counter(0), aad, &mut ct).unwrap();

    // Attacker knows the EXACT ML-KEM shared secret, but lacks X25519 secrets.
    let zero = [0u8; 32];
    let attacker_secrets = V2HybridSecrets {
        ss: &zero,
        ee: &zero,
        es: &zero,
        se: &zero,
        mlkem_ss: &bob_mlkem_ss,
    };
    let (attacker_keys, _) = derive_v2_handshake(&attacker_secrets, &transcript, false);
    let mut attempt = ct.clone();
    assert!(matches!(
        aead::decrypt_in_place(&attacker_keys.recv, Counter(0), aad, &mut attempt),
        Err(ProofNetError::DecryptionFailed)
    ));
}

#[test]
fn v2_happy_path_0x02_and_fragmented_0x06_and_no_0x01_emitted() {
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice_pk = *alice_id.public_key();
    let bob_pk = *bob_id.public_key();

    let alice = SessionManager::new(alice_id);
    let bob = SessionManager::new(bob_id);

    let mut trace_packet_types: Vec<u8> = Vec::new();

    // Flight 1: Alice -> Bob (0x07 HandshakeInitPQ)
    let init_bytes = alice
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    assert_eq!(init_bytes.len(), HANDSHAKE_INIT_PQ_SIZE);
    assert_eq!(init_bytes[0], PacketType::HandshakeInitPQ as u8);
    trace_packet_types.push(init_bytes[0]);

    // R4: Initiator in AwaitingConfirm MUST refuse to emit application data before 0x08!
    assert!(matches!(
        alice.prepare_outbound(PeerId(1), b"too early"),
        Err(ProofNetError::SessionNotEstablished(_))
    ));
    assert!(matches!(
        alice.prepare_outbound_data(PeerId(1), b"too early"),
        Err(ProofNetError::SessionNotEstablished(_))
    ));
    assert!(matches!(
        alice.prepare_outbound_fragmented(PeerId(1), b"too early", 1400),
        Err(ProofNetError::SessionNotEstablished(_))
    ));

    // Flight 2: Bob -> Alice (0x08 HandshakeRespPQ)
    let resp_bytes = bob
        .accept_v2_handshake_init(
            &init_bytes,
            &alice_pk,
            PeerId(0),
            Some("did:key:zAlice"),
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    assert_eq!(resp_bytes.len(), HANDSHAKE_RESP_PQ_SIZE);
    assert_eq!(resp_bytes[0], PacketType::HandshakeRespPQ as u8);
    trace_packet_types.push(resp_bytes[0]);

    // Responder starts in ResponderUnconfirmed and MUST refuse outbound sends
    // until Alice's first AEAD-authenticated packet confirms the session.
    assert!(!bob.is_session_upgraded(PeerId(0)));
    assert!(matches!(
        bob.prepare_outbound(PeerId(0), b"responder too early"),
        Err(ProofNetError::SessionNotEstablished(_))
    ));

    // Alice verifies 0x08 confirm block and completes v2 session.
    let completed_peer = alice
        .complete_v2_handshake_resp(&resp_bytes, Some("did:key:zBob"))
        .unwrap();
    assert_eq!(completed_peer, PeerId(1));

    // Exchange 0x02 Data Alice -> Bob (confirms Bob's ResponderUnconfirmed -> Upgraded).
    let pkt_02 = alice
        .prepare_outbound_data(PeerId(1), b"hello over v2 type 0x02")
        .unwrap();
    trace_packet_types.push(pkt_02.as_bytes()[0]);
    assert_eq!(pkt_02.as_bytes()[0], PacketType::Data as u8);
    let (from, plain, _) = bob.process_inbound(pkt_02.as_bytes()).unwrap();
    assert_eq!(from, PeerId(0));
    assert_eq!(plain, b"hello over v2 type 0x02");
    assert!(bob.is_session_upgraded(PeerId(0)));

    // Exchange multi-fragment 0x06 ApplicationMessage Bob -> Alice.
    let big_msg = vec![0xABu8; 4_500];
    let frags = bob
        .prepare_outbound_fragmented(PeerId(0), &big_msg, 1_400)
        .unwrap();
    assert!(frags.len() >= 4);
    let mut assembled = None;
    for f in &frags {
        trace_packet_types.push(f.as_bytes()[0]);
        assert_eq!(f.as_bytes()[0], PacketType::ApplicationMessage as u8);
        match alice.process_inbound_assembled(f.as_bytes()).unwrap() {
            InboundOutcome::FragmentBuffered(pid) => assert_eq!(pid, PeerId(1)),
            InboundOutcome::Complete(pid, payload, _) => {
                assert_eq!(pid, PeerId(1));
                assembled = Some(payload);
            }
        }
    }
    assert_eq!(assembled.unwrap(), big_msg);

    // Golden-trace assertion: ZERO 0x01 packets emitted on a v2 session!
    assert!(
        !trace_packet_types.contains(&(PacketType::DataWithEphemeral as u8)),
        "v2 trace must never emit Type 0x01: {trace_packet_types:?}"
    );
}

#[test]
fn forged_or_tampered_0x08_fails_confirm_without_killing_awaiting_confirm() {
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

    // Flip a bit inside the ML-KEM-768 ciphertext (bytes 52..1140).
    let mut forged_resp = genuine_resp.clone();
    forged_resp[100] ^= 0x01;

    let err = alice
        .complete_v2_handshake_resp(&forged_resp, None)
        .unwrap_err();
    assert!(
        matches!(err, ProofNetError::HandshakeConfirmFailed),
        "tampered ct must fail confirm, got {err:?}"
    );

    // No established keys on Alice and sending is refused, BUT pending
    // AwaitingConfirm session survives so an observer cannot DoS it (P2-1).
    assert!(!alice.is_session_upgraded(PeerId(1)));
    assert_eq!(alice.peer_count(), 1);
    assert!(alice.prepare_outbound(PeerId(1), b"nope").is_err());

    // Genuine 0x08 arriving afterward still completes the handshake cleanly.
    alice
        .complete_v2_handshake_resp(&genuine_resp, None)
        .unwrap();
    assert!(alice.is_session_upgraded(PeerId(1)));
    let pkt = alice
        .prepare_outbound(PeerId(1), b"survived forged 0x08")
        .unwrap();
    let (_, plain, _) = bob.process_inbound(pkt.as_bytes()).unwrap();
    assert_eq!(plain, b"survived forged 0x08");
}

#[test]
fn replay_of_0x08_against_completed_session_is_dropped_by_replay_window() {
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
    let resp_bytes = bob
        .accept_v2_handshake_init(
            &init_bytes,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();

    alice.complete_v2_handshake_resp(&resp_bytes, None).unwrap();

    // Replaying the same 0x08 against the completed session must be rejected by the replay window.
    let err = alice
        .complete_v2_handshake_resp(&resp_bytes, None)
        .unwrap_err();
    assert!(
        matches!(err, ProofNetError::ReplayDetected(_)),
        "0x08 replay must return ReplayDetected, got {err:?}"
    );
}

#[test]
fn v2_rekey_uses_fresh_mlkem_ek_and_retains_old_keys_for_in_flight_packets() {
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice_pk = *alice_id.public_key();
    let bob_pk = *bob_id.public_key();

    let alice = SessionManager::new(alice_id);
    let bob = SessionManager::new(bob_id);

    // Initial v2 handshake.
    let init1_bytes = alice
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let init1 = HandshakeInitPQ::decode_from(&init1_bytes).unwrap();
    let resp1_bytes = bob
        .accept_v2_handshake_init(
            &init1_bytes,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice
        .complete_v2_handshake_resp(&resp1_bytes, None)
        .unwrap();

    // Initiator's first AEAD packet confirms Bob's ResponderUnconfirmed -> Upgraded.
    let confirm_pkt = alice.prepare_outbound(PeerId(1), b"confirm init").unwrap();
    let (_, confirm_pt, _) = bob.process_inbound(confirm_pkt.as_bytes()).unwrap();
    assert_eq!(confirm_pt, b"confirm init");

    // Capture an in-flight packet encrypted under the OLD epoch before rekey completes.
    let in_flight_from_bob = bob
        .prepare_outbound(PeerId(0), b"in-flight old epoch")
        .unwrap();
    let in_flight_from_alice = alice
        .prepare_outbound(PeerId(1), b"alice old epoch")
        .unwrap();

    // Alice initiates v2 rekey (0x07 on live receiver_index with fresh ML-KEM ek).
    let rekey_init_bytes = alice
        .initiate_v2_rekey(PeerId(1), WIRE_VERSIONS_V1_V2)
        .unwrap();
    let rekey_init = HandshakeInitPQ::decode_from(&rekey_init_bytes).unwrap();
    assert_ne!(rekey_init.receiver_index, ReceiverIndex::NONE);
    assert_eq!(
        rekey_init.receiver_index,
        bob.receiver_index_for_peer(PeerId(0)).unwrap()
    );
    assert_ne!(
        rekey_init.mlkem_ek, init1.mlkem_ek,
        "rekey 0x07 MUST carry a fresh ML-KEM-768 encapsulation key"
    );

    // Bob processes rekey 0x07 and installs the new epoch in receive-only limbo
    // (keeping old epoch current for sends until Alice sends under the new epoch).
    let rekey_resp_bytes = bob
        .accept_v2_handshake_init(
            &rekey_init_bytes,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    assert_eq!(rekey_resp_bytes.len(), HANDSHAKE_RESP_PQ_SIZE);

    // Alice completes rekey 0x08; Alice moves old keys into retention.
    alice
        .complete_v2_handshake_resp(&rekey_resp_bytes, None)
        .unwrap();

    // Before Alice sends under the new epoch, Bob still sends under the OLD epoch,
    // which Alice accepts via OLD_KEY_RETENTION.
    let pre_confirm_from_bob = bob
        .prepare_outbound(PeerId(0), b"bob still on old epoch")
        .unwrap();
    let (_, pt_pre, _) = alice
        .process_inbound(pre_confirm_from_bob.as_bytes())
        .unwrap();
    assert_eq!(pt_pre, b"bob still on old epoch");

    // Messages already in flight under the OLD keys still decrypt within OLD_KEY_RETENTION!
    let (p_bob, msg_bob, _) = alice
        .process_inbound(in_flight_from_bob.as_bytes())
        .unwrap();
    assert_eq!(p_bob, PeerId(1));
    assert_eq!(msg_bob, b"in-flight old epoch");

    let (p_alice, msg_alice, _) = bob
        .process_inbound(in_flight_from_alice.as_bytes())
        .unwrap();
    assert_eq!(p_alice, PeerId(0));
    assert_eq!(msg_alice, b"alice old epoch");

    // Alice sends first packet under the new epoch -> Bob promotes next_unconfirmed -> current.
    let post_rekey = alice.prepare_outbound(PeerId(1), b"post-rekey v2").unwrap();
    let (p2, msg2, _) = bob.process_inbound(post_rekey.as_bytes()).unwrap();
    assert_eq!(p2, PeerId(0));
    assert_eq!(msg2, b"post-rekey v2");

    // Bob now sends under the promoted new epoch and Alice decrypts it cleanly.
    let bob_new_epoch = bob
        .prepare_outbound(PeerId(0), b"bob promoted new epoch")
        .unwrap();
    let (p3, msg3, _) = alice.process_inbound(bob_new_epoch.as_bytes()).unwrap();
    assert_eq!(p3, PeerId(1));
    assert_eq!(msg3, b"bob promoted new epoch");
}

#[test]
fn v2_reuses_cookie_challenge_and_admission_cap_before_mlkem() {
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice_pk = *alice_id.public_key();
    let bob_pk = *bob_id.public_key();

    let alice = SessionManager::new(alice_id);
    let bob = SessionManager::new(bob_id);
    let cookies = CookieManager::new();
    cookies.set_under_load(true);
    let src: SocketAddr = "127.0.0.1:41234".parse().unwrap();

    // Under load: 0x07 without cookie is rejected with CookieChallengeRequired BEFORE ML-KEM.
    let init_no_cookie = alice
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let err = bob
        .accept_v2_handshake_init(
            &init_no_cookie,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            Some((&cookies, src)),
        )
        .unwrap_err();
    assert!(matches!(err, ProofNetError::CookieChallengeRequired));
    assert_eq!(bob.peer_count(), 0);

    // Retry with valid cookie echoed from 0x05 CookieChallenge succeeds.
    let cookie = cookies.generate_cookie(src);
    let init_with_cookie = alice
        .retry_v2_handshake_with_cookie(PeerId(1), cookie)
        .unwrap();
    assert_eq!(init_with_cookie.len(), HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE);

    let resp = bob
        .accept_v2_handshake_init(
            &init_with_cookie,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            Some((&cookies, src)),
        )
        .unwrap();
    alice.complete_v2_handshake_resp(&resp, None).unwrap();

    let pkt = alice.prepare_outbound(PeerId(1), b"after cookie").unwrap();
    let (_, pt, _) = bob.process_inbound(pkt.as_bytes()).unwrap();
    assert_eq!(pt, b"after cookie");
}

#[test]
fn v2_handshake_deadline_reuses_upgrade_deadline() {
    let cfg = SessionConfig::new(
        Duration::from_millis(20),
        Duration::from_millis(20),
        Duration::from_millis(60),
        Duration::from_millis(10),
        // Long lifetime, so a slow run cannot expire the session first.
        Duration::from_secs(60),
        2,
    )
    .unwrap();
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice = SessionManager::new_with_config(alice_id, cfg, false);

    let _init = alice
        .initiate_v2_handshake(
            bob_id.public_key(),
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    std::thread::sleep(Duration::from_millis(30));
    let actions = alice.tick();
    assert!(
        actions
            .iter()
            .any(|(pid, act)| *pid == PeerId(1) && *act == SessionAction::UpgradeDeadlineExpired),
        "expected UpgradeDeadlineExpired for stalled v2 AwaitingConfirm session, got {actions:?}"
    );
}

#[test]
fn golden_v2_transcript_vector_reproduces_derived_keys() {
    #[derive(serde::Deserialize)]
    struct HandshakeV2TranscriptVector {
        alice_static_seed: u8,
        bob_static_seed: u8,
        alice_eph_seed: u8,
        bob_eph_seed: u8,
        mlkem_ek_fill: u8,
        mlkem_ct_fill: u8,
        mlkem_ss_hex: String,
        offered_versions: u16,
        selected_version: u16,
        expected_transcript_hash_hex: String,
        expected_confirm_key_hex: String,
        expected_confirm_tag_hex: String,
        expected_initiator_send_hex: String,
        expected_initiator_recv_hex: String,
        expected_rekey_send_hex: String,
        expected_rekey_recv_hex: String,
    }

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/handshake_v2_transcript.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let v: HandshakeV2TranscriptVector = serde_json::from_str(&raw).expect("valid JSON");

    let (a_s_sk, a_s_pk) = deterministic_x25519(v.alice_static_seed);
    let (_b_s_sk, b_s_pk) = deterministic_x25519(v.bob_static_seed);
    let (a_e_sk, a_e_pk) = deterministic_x25519(v.alice_eph_seed);
    let (_b_e_sk, b_e_pk) = deterministic_x25519(v.bob_eph_seed);

    let ss = dh_or_reject(&a_s_sk, &b_s_pk).unwrap();
    let ee = dh_or_reject(&a_e_sk, &b_e_pk).unwrap();
    let es = dh_or_reject(&a_e_sk, &b_s_pk).unwrap();
    let se = dh_or_reject(&a_s_sk, &b_e_pk).unwrap();
    let hint_key = mac::compute_hint_key(&ss);

    let mlkem_ss_vec = hex::decode(&v.mlkem_ss_hex).unwrap();
    let mlkem_ss: [u8; 32] = mlkem_ss_vec.try_into().unwrap();

    let mut init = HandshakeInitPQ {
        signal: SignalByte::default(),
        receiver_index_hint: 0,
        receiver_index: ReceiverIndex::NONE,
        sender_index: ReceiverIndex(0x0102_0304),
        counter: Counter(1),
        offered_versions: v.offered_versions,
        sender_ephemeral: a_e_pk.to_bytes(),
        mlkem_ek: [v.mlkem_ek_fill; ML_KEM_768_EK_LEN],
        sender_mac: [0u8; 16],
        cookie: None,
    };
    init.sender_mac = init.compute_mac(&hint_key);
    let resp = HandshakeRespPQ {
        signal: SignalByte::default(),
        selected_version: v.selected_version,
        receiver_index: init.sender_index,
        sender_index: ReceiverIndex(0x0506_0708),
        counter: Counter(1),
        sender_ephemeral: b_e_pk.to_bytes(),
        mlkem_ct: [v.mlkem_ct_fill; ML_KEM_768_CT_LEN],
        confirm_block: [0u8; HANDSHAKE_CONFIRM_BLOCK_SIZE],
    };

    let transcript = compute_v2_transcript_hash(
        &a_s_pk,
        &b_s_pk,
        &init.transcript_prefix(),
        &resp.aad_bytes(),
        v.offered_versions,
        v.selected_version,
    );
    assert_eq!(hex::encode(transcript), v.expected_transcript_hash_hex);

    let secrets = V2HybridSecrets {
        ss: &ss,
        ee: &ee,
        es: &es,
        se: &se,
        mlkem_ss: &mlkem_ss,
    };
    let (confirm_key, confirm_tag) = derive_v2_confirm(&secrets, &transcript);
    assert_eq!(
        hex::encode(confirm_key.as_bytes()),
        v.expected_confirm_key_hex
    );
    assert_eq!(hex::encode(*confirm_tag), v.expected_confirm_tag_hex);

    let (init_keys, phase) = derive_v2_handshake(&secrets, &transcript, true);
    let (resp_keys, resp_phase) = derive_v2_handshake(&secrets, &transcript, false);
    assert_eq!(phase.0, 1);
    assert_eq!(resp_phase.0, 1);
    assert_eq!(init_keys.send.as_bytes(), resp_keys.recv.as_bytes());
    assert_eq!(init_keys.recv.as_bytes(), resp_keys.send.as_bytes());
    assert_eq!(
        hex::encode(init_keys.send.as_bytes()),
        v.expected_initiator_send_hex
    );
    assert_eq!(
        hex::encode(init_keys.recv.as_bytes()),
        v.expected_initiator_recv_hex
    );

    let (rekey_keys, rekey_phase) = derive_v2_rekey(&secrets, &transcript, true, phase);
    assert_eq!(rekey_phase.0, 2);
    assert_eq!(
        hex::encode(rekey_keys.send.as_bytes()),
        v.expected_rekey_send_hex
    );
    assert_eq!(
        hex::encode(rekey_keys.recv.as_bytes()),
        v.expected_rekey_recv_hex
    );
}

#[test]
#[ignore]
fn regenerate_v2_transcript_golden() {
    let (a_s_sk, a_s_pk) = deterministic_x25519(17);
    let (_b_s_sk, b_s_pk) = deterministic_x25519(34);
    let (a_e_sk, a_e_pk) = deterministic_x25519(51);
    let (_b_e_sk, b_e_pk) = deterministic_x25519(68);

    let ss = dh_or_reject(&a_s_sk, &b_s_pk).unwrap();
    let ee = dh_or_reject(&a_e_sk, &b_e_pk).unwrap();
    let es = dh_or_reject(&a_e_sk, &b_s_pk).unwrap();
    let se = dh_or_reject(&a_s_sk, &b_e_pk).unwrap();
    let hint_key = mac::compute_hint_key(&ss);
    let mlkem_ss = [0x7eu8; 32];

    let mut init = HandshakeInitPQ {
        signal: SignalByte::default(),
        receiver_index_hint: 0,
        receiver_index: ReceiverIndex::NONE,
        sender_index: ReceiverIndex(0x0102_0304),
        counter: Counter(1),
        offered_versions: 3,
        sender_ephemeral: a_e_pk.to_bytes(),
        mlkem_ek: [90u8; ML_KEM_768_EK_LEN],
        sender_mac: [0u8; 16],
        cookie: None,
    };
    init.sender_mac = init.compute_mac(&hint_key);
    let resp = HandshakeRespPQ {
        signal: SignalByte::default(),
        selected_version: 2,
        receiver_index: init.sender_index,
        sender_index: ReceiverIndex(0x0506_0708),
        counter: Counter(1),
        sender_ephemeral: b_e_pk.to_bytes(),
        mlkem_ct: [165u8; ML_KEM_768_CT_LEN],
        confirm_block: [0u8; HANDSHAKE_CONFIRM_BLOCK_SIZE],
    };

    let transcript = compute_v2_transcript_hash(
        &a_s_pk,
        &b_s_pk,
        &init.transcript_prefix(),
        &resp.aad_bytes(),
        3,
        2,
    );
    let secrets = V2HybridSecrets {
        ss: &ss,
        ee: &ee,
        es: &es,
        se: &se,
        mlkem_ss: &mlkem_ss,
    };
    let (confirm_key, confirm_tag) = derive_v2_confirm(&secrets, &transcript);
    let (init_keys, phase) = derive_v2_handshake(&secrets, &transcript, true);
    let (rekey_keys, _) = derive_v2_rekey(&secrets, &transcript, true, phase);

    let json = serde_json::json!({
        "alice_eph_seed": 51,
        "alice_static_seed": 17,
        "bob_eph_seed": 68,
        "bob_static_seed": 34,
        "expected_confirm_key_hex": hex::encode(confirm_key.as_bytes()),
        "expected_confirm_tag_hex": hex::encode(*confirm_tag),
        "expected_initiator_recv_hex": hex::encode(init_keys.recv.as_bytes()),
        "expected_initiator_send_hex": hex::encode(init_keys.send.as_bytes()),
        "expected_rekey_recv_hex": hex::encode(rekey_keys.recv.as_bytes()),
        "expected_rekey_send_hex": hex::encode(rekey_keys.send.as_bytes()),
        "expected_transcript_hash_hex": hex::encode(transcript),
        "mlkem_ct_fill": 165,
        "mlkem_ek_fill": 90,
        "mlkem_ss_hex": hex::encode(mlkem_ss),
        "offered_versions": 3,
        "selected_version": 2,
    });
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/handshake_v2_transcript.json");
    std::fs::write(
        &path,
        format!("{}\n", serde_json::to_string_pretty(&json).unwrap()),
    )
    .unwrap();
}

#[test]
fn responder_drops_state_on_tampered_0x07_and_session_allocate_send_refused_in_awaiting_confirm() {
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice_pk = *alice_id.public_key();
    let bob_pk = *bob_id.public_key();

    // Direct Session::new_v2_initiator check: allocate_send returns None in AwaitingConfirm (R4).
    let (sess, _init) = layr0_core::crypto::session::Session::new_v2_initiator(
        alice_id.secret(),
        alice_pk,
        bob_pk,
        ReceiverIndex(77),
        WIRE_VERSIONS_V1_V2,
        None,
        &SessionConfig::default(),
    )
    .unwrap();
    assert_eq!(
        sess.state(),
        layr0_core::types::SessionState::AwaitingConfirm
    );
    assert!(
        sess.allocate_send().is_none(),
        "allocate_send must return None while AwaitingConfirm"
    );

    // Tampered 0x07 (bad MAC or malformed ML-KEM ek) leaves zero responder state.
    let alice = SessionManager::new(alice_id);
    let bob = SessionManager::new(bob_id);
    let mut init_bytes = alice
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();

    // Corrupt MAC byte -> rejected before ML-KEM, zero responder state.
    let mut bad_mac = init_bytes.clone();
    bad_mac[1240] ^= 0xFF;
    assert!(bob
        .accept_v2_handshake_init(
            &bad_mac,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None
        )
        .is_err());
    assert_eq!(bob.peer_count(), 0);

    // Corrupt ML-KEM ek to invalid modulus (all 0xFF) -> rejected, zero responder state.
    for b in &mut init_bytes[54..54 + ML_KEM_768_EK_LEN] {
        *b = 0xFF;
    }
    assert!(bob
        .accept_v2_handshake_init(
            &init_bytes,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None
        )
        .is_err());
    assert_eq!(bob.peer_count(), 0);
}

/// P1-1 falsifying negative test:
/// 1. MITM substitutes its own valid ML-KEM-768 encapsulation key in 0x07
///    while preserving Alice's sender_ephemeral and sender_mac -> responder
///    MUST reject outright via full-prefix MAC (zero responder state).
/// 2. An honest unconfirmed responder MUST refuse to emit application data
///    until Alice's first AEAD-authenticated packet confirms the session.
#[test]
fn mitm_swapping_mlkem_ek_in_0x07_is_rejected_and_unconfirmed_responder_refuses_send() {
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

    // MITM generates a valid ML-KEM-768 keypair and swaps mlkem_ek into 0x07.
    let (_mitm_dk, mitm_ek) = MlKem768DecapsulationKey::generate().unwrap();
    let mut swapped = init_bytes.clone();
    swapped[54..54 + ML_KEM_768_EK_LEN].copy_from_slice(&mitm_ek);

    let err = bob
        .accept_v2_handshake_init(
            &swapped,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap_err();
    assert!(
        matches!(err, ProofNetError::InvalidSetupMac(_)),
        "MITM mlkem_ek swap must fail full-prefix MAC, got {err:?}"
    );
    assert_eq!(bob.peer_count(), 0);

    // Honest 0x07 succeeds, but Bob stays ResponderUnconfirmed and refuses sends.
    let resp_bytes = bob
        .accept_v2_handshake_init(
            &init_bytes,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    assert!(!bob.is_session_upgraded(PeerId(0)));
    assert!(matches!(
        bob.prepare_outbound(PeerId(0), b"unconfirmed"),
        Err(ProofNetError::SessionNotEstablished(_))
    ));
    assert!(matches!(
        bob.prepare_outbound_data(PeerId(0), b"unconfirmed"),
        Err(ProofNetError::SessionNotEstablished(_))
    ));
    assert!(matches!(
        bob.prepare_outbound_fragmented(PeerId(0), b"unconfirmed", 1400),
        Err(ProofNetError::SessionNotEstablished(_))
    ));

    // Once Alice confirms 0x08 and delivers her first AEAD packet, Bob upgrades and can send.
    alice.complete_v2_handshake_resp(&resp_bytes, None).unwrap();
    let first = alice
        .prepare_outbound(PeerId(1), b"initiator confirms")
        .unwrap();
    let (_, pt, _) = bob.process_inbound(first.as_bytes()).unwrap();
    assert_eq!(pt, b"initiator confirms");
    assert!(bob.is_session_upgraded(PeerId(0)));

    let reply = bob.prepare_outbound(PeerId(0), b"bob confirmed").unwrap();
    let (_, reply_pt, _) = alice.process_inbound(reply.as_bytes()).unwrap();
    assert_eq!(reply_pt, b"bob confirmed");
}

/// P1-2 falsifying negative test:
/// 1. Replaying a previously accepted initial 0x07 against an established
///    session MUST be rejected with ReplayDetected, leaving the live session
///    intact and passing traffic.
/// 2. A fresh higher-counter initial 0x07 (e.g. restarted initiator) installs
///    a non-destructive candidate without tearing down the live session until
///    confirmed by an AEAD-valid packet under the candidate keys.
#[test]
fn replayed_initial_0x07_is_rejected_and_preserves_live_session() {
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice_b64 = alice_id.private_key_base64();
    let alice_pk = *alice_id.public_key();
    let bob_pk = *bob_id.public_key();

    let alice = SessionManager::new(alice_id);
    let bob = SessionManager::new(bob_id);

    // Establish and confirm initial v2 session.
    let captured_init = alice
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let resp1 = bob
        .accept_v2_handshake_init(
            &captured_init,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice.complete_v2_handshake_resp(&resp1, None).unwrap();
    let m1 = alice.prepare_outbound(PeerId(1), b"live-1").unwrap();
    assert_eq!(bob.process_inbound(m1.as_bytes()).unwrap().1, b"live-1");

    // Attacker replays captured valid initial 0x07 -> MUST fail ReplayDetected.
    let replay_err = bob
        .accept_v2_handshake_init(
            &captured_init,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap_err();
    assert!(
        matches!(replay_err, ProofNetError::ReplayDetected(_)),
        "replayed 0x07 must return ReplayDetected, got {replay_err:?}"
    );

    // Live session MUST remain completely intact and continue bidirectional traffic!
    let m2 = alice.prepare_outbound(PeerId(1), b"still-alive").unwrap();
    assert_eq!(
        bob.process_inbound(m2.as_bytes()).unwrap().1,
        b"still-alive"
    );
    let m3 = bob.prepare_outbound(PeerId(0), b"bob-still-alive").unwrap();
    assert_eq!(
        alice.process_inbound(m3.as_bytes()).unwrap().1,
        b"bob-still-alive"
    );

    // Now simulate a restarted Alice sending a fresh higher-counter initial 0x07.
    let alice_restarted = SessionManager::new(IdentityKeypair::from_base64(&alice_b64).unwrap());
    let fresh_init = alice_restarted
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let candidate_resp = bob
        .accept_v2_handshake_init(
            &fresh_init,
            &alice_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();

    // Before restarted Alice confirms, the original live session STILL carries traffic!
    let m4 = alice
        .prepare_outbound(PeerId(1), b"old-still-live-before-confirm")
        .unwrap();
    assert_eq!(
        bob.process_inbound(m4.as_bytes()).unwrap().1,
        b"old-still-live-before-confirm"
    );

    // Restarted Alice completes 0x08 and sends her first AEAD packet -> Bob promotes candidate.
    alice_restarted
        .complete_v2_handshake_resp(&candidate_resp, None)
        .unwrap();
    let new_m1 = alice_restarted
        .prepare_outbound(PeerId(1), b"restarted-alice-confirmed")
        .unwrap();
    assert_eq!(
        bob.process_inbound(new_m1.as_bytes()).unwrap().1,
        b"restarted-alice-confirmed"
    );

    // Bob now replies on the promoted new session, and old Alice packets are rejected.
    let new_reply = bob
        .prepare_outbound(PeerId(0), b"bob-on-promoted-session")
        .unwrap();
    assert_eq!(
        alice_restarted
            .process_inbound(new_reply.as_bytes())
            .unwrap()
            .1,
        b"bob-on-promoted-session"
    );
    let stale_old = alice.prepare_outbound(PeerId(1), b"stale-old").unwrap();
    assert!(bob.process_inbound(stale_old.as_bytes()).is_err());
}

/// P2-3 glare test: when both peers simultaneously call initiate_v2_rekey,
/// lower static public key deterministically wins the initiator role and
/// ignores the peer's 0x07 (RekeyGlareIgnored), higher static public key
/// yields and responds, and both converge on identical new hybrid keys.
#[test]
fn simultaneous_v2_rekey_glare_converges_deterministically() {
    let id_a = IdentityKeypair::generate();
    let id_b = IdentityKeypair::generate();
    let (winner_id, loser_id) = if id_a.public_key().as_bytes() < id_b.public_key().as_bytes() {
        (id_a, id_b)
    } else {
        (id_b, id_a)
    };
    let winner_pk = *winner_id.public_key();
    let loser_pk = *loser_id.public_key();

    let winner = SessionManager::new(winner_id);
    let loser = SessionManager::new(loser_id);

    // Establish and confirm initial v2 session (loser initiates initial handshake
    // so we also verify glare tiebreak is strictly by static pubkey, not initial role).
    let init = loser
        .initiate_v2_handshake(
            &winner_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let resp = winner
        .accept_v2_handshake_init(
            &init,
            &loser_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    loser.complete_v2_handshake_resp(&resp, None).unwrap();
    let first = loser.prepare_outbound(PeerId(1), b"init-confirm").unwrap();
    assert_eq!(
        winner.process_inbound(first.as_bytes()).unwrap().1,
        b"init-confirm"
    );

    // Simultaneous rekey glare: BOTH enter Rekeying and emit 0x07.
    let winner_rekey_init = winner
        .initiate_v2_rekey(PeerId(0), WIRE_VERSIONS_V1_V2)
        .unwrap();
    let loser_rekey_init = loser
        .initiate_v2_rekey(PeerId(1), WIRE_VERSIONS_V1_V2)
        .unwrap();

    // Cross-deliver: winner ignores loser's 0x07 (RekeyGlareIgnored); loser yields and responds.
    let glare_err = winner
        .accept_v2_handshake_init(
            &loser_rekey_init,
            &loser_pk,
            PeerId(0),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap_err();
    assert!(
        matches!(glare_err, ProofNetError::RekeyGlareIgnored),
        "lower static pubkey must ignore peer's concurrent rekey 0x07, got {glare_err:?}"
    );

    let loser_rekey_resp = loser
        .accept_v2_handshake_init(
            &winner_rekey_init,
            &winner_pk,
            PeerId(1),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();

    // Winner completes rekey with loser's 0x08 and sends first packet under new epoch.
    winner
        .complete_v2_handshake_resp(&loser_rekey_resp, None)
        .unwrap();
    let from_winner = winner
        .prepare_outbound(PeerId(0), b"post-glare from winner")
        .unwrap();
    assert_eq!(
        loser.process_inbound(from_winner.as_bytes()).unwrap().1,
        b"post-glare from winner"
    );

    // Loser promotes new epoch on receiving winner's packet and replies under identical keys.
    let from_loser = loser
        .prepare_outbound(PeerId(1), b"post-glare from loser")
        .unwrap();
    assert_eq!(
        winner.process_inbound(from_loser.as_bytes()).unwrap().1,
        b"post-glare from loser"
    );
}
