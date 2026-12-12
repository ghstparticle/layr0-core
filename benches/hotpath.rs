use criterion::{black_box, criterion_group, criterion_main, Criterion};

use layr0_core::identity::keypair::{ed25519_public_to_x25519, verify_signature, SigningIdentity};
use layr0_core::identity::IdentityKeypair;
use layr0_core::protocol::wire::WIRE_VERSIONS_V1_V2;
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{decode_setup_payload, SessionManager, SetupRole};
use layr0_core::types::OversightMode;

/// Two peers with receiver indices exchanged, sessions still Initial.
fn setup_initial_pair() -> (SessionManager, SessionManager) {
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice_pub = *alice_id.public_key();
    let bob_pub = *bob_id.public_key();

    let alice = SessionManager::new(alice_id);
    let bob = SessionManager::new(bob_id);

    alice
        .add_peer(&bob_pub, PeerId(1), OversightMode::Autonomous)
        .unwrap();
    bob.add_peer(&alice_pub, PeerId(0), OversightMode::Autonomous)
        .unwrap();

    let alice_recv = alice.receiver_index_for_peer(PeerId(1)).unwrap();
    let bob_recv = bob.receiver_index_for_peer(PeerId(0)).unwrap();
    alice.set_peer_receiver_index(PeerId(1), bob_recv).unwrap();
    bob.set_peer_receiver_index(PeerId(0), alice_recv).unwrap();
    (alice, bob)
}

/// Two fully established peers (ephemeral upgrade done), ready for traffic.
fn setup_pair() -> (SessionManager, SessionManager) {
    let (alice, bob) = setup_initial_pair();
    // Traffic requires the ephemeral upgrade (GHST-1393): swap session ephemerals
    // the way session_setup does.
    let alice_eph = decode_setup_payload(&alice.session_setup_payload(PeerId(1)).unwrap()).unwrap();
    let bob_eph = decode_setup_payload(&bob.session_setup_payload(PeerId(0)).unwrap()).unwrap();
    alice
        .complete_ephemeral_exchange(PeerId(1), bob_eph)
        .unwrap();
    bob.complete_ephemeral_exchange(PeerId(0), alice_eph)
        .unwrap();

    (alice, bob)
}

fn bench_prepare_outbound(c: &mut Criterion) {
    let (alice, _bob) = setup_pair();
    let payload = [0x42u8; 256];

    c.bench_function("prepare_outbound (256B)", |b| {
        b.iter(|| {
            alice
                .prepare_outbound(black_box(PeerId(1)), black_box(&payload))
                .unwrap()
        })
    });
}

fn bench_process_inbound(c: &mut Criterion) {
    let (alice, bob) = setup_pair();
    let payload = [0x42u8; 256];
    let packet = alice.prepare_outbound(PeerId(1), &payload).unwrap();
    let _packet_bytes = packet.as_bytes().to_vec();

    // Need fresh packets each iter since replay protection rejects reuse
    c.bench_function("process_inbound (256B)", |b| {
        b.iter_custom(|iters| {
            let start = std::time::Instant::now();
            for _ in 0..iters {
                let pkt = alice.prepare_outbound(PeerId(1), &payload).unwrap();
                let _ = black_box(bob.process_inbound(pkt.as_bytes()));
            }
            start.elapsed()
        })
    });
}

fn bench_full_roundtrip(c: &mut Criterion) {
    let (alice, bob) = setup_pair();
    let payload = [0x42u8; 256];

    c.bench_function("full_roundtrip (256B)", |b| {
        b.iter_custom(|iters| {
            let start = std::time::Instant::now();
            for _ in 0..iters {
                let pkt = alice
                    .prepare_outbound(PeerId(1), black_box(&payload))
                    .unwrap();
                let _ = black_box(bob.process_inbound(pkt.as_bytes()));
            }
            start.elapsed()
        })
    });
}

fn bench_add_peer(c: &mut Criterion) {
    let bob_id = IdentityKeypair::generate();
    let bob_pub = *bob_id.public_key();

    c.bench_function("add_peer (DH derivation)", |b| {
        b.iter(|| {
            let alice_id = IdentityKeypair::generate();
            let alice = SessionManager::new(alice_id);
            alice
                .add_peer(black_box(&bob_pub), PeerId(0), OversightMode::Autonomous)
                .unwrap();
        })
    });
}

fn bench_ephemeral_upgrade(c: &mut Criterion) {
    c.bench_function("ephemeral_upgrade", |b| {
        b.iter_custom(|iters| {
            // Build the Initial pairs OUTSIDE the timed region so only the
            // ephemeral exchange + 4-DH upgrade is measured (not identity
            // generation, add_peer, or teardown).
            let pairs: Vec<_> = (0..iters).map(|_| setup_initial_pair()).collect();
            let start = std::time::Instant::now();
            for (alice, bob) in &pairs {
                let (alice_eph, _) = alice.initiate_ephemeral_exchange(PeerId(1)).unwrap();
                let (bob_eph, _) = bob.initiate_ephemeral_exchange(PeerId(0)).unwrap();
                alice
                    .complete_ephemeral_exchange(PeerId(1), bob_eph)
                    .unwrap();
                bob.complete_ephemeral_exchange(PeerId(0), alice_eph)
                    .unwrap();
            }
            let elapsed = start.elapsed();
            drop(pairs);
            elapsed
        })
    });
}

fn bench_v2_hybrid_handshake(c: &mut Criterion) {
    c.bench_function("v2_hybrid_handshake", |b| {
        b.iter_custom(|iters| {
            let pairs: Vec<_> = (0..iters)
                .map(|_| {
                    let a_id = IdentityKeypair::generate();
                    let b_id = IdentityKeypair::generate();
                    let a_pk = *a_id.public_key();
                    let b_pk = *b_id.public_key();
                    (
                        SessionManager::new(a_id),
                        a_pk,
                        SessionManager::new(b_id),
                        b_pk,
                    )
                })
                .collect();
            let start = std::time::Instant::now();
            for (alice, alice_pk, bob, bob_pk) in &pairs {
                let init = alice
                    .initiate_v2_handshake(
                        bob_pk,
                        PeerId(1),
                        OversightMode::Autonomous,
                        WIRE_VERSIONS_V1_V2,
                        None,
                    )
                    .unwrap();
                let resp = bob
                    .accept_v2_handshake_init(
                        &init,
                        alice_pk,
                        PeerId(0),
                        None,
                        OversightMode::Autonomous,
                        None,
                    )
                    .unwrap();
                alice.complete_v2_handshake_resp(&resp, None).unwrap();
            }
            let elapsed = start.elapsed();
            drop(pairs);
            elapsed
        })
    });
}

fn bench_session_setup_mac(c: &mut Criterion) {
    let (alice, _bob) = setup_pair();

    c.bench_function("session_setup_mac", |b| {
        b.iter(|| {
            alice.session_setup_mac(
                black_box(PeerId(1)),
                black_box(SetupRole::Initiator),
                black_box(42),
            )
        })
    });
}

fn bench_ed25519_sign(c: &mut Criterion) {
    let identity = SigningIdentity::generate();
    let message = [0x42u8; 256];

    c.bench_function("ed25519_sign (256B)", |b| {
        b.iter(|| identity.sign(black_box(&message)))
    });
}

fn bench_ed25519_verify(c: &mut Criterion) {
    let identity = SigningIdentity::generate();
    let message = [0x42u8; 256];
    let sig = identity.sign(&message);

    c.bench_function("ed25519_verify (256B)", |b| {
        b.iter(|| {
            verify_signature(
                identity.verifying_key(),
                black_box(&message),
                black_box(&sig),
            )
        })
    });
}

fn bench_ed25519_to_x25519(c: &mut Criterion) {
    let identity = SigningIdentity::generate();
    let vk_bytes = *identity.verifying_key().as_bytes();

    c.bench_function("ed25519_to_x25519", |b| {
        b.iter(|| ed25519_public_to_x25519(black_box(&vk_bytes)))
    });
}

criterion_group!(
    benches,
    bench_prepare_outbound,
    bench_process_inbound,
    bench_full_roundtrip,
    bench_add_peer,
    bench_ephemeral_upgrade,
    bench_v2_hybrid_handshake,
    bench_session_setup_mac,
    bench_ed25519_sign,
    bench_ed25519_verify,
    bench_ed25519_to_x25519,
);
criterion_main!(benches);
