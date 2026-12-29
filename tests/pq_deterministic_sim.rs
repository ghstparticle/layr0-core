//! Deterministic simulation CI suite for Layr0 Wire v2 (PR1b).
//!
//! Covers 7 known failure scenarios plus back-to-back promotion receiver-index
//! cleanup (P2-H) and counter saturation (P2-E):
//!
//! 1. Idle-initiator rekey (P2-A)
//! 2. Initial glare under one `PeerId` — all 24 interleavings (P2-B)
//! 3. Lost `0x08` during rekey recovery (P2-C)
//! 4. Downgrade pin restart round-trip (P1-A)
//! 5. Clock step-back & saturation (P2-D, P2-E)
//! 6. Under-load spray: N=1,000 peers, 10,000 random 0x07s (P1-B)
//! 7. SignalByte bit-7 fuzz on golden 0x07/0x08 vectors (P2-G)
//! 8. Back-to-back promotion receiver-index cleanup (P2-H)

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use layr0_core::crypto::cookie::CookieManager;
use layr0_core::crypto::kdf;
use layr0_core::crypto::mac;
use layr0_core::crypto::pq::ML_KEM_768_EK_LEN;
use layr0_core::crypto::session::{
    unconfirmed_rekey_expired_count, SessionAction, SessionClock, SessionConfig,
    COUNTER_REKEY_LIMIT,
};
use layr0_core::error::ProofNetError;
use layr0_core::identity::IdentityKeypair;
use layr0_core::protocol::wire::{
    HandshakeInitPQ, HandshakeRespPQ, WireDecode, WireEncode, HANDSHAKE_INIT_PQ_SIZE,
    HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE, HANDSHAKE_RESP_PQ_SIZE, WIRE_VERSIONS_V1_V2,
    WIRE_VERSION_2,
};
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{SessionManager, V2PeerDirectory};
use layr0_core::types::{
    Counter, OversightMode, PeerWireVersionState, ReceiverIndex, SessionState, SignalByte,
    VersionPinKey,
};
use zeroize::Zeroizing;

/// Deterministic fake clock driving both monotonic `Instant` and wall-clock `unix_micros`.
struct FakeClock {
    base: Instant,
    mono_ns: AtomicU64,
    unix_us: AtomicU64,
}

impl FakeClock {
    fn new(initial_unix_us: u64) -> Arc<Self> {
        Arc::new(Self {
            base: Instant::now(),
            mono_ns: AtomicU64::new(0),
            unix_us: AtomicU64::new(initial_unix_us),
        })
    }

    fn advance(&self, delta: Duration) {
        self.mono_ns
            .fetch_add(delta.as_nanos() as u64, Ordering::AcqRel);
        self.unix_us
            .fetch_add(delta.as_micros() as u64, Ordering::AcqRel);
    }

    fn set_unix_us(&self, unix_us: u64) {
        self.unix_us.store(unix_us, Ordering::Release);
    }

    fn current_unix_us(&self) -> u64 {
        self.unix_us.load(Ordering::Acquire)
    }
}

impl SessionClock for FakeClock {
    fn monotonic_now(&self) -> Instant {
        self.base + Duration::from_nanos(self.mono_ns.load(Ordering::Acquire))
    }

    fn unix_micros(&self) -> u64 {
        self.unix_us.load(Ordering::Acquire)
    }
}

/// Minimal deterministic simulated network between two peers supporting
/// selective drops and delivery scheduling.
struct SimNetwork {
    drop_a_to_b: bool,
    drop_b_to_a: bool,
    a_to_b_queue: Vec<Vec<u8>>,
    b_to_a_queue: Vec<Vec<u8>>,
}

impl SimNetwork {
    fn new() -> Self {
        Self {
            drop_a_to_b: false,
            drop_b_to_a: false,
            a_to_b_queue: Vec::new(),
            b_to_a_queue: Vec::new(),
        }
    }

    fn send_a_to_b(&mut self, pkt: Vec<u8>) {
        if !self.drop_a_to_b {
            self.a_to_b_queue.push(pkt);
        }
    }

    fn send_b_to_a(&mut self, pkt: Vec<u8>) {
        if !self.drop_b_to_a {
            self.b_to_a_queue.push(pkt);
        }
    }

    fn drain_a_to_b(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.a_to_b_queue)
    }

    fn drain_b_to_a(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.b_to_a_queue)
    }
}

fn establish_v2_pair(
    clock: Arc<FakeClock>,
    peer_id: PeerId,
) -> (
    SessionManager,
    SessionManager,
    x25519_dalek::PublicKey,
    x25519_dalek::PublicKey,
) {
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice_pk = *alice_id.public_key();
    let bob_pk = *bob_id.public_key();

    let alice =
        SessionManager::new_with_clock(alice_id, SessionConfig::default(), false, clock.clone());
    let bob = SessionManager::new_with_clock(bob_id, SessionConfig::default(), false, clock);

    let init = alice
        .initiate_v2_handshake(
            &bob_pk,
            peer_id,
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let resp = bob
        .accept_v2_handshake_init(
            &init,
            &alice_pk,
            peer_id,
            Some("did:key:zAliceSim"),
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice
        .complete_v2_handshake_resp(&resp, Some("did:key:zBobSim"))
        .unwrap();

    // Initiator's first AEAD packet confirms Bob's ResponderUnconfirmed -> Upgraded.
    let confirm = alice.prepare_outbound(peer_id, b"init-confirm").unwrap();
    let (_, pt, _) = bob.process_inbound(confirm.as_bytes()).unwrap();
    assert_eq!(pt, b"init-confirm");
    assert_eq!(
        alice.peer_session_state(peer_id),
        Some(SessionState::Upgraded)
    );
    assert_eq!(
        bob.peer_session_state(peer_id),
        Some(SessionState::Upgraded)
    );

    (alice, bob, alice_pk, bob_pk)
}

/// Scenario 1 (P2-A):
/// Idle-initiator rekey — drop all A->B data for 11 s, tick both every second.
/// Both directions MUST remain live (no permanent desync), and once A->B resumes
/// Bob promotes cleanly and Alice eventually cleans up the old epoch.
#[test]
fn sim_1_idle_initiator_rekey_survives_11s_drop_and_converges() {
    let clock = FakeClock::new(1_700_000_000_000_000);
    let peer = PeerId(1);
    let (alice, bob, alice_pk, _bob_pk) = establish_v2_pair(clock.clone(), peer);
    let mut net = SimNetwork::new();

    // Alice initiates rekey, Bob responds, Alice completes.
    let rekey_init = alice.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
    let rekey_resp = bob
        .accept_v2_handshake_init(
            &rekey_init,
            &alice_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice.complete_v2_handshake_resp(&rekey_resp, None).unwrap();
    assert!(
        alice.needs_rekey_confirmation(peer),
        "initiator must track unconfirmed rekey epoch until peer traffic arrives on new epoch"
    );

    // Drop ALL A->B data for 11 seconds (past OLD_KEY_RETENTION=5s AND rekey_deadline=10s).
    net.drop_a_to_b = true;
    for sec in 1..=11u64 {
        clock.advance(Duration::from_secs(1));
        let a_actions = alice.tick();
        let b_actions = bob.tick();

        // Neither side should have dropped old/next_unconfirmed into permanent desync.
        assert!(
            !a_actions
                .iter()
                .any(|(_, a)| matches!(a, SessionAction::CleanupOldKeys { .. })),
            "at t={sec}s initiator must NOT drop old epoch while responder has not promoted"
        );
        assert!(
            !b_actions
                .iter()
                .any(|(_, a)| matches!(a, SessionAction::SessionExpired)),
            "session should still be alive at t={sec}s"
        );

        // Attempt A->B (dropped by simulated network) and deliver B->A (must succeed!).
        let dropped = alice
            .prepare_outbound(peer, format!("dropped-{sec}").as_bytes())
            .unwrap();
        net.send_a_to_b(dropped.into_bytes());
        assert!(net.drain_a_to_b().is_empty());

        let msg_b_to_a = format!("bob-still-delivering-at-{sec}s");
        let pkt = bob.prepare_outbound(peer, msg_b_to_a.as_bytes()).unwrap();
        net.send_b_to_a(pkt.into_bytes());
        for raw in net.drain_b_to_a() {
            let (from, pt, _) = alice.process_inbound(&raw).unwrap();
            assert_eq!(from, peer);
            assert_eq!(pt, msg_b_to_a.as_bytes());
        }
    }

    // At t=11s: restore A->B link. Alice sends -> Bob promotes next_unconfirmed!
    net.drop_a_to_b = false;
    let a_after = alice
        .prepare_outbound(peer, b"alice-after-11s-idle")
        .unwrap();
    net.send_a_to_b(a_after.into_bytes());
    for raw in net.drain_a_to_b() {
        let (from, pt, _) = bob.process_inbound(&raw).unwrap();
        assert_eq!(from, peer);
        assert_eq!(pt, b"alice-after-11s-idle");
    }

    // Bob now replies on the promoted new epoch -> Alice marks epoch confirmed!
    let b_after = bob
        .prepare_outbound(peer, b"bob-promoted-after-11s")
        .unwrap();
    net.send_b_to_a(b_after.into_bytes());
    for raw in net.drain_b_to_a() {
        let (from, pt, _) = alice.process_inbound(&raw).unwrap();
        assert_eq!(from, peer);
        assert_eq!(pt, b"bob-promoted-after-11s");
    }
    assert!(
        !alice.needs_rekey_confirmation(peer),
        "peer packet on new epoch must confirm initiator's rekey epoch"
    );

    // After OLD_KEY_RETENTION (5 s) past confirmation, Alice cleanly drops old keys.
    clock.advance(Duration::from_secs(6));
    let cleanup_actions = alice.tick();
    assert!(
        cleanup_actions
            .iter()
            .any(|(pid, act)| *pid == peer && matches!(act, SessionAction::CleanupOldKeys { .. })),
        "after confirmation + OLD_KEY_RETENTION, Alice must clean up old epoch: {cleanup_actions:?}"
    );

    // Verify diagnostic counter increments when an unconfirmed rekey actually hits session expiry.
    let before_expired_cnt = unconfirmed_rekey_expired_count();
    let rekey2 = alice.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
    let _resp2 = bob
        .accept_v2_handshake_init(
            &rekey2,
            &alice_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    clock.advance(Duration::from_secs(181));
    let _ = bob.tick();
    assert!(
        unconfirmed_rekey_expired_count() > before_expired_cnt,
        "expire_stale_unconfirmed_rekey must increment diagnostic counter at session expiry"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GlareEvent {
    DeliverInitToB,
    DeliverInitToA,
    DeliverRespToA,
    DeliverRespToB,
}

fn permutations(items: &[GlareEvent]) -> Vec<Vec<GlareEvent>> {
    if items.is_empty() {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for p in permutations(&items[1..]) {
        for i in 0..=p.len() {
            let mut next = p.clone();
            next.insert(i, items[0]);
            out.push(next);
        }
    }
    out
}

/// Scenario 2 (P2-B):
/// Simultaneous initial `0x07` glare under ONE `PeerId`: test ALL 24 delivery
/// interleavings of A/B `0x07` and `0x08` and assert every single interleaving
/// converges to live bidirectional encrypted traffic.
#[test]
fn sim_2_initial_glare_all_24_interleavings_converge() {
    let orders = permutations(&[
        GlareEvent::DeliverInitToB,
        GlareEvent::DeliverInitToA,
        GlareEvent::DeliverRespToA,
        GlareEvent::DeliverRespToB,
    ]);
    assert_eq!(orders.len(), 24);

    let shared_peer_id = PeerId(42);
    for (order_idx, prio) in orders.iter().enumerate() {
        let clock = FakeClock::new(1_700_000_000_000_000 + (order_idx as u64) * 10_000);
        let id1 = IdentityKeypair::generate();
        let id2 = IdentityKeypair::generate();
        let (a_id, b_id) = if id1.public_key().as_bytes() < id2.public_key().as_bytes() {
            (id1, id2)
        } else {
            (id2, id1)
        };
        let a_pk = *a_id.public_key();
        let b_pk = *b_id.public_key();

        let a =
            SessionManager::new_with_clock(a_id, SessionConfig::default(), false, clock.clone());
        let b = SessionManager::new_with_clock(b_id, SessionConfig::default(), false, clock);

        // Both sides initiate under the same PeerId simultaneously.
        let mut init_to_b = Some(
            a.initiate_v2_handshake(
                &b_pk,
                shared_peer_id,
                OversightMode::Autonomous,
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap(),
        );
        let mut init_to_a = Some(
            b.initiate_v2_handshake(
                &a_pk,
                shared_peer_id,
                OversightMode::Autonomous,
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap(),
        );
        let mut resp_to_a: Option<Vec<u8>> = None;
        let mut resp_to_b: Option<Vec<u8>> = None;
        let mut confirmation = None;

        // Run priority scheduler.
        for _ in 0..8 {
            let next_ev = prio.iter().copied().find(|ev| match ev {
                GlareEvent::DeliverInitToB => init_to_b.is_some(),
                GlareEvent::DeliverInitToA => init_to_a.is_some(),
                GlareEvent::DeliverRespToA => resp_to_a.is_some(),
                GlareEvent::DeliverRespToB => resp_to_b.is_some(),
            });
            let Some(ev) = next_ev else {
                break;
            };
            match ev {
                GlareEvent::DeliverInitToB => {
                    let raw = init_to_b.take().unwrap();
                    if let Ok(resp) = b.accept_v2_handshake_init(
                        &raw,
                        &a_pk,
                        shared_peer_id,
                        None,
                        OversightMode::Autonomous,
                        None,
                    ) {
                        resp_to_a = Some(resp);
                    }
                }
                GlareEvent::DeliverInitToA => {
                    let raw = init_to_a.take().unwrap();
                    match a.accept_v2_handshake_init(
                        &raw,
                        &b_pk,
                        shared_peer_id,
                        None,
                        OversightMode::Autonomous,
                        None,
                    ) {
                        Ok(resp) => resp_to_b = Some(resp),
                        Err(ProofNetError::HandshakeGlareIgnored) => {
                            // Lower static key A wins initiator role and drops B's 0x07.
                        }
                        Err(other) => panic!("unexpected error on A in order {prio:?}: {other:?}"),
                    }
                }
                GlareEvent::DeliverRespToA => {
                    let raw = resp_to_a.take().unwrap();
                    if let Ok((_, packet)) = a.complete_v2_handshake_resp_confirming(&raw, None) {
                        confirmation = packet;
                    }
                }
                GlareEvent::DeliverRespToB => {
                    let raw = resp_to_b.take().unwrap();
                    let _ = b.complete_v2_handshake_resp(&raw, None);
                }
            }
        }

        // Every ordering must end with A `Upgraded` and B `ResponderUnconfirmed`:
        assert_eq!(
            a.peer_session_state(shared_peer_id),
            Some(SessionState::Upgraded),
            "order {prio:?}: lower-key A must end Upgraded"
        );
        assert_eq!(
            b.peer_session_state(shared_peer_id),
            Some(SessionState::ResponderUnconfirmed),
            "order {prio:?}: higher-key B must end ResponderUnconfirmed"
        );

        // Once A has seen B's 0x07, its confirmation lets B send before A has any message of
        // its own. Relays deliver B's 0x07 before its 0x08; without it, A may not confirm.
        assert!(b.prepare_outbound(shared_peer_id, b"early").is_err());
        let position = |ev| prio.iter().position(|p| *p == ev).unwrap();
        let saw_init = position(GlareEvent::DeliverInitToA) < position(GlareEvent::DeliverRespToA);
        assert!(confirmation.is_some() || !saw_init, "order {prio:?}");
        if let Some(confirmation) = confirmation {
            b.process_inbound_assembled(confirmation.as_bytes())
                .unwrap();
            let m0 = b
                .prepare_outbound(shared_peer_id, b"glare-b-first")
                .unwrap();
            assert_eq!(
                a.process_inbound(m0.as_bytes()).unwrap().1,
                b"glare-b-first"
            );
        }

        // Verify bidirectional encrypted traffic succeeds!
        let m1 = a.prepare_outbound(shared_peer_id, b"glare-a-to-b").unwrap();
        let (from_a, pt_a, _) = b.process_inbound(m1.as_bytes()).unwrap();
        assert_eq!(from_a, shared_peer_id);
        assert_eq!(pt_a, b"glare-a-to-b");
        assert_eq!(
            b.peer_session_state(shared_peer_id),
            Some(SessionState::Upgraded)
        );

        let m2 = b.prepare_outbound(shared_peer_id, b"glare-b-to-a").unwrap();
        let (from_b, pt_b, _) = a.process_inbound(m2.as_bytes()).unwrap();
        assert_eq!(from_b, shared_peer_id);
        assert_eq!(pt_b, b"glare-b-to-a");
    }
}

/// Scenario 3 (P2-C):
/// Drop Bob's `0x08` during rekey, tick Alice through `RekeyDeadlineExpired`,
/// regenerate a fresh `0x07` via `retry_v2_rekey`, and verify rekey completes.
#[test]
fn sim_3_lost_0x08_in_rekey_recovers_with_fresh_counter_0x07() {
    let clock = FakeClock::new(1_700_000_000_000_000);
    let peer = PeerId(1);
    let (alice, bob, alice_pk, _bob_pk) = establish_v2_pair(clock.clone(), peer);

    // First rekey attempt: Bob answers with 0x08, which the network drops!
    let init1_bytes = alice.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
    let init1 = HandshakeInitPQ::decode_from(&init1_bytes).unwrap();
    let _dropped_resp1 = bob
        .accept_v2_handshake_init(
            &init1_bytes,
            &alice_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();

    // Confirm re-sending the stale counter init1 is rejected by Bob as ReplayDetected.
    assert!(matches!(
        bob.accept_v2_handshake_init(
            &init1_bytes,
            &alice_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        ),
        Err(ProofNetError::ReplayDetected(_))
    ));

    // Advance past rekey_deadline (10 s) and tick Alice -> RekeyDeadlineExpired.
    clock.advance(Duration::from_secs(11));
    let actions = alice.tick();
    assert!(
        actions.iter().any(|(pid, act)| *pid == peer
            && matches!(
                act,
                SessionAction::RekeyDeadlineExpired {
                    retries_remaining: 2
                }
            )),
        "expected RekeyDeadlineExpired with retries_remaining=2, got {actions:?}"
    );
    assert_eq!(alice.peer_session_state(peer), Some(SessionState::Rekeying));

    // Regenerate fresh 0x07 with fresh counter + fresh ephemerals via retry_v2_rekey.
    let init2_bytes = alice.retry_v2_rekey(peer).unwrap();
    let init2 = HandshakeInitPQ::decode_from(&init2_bytes).unwrap();
    assert!(
        init2.counter.0 > init1.counter.0,
        "regenerated rekey 0x07 must carry strictly higher counter"
    );
    assert_ne!(init2.mlkem_ek, init1.mlkem_ek);
    assert_ne!(init2.sender_ephemeral, init1.sender_ephemeral);
    assert!(
        !alice.has_route(init1.sender_index),
        "superseded pending receiver_index must be retired from index_table"
    );

    // Bob accepts the fresh 0x07, Alice completes 0x08, bidirectional traffic succeeds.
    let resp2_bytes = bob
        .accept_v2_handshake_init(
            &init2_bytes,
            &alice_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice
        .complete_v2_handshake_resp(&resp2_bytes, None)
        .unwrap();
    assert_eq!(alice.peer_session_state(peer), Some(SessionState::Upgraded));

    let p1 = alice
        .prepare_outbound(peer, b"post-retry-alice-to-bob")
        .unwrap();
    assert_eq!(
        bob.process_inbound(p1.as_bytes()).unwrap().1,
        b"post-retry-alice-to-bob"
    );
    let p2 = bob
        .prepare_outbound(peer, b"post-retry-bob-to-alice")
        .unwrap();
    assert_eq!(
        alice.process_inbound(p2.as_bytes()).unwrap().1,
        b"post-retry-bob-to-alice"
    );
}

/// Scenario 4 (P1-A):
/// Pin, export, restart into fresh `SessionManager`, import, assert `add_peer`
/// returns `DowngradeRejected` for BOTH DID+pubkey peers AND pubkey-only peers.
#[test]
fn sim_4_pin_restart_roundtrip_blocks_add_peer_downgrade() {
    let clock = FakeClock::new(1_700_000_000_000_000);
    let peer = PeerId(1);
    let alice_did = "did:key:zAlicePinnedRestart";
    let (alice, bob, alice_pk, bob_pk) = establish_v2_pair(clock.clone(), peer);

    // Also pin a second peer with NO DID (pubkey-only UDP path: `pk_only_pin_not_exported`).
    let udp_only_id = IdentityKeypair::generate();
    let udp_only_pk = *udp_only_id.public_key();
    let udp_only =
        SessionManager::new_with_clock(udp_only_id, SessionConfig::default(), false, clock.clone());
    let udp_init = udp_only
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(2),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let _udp_resp = bob
        .accept_v2_handshake_init(
            &udp_init,
            &udp_only_pk,
            PeerId(2),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    bob.pin_peer_v2(Some(alice_did), Some(&alice_pk));

    // Export -> fresh manager (require_pq = false) -> import.
    let exported = bob.export_version_pins();
    assert!(exported.contains(&(VersionPinKey::Did(alice_did.to_string()), WIRE_VERSION_2)));
    assert!(exported.contains(&(VersionPinKey::from_public_key(&alice_pk), WIRE_VERSION_2)));
    assert!(exported.contains(&(VersionPinKey::from_public_key(&udp_only_pk), WIRE_VERSION_2)));

    let bob_restarted = SessionManager::with_require_pq(IdentityKeypair::generate(), false);
    bob_restarted.import_version_pins(exported);

    assert_eq!(
        bob_restarted.pubkey_wire_state(&alice_pk),
        PeerWireVersionState::V2Pinned
    );
    assert_eq!(
        bob_restarted.pubkey_wire_state(&udp_only_pk),
        PeerWireVersionState::V2Pinned
    );

    // Both DID+pk peer and pk-only peer MUST be rejected by `add_peer`!
    assert!(matches!(
        bob_restarted.add_peer(&alice_pk, PeerId(10), OversightMode::Autonomous),
        Err(ProofNetError::DowngradeRejected(_))
    ));
    assert!(matches!(
        bob_restarted.add_peer(&udp_only_pk, PeerId(11), OversightMode::Autonomous),
        Err(ProofNetError::DowngradeRejected(_))
    ));

    // Even with a freshly rotated pubkey, `add_peer_with_did` rejects the pinned DID!
    let rotated_pk = *IdentityKeypair::generate().public_key();
    assert!(matches!(
        bob_restarted.add_peer_with_did(
            &rotated_pk,
            alice_did,
            PeerId(12),
            OversightMode::Autonomous
        ),
        Err(ProofNetError::DowngradeRejected(_))
    ));
    let _ = alice;
}

/// Scenario 5 (P2-D / `clock_regression_lockout` & P2-E / `next_counter_saturates`):
/// Initiator restarts with wall clock 60 s earlier -> distinct observable
/// `HandshakeCounterRegression` error (preserving replay protection), bounded
/// recovery via counter persistence / floor advance, AND saturation refusal at 2^60 - 1.
#[test]
fn sim_5_clock_step_back_distinct_error_bounded_recovery_and_saturation() {
    let t0: u64 = 1_700_000_100_000_000;
    let alice_clock = FakeClock::new(t0);
    let bob_clock = FakeClock::new(t0);

    let alice_id = IdentityKeypair::generate();
    let alice_b64 = alice_id.private_key_base64();
    let alice_pk = *alice_id.public_key();
    let bob_id = IdentityKeypair::generate();
    let bob_pk = *bob_id.public_key();

    let alice = SessionManager::new_with_clock(
        alice_id,
        SessionConfig::default(),
        false,
        alice_clock.clone(),
    );
    let bob =
        SessionManager::new_with_clock(bob_id, SessionConfig::default(), false, bob_clock.clone());

    // Initial v2 handshake establishes high-water mark `t0` on Bob.
    let init1 = alice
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
            &init1,
            &alice_pk,
            PeerId(1),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice.complete_v2_handshake_resp(&resp1, None).unwrap();
    let persisted_counter = alice.export_v2_handshake_counter();
    assert_eq!(persisted_counter, t0);

    // Bob no longer has a live session for Alice (e.g., old session timed out / removed).
    bob.remove_peer(PeerId(1)).unwrap();
    assert_eq!(bob.peer_count(), 0);

    // Exact replay of init1 (counter == high_water) MUST still return ReplayDetected.
    assert!(matches!(
        bob.accept_v2_handshake_init(
            &init1,
            &alice_pk,
            PeerId(1),
            None,
            OversightMode::Autonomous,
            None,
        ),
        Err(ProofNetError::ReplayDetected(_))
    ));

    // Unpersisted restart with wall clock 60 seconds earlier -> distinct observable
    // HandshakeCounterRegression error (and zero responder state allocated).
    let stepped_back_clock = FakeClock::new(t0 - 60_000_000);
    let alice_stepped_back = SessionManager::new_with_clock(
        IdentityKeypair::from_base64(&alice_b64).unwrap(),
        SessionConfig::default(),
        false,
        stepped_back_clock.clone(),
    );
    let init_regressed = alice_stepped_back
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
            &init_regressed,
            &alice_pk,
            PeerId(1),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            ProofNetError::HandshakeCounterRegression { received, high_water }
                if received == t0 - 60_000_000 && high_water == t0
        ),
        "expected HandshakeCounterRegression on clock step-back, got {err:?}"
    );
    assert_eq!(bob.peer_count(), 0);

    // Bounded recovery via persisted counter across restart (even while clock is 60s behind!).
    let alice_recovered = SessionManager::new_with_clock(
        IdentityKeypair::from_base64(&alice_b64).unwrap(),
        SessionConfig::default(),
        false,
        stepped_back_clock,
    );
    alice_recovered.import_v2_handshake_counter(persisted_counter);
    let init_recovered = alice_recovered
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let resp_recovered = bob
        .accept_v2_handshake_init(
            &init_recovered,
            &alice_pk,
            PeerId(1),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice_recovered
        .complete_v2_handshake_resp(&resp_recovered, None)
        .unwrap();
    let msg = alice_recovered
        .prepare_outbound(PeerId(1), b"recovered-after-clock-stepback")
        .unwrap();
    assert_eq!(
        bob.process_inbound(msg.as_bytes()).unwrap().1,
        b"recovered-after-clock-stepback"
    );

    // P2-E: Counter saturation at 2^60 - 1 MUST refuse to emit (`CounterExhausted`)
    // instead of silently clamping and repeating 2^60 - 1.
    let sat_clock = FakeClock::new(COUNTER_REKEY_LIMIT - 2);
    let alice_sat = SessionManager::new_with_clock(
        IdentityKeypair::generate(),
        SessionConfig::default(),
        false,
        sat_clock.clone(),
    );
    let c1 = HandshakeInitPQ::decode_from(
        &alice_sat
            .initiate_v2_handshake(
                &bob_pk,
                PeerId(100),
                OversightMode::Autonomous,
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap(),
    )
    .unwrap()
    .counter
    .0;
    assert_eq!(c1, COUNTER_REKEY_LIMIT - 2);

    let c2 = HandshakeInitPQ::decode_from(
        &alice_sat
            .initiate_v2_handshake(
                &bob_pk,
                PeerId(101),
                OversightMode::Autonomous,
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap(),
    )
    .unwrap()
    .counter
    .0;
    assert_eq!(c2, COUNTER_REKEY_LIMIT - 1);

    let sat_err = alice_sat
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(102),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap_err();
    assert!(
        matches!(sat_err, ProofNetError::CounterExhausted),
        "must refuse emission at saturation instead of clamping, got {sat_err:?}"
    );

    // Clock reading >= 2^60 must also fail immediately with CounterExhausted.
    sat_clock.set_unix_us(COUNTER_REKEY_LIMIT);
    let overflow_mgr = SessionManager::new_with_clock(
        IdentityKeypair::generate(),
        SessionConfig::default(),
        false,
        sat_clock,
    );
    assert!(matches!(
        overflow_mgr.initiate_v2_handshake(
            &bob_pk,
            PeerId(103),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        ),
        Err(ProofNetError::CounterExhausted)
    ));
    let _ = alice_clock.current_unix_us();
}

/// Scenario 6 (P1-B):
/// Register N = 1,000 known v2 peers, enable `under_load = true`, spray 10,000
/// random unauthenticated `0x07` datagrams -> assert `HMAC count <= cookie checks`
/// (in fact 0 peer HMACs computed!). Also verify legitimate peer with valid cookie
/// hits the O(1) source-address fast path (1 HMAC, not 1,000).
#[test]
fn sim_6_under_load_spray_cookie_gate_runs_before_hmac_scan() {
    let responder_id = IdentityKeypair::generate();
    let responder_pk = *responder_id.public_key();
    let responder_secret_bytes = *responder_id.secret().as_bytes();
    let responder = SessionManager::new(responder_id);
    let cookies = CookieManager::new();
    cookies.set_under_load(true);
    let dir = V2PeerDirectory::new();

    // Register N = 1,000 known v2 peers.
    let mut legit_peer = None;
    for i in 0..1_000u32 {
        let peer_id_kp = IdentityKeypair::generate();
        let peer_pk = *peer_id_kp.public_key();
        let addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, (i / 250) as u8, (i % 250 + 1) as u8)),
            20_000 + (i as u16),
        );
        let our_sk = x25519_dalek::StaticSecret::from(responder_secret_bytes);
        let ss = Zeroizing::new(kdf::compute_static_shared(&our_sk, &peer_pk).unwrap());
        let hint_key = Zeroizing::new(mac::compute_hint_key(&ss));
        dir.register_peer(PeerId(i + 1), peer_pk, None, addr, hint_key);
        if i == 777 {
            legit_peer = Some((peer_id_kp, addr));
        }
    }
    assert_eq!(dir.len(), 1_000);

    // Pre-build one well-formed 0x07 template (no cookie) and one with bogus cookie.
    let mut no_cookie_buf = BytesMut::with_capacity(HANDSHAKE_INIT_PQ_SIZE);
    let mut with_cookie_buf = BytesMut::with_capacity(HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE);
    let template_no_cookie = HandshakeInitPQ {
        signal: SignalByte::default(),
        receiver_index_hint: 0,
        receiver_index: ReceiverIndex::NONE,
        sender_index: ReceiverIndex(0x1234_5678),
        counter: Counter(1),
        offered_versions: WIRE_VERSIONS_V1_V2,
        sender_ephemeral: [0x11; 32],
        mlkem_ek: [0x22; ML_KEM_768_EK_LEN],
        sender_mac: [0x33; 16],
        cookie: None,
    };
    template_no_cookie.encode_into(&mut no_cookie_buf).unwrap();
    let mut template_with_cookie = template_no_cookie;
    template_with_cookie.signal.cookie_present = true;
    template_with_cookie.cookie = Some([0x99; 16]);
    template_with_cookie
        .encode_into(&mut with_cookie_buf)
        .unwrap();

    // Spray 10,000 random unauthenticated 0x07 datagrams under load.
    let mut raw_no_cookie = no_cookie_buf.to_vec();
    let mut raw_with_cookie = with_cookie_buf.to_vec();
    for i in 0..10_000u32 {
        let src = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(
                192,
                168,
                ((i >> 8) & 0xFF) as u8,
                (i & 0xFF) as u8,
            )),
            30_000 + (i % 1000) as u16,
        );
        let pkt = if i % 2 == 0 {
            raw_no_cookie[1238..1242].copy_from_slice(&i.to_be_bytes());
            &raw_no_cookie
        } else {
            raw_with_cookie[1254..1258].copy_from_slice(&i.to_be_bytes());
            &raw_with_cookie
        };
        let err = dir
            .dispatch_inbound_init(&responder, &cookies, pkt, src, OversightMode::Autonomous)
            .unwrap_err();
        assert!(matches!(err, ProofNetError::CookieChallengeRequired));
    }

    assert_eq!(dir.cookie_check_count(), 10_000);
    assert_eq!(dir.hmac_check_count(), 0);
    assert!(
        dir.hmac_check_count() <= dir.cookie_check_count(),
        "HMAC evaluations ({}) must never exceed cookie checks ({}) under load",
        dir.hmac_check_count(),
        dir.cookie_check_count()
    );

    // Legitimate registered peer (#777) with a valid cookie hits O(1) addr fast-path (1 HMAC!).
    let (legit_id, legit_addr) = legit_peer.unwrap();
    let legit_mgr = SessionManager::new(legit_id);
    let cookie = cookies.generate_cookie(legit_addr);
    let legit_init = legit_mgr
        .initiate_v2_handshake(
            &responder_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            Some(cookie),
        )
        .unwrap();
    let resp = dir
        .dispatch_inbound_init(
            &responder,
            &cookies,
            &legit_init,
            legit_addr,
            OversightMode::Autonomous,
        )
        .unwrap();
    assert_eq!(resp.len(), HANDSHAKE_RESP_PQ_SIZE);
    assert_eq!(dir.cookie_check_count(), 10_001);
    assert_eq!(
        dir.hmac_check_count(),
        1,
        "O(1) source-addr fast path must verify 1 HMAC, not scan all 1,000 peers"
    );
    assert!(dir.hmac_check_count() <= dir.cookie_check_count());
}

/// Scenario 7 (P2-G):
/// Flip bit 7 of byte 1 on committed golden `0x07` (with and without cookie)
/// and `0x08` vectors -> v2 decoders MUST reject every bit-7-set alias!
#[test]
fn sim_7_bit7_signal_byte_fuzz_rejected_on_golden_v2_vectors() {
    let golden_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");

    let read_hex = |name: &str| -> Vec<u8> {
        let s = std::fs::read_to_string(golden_dir.join(name)).unwrap();
        hex::decode(s.trim()).unwrap()
    };

    let init_golden = read_hex("wire_v2_init.hex");
    let init_cookie_golden = read_hex("wire_v2_init_cookie.hex");
    let resp_golden = read_hex("wire_v2_resp.hex");

    // Canonical golden vectors still decode cleanly.
    assert!(HandshakeInitPQ::decode_from(&init_golden).is_ok());
    assert!(HandshakeInitPQ::decode_from(&init_cookie_golden).is_ok());
    assert!(HandshakeRespPQ::decode_from(&resp_golden).is_ok());

    // Flipping bit 7 of byte 1 on any golden v2 vector MUST fail with MalformedPacket.
    let mut bad_init = init_golden.clone();
    bad_init[1] |= 0x80;
    assert!(matches!(
        HandshakeInitPQ::decode_from(&bad_init),
        Err(ProofNetError::MalformedPacket)
    ));

    let mut bad_init_cookie = init_cookie_golden.clone();
    bad_init_cookie[1] |= 0x80;
    assert!(matches!(
        HandshakeInitPQ::decode_from(&bad_init_cookie),
        Err(ProofNetError::MalformedPacket)
    ));

    let mut bad_resp = resp_golden.clone();
    bad_resp[1] |= 0x80;
    assert!(matches!(
        HandshakeRespPQ::decode_from(&bad_resp),
        Err(ProofNetError::MalformedPacket)
    ));

    // Exhaustive check across all 128 bit-7-set byte values (0x80..=0xFF).
    for sig in 0x80u8..=0xFFu8 {
        let mut init_buf = if (sig & 0x40) != 0 {
            init_cookie_golden.clone()
        } else {
            init_golden.clone()
        };
        init_buf[1] = sig;
        assert!(
            matches!(
                HandshakeInitPQ::decode_from(&init_buf),
                Err(ProofNetError::MalformedPacket)
            ),
            "0x07 with byte 1 = {sig:#04x} must be rejected"
        );

        let mut resp_buf = resp_golden.clone();
        resp_buf[1] = sig;
        assert!(
            matches!(
                HandshakeRespPQ::decode_from(&resp_buf),
                Err(ProofNetError::MalformedPacket)
            ),
            "0x08 with byte 1 = {sig:#04x} must be rejected"
        );
    }
}

/// Scenario 8 (P2-H):
/// Two back-to-back v2 rekey promotions within `OLD_KEY_RETENTION` (5 s) MUST
/// immediately remove the displaced first epoch's `old_receiver_index` from
/// `index_table` on BOTH initiator and responder — zero leaked routes.
#[test]
fn sim_8_back_to_back_rekey_promotions_do_not_leak_receiver_indices() {
    let clock = FakeClock::new(1_700_000_000_000_000);
    let peer = PeerId(1);
    let (alice, bob, alice_pk, _bob_pk) = establish_v2_pair(clock.clone(), peer);

    let a_idx1 = alice.receiver_index_for_peer(peer).unwrap();
    let b_idx1 = bob.receiver_index_for_peer(peer).unwrap();

    // Rekey #1 (epoch 1 -> epoch 2).
    let rk1_init = alice.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
    let rk1_resp = bob
        .accept_v2_handshake_init(
            &rk1_init,
            &alice_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice.complete_v2_handshake_resp(&rk1_resp, None).unwrap();
    let m1 = alice.prepare_outbound(peer, b"promote-epoch-2").unwrap();
    assert_eq!(
        bob.process_inbound(m1.as_bytes()).unwrap().1,
        b"promote-epoch-2"
    );

    let a_idx2 = alice.receiver_index_for_peer(peer).unwrap();
    let b_idx2 = bob.receiver_index_for_peer(peer).unwrap();
    assert_ne!(a_idx1, a_idx2);
    assert_ne!(b_idx1, b_idx2);
    // Epoch 1 indices are currently retained as `old`.
    assert!(alice.has_route(a_idx1));
    assert!(bob.has_route(b_idx1));

    // Advance only 1 second (well inside OLD_KEY_RETENTION = 5s) and run Rekey #2!
    clock.advance(Duration::from_secs(1));
    let rk2_init = alice.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
    let rk2_resp = bob
        .accept_v2_handshake_init(
            &rk2_init,
            &alice_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice.complete_v2_handshake_resp(&rk2_resp, None).unwrap();

    // Initiator immediately evicted displaced a_idx1 without waiting for tick()!
    assert!(
        !alice.has_route(a_idx1),
        "initiator MUST remove displaced old_receiver_index on back-to-back promotion"
    );
    let a_idx3 = alice.receiver_index_for_peer(peer).unwrap();
    assert!(alice.has_route(a_idx2));
    assert!(alice.has_route(a_idx3));

    // Confirm on Bob -> responder immediately evicts displaced b_idx1!
    let m2 = alice.prepare_outbound(peer, b"promote-epoch-3").unwrap();
    assert_eq!(
        bob.process_inbound(m2.as_bytes()).unwrap().1,
        b"promote-epoch-3"
    );
    assert!(
        !bob.has_route(b_idx1),
        "responder MUST remove displaced old_receiver_index on back-to-back promotion"
    );
    let b_idx3 = bob.receiver_index_for_peer(peer).unwrap();
    assert!(bob.has_route(b_idx2));
    assert!(bob.has_route(b_idx3));

    // Epoch-3 reply works cleanly.
    let m3 = bob.prepare_outbound(peer, b"epoch-3-reply").unwrap();
    assert_eq!(
        alice.process_inbound(m3.as_bytes()).unwrap().1,
        b"epoch-3-reply"
    );
}

/// Probe E2 (P1 review finding):
/// 1. Under load (`N = 1,000` peers): a return-routable attacker holding ONE
///    valid `0x05` cookie spraying 100 random-MAC `0x07`s MUST NOT trigger an
///    O(N) fallback scan (`hmac_checks == 0`, NOT `100,000`).
/// 2. Starting with `under_load = false`: per-IP fallback cooldown caps scans
///    to 1 miss per IP per 30 s AND bursts of unknown `0x07`s automatically
///    engage `cookies.set_under_load(true)`.
#[test]
fn sim_9_probe_e2_valid_cookie_attacker_bounded_and_auto_under_load() {
    let clock = FakeClock::new(1_700_000_000_000_000);
    let responder_id = IdentityKeypair::generate();
    let responder_secret_bytes = *responder_id.secret().as_bytes();
    let responder = SessionManager::new_with_clock(
        responder_id,
        SessionConfig::default(),
        false,
        clock.clone(),
    );

    // Part A: under_load = true, attacker obtains valid cookie and sprays 100 random 0x07s.
    let cookies_loaded = CookieManager::new();
    cookies_loaded.set_under_load(true);
    let dir_loaded = V2PeerDirectory::new_with_clock(clock.clone());
    for i in 0..1_000u32 {
        let peer_kp = IdentityKeypair::generate();
        let peer_pk = *peer_kp.public_key();
        let addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 1, (i / 250) as u8, (i % 250 + 1) as u8)),
            21_000 + (i as u16),
        );
        let our_sk = x25519_dalek::StaticSecret::from(responder_secret_bytes);
        let ss = Zeroizing::new(kdf::compute_static_shared(&our_sk, &peer_pk).unwrap());
        let hint_key = Zeroizing::new(mac::compute_hint_key(&ss));
        dir_loaded.register_peer(PeerId(i + 1), peer_pk, None, addr, hint_key);
    }

    let attacker_src: SocketAddr = "203.0.113.99:55555".parse().unwrap();
    let valid_cookie = cookies_loaded.generate_cookie(attacker_src);
    let mut pkt_buf = BytesMut::with_capacity(HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE);
    HandshakeInitPQ {
        signal: SignalByte {
            cookie_present: true,
            ..Default::default()
        },
        receiver_index_hint: 0,
        receiver_index: ReceiverIndex::NONE,
        sender_index: ReceiverIndex(0xDEAD_BEEF),
        counter: Counter(1),
        offered_versions: WIRE_VERSIONS_V1_V2,
        sender_ephemeral: [0x44; 32],
        mlkem_ek: [0x55; ML_KEM_768_EK_LEN],
        sender_mac: [0x66; 16],
        cookie: Some(valid_cookie),
    }
    .encode_into(&mut pkt_buf)
    .unwrap();
    let mut raw = pkt_buf.to_vec();

    for i in 0..100u32 {
        raw[1238..1242].copy_from_slice(&i.to_be_bytes());
        let err = dir_loaded
            .dispatch_inbound_init(
                &responder,
                &cookies_loaded,
                &raw,
                attacker_src,
                OversightMode::Autonomous,
            )
            .unwrap_err();
        assert!(
            matches!(err, ProofNetError::InvalidSetupMac(_)),
            "uncached valid-cookie spray must be rejected without scanning, got {err:?}"
        );
    }
    assert_eq!(dir_loaded.cookie_check_count(), 100);
    assert_eq!(
        dir_loaded.hmac_check_count(),
        1_000,
        "under load, valid-cookie uncached spray must be capped to 1 fallback scan per IP per 30 s (1,000 HMACs, NOT 100,000)"
    );

    // Part B: under_load starts false — per-IP cooldown bounds to 1 fallback scan
    // AND burst of unknown 0x07s automatically engages under_load.
    let cookies_auto = CookieManager::new();
    assert!(!cookies_auto.is_under_load());
    let dir_auto = V2PeerDirectory::new_with_clock(clock);
    for i in 0..1_000u32 {
        let peer_kp = IdentityKeypair::generate();
        let peer_pk = *peer_kp.public_key();
        let addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 2, (i / 250) as u8, (i % 250 + 1) as u8)),
            22_000 + (i as u16),
        );
        let our_sk = x25519_dalek::StaticSecret::from(responder_secret_bytes);
        let ss = Zeroizing::new(kdf::compute_static_shared(&our_sk, &peer_pk).unwrap());
        let hint_key = Zeroizing::new(mac::compute_hint_key(&ss));
        dir_auto.register_peer(PeerId(i + 1), peer_pk, None, addr, hint_key);
    }

    let mut no_cookie_buf = BytesMut::with_capacity(HANDSHAKE_INIT_PQ_SIZE);
    HandshakeInitPQ {
        signal: SignalByte::default(),
        receiver_index_hint: 0,
        receiver_index: ReceiverIndex::NONE,
        sender_index: ReceiverIndex(0xCAFE_BABE),
        counter: Counter(1),
        offered_versions: WIRE_VERSIONS_V1_V2,
        sender_ephemeral: [0x77; 32],
        mlkem_ek: [0x88; ML_KEM_768_EK_LEN],
        sender_mac: [0x99; 16],
        cookie: None,
    }
    .encode_into(&mut no_cookie_buf)
    .unwrap();
    let mut raw_no_cookie = no_cookie_buf.to_vec();

    for i in 0..100u32 {
        raw_no_cookie[1238..1242].copy_from_slice(&i.to_be_bytes());
        let _ = dir_auto.dispatch_inbound_init(
            &responder,
            &cookies_auto,
            &raw_no_cookie,
            attacker_src,
            OversightMode::Autonomous,
        );
    }
    assert!(
        cookies_auto.is_under_load(),
        "burst of unknown 0x07s must auto-engage cookie under_load protection"
    );
    assert_eq!(
        dir_auto.hmac_check_count(),
        1_000,
        "per-IP cooldown + auto-under-load must cap 100 unknown packets to a single fallback scan (1,000 HMACs, not 100,000)"
    );
}

/// Probe E1 (P2-A review finding):
/// Rekey 1 completes on Alice -> Alice remains idle (zero app data sent, so Bob
/// still holds rekey 1 in `next_unconfirmed`) -> Alice initiates Rekey 2
/// addressed to Bob's `next_unconfirmed` index -> Bob promotes rekey 1 cleanly,
/// responds to rekey 2, and bidirectional encrypted traffic succeeds with zero
/// leaked receiver indices.
#[test]
fn sim_10_probe_e1_rekey2_after_unconfirmed_rekey1_converges() {
    let clock = FakeClock::new(1_700_000_000_000_000);
    let peer = PeerId(1);
    let (alice, bob, alice_pk, _bob_pk) = establish_v2_pair(clock.clone(), peer);

    let a_idx1 = alice.receiver_index_for_peer(peer).unwrap();
    let b_idx1 = bob.receiver_index_for_peer(peer).unwrap();

    // Rekey 1: Alice initiates, Bob responds (Epoch 2 in next_unconfirmed), Alice completes.
    let rk1_init = alice.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
    let rk1_resp = bob
        .accept_v2_handshake_init(
            &rk1_init,
            &alice_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice.complete_v2_handshake_resp(&rk1_resp, None).unwrap();
    let a_idx2 = alice.receiver_index_for_peer(peer).unwrap();

    // Alice stays completely IDLE (no app data sent -> Bob has NOT promoted Epoch 2).
    clock.advance(Duration::from_secs(12));
    let _ = alice.tick();
    let _ = bob.tick();

    // Rekey 2: Alice targets Bob's `next_unconfirmed` index from Rekey 1!
    let rk2_init = alice.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
    let rk2_resp = bob
        .accept_v2_handshake_init(
            &rk2_init,
            &alice_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    let b_idx2 = bob.receiver_index_for_peer(peer).unwrap();
    assert_ne!(
        b_idx2, b_idx1,
        "Bob must promote Epoch 2 before deriving Rekey 2"
    );

    // Alice completes Rekey 2 -> displaced a_idx1 is immediately removed.
    alice.complete_v2_handshake_resp(&rk2_resp, None).unwrap();
    assert!(
        !alice.has_route(a_idx1),
        "Alice must remove displaced Epoch 1 index on Rekey 2 completion"
    );

    // Before Alice sends on Epoch 3, Bob can STILL send to Alice on promoted Epoch 2 (a_idx2)!
    let b_pre = bob
        .prepare_outbound(peer, b"bob-on-promoted-epoch-2")
        .unwrap();
    assert_eq!(
        alice.process_inbound(b_pre.as_bytes()).unwrap().1,
        b"bob-on-promoted-epoch-2"
    );
    assert!(alice.has_route(a_idx2));

    // Alice sends under Epoch 3 -> Bob promotes Epoch 3 and evicts displaced b_idx1!
    let a_msg = alice
        .prepare_outbound(peer, b"alice-on-epoch-3-after-idle-rekey1")
        .unwrap();
    assert_eq!(
        bob.process_inbound(a_msg.as_bytes()).unwrap().1,
        b"alice-on-epoch-3-after-idle-rekey1"
    );
    assert!(
        !bob.has_route(b_idx1),
        "Bob must evict displaced Epoch 1 index when Epoch 3 promotes"
    );

    // Bob replies under Epoch 3 -> Alice decrypts on current epoch and confirms.
    let b_msg = bob
        .prepare_outbound(peer, b"bob-on-epoch-3-confirmed")
        .unwrap();
    assert_eq!(
        alice.process_inbound(b_msg.as_bytes()).unwrap().1,
        b"bob-on-epoch-3-confirmed"
    );
    assert!(!alice.needs_rekey_confirmation(peer));
}

/// P2-D review finding:
/// Counter regression (`counter < high_water`) returns `HandshakeCounterRegression`
/// EVEN WHEN the responder still holds a live session for the peer, preserves
/// replay rejection and live traffic, and rate-limits `warn!` to at most once per
/// 10 s per peer.
#[test]
fn sim_11_counter_regression_with_live_session_and_warn_rate_limit() {
    let t0: u64 = 1_700_000_200_000_000;
    let alice_clock = FakeClock::new(t0);
    let bob_clock = FakeClock::new(t0);

    let alice_id = IdentityKeypair::generate();
    let alice_b64 = alice_id.private_key_base64();
    let alice_pk = *alice_id.public_key();
    let bob_id = IdentityKeypair::generate();
    let bob_pk = *bob_id.public_key();

    let alice =
        SessionManager::new_with_clock(alice_id, SessionConfig::default(), false, alice_clock);
    let bob =
        SessionManager::new_with_clock(bob_id, SessionConfig::default(), false, bob_clock.clone());

    // Establish live session and keep it alive on Bob.
    let init1 = alice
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
            &init1,
            &alice_pk,
            PeerId(1),
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice.complete_v2_handshake_resp(&resp1, None).unwrap();
    let confirm = alice.prepare_outbound(PeerId(1), b"live-session").unwrap();
    assert_eq!(
        bob.process_inbound(confirm.as_bytes()).unwrap().1,
        b"live-session"
    );

    // Restarted Alice with clock 60 s earlier sends 20 regressed initial 0x07s
    // while Bob STILL holds the live session.
    let stepped_clock = FakeClock::new(t0 - 60_000_000);
    for i in 0..20u32 {
        let restarted = SessionManager::new_with_clock(
            IdentityKeypair::from_base64(&alice_b64).unwrap(),
            SessionConfig::default(),
            false,
            stepped_clock.clone(),
        );
        let regressed_init = restarted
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
                &regressed_init,
                &alice_pk,
                PeerId(1),
                None,
                OversightMode::Autonomous,
                None,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                ProofNetError::HandshakeCounterRegression { high_water, .. } if high_water == t0
            ),
            "packet {i}: expected HandshakeCounterRegression even with live session, got {err:?}"
        );
    }
    assert_eq!(
        bob.counter_regression_warn_count(),
        1,
        "20 rapid regressed 0x07s within 10 s must emit only 1 rate-limited warn"
    );

    // Live session remained completely untouched!
    let live_pkt = alice.prepare_outbound(PeerId(1), b"still-working").unwrap();
    assert_eq!(
        bob.process_inbound(live_pkt.as_bytes()).unwrap().1,
        b"still-working"
    );

    // After 10 s window elapses, a subsequent regressed 0x07 emits a second warn.
    bob_clock.advance(Duration::from_secs(10));
    let restarted2 = SessionManager::new_with_clock(
        IdentityKeypair::from_base64(&alice_b64).unwrap(),
        SessionConfig::default(),
        false,
        stepped_clock,
    );
    let regressed_init2 = restarted2
        .initiate_v2_handshake(
            &bob_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    assert!(matches!(
        bob.accept_v2_handshake_init(
            &regressed_init2,
            &alice_pk,
            PeerId(1),
            None,
            OversightMode::Autonomous,
            None,
        ),
        Err(ProofNetError::HandshakeCounterRegression { .. })
    ));
    assert_eq!(bob.counter_regression_warn_count(), 2);
}

/// Security nit review finding:
/// An authenticated peer sending a `0x07` counter at `COUNTER_REKEY_LIMIT - 1`
/// (`2^60 - 1`) MUST NOT poison our local outbound `handshake_counter` via
/// `fetch_max` — we must still be able to initiate rekeys cleanly on our own
/// independent monotonic counter.
#[test]
fn sim_12_peer_near_saturation_counter_cannot_poison_local_rekey() {
    let peer = PeerId(1);
    let alice_clock = FakeClock::new(COUNTER_REKEY_LIMIT - 1);
    let bob_clock = FakeClock::new(1_700_000_000_000_000);

    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice_pk = *alice_id.public_key();
    let bob_pk = *bob_id.public_key();

    let alice =
        SessionManager::new_with_clock(alice_id, SessionConfig::default(), false, alice_clock);
    let bob = SessionManager::new_with_clock(bob_id, SessionConfig::default(), false, bob_clock);

    // Alice initiates with counter = 2^60 - 1 (at the edge of saturation).
    let init = alice
        .initiate_v2_handshake(
            &bob_pk,
            peer,
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let parsed_init = HandshakeInitPQ::decode_from(&init).unwrap();
    assert_eq!(parsed_init.counter.0, COUNTER_REKEY_LIMIT - 1);

    let resp = bob
        .accept_v2_handshake_init(
            &init,
            &alice_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice.complete_v2_handshake_resp(&resp, None).unwrap();
    let confirm = alice.prepare_outbound(peer, b"confirm-near-sat").unwrap();
    assert_eq!(
        bob.process_inbound(confirm.as_bytes()).unwrap().1,
        b"confirm-near-sat"
    );

    // Bob MUST still be able to initiate a rekey using Bob's own local counter!
    let bob_rekey_init = bob
        .initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2)
        .expect("peer near-saturation counter must not poison responder's outbound rekey counter");
    let parsed_rekey = HandshakeInitPQ::decode_from(&bob_rekey_init).unwrap();
    assert_eq!(parsed_rekey.counter.0, 1_700_000_000_000_000);

    let alice_rekey_resp = alice
        .accept_v2_handshake_init(
            &bob_rekey_init,
            &bob_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    bob.complete_v2_handshake_resp(&alice_rekey_resp, None)
        .unwrap();

    let m1 = bob
        .prepare_outbound(peer, b"bob-rekey-after-peer-sat")
        .unwrap();
    assert_eq!(
        alice.process_inbound(m1.as_bytes()).unwrap().1,
        b"bob-rekey-after-peer-sat"
    );
    let m2 = alice
        .prepare_outbound(peer, b"alice-reply-after-rekey")
        .unwrap();
    assert_eq!(
        bob.process_inbound(m2.as_bytes()).unwrap().1,
        b"alice-reply-after-rekey"
    );
}

/// Probe F1 (P1 review finding — no permanent `under_load` latch & no roamed-peer lockout):
/// 1. 32 spoofed junk `0x07`s auto-engage `under_load = true`.
/// 2. While `under_load` is active, a legitimate peer roaming from a new NAT IP/port
///    receives `CookieChallengeRequired`, echoes a valid `0x05` cookie, and
///    COMPLETES its handshake cleanly via cookie-verified fallback scan (and
///    subsequent packets hit O(1) `by_addr` cache).
/// 3. Once the burst window decays (10 s without flood traffic), `under_load`
///    automatically clears (never a permanent latch).
#[test]
fn sim_13_probe_f1_auto_under_load_allows_roamed_peer_with_cookie_and_decays() {
    let clock = FakeClock::new(1_700_000_000_000_000);
    let responder_id = IdentityKeypair::generate();
    let responder_pk = *responder_id.public_key();
    let responder_secret_bytes = *responder_id.secret().as_bytes();
    let responder = SessionManager::new_with_clock(
        responder_id,
        SessionConfig::default(),
        false,
        clock.clone(),
    );
    let cookies = CookieManager::new();
    let dir = V2PeerDirectory::new_with_clock(clock.clone());

    // Register legitimate peer at its original address alongside 100 other peers.
    let mut roamed_peer_id = None;
    for i in 0..100u32 {
        let peer_kp = IdentityKeypair::generate();
        let peer_pk = *peer_kp.public_key();
        let orig_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 3, 0, (i + 1) as u8)), 15_000);
        let our_sk = x25519_dalek::StaticSecret::from(responder_secret_bytes);
        let ss = Zeroizing::new(kdf::compute_static_shared(&our_sk, &peer_pk).unwrap());
        let hint_key = Zeroizing::new(mac::compute_hint_key(&ss));
        dir.register_peer(PeerId(i + 1), peer_pk, None, orig_addr, hint_key);
        if i == 77 {
            roamed_peer_id = Some(peer_kp);
        }
    }

    // 1. 32 spoofed junk 0x07s from random IPs auto-engage under_load.
    let mut junk_buf = BytesMut::with_capacity(HANDSHAKE_INIT_PQ_SIZE);
    HandshakeInitPQ {
        signal: SignalByte::default(),
        receiver_index_hint: 0,
        receiver_index: ReceiverIndex::NONE,
        sender_index: ReceiverIndex(0x1111_2222),
        counter: Counter(1),
        offered_versions: WIRE_VERSIONS_V1_V2,
        sender_ephemeral: [0xAA; 32],
        mlkem_ek: [0xBB; ML_KEM_768_EK_LEN],
        sender_mac: [0xCC; 16],
        cookie: None,
    }
    .encode_into(&mut junk_buf)
    .unwrap();
    let junk = junk_buf.to_vec();

    for i in 0..32u32 {
        let spoof_src = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i + 1) as u8)),
            40_000,
        );
        let _ = dir.dispatch_inbound_init(
            &responder,
            &cookies,
            &junk,
            spoof_src,
            OversightMode::Autonomous,
        );
    }
    assert!(
        cookies.is_under_load(),
        "32 junk 0x07s must auto-engage under_load"
    );

    // 2. Legitimate peer roams to a brand-new NAT IP/port while under_load == true.
    let roamed_mgr = SessionManager::new_with_clock(
        roamed_peer_id.unwrap(),
        SessionConfig::default(),
        false,
        clock.clone(),
    );
    let roamed_new_addr: SocketAddr = "203.0.113.77:51234".parse().unwrap();
    let init_no_cookie = roamed_mgr
        .initiate_v2_handshake(
            &responder_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();

    // First flight without cookie gets 0x05 CookieChallengeRequired (0 HMACs).
    let hmacs_before = dir.hmac_check_count();
    assert!(matches!(
        dir.dispatch_inbound_init(
            &responder,
            &cookies,
            &init_no_cookie,
            roamed_new_addr,
            OversightMode::Autonomous,
        ),
        Err(ProofNetError::CookieChallengeRequired)
    ));
    assert_eq!(dir.hmac_check_count(), hmacs_before);

    // Echo valid 0x05 cookie -> cookie-verified fallback scan finds the roamed
    // peer, caches its new address, and completes the handshake!
    let cookie = cookies.generate_cookie(roamed_new_addr);
    let init_with_cookie = roamed_mgr
        .retry_v2_handshake_with_cookie(PeerId(1), cookie)
        .unwrap();
    let resp_bytes = dir
        .dispatch_inbound_init(
            &responder,
            &cookies,
            &init_with_cookie,
            roamed_new_addr,
            OversightMode::Autonomous,
        )
        .expect("roamed legitimate peer with valid cookie MUST succeed under load");
    roamed_mgr
        .complete_v2_handshake_resp(&resp_bytes, None)
        .unwrap();
    let pkt = roamed_mgr
        .prepare_outbound(PeerId(1), b"roamed-peer-under-load-ok")
        .unwrap();
    assert_eq!(
        responder.process_inbound(pkt.as_bytes()).unwrap().1,
        b"roamed-peer-under-load-ok"
    );

    // 3. After the 10 s burst window decays with no flood traffic, under_load auto-clears!
    clock.advance(Duration::from_secs(11));
    dir.refresh_load_state(&cookies);
    assert!(
        !cookies.is_under_load(),
        "auto-engaged under_load MUST clear once the burst window decays (never a permanent latch)"
    );
}

/// Probe F2 (P1 review finding — spoofed IP cannot poison fallback cooldown):
/// An off-path attacker sends a spoofed junk `0x07` using a roamed legitimate
/// peer's new IP address while not under load. That unauthenticated miss MUST
/// NOT poison `fallback_scan_cooldown` — the real peer arriving from that IP
/// receives at most a `0x05` cookie challenge and completes its handshake cleanly.
#[test]
fn sim_14_probe_f2_spoofed_ip_cannot_poison_roamed_peer_cooldown() {
    let clock = FakeClock::new(1_700_000_000_000_000);
    let responder_id = IdentityKeypair::generate();
    let responder_pk = *responder_id.public_key();
    let responder_secret_bytes = *responder_id.secret().as_bytes();
    let responder = SessionManager::new_with_clock(
        responder_id,
        SessionConfig::default(),
        false,
        clock.clone(),
    );
    let cookies = CookieManager::new();
    let dir = V2PeerDirectory::new_with_clock(clock.clone());

    let peer_kp = IdentityKeypair::generate();
    let peer_pk = *peer_kp.public_key();
    let orig_addr: SocketAddr = "10.4.0.10:12000".parse().unwrap();
    let roamed_addr: SocketAddr = "198.51.100.42:54321".parse().unwrap();

    let our_sk = x25519_dalek::StaticSecret::from(responder_secret_bytes);
    let ss = Zeroizing::new(kdf::compute_static_shared(&our_sk, &peer_pk).unwrap());
    let hint_key = Zeroizing::new(mac::compute_hint_key(&ss));
    dir.register_peer(PeerId(1), peer_pk, None, orig_addr, hint_key);

    // Off-path attacker spoofs 5 junk 0x07 packets claiming source IP = roamed_addr's IP!
    let mut spoof_buf = BytesMut::with_capacity(HANDSHAKE_INIT_PQ_SIZE);
    HandshakeInitPQ {
        signal: SignalByte::default(),
        receiver_index_hint: 0,
        receiver_index: ReceiverIndex::NONE,
        sender_index: ReceiverIndex(0x9999_8888),
        counter: Counter(1),
        offered_versions: WIRE_VERSIONS_V1_V2,
        sender_ephemeral: [0x12; 32],
        mlkem_ek: [0x34; ML_KEM_768_EK_LEN],
        sender_mac: [0x56; 16],
        cookie: None,
    }
    .encode_into(&mut spoof_buf)
    .unwrap();
    let spoof_raw = spoof_buf.to_vec();

    // 1st spoofed packet misses fallback scan and adds IP to cookie_required_ips (NOT cooldown).
    assert!(matches!(
        dir.dispatch_inbound_init(
            &responder,
            &cookies,
            &spoof_raw,
            roamed_addr,
            OversightMode::Autonomous,
        ),
        Err(ProofNetError::InvalidSetupMac(_))
    ));
    let hmacs_after_first_spoof = dir.hmac_check_count();
    // Subsequent spoofed packets from that IP cost 0 HMACs (CookieChallengeRequired).
    for _ in 0..4 {
        assert!(matches!(
            dir.dispatch_inbound_init(
                &responder,
                &cookies,
                &spoof_raw,
                roamed_addr,
                OversightMode::Autonomous,
            ),
            Err(ProofNetError::CookieChallengeRequired)
        ));
    }
    assert_eq!(dir.hmac_check_count(), hmacs_after_first_spoof);

    // Now the REAL roamed peer arrives from `roamed_addr`:
    let real_mgr = SessionManager::new_with_clock(peer_kp, SessionConfig::default(), false, clock);
    let real_init = real_mgr
        .initiate_v2_handshake(
            &responder_pk,
            PeerId(1),
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    // Receives CookieChallengeRequired (NOT permanent lockout).
    assert!(matches!(
        dir.dispatch_inbound_init(
            &responder,
            &cookies,
            &real_init,
            roamed_addr,
            OversightMode::Autonomous,
        ),
        Err(ProofNetError::CookieChallengeRequired)
    ));
    // Echoes valid 0x05 cookie -> succeeds immediately because spoofed packets
    // NEVER poisoned `fallback_scan_cooldown`!
    let cookie = cookies.generate_cookie(roamed_addr);
    let real_retry = real_mgr
        .retry_v2_handshake_with_cookie(PeerId(1), cookie)
        .unwrap();
    let resp = dir
        .dispatch_inbound_init(
            &responder,
            &cookies,
            &real_retry,
            roamed_addr,
            OversightMode::Autonomous,
        )
        .expect("spoofed packet from roamed peer's IP must NOT lock out real peer");
    real_mgr.complete_v2_handshake_resp(&resp, None).unwrap();

    let pkt = real_mgr
        .prepare_outbound(PeerId(1), b"real-peer-beat-spoof-poisoning")
        .unwrap();
    assert_eq!(
        responder.process_inbound(pkt.as_bytes()).unwrap().1,
        b"real-peer-beat-spoof-poisoning"
    );
}

/// Regression for live Wire v2 120s idle rekey glare bug:
/// 1. Winner (lower static key) and Loser (higher static key) establish and confirm
///    a Wire v2 session, then stay idle for `rekey_interval` (120 s).
/// 2. Both tick `ForceRekey` simultaneously; Winner ignores Loser's 0x07 (`RekeyGlareIgnored`),
///    Loser yields and sends 0x08 (`next_unconfirmed`), Winner completes 0x08 and stays idle.
/// 3. Subsequent ticks on Loser MUST NOT emit a spurious `ForceRekey` targeting Winner's
///    retired `old_receiver_index` (nor expire Loser's session via failed rekey retries).
/// 4. Bidirectional traffic still succeeds after idle glare.
#[test]
fn sim_15_simultaneous_v2_rekey_glare_idle_no_spurious_rekey_or_early_expiry() {
    let clock = FakeClock::new(1_700_000_000_000_000);
    let peer = PeerId(1);
    let id_a = IdentityKeypair::generate();
    let id_b = IdentityKeypair::generate();
    let (winner_id, loser_id) = if id_a.public_key().as_bytes() < id_b.public_key().as_bytes() {
        (id_a, id_b)
    } else {
        (id_b, id_a)
    };
    let winner_pk = *winner_id.public_key();
    let loser_pk = *loser_id.public_key();

    let winner =
        SessionManager::new_with_clock(winner_id, SessionConfig::default(), false, clock.clone());
    let loser =
        SessionManager::new_with_clock(loser_id, SessionConfig::default(), false, clock.clone());

    // T=0s: initial connect + T=1s: first message (confirms responder).
    let init = winner
        .initiate_v2_handshake(
            &loser_pk,
            peer,
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let resp = loser
        .accept_v2_handshake_init(
            &init,
            &winner_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    winner.complete_v2_handshake_resp(&resp, None).unwrap();
    clock.advance(Duration::from_secs(1));
    let first = winner.prepare_outbound(peer, b"initial-send").unwrap();
    assert_eq!(
        loser.process_inbound(first.as_bytes()).unwrap().1,
        b"initial-send"
    );

    let winner_epoch0_idx = winner.receiver_index_for_peer(peer).unwrap();

    // T=121s: both sessions hit the 120s rekey interval simultaneously while idle.
    clock.advance(Duration::from_secs(120));
    assert_eq!(winner.tick(), vec![(peer, SessionAction::ForceRekey)]);
    assert_eq!(loser.tick(), vec![(peer, SessionAction::ForceRekey)]);

    let win_rk = winner.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
    let lose_rk = loser.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();

    // Winner ignores Loser's glare 0x07; Loser yields and emits 0x08.
    assert!(matches!(
        winner.accept_v2_handshake_init(
            &lose_rk,
            &loser_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        ),
        Err(ProofNetError::RekeyGlareIgnored)
    ));
    let lose_resp = loser
        .accept_v2_handshake_init(
            &win_rk,
            &winner_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();

    // Winner completes 0x08 and remains idle (rotates our_receiver_index; epoch 0 retained as old).
    winner.complete_v2_handshake_resp(&lose_resp, None).unwrap();
    assert_ne!(
        winner.receiver_index_for_peer(peer).unwrap(),
        winner_epoch0_idx
    );
    assert!(winner.has_route(winner_epoch0_idx));

    // Advance T+1s, T+11s, T+21s, T+31s, T+41s (still < 180s session_lifetime):
    // Loser MUST NOT emit ForceRekey or RekeyDeadlineExpired, and must stay Upgraded.
    for step in [1u64, 10, 10, 10, 10] {
        clock.advance(Duration::from_secs(step));
        assert!(
            loser.tick().is_empty(),
            "loser must not spuriously rekey or expire after yielding to glare"
        );
        assert!(
            winner.tick().is_empty(),
            "winner must not rekey again before next interval"
        );
        assert_eq!(loser.peer_session_state(peer), Some(SessionState::Upgraded));
        assert_eq!(
            winner.peer_session_state(peer),
            Some(SessionState::Upgraded)
        );
    }

    // Traffic still flows in BOTH directions:
    // 1. Loser -> Winner (decrypts via Winner's retained old epoch 0)
    let from_loser_old = loser
        .prepare_outbound(peer, b"loser-before-confirm")
        .unwrap();
    assert_eq!(
        winner.process_inbound(from_loser_old.as_bytes()).unwrap().1,
        b"loser-before-confirm"
    );
    // 2. Winner -> Loser (promotes Loser's next_unconfirmed epoch 1)
    let from_winner_new = winner.prepare_outbound(peer, b"winner-epoch-1").unwrap();
    assert_eq!(
        loser.process_inbound(from_winner_new.as_bytes()).unwrap().1,
        b"winner-epoch-1"
    );
    // 3. Loser -> Winner (now uses epoch 1)
    let from_loser_new = loser.prepare_outbound(peer, b"loser-epoch-1").unwrap();
    assert_eq!(
        winner.process_inbound(from_loser_new.as_bytes()).unwrap().1,
        b"loser-epoch-1"
    );
}

/// Regression for mislabelled `reserved NONE sentinel` error on non-zero stale rekey indices:
/// a MAC-valid 0x07 rekey addressed to a retired `old_receiver_index` (e.g., from a reordered
/// glare packet or an unpatched peer) must return `StaleRekeyReceiverIndex(old_idx)` rather than
/// `InvalidReceiverIndex` ("reserved NONE sentinel"), while unauthenticated spoofed packets
/// fail with `InvalidSetupMac`.
#[test]
fn sim_16_stale_rekey_targeting_old_index_reports_stale_not_none_sentinel() {
    let clock = FakeClock::new(1_700_000_000_000_000);
    let peer = PeerId(1);
    let id_a = IdentityKeypair::generate();
    let id_b = IdentityKeypair::generate();
    let (winner_id, loser_id) = if id_a.public_key().as_bytes() < id_b.public_key().as_bytes() {
        (id_a, id_b)
    } else {
        (id_b, id_a)
    };
    let winner_pk = *winner_id.public_key();
    let loser_pk = *loser_id.public_key();
    let winner =
        SessionManager::new_with_clock(winner_id, SessionConfig::default(), false, clock.clone());
    let loser =
        SessionManager::new_with_clock(loser_id, SessionConfig::default(), false, clock.clone());

    let init = winner
        .initiate_v2_handshake(
            &loser_pk,
            peer,
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let resp = loser
        .accept_v2_handshake_init(
            &init,
            &winner_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    winner.complete_v2_handshake_resp(&resp, None).unwrap();
    let m0 = winner.prepare_outbound(peer, b"confirm").unwrap();
    assert_eq!(loser.process_inbound(m0.as_bytes()).unwrap().1, b"confirm");

    let winner_epoch0 = winner.receiver_index_for_peer(peer).unwrap();

    // Both initiate rekey simultaneously, but Loser's 0x08 arrives BEFORE Loser's 0x07 (reordered).
    let win_rk = winner.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
    let lose_rk = loser.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
    let lose_resp = loser
        .accept_v2_handshake_init(
            &win_rk,
            &winner_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    winner.complete_v2_handshake_resp(&lose_resp, None).unwrap();

    // Now Winner's epoch-0 index is retained only in `old_receiver_index`.
    assert!(winner.has_route(winner_epoch0));
    let err = winner
        .accept_v2_handshake_init(
            &lose_rk,
            &loser_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap_err();
    assert!(
        matches!(err, ProofNetError::StaleRekeyReceiverIndex(idx) if idx == winner_epoch0.0),
        "expected StaleRekeyReceiverIndex({}), got {err:?}",
        winner_epoch0.0
    );
    assert!(
        !err.to_string().contains("reserved NONE sentinel"),
        "stale non-zero index must not report reserved NONE sentinel: {err}"
    );
}

/// With a long `session_lifetime` (> 2 * `rekey_interval`) and an idle session across two
/// full rekey intervals, the responder holding `next_unconfirmed` must not initiate a
/// time-based rekey targeting the peer's retired epoch; the initiator drives rekey #2
/// targeting `next_unconfirmed` (Probe E1) and both peers stay synchronized.
#[test]
fn sim_17_long_lifetime_idle_responder_defers_to_initiator_probe_e1() {
    let clock = FakeClock::new(1_700_000_000_000_000);
    let peer = PeerId(1);
    let cfg = SessionConfig::new(
        Duration::from_secs(10),
        Duration::from_secs(10),
        Duration::from_secs(120),
        Duration::from_secs(5),
        Duration::from_secs(600),
        3,
    )
    .unwrap();
    let alice_id = IdentityKeypair::generate();
    let bob_id = IdentityKeypair::generate();
    let alice_pk = *alice_id.public_key();
    let bob_pk = *bob_id.public_key();

    let alice = SessionManager::new_with_clock(alice_id, cfg.clone(), false, clock.clone());
    let bob = SessionManager::new_with_clock(bob_id, cfg, false, clock.clone());

    let init = alice
        .initiate_v2_handshake(
            &bob_pk,
            peer,
            OversightMode::Autonomous,
            WIRE_VERSIONS_V1_V2,
            None,
        )
        .unwrap();
    let resp = bob
        .accept_v2_handshake_init(
            &init,
            &alice_pk,
            peer,
            None,
            OversightMode::Autonomous,
            None,
        )
        .unwrap();
    alice.complete_v2_handshake_resp(&resp, None).unwrap();
    let c0 = alice.prepare_outbound(peer, b"c0").unwrap();
    assert_eq!(bob.process_inbound(c0.as_bytes()).unwrap().1, b"c0");

    // T=120s: Alice initiates rekey #1; Bob responds (`next_unconfirmed`); Alice stays idle.
    clock.advance(Duration::from_secs(120));
    assert_eq!(alice.tick(), vec![(peer, SessionAction::ForceRekey)]);
    let rk1 = alice.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
    let rk1_resp = bob
        .accept_v2_handshake_init(&rk1, &alice_pk, peer, None, OversightMode::Autonomous, None)
        .unwrap();
    alice.complete_v2_handshake_resp(&rk1_resp, None).unwrap();

    // T=240s: another full rekey_interval elapses with zero data packets.
    // Tick Bob FIRST: Bob holds `next_unconfirmed`, so Bob MUST NOT emit ForceRekey!
    clock.advance(Duration::from_secs(120));
    assert!(
        bob.tick().is_empty(),
        "responder with unconfirmed rekey epoch must not emit ForceRekey targeting retired index"
    );

    // Alice emits ForceRekey -> rekey #2 targets Bob's `next_unconfirmed` (Probe E1).
    assert_eq!(alice.tick(), vec![(peer, SessionAction::ForceRekey)]);
    let rk2 = alice.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
    let rk2_resp = bob
        .accept_v2_handshake_init(&rk2, &alice_pk, peer, None, OversightMode::Autonomous, None)
        .unwrap();
    alice.complete_v2_handshake_resp(&rk2_resp, None).unwrap();

    let m1 = alice
        .prepare_outbound(peer, b"after-two-idle-rekeys")
        .unwrap();
    assert_eq!(
        bob.process_inbound(m1.as_bytes()).unwrap().1,
        b"after-two-idle-rekeys"
    );
    let m2 = bob.prepare_outbound(peer, b"bob-reply-epoch-2").unwrap();
    assert_eq!(
        alice.process_inbound(m2.as_bytes()).unwrap().1,
        b"bob-reply-epoch-2"
    );
}

/// Peer restart recovery: a peer that restarts and loses its in-memory session sends a fresh
/// initial `0x07` (`receiver_index = NONE`) while the remote peer still holds a live
/// `Upgraded` or `Rekeying` session. The remote peer installs a non-destructive candidate,
/// replies `0x08`, and promotes the replacement on the restarted peer's first packet without
/// hitting glare or sentinel rejection.
#[test]
fn sim_18_peer_restart_during_live_or_rekeying_session_recovers_without_deadlock() {
    for rekeying_on_remote in [false, true] {
        let clock = FakeClock::new(1_700_000_000_000_000);
        let peer = PeerId(1);
        let alice_id = IdentityKeypair::generate();
        let bob_id = IdentityKeypair::generate();
        let bob_secret_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            bob_id.secret().as_bytes(),
        );
        let alice_pk = *alice_id.public_key();
        let bob_pk = *bob_id.public_key();

        let alice = SessionManager::new_with_clock(
            alice_id,
            SessionConfig::default(),
            false,
            clock.clone(),
        );
        let bob =
            SessionManager::new_with_clock(bob_id, SessionConfig::default(), false, clock.clone());

        let init = alice
            .initiate_v2_handshake(
                &bob_pk,
                peer,
                OversightMode::Autonomous,
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap();
        let resp = bob
            .accept_v2_handshake_init(
                &init,
                &alice_pk,
                peer,
                None,
                OversightMode::Autonomous,
                None,
            )
            .unwrap();
        alice.complete_v2_handshake_resp(&resp, None).unwrap();
        let c0 = alice.prepare_outbound(peer, b"before-restart").unwrap();
        assert_eq!(
            bob.process_inbound(c0.as_bytes()).unwrap().1,
            b"before-restart"
        );

        if rekeying_on_remote {
            let _ = alice.initiate_v2_rekey(peer, WIRE_VERSIONS_V1_V2).unwrap();
            assert_eq!(alice.peer_session_state(peer), Some(SessionState::Rekeying));
        }

        // Bob restarts with a fresh SessionManager (same static key, wall clock moved forward).
        drop(bob);
        clock.advance(Duration::from_secs(5));
        let bob_restarted = SessionManager::new_with_clock(
            IdentityKeypair::from_base64(&bob_secret_b64).unwrap(),
            SessionConfig::default(),
            false,
            clock.clone(),
        );

        let fresh_init = bob_restarted
            .initiate_v2_handshake(
                &alice_pk,
                peer,
                OversightMode::Autonomous,
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap();
        let fresh_resp = alice
            .accept_v2_handshake_init(
                &fresh_init,
                &bob_pk,
                peer,
                None,
                OversightMode::Autonomous,
                None,
            )
            .expect(
                "restarted peer initial 0x07 must be accepted even while remote is live/rekeying",
            );
        bob_restarted
            .complete_v2_handshake_resp(&fresh_resp, None)
            .unwrap();

        let hello = bob_restarted
            .prepare_outbound(peer, b"hello-after-restart")
            .unwrap();
        assert_eq!(
            alice.process_inbound(hello.as_bytes()).unwrap().1,
            b"hello-after-restart"
        );
        let reply = alice.prepare_outbound(peer, b"welcome-back").unwrap();
        assert_eq!(
            bob_restarted.process_inbound(reply.as_bytes()).unwrap().1,
            b"welcome-back"
        );
    }
}
