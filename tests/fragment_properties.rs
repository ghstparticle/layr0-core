//! Property tests for fragment reassembly under an authenticated but hostile peer.
//!
//! The first drives [`FragmentAssembler`] with random operations next to a small model of
//! its documented rules. The second sends shuffled, duplicated and damaged packets through
//! [`SessionManager::process_inbound_assembled`].

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use proptest::prelude::*;

use layr0_core::auth::oversight::OversightAction;
use layr0_core::identity::IdentityKeypair;
use layr0_core::message::fragment::{AssemblyGeneration, FragmentAssembler};
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{decode_setup_payload, InboundOutcome, SessionManager};
use layr0_core::types::OversightMode;

const MAX_IN_PROGRESS: usize = 4;
const MAX_RETAINED: usize = 200;
const MAX_MESSAGE: usize = 96;

#[derive(Clone, Debug)]
enum Op {
    Insert {
        peer: u32,
        msg_id: u64,
        index: u16,
        total: u16,
        len: usize,
        /// Decrypted under the generation before the current one.
        stale: bool,
        /// Arrives under a different oversight action.
        queued: bool,
    },
    /// Send the last insert again, unchanged.
    Repeat,
    FlushPeer(u32),
    NewSession,
    NewPolicy,
}

fn op() -> impl Strategy<Value = Op> {
    let insert = (
        0u32..3,
        0u64..3,
        0u16..5,
        0u16..5,
        0usize..64,
        prop::bool::weighted(0.05),
        prop::bool::weighted(0.05),
    )
        .prop_map(
            |(peer, msg_id, index, total, len, stale, queued)| Op::Insert {
                peer,
                msg_id,
                index,
                total,
                len,
                stale,
                queued,
            },
        );
    prop_oneof![
        24 => insert,
        3 => Just(Op::Repeat),
        1 => (0u32..3).prop_map(Op::FlushPeer),
        1 => Just(Op::NewSession),
        1 => Just(Op::NewPolicy),
    ]
}

struct Partial {
    total: u16,
    generation: AssemblyGeneration,
    action: OversightAction,
    parts: BTreeMap<u16, Vec<u8>>,
}

impl Partial {
    fn bytes(&self) -> usize {
        self.parts.values().map(Vec::len).sum()
    }
}

/// What the assembler should hold, and what one insert should return: `Err(())`, or the
/// completed message if there is one.
#[derive(Default)]
struct Model(HashMap<(u32, u64), Partial>);

type Delivery = Option<(Vec<u8>, OversightAction)>;

impl Model {
    fn retained(&self) -> usize {
        self.0.values().map(Partial::bytes).sum()
    }

    fn insert(
        &mut self,
        key: (u32, u64),
        (index, total): (u16, u16),
        action: OversightAction,
        data: &[u8],
        generation: AssemblyGeneration,
        current: AssemblyGeneration,
    ) -> Result<Delivery, ()> {
        if index >= total {
            return Err(());
        }
        if generation != current {
            self.0.remove(&key);
            return Err(());
        }
        if total == 1 {
            return Ok(Some((data.to_vec(), action)));
        }
        let retained = self.retained();
        let in_progress = self.0.len();
        let mut held = 0;
        match self.0.get(&key) {
            Some(p) if p.generation != generation || p.action != action => {
                self.0.remove(&key);
                return Err(());
            }
            Some(p) if p.total == total && p.parts.contains_key(&index) => return Ok(None),
            Some(p) => held = p.bytes(),
            None if in_progress >= MAX_IN_PROGRESS => return Err(()),
            None => {}
        }
        if held + data.len() > MAX_MESSAGE {
            self.0.remove(&key);
            return Err(());
        }
        if retained + data.len() > MAX_RETAINED {
            return Err(());
        }
        let partial = self.0.entry(key).or_insert_with(|| Partial {
            total,
            generation,
            action,
            parts: BTreeMap::new(),
        });
        if partial.total != total {
            return Err(());
        }
        partial.parts.insert(index, data.to_vec());
        if partial.parts.len() < usize::from(total) {
            return Ok(None);
        }
        let done = self.0.remove(&key).expect("just inserted");
        let message = done.parts.into_values().flatten().collect();
        Ok(Some((message, done.action)))
    }
}

fn keypair(byte: u8) -> IdentityKeypair {
    use base64::prelude::*;
    IdentityKeypair::from_base64(&BASE64_STANDARD.encode([byte; 32])).unwrap()
}

/// A sender (peer 0 is the receiver) and a receiver (peer 1 is the sender) with a completed
/// Wire v1 session.
fn session_pair() -> (SessionManager, SessionManager) {
    let (send_id, recv_id) = (keypair(0x22), keypair(0x11));
    let (send_pub, recv_pub) = (*send_id.public_key(), *recv_id.public_key());
    let (sender, receiver) = (SessionManager::new(send_id), SessionManager::new(recv_id));
    let (to_receiver, to_sender) = (PeerId(0), PeerId(1));
    receiver
        .add_peer(&send_pub, to_sender, OversightMode::Autonomous)
        .unwrap();
    sender
        .add_peer(&recv_pub, to_receiver, OversightMode::Autonomous)
        .unwrap();
    let index = receiver.receiver_index_for_peer(to_sender).unwrap();
    sender.set_peer_receiver_index(to_receiver, index).unwrap();
    let send_eph =
        decode_setup_payload(&sender.session_setup_payload(to_receiver).unwrap()).unwrap();
    let recv_eph =
        decode_setup_payload(&receiver.session_setup_payload(to_sender).unwrap()).unwrap();
    sender
        .complete_ephemeral_exchange(to_receiver, recv_eph)
        .unwrap();
    receiver
        .complete_ephemeral_exchange(to_sender, send_eph)
        .unwrap();
    (sender, receiver)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn assembler_accounts_for_every_byte(ops in prop::collection::vec(op(), 1..120)) {
        let mut assembler =
            FragmentAssembler::with_timeout(Duration::from_secs(3_600), MAX_IN_PROGRESS);
        assembler.set_max_retained_bytes(MAX_RETAINED);
        assembler.set_max_message_bytes(MAX_MESSAGE);
        let mut model = Model::default();
        let mut current = AssemblyGeneration { session: 1, policy: 1 };
        let mut last_insert = None;

        for (step, op) in ops.into_iter().enumerate() {
            let insert = match op {
                Op::Insert { peer, msg_id, index, total, len, stale, queued } => {
                    let mut generation = current;
                    generation.session -= u64::from(stale);
                    let action = if queued { OversightAction::Queue } else { OversightAction::Allow };
                    // Different bytes at every step, so a spliced message cannot look right.
                    let data = vec![step as u8; len];
                    last_insert = Some((peer, msg_id, index, total, action, data, generation));
                    last_insert.clone()
                }
                Op::Repeat => last_insert.clone(),
                Op::FlushPeer(peer) => {
                    assembler.flush_peer(PeerId(peer));
                    model.0.retain(|key, _| key.0 != peer);
                    None
                }
                Op::NewSession => {
                    current.session += 1;
                    None
                }
                Op::NewPolicy => {
                    current.policy += 1;
                    None
                }
            };
            if let Some((peer, msg_id, index, total, action, data, generation)) = insert {
                let expected =
                    model.insert((peer, msg_id), (index, total), action, &data, generation, current);
                let got = assembler
                    .insert_with_generation(
                        PeerId(peer), msg_id, index, total, action, data, generation, current,
                    )
                    .map_err(|_| ());
                prop_assert_eq!(got, expected, "step {}", step);
            }
            prop_assert_eq!(assembler.retained_bytes(), model.retained(), "step {}", step);
            prop_assert_eq!(assembler.pending_count(), model.0.len(), "step {}", step);
            prop_assert!(assembler.retained_bytes() <= MAX_RETAINED);
        }

        for peer in 0..3 {
            assembler.flush_peer(PeerId(peer));
        }
        prop_assert_eq!(assembler.retained_bytes(), 0);
        prop_assert_eq!(assembler.pending_count(), 0);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn hostile_delivery_order_yields_each_message_once(
        (messages, order) in prop::collection::vec(
            prop::collection::vec(any::<u8>(), 1..400), 1..5,
        ).prop_flat_map(|messages| {
            // 64-byte packets carry fewer than 64 payload bytes, so this covers every index.
            let picks = messages.len() * 32;
            (Just(messages), prop::collection::vec((any::<prop::sample::Index>(), any::<bool>()), picks))
        })
    ) {
        let (sender, receiver) = session_pair();
        let mut packets = Vec::new();
        for message in &messages {
            for packet in sender.prepare_outbound_fragmented(PeerId(0), message, 64).unwrap() {
                packets.push(packet.as_bytes().to_vec());
            }
        }

        let mut delivered = Vec::new();
        let mut accepted = vec![false; packets.len()];
        // Random picks repeat some packets and skip others. The full pass then fills the gaps.
        let picks = order.iter().map(|(i, damage)| (i.index(packets.len()), *damage));
        for (i, damage) in picks.chain((0..packets.len()).map(|i| (i, false))) {
            let mut raw = packets[i].clone();
            if damage {
                *raw.last_mut().unwrap() ^= 1;
            }
            let outcome = receiver.process_inbound_assembled(&raw);
            if damage || accepted[i] {
                prop_assert!(outcome.is_err(), "damaged or repeated packet {} was accepted", i);
                continue;
            }
            accepted[i] = true;
            match outcome.unwrap() {
                InboundOutcome::Complete(peer, message, action) => {
                    prop_assert_eq!(peer, PeerId(1));
                    prop_assert_eq!(action, OversightAction::Allow);
                    delivered.push(message);
                }
                InboundOutcome::FragmentBuffered(peer) => prop_assert_eq!(peer, PeerId(1)),
            }
        }

        let mut expected = messages;
        expected.sort();
        delivered.sort();
        prop_assert_eq!(delivered, expected);
    }
}
