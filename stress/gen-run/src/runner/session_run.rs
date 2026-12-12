//! AGENT 2 (session) — runner for Inbound cases (rebuild SessionManager from
//! SessionSetup, deliver packets, map LAST result to Accepted/Rejected per the
//! CaseInput::Inbound contract in lib.rs). PURE DISPATCH: do NOT catch_unwind /
//! set timeouts / set rlimits / spawn threads — the orchestrator's guarded_run
//! (main.rs) owns those. Let process_inbound panic/hang naturally. Do not edit
//! lib.rs, generator.rs, runner.rs, or main.rs.
//!
//! Receiver-index nondeterminism: see the long note in `session_gen.rs`.
//! `add_peer` allocates the receiver index from `OsRng`, so a packet
//! pre-encrypted at gen time against a throwaway receiver cannot be replayed to
//! the receiver the runner rebuilds (different random index, AEAD-bound). The
//! self-consistent contract (this agent owns gen+run): for valid S/control cases
//! the generator stores the PLAINTEXT in `packets`; the runner rebuilds the
//! receiver, reads its LIVE index, re-derives the sender deterministically from
//! `our_dh_secret`, seals each plaintext against the live index, and delivers via
//! `process_inbound`. REPLAY seals once and delivers the identical bytes twice.
//! Malformed-R packets are raw bytes delivered straight through.
//!
//! Mapping (uniform with `passed()`):
//!   Ok(_, _, Allow | Log)  -> Accepted   (delivered)
//!   Ok(_, _, Drop | Queue) -> Rejected   (oversight withheld)
//!   Err(_)                 -> Rejected
//! Verdict of a multi-packet case = the LAST packet's result.
use crate::generator::session_gen::{
    keypair_from_secret, sender_secret_for, CAT_MALFORMED, CAT_OVERSIGHT_BLOCKED,
    CAT_OVERSIGHT_GATED, CAT_REPLAY, CAT_VALID_CONTROL,
};
use crate::{Case, CaseInput, Outcome, SessionSetup};

use layr0_core::auth::oversight::OversightAction;
use layr0_core::error::Result as PnResult;
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{decode_setup_payload, SessionManager};

/// Sender-side PeerId the runner uses for the re-derived sender SessionManager.
const SENDER_PEER_ID: u32 = 0;

/// Map one `process_inbound` result to Accepted/Rejected per the Inbound contract.
fn map_result(r: PnResult<(PeerId, Vec<u8>, OversightAction)>) -> Outcome {
    match r {
        Ok((_, _, OversightAction::Allow)) | Ok((_, _, OversightAction::Log)) => Outcome::Accepted,
        Ok((_, _, OversightAction::Drop)) | Ok((_, _, OversightAction::Queue)) => Outcome::Rejected,
        Err(_) => Outcome::Rejected,
    }
}

/// Rebuild the receiver from `setup` (identical new()+add_peer call shape the
/// generator assumes) and a sender re-derived from `our_dh_secret`, then swap
/// session ephemerals the way `session_setup` does: traffic requires the
/// upgrade (GHST-1393). The sender is addressed to the receiver's LIVE index.
///
/// add_peer can fail only on duplicate peer id (never here, single peer) or
/// index exhaustion (astronomically unlikely). If the receiver has no peer,
/// process_inbound rejects; if the sender cannot be wired, it is `None` and the
/// sealed categories report Rejected — never a false Accept.
fn build_pair(setup: &SessionSetup) -> (SessionManager, Option<SessionManager>) {
    let receiver = SessionManager::new(keypair_from_secret(&setup.our_dh_secret));
    let sender_secret = sender_secret_for(&setup.our_dh_secret);
    let sender_pub = *keypair_from_secret(&sender_secret).public_key();
    let _ = receiver.add_peer(&sender_pub, PeerId(setup.peer_id), setup.oversight.into());
    let sender = wire_sender(&receiver, setup, &sender_secret);
    (receiver, sender)
}

fn wire_sender(
    receiver: &SessionManager,
    setup: &SessionSetup,
    sender_secret: &[u8; 32],
) -> Option<SessionManager> {
    let recv_peer = PeerId(setup.peer_id);
    let send_peer = PeerId(SENDER_PEER_ID);
    let sender = SessionManager::new(keypair_from_secret(sender_secret));
    let receiver_pub = *keypair_from_secret(&setup.our_dh_secret).public_key();
    sender
        .add_peer(&receiver_pub, send_peer, Default::default())
        .ok()?;
    let ri = receiver.receiver_index_for_peer(recv_peer)?;
    sender.set_peer_receiver_index(send_peer, ri).ok()?;
    let r_eph = decode_setup_payload(&receiver.session_setup_payload(recv_peer)?).ok()?;
    let s_eph = decode_setup_payload(&sender.session_setup_payload(send_peer)?).ok()?;
    receiver
        .complete_ephemeral_exchange(recv_peer, s_eph)
        .ok()?;
    sender.complete_ephemeral_exchange(send_peer, r_eph).ok()?;
    Some(sender)
}

/// Seal `plaintext` into a real Type-0x06 datagram from the wired sender.
fn seal(sender: &SessionManager, plaintext: &[u8]) -> Option<Vec<u8>> {
    let encrypted = sender
        .prepare_outbound(PeerId(SENDER_PEER_ID), plaintext)
        .ok()?;
    Some(encrypted.as_bytes().to_vec())
}

pub fn execute(case: &Case) -> Outcome {
    let CaseInput::Inbound { setup, packets } = &case.input else {
        // runner.rs routes only Inbound here.
        unreachable!("session_run only handles CaseInput::Inbound");
    };

    let (receiver, sender) = build_pair(setup);

    match case.category {
        // R: deliver raw bytes straight to process_inbound. Verdict = LAST packet.
        CAT_MALFORMED => deliver_raw(&receiver, packets),

        // Control + oversight (Blocked/Gated): seal each plaintext against the
        // live receiver index and deliver. Verdict = LAST packet.
        CAT_VALID_CONTROL | CAT_OVERSIGHT_BLOCKED | CAT_OVERSIGHT_GATED => {
            deliver_sealed_each(&receiver, sender.as_ref(), packets)
        }

        // Replay: seal ONE ciphertext, deliver the identical bytes once per packet
        // (the generator stores N copies of the same plaintext). Verdict = LAST.
        CAT_REPLAY => deliver_replay(&receiver, sender.as_ref(), packets),

        // Unknown category: be conservative — deliver raw (never fabricate Accept).
        _ => deliver_raw(&receiver, packets),
    }
}

/// Deliver each packet's raw bytes; verdict is the LAST packet's mapped result.
fn deliver_raw(receiver: &SessionManager, packets: &[Vec<u8>]) -> Outcome {
    let mut last = Outcome::Rejected;
    for pkt in packets {
        last = map_result(receiver.process_inbound(pkt));
    }
    last
}

/// Seal each packet's plaintext (next counter per packet) and deliver. Used for
/// control + oversight cases (single packet each in practice).
fn deliver_sealed_each(
    receiver: &SessionManager,
    sender: Option<&SessionManager>,
    packets: &[Vec<u8>],
) -> Outcome {
    let Some(sender) = sender else {
        return Outcome::Rejected;
    };
    let mut last = Outcome::Rejected;
    for plaintext in packets {
        let Some(bytes) = seal(sender, plaintext) else {
            last = Outcome::Rejected;
            continue;
        };
        last = map_result(receiver.process_inbound(&bytes));
    }
    last
}

/// Replay: seal the FIRST plaintext into ONE ciphertext, then deliver that exact
/// ciphertext once per stored packet (a genuine replay — same counter). The 1st
/// delivery is accepted; subsequent ones trip the replay window. Verdict = LAST.
fn deliver_replay(
    receiver: &SessionManager,
    sender: Option<&SessionManager>,
    packets: &[Vec<u8>],
) -> Outcome {
    let (Some(sender), Some(first)) = (sender, packets.first()) else {
        return Outcome::Rejected;
    };
    let Some(bytes) = seal(sender, first) else {
        return Outcome::Rejected;
    };
    let mut last = Outcome::Rejected;
    for _ in packets {
        last = map_result(receiver.process_inbound(&bytes));
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::session_gen::generate;

    /// The single-packet sealed control path delivers (Accepted) — the live
    /// re-derivation + re-seal against the rebuilt receiver's index works.
    #[test]
    fn reseal_control_delivers() {
        let cases = generate(11, 150);
        let control = cases
            .iter()
            .find(|c| c.category == CAT_VALID_CONTROL)
            .expect("control case");
        assert_eq!(execute(control), Outcome::Accepted);
    }

    /// Replay's 2nd delivery rejects (verdict = last = Rejected).
    #[test]
    fn replay_second_delivery_rejects() {
        let cases = generate(11, 150);
        let replay = cases
            .iter()
            .find(|c| c.category == CAT_REPLAY)
            .expect("replay case");
        // Sanity: it really is two packets.
        if let CaseInput::Inbound { packets, .. } = &replay.input {
            assert_eq!(packets.len(), 2, "replay must be two deliveries");
        }
        assert_eq!(execute(replay), Outcome::Rejected);
    }

    /// Blocked oversight withholds (Drop) -> Rejected.
    #[test]
    fn blocked_oversight_rejects() {
        let cases = generate(11, 150);
        let blocked = cases
            .iter()
            .find(|c| c.category == CAT_OVERSIGHT_BLOCKED)
            .expect("blocked case");
        assert_eq!(execute(blocked), Outcome::Rejected);
    }

    /// Gated oversight withholds (Queue) -> Rejected.
    #[test]
    fn gated_oversight_rejects() {
        let cases = generate(11, 150);
        let gated = cases
            .iter()
            .find(|c| c.category == CAT_OVERSIGHT_GATED)
            .expect("gated case");
        assert_eq!(execute(gated), Outcome::Rejected);
    }
}
