//! AGENT 1 (decode) — runner for RawDecode / UcanVerify / SenderMac cases.
//! Fill `execute()` as PURE DISPATCH: call the real layr0-core surface and
//! return Accepted (Ok/true) or Rejected (Err/false). Do NOT catch_unwind / set
//! timeouts / set rlimits / spawn threads — the orchestrator's guarded_run
//! (main.rs) owns those and produces Panic/Timeout/Oom. Let the surface
//! panic/hang naturally. Do not edit lib.rs, generator.rs, runner.rs, or main.rs.
use crate::{Case, CaseInput, Outcome, Surface};

use layr0_core::auth::ucan::{SignedUcan, UcanToken};
use layr0_core::crypto::mac::verify_sender_mac;
use layr0_core::identity::keypair::encode_did_key;
use layr0_core::identity::SigningIdentity;
use layr0_core::message::envelope::Envelope;
use layr0_core::protocol::wire::{
    decode_packet_type, CookieChallengePacket, TypeOneHeader, TypeSixHeader, TypeTwoHeader,
    WireDecode,
};

/// Map a `Result<_, _>` to the harness verdict: Ok => Accepted, Err => Rejected.
#[inline]
fn map_result<T, E>(r: Result<T, E>) -> Outcome {
    match r {
        Ok(_) => Outcome::Accepted,
        Err(_) => Outcome::Rejected,
    }
}

pub fn execute(case: &Case) -> Outcome {
    match &case.input {
        // --- Stateless decoders: the Surface selects which fn. --------------
        CaseInput::RawDecode(bytes) => match case.surface {
            Surface::DecodePacketType => map_result(decode_packet_type(bytes)),
            Surface::TypeOneHeader => map_result(TypeOneHeader::decode_from(bytes)),
            Surface::TypeTwoHeader => map_result(TypeTwoHeader::decode_from(bytes)),
            Surface::TypeSixHeader => map_result(TypeSixHeader::decode_from(bytes)),
            Surface::CookieChallenge => map_result(CookieChallengePacket::decode_from(bytes)),
            Surface::EnvelopeFromCbor => map_result(Envelope::from_cbor(bytes)),
            Surface::UcanFromCbor => map_result(UcanToken::from_cbor(bytes)),
            Surface::SignedUcanFromBytes => map_result(SignedUcan::from_bytes(bytes)),
            // RawDecode should never carry a verify/session surface; treat an
            // unexpected pairing as a graceful rejection rather than a panic so
            // the harness mapping itself never crashes.
            Surface::SignedUcanVerify | Surface::VerifySenderMac | Surface::ProcessInbound => {
                Outcome::Rejected
            }
        },

        // --- UCAN signature verify -----------------------------------------
        // Parse the signed token, then verify its signature against issuer_key.
        // verified-true => Accepted; false / parse-Err / bad-key => Rejected.
        CaseInput::UcanVerify { token, issuer_key } => {
            let signed = match SignedUcan::from_bytes(token) {
                Ok(s) => s,
                Err(_) => return Outcome::Rejected,
            };
            // Reconstruct the issuer's ed25519 VerifyingKey from raw bytes using
            // only layr0-core's public API (the harness crate does not depend
            // on ed25519-dalek directly): bytes -> did:key -> VerifyingKey. A
            // malformed key (not a valid Ed25519 point) fails the round-trip and
            // can't authorize anything -> reject.
            let did = encode_did_key(issuer_key);
            let key = match SigningIdentity::verifying_key_from_did(&did) {
                Ok(k) => k,
                Err(_) => return Outcome::Rejected,
            };
            match signed.verify_signature(&key) {
                Ok(true) => Outcome::Accepted,
                Ok(false) | Err(_) => Outcome::Rejected,
            }
        }

        // --- Sender MAC verify ---------------------------------------------
        // true => Accepted, false => Rejected.
        CaseInput::SenderMac {
            hint_key,
            ephemeral,
            mac,
        } => {
            if verify_sender_mac(hint_key, ephemeral, mac) {
                Outcome::Accepted
            } else {
                Outcome::Rejected
            }
        }

        // Inbound is the session agent's surface; the orchestrator's runner.rs
        // routes it to session_run, so this arm is unreachable. Reject rather
        // than panic to keep the dispatcher total.
        CaseInput::Inbound { .. } => Outcome::Rejected,
    }
}
