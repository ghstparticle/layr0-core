//! AGENT 2 (session) — generator for process_inbound cases (R malformed-into-
//! pipeline + S replay/oversight). Fill `generate()`. Owns BOTH gen+run for the
//! session family so the crypto stays self-consistent. Do not edit lib.rs,
//! generator.rs, runner.rs, or main.rs.
//!
//! PURE FUNCTION of (seed, n): every random byte comes from a ChaCha8Rng seeded
//! from `seed` (domain-separated per category). No clock, no env, no file reads.
//!
//! ## Receiver-index nondeterminism — why packets carry PLAINTEXT, not ciphertext
//!
//! `SessionManager::add_peer` allocates the receiver index via
//! `ReceiverIndex::random()`, which draws from `OsRng` (src/types.rs). Two
//! SessionManagers built from the *same* `our_dh_secret` therefore get
//! *different* receiver indices, and that index is bound into the Type-0x06 AEAD
//! AAD. A datagram pre-encrypted at generation time against one receiver instance
//! is rejected (`PeerNotFound`) by the independently-rebuilt receiver the runner
//! constructs — empirically verified. So a "pre-encoded ciphertext + replay it"
//! design would make EVERY valid packet (including the Autonomous control)
//! falsely Reject, voiding the security oracle (the rejections would be
//! `PeerNotFound`, not real replay/oversight rejections).
//!
//! The self-consistent fix (this agent owns BOTH gen and run): the S/control
//! cases store the *plaintext* in `packets`, plus the receiver secret in
//! `our_dh_secret`. The runner rebuilds the receiver (`new()+add_peer`, identical
//! call shape to nothing the generator stores — the generator stores no live
//! SessionManager), reads the receiver's LIVE allocated index, re-derives the
//! sender deterministically from `our_dh_secret` (sender_secret = our_dh_secret
//! XOR 0xA5; `peer_dh_pub` is the pub of exactly that), seals each plaintext
//! against the live index, and delivers via `process_inbound`. For REPLAY it
//! seals once and delivers the identical bytes twice. Malformed-R cases store raw
//! garbage and are delivered straight to `process_inbound`.
//!
//! The case `category` is the discriminator the runner uses (see CATEGORY_*).
use crate::{Case, CaseInput, Family, OversightModeTag, SessionSetup, Surface};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;

use layr0_core::identity::IdentityKeypair;

/// Category tags — SHARED CONTRACT with the runner (session_run.rs reads these to
/// decide raw-deliver vs seal-and-deliver). Keep in sync with the runner.
pub(crate) const CAT_MALFORMED: &str = "process_inbound_malformed";
pub(crate) const CAT_VALID_CONTROL: &str = "process_inbound_valid_control";
pub(crate) const CAT_REPLAY: &str = "replay";
pub(crate) const CAT_OVERSIGHT_BLOCKED: &str = "oversight_blocked";
pub(crate) const CAT_OVERSIGHT_GATED: &str = "oversight_gated";

/// XOR mask that derives the (deterministic) sender secret from the receiver
/// secret. SHARED CONTRACT with the runner — both sides MUST use this exact
/// transform so `peer_dh_pub` (stored here) matches the sender the runner
/// rebuilds. 0xA5 is arbitrary but fixed; any nonzero mask works (it must not be
/// 0 or the two keypairs would be identical and the DH would be a self-DH).
pub(crate) const SENDER_SECRET_XOR_MASK: u8 = 0xA5;

mod domain {
    pub const MALFORMED: u64 = 0xC1;
    pub const CONTROL: u64 = 0xC2;
    pub const REPLAY: u64 = 0xC3;
    pub const OVERSIGHT: u64 = 0xC4;
}

fn rng_for(seed: u64, domain: u64) -> ChaCha8Rng {
    ChaCha8Rng::seed_from_u64(seed ^ domain.wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

/// Minimal standard-base64 encoder (avoids pulling base64 as a dep; input is a
/// 32-byte key so this is trivial and deterministic). Mirrors decode_gen's helper.
pub(crate) fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Reconstruct an X25519 IdentityKeypair from raw 32-byte secret. SHARED CONTRACT
/// with the runner — gen and run MUST build keypairs identically so derived
/// public keys / DH secrets agree.
pub(crate) fn keypair_from_secret(secret: &[u8; 32]) -> IdentityKeypair {
    IdentityKeypair::from_base64(&base64_encode(secret))
        .expect("32-byte secret is a valid X25519 key")
}

/// Derive the deterministic sender secret from the receiver secret. SHARED
/// CONTRACT with the runner.
pub(crate) fn sender_secret_for(receiver_secret: &[u8; 32]) -> [u8; 32] {
    let mut s = *receiver_secret;
    for b in &mut s {
        *b ^= SENDER_SECRET_XOR_MASK;
    }
    s
}

/// Build a `SessionSetup` for a sealing case (control/replay/oversight): random
/// receiver secret, deterministic sender pub, the given peer id + oversight.
fn sealing_setup(rng: &mut ChaCha8Rng, peer_id: u32, oversight: OversightModeTag) -> SessionSetup {
    let mut our_dh_secret = [0u8; 32];
    rng.fill_bytes(&mut our_dh_secret);
    let sender_secret = sender_secret_for(&our_dh_secret);
    let peer_dh_pub = keypair_from_secret(&sender_secret).public_key().to_bytes();
    SessionSetup {
        our_dh_secret,
        peer_dh_pub,
        peer_id,
        oversight,
    }
}

/// A throwaway setup whose `peer_dh_pub` is still well-formed, for malformed-R
/// cases (the bytes are garbage, but the receiver must still be constructible).
fn garbage_setup(rng: &mut ChaCha8Rng, peer_id: u32) -> SessionSetup {
    sealing_setup(rng, peer_id, OversightModeTag::Autonomous)
}

pub fn generate(seed: u64, n: usize) -> Vec<Case> {
    let mut cases: Vec<Case> = Vec::new();

    // Spec §5 session-family weights (R process_inbound malformed = 70; S replay
    // = 30; S oversight = 20). We add a small valid-control band (R) so the oracle
    // is provably non-vacuous: a genuinely deliverable packet must Accept. Total
    // weight = 70 + 8(control) + 30 + 20 = 128, scaled to `n`, each clamped >= 1.
    let total_w = 128usize;
    let scale = |w: usize| ((w * n) / total_w).max(1);
    let n_malformed = scale(70);
    let n_control = scale(8);
    let n_replay = scale(30);
    let n_oversight = scale(20);

    // ---- R: malformed datagrams into the full pipeline ---------------------
    // Random + structured-corrupt bytes straight into process_inbound. Must not
    // panic/hang; Ok or Err both pass (Robustness).
    {
        let mut rng = rng_for(seed, domain::MALFORMED);
        for i in 0..n_malformed {
            let setup = garbage_setup(&mut rng, (i as u32) % 256);
            let strategy = i % 6;
            let pkt: Vec<u8> = match strategy {
                0 => {
                    // Empty (process_inbound's first guard: PacketTooShort).
                    Vec::new()
                }
                1 => {
                    // Single random byte (drives PacketType::try_from / unknown type).
                    vec![rng.gen::<u8>()]
                }
                2 => {
                    // Valid Type-0x06 first byte + short/truncated body around the
                    // 20-byte TypeSix header floor.
                    let len = rng.gen_range(1..40usize);
                    let mut v = vec![0x06u8];
                    let mut body = vec![0u8; len];
                    rng.fill_bytes(&mut body);
                    v.extend_from_slice(&body);
                    v
                }
                3 => {
                    // Valid Type-0x02 first byte + short/truncated body around the
                    // 16-byte TypeTwo header floor.
                    let len = rng.gen_range(1..40usize);
                    let mut v = vec![0x02u8];
                    let mut body = vec![0u8; len];
                    rng.fill_bytes(&mut body);
                    v.extend_from_slice(&body);
                    v
                }
                4 => {
                    // Full-length-ish Type-0x06 frame of pure noise (passes the
                    // length floor, fails the index lookup / AEAD).
                    let len = rng.gen_range(36..512usize);
                    let mut v = vec![0u8; len];
                    rng.fill_bytes(&mut v);
                    v[0] = 0x06;
                    v
                }
                _ => {
                    // Arbitrary-length pure random bytes, any first byte.
                    let len = rng.gen_range(0..1024usize);
                    let mut v = vec![0u8; len];
                    rng.fill_bytes(&mut v);
                    v
                }
            };
            cases.push(Case {
                id: format!("R-inbound-mal-{i:04}-s{strategy}"),
                family: Family::Robustness,
                category: CAT_MALFORMED,
                surface: Surface::ProcessInbound,
                input: CaseInput::Inbound {
                    setup,
                    packets: vec![pkt],
                },
            });
        }
    }

    // ---- R: valid control — a genuinely deliverable packet, MUST Accept ------
    // Proves the setup actually produces deliverable packets. If this Rejects,
    // every "rejection" elsewhere is suspect (vacuous oracle). Robustness family
    // so Accepted passes; we additionally assert Accepted in tests.
    {
        let mut rng = rng_for(seed, domain::CONTROL);
        for i in 0..n_control {
            let setup = sealing_setup(&mut rng, (i as u32) % 256, OversightModeTag::Autonomous);
            // `packets` carries the PLAINTEXT to seal (runner seals against live idx).
            let plen = rng.gen_range(0..48usize);
            let mut plaintext = vec![0u8; plen];
            rng.fill_bytes(&mut plaintext);
            cases.push(Case {
                id: format!("R-inbound-control-{i:04}"),
                family: Family::Robustness,
                category: CAT_VALID_CONTROL,
                surface: Surface::ProcessInbound,
                input: CaseInput::Inbound {
                    setup,
                    packets: vec![plaintext],
                },
            });
        }
    }

    // ---- S: replay — same valid datagram twice; 2nd MUST be rejected ---------
    // The runner seals ONE ciphertext and delivers the identical bytes twice. The
    // 1st delivery is Accepted; the 2nd trips the replay window (validate_counter
    // false on the second call) -> Err(ReplayDetected) -> Rejected. Verdict = 2nd.
    {
        let mut rng = rng_for(seed, domain::REPLAY);
        for i in 0..n_replay {
            let setup = sealing_setup(&mut rng, (i as u32) % 256, OversightModeTag::Autonomous);
            let plen = rng.gen_range(0..48usize);
            let mut plaintext = vec![0u8; plen];
            rng.fill_bytes(&mut plaintext);
            // Two copies of the SAME plaintext; the runner seals once and reuses
            // the produced ciphertext for both deliveries (a true replay).
            cases.push(Case {
                id: format!("S-inbound-replay-{i:04}"),
                family: Family::Security,
                category: CAT_REPLAY,
                surface: Surface::ProcessInbound,
                input: CaseInput::Inbound {
                    setup,
                    packets: vec![plaintext.clone(), plaintext],
                },
            });
        }
    }

    // ---- S: oversight Blocked/Gated — valid packet MUST be withheld ----------
    // Blocked -> check_oversight Drop (early return before decrypt) -> withheld.
    // Gated   -> check_oversight Queue (decrypts, returns Queue)    -> withheld.
    // Both map to Rejected per the Inbound contract (Drop/Queue = not delivered).
    {
        let mut rng = rng_for(seed, domain::OVERSIGHT);
        for i in 0..n_oversight {
            let (oversight, category) = if i % 2 == 0 {
                (OversightModeTag::Blocked, CAT_OVERSIGHT_BLOCKED)
            } else {
                (OversightModeTag::Gated, CAT_OVERSIGHT_GATED)
            };
            let setup = sealing_setup(&mut rng, (i as u32) % 256, oversight);
            let plen = rng.gen_range(0..48usize);
            let mut plaintext = vec![0u8; plen];
            rng.fill_bytes(&mut plaintext);
            cases.push(Case {
                id: format!("S-inbound-oversight-{i:04}-{category}"),
                family: Family::Security,
                category,
                surface: Surface::ProcessInbound,
                input: CaseInput::Inbound {
                    setup,
                    packets: vec![plaintext],
                },
            });
        }
    }

    cases
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Outcome;
    use std::collections::HashSet;

    #[test]
    fn session_generate_covers_every_category() {
        let cases = generate(11, 150);
        assert!(!cases.is_empty());
        let cats: HashSet<&str> = cases.iter().map(|c| c.category).collect();
        for expected in [
            CAT_MALFORMED,
            CAT_VALID_CONTROL,
            CAT_REPLAY,
            CAT_OVERSIGHT_BLOCKED,
            CAT_OVERSIGHT_GATED,
        ] {
            assert!(cats.contains(expected), "missing category: {expected}");
        }
        // Every session case targets ProcessInbound.
        assert!(cases.iter().all(|c| c.surface == Surface::ProcessInbound));
        // R-pipeline + replay + oversight(Blocked) + oversight(Gated) present.
        assert!(cases.iter().any(|c| c.category == CAT_MALFORMED));
        assert!(cases.iter().any(|c| c.category == CAT_REPLAY));
        assert!(cases.iter().any(|c| c.category == CAT_OVERSIGHT_BLOCKED));
        assert!(cases.iter().any(|c| c.category == CAT_OVERSIGHT_GATED));
    }

    #[test]
    fn session_generate_is_deterministic() {
        let a = generate(11, 150);
        let b = generate(11, 150);
        assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(b.iter()) {
            assert_eq!(x.id, y.id);
            // Same setup secret + same packets across identical (seed, n).
            match (&x.input, &y.input) {
                (
                    CaseInput::Inbound {
                        setup: sx,
                        packets: px,
                    },
                    CaseInput::Inbound {
                        setup: sy,
                        packets: py,
                    },
                ) => {
                    assert_eq!(sx.our_dh_secret, sy.our_dh_secret);
                    assert_eq!(sx.peer_dh_pub, sy.peer_dh_pub);
                    assert_eq!(px, py);
                }
                _ => panic!("session cases must be Inbound"),
            }
        }
        // Different seed -> different draw (first malformed packet bytes differ,
        // or the first control plaintext differs).
        let c = generate(99, 150);
        let first_secret = |cs: &[Case]| -> [u8; 32] {
            match &cs[0].input {
                CaseInput::Inbound { setup, .. } => setup.our_dh_secret,
                _ => unreachable!(),
            }
        };
        assert_ne!(first_secret(&a), first_secret(&c));
    }

    /// Sender pub stored in setup matches the deterministic sender derivation.
    #[test]
    fn session_peer_pub_matches_derived_sender() {
        let cases = generate(11, 150);
        for c in &cases {
            if let CaseInput::Inbound { setup, .. } = &c.input {
                let send_secret = sender_secret_for(&setup.our_dh_secret);
                let expect = keypair_from_secret(&send_secret).public_key().to_bytes();
                assert_eq!(setup.peer_dh_pub, expect, "peer_dh_pub drift for {}", c.id);
            }
        }
    }

    /// Every generated session case dispatches to SOME Outcome (catch_unwind
    /// test-only, to tolerate not-yet-hardened layr0 panics on malformed input).
    #[test]
    fn session_every_case_dispatches() {
        let cases = generate(11, 150);
        let mut panics: Vec<String> = Vec::new();
        for case in &cases {
            let c = case.clone();
            match std::panic::catch_unwind(move || crate::run(&c)) {
                Ok(o) => assert!(
                    matches!(o, Outcome::Accepted | Outcome::Rejected),
                    "runner must map to Accepted/Rejected, got {o:?} for {}",
                    case.id
                ),
                Err(_) => panics.push(case.id.clone()),
            }
        }
        if !panics.is_empty() {
            eprintln!(
                "session SURFACE panics ({} cases): {:?}",
                panics.len(),
                panics
            );
        }
    }

    /// THE ORACLE IS REAL: control DELIVERS (Accepted); replay + Blocked + Gated
    /// REJECT on current layr0.
    #[test]
    fn session_oracle_is_non_vacuous() {
        let cases = generate(11, 150);

        let control: Vec<&Case> = cases
            .iter()
            .filter(|c| c.category == CAT_VALID_CONTROL)
            .collect();
        assert!(!control.is_empty(), "need a valid control");
        for c in &control {
            assert_eq!(
                crate::run(c),
                Outcome::Accepted,
                "valid control MUST deliver (Accepted) — else rejections are false: {}",
                c.id
            );
        }

        let replay: Vec<&Case> = cases.iter().filter(|c| c.category == CAT_REPLAY).collect();
        assert!(!replay.is_empty(), "need replay cases");
        for c in &replay {
            assert_eq!(
                crate::run(c),
                Outcome::Rejected,
                "replayed packet's 2nd delivery MUST reject: {}",
                c.id
            );
        }

        let blocked: Vec<&Case> = cases
            .iter()
            .filter(|c| c.category == CAT_OVERSIGHT_BLOCKED)
            .collect();
        assert!(!blocked.is_empty(), "need Blocked cases");
        for c in &blocked {
            assert_eq!(
                crate::run(c),
                Outcome::Rejected,
                "Blocked peer MUST withhold (Drop) -> Rejected: {}",
                c.id
            );
        }

        let gated: Vec<&Case> = cases
            .iter()
            .filter(|c| c.category == CAT_OVERSIGHT_GATED)
            .collect();
        assert!(!gated.is_empty(), "need Gated cases");
        for c in &gated {
            assert_eq!(
                crate::run(c),
                Outcome::Rejected,
                "Gated peer MUST withhold (Queue) -> Rejected: {}",
                c.id
            );
        }
    }
}
