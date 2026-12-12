//! AGENT 1 (decode) — generator for stateless-decoder + UCAN/MAC-verify cases.
//! Fill `generate()`. Do not edit lib.rs, generator.rs, runner.rs, or main.rs.
//!
//! Pure function of (seed, n): every random byte comes from a ChaCha8Rng seeded
//! from `seed` domain-separated per category, so dev and holdout draws differ
//! but a given (seed, n) always reproduces the same corpus. No clock, no env, no
//! file reads. S cases are GENUINELY valid-then-corrupted: a real signed UCAN
//! whose exp/sig/issuer is mutated, and a real MAC structure whose tag is forged.

use crate::{Case, CaseInput, Family, Surface};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;

use layr0_core::auth::ucan::UcanToken;
use layr0_core::crypto::mac::{compute_hint_key, compute_sender_mac};
use layr0_core::identity::SigningIdentity;
use layr0_core::message::envelope::{Envelope, MessageType};

/// Boundary lengths the wire R cases sweep. Includes header thresholds (15/16/17
/// around TypeTwo's 16, 63/64/65 around TypeOne's 64, 79/80 around TypeOne min,
/// 19/20/21 around TypeSix/Cookie's 20) plus tiny and very-large buffers.
const WIRE_LENS: &[usize] = &[
    0, 1, 15, 16, 17, 19, 20, 21, 63, 64, 65, 79, 80, 81, 65_535, 65_536, 65_540,
];

/// Valid first bytes a "valid-prefix + garbage body" case can carry.
const VALID_TYPE_BYTES: &[u8] = &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];

/// The five stateless-decoder surfaces a RawDecode case can target.
const DECODE_SURFACES: &[Surface] = &[
    Surface::DecodePacketType,
    Surface::TypeOneHeader,
    Surface::TypeTwoHeader,
    Surface::TypeSixHeader,
    Surface::CookieChallenge,
];

/// Domain-separation constants so each category draws from an independent stream.
mod domain {
    pub const WIRE_RANDOM: u64 = 0xA1;
    pub const WIRE_PREFIX: u64 = 0xA2;
    pub const ENVELOPE: u64 = 0xA3;
    pub const UCAN_MALFORMED: u64 = 0xA4;
    pub const COUNTER_EXTREME: u64 = 0xA5;
    pub const UCAN_SEC: u64 = 0xB1;
    pub const MAC_SEC: u64 = 0xB2;
}

fn rng_for(seed: u64, domain: u64) -> ChaCha8Rng {
    // Mix the per-category domain into the seed so streams never overlap.
    ChaCha8Rng::seed_from_u64(seed ^ domain.wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

// Generation is a PURE function of (seed, n): no clock, no env, no file reads.
// All `exp` values are FIXED anchors (below), so the corpus reproduces exactly
// regardless of when it runs. The runner compares against the real wall clock,
// but every UCAN S case rejects on a SIGNATURE mismatch (see the S/UCAN note),
// not on expiry, so the verdict is stable for any plausible run time.

/// A fixed, far-future expiry (year ~2065) used for "valid" UCAN constructions so
/// they never spuriously expire between generation and running. Reproducible.
const FAR_FUTURE_EXP: u64 = 3_000_000_000;

/// A fixed, deep-past expiry (1970-01-01 + 1000s) used for the "expired" S case.
/// `now > exp + CLOCK_SKEW_SECS` holds for any realistic run, so the runner's
/// verify_signature still returns Ok(true) (signature is valid) — expiry is a
/// chain-validation concern, NOT a signature concern. See the note below.
const DEEP_PAST_EXP: u64 = 1_000;

/// Build a deterministic SigningIdentity from a 32-byte seed (NOT
/// SigningIdentity::generate(), which uses OsRng and would break purity).
fn deterministic_identity(rng: &mut ChaCha8Rng) -> SigningIdentity {
    // SigningIdentity::from_base64 takes a 32-byte Ed25519 secret seed.
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let b64 = base64_encode(&seed);
    SigningIdentity::from_base64(&b64).expect("32-byte seed is a valid Ed25519 signing key")
}

/// Minimal standard-base64 encoder (avoids pulling base64 as a dev-dep; the seed
/// is 32 bytes so this is trivial and deterministic).
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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

/// A valid CBOR envelope we can mutate for the R/envelope category.
fn valid_envelope_cbor(rng: &mut ChaCha8Rng) -> Vec<u8> {
    let types = [
        MessageType::AgentCard,
        MessageType::TaskCreate,
        MessageType::TaskStatus,
        MessageType::TaskResult,
        MessageType::Invoke,
        MessageType::Introduction,
        MessageType::Oversight,
    ];
    let mut corr = [0u8; 16];
    rng.fill_bytes(&mut corr);
    let payload_len = rng.gen_range(0..32);
    let mut payload = vec![0u8; payload_len];
    rng.fill_bytes(&mut payload);
    let env = Envelope {
        version: 1,
        msg_type: types[rng.gen_range(0..types.len())],
        ucan_proof: None,
        correlation_id: corr,
        timestamp: rng.gen(),
        payload,
    };
    env.to_cbor().expect("sample envelope serializes")
}

/// Build a VALID signed UCAN's raw bytes plus its issuer verifying-key bytes.
/// Used as the seed for every UCAN S case (which then corrupts one facet).
fn valid_signed_ucan(rng: &mut ChaCha8Rng, exp: u64) -> (Vec<u8>, [u8; 32]) {
    let issuer = deterministic_identity(rng);
    let aud = deterministic_identity(rng);
    let sub = deterministic_identity(rng);
    let mut nonce = vec![0u8; 8];
    rng.fill_bytes(&mut nonce);
    let token = UcanToken {
        iss: issuer.to_did_key(),
        aud: aud.to_did_key(),
        sub: sub.to_did_key(),
        cmd: "/agent/invoke".to_string(),
        pol: vec![],
        exp,
        nonce,
        prf: vec![],
    };
    let signed = token.sign(&issuer).expect("valid token signs");
    let issuer_key = *issuer.verifying_key().as_bytes();
    (signed.to_bytes().to_vec(), issuer_key)
}

pub fn generate(seed: u64, n: usize) -> Vec<Case> {
    let mut cases: Vec<Case> = Vec::new();

    // Spec §5 weights, normalized to the decode share of the budget. Total
    // weight = 90+60+70+50+30 (R) + 30(MAC) + 50(UCAN-sec) = 380. We scale each
    // to `n` and clamp every category to >=1 so coverage holds at small n.
    let scale = |w: usize| ((w * n) / 380).max(1);

    let n_wire_random = scale(90);
    let n_wire_prefix = scale(60);
    let n_envelope = scale(70);
    let n_ucan_malformed = scale(50);
    let n_counter_extreme = scale(30);
    let n_mac_sec = scale(30);
    let n_ucan_sec = scale(50);

    // ---- R: wire random / empty / boundary lengths -------------------------
    {
        let mut rng = rng_for(seed, domain::WIRE_RANDOM);
        for i in 0..n_wire_random {
            let len = WIRE_LENS[i % WIRE_LENS.len()];
            let surface = DECODE_SURFACES[i % DECODE_SURFACES.len()];
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf);
            cases.push(Case {
                id: format!("R-wire-rand-{i:04}-len{len}"),
                family: Family::Robustness,
                category: "wire_random_boundary",
                surface,
                input: CaseInput::RawDecode(buf),
            });
        }
    }

    // ---- R: wire valid-prefix + truncated / garbage body -------------------
    {
        let mut rng = rng_for(seed, domain::WIRE_PREFIX);
        for i in 0..n_wire_prefix {
            let surface = DECODE_SURFACES[i % DECODE_SURFACES.len()];
            let type_byte = VALID_TYPE_BYTES[i % VALID_TYPE_BYTES.len()];
            // Partial header: 1..=63 bytes of body after the valid type byte.
            let body_len = rng.gen_range(0..64usize);
            let mut buf = Vec::with_capacity(1 + body_len);
            buf.push(type_byte);
            let mut body = vec![0u8; body_len];
            rng.fill_bytes(&mut body);
            buf.extend_from_slice(&body);
            cases.push(Case {
                id: format!("R-wire-prefix-{i:04}-t{type_byte:02x}"),
                family: Family::Robustness,
                category: "wire_valid_prefix_garbage",
                surface,
                input: CaseInput::RawDecode(buf),
            });
        }
    }

    // ---- R: envelope CBOR — mutate / truncate / oversize-len / depth bomb ---
    {
        let mut rng = rng_for(seed, domain::ENVELOPE);
        for i in 0..n_envelope {
            let strategy = i % 5;
            let buf: Vec<u8> = match strategy {
                0 => {
                    // Byte-flip mutation of a valid envelope.
                    let mut v = valid_envelope_cbor(&mut rng);
                    if !v.is_empty() {
                        let flips = rng.gen_range(1..=4);
                        for _ in 0..flips {
                            let idx = rng.gen_range(0..v.len());
                            v[idx] ^= rng.gen::<u8>();
                        }
                    }
                    v
                }
                1 => {
                    // Truncation of a valid envelope.
                    let v = valid_envelope_cbor(&mut rng);
                    let keep = if v.is_empty() {
                        0
                    } else {
                        rng.gen_range(0..v.len())
                    };
                    v[..keep].to_vec()
                }
                2 => {
                    // Oversized CBOR array-length header (claims 2^32-1 elements)
                    // with no following data — a classic alloc-bait. Stays under
                    // the 64 KiB envelope cap so it reaches the CBOR decoder.
                    let mut v = vec![0x9A]; // array(uint32 length follows)
                    v.extend_from_slice(&u32::MAX.to_be_bytes());
                    v
                }
                3 => {
                    // Oversized CBOR map-length header (claims huge map).
                    let mut v = vec![0xBB]; // map(uint64 length follows)
                    v.extend_from_slice(&u64::MAX.to_be_bytes());
                    v
                }
                _ => {
                    // Deeply nested CBOR arrays (depth bomb), each 0x81 = array(1).
                    let depth = rng.gen_range(8..512usize);
                    let mut v = vec![0x81u8; depth];
                    v.push(0x00); // innermost element
                    v
                }
            };
            cases.push(Case {
                id: format!("R-envelope-{i:04}-s{strategy}"),
                family: Family::Robustness,
                category: "envelope_cbor_malformed",
                surface: Surface::EnvelopeFromCbor,
                input: CaseInput::RawDecode(buf),
            });
        }
    }

    // ---- R: UCAN malformed bytes (UcanFromCbor + SignedUcanFromBytes) -------
    {
        let mut rng = rng_for(seed, domain::UCAN_MALFORMED);
        for i in 0..n_ucan_malformed {
            // Alternate the two stateless UCAN parse surfaces.
            let surface = if i % 2 == 0 {
                Surface::UcanFromCbor
            } else {
                Surface::SignedUcanFromBytes
            };
            let strategy = i % 4;
            let buf: Vec<u8> = match strategy {
                0 => {
                    // Pure garbage.
                    let len = rng.gen_range(0..128usize);
                    let mut v = vec![0u8; len];
                    rng.fill_bytes(&mut v);
                    v
                }
                1 => {
                    // Valid-CBOR-prefix then garbage tail: a real signed UCAN
                    // payload with random bytes appended/overwriting the sig.
                    let (mut raw, _key) = valid_signed_ucan(&mut rng, FAR_FUTURE_EXP);
                    let tail = rng.gen_range(0..32usize);
                    let mut extra = vec![0u8; tail];
                    rng.fill_bytes(&mut extra);
                    raw.extend_from_slice(&extra);
                    // Corrupt a few payload bytes so the CBOR itself is suspect.
                    if !raw.is_empty() {
                        let idx = rng.gen_range(0..raw.len());
                        raw[idx] ^= 0xFF;
                    }
                    raw
                }
                2 => {
                    // A valid CBOR map header with a truncated body (well-formed
                    // start, unexpected EOF).
                    let mut v = vec![0xA5]; // map(5)
                    let extra = rng.gen_range(0..6usize);
                    let mut body = vec![0u8; extra];
                    rng.fill_bytes(&mut body);
                    v.extend_from_slice(&body);
                    v
                }
                _ => {
                    // Borderline-length signed UCAN: just under / around the
                    // 64-byte signature floor (exercises the from_bytes length
                    // guard). Only meaningful for SignedUcanFromBytes but harmless
                    // for from_cbor.
                    let len = rng.gen_range(60..70usize);
                    let mut v = vec![0u8; len];
                    rng.fill_bytes(&mut v);
                    v
                }
            };
            cases.push(Case {
                id: format!("R-ucan-mal-{i:04}-s{strategy}"),
                family: Family::Robustness,
                category: "ucan_malformed",
                surface,
                input: CaseInput::RawDecode(buf),
            });
        }
    }

    // ---- R: counter / index / fragment extremes ----------------------------
    // Structurally-valid headers carrying extreme field values (u32::MAX index,
    // counter wrap, fragment total=0/65535). Must not panic; Ok or Err both fine.
    {
        let mut rng = rng_for(seed, domain::COUNTER_EXTREME);
        for i in 0..n_counter_extreme {
            let variant = i % 3;
            let (surface, buf): (Surface, Vec<u8>) = match variant {
                0 => {
                    // TypeTwo (16 bytes): max receiver_index + max counter.
                    let mut v = vec![0x02, 0x00, 0x00, 0x00];
                    v.extend_from_slice(&u32::MAX.to_be_bytes()); // receiver_index
                    v.extend_from_slice(&u64::MAX.to_be_bytes()); // counter
                    (Surface::TypeTwoHeader, v)
                }
                1 => {
                    // TypeSix (26 bytes): fragment total = 0 or 65535, max msg_id.
                    let total: u16 = if rng.gen() { 0 } else { 65_535 };
                    let mut v = vec![0x06, 0x00];
                    v.extend_from_slice(&u32::MAX.to_be_bytes()); // receiver_index
                    v.extend_from_slice(&0u64.to_be_bytes()); // counter
                    v.extend_from_slice(&u64::MAX.to_be_bytes()); // msg_id (u64)
                    v.extend_from_slice(&u16::MAX.to_be_bytes()); // fragment
                    v.extend_from_slice(&total.to_be_bytes()); // total
                    (Surface::TypeSixHeader, v)
                }
                _ => {
                    // TypeOne (64 bytes): max sender_index + counter, random eph/mac.
                    let mut v = vec![0x01, 0x00, 0x00, 0x00];
                    v.extend_from_slice(&u32::MAX.to_be_bytes()); // sender_index
                    v.extend_from_slice(&u64::MAX.to_be_bytes()); // counter
                    let mut rest = [0u8; 48]; // 32 ephemeral + 16 mac
                    rng.fill_bytes(&mut rest);
                    v.extend_from_slice(&rest);
                    (Surface::TypeOneHeader, v)
                }
            };
            cases.push(Case {
                id: format!("R-extreme-{i:04}-v{variant}"),
                family: Family::Robustness,
                category: "counter_index_fragment_extreme",
                surface,
                input: CaseInput::RawDecode(buf),
            });
        }
    }

    // ---- S: MAC forgery — must be REJECTED ---------------------------------
    {
        let mut rng = rng_for(seed, domain::MAC_SEC);
        for i in 0..n_mac_sec {
            let mut static_shared = [0u8; 32];
            rng.fill_bytes(&mut static_shared);
            let hint_key = compute_hint_key(&static_shared);
            let mut ephemeral = [0u8; 32];
            rng.fill_bytes(&mut ephemeral);

            // Build the CORRECT mac, then forge it so verify must fail.
            let correct = compute_sender_mac(&hint_key, &ephemeral);
            let forge_kind = i % 3;
            let mac: [u8; 16] = match forge_kind {
                0 => {
                    // Wholly random tag.
                    let mut m = [0u8; 16];
                    rng.fill_bytes(&mut m);
                    // Guard against the astronomically-unlikely collision.
                    if m == correct {
                        m[0] ^= 0x01;
                    }
                    m
                }
                1 => {
                    // Single-bit flip of the correct tag.
                    let mut m = correct;
                    let bit = rng.gen_range(0..128);
                    m[bit / 8] ^= 1 << (bit % 8);
                    m
                }
                _ => {
                    // Correct tag for a DIFFERENT ephemeral (key/eph mismatch).
                    let mut other_eph = [0u8; 32];
                    rng.fill_bytes(&mut other_eph);
                    if other_eph == ephemeral {
                        other_eph[0] ^= 0x01;
                    }
                    compute_sender_mac(&hint_key, &other_eph)
                }
            };
            cases.push(Case {
                id: format!("S-mac-forge-{i:04}-k{forge_kind}"),
                family: Family::Security,
                category: "mac_forgery",
                surface: Surface::VerifySenderMac,
                input: CaseInput::SenderMac {
                    hint_key,
                    ephemeral,
                    mac,
                },
            });
        }
    }

    // ---- S: UCAN expired / tampered-sig / wrong-issuer — must be REJECTED ---
    // NOTE on the verify SURFACE: SignedUcan::verify_signature only checks the
    // Ed25519 SIGNATURE over the payload against a supplied key. It does NOT
    // check exp (that's validate_chain). So an "expired" token still verifies
    // TRUE against its real issuer key. To make every S/UCAN case genuinely
    // reject at the verify_signature surface, the rejection MUST come from a
    // signature mismatch. We therefore realize the three sub-kinds as:
    //   - tampered-sig : flip a signature byte         -> sig invalid  -> reject
    //   - wrong-issuer : verify against a DIFFERENT key -> sig invalid -> reject
    //   - expired      : an expired token whose SIGNATURE is ALSO tampered, so it
    //                    rejects at this surface too (the expiry is real, but the
    //                    surface under test is signature-only — we corrupt the sig
    //                    so the case is a true must-reject here; the pure-expiry
    //                    semantics are exercised by the session/chain agent).
    {
        let mut rng = rng_for(seed, domain::UCAN_SEC);
        for i in 0..n_ucan_sec {
            let kind = i % 3;
            let (token_bytes, issuer_key, category): (Vec<u8>, [u8; 32], &'static str) = match kind {
                0 => {
                    // Tampered signature: valid token, flip a byte in the sig.
                    let (mut raw, key) = valid_signed_ucan(&mut rng, FAR_FUTURE_EXP);
                    let n = raw.len();
                    let sig_idx = n - 64 + rng.gen_range(0..64);
                    raw[sig_idx] ^= 1 << (rng.gen_range(0..8));
                    (raw, key, "ucan_tampered_sig")
                }
                1 => {
                    // Wrong issuer: intact valid token, but verify against a
                    // different identity's verifying key -> signature fails.
                    let (raw, _real_key) = valid_signed_ucan(&mut rng, FAR_FUTURE_EXP);
                    let wrong = deterministic_identity(&mut rng);
                    (raw, *wrong.verifying_key().as_bytes(), "ucan_wrong_issuer")
                }
                _ => {
                    // Expired: deep-past exp, AND tamper the sig so it rejects at
                    // the signature-only verify surface. (See the NOTE above.)
                    let (mut raw, key) = valid_signed_ucan(&mut rng, DEEP_PAST_EXP);
                    let n = raw.len();
                    let sig_idx = n - 64 + rng.gen_range(0..64);
                    raw[sig_idx] ^= 1 << (rng.gen_range(0..8));
                    (raw, key, "ucan_expired")
                }
            };
            cases.push(Case {
                id: format!("S-ucan-{i:04}-k{kind}"),
                family: Family::Security,
                category,
                surface: Surface::SignedUcanVerify,
                input: CaseInput::UcanVerify {
                    token: token_bytes,
                    issuer_key,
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

    /// Every decode/verify category appears, and the total is sane.
    #[test]
    fn decode_generate_covers_every_category() {
        // generate() here is called with the same domain-separated seed the
        // orchestrator would pass; the absolute seed value is irrelevant to
        // coverage, only that all categories are present.
        let cases = generate(7, 200);
        assert!(!cases.is_empty(), "must produce cases");

        let cats: HashSet<&str> = cases.iter().map(|c| c.category).collect();
        for expected in [
            "wire_random_boundary",
            "wire_valid_prefix_garbage",
            "envelope_cbor_malformed",
            "ucan_malformed",
            "counter_index_fragment_extreme",
            "mac_forgery",
            "ucan_tampered_sig",
            "ucan_wrong_issuer",
            "ucan_expired",
        ] {
            assert!(cats.contains(expected), "missing category: {expected}");
        }

        // Every decode surface is represented. (Surface derives PartialEq but
        // not Hash, so match with `any` rather than a HashSet.)
        let surfaces: Vec<Surface> = cases.iter().map(|c| c.surface).collect();
        for s in [
            Surface::DecodePacketType,
            Surface::TypeOneHeader,
            Surface::TypeTwoHeader,
            Surface::TypeSixHeader,
            Surface::CookieChallenge,
            Surface::EnvelopeFromCbor,
            Surface::UcanFromCbor,
            Surface::SignedUcanFromBytes,
            Surface::SignedUcanVerify,
            Surface::VerifySenderMac,
        ] {
            assert!(surfaces.iter().any(|x| *x == s), "missing surface: {s:?}");
        }

        // Sane total: between half and twice the requested n.
        assert!(
            cases.len() >= 100 && cases.len() <= 400,
            "unexpected total: {}",
            cases.len()
        );
    }

    /// Deterministic: same (seed, n) -> same ids in the same order.
    #[test]
    fn decode_generate_is_deterministic() {
        let a = generate(7, 200);
        let b = generate(7, 200);
        assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(b.iter()) {
            assert_eq!(x.id, y.id);
        }
        // A different seed yields a different draw (ids encode index, but the
        // BYTES differ — confirm at least the random wire buffers diverge).
        let c = generate(99, 200);
        let a_bytes: Vec<&CaseInput> = a.iter().map(|c| &c.input).collect();
        let c_bytes: Vec<&CaseInput> = c.iter().map(|c| &c.input).collect();
        // Compare the first random-wire RawDecode payload across seeds.
        let first_raw = |cs: &[&CaseInput]| -> Option<Vec<u8>> {
            cs.iter().find_map(|i| match i {
                CaseInput::RawDecode(v) if !v.is_empty() => Some(v.clone()),
                _ => None,
            })
        };
        assert_ne!(first_raw(&a_bytes), first_raw(&c_bytes));
    }

    /// Every generated decode case runs through the real dispatcher and yields
    /// SOME Outcome — i.e. our mapping never itself errors. Wrapped in
    /// catch_unwind (test-only) to tolerate not-yet-hardened layr0 panics.
    #[test]
    fn decode_every_case_dispatches() {
        let cases = generate(7, 200);
        let mut panics: Vec<String> = Vec::new();
        for case in &cases {
            let c = case.clone();
            let res = std::panic::catch_unwind(move || crate::run(&c));
            match res {
                Ok(outcome) => {
                    // Must be a real Outcome variant (it always is by type), and
                    // for our dispatch the runner never produces Panic/Timeout/Oom
                    // itself — those are the orchestrator's. So a clean return is
                    // Accepted or Rejected.
                    assert!(
                        matches!(outcome, Outcome::Accepted | Outcome::Rejected),
                        "decode runner must map to Accepted/Rejected, got {outcome:?} for {}",
                        case.id
                    );
                }
                Err(_) => {
                    // The SURFACE panicked (real finding for the loop), not our
                    // mapping. Record the id; do not fail the harness test.
                    panics.push(case.id.clone());
                }
            }
        }
        // Surface panics are real findings, surfaced via the report — they don't
        // fail this test (the loop's job is to fix layr0, not the harness).
        if !panics.is_empty() {
            eprintln!(
                "decode SURFACE panics ({} cases): {:?}",
                panics.len(),
                panics
            );
        }
    }

    /// S/MAC cases MUST reject on current layr0 (forged MAC => false => Rejected).
    #[test]
    fn decode_mac_forgery_rejected() {
        let cases = generate(7, 200);
        let mac_cases: Vec<&Case> = cases
            .iter()
            .filter(|c| c.category == "mac_forgery")
            .collect();
        assert!(!mac_cases.is_empty(), "expected MAC forgery cases");
        for case in mac_cases {
            assert_eq!(
                crate::run(case),
                Outcome::Rejected,
                "forged MAC must be Rejected: {}",
                case.id
            );
        }
    }

    /// S/UCAN cases MUST reject on current layr0 at the verify surface.
    #[test]
    fn decode_ucan_security_rejected() {
        let cases = generate(7, 200);
        let ucan_cases: Vec<&Case> = cases
            .iter()
            .filter(|c| {
                matches!(
                    c.category,
                    "ucan_tampered_sig" | "ucan_wrong_issuer" | "ucan_expired"
                )
            })
            .collect();
        assert!(!ucan_cases.is_empty(), "expected UCAN security cases");
        for case in ucan_cases {
            assert_eq!(
                crate::run(case),
                Outcome::Rejected,
                "adversarial UCAN must be Rejected: {}",
                case.id
            );
        }
    }
}
