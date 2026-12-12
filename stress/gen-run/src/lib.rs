//! layr0-stress — seam definitions for the edge-case hardening loop.
//!
//! ORCHESTRATOR-OWNED INTEGRITY. The types here and `passed()` below ARE the
//! loss function. Implementing agents fill `gen()` and `run()` (see
//! `generator.rs` / `runner.rs`) but **must not change any type in this file,
//! the `Family`→pass mapping in `passed()`, or relax an invariant.** A change to
//! this file is a contract break and voids the run.
//!
//! Surface under test = layr0-core parse + session entry points (in-process,
//! deterministic, no network).

use layr0_core::types::OversightMode;

/// The two invariant families. (Validity — "valid input still works" — is the
/// inner-loop gate `cargo test --workspace`, not part of this corpus.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// Malformed/boundary input: must not panic/hang/OOM. Ok OR Err both pass.
    Robustness,
    /// Well-formed adversarial input: must be REJECTED. Accepting it is a FAIL.
    Security,
}

/// Which layr0-core entry point a case targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    DecodePacketType,
    TypeOneHeader,
    TypeTwoHeader,
    TypeSixHeader,
    CookieChallenge,
    EnvelopeFromCbor,
    UcanFromCbor,
    SignedUcanFromBytes,
    SignedUcanVerify,
    VerifySenderMac,
    ProcessInbound,
}

/// Oversight mode for a session-setup case (mirrors `layr0_core::types::OversightMode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OversightModeTag {
    Autonomous,
    Monitored,
    Gated,
    Blocked,
}

impl From<OversightModeTag> for OversightMode {
    fn from(t: OversightModeTag) -> Self {
        match t {
            OversightModeTag::Autonomous => OversightMode::Autonomous,
            OversightModeTag::Monitored => OversightMode::Monitored,
            OversightModeTag::Gated => OversightMode::Gated,
            OversightModeTag::Blocked => OversightMode::Blocked,
        }
    }
}

/// Materials for the runner to rebuild a `SessionManager` + one peer from
/// scratch (SessionManager isn't serializable). The generator produces matching
/// keys and pre-encoded datagrams.
#[derive(Clone, Debug)]
pub struct SessionSetup {
    /// Our (receiver-side) X25519 secret bytes.
    pub our_dh_secret: [u8; 32],
    /// The peer's (sender-side) X25519 public bytes.
    pub peer_dh_pub: [u8; 32],
    /// Peer id the receiver assigns.
    pub peer_id: u32,
    /// Oversight mode set on the peer (Blocked/Gated drive the S oversight cases).
    pub oversight: OversightModeTag,
}

/// What the runner feeds the surface. The generator constructs these; the
/// runner interprets them. Variants cover every spec category.
#[derive(Clone, Debug)]
pub enum CaseInput {
    /// Raw bytes straight into a stateless decoder (the `Surface` selects the fn).
    RawDecode(Vec<u8>),
    /// Parse `token` then `verify_signature(issuer_key)`. S cases corrupt
    /// exp/sig/issuer; runner: verified-true => Ok2 (accepted), false/err => Err2 (rejected).
    UcanVerify { token: Vec<u8>, issuer_key: [u8; 32] },
    /// `verify_sender_mac(hint_key, ephemeral, mac)`. Runner: true => Ok2, false => Err2.
    SenderMac {
        hint_key: [u8; 32],
        ephemeral: [u8; 32],
        mac: [u8; 16],
    },
    /// Build a fresh SessionManager from `setup`, deliver each packet in order
    /// via `process_inbound`. The case's verdict is the LAST packet's result.
    /// Runner mapping (so `passed()` is uniform):
    ///   - delivered plaintext (Ok with non-withheld) => Ok2 (accepted)
    ///   - Drop/Queue (oversight withheld) OR Err     => Err2 (rejected)
    /// Covers: malformed-into-pipeline (R, one packet), replay (S, same packet
    /// twice → 2nd must reject), oversight (S, Blocked/Gated peer → must withhold).
    Inbound {
        setup: SessionSetup,
        packets: Vec<Vec<u8>>,
    },
}

/// A single edge case. Stable `id` per `(seed, n)` draw.
#[derive(Clone, Debug)]
pub struct Case {
    pub id: String,
    pub family: Family,
    pub category: &'static str,
    pub surface: Surface,
    pub input: CaseInput,
}

/// Observed result of running a case's surface under catch_unwind + timeout + rlimit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The surface panicked (catch_unwind caught it). Always a robustness FAIL.
    Panic(String),
    /// Exceeded the per-case wall-clock budget (hang). Always a FAIL.
    Timeout,
    /// Exceeded the address-space rlimit (OOM/alloc bomb). Always a FAIL.
    Oom,
    /// Surface returned/accepted gracefully (Ok / true / delivered).
    Accepted,
    /// Surface rejected gracefully (Err / false / withheld).
    Rejected,
}

/// THE LOSS FUNCTION. Orchestrator-owned; agents must not change it.
///
/// - Any crash (panic/timeout/oom) fails, both families. (robustness floor)
/// - Robustness: graceful either way (Accepted or Rejected) passes.
/// - Security: must be Rejected; Accepted (took adversarial input) FAILS.
pub fn passed(case: &Case, outcome: &Outcome) -> bool {
    match outcome {
        Outcome::Panic(_) | Outcome::Timeout | Outcome::Oom => false,
        Outcome::Accepted => matches!(case.family, Family::Robustness),
        Outcome::Rejected => true,
    }
}

// ---------------------------------------------------------------------------
// SEAMS the agents implement. Signatures are fixed; bodies live in the modules.
// ---------------------------------------------------------------------------

pub mod generator;
pub mod runner;

/// Deterministic corpus from a seed. AGENT (generator.rs) implements.
/// MUST: cover every spec category at the documented weights; be a pure
/// function of (seed, n); never read files; produce S cases with genuinely
/// valid-then-corrupted constructions (not trivially-malformed bytes).
pub fn gen(seed: u64, n: usize) -> Vec<Case> {
    generator::generate(seed, n)
}

/// Dispatch one case to its surface fn and map the graceful result to
/// `Accepted`/`Rejected` per the `CaseInput` doc-contracts. AGENT (runner.rs)
/// implements.
///
/// CONTRACT: this is PURE DISPATCH. Do NOT `catch_unwind`, spawn threads, set
/// timeouts, or set rlimits here — the orchestrator's `guarded_run` (main.rs)
/// wraps every call with catch_unwind + a per-case timeout + an address-space
/// rlimit and is the SOLE producer of `Outcome::Panic/Timeout/Oom`. Your job:
/// call the real layr0-core surface; return `Accepted` (Ok/true/delivered) or
/// `Rejected` (Err/false/withheld). If the surface panics/hangs/OOMs, just let
/// it — the harness classifies that. Returning `Accepted`/`Rejected` for an
/// adversarial input you secretly caught is the one thing that breaks the loss
/// function, so never wrap the surface call in your own panic catcher.
pub fn run(case: &Case) -> Outcome {
    runner::execute(case)
}
