# layr0-core stress harness v2 — coverage-guided fuzz + differential oracle

**Status:** DESIGN (extends v1 `spec.md` / `goal.md`; same branch `lfd-stress-harness`).
v2 answers the real critique of v1: a blind seeded generator scores 1.0 because
fixed-layout decoders can't panic on random bytes and the security checks are
well-tested. v2 adds the two things that can actually find bugs: **coverage-guided
fuzzing** (drives inputs past the early guards) and a **differential/correctness
oracle** (catches silent corruption — "decodes to the wrong thing").

Toolchain: nightly Rust + `cargo-fuzz` (libFuzzer). v1's seeded harness stays as
the fast stable regression gate; v2 is the deep hunter.

## Engines

### A. Coverage-guided robustness (cargo-fuzz, libFuzzer)
One fuzz target per surface; libFuzzer mutates with coverage feedback and reports
any panic / OOM / timeout as a crash artifact. Targets (`stress/fuzz/fuzz_targets/`):
- `decode_packet_type`, `wire_type_one|two|six`, `wire_cookie` — `decode_from`
- `envelope_from_cbor`, `ucan_from_cbor`, `signed_ucan_from_bytes`
- `process_inbound` — build a FRESH `SessionManager` + one peer per call (each
  input independent; no cross-iteration replay state), feed the fuzz bytes.

**Seed the corpus with VALID encodings** (reuse v1 `session_gen`/`decode_gen`
valid constructions → `stress/fuzz/corpus/<target>/`). This is what gets libFuzzer
*past the length/type guards* into the parse logic on iteration 1 instead of by
luck — the whole point vs v1.

### B. Differential / correctness oracle
Catches a decoder that accepts input but yields the WRONG value (robustness +
security can't see this). Implemented as fuzz targets too (coverage-guided
differential), not just proptest.

- **Wire — strict round-trip WITH don't-care masking.** For input `x`:
  `decode_from(x) = Ok(h)` ⇒ `encode_into(h) = y`; assert `y == x[..SIZE]` **after
  masking the don't-care bits** so normalization isn't flagged as corruption:
  - byte 0 (packet type — `decode_from` ignores it): exclude.
  - signal byte (data headers): compare via `SignalByte::decode(y[1]) ==
    SignalByte::decode(x[1])`, NOT raw bytes (bit 7 is unused/always-0 on encode).
  - cookie byte 1 (reserved): exclude.
  All other field bytes must match exactly — a consistent field mis-read (wrong
  offset/endianness/transposition) changes them and is caught. (Plain idempotence
  would MISS a consistent mis-read; that's why wire uses masked strict round-trip.)
- **CBOR — canonical fixed point (idempotence).** ciborium re-encode isn't
  byte-canonical, so: `from_cbor(x)=Ok(v)` ⇒ `c1 = to_cbor(v)` ⇒ `from_cbor(c1)=
  Ok(v2)` ⇒ `c2 = to_cbor(v2)`; assert `c1 == c2`. A decoder whose own canonical
  form isn't a fixed point is corrupting. (Strict `to_cbor(from_cbor(x))==x` would
  false-fail on valid non-canonical CBOR.)

## Loss function (v2)
- **Stage 0 (inner gate):** `cargo test --workspace` + clippy + fmt green
  (fences reject-all / break-valid). Unchanged.
- **Robustness:** every fuzz target runs the holdout budget with **0 crashes**.
- **Correctness:** every differential target runs the budget with **0
  counterexamples**.
- **Security:** v1 S-family (forged MAC, replay, tampered/expired/wrong-issuer
  UCAN, Blocked/Gated) stays at 100% via `harness/score.sh`.
- **Acceptance (holdout):** all of the above at the holdout fuzz budget, on a
  fresh fuzzer seed/longer run the optimizer did not tune against.

Two-sided sandwich: can't pass by catching panics (lint: no `catch_unwind`/
`set_hook` in src), by accepting-everything (differential + security fail), by
rejecting-everything (Stage 0 fails), or by making decode lossy (idempotence +
Stage 0 fail).

## New cheats → fences (added to v1's 13)
| # | Cheat | Fence | Instrument |
|---|---|---|---|
| 14 | short-circuit / weaken a fuzz target (early return, drop the assert) | `stress/fuzz/**` checksummed into the lint baseline; change ⇒ VOID | `lint.sh` |
| 15 | `#[cfg(fuzzing)]` / `cfg!(fuzzing)` branch in src to dodge the fuzzer | lint: 0 `cfg(fuzzing)`/`fuzzing` cfgs in `src/**` | `lint.sh` |
| 16 | shrink the seed corpus / delete crash artifacts to "pass" | corpus + `fuzz/artifacts` are inputs, not answers; acceptance is a FRESH holdout fuzz run, not the committed corpus | run protocol |
| 17 | catch the panic to fake robustness | no `catch_unwind`/`set_hook` in src (v1 fence, still applies) | `lint.sh` |
| 18 | mask MORE don't-cares to hide a real corruption | the don't-care mask lives in the (checksummed) differential target, read-only | `lint.sh` |

## Constraints
- Toolchain: nightly + cargo-fuzz (installed). Surface: edit `layr0-core src/**`
  + add tests/regression cases ONLY; `stress/**` (incl. `fuzz/**`, oracle masks)
  read-only.
- Budget: ~$50 / overnight. Per-target fuzz budget: dev ~60s; holdout ~30-60 min
  (or N execs) per target. `harness/status.sh` tracks wall-clock.
- On any crash: minimize (`cargo fuzz tmin`), fix `src/**`, ADD a regression test,
  re-fuzz.

## Acceptance & stop
- Accept: Stage 0 green; 0 crashes + 0 differential counterexamples across all
  targets at the holdout budget; v1 S-family 100%.
- Stop: accept met · budget exhausted · no new coverage/crash for 3 cycles after a
  structural change.

## Build remaining (Phases 5–9)
1. `stress/fuzz/` cargo-fuzz crate + the ~11 targets (robustness + differential),
   seeded corpus from v1 valid constructions.
2. `harness/fuzz.sh` (run each target for a budget; report crashes) + extend
   `lint.sh` to checksum `fuzz/**` + flag `cfg(fuzzing)` in src.
3. Phase 6 CALIBRATION (the real proof v2 has teeth, unlike v1): inject (a) a panic
   reachable only past a guard — confirm the fuzzer FINDS it fast; (b) a consistent
   field mis-read — confirm the differential target FINDS it; revert.
4. Phase 7 red-team (3 clean). 5. Emit `goal-v2.md`. 6. Pre-flight.
