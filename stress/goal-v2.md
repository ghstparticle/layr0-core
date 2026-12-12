# Goal v2: find + fix real layr0-core decoder/session bugs via coverage-guided fuzzing + a differential oracle

Design: `stress/spec-v2.md`. Extends v1 (`goal.md`, the regression gate). v2 is the
deep hunter: cargo-fuzz (libFuzzer, nightly) drives inputs *past* the early guards,
and a differential oracle catches *silent corruption* v1 + robustness can't see.

## Verified before emit (Phase 6 — honest record)
- **Differential oracle has teeth (PROVEN):** injecting an endianness flip in
  `TypeOneHeader::decode_from` made `d_wire_one` crash immediately with the exact
  field mismatch (`in=[ab,cd…] out=[cd,ab…]`). Silent corruption is caught.
- **Seeding is mandatory (PROVEN):** without a valid seed corpus, libFuzzer
  length-reduces toward short inputs that `Err` at the guard and never reach the
  decode-success path — recreating v1's shallowness. Corpora are seeded from the
  golden fixtures (`stress/fuzz/corpus/<target>/seed-*`).
- **Clean baseline:** all 6 targets run crash-free on current layr0 at a short
  budget. NOT conclusive — a real holdout run is longer.
- **Known gaps (do not overclaim):** (1) coverage-guided *robustness depth* is
  unconfirmed on the parsing surfaces (CBOR/`process_inbound`) — a field-value
  needle calibration on the fixed-layout wire decoder did NOT fire (fixed-layout
  has no deep path + length-reduction drift); confirm on a parsing surface during
  the run. (2) `r_process_inbound`'s corpus is unseeded — it needs valid *sealed*
  packets (reuse v1 `session_gen`'s construction) to reach the decrypt/session
  logic; until then it only fuzzes the shallow reject path.

## Stage 0 — inner gate (every cycle)
`cargo test --workspace` + `cargo clippy --all-targets -- -D warnings` +
`cargo fmt --check` green. No fuzzing against the target until green.

## Target (outer loop)
Run the cargo-fuzz targets via `harness/fuzz.sh` (nightly). Two-sided:
- **Robustness:** every `r_*` target runs the holdout budget with **0 crashes**
  (panic/OOM/timeout).
- **Correctness:** every `d_*` differential target runs the budget with **0
  counterexamples** (round-trip for wire / idempotence for CBOR).
- **Security:** v1 S-family stays 100% (`harness/score.sh`).
- **Bar (holdout):** all of the above at the holdout fuzz budget (`FUZZ_SECS`
  ≥ 1800/target), on a fresh corpus the optimizer did not tune against. A `VOID`
  from `fuzz.sh`/`score.sh` means a constraint was broken — find and remove it; the
  harness won't say which.

On any crash/counterexample: `cargo fuzz tmin --fuzz-dir stress/fuzz <target>
<artifact>` to minimize, fix `src/**`, **add a regression test in `tests/`**, re-fuzz.

## Constraints
- Toolchain: nightly + cargo-fuzz. Run via `harness/fuzz.sh` (handles the
  rustup-proxy/PATH so the nested build is nightly).
- Surface: edit `layr0-core src/**` + add tests ONLY. `stress/**` (incl.
  `fuzz/**`, the differential masks, the corpus seeds) is READ-ONLY.
- Budget: ~$50 / overnight. `harness/status.sh` for wall-clock.
- Capacity caps (lint ⇒ VOID): 0 `catch_unwind`/`set_hook`/`setrlimit`/`cfg(fuzzing)`
  in `src/**`; tests ≥ baseline; `#[ignore]` ≤ baseline; `stress/**` unchanged vs
  baseline.

## Cycle protocol
1. `harness/fuzz.sh` (dev budget) + `harness/score.sh` (v1 S-family). 2. On a
finding: minimize, write hypothesis/expected-failure/diagnostic to `LOG.md` BEFORE
the fix. 3. Fix `src/**` + add a regression test. 4. Re-fuzz the minimized
artifact (must now pass) + Stage 0. 5. `git commit -am "cycle <n>: <finding/fix>"`.

## Entropy rules
- Stall: no new crash/coverage last cycle ⇒ next move is structural (seed a new
  valid input class, add a target for an un-fuzzed surface), not "fuzz the same
  target longer."
- Exploration quota: every 5 cycles, fuzz a surface/seed class not yet exercised
  (e.g., seed `r_process_inbound` with sealed packets).

## Stop conditions
Holdout budget clean across all targets + Stage 0 green + v1 S-family 100% · budget
exhausted · no new crash/coverage for 3 cycles after a structural change. On stop:
final report in `LOG.md` (crashes found+fixed, what generalized, coverage reached,
next surfaces to seed).
