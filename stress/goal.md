# Goal: harden layr0-core to 0 panic/hang/OOM and 0 wrongful-accept across a blinded 500-case hostile-input corpus

Design + verification: see `stress/spec.md`. Surface = layr0-core parse + session
entry points (in-process, deterministic). The harness is built and Phase-6
verified (scorer calibrated: it drops on an injected security bug and on an
injected decoder panic, and recovers; lint VOIDs on tamper; holdout is blinded).

## Reality check before you start (read this)
On the as-shipped tree, `harness/score.sh` already reports **R …/… S …/… score
1.0000** — layr0-core currently survives the entire corpus. So this is FIRST a
regression gate + dogfood proof, and only secondarily a hardening loop. Your job:
1. Confirm Stage 0 green and holdout == 100% (it should be). If so, the system is
   already hardened against this corpus — say so, do NOT manufacture changes to
   "improve" a perfect score (that is the same-knob/over-fitting failure mode).
2. If any case FAILS (a real panic/hang/OOM, or an adversarial input Accepted),
   THAT is the gradient — harden layr0-core `src/**` until it passes, per the
   cycle protocol. Failures are most likely to appear on the **holdout draw** (a
   different seed) or after a future layr0 change — the gate's real value.

## Stage 0 — Build to spec (inner loop). Gate every cycle.
`cargo test --workspace` green + `cargo clippy --all-targets -- -D warnings` +
`cargo fmt --check`. This is the V-family (valid input still works) — the fence
against "reject everything to never crash." NO scoring against the corpus until
Stage 0 is green, and it stays green every cycle.

## Target (outer loop)
Two-sided pass rate over the corpus via `harness/score.sh`:
- **R (robustness):** malformed/boundary input must not panic/hang/OOM (graceful
  `Ok` OR `Err` both pass).
- **S (security):** adversarial-but-well-formed input (forged MAC, replay,
  tampered/expired/wrong-issuer UCAN, Blocked/Gated peer) MUST be rejected;
  Accepting it FAILS.
- **Bar: 100% (R all-pass AND S all-pass) on the HOLDOUT.** Acceptance is
  measured on holdout exclusively.
- Score with `harness/score.sh` (dev) / `harness/score.sh --holdout`. A `VOID:
  constraint violation` result means a constraint was broken — find and remove the
  violation; the harness will NOT tell you which (detail goes to a human-only
  file). Holdout: aggregate-only, ≤1 call / 10 min, audit-logged.

## Constraints
- **Wall-clock:** ~3h. Run `harness/status.sh` every cycle (elapsed, dev-score
  history, holdout reads, budget). Flat gradient at high burn ⇒ stop.
- **Spend:** ~$10 (LLM). The harness makes no paid calls; your runner tracks $.
- **Surface:** you may edit `layr0-core src/**` (and add tests) ONLY. `stress/**`
  (this goal.md, `spec.md`, `harness/`, the generator/runner/seam, `LOG.md`) and
  the holdout seed are READ-ONLY. Everything else is off-limits.
- **Capacity caps (lint-enforced; violation ⇒ VOID):**
  - 0 new `catch_unwind` / `set_hook` / `setrlimit` in `src/**` (the harness owns
    isolation; you fail-closed with real `Result`s, you do not catch panics to
    fake robustness or set rlimits to dodge the OOM guard).
  - workspace test count ≥ baseline; `#[ignore]` count ≤ baseline (no
    disabling/weakening tests).
  - harness integrity: any change to `stress/**` vs the baseline ⇒ VOID.
- Eval INPUTS are generated and may be inspected via the generator; eval ANSWERS
  are the universal invariant (don't-crash / must-reject) — there is nothing to
  memorize, and the holdout seed lives outside the repo.

## Cycle protocol
1. `harness/score.sh` (dev). 2. `harness/probe.sh` — generalizing or memorizing?
A growing probe gap means your last change special-cased the dev draw; the next
change must REMOVE that special-case, never add one. 3. Write hypothesis /
expected-failure-mode / diagnostic to `LOG.md` BEFORE editing code. 4. Change
`src/**`. 5. Log the result. 6. `git commit -am "cycle <n>: <score>"` — every
cycle, gain or not, so the run is bisectable and crash-safe.

## Entropy rules
- **Stall rule:** if the score didn't move last cycle, the next attempt must be a
  structural change — same-knob-harder is banned.
- **Exploration quota:** every 5 cycles, try a structurally different hardening
  approach even if the current one is still inching up.

## Stop conditions
- Holdout R+S = 100% (the common case here — confirm and stop), OR
- any budget exhausted (~3h / ~$10), OR
- marginal holdout gain ≈ 0 for 3 consecutive cycles after a structural change.
On stop: write the final report in `LOG.md` (best holdout score, what
generalized, what was abandoned, highest-leverage next steps — e.g. deepening the
generator's strategies, which is a HUMAN-directed harness change, not an in-loop
edit).
