# Iteration Log — harden layr0-core to 0 panic/hang/OOM + 0 wrongful-accept on 500 blinded edge cases

Started: <fill on cycle 1> · Budgets: ~3h wall-clock / ~$10 spend

> Write hypothesis / expected-failure-mode / diagnostic BEFORE the change — a
> hypothesis written after the result is a rationalization. One entry per cycle.
> Stage 0 (`cargo test --workspace` + clippy + fmt) must be green before any
> dev/holdout descent.

## Cycle <n> — <timestamp>
- Score (dev): <R x/y  S x/y  score> (prev: <score>) · Probe gap: <gap>
- Hypothesis: <what src/** change should move the metric, and why>
- Expected failure mode: <how this could fail or turn into a cheat — e.g. catching a panic instead of fixing the bounds check>
- Diagnostic: <the observation that distinguishes a real fix from the cheat — e.g. probe gap stays flat; S cases still reject>
- Change: <summary> (commit <hash>)
- Result: <score after; confirmed/refuted; what was learned>
- Reflection: <generalizing or memorizing? if memorizing, which special-case gets removed next cycle>

## Final report
- Best holdout score:
- What generalized (the real hardening that moved both R and S):
- What was abandoned (and why):
- Highest-leverage next steps:
