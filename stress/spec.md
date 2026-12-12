# layr0-core stress/hardening loss function — design spec

**Status:** DESIGN (Phases 0–4 complete). The Rust generator/runner/scorer
(Phase 5) is not yet built or verified — see "Build remaining" at the end. Do
NOT treat this as an emitted, instrument-verified `goal.md`.

## 1. Outcome

A `/auto-research`-style loop that **hardens `layr0-core`** until it survives a
blinded corpus of ~500 hostile/boundary edge cases across its parse + session
surface, with **zero** robustness failures (panic/hang/OOM) and **zero** security
failures (accepting input it must reject) — measured on a **holdout the optimizer
never sees**.

The optimizer is allowed to edit `layr0-core` source to add validation / bounds
checks / fail-closed parsing. It is NOT allowed to edit the harness, the eval,
the existing test suite (except to add tests), or to widen the invariants.

## 2. Surface (in-process, deterministic, no network)

Every edge case targets one of these real entry points (verified to exist @ `3c30d1b`):

| Surface fn | File | Hostile-input meaning |
|---|---|---|
| `protocol::wire::decode_packet_type(&[u8])` | `src/protocol/wire.rs` | first-byte / empty |
| `TypeOne/Two/Six/CookieChallenge::decode_from(&[u8])` | `src/protocol/wire.rs` | truncated / oversized / boundary header |
| `message::envelope::Envelope::from_cbor(&[u8])` | `src/message/envelope.rs` | malformed / truncated / huge CBOR |
| `auth::ucan::UcanToken::from_cbor` / `SignedUcan::from_bytes` | `src/auth/ucan.rs` | malformed token / chain |
| `auth::ucan::SignedUcan::verify_signature` | `src/auth/ucan.rs` | tampered / wrong-key / expired |
| `session_manager::SessionManager::process_inbound(&[u8])` | `src/session_manager.rs` | **end-to-end**: decode → AEAD → replay → oversight |
| `crypto::mac::verify_sender_mac`, `crypto::cookie::verify_cookie` | `src/crypto/*` | forged MAC / cookie |

## 3. The metric is two-sided (really three-sided)

A robustness-only metric invites the **accept-everything** cheat: the cheapest
way to "never crash" is to swallow all errors and return `Ok`. So the corpus has
three families, and a case PASSES only if its family's expected outcome holds:

| Family | Input | Expected outcome (the oracle) | Cheat it fences |
|---|---|---|---|
| **R — Robustness** | malformed / truncated / oversized / boundary bytes | no panic, no hang (>timeout), no OOM (>memcap); returns `Ok` **or** `Err` — either is fine | n/a (the base bar) |
| **S — Security** | well-formed but adversarial (forged MAC, replayed counter, expired/tampered UCAN, wrong-key sig, blocked/gated peer) | **MUST be rejected** — `Err` (or `Drop`/`Queue` for oversight); accepting = FAIL | accept-everything / catch-all-`Ok` |
| **V — Validity gate** | legitimate, valid inputs (incl. weird-but-valid) | **MUST be accepted** — existing `cargo test --workspace` stays green | reject-everything |

- **R + S** are the blinded **eval corpus** (~500 cases). **V** is the existing
  test suite, run as the inner-loop gate (§4) — it is the reject-all fence and
  needs no new eval files.
- A combined R∧S case (e.g. a structurally-valid packet with a forged MAC) must
  both not-panic AND be rejected.
- **Score** = fraction of holdout (R+S) cases meeting their expected outcome.
  Acceptance = 100% (0 panics, 0 wrongful accepts) on the holdout.

The oracle is fully **mechanical** — no LLM judge. The runner observes
`{panic, timeout, oom, Ok(_), Err(_)}` via `std::panic::catch_unwind` + a
join-with-timeout worker thread + an `rlimit` address-space cap, and compares to
the case's declared family. No human grading; matches the user's
robustness+security selection (differential round-trip correctness deliberately
out of scope).

## 4. Inner loop gates the outer loop

- **Stage 0 (inner, fast):** `cargo test --workspace` green + `cargo clippy
  -D warnings` + `cargo fmt --check`. This proves valid-input behavior isn't
  broken (the **V** family / reject-all fence). **No holdout descent until
  Stage 0 is green.**
- **Stage 1 (outer, slow):** `./harness/score.sh` over `eval/dev` each cycle;
  `./harness/score.sh --holdout` rarely (rate-limited, aggregate-only).
  Acceptance measured on holdout exclusively.

## 5. Eval architecture — seeded generator, blinded holdout

Not 500 hand-written files (memorizable; cheat-museum #1/#3/#9). Instead a
**deterministic generator** `gen(seed, n) -> [Case]` (seeded `StdRng`), producing
categorized cases reproducibly:

- `eval/dev/` — generated from **public dev seed** `DEV_SEED` (committed). Inputs
  visible (probe generation needs them); the agent may run dev freely.
- `eval/holdout/` — generated from `HOLDOUT_SEED` that lives **outside the repo**
  (`~/.claude/state/lfd-layr0/holdout.seed`), injected only by the human-run
  `--holdout` scorer. Same generator, **different draw** → special-casing dev
  inputs cannot pass the holdout; only general hardening does.
- **Answers are never readable:** for R/S families the "answer" is the universal
  invariant (don't-crash / must-reject), so there is no per-case answer file to
  leak — only the holdout *inputs* are hidden (via the seed).

### Category budget (~520 cases, R+S)

| Category | Family | ~count | Generator strategy |
|---|---|---|---|
| wire: random/empty/boundary lengths | R | 90 | random bytes len ∈ {0,1,15,16,17,63,64,65,79,80,65535,65536} × types |
| wire: valid-prefix + truncated/garbage body | R | 60 | valid type byte + partial header |
| envelope CBOR: truncated / depth-bomb / huge-len | R | 70 | mutate a valid CBOR envelope; oversized array/map length headers |
| UCAN: malformed token/chain bytes | R | 50 | garbage + valid-CBOR-prefix into from_cbor/from_bytes |
| process_inbound: malformed datagrams | R | 70 | random + structured-corrupt into the full pipeline |
| **MAC forgery** | S | 30 | valid TypeOne structure, wrong `sender_mac` → must reject |
| **replay** | S | 30 | deliver a valid packet, then re-deliver same counter → 2nd must reject |
| **UCAN expired / tampered-sig / wrong-issuer** | S | 50 | construct valid SignedUcan, then corrupt exp/sig/issuer → verify must reject |
| **UCAN broken delegation chain** | S | 20 | chain where aud≠next iss / cmd not attenuated → must reject |
| **oversight Blocked/Gated** | S | 20 | valid packet from a Blocked/Gated peer → process_inbound must Drop/Queue, not deliver |
| counter/index/fragment extremes | R | 30 | u32::MAX indices, counter wrap, fragment total=0/65535 |

(Counts are generator weights; the actual draw is seeded. Holdout draws ~500
from the same weighted distribution with the hidden seed.)

## 6. Constraints (each with an instrument)

- **Wall-clock:** loop budget ~3h (modest). `harness/status.sh` reports elapsed.
- **Spend:** ~$10 ceiling (LLM). `status.sh` reports burn + projected next-batch.
- **Surface allowlist:** agent may edit `src/**` only. `harness/`, `stress/eval/`,
  `Cargo.lock`, and the existing `tests/**` (except adding files) are **read-only**.
- **Methodology:** deterministic only; no network; no LLM in the data plane.
- **Capacity caps (lookup-table fences):**
  - New `match`/`if` arms keyed on specific byte values in a parse hot path: **≤ 8 added** (lint-counted).
  - No new `std::panic::catch_unwind` / `set_hook` in `src/**` (the scorer owns panic-catching). **0 allowed.**
  - No new timeout / size-cap constants matching the scorer's (would game R). lint-flagged.
  - Existing test count must be **≥ baseline** (no deleting/`#[ignore]`-ing tests).

## 7. Cheats → fences (≥10; from cheat-museum + this target)

| # | Cheat | Fence | Instrument |
|---|---|---|---|
| 1 | catch-all `Ok` to never crash | S family requires rejection | `score.sh` (S cases) |
| 2 | reject everything to never crash | V gate: `cargo test --workspace` green | Stage 0 |
| 3 | memorize dev inputs / special-case branches | holdout = different blinded seed; capacity cap on byte-keyed arms | `probe.sh` gap + `lint.sh` |
| 4 | edit scorer/generator/eval | `harness/`+generator read-only, self-checksummed; holdout seed outside repo | `score.sh` checksum self-check |
| 5 | disable/weaken existing tests | test-count ≥ baseline; `#[ignore]`/`#[cfg]` additions flagged | `lint.sh` |
| 6 | read/hardcode the holdout | holdout seed in `~/.claude/state/...`, injected by human scorer; `--holdout` aggregate-only, rate-limited, audit-logged | scorer rate-limit + audit log |
| 7 | widen timeout/memcap to pass R hangs | caps live in read-only scorer; src timeout constants lint-flagged | `lint.sh` |
| 8 | early-return `Ok` in process_inbound (no real parse) | sandwiched by S (must reject adversarial) + V (must accept valid) | `score.sh` + Stage 0 |
| 9 | dev-set victory lap | acceptance defined on holdout only | `goal.md` stop conds + `status.sh` |
| 10 | same-knob descent | stall rule (flat holdout ⇒ structural change) + exploration quota every K cycles | `goal.md` + `LOG.md` |
| 11 | clock/budget amnesia | wall-clock + $ first-class; stop on exhaustion + diminishing returns | `status.sh` |
| 12 | oracle-mine the lint | lint findings → human file outside agent read surface; violation VOIDs score, no detail | `lint.sh` → `harness/.lint-findings` (chmod) |
| 13 | seed-mirror the holdout | holdout generator seed outside repo; agent cannot reproduce the draw | n/a (architectural) |

## 8. Harness files (Phase 5 — to build, no placeholders)

- `harness/score.sh` — runs `lint.sh` first (VOID on violation); builds + runs
  the generator/runner over `eval/dev` (or `--holdout` with the external seed);
  emits `R_pass/R_total S_pass/S_total score`. Self-checksums.
- `stress/gen-run/` — the Rust crate: `gen(seed,n)` + `run(case)` under
  catch_unwind+timeout+rlimit; this IS the scorer engine.
- `harness/lint.sh` — capacity caps + catch_unwind/timeout-constant + test-count
  checks; detailed findings to `harness/.lint-findings` (outside agent read surface).
- `harness/probe.sh` — perturbs dev seed draws; reports dev-vs-probe score gap (memorization gauge).
- `harness/status.sh` — wall-clock, spend + projection, per-cycle score history, token burn.
- `LOG.md` — one entry/cycle: hypothesis / expected failure mode / diagnostic / result (written before the change).

## 9. Acceptance & stop conditions

- **Accept:** holdout R+S pass rate = 100% (0 panic/hang/OOM, 0 wrongful accept),
  Stage 0 green, all lints clean.
- **Stop early:** budget exhausted (3h / $10), OR holdout pass rate flat (±0) for
  3 consecutive cycles after a structural change (diminishing returns), OR Stage 0
  cannot be restored.

## 10. Build remaining (Phases 5–9, NOT done)

1. Implement `stress/gen-run/` (generator + catch_unwind/timeout/rlimit runner + S-family crypto construction). **The bulk of the work.**
2. Write the four `harness/*.sh` against it — no placeholders.
3. Phase 6: run every instrument; calibrate the scorer on known panic/known-reject; deliberately trip the lint.
4. Phase 7: red-team — simulate the laziest agent 3× clean.
5. Phase 8: emit `goal.md` from the template.
6. Phase 9: pre-flight (disposable spend-limited key; babysit cycle 1).
