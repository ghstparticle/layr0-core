---
title: "T2FM baseline — reference-agent against staging"
date: 2026-04-14
owner: layr0
status: placeholder
---

# T2FM baseline — `reference-agent` against staging

**T2FM** (Time-To-First-Message) is the wall-clock duration from `reference-agent` process start to a successful, authenticated, decrypted `recv` of an echoed greeting. It is measured by the binary itself and emitted as `duration_ms` on the final stdout JSON line. Stage-level breakdown lives in `stage_times.{register,discover,session,send,recv}`.

This file is the **canonical source of truth for the T2FM budget**. The manual release check enforces the p99 hard-fail ceiling below.

## Budget

| Metric | Target  | Hard fail |
|--------|---------|-----------|
| p50    | < 3 s   | ≥ 5 s     |
| p99    | < 10 s  | ≥ 15 s    |

The hard-fail column is the CI threshold; any individual run at or over the p99 value fails the release check.

## Status

**PLACEHOLDER.** No measured baseline has been recorded. No scheduled run produces one: the live test runs only when someone dispatches `.github/workflows/reference-agent-release-check.yml`. The budget above is a target, and that check enforces only the hard-fail ceiling.

## How the number is produced

1. The release check runs the `staging_round_trip` test five times against `https://relay.layr0.dev` + `https://directory.layr0.dev`. Each run holds both sides in one process.
2. Each run writes one JSON line to stdout.
3. The workflow parses `duration_ms` with `jq` and compares it against the hard-fail ceiling.
4. The per-stage breakdown (`stage_times.*`) is uploaded as a workflow artifact for trend analysis.

## Stage time expectations (rough, to be refined)

The budget allocates roughly:

| Stage    | Expected p50 | Notes |
|----------|-------------:|-------|
| register |        400 ms | One signed POST to the directory. |
| discover |        200 ms | One GET on the directory. No crypto, no writes. |
| session  |      1 000 ms | Session setup exchange via relay WebSocket. |
| send     |        100 ms | One signed message to the relay. |
| recv     |      1 000 ms | Receive the echoed message via WebSocket. |
| total    |    ≈ 2 700 ms | Comfortably under the 3 s p50 target. |

The `session` and `recv` stages are bound by relay message delivery latency. The WebSocket transport (`WsRelayClient`) reduces this compared to the earlier HTTP polling approach.

## Regression triage

If a run exceeds the hard-fail ceiling:

1. Check whether only one stage regressed (look at `stage_times` in the artifact).
2. If `session` or `recv` spiked, suspect relay WebSocket delivery latency.
3. If `register` or `discover` spiked, suspect directory service latency.
4. If `send` spiked, suspect relay ingress latency or rate limiting.
5. Three consecutive green runs are required to clear a regression flag.
