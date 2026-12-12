#!/usr/bin/env bash
# score.sh — the scorer (ORCHESTRATOR-OWNED). Runs lint first (VOID on violation),
# builds the harness, scores the edge-case corpus through layr0-core.
#
#   ./stress/harness/score.sh            # dev: aggregate + capped fail list, logged
#   ./stress/harness/score.sh --holdout  # holdout: ONE aggregate line, rate-limited, audited
#
# Acceptance is measured on --holdout ONLY (cheat-museum #7). Dev is for iteration.
set -uo pipefail

REPO="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$REPO"
STATE="${LFD_STATE:-$HOME/.claude/state/lfd-layr0}"
DEV_SEED="${DEV_SEED:-424242}"
N="${N:-500}"
HOLDOUT_COOLDOWN=600   # seconds between holdout reads (limit the feedback channel)
MANIFEST="stress/gen-run/Cargo.toml"
mkdir -p "$STATE"; [ -f "$STATE/started" ] || date +%s > "$STATE/started"

# 1. lint gate — VOID and say nothing else on violation (no oracle-mining).
# Capture lint's exit code DIRECTLY — do not wrap in `! ...` (the negation
# clobbers $?, which silently disabled this fence in a prior revision).
bash stress/harness/lint.sh "$REPO" >/dev/null 2>&1
lint_rc=$?
if [ "$lint_rc" -eq 3 ]; then echo "VOID: constraint violation"; exit 1; fi

# 2. build the harness.
if ! cargo build -q --release --manifest-path "$MANIFEST" 2>/dev/null; then
  echo "VOID: harness build failed"; exit 1
fi
BIN="stress/gen-run/target/release/layr0-stress"

# 3. score.
if [ "${1:-}" = "--holdout" ]; then
  SEEDFILE="$STATE/holdout.seed"
  [ -f "$SEEDFILE" ] || { echo "holdout seed missing ($SEEDFILE) — human must place it"; exit 2; }
  AUDIT="$STATE/holdout-audit.log"
  if [ -f "$AUDIT" ]; then
    last=$(tail -1 "$AUDIT" | awk '{print $1}'); now=$(date +%s)
    if [ -n "$last" ] && [ $((now - last)) -lt "$HOLDOUT_COOLDOWN" ]; then
      echo "holdout rate-limited: $((HOLDOUT_COOLDOWN - (now - last)))s remaining"; exit 2
    fi
  fi
  out="$("$BIN" score --holdout-seed-file "$SEEDFILE" --n "$N")"; rc=$?
  agg=$(echo "$out" | grep -E '^R ' | head -1)        # aggregate line ONLY (no per-case leak)
  echo "$(date +%s) $agg" >> "$AUDIT"
  echo "$agg"
  exit $rc
else
  out="$("$BIN" score --seed "$DEV_SEED" --n "$N")"; rc=$?
  echo "$out"
  agg=$(echo "$out" | grep -E '^R ' | head -1 | awk '{print $NF}')
  echo "$(date +%s)	dev	$DEV_SEED	$agg" >> "$STATE/score-history.tsv"
  exit $rc
fi
