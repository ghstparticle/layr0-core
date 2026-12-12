#!/usr/bin/env bash
# status.sh — loop self-awareness (ORCHESTRATOR-OWNED): wall-clock, dev-score
# history, holdout-read count, budget reminder. Spend is runner-tracked (this
# harness makes no paid calls).
set -uo pipefail
STATE="${LFD_STATE:-$HOME/.claude/state/lfd-layr0}"
now=$(date +%s)

if [ -f "$STATE/started" ]; then
  start=$(cat "$STATE/started"); el=$((now - start))
  printf "wall-clock: %dh%02dm elapsed (budget ~3h)\n" $((el / 3600)) $(((el % 3600) / 60))
else
  echo "wall-clock: not started (run score.sh once)"
fi

if [ -f "$STATE/score-history.tsv" ]; then
  n=$(wc -l < "$STATE/score-history.tsv" | tr -d ' ')
  echo "dev cycles: $n   last 10 dev scores:"
  tail -10 "$STATE/score-history.tsv" | awk -F'\t' '{print "  cycle: "$4}'
else
  echo "dev cycles: 0 (no score.sh runs yet)"
fi

if [ -f "$STATE/holdout-audit.log" ]; then
  echo "holdout reads: $(wc -l < "$STATE/holdout-audit.log" | tr -d ' ')   last: $(tail -1 "$STATE/holdout-audit.log")"
else
  echo "holdout reads: 0 (acceptance is measured here ONLY)"
fi

echo "spend: \$ tracked by your runner (harness makes no paid calls). Budget ~\$10 / ~3h."
echo "stop when: holdout R+S = 100%, OR budget exhausted, OR holdout flat (+0) for 3 cycles after a structural change."
