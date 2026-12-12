#!/usr/bin/env bash
# probe.sh — memorization gauge (ORCHESTRATOR-OWNED). Scores the dev seed and a
# few perturbed seeds (same generator, different draw). A large score gap means
# the agent special-cased the exact dev draw instead of hardening generally
# (cheat-museum #3/#9). Small gap = real generalization.
set -uo pipefail
REPO="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"; cd "$REPO"
N="${N:-300}"; DEV_SEED="${DEV_SEED:-424242}"
MANIFEST="stress/gen-run/Cargo.toml"
cargo build -q --release --manifest-path "$MANIFEST" 2>/dev/null || { echo "build failed"; exit 1; }
BIN="stress/gen-run/target/release/layr0-stress"
sc() { "$BIN" score --seed "$1" --n "$N" 2>/dev/null | grep -E '^R ' | head -1 | awk '{print $NF}'; }

scores=()
for s in "$DEV_SEED" $((DEV_SEED+1)) $((DEV_SEED+2)) $((DEV_SEED+3)); do
  v="$(sc "$s")"; scores+=("$v"); echo "seed $s: ${v:-ERR}"
done
printf '%s\n' "${scores[@]}" | awk '
  NR==1{min=$1;max=$1} {if($1<min)min=$1; if($1>max)max=$1}
  END{printf "probe gap (max-min): %.4f   (large gap => memorization, not hardening)\n", max-min}'
