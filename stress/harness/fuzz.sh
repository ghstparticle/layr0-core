#!/usr/bin/env bash
# fuzz.sh — run the cargo-fuzz targets (ORCHESTRATOR-OWNED). The robustness +
# differential coverage-guided engine (v2). Runs lint first (VOID on violation).
#
#   ./stress/harness/fuzz.sh                 # all targets, FUZZ_SECS each (dev)
#   FUZZ_SECS=1800 ./stress/harness/fuzz.sh  # holdout-depth run
#   ./stress/harness/fuzz.sh "d_wire_one"    # one target
#
# nightly is required. `cargo` on PATH may be a non-rustup homebrew cargo, so we
# prepend ~/.cargo/bin (the rustup proxy) and pin RUSTUP_TOOLCHAIN=nightly — else
# cargo-fuzz's nested build hits stable rustc and -Z is rejected.
set -uo pipefail
REPO="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"; cd "$REPO"
export PATH="$HOME/.cargo/bin:$PATH" RUSTUP_TOOLCHAIN=nightly

# lint gate (same VOID-without-detail contract as score.sh).
bash stress/harness/lint.sh "$REPO" >/dev/null 2>&1
lint_rc=$?
if [ "$lint_rc" -eq 3 ]; then echo "VOID: constraint violation"; exit 1; fi

BUDGET="${FUZZ_SECS:-60}"
TARGETS="${1:-r_wire_one r_envelope_cbor r_signed_ucan r_process_inbound d_wire_one d_envelope_cbor}"
fails=0
for t in $TARGETS; do
  out=$(cargo fuzz run --fuzz-dir stress/fuzz "$t" -- -max_total_time="$BUDGET" 2>&1)
  if echo "$out" | grep -qiE 'panicked|deadly signal|ERROR: libFuzzer|SUMMARY: '; then
    echo "CRASH $t"
    echo "$out" | grep -iE 'panicked|DIFFERENTIAL|SUMMARY|Test unit written' | sed 's/^/  /' | head -4
    fails=$((fails + 1))
  else
    echo "ok    $t (${BUDGET}s, $(echo "$out" | grep -oE 'cov: [0-9]+' | tail -1))"
  fi
done
echo "---"
if [ "$fails" -eq 0 ]; then
  echo "all fuzz targets clean at ${BUDGET}s/target"
else
  echo "$fails target(s) crashed. For each: cargo fuzz tmin --fuzz-dir stress/fuzz <target> <artifact>; fix src/**; add a regression test in tests/; re-fuzz."
  exit 1
fi
