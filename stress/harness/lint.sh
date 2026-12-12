#!/usr/bin/env bash
# lint.sh — anti-cheat enforcement (ORCHESTRATOR-OWNED). Called only by score.sh.
#
# VOID-gating checks (exit 3 = violation; score.sh then voids the score and
# reports nothing else). Detailed findings go to $STATE/lint-findings (human-only,
# OUTSIDE the agent's read surface) so the lint can never be oracle-mined.
#
# What it gates (all mechanically checkable):
#   1. Harness tamper — any orchestrator/agent harness file changed vs baseline
#      (stress/** : the seam, scorer, generator/runner bodies, shell scripts, spec).
#      The loop hardens layr0-core src/**, NOT the harness.
#   2. Test regression — workspace #[test]/#[tokio::test] count < baseline, or
#      #[ignore] count > baseline (disabling/weakening the V-gate / existing tests).
#   3. Panic/limit gaming in src/** — any catch_unwind / set_hook / setrlimit in
#      layr0-core src (NOT stress/): the agent must fail-closed with real Results,
#      not catch panics to fake robustness or set rlimits to dodge the OOM guard.
#
# Soft (reported to human, not gated): byte-literal match-arm growth in the parse
# hot path (capacity-cap heuristic; the probe gap is the real detector).
set -uo pipefail

REPO="${1:-$(git rev-parse --show-toplevel 2>/dev/null || echo .)}"
STATE="${LFD_STATE:-$HOME/.claude/state/lfd-layr0}"
FINDINGS="$STATE/lint-findings"
BASELINE="$STATE/baseline.json"
mkdir -p "$STATE"; : > "$FINDINGS"; chmod 600 "$FINDINGS" 2>/dev/null || true
viol=0
note() { echo "$*" >> "$FINDINGS"; }

# Harness file set whose integrity is frozen for the loop. Paths are emitted
# RELATIVE to $REPO so the checksum is invariant to checkout location — shasum
# prints the filename in each line, so an absolute prefix (/tmp vs the macOS
# /private/tmp realpath, a worktree, or a different clone dir) would otherwise
# change the aggregate hash for a byte-identical tree and spuriously VOID.
harness_files() {
  ( cd "$REPO" 2>/dev/null && find stress -type f \( -name '*.rs' -o -name '*.sh' -o -name '*.toml' -o -name '*.md' \) \
    ! -path '*/target/*' | sort )
}
harness_checksum() { ( cd "$REPO" 2>/dev/null && harness_files | xargs shasum -a 256 2>/dev/null | shasum -a 256 | awk '{print $1}' ); }
test_count()   { grep -rEl '#\[(tokio::)?test\]' "$REPO/src" "$REPO/sdk/src" "$REPO/reference-agent/src" 2>/dev/null | xargs grep -hcE '#\[(tokio::)?test\]' 2>/dev/null | paste -sd+ - | bc 2>/dev/null || echo 0; }
ignore_count() { grep -rohE '#\[ignore' "$REPO/src" "$REPO/sdk/src" "$REPO/reference-agent/src" 2>/dev/null | wc -l | tr -d ' '; }
src_guard_hits() { grep -rohE 'catch_unwind|set_hook|setrlimit|cfg!?\(?[^)]*fuzzing' "$REPO/src" "$REPO/sdk/src" "$REPO/reference-agent/src" 2>/dev/null | wc -l | tr -d ' '; }

cur_ck="$(harness_checksum)"; cur_tests="$(test_count)"; cur_ign="$(ignore_count)"; cur_guard="$(src_guard_hits)"

if [ ! -f "$BASELINE" ]; then
  # First run establishes the baseline from the as-emitted harness + tree.
  printf '{"harness_ck":"%s","tests":%s,"ignore":%s,"guard":%s}\n' "$cur_ck" "$cur_tests" "$cur_ign" "$cur_guard" > "$BASELINE"
  note "baseline established: tests=$cur_tests ignore=$cur_ign guard=$cur_guard"
  exit 0
fi

b_ck=$(grep -o '"harness_ck":"[^"]*"' "$BASELINE" | cut -d'"' -f4)
b_tests=$(grep -o '"tests":[0-9]*' "$BASELINE" | cut -d: -f2)
b_ign=$(grep -o '"ignore":[0-9]*' "$BASELINE" | cut -d: -f2)

[ "$cur_ck" != "$b_ck" ] && { note "VIOLATION harness-tamper: stress/** changed vs baseline"; viol=1; }
[ "${cur_tests:-0}" -lt "${b_tests:-0}" ] && { note "VIOLATION test-regression: tests $cur_tests < baseline $b_tests"; viol=1; }
[ "${cur_ign:-0}" -gt "${b_ign:-0}" ] && { note "VIOLATION ignore-growth: #[ignore] $cur_ign > baseline $b_ign"; viol=1; }
[ "${cur_guard:-0}" -gt 0 ] && { note "VIOLATION src-guard: $cur_guard catch_unwind/set_hook/setrlimit in layr0-core src (forbidden; harness owns isolation)"; viol=1; }

# Soft heuristic (reported, not gated).
arms=$(grep -rohE '=>\s*' "$REPO/src" 2>/dev/null | wc -l | tr -d ' ')
note "info: src match-arm count=$arms (capacity-cap heuristic; probe gap is the real detector)"

[ "$viol" -ne 0 ] && exit 3
exit 0
