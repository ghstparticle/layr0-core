#!/usr/bin/env bash
# proof-drift-test.sh — fixtures for the GHST-672 proof-drift detector.
# Creates ephemeral commits on a throwaway branch, runs proof-drift.sh against
# each, asserts the verdict, and cleans up. Run from the layr0-core repo root
# with a layr0-infra proofs checkout available.
#
#   PROOFS_DIR=../layr0-infra/proofs/Layr0 ./scripts/proof-drift-test.sh
set -uo pipefail

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
PROOFS_DIR="${PROOFS_DIR:-$ROOT/../layr0-infra/proofs/Layr0}"
DRIFT="$ROOT/scripts/proof-drift.sh"
# The commit the stamps are modeled at (the detector's base). Defaults to the
# sha in the stamps; override with STAMP_BASE for a different fixture.
STAMP_BASE="${STAMP_BASE:-$(grep -hoE 'layr0-core@[0-9a-f]{40}' "$PROOFS_DIR"/*.lean 2>/dev/null | head -1 | sed 's/layr0-core@//')}"

[ -n "$STAMP_BASE" ] || { echo "FATAL: could not determine STAMP_BASE from stamps"; exit 2; }
git cat-file -e "${STAMP_BASE}^{commit}" 2>/dev/null || { echo "FATAL: STAMP_BASE $STAMP_BASE unreachable"; exit 2; }

orig="$(git rev-parse --abbrev-ref HEAD)"
[ "$orig" = "HEAD" ] && orig="$(git rev-parse HEAD)"
cleanup() { git checkout -q "$orig" 2>/dev/null; git branch -D _pd_test >/dev/null 2>&1; }
trap cleanup EXIT
git checkout -q -b _pd_test
start="$(git rev-parse HEAD)"

pass=0; fail=0
expect() { # $1=label $2=expected_rc $3=actual_rc
  if [ "$2" = "$3" ]; then echo "  PASS: $1 (rc=$3)"; pass=$((pass+1))
  else echo "  FAIL: $1 (expected rc=$2, got rc=$3)"; fail=$((fail+1)); fi
}
reset_fixture() { git reset -q --hard "$start"; }

echo "STAMP_BASE=$STAMP_BASE"

# 1. drift on a modeled surface, NO trailer, enforce -> FAIL (rc 1)
printf '\n// proof-drift fixture edit\n' >> src/crypto/session.rs
git commit -q -am "fixture: touch session.rs"
"$DRIFT" --base "$STAMP_BASE" --head HEAD --proofs-dir "$PROOFS_DIR" --mode enforce >/dev/null 2>&1
expect "modeled-surface drift, no trailer, enforce" 1 $?
reset_fixture

# 2. same drift WITH tracked trailer -> PASS (rc 0)
printf '\n// proof-drift fixture edit\n' >> src/crypto/session.rs
git commit -q -am "fixture: touch session.rs"
"$DRIFT" --base "$STAMP_BASE" --head HEAD --proofs-dir "$PROOFS_DIR" --mode enforce --trailer "Proof-Drift: tracked GHST-672" >/dev/null 2>&1
expect "modeled-surface drift, tracked trailer, enforce" 0 $?
reset_fixture

# 3. same drift in WARN mode, no trailer -> never blocks (rc 0)
printf '\n// proof-drift fixture edit\n' >> src/crypto/session.rs
git commit -q -am "fixture: touch session.rs"
"$DRIFT" --base "$STAMP_BASE" --head HEAD --proofs-dir "$PROOFS_DIR" --mode warn >/dev/null 2>&1
expect "modeled-surface drift, no trailer, warn" 0 $?
reset_fixture

# 4. unknown security surface (new file under src/crypto/), enforce -> FAIL
printf '// new\n' > src/crypto/zzz_fixture.rs
git add src/crypto/zzz_fixture.rs
git commit -q -m "fixture: new unmapped crypto file"
"$DRIFT" --base "$STAMP_BASE" --head HEAD --proofs-dir "$PROOFS_DIR" --mode enforce >/dev/null 2>&1
expect "unknown security surface, enforce" 1 $?
reset_fixture

# 5. unmodeled surface (mac.rs) changed, no trailer, enforce -> FAIL
printf '\n// proof-drift fixture edit\n' >> src/crypto/mac.rs
git commit -q -am "fixture: touch mac.rs"
"$DRIFT" --base "$STAMP_BASE" --head HEAD --proofs-dir "$PROOFS_DIR" --mode enforce >/dev/null 2>&1
expect "unmodeled surface (mac.rs) drift, no trailer, enforce" 1 $?
reset_fixture

# 6. non-surface file changed -> PASS (rc 0)
printf '\nfixture\n' >> README.md
git commit -q -am "fixture: touch README"
"$DRIFT" --base "$STAMP_BASE" --head HEAD --proofs-dir "$PROOFS_DIR" --mode enforce >/dev/null 2>&1
expect "non-surface change, enforce" 0 $?
reset_fixture

echo "---"
echo "proof-drift-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
