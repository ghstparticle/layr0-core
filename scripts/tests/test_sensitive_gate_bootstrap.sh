#!/usr/bin/env bash
# Tests for sensitive-gate-bootstrap.sh — Bash 3.2 compatible (macOS) and Linux.
# Self-contained sandbox: fake HOME, sandbox git repo, stubbed pass-cli, fake
# engine checkouts. The real Proton Pass is never touched.
# Run: bash scripts/tests/test_sensitive_gate_bootstrap.sh
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_REPO="$(cd "$HERE/../.." && pwd)"
BOOT_SRC="$HERE/../sensitive-gate-bootstrap.sh"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0

ok()   { PASS=$((PASS+1)); echo "ok   [$1]"; }
fail() { FAIL=$((FAIL+1)); echo "FAIL [$1]${2:+ — $2}"; }
perm() { stat -f '%Lp' "$1" 2>/dev/null || stat -c '%a' "$1" 2>/dev/null; }

# ---- sandbox ----
FAKE_HOME="$WORK/home"; mkdir -p "$FAKE_HOME"
REPO="$WORK/repo"; mkdir -p "$REPO/scripts"
( cd "$REPO" && git init -q && echo ok > note.txt && git add note.txt \
  && git -c user.name=MultiMail -c user.email=dev@multimail.dev commit -q -m init )
cp "$BOOT_SRC" "$REPO/scripts/sensitive-gate-bootstrap.sh"

GHST1="$WORK/ghst1"; mkdir -p "$GHST1/skills/sensitive-scan"
printf '#!/bin/sh\nexit 0\n' > "$GHST1/skills/sensitive-scan/pseudonymity-check.sh"
chmod +x "$GHST1/skills/sensitive-scan/pseudonymity-check.sh"
GHST2="$WORK/ghst2"; mkdir -p "$GHST2/skills/sensitive-scan"
cp "$GHST1/skills/sensitive-scan/pseudonymity-check.sh" "$GHST2/skills/sensitive-scan/"

# stubbed pass-cli: behavior via STUB_PASSCLI_MODE (ok|empty|fail). Records the
# PROTON_PASS_AGENT_REASON it was invoked with (precedence assertion below).
BIN="$WORK/bin"; mkdir -p "$BIN"
cat > "$BIN/pass-cli" <<STUB
#!/bin/sh
printf '%s' "\${PROTON_PASS_AGENT_REASON:-}" > "$WORK/reason-seen.txt"
case "\${STUB_PASSCLI_MODE:-ok}" in
  ok)    printf '# stub patterns (test fixture)\nZebraSecretLocalGate\n\n';;
  empty) printf '# only comments\n\n';;
  fail)  echo "stub: vault unavailable" >&2; exit 1;;
esac
STUB
chmod +x "$BIN/pass-cli"

# run_boot <mode> [extra env VAR=VAL ...] — runs bootstrap in the sandbox
run_boot() {
  local mode="$1"; shift
  ( cd "$REPO" && env HOME="$FAKE_HOME" PATH="$BIN:/usr/bin:/bin" \
      STUB_PASSCLI_MODE="$mode" LAYR0_GHST_INFRA_ROOT="$GHST1" "$@" \
      bash scripts/sensitive-gate-bootstrap.sh ) >"$WORK/out.log" 2>"$WORK/err.log"
}
CFG="$FAKE_HOME/.config/layr0-sensitive"

# ---- happy path ----
if run_boot ok; then ok "happy: exit 0"; else fail "happy: exit 0" "rc=$? $(cat "$WORK/err.log")"; fi
[ -f "$CFG/patterns.txt" ] && ok "happy: patterns materialized" || fail "happy: patterns materialized"
[ "$(perm "$CFG/patterns.txt")" = "600" ] && ok "happy: patterns 0600" || fail "happy: patterns 0600" "got $(perm "$CFG/patterns.txt")"
[ "$(perm "$CFG")" = "700" ] && ok "happy: dir 0700" || fail "happy: dir 0700" "got $(perm "$CFG")"
[ "$(cat "$CFG/engine")" = "$GHST1/skills/sensitive-scan/pseudonymity-check.sh" ] \
  && ok "happy: engine pointer valid" || fail "happy: engine pointer valid" "got $(cat "$CFG/engine" 2>/dev/null)"
[ "$(git -C "$REPO" config core.hooksPath)" = ".githooks" ] \
  && ok "happy: hooksPath=.githooks (relative)" || fail "happy: hooksPath" "got $(git -C "$REPO" config core.hooksPath)"
grep -q ZebraSecretLocalGate "$CFG/patterns.txt" && ok "happy: payload content present" || fail "happy: payload content present"

# ---- idempotent re-run ----
if run_boot ok; then ok "re-run: exit 0 (idempotent)"; else fail "re-run: exit 0" "rc=$?"; fi
[ -f "$CFG/patterns.txt" ] && [ "$(git -C "$REPO" config core.hooksPath)" = ".githooks" ] \
  && ok "re-run: state intact" || fail "re-run: state intact"

# ---- Sharp Directive: pre-exported PROTON_PASS_AGENT_REASON is respected ----
# (the happy run above ran WITHOUT it pre-set: the script's default must apply)
grep -q 'GHST-483' "$WORK/reason-seen.txt" && ok "seam: default PROTON_PASS_AGENT_REASON applied" \
  || fail "seam: default agent reason" "saw '$(cat "$WORK/reason-seen.txt")'"
run_boot ok PROTON_PASS_AGENT_REASON='custom operator reason' || true
[ "$(cat "$WORK/reason-seen.txt")" = "custom operator reason" ] \
  && ok "seam: pre-exported PROTON_PASS_AGENT_REASON respected (not overridden)" \
  || fail "seam: pre-exported agent reason" "saw '$(cat "$WORK/reason-seen.txt")'"

# ---- Sharp Directive: pre-exported env seams ----
ALTCFG="$WORK/altcfg"
if run_boot ok LAYR0_SENSITIVE_DIR="$ALTCFG"; then ok "seam: LAYR0_SENSITIVE_DIR run"; else fail "seam: LAYR0_SENSITIVE_DIR run" "rc=$?"; fi
[ -f "$ALTCFG/patterns.txt" ] && ok "seam: pre-exported SENSITIVE_DIR used" || fail "seam: pre-exported SENSITIVE_DIR used"
if ( cd "$REPO" && env HOME="$FAKE_HOME" PATH="$BIN:/usr/bin:/bin" STUB_PASSCLI_MODE=ok \
     LAYR0_GHST_INFRA_ROOT="$GHST2" bash scripts/sensitive-gate-bootstrap.sh ) >/dev/null 2>&1; then
  ok "seam: LAYR0_GHST_INFRA_ROOT run"
else fail "seam: LAYR0_GHST_INFRA_ROOT run"; fi
[ "$(cat "$CFG/engine")" = "$GHST2/skills/sensitive-scan/pseudonymity-check.sh" ] \
  && ok "seam: pre-exported GHST_INFRA_ROOT resolves pointer" || fail "seam: GHST_INFRA_ROOT pointer" "got $(cat "$CFG/engine")"

# ---- hooksPath disarm drift: external tool re-sets absolute, re-run re-asserts ----
git -C "$REPO" config core.hooksPath "$REPO/.git/hooks"
run_boot ok || true
[ "$(git -C "$REPO" config core.hooksPath)" = ".githooks" ] \
  && ok "drift: re-run re-asserts relative hooksPath" || fail "drift: re-asserts hooksPath" "got $(git -C "$REPO" config core.hooksPath)"

# ---- error: pass-cli absent → nothing materialized (fresh machine) ----
FRESH="$WORK/home-fresh"; mkdir -p "$FRESH"
if ( cd "$REPO" && env HOME="$FRESH" PATH="/usr/bin:/bin" \
     LAYR0_GHST_INFRA_ROOT="$GHST1" bash scripts/sensitive-gate-bootstrap.sh ) >/dev/null 2>&1; then
  fail "absent pass-cli: non-zero exit" "got rc=0"
else ok "absent pass-cli: non-zero exit"; fi
[ ! -d "$FRESH/.config/layr0-sensitive" ] && ok "absent pass-cli: no marker dir" || fail "absent pass-cli: no marker dir"

# ---- error: empty payload → non-zero, nothing materialized (fresh machine) ----
FRESH2="$WORK/home-fresh2"; mkdir -p "$FRESH2"
if ( cd "$REPO" && env HOME="$FRESH2" PATH="$BIN:/usr/bin:/bin" STUB_PASSCLI_MODE=empty \
     LAYR0_GHST_INFRA_ROOT="$GHST1" bash scripts/sensitive-gate-bootstrap.sh ) >/dev/null 2>&1; then
  fail "empty payload: non-zero exit" "got rc=0"
else ok "empty payload: non-zero exit"; fi
[ ! -d "$FRESH2/.config/layr0-sensitive" ] && ok "empty payload: no marker dir (no half-provisioned state)" \
  || fail "empty payload: no marker dir"

# ---- edge: pre-existing marker + failed refresh → old retained, warn, non-zero ----
OLD_SUM="$(shasum -a 256 "$CFG/patterns.txt" | cut -d' ' -f1)"
if run_boot fail; then fail "failed refresh: non-zero exit" "got rc=0"; else ok "failed refresh: non-zero exit"; fi
[ "$(shasum -a 256 "$CFG/patterns.txt" | cut -d' ' -f1)" = "$OLD_SUM" ] \
  && ok "failed refresh: old patterns retained" || fail "failed refresh: old patterns retained"
grep -q 'RETAINED' "$WORK/err.log" && ok "failed refresh: explicit warning emitted" || fail "failed refresh: warning" "$(cat "$WORK/err.log")"
# same for an empty-payload refresh (stale-not-hidden, not cleanup — dir pre-exists)
if run_boot empty; then fail "empty refresh: non-zero exit" "got rc=0"; else ok "empty refresh: non-zero exit"; fi
[ -f "$CFG/patterns.txt" ] && ok "empty refresh: existing patterns NOT deleted" || fail "empty refresh: patterns survived"

# ---- error: fresh run whose HOOK WIRING fails leaves no marker dir ----
# (provisioned == ARMED: patterns materialized but core.hooksPath unwritable
# must remove the created dir whole — the codex P2 half-provisioned case)
NOREPO="$WORK/norepo"; mkdir -p "$NOREPO/scripts"
cp "$BOOT_SRC" "$NOREPO/scripts/sensitive-gate-bootstrap.sh"
FRESH3="$WORK/home-fresh3"; mkdir -p "$FRESH3"
if ( cd "$NOREPO" && env HOME="$FRESH3" PATH="$BIN:/usr/bin:/bin" STUB_PASSCLI_MODE=ok \
     LAYR0_GHST_INFRA_ROOT="$GHST1" bash scripts/sensitive-gate-bootstrap.sh ) >/dev/null 2>&1; then
  fail "hook-wiring failure: non-zero exit" "got rc=0 (not a git repo should fail)"
else ok "hook-wiring failure: non-zero exit"; fi
[ ! -d "$FRESH3/.config/layr0-sensitive" ] \
  && ok "hook-wiring failure: created dir removed whole (no marker survives)" \
  || fail "hook-wiring failure: no marker dir" "dir exists"

# ---- error: engine checkout missing → fail with instructions ----
if ( cd "$REPO" && env HOME="$FAKE_HOME" PATH="$BIN:/usr/bin:/bin" STUB_PASSCLI_MODE=ok \
     LAYR0_GHST_INFRA_ROOT="$WORK/nope" bash scripts/sensitive-gate-bootstrap.sh ) >/dev/null 2>"$WORK/err2.log"; then
  fail "missing engine: non-zero exit" "got rc=0"
else ok "missing engine: non-zero exit"; fi
grep -q 'LAYR0_GHST_INFRA_ROOT' "$WORK/err2.log" && ok "missing engine: instructions name the seam" \
  || fail "missing engine: instructions" "$(cat "$WORK/err2.log")"

# ---- integration (GHST-483 done-when): real engine reads the out-of-repo path ----
REAL_ENGINE="${LAYR0_GHST_INFRA_ROOT:-$HOME/Documents/GitHub/ghst-infra}/skills/sensitive-scan/pseudonymity-check.sh"
if [ -f "$REAL_ENGINE" ]; then
  printf 'doc mentions ZebraSecretLocalGate here\n' > "$WORK/seeded.md"
  out_rc=0
  bash "$REAL_ENGINE" --root "$WORK" --patterns "$CFG/patterns.txt" "$WORK/seeded.md" >/dev/null 2>&1 || out_rc=$?
  [ "$out_rc" -eq 1 ] && ok "integration: real engine reads out-of-repo patterns (exit 1 on seeded leak)" \
    || fail "integration: real engine via --patterns" "rc=$out_rc"
else
  echo "skip [integration: real engine] — no ghst-infra checkout (external contributor: expected)"
fi
# tree hygiene: no pattern file tracked in the real repo
if git -C "$REAL_REPO" ls-files | grep -Eq 'known-private-patterns|(^|/)patterns\.txt$'; then
  fail "tree hygiene: no tracked pattern file" "$(git -C "$REAL_REPO" ls-files | grep -E 'known-private-patterns|(^|/)patterns\.txt$')"
else ok "tree hygiene: git ls-files shows no pattern file"; fi

echo "-------------------------------------------"
echo "sensitive-gate-bootstrap tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
