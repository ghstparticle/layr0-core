#!/usr/bin/env bash
# e2e acceptance for the .githooks sensitive-scan gate (GHST-484).
# Sandbox git repos + fixture patterns; the REAL engine (machine-local
# ghst-infra checkout) drives every scan — what's under test is the wiring
# (hooks -> engine -> out-of-repo patterns -> repo-local allowlists), so the
# pattern list is a sandbox fixture, never the production list, and no
# private identifier appears in this file (R1: public-safe by construction).
# Run: bash scripts/tests/test_githooks_gate.sh
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_REPO="$(cd "$HERE/../.." && pwd)"
ENGINE_ROOT="${LAYR0_GHST_INFRA_ROOT:-$HOME/Documents/GitHub/ghst-infra}"
ENGINE="$ENGINE_ROOT/skills/sensitive-scan/pseudonymity-check.sh"
if [ ! -f "$ENGINE" ]; then
  echo "skip: no engine checkout at $ENGINE — org-side e2e (external contributors: expected; see docs/SENSITIVE-GATE.md)"
  exit 0
fi

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "ok   [$1]"; }
fail() { FAIL=$((FAIL+1)); echo "FAIL [$1]${2:+ — $2}"; }

TOKEN='ZebraSecretGate484'   # fixture pattern: exists only in this sandbox

# ---- D3a matrix (unit level; pushurl/insteadOf arrive pre-resolved as $2) ----
. "$REAL_REPO/.githooks/lib/org-remote.sh"
m() { # $1 url, $2 expected
  local got; got="$(org_remote_class "$1")"
  [ "$got" = "$2" ] && ok "D3a: ${1:-<empty>} -> $2" || fail "D3a: ${1:-<empty>}" "want $2 got $got"
}
m 'git@github.com:multimail-dev/x.git'        org
m 'https://github.com/multimail-dev/x'        org
m 'https://github.com/multimail-dev/x.git'    org
m 'ssh://git@github.com/multimail-dev/x'      org
m 'ssh://git@github.com:22/multimail-dev/x'   org
m 'HTTPS://GitHub.com/MultiMail-Dev/x'        org
m 'git@github.com:ghstparticle/layr0-core.git' org
m 'https://github.com/ghstparticle/layr0-core' org
m 'HTTPS://GitHub.com/GhstParticle/x'         org
m 'https://github.com/someone-else/x'         external
m 'git@gitlab.example:multimail-dev/x'        ambiguous
m '/path/to/local/bare.git'                   ambiguous
m ''                                          ambiguous

# ---- sandbox: armed org-machine repo with tracked hooks ----
CFG="$WORK/cfg"; mkdir -p "$CFG"
printf '# fixture patterns\n%s\n' "$TOKEN" > "$CFG/patterns.txt"; chmod 600 "$CFG/patterns.txt"
printf '%s\n' "$ENGINE" > "$CFG/engine"
NOMARK="$WORK/no-such-cfg"   # marker-absent stand-in (never created)

REPO="$WORK/repo"; mkdir -p "$REPO"
( cd "$REPO" && git init -q -b main . )
cp -R "$REAL_REPO/.githooks" "$REPO/.githooks"
mkdir -p "$REPO/.github/actions/sensitive-scan"
cp -R "$REAL_REPO/.github/actions/sensitive-scan/references" "$REPO/.github/actions/sensitive-scan/references"
git -C "$REPO" config core.hooksPath .githooks
BARE="$WORK/bare.git"; git init -q --bare "$BARE"
git -C "$REPO" remote add origin "$BARE"

G() { # armed-machine git: G <git args...>
  env LAYR0_SENSITIVE_DIR="$CFG" git -C "$REPO" \
    -c user.name=MultiMail -c user.email=dev@multimail.dev "$@"
}
GX() { # unprovisioned-machine git
  env LAYR0_SENSITIVE_DIR="$NOMARK" git -C "$REPO" \
    -c user.name=MultiMail -c user.email=dev@multimail.dev "$@"
}

# ---- clean tree -> all layers pass ----
# .githooks + references are TRACKED (as in the real repo) so linked worktrees
# materialize them — a worktree of tracked-hooks repos must stay gated.
echo 'clean public docs' > "$REPO/readme.md"
G add readme.md .githooks .github >/dev/null
if G commit -q -m init >"$WORK/o" 2>&1; then ok "clean: L1 passes commit"; else fail "clean: L1 passes commit" "$(cat "$WORK/o")"; fi
if G push -q origin main >"$WORK/o" 2>&1; then ok "clean: L2 passes push (ambiguous URL + marker => gate ran)"; else fail "clean: L2 passes push" "$(cat "$WORK/o")"; fi

# ---- seeded leak -> L1 blocks ----
printf 'leak: %s here\n' "$TOKEN" > "$REPO/leak.md"
G add leak.md >/dev/null
if G commit -q -m leak >"$WORK/o" 2>&1; then fail "L1: seeded pattern blocks commit" "commit succeeded"
else ok "L1: seeded pattern blocks commit"; fi
grep -q 'private-pattern match' "$WORK/o" && ok "L1: finding names the match" || fail "L1: finding names the match" "$(cat "$WORK/o")"

# ---- staged-blob bypass: stage leak, clean the working copy -> still blocks ----
echo 'now clean' > "$REPO/leak.md"   # working tree laundered; INDEX still dirty
if G commit -q -m leak2 >"$WORK/o" 2>&1; then fail "L1: staged-blob bypass blocked" "commit succeeded"
else ok "L1: staged-blob bypass blocked (index content scanned, not worktree)"; fi
G reset -q leak.md && rm -f "$REPO/leak.md"

# ---- filename with spaces -> finding still reported ----
printf 'leak: %s here\n' "$TOKEN" > "$REPO/name with spaces.md"
G add 'name with spaces.md' >/dev/null
if G commit -q -m spaces >"$WORK/o" 2>&1; then fail "L1: spaces filename blocked" "commit succeeded"
else ok "L1: spaces filename blocked"; fi
grep -q 'private-pattern match' "$WORK/o" && ok "L1: spaces filename finding reported" || fail "L1: spaces filename finding" "$(cat "$WORK/o")"
G reset -q -- 'name with spaces.md' && rm -f "$REPO/name with spaces.md"

# ---- commit --no-verify -> L2 blocks the push ----
printf 'leak: %s here\n' "$TOKEN" > "$REPO/leak2.md"
G add leak2.md >/dev/null
G commit -q --no-verify -m bypass >/dev/null 2>&1 || true
if G push -q origin main >"$WORK/o" 2>&1; then fail "L2: --no-verify bypass blocked at push" "push succeeded"
else ok "L2: --no-verify bypass blocked at push"; fi
grep -q 'private-pattern match' "$WORK/o" && ok "L2: outgoing finding reported" || fail "L2: outgoing finding" "$(cat "$WORK/o")"
G reset -q --hard HEAD~1 >/dev/null

# ---- leaked intermediate commit remains outgoing even after cleanup ----
printf 'leak: %s here\n' "$TOKEN" > "$REPO/transient.md"
G add transient.md >/dev/null
G commit -q --no-verify -m transient-secret >/dev/null 2>&1 || true
G rm -q transient.md
G commit -q --no-verify -m remove-transient >/dev/null 2>&1 || true
if G push -q origin main >"$WORK/o" 2>&1; then
  fail "L2 history: add-then-delete leak is blocked" "push succeeded"
else ok "L2 history: add-then-delete leak is blocked"; fi
grep -q 'private-pattern match' "$WORK/o" && ok "L2 history: intermediate blob finding reported" || fail "L2 history: intermediate blob finding" "$(cat "$WORK/o")"
G reset -q --hard HEAD~2 >/dev/null

# New remote refs must include unpublished ancestry, not just a guessed main
# merge-base. The local remote-tracking main is deliberately ahead of the push
# destination's new ref and must not hide the secret-bearing ancestor.
printf 'leak: %s here\n' "$TOKEN" > "$REPO/new-ref-leak.md"
G add new-ref-leak.md >/dev/null
G commit -q --no-verify -m new-ref-secret >/dev/null 2>&1 || true
G rm -q new-ref-leak.md
G commit -q --no-verify -m new-ref-clean >/dev/null 2>&1 || true
OLD_TRACKING="$(git -C "$REPO" rev-parse refs/remotes/origin/main)"
git -C "$REPO" update-ref refs/remotes/origin/main HEAD
if G push -q origin HEAD:refs/heads/new-history >"$WORK/o" 2>&1; then
  fail "L2 history: new ref ancestry leak is blocked" "push succeeded"
else ok "L2 history: new ref ancestry leak is blocked"; fi
git -C "$REPO" update-ref refs/remotes/origin/main "$OLD_TRACKING"
G reset -q --hard HEAD~2 >/dev/null

# Archive attributes cannot suppress a Git object that a push will publish.
printf 'hidden.md export-ignore\n' > "$REPO/.gitattributes"
printf 'leak: %s here\n' "$TOKEN" > "$REPO/hidden.md"
G add .gitattributes hidden.md >/dev/null
G commit -q --no-verify -m export-ignore-secret >/dev/null 2>&1 || true
if G push -q origin main >"$WORK/o" 2>&1; then
  fail "L2 blobs: export-ignore cannot hide outgoing content" "push succeeded"
else ok "L2 blobs: export-ignore cannot hide outgoing content"; fi
G reset -q --hard HEAD~1 >/dev/null

# A failed advertisement query must widen coverage, never skip ancestry.
printf 'leak: %s here\n' "$TOKEN" > "$REPO/offline.md"
G add offline.md >/dev/null
G commit -q --no-verify -m offline-secret >/dev/null 2>&1 || true
G rm -q offline.md
G commit -q --no-verify -m offline-clean >/dev/null 2>&1 || true
OFFLINE_SHA="$(git -C "$REPO" rev-parse HEAD)"
ZERO_HISTORY=0000000000000000000000000000000000000000
if (cd "$REPO" && printf 'refs/heads/main %s refs/heads/new %s\n' "$OFFLINE_SHA" "$ZERO_HISTORY" \
    | env LAYR0_SENSITIVE_DIR="$CFG" bash .githooks/pre-push origin "$WORK/nonexistent.git") >"$WORK/o" 2>&1; then
  fail "L2 history: unavailable advertisement fails closed" "hook succeeded"
else ok "L2 history: unavailable advertisement fails closed"; fi
G reset -q --hard HEAD~2 >/dev/null

# ---- L3: same seed flagged by the externally-homed scan (merge-tool shape) ----
printf 'leak: %s here\n' "$TOKEN" > "$WORK/l3-seed.md"
rc=0; bash "$ENGINE" --root "$WORK" --patterns "$CFG/patterns.txt" \
  --claims "$REPO/.github/actions/sensitive-scan/references/known-public-claims.txt" \
  --endpoints "$REPO/.github/actions/sensitive-scan/references/known-public-endpoints.txt" \
  -- "$WORK/l3-seed.md" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 1 ] && ok "L3: externally-homed scan flags the same seed (exit 1)" || fail "L3: externally-homed scan" "rc=$rc"

# ---- marker present, patterns removed -> BOTH layers fail closed ----
mv "$CFG/patterns.txt" "$CFG/patterns.txt.away"
echo 'harmless' > "$REPO/h.md"; G add h.md >/dev/null
if G commit -q -m h >"$WORK/o" 2>&1; then fail "fail-closed: L1 blocks without patterns" "commit succeeded"
else ok "fail-closed: L1 blocks without patterns"; fi
grep -q 'bootstrap' "$WORK/o" && ok "fail-closed: L1 remediation points at bootstrap" || fail "fail-closed: L1 remediation" "$(cat "$WORK/o")"
G commit -q --no-verify -m h >/dev/null 2>&1 || true
if G push -q origin main >"$WORK/o" 2>&1; then fail "fail-closed: L2 blocks without patterns" "push succeeded"
else ok "fail-closed: L2 blocks without patterns"; fi
G reset -q --hard HEAD~1 >/dev/null
mv "$CFG/patterns.txt.away" "$CFG/patterns.txt"

# ---- external contributor: no marker, non-org remote -> no-op, succeeds ----
echo 'external ok' > "$REPO/ext.md"; GX add ext.md >/dev/null
if GX commit -q -m ext >"$WORK/o" 2>&1; then ok "external: commit no-ops and succeeds"; else fail "external: commit succeeds" "$(cat "$WORK/o")"; fi
grep -q 'no-op' "$WORK/o" && ok "external: one-line notice emitted" || fail "external: notice" "$(cat "$WORK/o")"
if GX push -q origin main >"$WORK/o" 2>&1; then ok "external: push no-ops and succeeds"; else fail "external: push succeeds" "$(cat "$WORK/o")"; fi

# ---- fresh-org-machine hole: no marker, ORG remote -> pre-push blocks ----
SHA="$(git -C "$REPO" rev-parse HEAD)"
ZERO=0000000000000000000000000000000000000000
if ( cd "$REPO" && printf 'refs/heads/main %s refs/heads/main %s\n' "$SHA" "$ZERO" \
     | env LAYR0_SENSITIVE_DIR="$NOMARK" bash .githooks/pre-push origin 'git@github.com:multimail-dev/sandbox.git' ) >"$WORK/o" 2>&1; then
  fail "fresh-org hole: org remote + no marker blocks" "hook exited 0"
else ok "fresh-org hole: org remote + no marker blocks"; fi
grep -q 'sensitive-gate-bootstrap' "$WORK/o" && ok "fresh-org hole: bootstrap instructions shown" || fail "fresh-org hole: instructions" "$(cat "$WORK/o")"

# ---- ambiguous URL semantics: with marker => gate enforced; without => no-op ----
G commit -q --no-verify --allow-empty -m seedcheck >/dev/null 2>&1
printf 'leak: %s here\n' "$TOKEN" > "$REPO/amb.md"
G add amb.md >/dev/null; G commit -q --no-verify -m amb >/dev/null 2>&1
SHA2="$(git -C "$REPO" rev-parse HEAD)"
if ( cd "$REPO" && printf 'refs/heads/main %s refs/heads/main %s\n' "$SHA2" "$ZERO" \
     | env LAYR0_SENSITIVE_DIR="$CFG" bash .githooks/pre-push origin '/some/odd/remote' ) >"$WORK/o" 2>&1; then
  fail "ambiguous+marker: gate enforced (seed blocks)" "hook exited 0"
else ok "ambiguous+marker: gate enforced (seed blocks)"; fi
if ( cd "$REPO" && printf 'refs/heads/main %s refs/heads/main %s\n' "$SHA2" "$ZERO" \
     | env LAYR0_SENSITIVE_DIR="$NOMARK" bash .githooks/pre-push origin '/some/odd/remote' ) >"$WORK/o" 2>&1; then
  ok "ambiguous+no-marker: no-op"
else fail "ambiguous+no-marker: no-op" "$(cat "$WORK/o")"; fi
G reset -q --hard HEAD~2 >/dev/null

# ---- hooksPath disarm drift: absolute value disarms; bootstrap re-asserts ----
git -C "$REPO" config core.hooksPath "$REPO/.git/hooks"
printf 'leak: %s here\n' "$TOKEN" > "$REPO/drift.md"
G add drift.md >/dev/null
if G commit -q -m drift >/dev/null 2>&1; then ok "drift: absolute hooksPath disarms L1 (commit passed — demonstrating the hole)"
else fail "drift: disarm demonstration" "commit was blocked"; fi
G reset -q --hard HEAD~1 >/dev/null
# bootstrap re-run re-asserts (stub pass-cli; real engine root)
BIN="$WORK/bin"; mkdir -p "$BIN"
printf '#!/bin/sh\nprintf "# stub\\n%s\\n"\n' "$TOKEN" > "$BIN/pass-cli"; chmod +x "$BIN/pass-cli"
mkdir -p "$REPO/scripts"; cp "$REAL_REPO/scripts/sensitive-gate-bootstrap.sh" "$REPO/scripts/"
if ( cd "$REPO" && env HOME="$WORK/home-na" PATH="$BIN:/usr/bin:/bin" \
     LAYR0_SENSITIVE_DIR="$CFG" LAYR0_GHST_INFRA_ROOT="$ENGINE_ROOT" \
     bash scripts/sensitive-gate-bootstrap.sh ) >/dev/null 2>&1; then
  ok "drift: bootstrap re-run succeeds"
else fail "drift: bootstrap re-run"; fi
[ "$(git -C "$REPO" config core.hooksPath)" = ".githooks" ] \
  && ok "drift: postcondition core.hooksPath == .githooks" \
  || fail "drift: postcondition" "got $(git -C "$REPO" config core.hooksPath)"
rm -rf "$REPO/scripts"

# ---- linked worktree: hooks fire (relative hooksPath resolves) ----
git -C "$REPO" worktree add -q "$WORK/wt" -b wtbranch
printf 'leak: %s here\n' "$TOKEN" > "$WORK/wt/wleak.md"
env LAYR0_SENSITIVE_DIR="$CFG" git -C "$WORK/wt" -c user.name=MultiMail -c user.email=dev@multimail.dev add wleak.md >/dev/null
if env LAYR0_SENSITIVE_DIR="$CFG" git -C "$WORK/wt" -c user.name=MultiMail -c user.email=dev@multimail.dev commit -q -m w >"$WORK/o" 2>&1; then
  fail "worktree: L1 fires in linked worktree" "commit succeeded"
else ok "worktree: L1 fires in linked worktree"; fi

# ---- hygiene: hook files themselves pass the externally-homed scan ----
# --patterns passed EXPLICITLY (the canonical private list beside the engine,
# same contract as the production hooks) so this check can only fail for
# hygiene reasons, never for engine default-resolution reasons.
REAL_PATTERNS="$ENGINE_ROOT/skills/sensitive-scan/references/known-private-patterns.txt"
if [ -s "$REAL_PATTERNS" ]; then
  rc=0; bash "$ENGINE" --root "$REAL_REPO" --patterns "$REAL_PATTERNS" \
    --claims "$REAL_REPO/.github/actions/sensitive-scan/references/known-public-claims.txt" \
    --endpoints "$REAL_REPO/.github/actions/sensitive-scan/references/known-public-endpoints.txt" \
    -- "$REAL_REPO/.githooks/pre-commit" "$REAL_REPO/.githooks/pre-push" "$REAL_REPO/.githooks/lib/org-remote.sh" >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq 0 ] && ok "hygiene: hook files carry zero private identifiers (external scan exit 0)" \
    || fail "hygiene: hook files scan clean" "rc=$rc"
else
  echo "skip [hygiene] — canonical patterns not present beside the engine"
fi

echo "-------------------------------------------"
echo "githooks gate e2e: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
