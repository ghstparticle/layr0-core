#!/usr/bin/env bash
# sensitive-gate-bootstrap.sh — one-command provisioning for the local
# sensitive-scan gate (GHST-483). Safe to re-run (refreshes patterns and
# re-asserts hook wiring). See docs/SENSITIVE-GATE.md for the design.
#
# What it does, in order. A FRESH run that fails at any step removes
# everything it created (no half-provisioned state: the marker dir only
# survives a fully-armed run). A failed REFRESH keeps the previous
# provisioning intact and exits non-zero:
#   1. Resolve the engine: a machine-local ghst-infra checkout
#      (LAYR0_GHST_INFRA_ROOT, else ~/Documents/GitHub/ghst-infra).
#   2. Fetch the private pattern list from Proton Pass via pass-cli
#      (vault + item named below; the patterns themselves never enter
#      this repo or this script).
#   3. Materialize patterns to an out-of-repo path
#      (LAYR0_SENSITIVE_DIR, else ~/.config/layr0-sensitive) — dir 0700,
#      file 0600. The directory doubles as the org-machine marker.
#   4. Record the resolved engine path beside the patterns.
#   5. Point this clone's core.hooksPath at the tracked .githooks/
#      (RELATIVE path — absolute values break linked worktrees).
#
# Fail-closed: pass-cli missing, vault item missing, or an empty payload
# exits non-zero and materializes nothing (mirrors the engine's exit-2
# contract). A failed REFRESH on an already-provisioned machine keeps the
# existing patterns and still exits non-zero (stale is flagged, not hidden).
#
# Environment seams (a pre-exported value is respected, never overridden):
#   LAYR0_SENSITIVE_DIR    config/marker dir (default ~/.config/layr0-sensitive)
#   LAYR0_GHST_INFRA_ROOT  engine checkout   (default ~/Documents/GitHub/ghst-infra)
#
# External contributors: this gate is org-side machinery. Without pass-cli
# and the vault item you cannot — and do not need to — provision it; the
# tracked hooks no-op on unprovisioned machines (see docs/SENSITIVE-GATE.md).
set -euo pipefail

VAULT_NAME='Layr0'
ITEM_TITLE='layr0 sensitive-scan private patterns (GHST-483)'

CONFIG_DIR="${LAYR0_SENSITIVE_DIR:-$HOME/.config/layr0-sensitive}"
ENGINE_ROOT="${LAYR0_GHST_INFRA_ROOT:-$HOME/Documents/GitHub/ghst-infra}"
ENGINE="$ENGINE_ROOT/skills/sensitive-scan/pseudonymity-check.sh"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

die() { echo "[sensitive-gate-bootstrap] ERROR: $*" >&2; exit 2; }
note() { echo "[sensitive-gate-bootstrap] $*"; }

# --- 1. Resolve the engine (fail with instructions, not silence) -----------
[ -f "$ENGINE" ] || die "engine not found at $ENGINE
  Clone ghst-infra to ~/Documents/GitHub/ghst-infra, or export
  LAYR0_GHST_INFRA_ROOT=/path/to/ghst-infra and re-run."

# --- 2. Fetch patterns (all network/vault work BEFORE any state write) -----
command -v pass-cli >/dev/null 2>&1 || die "pass-cli not found on PATH.
  This bootstrap provisions org machines from Proton Pass. External
  contributors do not need it — the hooks no-op without provisioning."

STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
FETCH_RC=0
PROTON_PASS_AGENT_REASON="${PROTON_PASS_AGENT_REASON:-layr0 sensitive-gate bootstrap: fetch private patterns (GHST-483)}" \
  pass-cli item view --vault-name "$VAULT_NAME" --item-title "$ITEM_TITLE" \
  --field note > "$STAGE/patterns.txt" 2>"$STAGE/pass-cli.err" || FETCH_RC=$?

refresh_fail() { # $1 = reason
  if [ -d "$CONFIG_DIR" ]; then
    echo "[sensitive-gate-bootstrap] WARNING: refresh failed ($1) — existing patterns at $CONFIG_DIR/patterns.txt RETAINED (now possibly stale)." >&2
    exit 2
  fi
  die "$1 — nothing materialized (no half-provisioned state)."
}

if [ "$FETCH_RC" -ne 0 ]; then
  refresh_fail "pass-cli fetch failed (rc=$FETCH_RC): $(head -1 "$STAGE/pass-cli.err" 2>/dev/null || true)"
fi
# Payload must contain at least one non-comment, non-blank line — an empty
# pattern set would arm a gate that scans for nothing (fail-open by stealth).
if ! grep -Ev '^#|^[[:space:]]*$' "$STAGE/patterns.txt" | grep -q .; then
  refresh_fail "vault item resolved to an empty pattern set"
fi

# --- 3+4. Materialize. All fallible vault/engine resolution is already done;
# a CONFIG_DIR created by this run never SURVIVES a failure anywhere below
# (cleanup_partial removes it whole, through the end of hook wiring). ---
CREATED_DIR=0
if [ ! -d "$CONFIG_DIR" ]; then
  mkdir -p "$CONFIG_DIR"
  CREATED_DIR=1
fi
# On any failure from here through the END of hook wiring, a dir WE created
# this run is removed whole (the marker dir never survives a partially-armed
# fresh run — including a failed core.hooksPath write); a pre-existing dir is
# left as it was (failed refresh = previous provisioning retained).
cleanup_partial() {
  if [ "$CREATED_DIR" -eq 1 ]; then rm -rf "$CONFIG_DIR"; fi
  rm -rf "$STAGE"
}
trap cleanup_partial ERR
chmod 700 "$CONFIG_DIR"
install -m 0600 "$STAGE/patterns.txt" "$CONFIG_DIR/patterns.txt.tmp"
mv "$CONFIG_DIR/patterns.txt.tmp" "$CONFIG_DIR/patterns.txt"
printf '%s\n' "$ENGINE" > "$CONFIG_DIR/engine.tmp"
chmod 600 "$CONFIG_DIR/engine.tmp"
mv "$CONFIG_DIR/engine.tmp" "$CONFIG_DIR/engine"

# --- 5. Hook wiring: tracked hooks, RELATIVE path (worktree-safe). ----------
# An external tool is known to re-set core.hooksPath to an absolute
# .git/hooks value; re-running this bootstrap re-asserts the gate.
# Still inside the cleanup_partial window: "provisioned" means ARMED, so a
# fresh run whose hook wiring fails must not leave the marker behind.
git -C "$REPO_ROOT" config core.hooksPath .githooks
trap 'rm -rf "$STAGE"' ERR

PATTERN_COUNT="$(grep -Evc '^#|^[[:space:]]*$' "$CONFIG_DIR/patterns.txt" || true)"
note "OK: $PATTERN_COUNT pattern(s) -> $CONFIG_DIR/patterns.txt (0600)"
note "OK: engine -> $(cat "$CONFIG_DIR/engine")"
note "OK: core.hooksPath -> $(git -C "$REPO_ROOT" config core.hooksPath) (repo: $REPO_ROOT)"
note "Re-run any time to refresh patterns and re-assert hook wiring."
