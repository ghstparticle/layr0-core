#!/usr/bin/env bash
# proof-drift.sh — GHST-672 proof-drift gate.
#
# Detects when a layr0-core security-surface file has changed past the commit its
# Lean proofs were last "modeled at" (the `-- models: layr0-core@<sha> <path>`
# stamps in layr0-infra), and requires an explicit `Proof-Drift:` acknowledgment.
# Text-only: NO Lean toolchain, NO cargo. bash-3.2-safe (macOS): no associative
# arrays, no mapfile, grep -E (not -P).
#
# Modes:
#   proof-drift.sh --check-config [--proofs-dir DIR]
#       Validate the manifest (and, if --proofs-dir given, manifest<->stamp
#       bidirectional consistency). No git diffing.
#   proof-drift.sh --base REF --head REF --proofs-dir DIR [--mode warn|enforce] \
#                  [--trailer TEXT | --trailer-file FILE]
#       Full drift detection over the PR diff.
#
# Exit: 0 = pass (or warn mode never blocks); 1 = drift/config failure in enforce
# mode; 2 = usage / environment error.
set -uo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
MANIFEST="$REPO_ROOT/.github/proof-coverage.toml"
PROOFS_DIR=""
MODE="warn"
BASE=""; HEAD=""
CHECK_CONFIG=0
TRAILER=""

# Changed files matching these globs MUST be in the manifest (unknown-surface FAIL).
SECURITY_GLOBS='^src/crypto/[^/]+\.rs$|^src/auth/[^/]+\.rs$|^src/protocol/[^/]+\.rs$|^src/message/[^/]+\.rs$|^src/session_manager\.rs$'

while [ $# -gt 0 ]; do
  case "$1" in
    --check-config) CHECK_CONFIG=1 ;;
    --manifest)     MANIFEST="$2"; shift ;;
    --proofs-dir)   PROOFS_DIR="$2"; shift ;;
    --mode)         MODE="$2"; shift ;;
    --base)         BASE="$2"; shift ;;
    --head)         HEAD="$2"; shift ;;
    --trailer)      TRAILER="$2"; shift ;;
    --trailer-file) TRAILER="$(cat "$2" 2>/dev/null || true)" ;;
    *) echo "::error::proof-drift: unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done

[ -f "$MANIFEST" ] || { echo "::error::proof-drift: manifest not found: $MANIFEST" >&2; exit 2; }

# Emit "path<TAB>proof1,proof2<TAB>unmodeled" per [[surface]].
parse_manifest() {
  awk '
    function flush() { if (p!="") { printf "%s|%s|%s\n", p, pr, um; p=""; pr=""; um="" } }
    /^\[\[surface\]\]/ { flush(); next }
    /^[ \t]*path[ \t]*=/      { v=$0; sub(/^[^"]*"/,"",v); sub(/".*/,"",v); p=v;  next }
    /^[ \t]*proofs[ \t]*=/    { v=$0; sub(/^[^[]*\[/,"",v); sub(/\].*/,"",v); gsub(/[" \t]/,"",v); pr=v; next }
    /^[ \t]*unmodeled[ \t]*=/ { v=$0; sub(/^[^"]*"/,"",v); sub(/".*/,"",v); um=v; next }
    END { flush() }
  ' "$MANIFEST"
}

regex_escape() { printf '%s' "$1" | sed 's/[][\.*^$/]/\\&/g'; }

# Stamp SHAs in proof file ($1) that model surface path ($2). One sha per line.
stamp_shas_for() {
  local pf="$1" surf esc
  esc="$(regex_escape "$2")"
  grep -E -- "^[[:space:]]*-- models:[[:space:]]+layr0-core@[0-9a-f]{40}[[:space:]]+${esc}([[:space:]]|\$)" "$pf" 2>/dev/null \
    | sed -E 's/.*layr0-core@([0-9a-f]{40}).*/\1/'
}

# All (sha, path) stamps in a proof file. Emits "path" per stamp line.
stamp_paths_in() {
  grep -E -- '^[[:space:]]*-- models:[[:space:]]+layr0-core@[0-9a-f]{40}[[:space:]]+' "$1" 2>/dev/null \
    | sed -E 's/.*layr0-core@[0-9a-f]{40}[[:space:]]+([^ ()[:space:]]+).*/\1/'
}

fail=0
note() { echo "$*"; }
err()  { echo "::error::$*"; fail=$((fail + 1)); }

# ───────────────────────── config validation ─────────────────────────
check_config() {
  local line path proofs um pf proofpath p
  while IFS='|' read -r path proofs um; do
    [ -z "$path" ] && continue
    # surface file must exist in the code repo
    if [ ! -f "$REPO_ROOT/$path" ]; then err "manifest surface missing on disk: $path"; fi
    if [ -n "$um" ]; then
      # unmodeled: must have empty proofs
      if [ -n "$proofs" ]; then err "surface '$path' is unmodeled ($um) but lists proofs: $proofs"; fi
      continue
    fi
    if [ -z "$proofs" ]; then err "surface '$path' has neither proofs nor unmodeled"; continue; fi
    [ -z "$PROOFS_DIR" ] && continue   # manifest-only mode (no infra checkout)
    # each listed proof exists and carries a stamp for this path
    local IFS_save="$IFS"; IFS=','
    for p in $proofs; do
      pf="$PROOFS_DIR/$p"
      if [ ! -f "$pf" ]; then err "surface '$path' lists proof '$p' but $pf does not exist"; continue; fi
      if [ -z "$(stamp_shas_for "$pf" "$path")" ]; then
        err "proof '$p' is mapped to '$path' in the manifest but carries no '-- models: layr0-core@<sha> $path' stamp"
      fi
    done
    IFS="$IFS_save"
  done <<EOF
$(parse_manifest)
EOF

  # reverse direction: every stamp in every proof file must be in the manifest
  if [ -n "$PROOFS_DIR" ]; then
    local sp
    for pf in "$PROOFS_DIR"/*.lean; do
      [ -f "$pf" ] || continue
      while IFS= read -r sp; do
        [ -z "$sp" ] && continue
        if ! parse_manifest | cut -d'|' -f1 | grep -qxF "$sp"; then
          err "$(basename "$pf") stamps '$sp' but that path is not a manifest surface"
        fi
      done <<EOF
$(stamp_paths_in "$pf")
EOF
    done
  fi
}

# ───────────────────────── trailer parsing ─────────────────────────
# echoes: "tracked <id>" | "none" | "covered" | "" (none found)
parse_trailer() {
  printf '%s\n' "$TRAILER" | grep -E -i '^[[:space:]]*Proof-Drift:' | tail -1 \
    | sed -E 's/^[[:space:]]*[Pp]roof-[Dd]rift:[[:space:]]*//' \
    | awk '{ if ($1=="tracked") print "tracked " $2; else if ($1=="none"||$1=="none") print "none"; else if ($1=="covered") print "covered"; else print $1 }'
}

# ───────────────────────── drift detection ─────────────────────────
detect_drift() {
  [ -n "$BASE" ] && [ -n "$HEAD" ] || { echo "::error::proof-drift: --base and --head required" >&2; exit 2; }
  [ -n "$PROOFS_DIR" ] || { echo "::error::proof-drift: --proofs-dir required for detection" >&2; exit 2; }

  local changed drifted=0 unknown=0
  changed="$(git -C "$REPO_ROOT" diff --name-only "$BASE...$HEAD" 2>/dev/null)"
  [ -z "$changed" ] && { note "proof-drift: no changed files"; return 0; }

  # build manifest lookup once into a temp file: path<TAB>proofs<TAB>um
  local mtab; mtab="$(parse_manifest)"

  local f
  while IFS= read -r f; do
    [ -z "$f" ] && continue
    # is f a manifest surface?
    local row; row="$(printf '%s\n' "$mtab" | awk -F'|' -v p="$f" '$1==p{print; exit}')"
    if [ -z "$row" ]; then
      # not in manifest — is it in a security area? then unknown-surface FAIL
      if printf '%s' "$f" | grep -qE "$SECURITY_GLOBS"; then
        err "unknown security surface changed but absent from manifest: $f (add it to .github/proof-coverage.toml)"
        unknown=$((unknown + 1))
      fi
      continue
    fi
    local proofs um; proofs="$(printf '%s' "$row" | cut -d'|' -f2)"; um="$(printf '%s' "$row" | cut -d'|' -f3)"
    if [ -n "$um" ]; then
      note "::group::drift: $f"
      note "  surface is UNMODELED ($um) and changed — requires acknowledgment"
      note "::endgroup::"
      drifted=$((drifted + 1)); continue
    fi
    # check each proof's stamp sha vs the changed file
    local IFS_save="$IFS"; IFS=','; local p; for p in $proofs; do
      local pf="$PROOFS_DIR/$p"
      local shas; shas="$(stamp_shas_for "$pf" "$f")"
      if [ -z "$shas" ]; then err "proof '$p' has no stamp for changed surface '$f'"; continue; fi
      local s; for s in $shas; do
        if ! git -C "$REPO_ROOT" cat-file -e "${s}^{commit}" 2>/dev/null; then
          err "stamp SHA $s (proof $p, surface $f) is unreachable — stamp against a merged main commit"
          drifted=$((drifted + 1)); continue
        fi
        if ! git -C "$REPO_ROOT" diff --quiet "$s" "$HEAD" -- "$f" 2>/dev/null; then
          note "::group::drift: $f"
          note "  changed since proof '$p' stamp $s"
          note "::endgroup::"
          drifted=$((drifted + 1))
        fi
      done
    done; IFS="$IFS_save"
  done <<EOF
$changed
EOF

  if [ "$drifted" -eq 0 ] && [ "$unknown" -eq 0 ] && [ "$fail" -eq 0 ]; then
    note "proof-drift: no drift across changed security surfaces ✓"
    return 0
  fi

  # drift/unknown present — consult the acknowledgment trailer
  local ack; ack="$(parse_trailer)"
  case "$ack" in
    tracked\ *) note "proof-drift: $drifted drifted / $unknown unknown — acknowledged: $ack (debt tracked)"; return 0 ;;
    none)       note "proof-drift: $drifted drifted — acknowledged Proof-Drift: none (rationale on PR)"; return 0 ;;
    covered)
      if [ "$drifted" -eq 0 ] && [ "$unknown" -eq 0 ]; then note "proof-drift: covered — re-verified zero drift ✓"; return 0
      else err "Proof-Drift: covered but $drifted drift / $unknown unknown remain (cannot bypass real drift)"; fi ;;
    *) err "$drifted drifted / $unknown unknown security surface(s) without a Proof-Drift: trailer (tracked <issue> | none (<why>) | covered)" ;;
  esac
}

# ───────────────────────── main ─────────────────────────
if [ "$CHECK_CONFIG" -eq 1 ]; then
  check_config
  if [ "$fail" -eq 0 ]; then echo "proof-drift --check-config: OK"; exit 0; fi
  echo "proof-drift --check-config: $fail problem(s)"; exit 1
fi

detect_drift
if [ "$fail" -ne 0 ]; then
  if [ "$MODE" = "enforce" ]; then echo "proof-drift: FAIL ($fail) [enforce]"; exit 1; fi
  echo "proof-drift: would FAIL ($fail) [warn — not blocking]"; exit 0
fi
echo "proof-drift: PASS [$MODE]"
exit 0
