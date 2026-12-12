#!/usr/bin/env bash
# record-demo.sh — U7 / GHST-979: film the reference-agent E2E flow, for real.
#
# Records (asciinema) a two-pane tmux session running the ACTUAL binary
# against the LIVE relay + directory: left pane = responder (server mode),
# right pane = initiator dialing the responder's DID. No mockups, no staged
# output — the recording is a real register → discover → session → send →
# recv round trip, so the cast reflects live protocol behavior and real
# stage timings rather than staged output.
#
# The differentiating property on screen: the responder narrates
# "decrypted inbound message … echoing" while the relay carries only AEAD
# ciphertext (the initiator's final JSON line shows the full stage timing).
#
# Identity: two allowlisted staging identities, injected via env
# (LAYR0_DEMO_RESPONDER_SEED / LAYR0_DEMO_INITIATOR_SEED, base64-encoded
# 32-byte Ed25519 seeds supplied via environment variables).
# Seed handling on the CAST: the send-keys lines transmit the literal string
# `$LAYR0_DEMO_*_SEED` (double-escaped in the heredoc) so the PANE's shell
# expands it from its inherited env at run time, rather than the parent shell
# expanding it into the typed text. The load-bearing guarantee is NOT the
# escaping argument — it is `cast_reject_reason()` below (check 1, "seed-leak"),
# which rejects any take whose cast bytes contain either seed value (grep -F on
# the raw file). Scope: this is about what the recording contains, nothing more.
#
# Usage:
#   LAYR0_DEMO_RESPONDER_SEED=... LAYR0_DEMO_INITIATOR_SEED=... \
#     scripts/demo/record-demo.sh [out.cast]
#   (omit asciinema by setting DEMO_NO_RECORD=1 — runs the flow only)
set -euo pipefail

OUT="${1:-demo/layr0-reference-agent.cast}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN="$ROOT/target/release/reference-agent"
SESSION="layr0-demo"

[ -n "${LAYR0_DEMO_RESPONDER_SEED:-}" ] || { echo "LAYR0_DEMO_RESPONDER_SEED unset" >&2; exit 2; }
[ -n "${LAYR0_DEMO_INITIATOR_SEED:-}" ] || { echo "LAYR0_DEMO_INITIATOR_SEED unset" >&2; exit 2; }
command -v tmux >/dev/null || { echo "tmux required" >&2; exit 2; }
[ -x "$BIN" ] || { echo "build first: cargo build --release -p reference-agent" >&2; exit 2; }

# The scripted scene, replayed inside tmux. Both panes shell out to the
# real binary; the responder's DID is parsed live from its own stderr.
SCENE="$ROOT/scripts/demo/.scene.sh"
cat > "$SCENE" <<SCENE_EOF
#!/usr/bin/env bash
set -u
# Neutral, operator-agnostic prompt for BOTH panes — the demo is on a
# pseudonymity product; the real \$USER@\$HOST and \$HOME build path must not
# appear on the public cast (a visual review of take 3 caught them). Force a
# clean PS1 and cd to the repo dir referenced by name only.
tmux new-session -d -s $SESSION -x 210 -y 50 "PS1='layr0-demo\$ ' bash --norc --noprofile"
tmux set -t $SESSION status off
# Keep the scripted 210x50 geometry even when a smaller/zero-size client
# attaches (the asciinema recorder attaches from a bare PTY).
tmux set -t $SESSION window-size manual
tmux split-window -h -t $SESSION "PS1='layr0-demo\$ ' bash --norc --noprofile"

# Invoke the binary by a repo-relative name (no absolute \$HOME path on screen).
tmux send-keys -t $SESSION.0 "cd $(dirname "$BIN")" C-m
tmux send-keys -t $SESSION.1 "cd $(dirname "$BIN")" C-m
BINCMD=./$(basename "$BIN")
tmux send-keys -t $SESSION.0 'clear; echo "─── agent A (responder) — real binary, live relay.layr0.dev ───"' C-m
tmux send-keys -t $SESSION.1 'clear; echo "─── agent B (initiator) ───"' C-m
sleep 1
tmux send-keys -t $SESSION.0 "LAYR0_IDENTITY_B64=\"\\\$LAYR0_DEMO_RESPONDER_SEED\" \$BINCMD 2>&1 | tee /tmp/layr0-demo-responder.log" C-m
# wait for the responder to register + announce its DID
for i in \$(seq 1 30); do
  RDID=\$(grep -o 'listening as did:key:[A-Za-z0-9]*' /tmp/layr0-demo-responder.log 2>/dev/null | awk '{print \$3}')
  [ -n "\$RDID" ] && break; sleep 1
done
[ -n "\${RDID:-}" ] || { tmux kill-session -t $SESSION; exit 1; }
sleep 2
tmux send-keys -t $SESSION.1 "echo '# dial agent A by DID — end-to-end encrypted; the relay sees only AEAD ciphertext'" C-m
sleep 1
# NOTE the extra escape: the pane must receive the literal string
# \$LAYR0_DEMO_INITIATOR_SEED (expanded by the PANE's shell from its
# inherited env), never the expanded value — a value expanded here would be
# TYPED into the pane and recorded into the cast. (Caught by the seed-leak
# check on the first take.)
tmux send-keys -t $SESSION.1 "LAYR0_IDENTITY_B64=\"\\\$LAYR0_DEMO_INITIATOR_SEED\" \$BINCMD --peer \$RDID" C-m
# Wait for the initiator's final JSON verdict to actually render in the pane
# (fixed sleeps make take-roulette: a slow session cut the JSON off take 2).
for i in \$(seq 1 45); do
  tmux capture-pane -p -t $SESSION.1 2>/dev/null | grep -q '"ok":' && break
  sleep 1
done
sleep 3
tmux send-keys -t $SESSION.1 "echo '# round trip complete: register → discover → session → send → recv'" C-m
sleep 4
tmux kill-session -t $SESSION 2>/dev/null || true
SCENE_EOF
chmod +x "$SCENE"

# Take gate — two checks, applied in order; the FIRST to fail rejects the take
# and prints its own distinct reason (via cast_reject_reason), so a rejection
# always names which check tripped:
#   1. seed-leak — neither seed value may appear anywhere in the cast bytes.
#      The load-bearing safety property, enforced HERE: the seed values are
#      passed in via env, so the script greps the raw file for them (a
#      shallower-escape regression on an early take leaked a seed and was
#      rejected exactly this way). Rejection reason: "seed-leak".
#   2. round-trip — the staging exchange has a known intermittent flake ("peer
#      not found for receiver index" — session-state collision when the fixed
#      staging identities are reused back-to-back; seen on the CI e2e job too).
#      A cast of a FAILED run is worse than no demo, so a take is kept only if
#      its reassembled output shows the initiator's final {"ok":true,...} and
#      no failure marker. Rejection reason: "flaked-round-trip".
# cast_reject_reason echoes the specific reason and returns 1; empty stdout +
# return 0 means the take passed both.
cast_reject_reason() {
  # Check 1 — seed leak (fixed-string grep of the raw bytes).
  for _s in "${LAYR0_DEMO_RESPONDER_SEED:-}" "${LAYR0_DEMO_INITIATOR_SEED:-}"; do
    if [ -n "$_s" ] && grep -qF -- "$_s" "$1"; then echo "seed-leak"; return 1; fi
  done
  # Check 2 — round-trip success: reassemble every terminal-output ("o") event
  # payload and inspect the decoded stream (the JSON verdict is chunked across
  # frames, so a naive line grep misses it — caught on an early take).
  cast_ok() { python3 - "$1" <<'PY'
import json, sys
try:
    txt = "".join(
        ev[2] for ev in (json.loads(l) for l in open(sys.argv[1]) if l.startswith("["))
        if len(ev) >= 3 and ev[1] == "o"
    )
except Exception:
    sys.exit(2)
ok  = '"ok":true' in txt
bad = ('"ok":false' in txt) or ('peer not found' in txt) or ('auth failed' in txt)
sys.exit(0 if (ok and not bad) else 1)
PY
  }
  cast_ok "$1" || { echo "flaked-round-trip"; return 1; }
  return 0
}

mkdir -p "$(dirname "$OUT")"
ATTEMPTS="${DEMO_MAX_ATTEMPTS:-5}"
n=0
while :; do
  n=$((n+1))
  rm -f /tmp/layr0-demo-responder.log
  if [ "${DEMO_NO_RECORD:-0}" = "1" ]; then
    bash "$SCENE"
    break   # dry-run: no cast to gate
  fi
  command -v asciinema >/dev/null || { echo "asciinema required (brew install asciinema)" >&2; exit 2; }
  bash "$SCENE" &
  SCENE_PID=$!
  sleep 2
  asciinema rec --overwrite --window-size 210x50 -c "tmux attach -t $SESSION" "$OUT" || true
  wait "$SCENE_PID" 2>/dev/null || true
  if reason=$(cast_reject_reason "$OUT"); then
    echo "take $n: clean (passed seed-leak + round-trip checks)"
    break
  fi
  if [ "$n" -ge "$ATTEMPTS" ]; then
    echo "FAILED: $ATTEMPTS takes all rejected (last reason: ${reason:-unknown}); not keeping a bad cast" >&2
    rm -f "$SCENE"; exit 1
  fi
  echo "take $n: rejected — reason=${reason:-unknown} — re-recording ($((n+1))/$ATTEMPTS)" >&2
  sleep 3   # let the responder's relay session settle before reusing identities
done
rm -f "$SCENE"
echo "done. cast: $OUT"
