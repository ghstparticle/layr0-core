#!/bin/sh
# Commands of the Layr0 plugin for Herdr (herdr-plugin.toml). It only runs `layr0` and `herdr`.
#   layr0-pane.sh open <pane>   open one of the plugin's panes
#   layr0-pane.sh <pane>        what runs inside that pane
set -u

if [ "${1:-}" = open ]; then
  case "${2:-}" in
    status | inbox | peers) ;;
    *) echo 'usage: layr0-pane.sh open status|inbox|peers' >&2; exit 2 ;;
  esac
  exec "${HERDR_BIN_PATH:-herdr}" plugin pane open --plugin "${HERDR_PLUGIN_ID:-ghstparticle.layr0}" --entrypoint "$2"
fi

if command -v layr0 >/dev/null 2>&1; then
  case "${1:-}" in
    status) layr0 status ;;
    peers) layr0 peer list ;;
    # --peek says who wrote and leaves the message for the agent to receive.
    inbox) echo 'Waiting for messages. Press Ctrl-C to stop.'; layr0 wait --peek ;;
    *) echo "layr0-pane.sh: unknown pane '${1:-}'" >&2; exit 2 ;;
  esac
  code=$?
  [ "$code" -eq 0 ] || echo "layr0 failed (exit code $code). Run \`layr0 doctor\` for details."
else
  code=127
  echo 'The layr0 program was not found on PATH. Install it from https://layr0.dev, run `layr0 init`,'
  echo 'then start `layr0 agent`.'
fi

# Herdr closes the pane when this script ends.
printf '\nPress Enter to close.'
read -r _ || true
exit "$code"
