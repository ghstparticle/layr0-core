# orca-wake

Wakes an Orca bot or session via `orca orchestration send` when encrypted Layr0 mail arrives from a peer pinned in `<state_dir>/policy.toml`.

**See [`docs/adapters/orca.md`](../../docs/adapters/orca.md)** for the full setup guide: wiring `layr0 mcp --state-dir` with `orca bot tools add`, `policy.toml` peer pinning, peer aliases (`layr0 alias`), and LaunchAgent / systemd watcher templates.

## Run it

One portable Python file, standard library only (`tomllib` on Python 3.11+, stdlib TOML fallback on Python 3.9/3.10), macOS or Linux. Requires `layr0`, a running `layr0 agent`, and the `orca` CLI.

```sh
# Check once and exit
python3 layr0-orca-wake.py --to <bot-address> --state-dir ~/.config/layr0 --once

# Run continuously (wakes at most once per cooldown)
python3 layr0-orca-wake.py --to <bot-address> --state-dir ~/.config/layr0 --cooldown 60
```

| Option | Default | Notes |
|---|---|---|
| `--to ADDRESS` | `$ORCA_WAKE_TARGET` | Required. Orca bot address or session handle (`orca bot list`). |
| `--from LABEL` | `layr0-orca-wake` | Sender label passed to `orca orchestration send --from`. |
| `--state-dir PATH` | `$LAYR0_STATE_DIR` / `~/.config/layr0` | Directory holding `policy.toml` and `agent.sock`. |
| `--socket PATH` | `$LAYR0_AGENT_SOCKET` / `<state-dir>/agent.sock` | Explicit `layr0 agent` Unix socket. |
| `--state-file PATH` | `~/.local/state/layr0-orca-wake/state.json` | Persists `seq`, cooldown, and `daemon_id`. Use one per watcher. |
| `--cooldown SECS` | `60` | Shortest time between wakes. |
| `--cmd-timeout SECS` | `30` | Timeout for `orca orchestration send`. |
| `--ipc-token-file PATH` | `$LAYR0_IPC_TOKEN` / `$LAYR0_IPC_TOKEN_FILE` | For a profile with `ipc_auth = "token"`. Passed to `layr0` in its environment, never to `orca`. |
| `--config PATH` | off | Watch every profile in this file, in one process. Only `--once` may be used with it. See [the guide](../../docs/adapters/orca.md#several-bots-in-one-watcher). |
| `--once` | off | Check once, wake if new allowed mail is waiting, and exit. |

| Environment | Notes |
|---|---|
| `LAYR0_BIN` | Path to `layr0` if not on `PATH`. |
| `ORCA_BIN` | Path to `orca` if not on `PATH`. |
| `LAYR0_WAKE_ALLOW_UNPINNED` | Set to `1` only for temporary bootstrap with `peer_mode = "open"`. It does not override an empty allowlist, and malformed `policy.toml` always fails closed. |

## Security guarantees

- **Zero peer text or DIDs in wakes:** The watcher calls `layr0 wait --peek --json` and sends only a message count and fixed instructions — never message text and never sender DIDs.
- **Explicit reply routing:** The wake body instructs the bot **not** to call `orca orchestration reply` (which would reply to the local watcher) and instead to read with `layr0_receive` / `layr0 wait` and reply with `layr0_send` / `layr0 send`.
- **Fail-closed `peer_mode` gate:** With `peer_mode = "allowlist"`, only DIDs in `allowed_peers` wake the bot, and an empty list wakes it for nobody. With `peer_mode = "open"`, nothing wakes it unless `LAYR0_WAKE_ALLOW_UNPINNED=1`. A malformed `policy.toml`, an unknown `peer_mode`, or `"open"` next to a non-empty `allowed_peers` is an error and never wakes it.
- **Leases:** a peer whose lease in `peer_leases` ended with `on_expiry = "deny"` never wakes the bot. [`policy_vectors.json`](policy_vectors.json) holds cases that the daemon's tests and this script's tests both run.
- **Restart-safe `seq` tracking:** Persists `daemon_id` (preferring `daemon_boot_id` from `layr0 wait --peek --json`, falling back to `agent.sock` `st_dev:st_ino:st_ctime_ns`) and resets `seq=0` on daemon restart or socket drop so a post-restart `seq=1` message is never missed.

## Test it

```sh
python3 examples/orca-wake/test_orca_wake.py
python3 -m unittest discover -s examples/orca-wake
```
