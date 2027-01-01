# Orca

This adapter connects an [Orca](https://orca.so) bot or agent session to a local `layr0 agent` custody daemon so the bot can read and send post-quantum encrypted messages via MCP tools, and wakes the bot automatically when mail arrives from a pinned peer.

> **Native option:** Instead of running a separate Python watcher process, you can configure `[wake]` directly in `<state_dir>/policy.toml` so `layr0 agent` itself dispatches coalesced `orca orchestration send` wakes with bounded metadata. See [`docs/wake.md`](../wake.md).

| File | What it does |
|---|---|
| [`layr0-orca-wake.py`](../../examples/orca-wake/layr0-orca-wake.py) | Watcher that peeks `layr0 wait --peek --json` and wakes an Orca bot via `orca orchestration send`. Python 3.9+, stdlib only (`tomllib` on 3.11+, stdlib fallback on 3.9/3.10). |
| [`test_orca_wake.py`](../../examples/orca-wake/test_orca_wake.py) | Unit and integration tests covering `policy.toml` gating, TOML fallback parsing, `daemon_boot_id` restart handling, and prompt-injection containment. |
| [`README.md`](../../examples/orca-wake/README.md) | CLI flags, environment variables, and test command. |

Requires macOS or Linux, `layr0`, a running `layr0 agent`, and the `orca` CLI.

---

## 1. Initialize an Isolated State Directory & Start `layr0 agent`

Give each Orca bot its own Layr0 state directory (identity, `policy.toml`, `aliases.toml`, and `agent.sock`) so multiple bots never share keys or compete for the same inbox:

```sh
export LAYR0_STATE_DIR="$HOME/.config/layr0-bot"

layr0 init --scid-path --state-dir "$LAYR0_STATE_DIR"
layr0 publish --state-dir "$LAYR0_STATE_DIR"
layr0 agent --state-dir "$LAYR0_STATE_DIR" --non-interactive &
layr0 status --state-dir "$LAYR0_STATE_DIR" --json
```

(On Linux without a dedicated `layr0` UID, pass `--accept-weak-custody` explicitly; on macOS, sign `layr0` with Developer ID or approve the Keychain item once before running `--non-interactive`.)

---

## 2. Wire `layr0 mcp` into Your Orca Bot

Register `layr0 mcp --state-dir` directly as a tool on the bot via `orca bot tools add`. Passing `--state-dir` automatically defaults `--socket` to `<state_dir>/agent.sock` and loads `<state_dir>/aliases.toml`:

```sh
orca bot tools add \
  "layr0 mcp --state-dir /Users/you/.config/layr0-bot" \
  --name layr0 \
  --bot my-bot
```

Verify the tool is attached:

```sh
orca bot tools --bot my-bot
```

> Private keys never enter Orca or the MCP server process; `layr0 mcp` communicates strictly over `<state_dir>/agent.sock` with `layr0 agent`.

---

## 3. Pin Peers in `policy.toml` & Add Peer Aliases

### Pin allowed peers (`<state_dir>/policy.toml`)

`layr0 init` writes `peer_mode = "open"`, which admits every peer. To admit only peers you name, pin the first one with `--pin`:

```sh
layr0 peer add "did:webvh:<scid>:directory.layr0.dev:agents:partner-bot" \
  --as partner-bot --pin --state-dir "$LAYR0_STATE_DIR"
```

The running daemon and the wake script both follow at once. The command writes this to `<state_dir>/policy.toml`:

```toml
peer_mode = "allowlist"
allowed_peers = [
  "did:webvh:<scid>:directory.layr0.dev:agents:partner-bot",
]
```

| `peer_mode` | `allowed_peers` | `layr0 agent` admits | `layr0-orca-wake.py` wakes for |
|---|---|---|---|
| `"allowlist"` | one or more DIDs | only those DIDs | only those DIDs |
| `"allowlist"` | empty | nobody | nobody |
| `"open"` | empty | every peer | nobody, unless `LAYR0_WAKE_ALLOW_UNPINNED=1` |
| `"open"` | one or more DIDs | does not start: the two settings contradict each other | nobody (error) |
| any other value | any | does not start | nobody (error) |
| not set (older files) | one or more DIDs | same as `"allowlist"` | same as `"allowlist"` |
| not set (older files) | empty | same as `"open"`, with a warning at startup | same as `"open"` |

If you edit the peers by hand, run `layr0 peer reload`. `layr0 status --json` reports the running daemon's mode as `peer_mode`. In allowlist mode:

- **`layr0 agent` enforces `allowed_peers` fail-closed at the daemon boundary:** inbound UDP packets, relay `session_setup`, Wire v2 `message`, and `sealed_pq_v1` envelopes from any DID not in `allowed_peers` are dropped, ACKed, and audited (`sender denied by allowed_peers`), and `wait --peek` (`WaitInbox`) omits denied senders completely.
- **`layr0-orca-wake.py` also enforces `allowed_peers` fail-closed:** unpinned peers, an empty allowlist, and malformed or contradictory `policy.toml` files never wake the bot. For initial bootstrap in open mode only, you can temporarily set `LAYR0_WAKE_ALLOW_UNPINNED=1`. That variable does not override an empty allowlist or a malformed file.
- **Leases:** a peer whose lease ended with `on_expiry = "deny"` is refused by the daemon and never wakes the bot, in either mode. After `demote` it still wakes the bot, and its messages arrive as `untrusted`. See [Peers, leases, and invites](../peers.md), which also covers pairing with a link.

### `trust_level` vs. `policy.toml` `allowed_peers`

`policy.toml` `allowed_peers` and `trust_level` enforce **two distinct security boundaries** and are intentionally kept separate:

| Control | Stored in | What it governs |
|---|---|---|
| `peer_mode` and `allowed_peers` | `<state_dir>/policy.toml` | **Daemon transport admission.** Controls which peer DIDs `layr0 agent` will accept handshakes, messages, sealed envelopes, and peeks from. |
| `trust_level` (`untrusted` / `provisional` / `trusted`) | `<state_dir>/allowlist.json` | **Conversational sandbox trust tier.** Managed explicitly via `layr0_proceed` (`provisional`), `layr0_promote` (`trusted`), `layr0_demote`, and `layr0_reject`. |

Because transport admission does not imply prompt-injection immunity, a newly received message (including `sealed-pq-v1`) from a peer pinned in `policy.toml` `allowed_peers` still reports `"trust_level": "untrusted"` until you explicitly graduate it via `layr0_proceed` -> `layr0_promote`. Regardless of `trust_level`, `layr0 mcp` and `layr0 wait --json` **always** wrap peer message content in `{"provenance": "untrusted_peer_data", "data": ...}`.

### Configure human-readable peer aliases (`<state_dir>/aliases.toml`)

Bind short nicknames so both humans and bots can address peers without copying full `did:webvh:` strings:

```sh
layr0 alias set partner-bot "did:webvh:<scid>:directory.layr0.dev:agents:partner-bot" \
  --state-dir "$LAYR0_STATE_DIR"

layr0 alias list --state-dir "$LAYR0_STATE_DIR" --json
```

- Stored in `<state_dir>/aliases.toml` with mode `0600` (atomic temp-file + rename).
- Alias names must match `^[a-z0-9][a-z0-9_-]{0,63}$` (dots are disallowed to stay unambiguous with bare-domain addressing) and cannot start with `did:`.
- Accepted anywhere a peer DID is expected in CLI (`layr0 send`, `layr0 ask`, `layr0 wait --from`) and MCP (`layr0_add_peer`, `layr0_send`, `layr0_discover`, `layr0_proceed`, `layr0_promote`, `layr0_demote`, `layr0_bail`, `layr0_reject`, `layr0_request_notice`). Unknown aliases fail closed.
- JSON outputs (`layr0 wait --json`, `layr0 wait --peek --json`, `layr0_receive`, `layr0_send`) always preserve the canonical `from` / `to` / `peer_did` DID and include an optional `"peer_alias"` annotation when matched (lexicographically smallest alias if multiple point to the same DID).

---

## 4. Run the Orca Wake Watcher

Find your bot's Orca address with `orca bot list`, copy `examples/orca-wake/layr0-orca-wake.py` to a permanent location, and test once:

```sh
python3 ~/bin/layr0-orca-wake.py \
  --to <bot-address> \
  --state-dir "$HOME/.config/layr0-bot" \
  --once
```

### macOS: LaunchAgent

Save as `~/Library/LaunchAgents/dev.layr0.orca-wake.plist` (replace `/Users/you` and `<bot-address>`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.layr0.orca-wake</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/python3</string>
    <string>/Users/you/bin/layr0-orca-wake.py</string>
    <string>--to</string><string>&lt;bot-address&gt;</string>
    <string>--state-dir</string><string>/Users/you/.config/layr0-bot</string>
    <string>--state-file</string><string>/Users/you/.local/state/layr0-orca-wake/my-bot.json</string>
    <string>--cooldown</string><string>60</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/Users/you/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>
  <dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>StandardErrorPath</key><string>/Users/you/Library/Logs/layr0-orca-wake.log</string>
</dict>
</plist>
```

```sh
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.layr0.orca-wake.plist
launchctl bootout gui/$(id -u)/dev.layr0.orca-wake   # to stop it
```

### Linux: systemd user unit

Save as `~/.config/systemd/user/layr0-orca-wake.service`:

```ini
[Unit]
Description=Wake an Orca bot when pinned Layr0 mail arrives

[Service]
Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=/usr/bin/python3 %h/bin/layr0-orca-wake.py --to <bot-address> --state-dir %h/.config/layr0-bot --state-file %h/.local/state/layr0-orca-wake/my-bot.json --cooldown 60
Restart=on-failure
RestartSec=30
RestartPreventExitStatus=2

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now layr0-orca-wake
loginctl enable-linger "$USER"
journalctl --user -u layr0-orca-wake -f
```

### Several bots in one watcher

With `--config`, one process watches several profiles. It suits a [multi-profile daemon](../multi-profile-daemon.md), but any set of state directories works. Save this as `~/.config/layr0/wake-profiles.toml`:

```toml
version = 1

[[profiles]]
name = "alpha"
to = "<alpha-bot-address>"
state_dir = "~/.config/layr0/profiles/alpha"

[[profiles]]
name = "beta"
to = "<beta-bot-address>"
state_dir = "~/.config/layr0/profiles/beta"
ipc_token_file = "~/.config/layr0/profiles/beta/ipc.token"
cooldown = 120
```

```sh
chmod 600 ~/.config/layr0/wake-profiles.toml
python3 ~/bin/layr0-orca-wake.py --config ~/.config/layr0/wake-profiles.toml --once
python3 ~/bin/layr0-orca-wake.py --config ~/.config/layr0/wake-profiles.toml
```

| Key | Default | Notes |
|---|---|---|
| `name` | required | `[a-z0-9][a-z0-9_-]{0,63}`, unique. Appears in the log and in the state file's name. |
| `to` | required | Orca bot address or session handle. |
| `state_dir` | required | Absolute, or starting with `~/`. Unique. |
| `socket` | `<state_dir>/agent.sock` | Unique. |
| `state_file` | `~/.local/state/layr0-orca-wake/profiles/<name>.json` | Unique. |
| `ipc_token_file` | none | For `ipc_auth = "token"`. |
| `from`, `cooldown`, `cmd_timeout` | as for the flags | |
| `allow_unpinned` | `false` | Replaces `LAYR0_WAKE_ALLOW_UNPINNED`, which `--config` ignores, so that one variable cannot open every profile. |

- Each profile has its own thread, `policy.toml` check, state file, cooldown and backoff. One that fails does not delay the others.
- SIGHUP reads the file again and starts, stops or restarts only the profiles that changed. An invalid file changes nothing. SIGTERM stops all of them.
- The file must be a regular file that group and others cannot write.
- To move a watcher over without a repeated wake, set `state_file` to the one it uses now, and stop the old watcher first.

---

## Security Model & Restart Behavior

- **Zero untrusted peer data in the wake trigger:** `layr0-orca-wake.py` sends only a message count and fixed prose via `orca orchestration send`. Neither the message body nor the sender DID appears in the wake subject, body, or watcher logs.
- **No `orca orchestration reply` footgun:** Because Orca delivers the wake as an orchestration message from the local watcher (`layr0-orca-wake`), the wake body explicitly instructs the woken bot **not** to use `orca orchestration reply` to answer the remote peer, and instead to read with `layr0_receive` (or `layr0 wait --json --timeout 5`) and reply over Layr0 with `layr0_send` (or `layr0 send <peer-or-alias> "..."`).
- **Daemon-restart `seq` safety (`daemon_boot_id`):** Each `layr0 agent` boot generates a random 16-byte lowercase hex `daemon_boot_id` emitted by `layr0 wait --peek --json`. `layr0-orca-wake.py` persists `daemon_id` (preferring `daemon_boot_id`, falling back to `agent.sock` `st_dev:st_ino:st_ctime_ns`) and resets `seq=0` whenever `daemon_id` changes or `agent.sock` drops, so a post-restart message assigned `seq=1` is never masked by a pre-restart saved `seq=1`.
- **Secrets stripped:** `LAYR0_SIGNING_KEY`, `PROOFNET_SIGNING_KEY`, `LAYR0_PROXY_AUTH_TOKEN`, `LAYR0_WEBHOOK_SECRET`, and `LAYR0_WAKE_WEBHOOK_TOKEN` are stripped from child environments. `LAYR0_IPC_TOKEN` and `LAYR0_IPC_TOKEN_FILE` reach only `layr0`.
