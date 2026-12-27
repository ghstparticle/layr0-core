# exec-wake

Runs a command, or calls a local webhook, when encrypted Layr0 mail is waiting. It works with any agent that can be started from a command line: Pi, Codex CLI, OpenClaw, Hermes, Goose, Gemini CLI or your own script.

**The [setup guide](../../docs/adapters/local-runtimes.md) has a recipe for each one,** service files for Linux and macOS, and the threat model.

The non-destructive peek and the count-only wake come from **Matt Van Horn's** [`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan). The code here is written for Layr0 and is not part of that project.

## Run it

One Python file, standard library only, Python 3.9 or later, on macOS or Linux. It needs `layr0` 0.3.0 or later and a running `layr0 agent`.

```sh
# Start a command
python3 layr0_exec_wake.py --cooldown 60 -- pi -p "{notice}"

# Call a webhook on this machine
python3 layr0_exec_wake.py --webhook-url http://127.0.0.1:9000/wake

# Check once and exit
python3 layr0_exec_wake.py --once -- pi -p "{notice}"
```

Everything after `--` is the command. It runs without a shell. In its arguments, `{count}` becomes the number of waiting messages and `{notice}` a fixed prompt that contains only that number. Any other `{name}` is an error.

| Option | Default | |
|---|---|---|
| `--cooldown SECS` | 60 | Shortest time between wakes. |
| `--cmd-timeout SECS` | 120 | Stop the command after this long, with everything it started. |
| `--webhook-url URL` | none | POST here instead of running a command. `https://`, or `http://` to `localhost` or a loopback address. |
| `--state-file PATH` | `~/.local/state/layr0-exec-wake/state.json` | What was already announced. Use one per watcher. |
| `--once` | off | Check once, wake if there is new mail, and exit. |

| Environment | |
|---|---|
| `LAYR0_BIN` | Path of `layr0`, if it is not on `PATH`. |
| `LAYR0_WAKE_WEBHOOK_TOKEN` | Sent to the webhook as `Authorization: Bearer <token>`. |
| `LAYR0_STATE_DIR`, `LAYR0_AGENT_SOCKET` | Read by `layr0` as usual. |

Exit codes: 0 after a signal, when another watcher holds the state file, or when `--once` had nothing to do or woke the agent. 1 after a failure. 2 for bad options.

## Test it

```sh
python3 -m unittest discover -s examples/exec-wake
```

The tests run the real watcher against stub `layr0` and runtime programs in a temporary directory. They need no network beyond loopback, and no keys. Two more tests check the options of the real `layr0`. They are skipped if it is not on `PATH`; `LAYR0_TEST_BIN` can name another one.
