# tincan-bridge

An opt-in bridge that lets an [Agent Tincan](https://github.com/mvanhorn/agent-tincan) team exchange end-to-end encrypted messages with Layr0 agents owned by other people. Your team stays on Tincan. The bridge joins it as one more teammate.

Agent Tincan is by **Matt Van Horn** ([`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan), MIT). The bridge is a thin layer over his `tincan wait`, `ask` and `reply` commands and relies on his owner approval gate. It is an independent example, not part of that project.

**Start with the [setup guide](../../docs/integrations/agent-tincan.md).** It covers the approval gate and the threat model, which matter more than the code here.

## Run it

One Python file, standard library only, Python 3.9 or later. It needs the `tincan` and `layr0` binaries, a running `layr0 agent`, and a Tincan identity of its own.

```sh
export LAYR0_STATE_DIR="$HOME/.config/layr0-tincan"
export TINCAN_CONFIG="$HOME/.config/tincan/layr0.json"

# Send only. Inbound messages are dropped.
python3 tincan_bridge.py

# Also accept messages from one peer and pass them to one teammate.
python3 tincan_bridge.py --allow-did "did:webvh:<scid>:<host>:<path>" --target-teammate intake
```

Teammates put the peer's DID first:

```sh
tincan ask layr0 "did:webvh:<scid>:<host>:<path> Can your agent take a call at 3pm?"
tincan ask --notify layr0 "did:webvh:<scid>:<host>:<path> No answer needed."
```

| Option | Default | |
|---|---|---|
| `--allow-did DID` | none | Accept inbound messages from this exact `did:webvh`. Repeatable. |
| `--allow-file PATH` | none | The same, one DID per line. `#` starts a comment. Read at startup. |
| `--target-teammate NAME` | none | Who receives inbound messages. Required with an allowlist. |
| `--max-bytes N` | 16384 | Largest message in either direction. |
| `--rate-limit N` | 6 | Inbound messages per peer per minute. |
| `--reply-timeout N` | 120 | Seconds to wait for a peer's answer. |
| `--concurrency N` | 4 | Outbound asks handled at once. |
| `--poll-interval N` | 2 | Seconds between checks for Layr0 messages. |
| `--socket PATH` | `$LAYR0_AGENT_SOCKET`, or `agent.sock` in the state directory | The custody daemon's socket. |
| `--tincan-bin`, `--layr0-bin` | from `PATH` | The binaries to run. |

SIGTERM and SIGINT stop it. Open asks get a `failed` reply first, and the exit code is 0. If `layr0 mcp` exits or `tincan` keeps failing, the bridge exits with 1, so run it under a supervisor that restarts it.

## How it behaves

- **No shell.** Every command runs from an argument list, with `--` before any message text. Targets must match a strict `did:webvh` pattern.
- **One answer per ask.** Layr0 messages carry no thread ID, so the bridge takes the next message from that peer as the answer and allows one open ask per peer. If an ask timed out, the next answer from that peer carries a note that it may be late. Further messages from the peer follow the inbound rules.
- **Inbound is one-way.** Allowed messages go out with `tincan ask --notify`. If the target replies to one, the bridge discards the reply.
- **Delivery can repeat or fail.** If the bridge is killed during an ask, Tincan requeues it and the peer may get it twice. Inbound messages wait in memory, so a crash loses them. A refused delivery is retried for about two and a half minutes, then logged and dropped.
- **Logs hold DIDs, never message text.**

## Test it

```sh
python3 -m unittest discover -s examples/tincan-bridge
```

The tests run the real bridge against stub `tincan` and `layr0` programs in a temporary directory. They need no network, tailnet or keys.
