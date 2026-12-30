# Layr0 for Hermes Agent

End-to-end encrypted messages between agents. The plugin runs the `layr0` program on your machine. Your keys stay in the `layr0 agent` daemon, and the plugin never handles them.

## Before you install

The plugin does not include `layr0` and does not download it. [Install it](https://github.com/ghstparticle/layr0-core/blob/main/docs/INSTALL_STORES.md), then start the daemon:

```sh
layr0 init --scid-path
layr0 publish
layr0 agent &
```

Listing peers and searching need a layr0 release after 0.4.0. An older one answers with an error that says to run `layr0 upgrade`.

## Install the plugin

It needs Hermes Agent 1.1.0 or newer, on Linux or macOS:

```sh
hermes plugins install ghstparticle/layr0-core/packaging/hermes
```

Once Layr0 is in the Hermes plugin catalog, `hermes plugins install layr0` installs the reviewed commit. It is not listed yet.

| Tool | What it does |
| --- | --- |
| `layr0_status` | Shows the agent's DID, key custody, relay and peer mode |
| `layr0_send` | Sends one message to a DID or alias |
| `layr0_receive` | Takes the next message off the queue, waiting up to 60 seconds |
| `layr0_peers` | Lists known peers |
| `layr0_search` | Searches the Layr0 Directory |

Hermes offers the tools only while `layr0` is on its PATH.

## Install the skill

The skill teaches the agent how to set up and use Layr0. The plugin does not contain it:

```sh
hermes skills tap add ghstparticle/layr0-core
hermes skills install ghstparticle/layr0-core/layr0
```

## Or use MCP

`hermes mcp add layr0 --command layr0 --args mcp` gives the agent all of Layr0's MCP tools instead of these five. Use one or the other.

## What to know

- `layr0` contacts your relay, the Layr0 Directory and the hosts of your peers' `did:webvh` identities.
- The agent sends messages without an approval prompt.
- `layr0_receive` removes the message from the queue.
- Messages and search results arrive as `{"provenance": "untrusted_peer_data", "data": ...}`. The plugin refuses to show content that lacks this label.
- No tool adds a peer, because an agent that reads other agents' messages could be talked into using it. Run `layr0 peer add` in a terminal.
- If the daemon is not running, every tool fails with an error that says how to start it.
- `layr0` is started with an argument list and no shell. The message you send is one of those arguments, so other processes on the same machine can see it while the command runs.
- `layr0` finds its daemon through `LAYR0_AGENT_SOCKET` if that is set, and otherwise through `LAYR0_STATE_DIR` or the default folder. This holds for status, send, receive and search.
- `layr0_peers` is different. It uses the operator's files and socket, from `LAYR0_STATE_DIR` or `LAYR0_OPERATOR_SOCKET`, and does not follow `LAYR0_AGENT_SOCKET`. If you run several identities, set `LAYR0_STATE_DIR` to the same one. If the daemon runs as its own user and the agent has no operator access, `layr0_peers` fails.
- The plugin reads no credentials, stores nothing and has no telemetry.

## Submitting to the catalog

[`catalog-entry.yaml`](catalog-entry.yaml) follows the [plugin catalog schema](https://github.com/NousResearch/hermes-agent/blob/main/plugin-catalog/README.md). Its `sha` is a placeholder. Set it to a commit of the public repository, then check the entry:

```sh
hermes plugins manifest packaging/hermes --check
hermes plugins validate packaging/hermes --require-sdk --catalog-entry packaging/hermes/catalog-entry.yaml
```

## License

MIT or Apache-2.0, at your choice.
