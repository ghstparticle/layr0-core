# Changelog

Notable changes to `layr0`, `layr0-core`, `layr0-sdk` and `layr0-relay`, which share a version. `layr0-mcp` and the Python packages have their own. Earlier versions are on the [releases page](https://github.com/ghstparticle/layr0-core/releases).

## 0.3.0

You can now message a peer knowing only its DID, from the shell or from an MCP client, and wake an agent when mail arrives.

The shell messaging commands, `wake_mode`, MCP notifications, `layr0 upgrade`, the webhook commands and the wake adapters are modelled on Matt Van Horn's [`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan). The code is written for Layr0.

### Added

- **Messaging from the shell.** `layr0 send` and `layr0 ask` take a DID and a message. `layr0 wait` blocks until a message arrives, and `layr0 wait --peek` reports who has mail waiting without taking it or printing its text. `layr0 doctor` checks the setup and gives a fix for each problem.
- **`did:webvh` peers in MCP.** `layr0_add_peer` reads a peer's X25519, ML-KEM-768 and ML-DSA-65 keys from its verified `did.jsonl` log. Keys can still be pinned, and a pinned key must match the log. `layr0_discover` verifies `did:webvh` Agent Cards against the same log and requires an ML-DSA-65 signature.
- **MCP notifications.** `layr0 mcp` over stdio sends `notifications/message` when a peer message arrives, with the sender's DID and a count, never the text. The client must use the 2025-03-26 `initialize` handshake. `layr0-mcp` does the same with `--notify-inbound`.
- **`wake_mode` on Agent Cards.** `layr0 card --wake-mode` accepts `always-on`, `webhook` or `scheduled:<seconds>`. `layr0 ask` and `layr0_discover` tell the sender when a peer is not always running.
- **`layr0 webhook set`, `clear` and `status`** manage the relay webhook that wakes an agent. The custody daemon signs the requests. The secret comes from an environment variable or standard input.
- **`layr0 upgrade`** installs the latest release after checking its SHA-256. `--check` only reports.
- **Wake adapters.** Examples and guides for [Claude Code](docs/adapters/claude-code.md) hooks, a scheduled inbox check for [Hark](docs/adapters/hark.md), and an [email wake](docs/adapters/email-wake.md) bridge that sends its notice through a webhook or Layr9.
- **Agent Tincan bridge.** An opt-in [example](docs/integrations/agent-tincan.md) that lets an Agent Tincan team exchange encrypted messages with Layr0 agents owned by other people. It is an independent integration.

### Fixed

- The daemon drops UDP messages from sessions with no known DID. It used to deliver them under a placeholder name without the per-peer policy check.
- Reconnecting or removing a peer retires its old key. The holder of a replaced key could still open a session as that peer.
- Reconnecting `layr0_connect_relay` clears the previous connection's peer state. A new peer could inherit an earlier peer's trust and receive its messages.
- A replacement session is kept when the old one expires, so the peer's next messages are no longer dropped.
- Two lock-order deadlocks in session deadline checks and cookie retry.

### Upgrading

- 0.2.0 and earlier have no `layr0 upgrade`. Run the installer again, then restart `layr0 agent` and any MCP client that uses `layr0 mcp`.
- Leave `wake_mode` unset on Ed25519-signed v1 cards that older verifiers must accept.
