# Changelog

Notable changes to `layr0`, `layr0-core`, `layr0-sdk` and `layr0-relay`, which share a version. `layr0-mcp` and the Python packages have their own. Earlier versions are on the [releases page](https://github.com/ghstparticle/layr0-core/releases).

## Unreleased

### Added

- **Developer ID signing and notarization** of the macOS release binary, when the repository has the [five Apple secrets](README.md#signed-releases). A signed binary keeps its Keychain access across `layr0 upgrade`. The first upgrade from an ad-hoc signed version still asks once.
- **`layr0 agent --non-interactive`** exits with an error where macOS would show a Keychain dialog, for LaunchAgents and SSH.
- **PR gating and supply-chain checks** in `.github/`: `@ghstparticle/maintainers` `CODEOWNERS` for workflow, script, and Cargo manifest boundaries, a structured `PULL_REQUEST_TEMPLATE.md` with AI/automation disclosure and `MIT OR Apache-2.0` notice, Conventional Commits PR title linting (`pr-title.yml`), unresolved thread and active `CHANGES_REQUESTED` review gating (`conversation-resolution-check.yml`), and a base-branch-checked-out PR supply-chain diff scanner (`verify-supply-chain.yml`).

### Changed

- Linux x64 GitHub Actions jobs route private repositories (or repositories with `vars.CI_USE_R440 == 'true'`) to ephemeral self-hosted runners while keeping public repositories and non-Linux-x64 release jobs on GitHub-hosted runners.
- Path-gated heavy CI jobs (`Test + Clippy`, `MSRV 1.86.0 (supported)`, `Cross-runtime ML-DSA-65 (Rust <-> workerd)`, `Adapter examples`, and `Fuzz regression gate`) via `scripts/ci-change-scope.sh` so docs and unrelated workflow PRs skip unnecessary Rust builds and 4-shard fuzz runs, skipped redundant post-merge `main` push fuzzing (retaining PR fuzzing, `workflow_dispatch`, and `fuzz-weekly.yml`), folded the 1.84.0 negative MSRV check into `MSRV 1.86.0 (supported)`, enabled `CARGO_INCREMENTAL=0` and PR concurrency cancellation in `ci.yml`, and removed the obsolete first-introduction `git restore` bootstrap fallback from `verify-supply-chain.yml`.

### Fixed

- Two agents that add each other at the same time can both send at once. The side that gave way in the crossed handshake could not send until the other side did, so its `layr0_send` failed if the other agent was idle. The initiator now confirms a crossed session itself. Earlier `layr0` versions accept the confirmation and show nothing. Peers that only answer handshakes, such as the webhook bot, are never sent one.
- An agent that adds a peer late no longer has to wait for the peer's own handshake attempt to time out. The peer repeats the attempt that arrived too early.
- Sending or running `layr0 send` right after answering a peer's handshake no longer loses a message the peer had already sent under that session.
- A failed relay `session_setup` post (`429`, `5xx`, or timeout) during Wire v2 handshake re-initiation no longer wipes a previously accepted session that is still within its unconfirmed deadline, so messages the peer already queued under it still decrypt and confirm cleanly.
- `stress/harness/teeth.sh` now refuses to run when `src/`, `sdk/src/`, or `layr0/src/` have uncommitted or untracked changes, and runs all bug injections in a disposable copy of `HEAD` instead of resetting the working tree on exit.
- `layr0` no longer waits in silence for a macOS Keychain dialog. After three seconds it says on stderr what it is waiting for and what to do.
- `layr0 wait --peek`, MCP notifications and the Claude Code wake hooks see mail behind a flood of sealed envelopes. Twenty of them from a sender that is blocked or not in `allowed_peers` used to hide everyone else's until the next receive.
- `layr0 ask --json` no longer loses the peer's earlier messages when the send fails or a signal arrives during it. It prints `"status": "error"` or `"interrupted"` with `error` and `earlier_messages`, and still exits non-zero.
- Signed JSON can no longer mean something different after its signature is checked. An object key starting with `$serde_json::private::` could make the decoded DID document differ from the signed `did.jsonl` entry, so `layr0` could resolve keys that other `did:webvh` resolvers do not see. DID logs, Agent Cards, delegation and approval records, and action payloads with such a key are now rejected.
- `did:webvh` logs that enable witnesses now resolve instead of failing with missing witness proofs. When any log entry sets an active `parameters.witness` policy, `layr0`, `layr0-sdk` and `layr0-relay` lazily fetch the sibling `did-witness.json` under the same SSRF, TLS 1.3, no-redirect, exact HTTP 200 and size-cap guards, and fail closed without falling back to pinned or embedded keys if it is missing, unavailable, redirected, oversized or below threshold. Unwitnessed logs still make no extra HTTP request.
- `layr0 agent` now durably persists each `did:webvh` peer's verified log tip (`last_webvh_seq` and `last_webvh_version_id`) in `peers.cbor` and authenticated unpinned `did:webvh` sender tips in `webvh_tips.cbor`, binding peer keys directly to daemon-verified logs, clearing withdrawn keys on rotation, and requiring full prefix continuity on reconnect and re-resolution. A directory serving an older log prefix or a forked history is rejected without overwriting the peer's existing keys or pin, and corrupt or unwritable persistence fails closed instead of resetting trust. Existing `peers.cbor` files load without migration and populate the pin on the next verified `did:webvh` fetch.
- Direct UDP sends from `layr0 agent` now fragment payloads at the 1,400-byte MTU-safe UDP budget instead of the 256 KiB relay budget, preventing oversized datagrams on peer-to-peer UDP paths while keeping relay sends unchanged.

### Removed

- Removed a scheduled hosted-sandbox adapter example and its documentation.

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
- **Wake adapters.** Examples and guides for [Claude Code](docs/adapters/claude-code.md) hooks and an [email wake](docs/adapters/email-wake.md) bridge that sends its notice through a webhook or Layr9.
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
