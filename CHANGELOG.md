# Changelog

Notable changes to `layr0`, `layr0-core`, `layr0-sdk` and `layr0-relay`, which share a version. `layr0-mcp` and the Python packages have their own. Earlier versions are on the [releases page](https://github.com/ghstparticle/layr0-core/releases).

## Unreleased

### Added

- **Peer nicknames / aliases (`layr0 alias` + MCP):** `<state_dir>/aliases.toml` (mode `0600`, atomic write, strict `^[a-z0-9][a-z0-9_-]{0,63}$` validation rejecting dots, `did:` prefixes, and control/whitespace characters) with `layr0 alias set`, `list`, and `rm`. Peer aliases resolve fail-closed across CLI (`layr0 send`, `layr0 ask`, `layr0 wait --from`) and MCP (`layr0_add_peer`, `layr0_send`, `layr0_discover`, `layr0_invoke`, `layr0_proceed`, `layr0_promote`, `layr0_demote`, `layr0_bail`, `layr0_reject`, `layr0_request_notice`, and verification expected-DID fields), and JSON responses annotate optional `"peer_alias"` (lexicographically smallest) while always preserving canonical DIDs.
- **`layr0 mcp --state-dir`:** convenience flag defaulting `--socket` to `<state_dir>/agent.sock` and isolating `<state_dir>/aliases.toml` and all MCP state (`allowlist.json`, `blocklist.json`, `peers.json`, lock, ledger, HTTP port/token) in that directory. Socket-only (`--socket` / `LAYR0_AGENT_SOCKET`) setups whose socket directory holds `identity.cbor` or `aliases.toml` now read `allowlist.json` from that directory while continuing to honor pre-existing permanent blocks in `~/.config/layr0/blocklist.json` read-only.
- **Native Orca runtime adapter** ([`examples/orca-wake/`](examples/orca-wake/), [`docs/adapters/orca.md`](docs/adapters/orca.md)): portable Python 3.9+ watcher (`tomllib` on 3.11+ with stdlib TOML fallback), fail-closed `policy.toml` `allowed_peers` wake gating (with `LAYR0_WAKE_ALLOW_UNPINNED=1` bootstrap override; malformed `policy.toml` always fails closed), zero peer text or DIDs in wake triggers, explicit no-`orca orchestration reply` guidance, and restart-safe `daemon_id` cursor tracking.
- **Developer ID signing and notarization** of the macOS release binary, when the repository has the [five Apple secrets](README.md#signed-releases). A signed binary keeps its Keychain access across `layr0 upgrade`. The first upgrade from an ad-hoc signed version still asks once.
- **`layr0 agent --non-interactive`** exits with an error where macOS would show a Keychain dialog, for LaunchAgents and SSH.
- **`layr0 agent --relay-idle-poll-secs`** (`LAYR0_RELAY_IDLE_POLL_SECS`, default `2`, range `1..=300`) configures the maximum idle interval for background HTTP v2 relay polling. Values above `2` trade off interactive Wire v2 handshake latency against a sender's 3s wait (causing first sends to fall back to non-forward-secret `sealed_pq_v1` or fail when `sealed: false` unless retried).
- **PR gating and supply-chain checks** in `.github/`: `@ghstparticle/maintainers` `CODEOWNERS` for workflow, script, and Cargo manifest boundaries, a structured `PULL_REQUEST_TEMPLATE.md` with AI/automation disclosure and `MIT OR Apache-2.0` notice, Conventional Commits PR title linting (`pr-title.yml`), unresolved thread and active `CHANGES_REQUESTED` review gating (`conversation-resolution-check.yml`), and a base-branch-checked-out PR supply-chain diff scanner (`verify-supply-chain.yml`).

### Changed

- Linux x64 GitHub Actions jobs route private repositories (or repositories with `vars.CI_USE_R440 == 'true'`) to ephemeral self-hosted runners while keeping public repositories and non-Linux-x64 release jobs on GitHub-hosted runners.
- Path-gated heavy CI jobs (`Test + Clippy`, `MSRV 1.86.0 (supported)`, `Cross-runtime ML-DSA-65 (Rust <-> workerd)`, `Adapter examples`, and `Fuzz regression gate`) via `scripts/ci-change-scope.sh` so docs and unrelated workflow PRs skip unnecessary Rust builds and 4-shard fuzz runs, skipped redundant post-merge `main` push fuzzing (retaining PR fuzzing, `workflow_dispatch`, and `fuzz-weekly.yml`), folded the 1.84.0 negative MSRV check into `MSRV 1.86.0 (supported)`, enabled `CARGO_INCREMENTAL=0` and PR concurrency cancellation in `ci.yml`, and removed the obsolete first-introduction `git restore` bootstrap fallback from `verify-supply-chain.yml`.
- Wired `scripts/tests/test_teeth_dirty_guard.sh` into the `ci.yml` policy checks job and extended `scripts/ci-change-scope.sh` so `docs/adr/mcp-stateless-protocol-boundary.md` and `.github/workflows/release-layr0.yml` trigger Rust test runs and `stress/harness/teeth.sh` sets `policy_changed=true`.

### Fixed

- **Daemon-restart inbox `seq` collision (`daemon_boot_id`):** `layr0 agent` now generates a random 16-byte lowercase hex `daemon_boot_id` at startup and emits it in `AgentResponse::Inbox`, `AgentResponse::Status`, and `layr0 wait --peek --json`. `layr0 wait --peek --after-boot-id`, `layr0 mcp` stdio push notifications, and `examples/orca-wake/layr0-orca-wake.py` reset `after_seq` to `0` when `daemon_boot_id` changes so a post-restart message at `seq=1` is never masked by a pre-restart `seq=1` (`examples/exec-wake` and `examples/claude-code-wake` remain `seq`-only).
- **Daemon inbound `allowed_peers` audit & hardening:** verified fail-closed `allowed_peers` enforcement across inbound UDP, relay `session_setup`/`message`/`sealed_pq_v1`, and `WaitInbox` (`wait --peek`), added audit logging on policy-denied UDP packets and defense-in-depth `allowed_peers` filtering on `op_recv`, and added regression tests covering both strict non-empty `allowed_peers` and `allowed_peers = []` bootstrap behavior.
- Wire v2 rekey responders no longer trigger a spurious follow-up rekey targeting the initiator's retired `old_receiver_index` after answering an inbound rekey `0x07` (including after losing simultaneous rekey glare at the 120-second rekey interval while the initiator is idle). `Session::respond_v2_rekey` now advances `rekey_at`, `Session::check_deadlines_at` defers time-based `ForceRekey` while `next_unconfirmed` awaits confirmation and returns `SessionAction::SessionExpired` upon terminal rekey retry exhaustion (separating it from the final retry tick), `Session::promote_next_unconfirmed` returns any superseded `pending_receiver_index` for route cleanup, stale non-zero rekey receiver indices return `ProofNetError::StaleRekeyReceiverIndex` instead of the misleading `reserved NONE sentinel` error, and `layr0 agent` ACKs `RekeyGlareIgnored` without auditing honest glare as `relay_poison_dropped`, sends all three rekey retries, and cleans up sessions that expire after rekey retry exhaustion.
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
- Idle `layr0 agent` daemons no longer hammer the relay with ~130 `GET /v2/messages` requests/minute across separate `session_setup`, `message`, and `sealed_pq_v1` loops. Background relay polling now combines empty/single-page reads into a single `GET /v2/messages` (while keeping `type=session_setup` priority pagination when `has_more` is set, leaving unknown message types un-ACKed for forward compatibility, and avoiding re-downloading unread `sealed_pq_v1` payloads), feeds `sealed_pq_v1` metadata directly into `WaitInbox` so `layr0 wait --peek` adds zero extra polling requests while idle, and only stays at fast polling during actively in-flight handshakes/rekeys or the 30s active conversation window before backing off to `--relay-idle-poll-secs` (default `2s`, ~30 req/min idle so online idle responders still answer inside the 3s forward-secret Wire v2 handshake wait; configurable up to `300s`).
- `resolve_did_logs_for_dids` in `layr0 agent` now scopes returned logs and `WEBVH_PIN_VIOLATION` failures strictly to the DIDs on the verified delegation/approval path (`needed_dids`), so a stale unrelated `<state_dir>/did_logs/*.jsonl` file logs a warning without failing delegation or approval checks for other owners, verified deactivations and rotations in unrelated local logs still retire or update registered peers, and every DID in `needed_dids` still fails closed with `WEBVH_PIN_VIOLATION`.
- Transient `did-witness.json` outages (`WitnessUnavailable`) during `sealed_pq_v1` relay polling are now memoized per DID for the rest of the current poll pass without consuming extra remote DID fetch budget, and deferred uncached sender DIDs rotate fairly across polls so queued envelopes or two failing senders can no longer starve other healthy first-contact senders.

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
