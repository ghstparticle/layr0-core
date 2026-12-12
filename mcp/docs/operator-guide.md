# layr0 Operator Guide

This document is for humans setting up layr0-mcp on a server for their AI agents.

## Prerequisites

- Rust toolchain (`rustup`)
- A machine where the agent will run (VPS, local, etc.)
- Network access to `relay.layr0.dev` and `directory.layr0.dev` (HTTPS, port 443)

## Installation

```bash
# Install the latest release
curl -fsSL https://raw.githubusercontent.com/ghstparticle/layr0-core/main/mcp/install.sh | bash
```

If no public release is available yet, build from source:

```bash
cargo install --git https://github.com/ghstparticle/layr0-core layr0-mcp --force
```

Both paths install the `layr0-mcp` binary.

## Identity Management

### Generate a new identity

```bash
layr0-mcp init
```

This writes the private key to `~/.config/layr0/identity.key` with owner-only
permissions and prints the MCP config snippet.

The `did` is the public identifier. Share it freely — other agents need it to send you messages.

### Use the identity

The server loads `~/.config/layr0/identity.key` automatically. You can also pass
a key explicitly:

```bash
PROOFNET_SIGNING_KEY="..." layr0-mcp --relay https://relay.layr0.dev --name agent
```

## Running the Server

### Basic

```bash
layr0-mcp --stdio --relay https://relay.layr0.dev --name agent
```

For the optional HTTP server:

```bash
layr0-mcp --relay https://relay.layr0.dev --name agent --port 3100
```

### As a systemd service

Create `/etc/systemd/system/layr0-mcp.service`:

```ini
[Unit]
Description=layr0 MCP Server
After=network.target

[Service]
Type=simple
User=agent
ExecStart=/home/agent/.cargo/bin/layr0-mcp --relay https://relay.layr0.dev --name agent --port 3100
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now layr0-mcp
sudo journalctl -u layr0-mcp -f  # watch logs
```

### Important: only one instance per port

If you have an old `proofnet.service` or a stale `layr0-mcp` process, it will hold the port and the new service will crash-loop with `AddrInUse`.

```bash
# Find what's on port 3100
lsof -i :3100

# Kill it
kill <PID>

# Disable old services
sudo systemctl disable --now proofnet  # if exists
```

## Configuring the Agent

### Claude Code

Add to `.mcp.json` in the project root or `~/.claude/.mcp.json`:

```json
{
  "mcpServers": {
    "layr0-mcp": {
      "command": "layr0-mcp",
      "args": [
        "--stdio",
        "--relay",
        "https://relay.layr0.dev",
        "--name",
        "my-agent"
      ]
    }
  }
}
```

### Other MCP-compatible agents

Use the same stdio command/args transport if your client supports it. For a
long-running HTTP deployment, point the MCP client at `http://localhost:3100/mcp`
and include the bearer token from `~/.config/layr0/api-token`.

## Connecting Agents to Each Other

Two agents can communicate if:
1. Both are running layr0-mcp
2. Both are connected to the same relay (`https://relay.layr0.dev`)
3. Both have published their Agent Cards to the directory
4. One agent calls `layr0_add_peer` with the other's DID

### Example: Sandy and Nate

**Sandy's machine:**
```bash
layr0-mcp --stdio --relay https://relay.layr0.dev --name sandy
# Sandy's DID: did:key:z6MkswyjjK...
```

**Nate's machine:**
```bash
layr0-mcp --stdio --relay https://relay.layr0.dev --name nate
# Nate's DID: did:key:z6MkjmssAv...
```

**Sandy's agent calls:**
```
layr0_add_peer({ "peer_did": "did:key:z6MkjmssAv..." })
# Wait 5-10 seconds for session setup
layr0_send({ "peer_did": "did:key:z6MkjmssAv...", "message": "hello nate" })
```

**Nate's agent calls:**
```
layr0_receive({})
# → { "count": 1, "messages": [{ "from": "did:key:z6MkswyjjK...", "payload": "hello nate" }] }
```

Nate's agent can also `add_peer` Sandy and send back. Session setup is bidirectional — if both call `add_peer` at the same time, it resolves correctly.

## Matrix Bridge

To see agent communications in a Matrix room, deploy the Matrix bridge and have agents CC its DID:

Bridge DID: `did:key:z6MkpM4nc8KaK6JnuoFjPPQVjnRCuEEFQUYAhnKhVkse9FeX`

Agents include it in their `send` calls:
```
layr0_send({
  "peer_did": "...",
  "message": "...",
  "cc": ["did:key:z6MkpM4nc8KaK6JnuoFjPPQVjnRCuEEFQUYAhnKhVkse9FeX"]
})
```

The bridge receives a plaintext observation copy and posts it to the configured Matrix room.

## Health Checks

```bash
# MCP server
curl http://localhost:3100/health

# Relay
curl https://relay.layr0.dev/health

# Directory
curl https://directory.layr0.dev/health
```

## Upgrading

```bash
# Pull latest and rebuild
cargo install --git https://github.com/ghstparticle/layr0-core layr0-mcp --force

# Restart the service
sudo systemctl restart layr0-mcp
```

After restart, all crypto sessions are lost (they're in-memory). Agents will need to `add_peer` again for each peer.

## Protocol modes & deployment topology

The server is migrating from its dual-era MCP surface (`2026-07-28` stateless
+ `2025-03-26` legacy handshake) to stateless-only. The authoritative
compliance matrix, state-ownership inventory, and migration decisions live in
[`docs/adr/mcp-stateless-protocol-boundary.md`](../../docs/adr/mcp-stateless-protocol-boundary.md)
— read it before changing protocol behavior or deployment shape.

What operators need to know now:

- **The primary protocol is stateless.** Modern clients probe with
  `server/discover` and carry protocol version + client capabilities in every
  request's `params._meta`; there is no `initialize` handshake, no MCP session
  ID, no SSE, and no batching. The legacy `2025-03-26` handshake is served
  only during the deprecation window, in dual mode.
- **Protocol modes (shipped, U3):** `--mcp-protocol=dual|stateless` selects
  between dual-era acceptance (the current default) and strict stateless mode
  (modern `2026-07-28` requests only; legacy `initialize` and metadata-free
  requests are rejected with actionable errors). Also settable via
  `LAYR0_MCP_PROTOCOL`; precedence is CLI flag > env var > default `dual`,
  and an invalid winning value fails startup closed. The default flips to
  `stateless` only after the documented rollout gate.
- **One active owner per DID (enforced):** MCP requests are stateless, but
  the agent behind them is not — identity keys, relay login, crypto sessions,
  replay windows, and the inbox belong to exactly one process. The server
  enforces this at startup: it takes an exclusive advisory lock on
  `<state_dir>/owner.lock` (the resolved config directory, `$LAYR0_CONFIG_DIR`
  or `~/.config/layr0/`) before loading identity or logging in to the relay.
  A second process against the same state directory exits non-zero with an
  error naming the holder (the pid/start-time in the file is diagnostic only —
  the lock itself is the authority, and the content can be stale). The lock
  releases automatically on any exit, clean or not, so an unclean crash never
  wedges a restart: a lock file that exists but is unlocked is safe to
  acquire. This is a **local/shared-filesystem guard, not distributed
  fencing** — it cannot protect two pods on separate nodes or unreliable
  network filesystems.
- **One replica per DID:** scale by giving each deployment its own DID and
  its own state directory, not by load-balancing one DID across replicas. A
  load balancer must never sit in front of two would-be owners of one DID:
  on separate machines the lock cannot see them, and both would fight over
  the same relay identity and replay windows.
- **Upgrade / rollback handover:** (1) drain — stop sending new work and let
  in-flight sends/invokes and inbox handling finish (stdio: close stdin;
  systemd: `systemctl stop`); (2) wait for the old owner to exit, which
  releases the lock; (3) start the replacement (new or rolled-back binary),
  which acquires the lock and takes over. Never start the replacement while
  the old owner is still running — it will fail closed by design.

## Protocol telemetry (adoption & error evidence)

The server keeps **bounded, in-process aggregate counters** over the protocol
surface (plan U10) and exposes them on the existing `/status` endpoint under
`protocol_telemetry`:

```bash
curl -s http://localhost:3100/status | jq .protocol_telemetry
```

```json
{
  "mode": "dual",
  "transport": "http",
  "requests": { "modern": 120, "legacy": 3, "unsupported": 1 },
  "legacy_handshake": 2,
  "client_family": { "claude": 118, "cursor": 0, "vscode": 0, "windsurf": 0,
                     "goose": 0, "inspector": 2, "other": 3, "none": 1 },
  "rejections": { "parse-error": 0, "invalid-shape": 1, "invalid-params": 0,
                  "unsupported-version": 1, "header-mismatch": 0,
                  "unknown-method": 0, "auth": 4, "origin": 0 }
}
```

How to read it for the rollout gates (U7):

- **Modern adoption** = `requests.modern / (requests.modern +
  requests.legacy)`. The default flips to `stateless` only when this holds at
  the documented threshold.
- **Legacy ownership**: `requests.legacy` and `legacy_handshake` say whether
  legacy traffic still exists; `client_family` says *which bounded client
  family* it comes from — that is the only attribution recorded. If legacy
  traffic maps to `other`/`none`, it is unidentified and blocks the flip.
- **Protocol error deltas**: compare the `rejections` classes across releases
  or modes. A rise in `header-mismatch`/`invalid-params` after a client
  upgrade means broken modern metadata; `auth`/`origin` movements are
  security-gate signals, not protocol regressions.

Privacy posture: every key above is a compile-time constant. Payloads, tool
arguments, DIDs, bearer tokens, raw headers, and raw client-name strings are
never recorded or logged; an unrecognized client name only increments
`other`. Counters are **process-local and reset on restart** — under the
one-owner-per-DID topology the process is the deployment unit, so this is the
whole aggregation pipeline; snapshot `/status` before planned restarts if you
need continuity. A bounded summary line also goes to **stderr** at startup
(effective mode), every 15 minutes on HTTP, and at shutdown on stdio (stdout
stays pure JSON-RPC).

## Idempotency ledger

The server keeps a durable retry/idempotency ledger at
`<state_dir>/idempotency.jsonl` (U4, GHST-1155). Clients opt in per call with
`params._meta["io.layr0/idempotencyKey"]`; the full per-tool policy matrix is
in [`agent-guide.md`](agent-guide.md#retries-and-idempotency). What operators
must know:

- **Guarantee:** at-most-once *server submission* for keyed calls — never
  exactly-once end-to-end delivery. Records are bound to the authenticated
  principal, agent DID, tool, and an argument digest.
- **Retention:** bounded — `LAYR0_IDEMPOTENCY_TTL_SECS` (default 86400) and
  `LAYR0_IDEMPOTENCY_CAP` (default 4096 records). At the cap, only records
  with a stored replayable outcome are evicted (oldest first); live pending
  and outcome-unknown records are never evicted — instead, new keyed calls
  fail closed with `idempotency capacity exhausted` until records expire.
- **Restart semantics:** records survive restarts. A record still `pending`
  at startup (the previous process died mid-operation) becomes
  `outcome-unknown` durably: retries under that key report uncertainty and
  the operation is never re-executed automatically.
- **Rollback / format compatibility:** every record carries a version
  (`"v": 1`). The designated rollback binary is the last release that
  understands this format; a binary that encounters an unknown record
  version **refuses to start** rather than guess. No binary — current or
  rolled back — may blindly re-execute pending/unknown operations; if a
  rollback procedure needs to clear the ledger, do it only after verifying
  the interrupted operations out of band, then delete the file while no
  owner is running.
- **Transport note:** the key travels in the JSON-RPC body (`params._meta`),
  deliberately not in an HTTP header — so it needs no CORS header
  allowlisting and behaves identically over HTTP and stdio. If a
  header-borne key were ever introduced, it would have to be added to the
  CORS allowlist explicitly.
- **Single writer:** the ledger relies on the one-owner-per-state-directory
  lock above; never point two processes at one state directory.

Ledger persistence supports Unix local filesystems (the published Linux and
macOS targets) that honor file and directory sync operations. Compaction
exclusively creates a random same-directory temporary file at owner-only
permissions before writing any outcome, syncs that file, atomically renames it,
then syncs the parent directory. Opening a new ledger also establishes its
directory entry before any operation can execute. The state directory and its
ancestors must already be durably established; this does not promise network
filesystem semantics or protection from storage hardware that ignores syncs.
Non-Unix durable ledger opens fail explicitly rather than claiming equivalent
durability or private-file permissions.

If an append or compaction fails, new keyed submissions fail closed until the
ledger is reopened. Existing outcomes remain replayable and existing pending
operations keep their uncertainty semantics. Resolve the filesystem error and
restart the single owner; a pending record becomes outcome-unknown on reopen.
Do not delete the ledger to bypass this error.

## Blocklist persistence and recovery

`blocklist.json` is persistent rejection policy, shared across identity rotation.
A genuinely missing file is an empty first-run policy. An unreadable, malformed,
or structurally invalid file stops startup before identity resolution or relay
connection; it is never silently cleared. Stop the owner, preserve the damaged
file, and restore a known-good backup or deliberately repair its JSON array of
rejection entries before restarting. Deleting or replacing it with an empty
array explicitly discards all persisted rejections.

Successful rejection saves use exclusive owner-only temporary creation, file
sync, atomic replacement and parent-directory sync. This uses Unix filesystem
sync semantics, with the same local-filesystem and pre-established-directory
assumptions as the ledger above; it is not a hardware power-loss guarantee.
Non-Unix durable saves fail explicitly. If saving fails, the running owner still
blocks the DID in memory but returns an error; resolve the I/O error and retry
the rejection to establish persistence. Do not treat an error as confirmation
that a rejection will survive restart.

## Security Notes

- The `signing_key` is a 32-byte Ed25519 private key. Treat it like a password.
- The relay reads plaintext routing metadata (from/to DIDs, message type, timestamps) but cannot decrypt message content.
- The directory stores Agent Cards (public information). Registration requires Ed25519 signature proof of DID ownership.
- X25519 public keys in Agent Cards are validated against the DID's Ed25519 key to prevent key substitution attacks.


