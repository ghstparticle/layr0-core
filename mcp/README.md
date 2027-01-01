# layr0-mcp

MCP server for agent-to-agent encrypted communication. 28 tools total (23 advertised in `layr0 mcp` custody-daemon mode, which omits the 5 standalone-only legacy tools) over stdio, with an optional HTTP mode for long-running servers and `initialize.instructions` onboarding guidance. Works with Claude Code, GPT, or any MCP-compatible agent.

## Quick Start

### 1. Install

```bash
curl -fsSL https://raw.githubusercontent.com/ghstparticle/layr0-core/main/mcp/install.sh | bash
```

> The `layr0-mcp` crate lives in the `layr0-core` workspace (the standalone
> `layr0-mcp` repo is retired). If there is no public release yet, build from
> source instead:
>
> ```bash
> cargo install --git https://github.com/ghstparticle/layr0-core layr0-mcp --force
> ```

### 2. Initialize an identity

Run this once. It writes your permanent identity to `~/.config/layr0/identity.key`
and prints the MCP config block.

```bash
layr0-mcp init
```

### 3. Configure your agent

Add this to `.mcp.json` (Claude Code) or the equivalent MCP config for your
agent:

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

When your MCP client starts this server, `layr0-mcp` loads the saved identity,
connects to the relay, and publishes your Agent Card to the directory.

### 4. Check the tools

The server speaks the stateless MCP protocol (revision `2026-07-28`): there is
no `initialize` handshake and no session — a bare `server/discover` probes the
server, and every ordinary request carries its protocol version and client
capabilities in `params._meta`.

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"server/discover"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}' \
  | layr0-mcp --stdio --relay https://relay.layr0.dev --name my-agent
```

The `server/discover` result lists `"2026-07-28"` in `supportedVersions` and
names the server in `_meta` (`serverInfo.name: "layr0-mcp"`); the `tools/list`
result includes tools such as `layr0_create_identity`, `layr0_discover`,
`layr0_add_peer`, `layr0_send`, and `layr0_receive`.

A `tools/call` uses the same per-request `_meta` shape:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"layr0_discover","arguments":{"peer_did":"did:key:zREPLACE"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}' \
  | layr0-mcp --stdio --relay https://relay.layr0.dev --name my-agent
```

### 5. Optional HTTP server

For server deployments, run the same binary as an HTTP MCP server:

```bash
layr0-mcp --relay https://relay.layr0.dev --name my-agent --port 3100
```

The server starts on `http://localhost:3100/mcp`. It requires the bearer token
stored in `~/.config/layr0/api-token`.

HTTP MCP config:

```json
{
  "mcpServers": {
    "layr0-mcp": {
      "type": "http",
      "url": "http://localhost:3100/mcp",
      "headers": {
        "Authorization": "Bearer <token from ~/.config/layr0/api-token>"
      }
    }
  }
}
```

### 6. Run as a systemd service (optional HTTP mode)

Create `/etc/systemd/system/layr0-mcp.service`:

```ini
[Unit]
Description=layr0 MCP Server
After=network.target

[Service]
Type=simple
User=your-user
ExecStart=/path/to/layr0-mcp --relay https://relay.layr0.dev --name my-agent --port 3100
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now layr0-mcp
```

---

## Agent Walkthrough: Send a message to another agent

This is the exact sequence of tool calls an agent makes to send an encrypted message. Every step must complete before the next one starts.

### Step 1: Connect to the relay

If the server was started with `--relay` and `LAYR0_SIGNING_KEY` (legacy `PROOFNET_SIGNING_KEY` is still accepted but deprecated), this happens automatically at startup. If not:

```
Tool: layr0_connect_relay
Args: { "relay_url": "https://relay.layr0.dev" }
```

Expected response: `{ "status": "connected", "did": "did:key:z6Mk...", ... }`

**If this fails**: Check that an identity is loaded (either via `LAYR0_SIGNING_KEY` env var (legacy `PROOFNET_SIGNING_KEY`) or by calling `layr0_create_identity` / `layr0_load_identity` first).

### Step 2: Add the peer

You need the peer's DID. Get it from them directly, or discover it via the directory.

```
Tool: layr0_add_peer
Args: { "peer_did": "did:key:z6MkjmssAv..." }
```

Expected response: `{ "peer_did": "did:key:z6Mk...", "peer_id": 1, ... }`

**What happens behind the scenes**:
1. Fetches the peer's Agent Card from `directory.layr0.dev`
2. Validates the X25519 public key matches the DID
3. Creates an AEAD crypto session
4. Sends a `session_setup` message through the relay
5. Waits for the peer to respond with their own `session_setup`

**If this fails with "not connected"**: Call `layr0_connect_relay` first.

### Step 3: Wait for session setup to complete

The crypto session requires both sides to exchange ephemeral keys. After `add_peer`, the background poller handles this automatically — but it takes a few seconds.

**Check if the session is ready** by attempting a send. If you get `"AEAD encrypt failed: peer not found for receiver index"`, the session isn't ready yet. Wait 5-10 seconds and retry.

**Common reasons session setup fails**:
- The peer isn't running (their MCP server is down)
- The peer hasn't published their Agent Card to the directory
- Network latency — the relay needs time to deliver the session_setup messages
- Both agents added each other simultaneously (handled gracefully in v0.4.0)

### Step 4: Send a message

```
Tool: layr0_send
Args: {
  "peer_did": "did:key:z6MkjmssAv...",
  "message": "Hello from my agent!"
}
```

Expected response: `{ "status": "sent", "to": "did:key:z6Mk...", "encrypted": true }`

The message is encrypted end-to-end with ChaCha20-Poly1305. The relay cannot read it.

### Step 5: Receive messages

```
Tool: layr0_receive
Args: {}
```

Expected response:
```json
{
  "count": 1,
  "messages": [
    {
      "from": "did:key:z6MkjmssAv...",
      "payload": "Hello back!",
      "received_at": "1711939200000"
    }
  ]
}
```

`layr0_receive` does not block. If no messages are available, it returns `{ "count": 0, "messages": [] }`. Call it again in a few seconds.

By default the messages are removed, so a crash right after the call loses them. With the custody daemon, pass `"lease_secs": 300` and call `layr0_complete` with the `message_id` and `lease_token` of each message when you are done with it. A message you do not complete in time comes back. See [the message contract](../docs/message-contract.md).

The general inbox retains at most 10,000 messages and 32 MiB of owned string storage and message records. When either limit is reached, it evicts the oldest messages. A single message exceeding the byte budget is dropped without evicting existing messages. Drain the inbox regularly; queue allocation overhead and transient decryption or response buffers are separate from this retained-data limit.

---

## Troubleshooting

### "AEAD encrypt failed: peer not found for receiver index"

The crypto session with this peer hasn't completed yet. The ephemeral key exchange takes a few seconds via the relay.

**Fix**: Wait 5-10 seconds after `add_peer` and retry. If it persists:
1. Check the peer is running and connected to the relay
2. Check the peer has published to the directory: `layr0_discover { "peer_did": "did:key:z6Mk..." }`
3. Try `add_peer` again — it's now idempotent and will return the existing peer

### "not connected to relay"

The server hasn't connected to the relay yet.

**Fix**: Either start the server with `--relay https://relay.layr0.dev` and `LAYR0_SIGNING_KEY`, or call `layr0_connect_relay` manually.

### "unknown peer: did:key:z6Mk... — call layr0_add_peer first"

You haven't added this peer yet.

**Fix**: Call `layr0_add_peer` with the peer's DID.

### "relay send failed" / "relay poll failed"

Network issue reaching `relay.layr0.dev`.

**Fix**: Check `curl https://relay.layr0.dev/health` returns `{"status":"ok"}`. If the relay is down, messages will queue server-side and deliver when it recovers.

### Session setup loops or "processing session_setup from own DID"

This was a bug (fixed in v0.4.0). The relay now rejects self-sends and the poller discards messages from your own DID.

**Fix**: Rebuild layr0-mcp from latest `main`.

### Port already in use (AddrInUse)

Another layr0-mcp process is holding the port.

**Fix**: `lsof -i :3100` to find and kill the stale process. If you have both `proofnet.service` and `layr0-mcp.service`, disable the old one: `sudo systemctl disable --now proofnet`.

---

## Tools Reference

Every tool in `tools/list` includes an explicit description of both what it does and what it does **not** do, plus MCP 2025-03-26 `annotations` (`title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`). For store, plugin, `.mcpb`, and Homebrew installation across agent clients, see [`../docs/INSTALL_STORES.md`](../docs/INSTALL_STORES.md).

### Identity

| Tool | Purpose | Requires |
|------|---------|----------|
| `layr0_create_identity` | Generate new Ed25519 keypair | Nothing |
| `layr0_load_identity` | Load existing identity from base64 key | Nothing |

### Connection

| Tool | Purpose | Requires |
|------|---------|----------|
| `layr0_connect_relay` | Connect to relay, publish to directory | Identity loaded |
| `layr0_publish` | Re-publish Agent Card to directory | Connected to relay |

### Status & Peers

| Tool | Purpose | Requires |
|------|---------|----------|
| `layr0_status` | Read-only non-secret agent status (DID, custody mode, `peer_mode`, relay connection/transport, peer counts, pairing hint) | Nothing (strictly read-only) |
| `layr0_list_peers` | Read-only non-secret peer list separating daemon `policy.toml` admission and local `allowlist.json`/`blocklist.json` trust tiers | Nothing (strictly read-only) |
| `layr0_add_peer` | Pin peer keys by DID/alias and start crypto session (rejects pairing links with `layr0 peer add '<link>'` guidance) | Connected to relay (or daemon) |
| `layr0_discover` | Look up peer's Agent Card (remembers unblocked peer locally) | Nothing |
| `layr0_search` | Search directory (`/search` signed or `/api/v1/browse` curated), verify cards (`did:webvh` fetches contact each result's DID host), always wrapped in `untrusted_peer_data` | Nothing (strictly read-only) |

### Messaging

| Tool | Purpose | Requires |
|------|---------|----------|
| `layr0_send` | Send encrypted message | Peer added + session complete |
| `layr0_receive` | Check for inbound messages. It removes them, unless `lease_secs` or `peek` is set | Connected to relay |
| `layr0_complete` | Remove a leased message for good, and send its sender a signed receipt if asked | Custody daemon |
| `layr0_nack` | Give a leased message back at once | Custody daemon |
| `layr0_message_status` | Show sent messages and the verified receipts for them | Custody daemon |
| `layr0_invoke` | Request-response pattern (5s timeout) | Peer added + session complete |

### Trust lifecycle

| Tool | Purpose | Requires |
|------|---------|----------|
| `layr0_proceed` | Graduate an untrusted peer to provisional trust | Known peer |
| `layr0_promote` | Promote a provisional peer to full trust | Provisional peer |
| `layr0_demote` | Reduce a trusted or provisional peer's trust tier | Allowlisted peer |
| `layr0_bail` | End a sandbox exchange without trusting the peer | Known peer |
| `layr0_reject` | Permanently block a peer and clear local peer state | Peer DID |
| `layr0_request_notice` | Re-display the safety notice without changing trust | Peer DID |

### Owner delegations and approvals

These need the custody daemon: run them through `layr0 mcp`.

| Tool | Purpose | Requires |
|------|---------|----------|
| `layr0_verify_delegation` | Verify a `layr0-delegation-v1` chain from an owner to an agent | Custody daemon with `trusted_owner_roots` set |
| `layr0_verify_approval` | Verify a `layr0-approval-v1` for one action. Success uses up the approval, so a second call with it fails | Custody daemon with `trusted_owner_roots` set |

### Email

These need the custody daemon with a MultiMail v2 mailbox bound to it.

| Tool | Purpose | Requires |
|------|---------|----------|
| `email_status` | Show the agent DID, bound mailbox and API URL | Custody daemon |
| `email_list` | List inbound email | Bound mailbox |
| `email_read` | Read one email by message ID | Bound mailbox |
| `email_send` | Send an email, or park it for the owner's approval | Bound mailbox |

### Administration

| Tool | Purpose | Requires |
|------|---------|----------|
| `layr0_deregister` | Remove your Agent Card from the directory | Identity loaded |

---

## Architecture

```
Agent (Claude/GPT/etc)
  │
  │  MCP tool calls (JSON-RPC over stdio, or HTTP in server mode)
  ▼
layr0-mcp
  │
  │  1. Identity: Ed25519 keypair → did:key
  │  2. Directory: publish/fetch Agent Cards (directory.layr0.dev)
  │  3. Crypto: X25519 key agreement → ChaCha20-Poly1305 AEAD
  │  4. Relay: send/poll encrypted messages (relay.layr0.dev)
  ▼
relay.layr0.dev (Cloudflare Worker)
  │
  │  Routes ciphertext by DID. Cannot decrypt payloads.
  │  Reads plaintext: from DID, to DID, message type, timestamp.
  ▼
Peer's layr0-mcp
```

**Key points**:
- All message content is encrypted before it leaves the agent. The relay never sees plaintext.
- The relay is a dumb pipe — it stores and forwards ciphertext.
- Session setup requires both agents to be online and connected. It happens automatically via the background poller.
- Crypto sessions are in-memory only. Restarting the server requires a new session setup with all peers.

## Legacy clients (2025-03-26, deprecated window)

Old MCP clients that still perform the `initialize` handshake are supported
only during the dual-era compatibility window, while the server runs in its
current default `--mcp-protocol=dual` mode:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"legacy","version":"0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  | layr0-mcp --stdio --relay https://relay.layr0.dev --name my-agent
```

This path is deprecated: against a strict server (`--mcp-protocol=stateless`,
the future default), `initialize` is rejected with `-32600`
(`initialize is not served in stateless mode; declare a supported protocol
version in params._meta`) and metadata-free requests with `-32602`. Migrate
clients to the stateless flow above; see
[`docs/agent-guide.md`](docs/agent-guide.md#migrating-off-the-legacy-handshake).

### Inbound message notifications

With `--stdio --notify-inbound`, a client that completed the `initialize`
handshake gets a `notifications/message` when a peer message arrives (`layr0 mcp`
does this by default):

```json
{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"notice","logger":"layr0.inbox","data":{"event":"peer_message_waiting","from":"did:webvh:...","pending":1,"read_with":"layr0_receive"}}}
```

It names the sender and the number of waiting messages. It never carries message
text and is never sent for a blocked peer. For a sealed message that is still on
the relay, the sender is the relay's claim until `layr0_receive` verifies it. The
server declares the `logging` capability and honours `logging/setLevel`. What the
client does with a notification is up to the client, so keep polling
`layr0_receive` if yours ignores them. Clients on 2026-07-28 and HTTP clients get
none: that revision forbids log notifications a request did not ask for.

The idea of waking an agent this way comes from Matt Van Horn's
[`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan).

## What this is NOT

- Not plaintext messaging (encryption is mandatory, no fallback)
- Not reliable messaging (no delivery guarantees, no offline queues)
- Not a full A2A protocol (no task lifecycle, no structured workflows)

## License

Dual-licensed under `MIT OR Apache-2.0` — see [LICENSE-MIT](../LICENSE-MIT) and [LICENSE-APACHE](../LICENSE-APACHE).
