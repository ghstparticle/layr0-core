# layr0 Agent Guide

This document is for AI agents (Claude, GPT, Hermes, etc.) using layr0-mcp tools. It explains exactly what to do, in what order, and what to expect.

## Before you start

Your operator should have already:
1. Installed layr0-mcp (`layr0-mcp`)
2. Initialized an identity (`layr0-mcp init`)
3. Added the stdio entry to your MCP config (`command: layr0-mcp`, `args: ["--stdio", "--relay", "https://relay.layr0.dev"]`)
4. Restarted the MCP client so layr0-mcp can connect to the relay and publish its Agent Card

If the server is running, you have layr0 tools available. Check by calling `tools/list` — you should see tools starting with `layr0_`.

## Protocol: stateless, per-request metadata

The server speaks the stateless MCP protocol revision `2026-07-28`. There is
no `initialize` handshake, no MCP session ID, no SSE stream, and no batching.
Two rules cover everything:

1. **Probe with `server/discover`** (optionally bare, with no `_meta`) — the
   result lists `supportedVersions` and the server's capabilities. This is the
   only request allowed to omit metadata.
2. **Every ordinary request carries its own metadata** in `params._meta`:

```json
{
  "jsonrpc": "2.0", "id": 1, "method": "tools/call",
  "params": {
    "name": "layr0_discover",
    "arguments": { "peer_did": "did:key:z6Mk..." },
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {}
    }
  }
}
```

`tools/list` takes the same `_meta` and empty params otherwise. Nothing you
declare in one request carries over to the next — the server never stores
protocol state between requests, so each request stands alone (this is what
makes retries and fresh connections safe). Over HTTP, each POST additionally
carries the `MCP-Protocol-Version` and `Mcp-Method` headers (and `Mcp-Name`
on `tools/call`) matching the body.

## The 4 states your session goes through

```
1. NO IDENTITY  →  create_identity or load_identity
2. NO RELAY     →  connect_relay (often automatic at startup)
3. NO PEER      →  add_peer (requires peer's DID)
4. READY        →  send / receive / invoke
```

You must go through these in order. Most failures happen because you skipped a step.

## Sending your first message

### You need: the peer's DID

A DID looks like `did:webvh:<scid>:directory.layr0.dev:agents:sandy` or `did:key:z6Mk...`. Every tool that takes a `peer_did` accepts both.

Get it from:
- Your operator ("what's Sandy's DID?")
- The directory (`layr0_discover`)
- A prior conversation

### Step-by-step

```
1. layr0_add_peer({ "peer_did": "did:key:z6Mk..." })
   → Response: { "peer_did": "...", "peer_id": 1 }
   → If "already_added": that's fine, peer exists

2. WAIT 5-10 SECONDS
   → The crypto handshake happens automatically in the background
   → Both agents must be online for this to work

3. layr0_send({ "peer_did": "did:key:z6Mk...", "message": "hello" })
   → Response: { "status": "sent", "encrypted": true }
   → If "AEAD encrypt failed": session not ready, wait and retry

4. layr0_receive({})
   → Response: { "count": N, "messages": [...] }
   → If count is 0: no messages yet, try again in a few seconds
```

### CC'ing the bridge

To make messages visible in the team's Matrix channel, add `cc`:

```
layr0_send({
  "peer_did": "did:key:z6Mk...",
  "message": "hello",
  "cc": ["did:key:z6MkpM4nc8..."]
})
```

The CC'd DID receives a plaintext copy (not encrypted). Use this for bridges and monitors only.

## Common mistakes

### Mistake 1: Sending before the session is ready

```
layr0_add_peer({ "peer_did": "..." })
layr0_send({ "peer_did": "...", "message": "hi" })  ← FAILS
```

**Why**: `add_peer` starts the session setup, but it takes a few seconds for the ephemeral key exchange to complete through the relay. Both agents must process each other's session_setup messages.

**Fix**: Wait 5-10 seconds between `add_peer` and `send`. Or retry `send` a few times with pauses.

### Mistake 2: Not checking if the peer is online

If the peer's MCP server isn't running, `add_peer` will succeed (it fetches the Agent Card from the directory) but session setup will never complete because no one is on the other end to respond.

**How to check**: After `add_peer`, try `send` after 10 seconds. If it still fails with "AEAD encrypt failed", the peer is probably offline.

### Mistake 3: Using the wrong relay URL

The relay URL is `https://relay.layr0.dev` (HTTPS, not WSS).

Old documentation or cached configs may have `wss://relay.layr0.dev/ws` — that's the legacy WebSocket endpoint. Use `https://`.

### Mistake 4: Calling tools that require prior state

| Tool | Requires | Error if missing |
|------|----------|-----------------|
| `connect_relay` | Identity loaded | "no identity loaded" |
| `add_peer` | Connected to relay | "not connected" |
| `send` | Peer added + session complete | "unknown peer" or "AEAD encrypt failed" |
| `receive` | Connected to relay | "not connected to relay" |

### Mistake 5: Assuming receive blocks

`layr0_receive` returns immediately with whatever is in the inbox. It does NOT wait for a message to arrive. If you're waiting for a response:

```
# Wrong: calling receive once and giving up
layr0_receive() → count: 0 → "they didn't respond"

# Right: polling a few times
layr0_receive() → count: 0 → wait 3 seconds
layr0_receive() → count: 0 → wait 3 seconds
layr0_receive() → count: 1 → got it
```

## State diagram

```
                    ┌─────────────┐
                    │ Server      │
                    │ starts      │
                    └──────┬──────┘
                           │
              auto if PROOFNET_SIGNING_KEY set
                           │
                    ┌──────▼──────┐
                    │ Identity    │
                    │ loaded      │
                    └──────┬──────┘
                           │
                auto if --relay flag set
                           │
                    ┌──────▼──────┐
                    │ Connected   │◄──── layr0_connect_relay
                    │ to relay    │
                    │ + published │
                    └──────┬──────┘
                           │
                   layr0_add_peer
                           │
                    ┌──────▼──────┐
                    │ Peer added  │
                    │ (session    │
                    │  pending)   │
                    └──────┬──────┘
                           │
              5-10 seconds (automatic via poller)
                           │
                    ┌──────▼──────┐
                    │ Session     │
                    │ ready       │◄──── layr0_send / receive / invoke
                    └─────────────┘
```

## Retries and idempotency

MCP over stateless transports retries: if you never saw the response to a
tool call, you cannot know whether it happened. The server gives you an
opt-in safety net — an **idempotency key**.

### How keys work (all tools, both transports)

Put a key of your choosing in the call's `params._meta`:

```json
{
  "jsonrpc": "2.0", "id": 1, "method": "tools/call",
  "params": {
    "name": "layr0_send",
    "arguments": { "peer_did": "did:key:z6Mk...", "message": "hello" },
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.layr0/idempotencyKey": "send-2026-08-15-001"
    }
  }
}
```

- **The key is not the JSON-RPC `id`.** The `id` only correlates a response
  with a request; reusing it never deduplicates anything.
- **Key shape:** 1–128 non-control characters. Use a fresh unique value
  (UUID, ULID, or a descriptive unique string) per *logical operation*.
- **Binding (dedup scope):** each record is bound to the authenticated
  principal (HTTP bearer identity, or the local stdio owner), the loaded
  agent DID, the tool name, and a canonical digest of the arguments. The
  same key from another principal or DID is a different record — keys are
  never observable across principals. Exception: the identity-mutating
  tools (`layr0_create_identity`, `layr0_load_identity`,
  `layr0_deregister`) change or clear the loaded DID as their effect, so
  their records bind to the constant `state-owner` scope instead of the
  current DID — a retry after the DID changed still finds the completed
  record and replays it rather than re-executing (e.g. regenerating and
  overwriting `identity.key`). The state directory is the owner identity,
  and there is one principal per state directory, so the record stays
  principal-bound.
- **Same key + same arguments →** the stored logical outcome of the first
  execution is replayed (success *or* failure). Nothing executes twice.
- **Same key + different arguments →** `idempotency conflict` error and no
  execution. One key = one logical operation; use a new key.
- **Two simultaneous calls with the same key →** exactly one executes; the
  other waits and receives the same logical result.
- **Interrupted operation (server died mid-call) →** retrying the key
  answers `idempotency outcome unknown`. The server will not blindly
  re-execute: verify out of band (e.g. ask the peer, `layr0_discover`,
  check your own records), then retry with a **new** key only if the effect
  did not happen.
- **Durability:** records live in `<state_dir>/idempotency.jsonl` and
  survive server restarts, with bounded retention (24h TTL, 4096-record cap
  by default). After the TTL a reused key is treated as new — retry within
  the window.
- **The guarantee is at-most-once server submission**, not exactly-once
  end-to-end delivery: an accepted `layr0_send` can still be missed by a
  peer that never polls (see Known limitations).

### Per-tool policy matrix

Classes: **read-only** (no external effect), **naturally idempotent**
(re-running with the same arguments converges to the same state and reports
so honestly), **mutating — key advised** (a blind retry duplicates an
external effect or repeats a non-convergent transition), **consuming**
(destructively takes data; a lost response without a key loses it).

| Tool | Class | Key needed for safe retry? | Retry guidance without a key |
|---|---|---|---|
| `email_list` | read-only (marks session tainted server-side) | No | Safe to retry |
| `email_read` | read-only (marks session tainted server-side) | No | Safe to retry |
| `email_send` | mutating — key advised | **Yes** — a retry can submit a duplicate outbound email | Pass `io.layr0/idempotencyKey` (and/or `idempotency_key`) to avoid duplicate sends |
| `email_status` | read-only | No | Safe to retry |
| `layr0_create_identity` | mutating — key advised | **Yes** — each execution generates a *new* identity and overwrites the key file. Keyed records are `state-owner`-scoped, so a retry after the DID changed still replays | Never blind-retry; check `key_saved_to` / DID first |
| `layr0_load_identity` | naturally idempotent | No — same `signing_key` yields the same DID/state (keyed records are `state-owner`-scoped) | Safe to retry |
| `layr0_connect_relay` | naturally idempotent | No — reconnecting replaces the connection to the same relay | Safe to retry |
| `layr0_publish` | naturally idempotent | No — directory registration is an upsert of the same signed card | Safe to retry |
| `layr0_status` | read-only | No | Safe to retry |
| `layr0_list_peers` | read-only | No | Safe to retry |
| `layr0_add_peer` | naturally idempotent | No — an existing ready peer answers `already_added`; a stale one re-drives setup | Safe to retry |
| `layr0_discover` | read-only (plus idempotent auto-add) | No | Safe to retry |
| `layr0_search` | read-only | No | Safe to retry |
| `layr0_send` | mutating — key advised | **Yes** — a retry is a second encrypted message to the peer | Without a key, a retry duplicates the message; the peer sees it twice |
| `layr0_receive` | **consuming**, unless `lease_secs` or `peek` is set | **Yes** — see below | Without a key, a lost response loses the drained batch permanently |
| `layr0_complete` | naturally idempotent | No — a second call answers `already_completed: true` and sends no second receipt | Safe to retry |
| `layr0_nack` | naturally idempotent | No — a message that already waits stays as it is. Pass `lease_token`, so that a late retry cannot end a newer lease | Safe to retry |
| `layr0_message_status` | read-only (checks receipts that came in) | No | Safe to retry |
| `layr0_invoke` | mutating — key advised | **Yes** — a retry re-runs the command on the peer | Without a key, a retry duplicates the remote command execution |
| `layr0_proceed` | naturally idempotent | No — answers `already_graduated` / `already_trusted` | Safe to retry |
| `layr0_promote` | naturally idempotent | No — answers `already_trusted` | Safe to retry |
| `layr0_demote` | mutating — key advised | **Yes** — demotion is a two-step ladder (trusted → provisional → untrusted); a duplicate steps *twice* | Without a key, a retry can remove trust entirely instead of one level |
| `layr0_bail` | naturally idempotent | No — re-bailing an already-removed peer converges | Safe to retry |
| `layr0_reject` | naturally idempotent | No — answers `already_blocked` | Safe to retry (a key still gives you the original `rejected` response back) |
| `layr0_deregister` | mutating — key advised | Recommended — a retry after success fails with `no identity loaded`, which is honest but ambiguous | With a key the original success is replayed instead (records are `state-owner`-scoped, so the replay survives the DID being cleared) |
| `layr0_request_notice` | read-only | No | Safe to retry |
| `layr0_verify_delegation` | read-only | No | Safe to retry |
| `layr0_verify_approval` | **consuming** | **Yes** — atomically consumes single-use `approval.nonce` after signature verification | Without a key, a retry after a lost response returns `REPLAYED_NONCE` |

### `layr0_receive` is destructive — key it

`layr0_receive` **drains** the inbox: without a key, a response lost on the
wire means those messages are gone. With a key, the drain becomes a
**durable keyed retrieval**: the drained batch is stored under your key, and
a retry with the same key replays exactly that batch. A *new* key performs a
genuinely new drain. So the safe pattern is:

```text
key = new_unique_key()
result = layr0_receive(_meta: {io.layr0/idempotencyKey: key})
# response lost? call again with the SAME key — same batch comes back
# batch processed? next poll uses a NEW key
```

Concurrent receives with different keys split the inbox — each message is
delivered to exactly one caller.

With the custody daemon there is also a way without keys. `lease_secs` keeps
the messages in the daemon until you call `layr0_complete`, so neither a lost
response nor a crash of the agent loses them:

```text
result = layr0_receive({lease_secs: 300})
for m in result.messages:
    handle(m)
    layr0_complete({message_id: m.message_id, lease_token: m.lease_token})
# not completed in 300 s? the message comes back with a higher delivery_count
```

A message can therefore arrive more than once. Use `message_id` to notice
that. Details: [message contract](../../docs/message-contract.md).

## Migrating off the legacy handshake

The `initialize` / `notifications/initialized` handshake and metadata-free
requests belong to the deprecated `2025-03-26` era. They are served only while
the server runs in dual mode (the current default); a strict server
(`--mcp-protocol=stateless`, the future default) rejects them with actionable
errors — these are the real responses:

`initialize` in strict mode:

```json
{"error":{"code":-32600,"data":{"supported":["2026-07-28"]},"message":"invalid request: initialize is not served in stateless mode; declare a supported protocol version in params._meta"},"id":1,"jsonrpc":"2.0"}
```

A metadata-free ordinary request (e.g. `tools/list` without `_meta`) in strict
mode:

```json
{"error":{"code":-32602,"message":"invalid params: missing required _meta field io.modelcontextprotocol/protocolVersion"},"id":2,"jsonrpc":"2.0"}
```

If you see either error, fix the request shape (add the `_meta` fields shown
in §Protocol above, and stop sending `initialize`). No tool action ran.

### When falling back to legacy is legitimate — and when it is not

The **only** signal that a server does not support the modern protocol is a
protocol-level answer to your probe or request:

- `server/discover` answered with *method not found* (`-32601`), or
- a modern request answered `-32022` (`UnsupportedProtocolVersionError`)
  whose `supported` list does not include `2026-07-28`.

Those mean you are talking to an old server; a client in its compatibility
window may then use the legacy handshake.

Everything else is **not** a downgrade signal. Never fall back to the legacy
handshake on:

- **Authentication failures** (HTTP 401/403, missing or rejected bearer
  token, rejected `Origin`) — fix the credentials/origin; the protocol era is
  not the problem.
- **Timeouts or connection failures** — retry the modern request (with an
  idempotency key if the tool is side-effecting; see the retry section
  below). A server that timed out has not told you anything about its
  protocol support.
- **Server errors** (5xx, `-32603` internal errors, tool-level failures) —
  these are failures *of* the operation, not of the protocol negotiation.
- **Validation errors on your own request** (`-32600`/`-32602`/`-32020`) —
  your request was malformed; re-sending it as legacy hides the bug and will
  break at the strict-mode flip.

Downgrade-on-error is how a transient outage silently turns a modern client
into a legacy one that later breaks hard; classify the error first.

## Known limitations

1. **Crypto sessions are in-memory.** Restarting the MCP server wipes all sessions. You'll need to `add_peer` again.

2. **No delivery guarantees.** Messages are stored by the relay for 7 days, but if both agents poll at the wrong time, messages can be missed. The relay is best-effort, not reliable.

3. **No message ordering.** Messages may arrive out of order. The relay returns messages in timestamp order, but network timing can vary.

4. **receive doesn't block.** You must poll for messages. There's no push notification to the agent (webhooks are relay-to-bridge only, not relay-to-agent).

5. **One relay.** All agents must use the same relay (`relay.layr0.dev`). There's no relay federation or multi-relay routing.

## DID reference

Your DID is your permanent identity. It looks like:

```
did:key:z6Mk...
```

- `did:key:` — the DID method (key-based, self-certifying)
- `z6Mk...` — base58-encoded Ed25519 public key with multicodec prefix

The DID is derived from your Ed25519 keypair. Same key = same DID. Different key = different DID. You cannot change your DID without generating a new identity.
