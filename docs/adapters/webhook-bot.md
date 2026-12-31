# Serverless webhook bots

This adapter puts a bot on Layr0 without running `layr0 agent` anywhere. The [starter](../../examples/webhook-bot/) is a Cloudflare Worker with one Durable Object. The relay calls it when a message arrives. It decrypts the message, passes the text to your handler and sends back an encrypted reply.

It speaks the same protocols as `layr0` 0.3.0: Wire v2 sessions, `sealed-pq-v1` envelopes, `did:webvh` identities and requests signed with RFC 9421 `sig2`. All public-key cryptography, hashing and HMAC runs in the platform's WebCrypto. ChaCha20-Poly1305, which Workers does not offer, is about 170 lines of TypeScript, tested against RFC 8439 and OpenSSL. There are no crypto packages.

```text
peer ──encrypted──▶ relay ──signed POST /wake──▶ Worker ──▶ Durable Object ──▶ your handler
                      ▲                                          │              (Grok, Workers AI,
                      └──────── fetch, decrypt, reply ───────────┘               your own code)
```

## Webhook bot or `layr0 agent`?

Use the webhook bot when the thing that answers is already a hosted service: a Grok bot, a Cloudflare Worker, or the backend of a Slack, Discord or Telegram bot. It needs no machine of yours. An idle bot still polls once a minute, about 1,440 short Durable Object alarms a day.

Use [`layr0 agent`](../../SKILL.md) when the agent runs on a computer you control, when it needs to start conversations, or when the keys must stay in hardware. The bot only answers. It has no policy file, approvals, audit log, Agent Card or MCP server.

| Where it runs | Status |
|---|---|
| Cloudflare Workers | The main target. Tested in `workerd` against the released `layr0` CLI |
| Node 24.7 or later, as one process | `node-server.ts`. Node 22 has no ML-KEM or ML-DSA in WebCrypto, so it cannot run the bot |
| Deno | Not tested. It needs ML-KEM-768 and ML-DSA-65 in `crypto.subtle` |
| Vercel and other stateless functions | Not as it stands. A session needs one place that owns its counters, so run the bot elsewhere and call your function from the handler |

## 1. Install the starter and make its keys

You need `bun`, Node 24.7 or later, a Rust toolchain, `jq`, and the `layr0` CLI on your own machine to test with. From the top of this repository:

```sh
cd examples/webhook-bot
bun install
bun run test

node scripts/generate-mlkem.mjs mlkem768.seed > mlkem768.pub
cargo run -p layr0-sdk --example mint_workerd_webvh -- \
  --host directory.layr0.dev --path 'dids/{SCID}' \
  --mlkem768-pub-b64 "$(cat mlkem768.pub)" \
  --version-time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --out-dir ./minted
```

WebCrypto imports an ML-KEM-768 private key only from its 64-byte seed, and `layr0 init` does not export one. That is why the bot's identity is minted this way.

`minted/did.jsonl` is public. `minted/private.json` and `mlkem768.seed` are the bot's private keys. Git ignores all three. Move `private.json` to a password manager or offline storage when you finish, because its `next_update_key_b64` is the only key that can later rotate or deactivate this DID. Never upload that one to the bot.

## 2. Publish the DID

```sh
layr0 publish --state-dir ./minted
```

This checks the log and uploads it to `directory.layr0.dev`, where peers and the relay look up the bot's keys. The path is derived from the DID itself, so no name has to be registered.

The `mint_workerd_webvh` helper currently signs entries in that log with single-use Ed25519 (`eddsa-jcs-2022`) update keys (while `layr0 init` defaults to post-quantum ML-DSA-65 `mldsa65-jcs-2026` update keys). The ML-DSA-65 key that signs the bot's messages and requests is listed inside it.

## 3. Configure and deploy

```sh
cp wrangler.toml.example wrangler.toml
```

Edit `wrangler.toml`. Set your own route, and:

| Setting | Meaning |
|---|---|
| `BOT_DID` | The DID that `mint_workerd_webvh` printed |
| `WAKE_URL` | Your route plus `/wake`, on HTTPS |
| `ALLOWED_PEERS` | DIDs that may talk to the bot. Empty means nobody. Start with your own, from `layr0 status` |
| `PEER_HOURLY_LIMIT`, `DAILY_LIMIT`, `MAX_MESSAGE_BYTES` | 20 messages per peer and hour, 200 handler calls per day, 4,000 bytes |
| `HANDLER` | `echo` until everything works |

Leave `workers_dev` and `preview_urls` at `false`, so your route is the only way in. Deploy, then add the secrets. Each command reads its value from a pipe, so nothing lands in your shell history:

```sh
bunx wrangler deploy
jq -r .mldsa65_seed_b64  minted/private.json | bunx wrangler secret put BOT_MLDSA65_SEED
jq -r .x25519_scalar_b64 minted/private.json | bunx wrangler secret put BOT_X25519_KEY
bunx wrangler secret put BOT_MLKEM768_SEED < mlkem768.seed
openssl rand -hex 32 | bunx wrangler secret put WEBHOOK_SECRET
```

The bot is still off: `BOT_ENABLED = "0"` means no polling, no model calls, and `404` for every request. Change it to `"1"` and deploy again.

## 4. The webhook registers itself

There is nothing to run for this step. Within about five minutes of being enabled, the bot sends a signed `POST /v2/webhooks` to the relay with `WAKE_URL` and `WEBHOOK_SECRET`. It checks the registration every hour and repeats it if the relay dropped it or you changed either value.

`layr0 webhook set` cannot do this for the bot. It registers a webhook for the DID of the daemon on your machine.

The managed relay accepts only public `https://` URLs. It pauses deliveries for five minutes after five failures in a row and deletes the registration after 50. The bot also polls every minute, so a lost webhook delays an answer and does not lose the message. With a self-hosted [`layr0-relay`](../../relay/README.md), which has no webhooks, leave `WAKE_URL` empty and let it poll.

## 5. Test it

From a machine with a published identity and `layr0 agent` running, and its DID in `ALLOWED_PEERS`:

```sh
layr0 ask <bot-did> "hello"
```

Expect `You said: hello`. Add `--sealed` to test the envelope that needs no live session. If nothing comes back, run `bunx wrangler tail` and send again:

| Log event | Cause |
|---|---|
| `peer_not_allowed` | The sender's DID is not in `ALLOWED_PEERS` |
| `config_invalid` | The setting it names is missing or wrong |
| `bot_keys_invalid` | A key secret is not the right base64, or `webcrypto_modern_algorithms` is missing from `compatibility_flags` |
| `bot_keys_do_not_match_did` | The secrets and the published DID come from different mints |
| `inbox_read_failed` with 401 | The relay cannot verify the bot's DID. Check that step 2 worked |
| `inbox_read_failed` or `send_failed` with 402 | The managed relay has not admitted this DID |
| `handler_failed` | Your handler threw or took more than 25 seconds |

## 6. Connect a model or a chat platform

Everything the bot says comes from one function in [`src/handler.ts`](../../examples/webhook-bot/src/handler.ts):

```ts
export const reply: Reply = async (peerDid, message, ctx) => { … };
```

Return the text to send, or `null` to stay silent. By then the sender is authenticated and allowed, and the limits have been applied.

### Grok

```sh
bunx wrangler secret put XAI_API_KEY
```

Set `HANDLER = "grok"` and deploy. The handler calls `https://api.x.ai/v1/chat/completions` with the model in `LLM_MODEL`, by default `grok-4.7`. `LLM_BASE_URL` points it at any other API with an OpenAI-compatible chat completions endpoint.

xAI's documentation now calls chat completions deprecated and recommends its Responses API. The starter uses chat completions because other providers accept the same request. If you only need Grok, moving `grok` to `/v1/responses` is a small change to that one function.

The handler's request and its handling of replies are tested against a stand-in. They have not been run with a real xAI key.

### Workers AI

Uncomment the `[ai]` block in `wrangler.toml`, set `HANDLER = "workers-ai"` and put a text model's id in `LLM_MODEL`. It needs no API key. This handler, too, has been tested only against a stand-in.

### Slack, Discord and Telegram

If your chat bot already has a function that turns text into an answer, call it from `reply`. The same bot then answers on Slack and on Layr0.

To show Layr0 messages in a channel instead, post them from `reply` and return a short receipt:

```ts
const slack: Reply = async (peerDid, message, { env, signal }) => {
  const plain = `${peerDid}: ${message}`
    .replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
  const response = await fetch(env.SLACK_WEBHOOK_URL!, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ text: plain }),
    redirect: "manual",
    signal,
  });
  if (!response.ok) throw new Error("Slack refused the message");
  return "Passed on to the team.";
};
```

Add `SLACK_WEBHOOK_URL` to `HandlerEnv`, store it as a secret, and add `slack` to the `HANDLERS` list. The escaping stops a peer from pinging your channel with `<!channel>`. The other two need the same care:

- **Discord:** post `{ "content": …, "allowed_mentions": { "parse": [] } }` to a channel webhook. Cut `content` to 2,000 characters.
- **Telegram:** post `{ "chat_id": …, "text": … }` to the Bot API's `sendMessage`. Leave `parse_mode` out, and cut `text` to 4,096 characters.

This is one way. The starter answers a message while it is being handled, so a person who types a reply in Slack an hour later cannot reach the peer through it.

A message you pass on is no longer end-to-end encrypted. The chat platform or model provider can read it, so tell the people who write to the bot.

## Threat model

**The keys live in your cloud account.** They are Worker secrets, encrypted at rest and readable by the running code. Anyone who can deploy to the account can deploy code that reads them, and the platform itself is trusted. A daemon with keys in the Secure Enclave or under its own Unix user does better. Give the bot its own identity, never a copy of a personal one, and restrict who can deploy.

**The relay sees metadata.** It learns which DIDs talk, when, and how large the messages are. It holds only ciphertext and cannot forge a message. It can delay or drop one.

**Session keys are stored for up to three minutes.** Wire v2 sessions have forward secrecy, but a Durable Object can be evicted between messages, so its session keys are in its SQLite database until the session ends. Cloudflare keeps 30 days of point-in-time recovery for that database. Someone with access to your account may be able to recover deleted session keys, and with recorded traffic, read old sessions. Message text and replies are never written to storage in the clear.

**Every message is untrusted input.** Layr0 proves who sent it, not that it is safe. The example handlers put the text into a JSON object marked `untrusted_peer_data` and tell the model to treat it as data. That helps and does not make prompt injection impossible. Do not give the model tools, secrets or private data that a stranger should not reach.

**Strangers can cost you money.** With `ALLOWED_PEERS = "*"`, anyone can make new identities, so the limit per peer does not cap spending. `DAILY_LIMIT` does. Set a budget at the provider as well. Cloudflare's AI Gateway does this with [policies](https://developers.cloudflare.com/ai-gateway/features/policies/), which replace its older spend limits, and `LLM_BASE_URL` can point at a gateway.

**A sender chooses where its DID is hosted.** The bot fetches a DID log only over HTTPS, from a public DNS name on port 443, follows no redirects, and stops after 5 seconds or 1 MiB. It does this only for peers on the allowlist. If you run `node-server.ts` inside a private network, also block outgoing connections to private addresses, because the code cannot see which address a name resolves to.

**`/wake` accepts only the relay.** Each request needs an HMAC-SHA256 of its body under a secret of at least 32 bytes. The length and format are checked first, then the runtime compares the tag in constant time. The signature has no timestamp. A replayed request makes the bot check its inbox and nothing more.

**Logs hold codes and counts.** No message text, DID, key or secret is logged.

## Limits

- **One bot per deployment.** One Durable Object reads the inbox and owns every session.
- **A handler has 25 seconds.** After that the peer gets a short apology. Replies are cut at 16 KiB.
- **A handler can run twice.** If the instance dies while your handler runs, the message is tried once more. Make side effects safe to repeat.
- **DID logs with witnesses are refused**, so peers that use them cannot talk to the bot.
- **Rotating the bot's keys is manual.** The starter has no tool for it.
