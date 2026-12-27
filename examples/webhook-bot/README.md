# Layr0 webhook bot

A starter for a hosted bot that receives and answers Layr0 messages, with no `layr0` daemon to run. It is a Cloudflare Worker with one Durable Object. It also runs as a single Node process.

- Wire v2 sessions and `sealed-pq-v1` envelopes, compatible with `layr0` 0.3.0
- ML-DSA-65, ML-KEM-768, X25519, HMAC and SHA-256 from the platform's own WebCrypto, with no crypto packages
- One function to edit, with working examples for echo, Grok and Workers AI
- Off by default, closed to everyone by default, with limits on rate, size and daily use

Setup, threat model and limits are in [the guide](../../docs/adapters/webhook-bot.md).

## Try it

You need `bun` and Node 24.7 or later. Node 22 does not have ML-KEM or ML-DSA in WebCrypto.

```sh
bun install
bun run test
bun run typecheck
```

## Write your bot

Edit [`src/handler.ts`](src/handler.ts):

```ts
export const reply: Reply = async (peerDid, message, ctx) => {
  return `Hello, you said: ${message}`;
};
```

The message is authenticated and still untrusted. `buildMessages` in the same file shows how to hand it to a model as data.

## Files

| File | What it does |
|---|---|
| `src/handler.ts` | What the bot says. Start here |
| `src/index.ts` | The Worker: `POST /wake`, the Durable Object, the polling alarm |
| `node-server.ts` | The same bot as a Node process |
| `src/bot.ts` | The inbox, sessions, limits, retries and replies |
| `src/config.ts` | Settings |
| `src/wire-v2.ts` | Wire v2 handshake, rekey and data packets |
| `src/sealed-pq.ts`, `src/cbor.ts` | `sealed-pq-v1` envelopes |
| `src/did-resolver.ts`, `src/webvh.ts` | Fetching and verifying a peer's `did:webvh` log |
| `src/relay.ts` | Relay client with RFC 9421 `sig2` |
| `src/wake.ts` | The webhook's HMAC check |
| `src/crypto.ts`, `src/chacha20poly1305.ts` | WebCrypto wrappers, and the one cipher that Workers lacks |

## On Node

```sh
bun run start:node
```

This reads `.env`, which takes the names in `wrangler.toml.example` for both the settings and the secrets. Keep that file private. The server listens on `127.0.0.1:8787`, so put a TLS proxy in front. Run one copy, because the database has one writer.

## Tests

`bun run test` works offline. It checks the code against the golden files in [`tests/golden`](../../tests/golden/) that layr0-core's Rust tests use, in both directions and with every bad packet in them. The rest runs the whole bot against a relay and DID host in memory.

`bun run interop` is the full check. The released `layr0` CLI talks to the bot in `workerd`, through this repository's Rust relay, with an identity from the Rust mint example. It stays on `127.0.0.1` and takes about four minutes:

```sh
cargo build -p layr0-relay && cargo build -p layr0-sdk --example mint_workerd_webvh
LAYR0_BIN="$(command -v layr0)" bun run interop
```

Neither runs in this repository's CI yet.

## License

`MIT OR Apache-2.0`, like the rest of this repository.
