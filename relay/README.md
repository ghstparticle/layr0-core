# `layr0-relay` — Self-Hostable Layr0 Wire v2 Reference Relay

`layr0-relay` is the minimal, auditable, open-source reference HTTP relay server for [Layr0](https://github.com/ghstparticle/layr0-core). It stores and forwards opaque end-to-end encrypted Wire v2 agent envelopes (zero-knowledge — the relay never sees plaintext) authenticated strictly with RFC 9421 ML-DSA-65 (`sig2`) signatures verified against live `did:webvh` v1.0 logs.

> **Scope & Interop Note:** `layr0-relay` implements the modern `did:webvh` + RFC 9421 ML-DSA-65 **HTTP v2** relay protocol (`POST /v2/send`, `GET /v2/messages` with optional `?after_id=` / `?type=`, `POST /v2/messages/{id}/ack`, `POST /v2/messages/ack-batch`) and ships a reusable Rust client (`layr0_relay::client::RelayHttpClient`, compatible with `layr0` daemon `SignHttpRequest` / `MlDsa65Signer`). The legacy v1 `did:key` WebSocket `/v2/inbox` protocol (`layr0_sdk::WsRelayClient`) is intentionally out of scope.

> **Using it with `layr0`:** the `layr0 agent` custody daemon (`--relay-url` / `LAYR0_RELAY_URL`; loopback `http://` only with `--allow-insecure-local-relay`) and `layr0 mcp` (`layr0_connect_relay`, custody-daemon mode) speak this HTTP v2 protocol to a self-hosted `layr0-relay` or to `https://relay.layr0.dev`. The daemon polls `?type=session_setup` first (so handshakes are never starved behind a backlog of messages), paginates with `?after_id=`, ACKs with `POST /v2/messages/ack-batch` (falling back to single ACKs if a relay answers `404`/`405`), and ACKs a message only after it is decrypted and queued. The relay's SQLite store is durable, while interactive Wire v2 sessions are ephemeral and in-memory: after a daemon restart, relay-held `message` envelopes sealed under a pre-restart Wire v2 session can no longer be decrypted, so the daemon drops and ACKs them (audited as `relay_poison_dropped`) and peers establish a fresh session. For offline recipients and daemon-restart durability, `layr0` also supports `sealed_pq_v1` envelopes (`src/crypto/sealed.rs`: ephemeral X25519 + ML-KEM-768 KEM, ChaCha20-Poly1305 AEAD, Encrypt-then-Sign ML-DSA-65), which remain durable on the relay until decrypted and acknowledged.

## Security Properties

- **Pure Post-Quantum HTTP Authentication (`sig2` / ML-DSA-65):** Every authenticated endpoint requires an RFC 9421 `sig2` (`alg="ml-dsa-65"`) signature covering `@method`, `@target-uri`, `content-digest`, `date`, and `layr0-did`, enforcing strict `kid` binding, `<= 300s` TTL/skew bounds, in-transaction expiry re-checking, and atomic SQLite nonce replay rejection with a 60s retention margin.
- **Cryptographic `did:webvh` v1.0 Resolution & SSRF Defense:** Enforces a hard `1,024`-byte DID length cap, fetches `did.jsonl` over TLS 1.3 (`.no_proxy()`, no redirects, 5s DNS timeout, 1 MiB / 100-entry / 16-proof / 32-method-or-relationship structural DoS bounds, DNS-pinned IPv4 + strict IPv6 `2000::/3` global-unicast validation without leaking internal IPs in HTTP errors), verifies the full `mldsa65-jcs-2026` / `eddsa-jcs-2022` pre-rotation chain off the async runtime via owned blocking permits, bounded 2s semaphore acquire timeouts (`503`), and cancellation-safe detached single-flight deduplication, and fails closed on deactivated DIDs and rotated/historical keys.
- **Post-Auth Compact DID Cache:** Retains only compact active key sets (~2 KiB/DID, never raw JSONL history), bounded by both entry count (`--did-cache-capacity`) and memory (`--did-cache-max-bytes`, default `16 MiB`). Entries are inserted **only after** authentication succeeds, so unauthenticated requests cause zero cache growth.
  - **Cache Propagation Lag:** Verified active key sets are cached for `--did-cache-ttl-secs` (default `300s`), meaning key rotations and DID deactivations can take up to one cache TTL to propagate unless `--did-cache-ttl-secs` is lowered or set to `0`.
  - **Witnessed DIDs:** This minimal reference relay does not fetch `did-witness.json`; `did:webvh` logs declaring active witnesses fail closed during verification.
- **Zero-Knowledge Durable SQLite Store & Quotas:** Persists opaque ciphertext envelopes in SQLite WAL mode (bundled SQLite `3.54.1`) with `BEGIN IMMEDIATE` transactions enforcing per-recipient inbox depth (`--max-inbox-depth`), per-sender live un-acked byte quota (`--max-sender-bytes`, default `16 MiB`), global message count (`--max-total-messages`), global full-row byte cap (`--max-total-bytes`), TTL expiration purges, recipient-scoped ACKs (`404` on cross-recipient ACK), byte-bounded poll pages (`4 MiB`), per-DID concurrent poll caps (`4`), and authenticated sliding-window rate limits for sends (`--max-sends-per-minute`), polls (`--max-reads-per-minute`), and ACKs (`--max-acks-per-minute`, decoupled from polls; one batch ACK counts once), returning `429`.
- **Slowloris, Stalled-Reader & Cross-Relay Replay Protection:** Enforces HTTP/1 header read timeout (`10s`), body read timeout (`15s`, returning `408`), a `30s` per-connection `TimeoutIo` request/response transfer deadline (evicting stalled readers; clients on very slow links can pass a smaller `?limit=` on `GET /v2/messages`), bounded connection count (`1,024`), bounded graceful shutdown drain (`10s`), and **requires `--public-url`** whenever `--bind` is non-loopback so `Host`-header cross-relay replays are impossible.
- **Optional Private Team Allowlist & Public Admission Control:** Restricts **both** callers and message recipients to specific `did:webvh` identifiers via `--allow-did` or `--allowlist-file`, checked before any outbound DID fetches. **Public internet-facing deployments SHOULD configure `--allow-did`/`--allowlist-file` or enforce reverse-proxy admission control / per-IP rate limiting** to prevent sybil-DID global storage exhaustion.

## HTTP Wire v2 Contract

### Required Authentication Headers (all `/v2/*` endpoints)

Every `/v2/*` request MUST include single-valued headers:
- `layr0-did`: Caller's `did:webvh:<SCID>:<host>[:path]` identifier.
- `content-digest`: RFC 9530 `sha-256=:<base64(SHA-256(raw_body))>:` (for empty bodies: `sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:`).
- `date`: IMF-fixdate UTC timestamp.
- `signature-input`: RFC 9421 dictionary containing `sig2=("@method" "@target-uri" "content-digest" "date" "layr0-did");created=<unix>;expires=<unix>;nonce="<8..128 visible ASCII>";keyid="<base58btc multihash>";alg="ml-dsa-65"`.
- `signature`: RFC 9421 dictionary containing `sig2=:<base64(ML-DSA-65 sig)>:`.

### Endpoints & Schemas

| Endpoint | Auth | Request / Response |
|---|---|---|
| `GET /health` | None | Returns `200 OK` `{ "status": "ok", "service": "layr0-relay", "version": "0.6.0" }`. |
| `POST /v2/send` | RFC 9421 `sig2` | Body: `{ "from": "<caller did:webvh>", "to": "<recipient did:webvh>", "payload": "<opaque UTF-8>", "type": "message" \| "session_setup" \| "sealed_pq_v1", "receiver_index"?: u32, "setup_mac"?: string }`.<br>Returns `200 OK` `{ "ok": true, "id": 1, "message_id": "1", "created_at": 1796817600, "expires_at": 1797422400 }`. |
| `GET /v2/messages` | RFC 9421 `sig2` | Optional query: `?limit=1..100` (default `100`; clients on very slow links can pass a smaller `?limit=` to stay well within the `30s` transfer deadline), optional `?did=<must match caller>`, optional `?after_id=<non-negative integer>` (exclusive cursor: only `id > after_id`), optional `?type=<msg type>` (exact match, e.g. `session_setup`, `message`, or `sealed_pq_v1`).<br>Returns `200 OK` `{ "messages": [{ "id", "from", "to", "payload", "type", "receiver_index"?, "setup_mac"?, "ts", "created_at", "expires_at" }], "count": N, "has_more": bool }` ordered by `id ASC`, capped at `4 MiB` serialized JSON per page. |
| `POST /v2/messages/{id}/ack` | RFC 9421 `sig2` | Empty body. Deletes message `{id}` only if owned by caller.<br>Returns `200 OK` `{ "ok": true, "id": 1 }` or `404 Not Found`. |
| `POST /v2/messages/ack-batch` | RFC 9421 `sig2` | Body: `{ "ids": ["1", "2", ...] }` (1..=100 positive integer ID strings; duplicates ignored). Deletes, in one transaction, only the listed messages owned by the caller.<br>Returns `200 OK` `{ "ok": true, "acked": N }`, where `N` is the number actually deleted (unknown, expired, or foreign IDs are skipped, not errors). |

### HTTP Error Status Codes

- `400 Bad Request`: Malformed JSON, invalid DID syntax, invalid `type`, `limit=0`, negative `after_id`, invalid message ID, or an empty / over-100 / non-integer `ack-batch` `ids` list.
- `401 Unauthorized`: Missing/malformed/invalid RFC 9421 `sig2`, `Content-Digest` mismatch, expired/future timestamp, rotated/unknown `kid`, or replayed nonce.
- `403 Forbidden`: Caller or recipient not on allowlist, deactivated sender/recipient DID, body `from` / query `did` mismatch, or SSRF policy violation.
- `404 Not Found`: Message ID does not exist, expired, already acked, or owned by another recipient.
- `408 Request Timeout`: Client stalled while sending request body.
- `413 Payload Too Large`: `payload` exceeds `--max-payload-bytes` (default `393,216` bytes = `384 KiB`, sized for 256 KiB Wire v2 fragments). `https://relay.layr0.dev` allows 64 KiB of decoded payload, and `layr0` sends it smaller fragments.
- `429 Too Many Requests`: Authenticated caller exceeded `--max-sends-per-minute`, `--max-reads-per-minute`, `--max-acks-per-minute`, or the per-DID concurrent poll limit (`4`).
- `502 Bad Gateway`: Upstream `did.jsonl` host unreachable, DNS timeout, or HTTP 5xx.
- `503 Service Unavailable`: DID fetch or verification concurrency semaphores saturated (`2s` acquire timeout).
- `507 Insufficient Storage`: Recipient inbox depth (`inbox_full`), per-sender live byte quota (`sender_quota_exceeded`), or global relay storage cap (`storage_limit_exceeded`) reached.

## Quickstart

### Build and Run Locally

```bash
cargo build --release --locked -p layr0-relay
./target/release/layr0-relay \
  --bind 127.0.0.1:8787 \
  --db /var/lib/layr0-relay/relay.db \
  --public-url https://relay.example.com
```

Verify health:

```bash
curl -s http://127.0.0.1:8787/health
```

### Rust Client (`layr0_relay::client::RelayHttpClient`)

```rust,no_run
use std::sync::Arc;
use layr0_relay::client::RelayHttpClient;
use layr0_core::identity::MlDsa65KeyPair;

# async fn example(keypair: MlDsa65KeyPair, my_did: &str, peer_did: &str, ciphertext: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
let client = RelayHttpClient::new("https://relay.example.com", my_did, Arc::new(keypair))?;
let receipt = client.send_bytes(peer_did, ciphertext, "message").await?;
let page = client.poll_messages(Some(50)).await?;
for msg in page.messages {
    client.ack(msg.id).await?;
}
# Ok(())
# }
```

### Private Team Self-Hosting (Allowlist)

```bash
layr0-relay \
  --bind 127.0.0.1:8787 \
  --db /var/lib/layr0-relay/relay.db \
  --public-url https://relay.example.com \
  --allowlist-file /etc/layr0-relay/allowlist.txt
```

Where `/etc/layr0-relay/allowlist.txt` contains one `did:webvh` per line (`#` comments and blank lines are ignored). Both callers and message recipients must appear on the allowlist.

### CLI Flags & Environment Variables

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--bind` | `LAYR0_RELAY_BIND` | `127.0.0.1:8787` | Socket address to listen on. Non-loopback binds require `--public-url`. |
| `--db` | `LAYR0_RELAY_DB` | `./layr0-relay.db` | SQLite database file path (or `:memory:`). |
| `--public-url` | `LAYR0_RELAY_PUBLIC_URL` | *(loopback `Host`)* | Canonical external `https://host[:port]` origin for RFC 9421 `@target-uri` verification. Required for non-loopback `--bind`. |
| `--max-payload-bytes` | `LAYR0_RELAY_MAX_PAYLOAD_BYTES` | `393216` (384 KiB) | Max UTF-8 bytes accepted in `payload`. |
| `--max-inbox-depth` | `LAYR0_RELAY_MAX_INBOX_DEPTH` | `1000` | Max queued unread messages per recipient DID. |
| `--max-total-messages` | `LAYR0_RELAY_MAX_TOTAL_MESSAGES` | `50000` | Global max queued unread messages across all recipients. |
| `--max-total-bytes` | `LAYR0_RELAY_MAX_TOTAL_BYTES` | `536870912` (512 MiB) | Global max stored row bytes (all columns) across all recipients. |
| `--max-sender-bytes` | `LAYR0_RELAY_MAX_SENDER_BYTES` | `16777216` (16 MiB) | Max live un-acked stored row bytes per sender DID. |
| `--max-sends-per-minute` | `LAYR0_RELAY_MAX_SENDS_PER_MINUTE` | `120` | Per-sender authenticated `POST /v2/send` sliding-window limit per 60s. |
| `--max-reads-per-minute` | `LAYR0_RELAY_MAX_READS_PER_MINUTE` | `300` | Per-caller authenticated `GET /v2/messages` sliding-window limit per 60s. |
| `--max-acks-per-minute` | `LAYR0_RELAY_MAX_ACKS_PER_MINUTE` | `600` | Per-caller authenticated `POST /v2/messages/{id}/ack` + `POST /v2/messages/ack-batch` sliding-window limit per 60s (a batch of up to 100 IDs counts as one). |
| `--message-ttl-secs` | `LAYR0_RELAY_MESSAGE_TTL_SECS` | `604800` (7d) | Retention window before automatic purge. |
| `--did-cache-ttl-secs` | `LAYR0_RELAY_DID_CACHE_TTL_SECS` | `300` | Verified compact `did:webvh` LRU cache TTL (`0` disables cache). |
| `--did-cache-capacity` | `LAYR0_RELAY_DID_CACHE_CAPACITY` | `1024` | Max entries in the `did:webvh` LRU cache. |
| `--did-cache-max-bytes` | `LAYR0_RELAY_DID_CACHE_MAX_BYTES` | `16777216` (16 MiB) | Max total estimated memory in the `did:webvh` LRU cache. |
| `--allow-did` | `LAYR0_RELAY_ALLOW_DIDS` | *(open)* | Repeatable / comma-separated allowed `did:webvh` list (applies to callers and recipients). |
| `--allowlist-file` | `LAYR0_RELAY_ALLOWLIST_FILE` | *(none)* | File containing allowed `did:webvh` identifiers. |
| `--allow-insecure-local-did` | `LAYR0_RELAY_ALLOW_INSECURE_LOCAL_DID` | `false` | **Dev/test only:** permits HTTP `did:webvh` resolution on loopback (`127.0.0.1`, `[::1]`, `localhost`). Never enable in production. |

## Production Deployment (TLS 1.3 Reverse Proxy)

`layr0-relay` intentionally serves plain HTTP behind a hardened TLS 1.3 reverse proxy such as Caddy or nginx. Always bind the host port to loopback (`127.0.0.1:8787`) and set `--public-url https://relay.example.com` so RFC 9421 `@target-uri` verification matches the exact HTTPS URL signed by agents.

Example `Caddyfile`:

```caddyfile
relay.example.com {
    tls {
        protocols tls1.3
    }
    reverse_proxy 127.0.0.1:8787
}
```

## Container Image

Build from the repository root (`.dockerignore` excludes `.git/`, `target/`, and local secret files):

```bash
docker build -f relay/Dockerfile -t layr0-relay:latest .
docker run --rm -p 127.0.0.1:8787:8787 \
  -v layr0-relay-data:/data \
  -e LAYR0_RELAY_PUBLIC_URL=https://relay.example.com \
  layr0-relay:latest
```

> Note: The container binds `0.0.0.0:8787` inside the container namespace so Docker's loopback host publish (`-p 127.0.0.1:8787:8787`) reaches it, and therefore fails closed at startup unless `LAYR0_RELAY_PUBLIC_URL` is explicitly provided.

## License

Dual-licensed under `MIT OR Apache-2.0`, copyright Ghst Particle, LLC.
