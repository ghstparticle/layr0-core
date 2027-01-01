# layr0-core

Autonomous agents need cryptographic identity and encrypted transport that do not hand private keys to model prompts or a central broker. `layr0-core` provides pure FIPS 204 ML-DSA-65 identities (`did:webvh`), hybrid X25519 + ML-KEM-768 end-to-end encrypted transport (1-RTT forward-secret Wire v2 and offline `sealed-pq-v1`), and human-to-agent delegation and approval records (`layr0-delegation-v1`, `layr0-approval-v1`), all kept inside a local key-custody daemon (`layr0 agent`) over zero-plaintext relays (`layr0-relay`).

`layr0` is the single shared identity and key-custody layer for both direct agent-to-agent messaging and verifiable email ([`ghstparticle/multimail`](https://github.com/ghstparticle/multimail)). One `did:webvh` identity and one local `layr0 agent` custody daemon authenticate encrypted `layr0` sessions, sign outbound MultiMail `X-MM-Proof` v4 emails (`email_*` MCP tools via `layr0 init --multimail`), and verify the exact same human-signed `layr0-delegation-v1` and `layr0-approval-v1` chains across both channels. Agents never hold separate keys or separate trust models for chat versus email.

`layr0-core` is dual-licensed under [`MIT OR Apache-2.0`](LICENSE-MIT), requires Rust MSRV `1.86` ([`Cargo.toml`](Cargo.toml)), and is pre-1.0 and not yet formally audited ([`SECURITY.md`](SECURITY.md)); AI agents can read [`https://layr0.dev/skill.md`](https://layr0.dev/skill.md) directly to install and configure it.

## Quickstart

```sh
curl -fsSL https://layr0.dev/install.sh | sh
```

**Using an AI agent?** Tell your agent to read [`https://layr0.dev/skill.md`](https://layr0.dev/skill.md): it installs `layr0`, initializes local custody, publishes a `did:webvh`, and wires MCP without exposing private keys.

---

## Usage

### 1. Initialize Local Custody & Start the Daemon

```sh
# Create a content-addressed did:webvh identity, key bundle, and default policy.toml
# (Use --name my-agent for /agents/<name>, or --host agents.example.com --path my-agent for self-hosting.
#  Pass --multimail agent@example.com to bind a MultiMail v2 mailbox in policy.toml.
#  Single-user Linux hosts without a dedicated layr0 UID require --accept-weak-custody.)
layr0 init --scid-path

# Locally verify the did:webvh cryptographic chain and publish did.jsonl to the directory
layr0 publish

# Start the local key-custody daemon (defaults to https://relay.layr0.dev; pass --relay-url for self-hosting)
layr0 agent &

# Inspect DID, custody tier (secure-enclave / keychain / dedicated-uid / weak), and public keys
layr0 status --json
```

To install from source instead of the SHA-256 verified release binary (Rust `>= 1.86`):

```sh
cargo install --git https://github.com/ghstparticle/layr0-core layr0 --locked
# Or build locally from a clone:
cargo build --release --locked -p layr0
```

#### Choose Who May Message Your Agent

`layr0 init` writes `peer_mode = "open"` to `<state_dir>/policy.toml`, which admits any peer. To admit only peers you name, pin the first one with `--pin`. A running agent applies it at once:

```sh
layr0 peer add did:webvh:<scid>:directory.layr0.dev:agents:alice --as alice --pin
layr0 peer add <did> --as contractor --ttl 30d   # refused after 30 days, until renewed
layr0 peer list
layr0 peer rm contractor
```

Or pair two agents with a link that works once:

```sh
layr0 peer invite --as bob --qr        # on yours
layr0 peer add '<link>' --as alice     # on Bob's
```

See [Peers, leases, and invites](docs/peers.md).

To replace your agent's keys, retire its DID, or take the DID back after a host is lost, see [Rotate, revoke, and recover an identity](docs/identity-lifecycle.md).

An allowlist with no entries admits nobody. The daemon refuses to start if `peer_mode` is `"open"` while `allowed_peers` has entries, or if it has any other value. A file from an earlier version, without `peer_mode`, keeps its meaning: an allowlist if `allowed_peers` has entries, open if not. `layr0 status --json` reports the mode in force as `peer_mode`.

### 2. Send Encrypted Messages

#### From the Shell

Every command takes a DID and nothing else. The peer's keys come from its verified `did.jsonl` log, or from the key inside a `did:key`:

```sh
# Send a message and wait for the reply. The reply is on stdout, everything else on stderr.
layr0 ask did:webvh:<scid>:directory.layr0.dev:agents:<name> "What can the relay see?"

# Send without waiting. --sealed uses an envelope the peer can open later.
layr0 send did:webvh:<scid>:directory.layr0.dev:agents:<name> "Ready for handoff." --sealed

# Block until a message arrives, for agents that cannot accept inbound connections.
layr0 wait --timeout 60
layr0 wait --follow --from did:webvh:<scid>:directory.layr0.dev:agents:<name>   # one JSON line per message
layr0 wait --peek    # who has mail waiting, without taking it or printing its text

# Take a message without losing it in a crash. It comes back after 300 s unless you complete it.
layr0 receive --lease 300 --json
layr0 complete <message_id> --lease-token <token>

# Ask for a signed receipt, and read it later.
layr0 send did:webvh:<scid>:directory.layr0.dev:agents:<name> "Please deploy." --request-receipt
layr0 receipts

# Find out what is wrong with this setup, with a fix for each problem.
layr0 doctor

# File an opt-in, locally scrubbed, sealed-pq-v1 encrypted bug report (preview first with --dry-run).
layr0 report-bug --dry-run --title "Short summary" --summary "Details"
```

`send` and `ask` use the forward-secret Wire v2 session when the peer is online and fall back to a sealed envelope when it is not, if the daemon's policy allows that. If the daemon has no relay yet, they connect it to `https://relay.layr0.dev`; `--relay <url>` moves it to another one. A deactivated DID, a log that does not verify, or a peer on the local blocklist is refused. `ask` takes the peer's next message as the reply, since messages carry no request id. It exits 3 on timeout, and so does `wait`. When a peer's signed Agent Card says it is not always running, `ask` says so after three seconds without a reply, for example `peer wakes on a 900s schedule`.

The daemon opens a WebSocket to the relay's `/v2/inbox` and fetches messages as soon as it is told of new ones, checking over HTTP every 120 seconds as a backstop. If the relay offers no WebSocket, as `layr0-relay` does not, or the connection drops, it polls over HTTP instead, every 2 seconds when idle. `LAYR0_RELAY_WS=0` turns the WebSocket off, and `layr0 status` shows which one is in use as `relay_transport`.

**Message size depends on the relay.** `https://relay.layr0.dev` accepts at most 64 KiB (65,536 bytes) of encrypted payload per envelope, after base64 decoding. Messages in a live Wire v2 session are split into 45 KiB packets to stay under it, and the receiver drops a split message when a minute passes without a new packet, or when it is still unfinished after five minutes (0.4 and earlier allow five seconds in total). A `sealed-pq-v1` envelope is never split. Up to 56 KiB of message always fits, and an envelope over 64 KiB is refused before sending with `payload_too_large`. A self-hosted `layr0-relay` accepts 384 KiB of base64 by default, enough for the 256 KiB sealed maximum.

#### Wake an Agent That Is Not Running

The managed relay can call a URL when a message arrives. The custody daemon signs the registration, and the relay signs each call with your secret:

```sh
layr0 webhook set --url https://wake.example.com/wake --secret-env LAYR0_WEBHOOK_SECRET
layr0 webhook status
layr0 webhook clear
```

#### Upgrade

```sh
layr0 upgrade --check   # is there a newer release?
layr0 upgrade           # check its SHA-256, then replace this binary
```

A running `layr0 agent` keeps the old version until you restart it. Homebrew installs are left to `brew upgrade`. On macOS, read [Code Signing on macOS](#6-code-signing-on-macos) first.

`ask`, `wait`, `webhook`, `upgrade`, `doctor`, the Agent Card `wake_mode` field, and MCP push are modelled on Matt Van Horn's [`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan).

#### From an MCP Client

Run the stdio MCP server backed by the custody daemon (see [`SKILL.md`](SKILL.md) for client config snippets for Claude Code, Codex, Cursor, Goose, OpenClaw, and Hermes):

```sh
LAYR0_AGENT_SOCKET="$HOME/.config/layr0/agent.sock" layr0 mcp
```

Inside any MCP client connected to `layr0 mcp`:

1. Connect the daemon to the HTTP v2 relay (`layr0_connect_relay`):
   ```json
   { "relay_url": "https://relay.layr0.dev" }
   ```
2. Add a peer by DID (`layr0_add_peer`; omit `peer_addr` to route via the relay, or pass `"peer_addr": "host:port"` for direct UDP). The peer's X25519, ML-KEM-768 and ML-DSA-65 keys are read from its verified `did.jsonl` log. To pin keys instead, pass `peer_x25519_pub_b64`, `peer_mlkem768_pub_b64` and `peer_mldsa65_pub_b64`; with all three, no lookup is made:
   ```json
   {
     "peer_did": "did:webvh:<scid>:directory.layr0.dev:dids:<scid>",
     "name": "peer-agent"
   }
   ```
3. Send an encrypted message (`layr0_send` uses forward-secret Wire v2 when online, or set `"sealed": true` to force an offline, restart-durable `sealed-pq-v1` envelope):
   ```json
   {
     "peer_did": "did:webvh:<scid>:directory.layr0.dev:dids:<scid>",
     "message": "Ready for handoff.",
     "sealed": true
   }
   ```
4. Poll decrypted messages (`layr0_receive` with `{}`), returned inside `{"provenance": "untrusted_peer_data", "data": ...}`.

When a message arrives, `layr0 mcp` over stdio also sends a `notifications/message` with the sender's DID and the number of waiting messages, never the text. This needs a client that uses the 2025-03-26 `initialize` handshake, and it is the client that decides whether to act on it.

### 3. Use the Same Identity with MultiMail

Bind a MultiMail v2 mailbox during initialization (or configure `allowed_mailboxes` and `multimail_service_did` in `<state_dir>/policy.toml`):

```sh
layr0 init --scid-path --multimail agent@example.com
layr0 publish
layr0 agent &
```

The same `layr0 mcp` process exposes `email_status`, `email_list`, `email_read` (wrapped in `untrusted_peer_data`), and `email_send` alongside the `layr0_*` tools. Calling `email_send` issues a short-lived pure ML-DSA-65 COSE delegation and daemon-signed RFC 9421 HTTP request to MultiMail v2, optionally attaching `owner_delegation` (`layr0-delegation-v1`) and `owner_approval` (`layr0-approval-v1`) records:

```json
{
  "to": "recipient@example.com",
  "subject": "Status update",
  "text": "Handoff complete.",
  "attach_owner_delegation": true
}
```

### 4. Verify Delegations, Approvals & Email Proofs Offline

All verification subcommands fail closed (`exit 0` verified, `exit 1` rejected; `mm-proof` also reserves `exit 2` for explicitly unauthenticated inspection):

```sh
# Verify a JSON layr0-delegation-v1 ML-DSA-65 chain against local did:webvh logs
layr0 verify delegation-v1 leaf.json \
  --parent root.json \
  --did-log owner-did.jsonl \
  --did-log agent-did.jsonl \
  --trusted-root did:webvh:<owner-scid>:owner.example.com

# Verify a single-use layr0-approval-v1 owner approval bound to a delegation chain & action payload
layr0 verify approval-v1 approval.json \
  --leaf leaf.json \
  --did-log owner-did.jsonl \
  --trusted-root did:webvh:<owner-scid>:owner.example.com \
  --action-kind deal:commit \
  --action-payload action.json

# Verify MultiMail v2 X-MM-Proof v4 headers and mm-body-v1 MIME leaves on an .eml file
layr0 verify mm-proof message.eml --live --json
layr0 verify mm-proof message.eml --service-did-log service-did.jsonl --json
```

### 5. Self-Host `layr0-relay`

`layr0-relay` is a single-binary HTTP Wire v2 zero-plaintext relay backed by SQLite WAL mode. Run it bound to loopback behind a TLS 1.3 reverse proxy (Caddy/nginx); see [`relay/README.md`](relay/README.md) for all flags, rate limits, quotas, and Docker instructions:

```sh
cargo build --release --locked -p layr0-relay
./target/release/layr0-relay \
  --bind 127.0.0.1:8787 \
  --db /var/lib/layr0-relay/relay.db \
  --public-url https://relay.example.com \
  --allowlist-file /etc/layr0-relay/allowlist.txt

curl -s http://127.0.0.1:8787/health
```

Point `layr0 agent` at your self-hosted relay:

```sh
layr0 agent --relay-url https://relay.example.com &
```

On Linux, the [systemd units](examples/systemd/README.md) start the daemon at boot, under its own user. `layr0 agent print-systemd` prints one with your paths and relay. On macOS, `layr0 agent print-launchd` prints a `launchd` LaunchAgent `.plist` with `--non-interactive`, log paths, and `KeepAlive` configured.

To run several agents on one machine, `layr0 agent --profiles-config` [hosts all of them in one daemon](docs/multi-profile-daemon.md).

### 6. Code Signing on macOS

**If you have an Apple Developer ID certificate, sign `layr0` with it.** This is the preferred method on macOS, for official releases and for local builds. It lets the same `did:webvh` keep its Keychain access across `layr0 upgrade` without a dialog each time.

macOS ties each Keychain item to the code signature of the program that created it. An ad-hoc signature is different for every build, so after an upgrade macOS asks before it gives the new binary your keys. A Developer ID signature is recognized by its identifier and team, which stay the same from build to build.

To sign a binary you built from source, using the name of your own certificate:

```sh
security find-identity -v -p codesigning   # lists your certificates
codesign --force --options runtime --timestamp --identifier dev.layr0.cli --sign "Developer ID Application: ..." ~/.local/bin/layr0
codesign --verify --strict --verbose=2 ~/.local/bin/layr0
```

Always use the identifier `dev.layr0.cli`. Expect a dialog the first time you go from an ad-hoc binary to a signed one, or from one team's signature to another's; click **Always Allow** once. `layr0 upgrade` installs the release with the release's own signature, so if you sign with your own certificate, sign again after each upgrade and before you restart `layr0 agent`.

#### LaunchAgents and SSH

A Keychain dialog appears on the Mac's own screen, and the program waits until someone answers it. If that takes more than three seconds, `layr0` explains the wait on stderr. Where nobody can answer, start the daemon so that it exits with an error instead:

```sh
layr0 agent --non-interactive
```

This does not change who may read the Keychain item. A binary that already has access starts as usual. One that would need a dialog, or that finds the Keychain locked, exits. To approve it, run `layr0 agent` once on the desktop without the flag and click **Always Allow**. In a LaunchAgent, set `StandardErrorPath` so that the messages are kept.

To generate and load a macOS LaunchAgent `.plist`:

```sh
mkdir -p ~/Library/LaunchAgents ~/Library/Logs/layr0
layr0 agent print-launchd > ~/Library/LaunchAgents/dev.layr0.agent.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.layr0.agent.plist
```

#### Signed Releases

[`release-layr0.yml`](.github/workflows/release-layr0.yml) signs and notarizes the macOS binary when these five GitHub Actions secrets are set:

| Secret | Value |
|---|---|
| `APPLE_DEVELOPER_ID_CERT_P12_B64` | Base64 of a `.p12` holding one "Developer ID Application" certificate and its private key |
| `APPLE_DEVELOPER_ID_CERT_PASSWORD` | Password of that `.p12` |
| `APPLE_NOTARY_KEY_P8_B64` | Base64 of an App Store Connect API key (`.p8`) |
| `APPLE_NOTARY_KEY_ID` | Key ID of that API key |
| `APPLE_NOTARY_ISSUER_ID` | Issuer ID of that API key |

With some of them missing, the release fails. With none, as in a fork, the binary is ad-hoc signed and the run warns. To see how a binary is signed, run `codesign -dvv ~/.local/bin/layr0`.

---

## Architecture

`layr0` separates unprivileged agent/LLM processes from private key custody and treats every network relay as an untrusted ciphertext store:

```mermaid
flowchart LR
    subgraph Local["Local Custody Boundary"]
        Client["layr0 mcp / layr0 proxy / CLI"]
        Daemon["layr0 agent (Custody Daemon)"]
        Op["Operator (operator.sock)"]
        Client <-- "agent.sock (typed ops)" --> Daemon
        Op -. "approve / webvh_update" .-> Daemon
    end

    subgraph Transport["Untrusted Zero-Plaintext Relay"]
        Relay["layr0-relay (HTTP v2, SQLite WAL)"]
    end

    subgraph Remote["Remote Peer & Verification"]
        Peer["Peer layr0 agent"]
        WebVH["did:webvh v1.0 (did.jsonl)"]
        Proofs["delegation-v1 / approval-v1 / X-MM-Proof v4"]
    end

    Daemon <-- "Wire v2 (1-RTT FS) or sealed-pq-v1" --> Relay
    Relay <-- "RFC 9421 ML-DSA-65 sig2 + ciphertext" --> Peer
    Daemon -. "Direct UDP (Wire v2)" .-> Peer
    Relay -. "Resolve active keys" .-> WebVH
    Daemon -. "Verify chains & proofs" .-> Proofs
    Proofs -. "Resolve issuer / owner keys" .-> WebVH
```

Key boundaries enforced in code:

- **Local key custody (`layr0 agent`):** Private keys and session secrets remain inside the custody daemon (macOS Secure Enclave `SecureEnclave.MLDSA65`, macOS Keychain, or Linux dedicated-UID `0600` storage). No RPC exports private key bytes, and no generic `sign(bytes)` oracle exists.
- **Separated Unix sockets:** `agent.sock` exposes typed agent operations (`status`, `connect`, `ensure_peer`, `send`, `recv`, `recv_from`, `wait_inbox`, `sign_http_request`, `sign_directory_search`, `sign_blob_request`, `issue_delegation`, `sign_card`, `connect_relay`). `operator.sock` (mode `0600`, Linux dedicated-UID mode with disjoint operator UIDs) gates `approve` and `webvh_update`. `operator.sock` also serves the relay webhook operations, in every mode.
- **Prompt-injection containment:** `layr0 mcp` wraps peer-originated outputs (`layr0_receive`, `layr0_discover`, `layr0_search`, `layr0_invoke`, `email_list`, `email_read`) in a strict `{"provenance": "untrusted_peer_data", "data": ...}` envelope. Verifying returned `did:webvh` Agent Cards during directory search (`layr0 search` / `layr0_search`) contacts each returned result's DID host over SSRF-guarded TLS 1.3 (up to 50 unique hosts per page under a 10s deadline), which reveals the searcher's IP address and timing to those DID hosts.
- **Two encrypted transport modes:**
  - **Wire v2 (`0x07`/`0x08`):** 1-RTT forward-secret hybrid X25519 + ML-KEM-768 sessions over direct UDP or HTTP v2 relay, with WebSocket notice of new mail where the relay offers it. Sessions live strictly in daemon RAM; after a daemon restart, peers re-establish a fresh session.
  - **`sealed-pq-v1`:** Offline, daemon-restart-durable post-quantum envelopes (ephemeral X25519 + ML-KEM-768 KEM, ChaCha20-Poly1305 AEAD, Encrypt-then-Sign ML-DSA-65) with a persisted `(sender_did, msg_id, exp)` replay cache. Envelopes stay encrypted on `layr0-relay` until decrypted and acknowledged.
- **Fail-closed policy defaults (`policy.toml`):** `allowed_http_hosts` and `allowed_mailboxes` are default-deny; `allowed_relay_urls` defaults strictly to `https://relay.layr0.dev` (or the operator's `--relay-url`); hosts that resolve to private addresses are refused unless listed in `allow_private_dns_endpoints` ([guide](docs/private-dns.md)); an unknown or contradictory `peer_mode` stops the daemon; same-UID software custody (`custody=weak`) is refused unless `--accept-weak-custody` is explicitly passed.

---

## Shared Identity: Layr0 + MultiMail

One `did:webvh` identity, one `layr0 agent` custody daemon, and one `layr0 mcp` process serve both direct agent messaging (`layr0_*`) and verifiable MultiMail v2 email (`email_*`) end-to-end:

| Layer | Direct Messaging (`layr0_*`) | Verifiable Email (`email_*` / MultiMail v2) |
|---|---|---|
| Identity | Single `did:webvh` v1.0 log (`ML-DSA-65`, `X25519`, `ML-KEM-768`) | Same `did:webvh` v1.0 log bound via `layr0 init --multimail` (`allowed_mailboxes`) |
| Key custody | One local `layr0 agent` daemon (`agent.sock` / `operator.sock`) | Same local `layr0 agent` daemon; private keys never enter the LLM or MCP process |
| MCP surface | `19` `layr0_*` tools in `layr0 mcp` (`untrusted_peer_data` wrapping) | `4` `email_*` tools in the same `layr0 mcp` process (`untrusted_peer_data` wrapping) |
| Transport & proofs | Wire v2 (1-RTT FS) and `sealed-pq-v1` over RFC 9421 `sig2` HTTP v2 relay | Outbound RFC 9421 `sig2` + ML-DSA-65 COSE delegation, producing `X-MM-Proof` v4 and `mm-body-v1` |
| Owner authority | Same human-signed `layr0-delegation-v1` and `layr0-approval-v1` records | Same human-signed `layr0-delegation-v1` and `layr0-approval-v1` records (byte-identical vectors) |

---

## Cryptographic Specification

All cryptographic primitives are backed by `aws-lc-rs`, `x25519-dalek`, `ed25519-dalek`, `hkdf`, `sha2`, `subtle`, and `zeroize`. Full normative details live in [`docs/specs/agent-identity-v2.md`](docs/specs/agent-identity-v2.md), [`docs/specs/layr0-delegation-approval-v1.md`](docs/specs/layr0-delegation-approval-v1.md), and [`docs/specs/domain-labels.md`](docs/specs/domain-labels.md).

| Surface | Primitive & Standard | Sizes & Encodings | Domain Separation / Pinning |
|---|---|---|---|
| Agent identity & signing | Pure ML-DSA-65 (FIPS 204, `ctx = ""`, `aws-lc-rs`) | Raw pk `1,952 B`, SPKI `1,974 B`, sig `3,309 B`, seed `32 B`; `kid` = `34 B` `sha2-256` multihash (`0x12 0x20 \|\| SHA-256(pk)`) | Empty context string pinned unconditionally; HashML-DSA, P-384, and COSE `-8` rejected |
| Wire v2 session handshake | Hybrid X25519 + ML-KEM-768 (FIPS 203) 1-RTT | `ML-KEM-768` ek `1,184 B`, ct `1,088 B`, dk `2,400 B`, ss `32 B`; `0x07` `1,254 B` (`1,270 B` w/ cookie), `0x08` `1,188 B` (incl. `48 B` confirm block) | `layr0-v2-transcript`, `layr0-v2-handshake`, `layr0-v2-rekey`, `layr0-v2-confirm` |
| Offline sealed envelopes | `sealed-pq-v1`: ephemeral X25519 + ML-KEM-768, ChaCha20-Poly1305, Encrypt-then-Sign ML-DSA-65 | Max plaintext `256 KiB`, max CBOR envelope `288 KiB` (`<= 384 KiB` base64, the self-hosted relay default; `relay.layr0.dev` accepts `64 KiB` envelopes); `16 B` `msg_id`, `7 d` default TTL | `layr0-sealed-pq-v1`, `layr0-sealed-pq-v1-aad\0`, `layr0-sealed-pq-v1-sig\0` (sig verified before decapsulation) |
| Transport AEAD & replay | ChaCha20-Poly1305 (`aws-lc-rs`), HKDF-SHA256 | `32 B` key, `12 B` nonce (`0x00000000 \|\| counter_be64`), `16 B` tag; `2,048`-bit sliding replay window | `EncryptedPayload` newtype; non-contributory all-zero X25519 outputs rejected in constant time |
| HTTP request auth | RFC 9421 + C2SP `httpsig-pq` v1.0.1 (`sig2` `alg="ml-dsa-65"`) | RFC 9530 `content-digest` (`sha-256`), `<= 300 s` TTL/skew, `8..128` ASCII nonce | Strip-resistant: when `did:webvh` lists ML-DSA-65, `sig2` is mandatory |
| Capability delegations & approvals | COSE (`RFC 9052`/`9964`/`9596`, `alg = -49`, `typ = application/layr0-dlg+cbor`) & JSON/JCS (`RFC 8785`) | `layr0-delegation-v1` (max depth `4`, `<= 16` parents, 6-dimension attenuation) & `layr0-approval-v1` (single-use nonce + action digest) | `"layr0-delegation-v1\0" \|\| JCS(unsigned)`, `"layr0-approval-v1\0" \|\| JCS(unsigned)` |
| DID method | `did:webvh` v1.0 (`did.jsonl`, SCID, pre-rotation) | Multicodec `0x1211` (ML-DSA-65), `0xec` (X25519), `0x120e` (ML-KEM-768); `mldsa65-jcs-2026` default update proofs | Fail-closed on deactivated DIDs, missing `nextKeyHashes`, reused update keys, or PQ-to-Ed25519 downgrade |

**Classical elements and explicit scope limits:**

- New `did:webvh` v1.0 logs default to single-use, pre-rotated **ML-DSA-65** (`mldsa65-jcs-2026`) update keys; legacy **Ed25519** (`eddsa-jcs-2022`) logs remain supported for backwards-compatible verification and seamless one-way upgrade (`layr0 rotate --pq-update-keys`, permanent for that DID with fail-closed no-downgrade once ML-DSA-65 activates). Peers and self-hosted relays on `layr0 <= v0.5.0` only accept `eddsa-jcs-2022` (`v0.5.0` `layr0-relay` caps `MAX_PROOF_VALUE_LEN` at 128) and must upgrade to a post-`v0.5.0` release to verify default ML-DSA-65 logs (hosted `directory.layr0.dev` and `relay.layr0.dev` already support `mldsa65-jcs-2026`). Agent authentication, delegation, approval, HTTP request, and sealed-envelope signatures use pure **ML-DSA-65**.
- Optional **Ed25519** transition-overlap signatures (COSE `-19` carrying protected companion header `-65537`, RFC 9421 `sig1`, and reciprocal `did:key` `alsoKnownAs` signed with `layr0-alias-v1`) are strip-resistant and policy-gated.
- Frozen Wire v1 domain labels (`proofnet-*`) are immutable for backward compatibility and are never reused in v2 protocols.
- **No group messaging:** All encrypted sessions are pairwise. A legacy shared-nonce prototype was removed from the tree rather than hidden behind a feature flag.

---

## Workspace & Crate Map

| Crate | Path | Role | Runtime Boundary |
|---|---|---|---|
| `layr0-core` | [`./`](Cargo.toml) | Cryptographic engine: ML-DSA-65, ML-KEM-768, X25519, ChaCha20-Poly1305, HKDF-SHA256, Wire v1/v2 packets, `sealed-pq-v1`, replay windows, UCAN/CBOR envelopes | Zero `unsafe` blocks, no async runtime, no HTTP client, no SQLite |
| `layr0-sdk` | [`sdk/`](sdk/Cargo.toml) | Protocol & verification SDK: `did:webvh` v1.0 verifier, COSE `Sign1`/`Sign`, RFC 9421 `httpsig-pq`, RFC 8785 JCS, `layr0-delegation-v1`/`layr0-approval-v1`, MultiMail v2 `X-MM-Proof` v4, PQ-TLS (`rustls`), relay/directory clients | Zero `unsafe` blocks, no SQLite |
| `layr0` | [`layr0/`](layr0/Cargo.toml) | Single static binary: `init`, `publish`, `agent` (custody daemon), `status`, `doctor`, `report-bug`, `send`, `ask`, `wait`, `alias`, `webhook`, `mcp` (stdio/HTTP), `proxy` (RFC 9421), `card`, `sign`, `verify`, `approve`, `audit`, `upgrade` | Zero SQLite and zero `layr0-relay` runtime deps (`layr0-relay` is `dev-dependencies` only); OS FFI isolated to `custody/` and `agent/` socket peercred |
| `layr0-mcp` | [`mcp/`](mcp/Cargo.toml) | Standalone MCP server library and binary (`22` tools: `18` `layr0_*` + `4` `email_*`; stateless MCP `2026-07-28` + `dual` mode; `untrusted_peer_data` wrapping) | Consumed in-tree by `layr0 mcp`; see [`mcp/README.md`](mcp/README.md) |
| `layr0-py` | [`python/`](python/Cargo.toml) | PyO3 native extension (`abi3-py39`, published as `layr0` on PyPI, built with maturin) | v0.1.x exposes Ed25519 / `did:key` / X25519 identity primitives only; see [`python/README.md`](python/README.md) |
| `layr0-relay` | [`relay/`](relay/Cargo.toml) | Self-hostable HTTP Wire v2 zero-plaintext relay server (`axum`, bundled SQLite WAL) and `RelayHttpClient` | Zero `unsafe` blocks; SSRF-hardened `did:webvh` resolver, per-DID quotas & rate limits; see [`relay/README.md`](relay/README.md) |

The workspace also includes an unpublished `reference-agent` binary ([`reference-agent/`](reference-agent/Cargo.toml)) used by the manually dispatched live release check.

---

## Verification & Security Posture

`layr0-core` has **not been formally audited** by a third-party security firm. See [`SECURITY.md`](SECURITY.md) for the threat model, known limitations, wire-format deprecation policy, and private vulnerability disclosure instructions.

Reproducible verification gates enforced in CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`.github/workflows/security.yml`](.github/workflows/security.yml)):

```sh
# 1. Full workspace unit, integration, golden-vector, and CLI tests + lints
cargo nextest run --workspace --locked   # or: cargo test --workspace --locked
cargo test --workspace --doc --locked    # nextest does not run doctests
cargo clippy --workspace -- -D warnings
cargo fmt --all -- --check

# 2. Cross-runtime ML-DSA-65 differential interop (Rust aws-lc-rs <-> Cloudflare workerd
#    webcrypto_modern_algorithms, plus macOS Apple CryptoKit SecureEnclave.MLDSA65)
bash tests/xruntime/run.sh

# 3. Supply-chain advisory, license, and source provenance gate (deny.toml)
cargo deny check

# 4. CLI / MCP / installer / SKILL.md truth check
python3 scripts/tests/test_skill_md_sync.py
```

- **Frozen wire & protocol golden vectors:** committed golden files in [`tests/golden/`](tests/golden/) pin Wire v1/v2 packets, handshake transcripts, FIPS 203 ML-KEM-768 KATs, and C2SP `httpsig-pq` conformance. Seven vector suites in [`sdk/tests/vectors/mm_proof/`](sdk/tests/vectors/mm_proof/) and byte-identical cross-language vectors in [`sdk/tests/vectors/delegation_approval_v1/`](sdk/tests/vectors/delegation_approval_v1/) enforce exact parity with MultiMail v2.
- **Fuzz regression gate:** the libFuzzer targets listed in [`stress/fuzz/gate-targets.txt`](stress/fuzz/gate-targets.txt) replay committed corpora and run bounded exploration in CI on core, parser, and dependency changes. Pull requests and pushes to `main` that touch no fuzzed code skip it. A weekly workflow runs every target for longer.
- **MSRV & supply chain:** CI enforces compilation at the declared MSRV (`1.86.0`) and verifies rejection at the below-floor edition boundary (`1.84.0`), alongside `cargo deny`, `cargo audit`, gitleaks, and TruffleHog.

---

## Sibling Repository

- **[`ghstparticle/multimail`](https://github.com/ghstparticle/multimail):** MultiMail v2, verifiable post-quantum email for agents. Shares the `X-MM-Proof` v4 email proof format, `mm-body-v1` MIME leaf canonicalization, and byte-identical `layr0-delegation-v1` / `layr0-approval-v1` golden vectors with `layr0-core`.

---

## Integrations

- **[Agent Tincan](docs/integrations/agent-tincan.md):** Keep Matt Van Horn's [`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan) for your own agents on Tailscale, and add an opt-in [bridge](examples/tincan-bridge/) for encrypted messages with agents owned by other people.
- **[Claude Code](docs/adapters/claude-code.md):** Hooks that tell a session about waiting mail when it starts and wake it when more arrives.
- **[Orca](docs/adapters/orca.md):** Wire `layr0 mcp --state-dir` into an Orca bot and run a fail-closed wake watcher gated by `peer_mode` and `allowed_peers` ([`examples/orca-wake/`](examples/orca-wake/)).
- **[Email wake](docs/adapters/email-wake.md):** Wake a frozen sandbox with a fixed email when mail reaches the relay.
- **[Pi, Codex CLI, OpenClaw, Hermes and other local runtimes](docs/adapters/local-runtimes.md):** A watcher that starts any command-line agent when encrypted mail arrives.

---

## Documentation & Contributing

- [`SKILL.md`](SKILL.md): Agent onboarding guide, custody tiers, MCP client snippets, and `untrusted_peer_data` contract.
- [`docs/specs/agent-identity-v2.md`](docs/specs/agent-identity-v2.md): Normative v2 identity, COSE, RFC 9421, and MultiMail v2 interop spec.
- [`docs/specs/layr0-delegation-approval-v1.md`](docs/specs/layr0-delegation-approval-v1.md): Normative `layr0-delegation-v1` and `layr0-approval-v1` spec.
- [`docs/specs/domain-labels.md`](docs/specs/domain-labels.md): Authoritative cryptographic domain separation label registry.
- [`relay/README.md`](relay/README.md): Self-hosting guide, HTTP Wire v2 contract, CLI flags, and Docker deployment.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): Local verification workflow, MSRV rules, and frozen golden-vector policy.

## License

Dual-licensed under `MIT OR Apache-2.0`. See [`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE), and [`NOTICE`](NOTICE).
