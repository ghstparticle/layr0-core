# layr0-core

Cryptographic identity and messaging primitives for agent-to-agent (A2A) communication.
A library, not a VPN — no daemon, no TUN, no root. Every agent is an Ed25519 identity
(`did:key`); messages are end-to-end encrypted with ChaCha20-Poly1305; authorization is carried
by UCAN capability tokens.

> **Naming.** The root Rust crate is `layr0-core`, the SDK crate is `layr0-sdk`, the CLI/daemon
> crate is `layr0`, the MCP server crate is `layr0-mcp`, and the Python package is `layr0`.

## Workspace

| Path | Crate | What it is |
|------|-------|-----------|
| `.` (root) | `layr0-core` | Crypto engine: AEAD, KDF, sessions, replay protection, Ed25519 identity, `did:key`, UCAN authorization, CBOR messaging, fragment assembly. |
| `sdk/` | `layr0-sdk` | Standalone agent + relay/directory clients (see below). |
| `python/` | `layr0` | PyO3 bindings, built with maturin; published to PyPI as `layr0`. |
| `reference-agent/` | `reference-agent` | The canonical end-to-end A2A agent (binary + lib). |

## `src/` modules (`layr0-core`)

- `crypto/` — AEAD (ChaCha20-Poly1305), HKDF-SHA256, MAC, replay window, session state machine.
- `identity/` — Ed25519 keypair, X25519 derivation, `did:key`, BLAKE2 fingerprint.
- `auth/` — UCAN tokens, capability hierarchy, oversight modes.
- `message/` — CBOR envelope, fragment assembly, task lifecycle.
- `protocol/` — wire format.
- `routing/` — peer table, index table (O(1) lookup), cryptokey routing.
- `attestation/` — verifiable attestation receipts / VC export.
- `signal/` — signaling / congestion.
- `session_manager.rs` — bytes-in / bytes-out encrypt/decrypt API (no daemon).
- `types.rs` — `EncryptedPayload` newtype, session keys, oversight modes. `error.rs` — crate errors.

## SDK (`layr0-sdk`)

- `StandaloneAgent` — primary entry point: binds its own UDP socket, manages crypto sessions
  in-process, optional relay.
- `WsRelayClient` (`ws_relay`) — the relay client used by the reference path; WebSocket NAT
  traversal via the public relay. (`RelayClient` is an older client; `HttpRelayClient` is
  `#[deprecated]`.)
- `DirectoryClient` — directory service client.
- `AgentCard` / `Capability` — Agent Card sign/verify.
- `TaskHandle` / `TaskState` — task handles.

## reference-agent

The canonical A2A agent — one binary, one flow — used three ways: (1) the quickstart rendered on
the layr0 site, (2) the live CI end-to-end integration test (nightly or explicit manual dispatch), and (3) the
time-to-first-message baseline. Flow: `register → discover → session → send → recv`, seven exit codes.

```bash
cargo run --bin reference-agent -- \
  --relay https://relay.layr0.dev \
  --directory https://directory.layr0.dev \
  [--peer did:key:...]
```

No `--peer` = responder (server) mode; with `--peer` = initiator. Emits one JSON line per run.

## Security

- `EncryptedPayload` newtype enforces ciphertext-only outbound transport **at compile time** —
  plaintext cannot bypass encryption.
- Constant-time comparisons (`subtle::ConstantTimeEq`) for all secret-dependent branching.
- `zeroize` on secret key material.
- 2048-bit sliding replay window per session — never weaken it.
- Session setup is authenticated: `setup_mac` uses a labeled HKDF key derived from the static DH
  secret and binds role + receiver index.

See [SECURITY.md](SECURITY.md) for the threat model and disclosure policy.

## Build & test

```bash
cargo build --workspace
cargo test --workspace          # core + SDK + reference-agent tests (unit + integration)
cargo bench --bench hotpath     # crypto hot-path microbenchmarks
cd python && maturin develop    # build + install the `layr0` Python bindings locally
```

## Public relay

```rust
use layr0_sdk::ws_relay::WsRelayClient;
let relay = WsRelayClient::connect("wss://relay.layr0.dev/ws", &identity).await?;
```

The relay forwards opaque encrypted bytes; it never sees plaintext.

## Related

- [`layr0-mcp`](mcp/) (in this workspace) — a ready-to-use MCP server that
  exposes these primitives as tools for AI agents.
- Public services: `relay.layr0.dev` (NAT-traversal relay) and `directory.layr0.dev`
  (Agent Card directory).

## Sensitive gate (org machines)

The repo ships a **local, fail-closed** sensitive-content gate — deliberately **no CI
variant** (CI scanning would expose the private pattern list to public run logs).
Tracked hooks in `.githooks/` scan staged content at commit (L1) and the outgoing range
at push (L2); the scan engine and the private pattern list live **outside this tree**
and are connected at scan time. Provision once per clone (re-runnable):

```sh
bash scripts/sensitive-gate-bootstrap.sh   # arms core.hooksPath -> .githooks
```

Public allowlists live under `.github/actions/sensitive-scan/references/`. Full design:
[docs/SENSITIVE-GATE.md](docs/SENSITIVE-GATE.md).

## Rules

- All commits carry a `Co-Authored-By` trailer naming the model that authored them
  (e.g. `Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>`).
- Never disarm the gate hooks (`core.hooksPath`) to get a commit or push through —
  fix or allowlist the finding instead.

## License

Dual-licensed under `MIT OR Apache-2.0` — see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
