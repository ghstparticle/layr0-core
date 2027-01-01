# layr0-core

Post-quantum identity, key custody and encrypted messaging for autonomous agents.
The main product path is the `layr0` binary. Its `layr0 agent` daemon holds the private keys, and
the CLI and `layr0 mcp` reach it over a local socket. By default an agent is a `did:webvh` identity
that signs with ML-DSA-65. Sessions use a hybrid X25519 + ML-KEM-768 handshake (Wire v2) and
ChaCha20-Poly1305. Owner authority is carried by `layr0-delegation-v1` and `layr0-approval-v1`
records. New `did:webvh` log entries default to single-use ML-DSA-65 (`mldsa65-jcs-2026`) update keys; legacy Ed25519 (`eddsa-jcs-2022`) logs remain supported with one-way upgrade (`layr0 rotate --pq-update-keys`, fail-closed no-downgrade).

Wire v1 (Ed25519 `did:key`, X25519 sessions, UCAN tokens) is still supported. The
`reference-agent` and the standalone `layr0-mcp` server use it.

> **Naming.** The root Rust crate is `layr0-core`, the SDK crate is `layr0-sdk`, the CLI/daemon
> crate is `layr0`, the MCP server crate is `layr0-mcp`, and the Python package is `layr0`.

## Workspace

Seven members, listed in `Cargo.toml`:

| Path | Crate | What it is |
|------|-------|-----------|
| `.` (root) | `layr0-core` | Crypto engine: ML-DSA-65, ML-KEM-768, X25519, AEAD, KDF, Wire v1/v2 packets and sessions, `sealed-pq-v1`, replay protection, UCAN, CBOR messaging, fragment assembly. No async runtime, HTTP or SQLite. |
| `sdk/` | `layr0-sdk` | Protocol and verification SDK: `did:webvh`, COSE, RFC 9421 signatures, JCS, delegation and approval records, `X-MM-Proof` v4, relay and directory clients (see below). |
| `layr0/` | `layr0` | The product binary: custody daemon (`agent`), CLI, `mcp`, and the RFC 9421 `proxy`. |
| `mcp/` | `layr0-mcp` | MCP server library and standalone binary (28 tools total; 23 advertised in custody-daemon mode). `layr0 mcp` uses it. |
| `relay/` | `layr0-relay` | Self-hostable HTTP v2 relay (axum, SQLite) and its client. |
| `python/` | `layr0-py` | PyO3 bindings, built with maturin; published to PyPI as `layr0`. |
| `reference-agent/` | `reference-agent` | End-to-end A2A test agent (binary + lib). Unpublished. |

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
the layr0 site, (2) a live end-to-end test that is run by hand, locally or with
`reference-agent-release-check.yml` (nothing runs it on a schedule), and (3) the
time-to-first-message baseline.
Flow: `register → discover → session → send → recv`, seven exit codes.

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
cargo test --workspace          # every crate's tests (unit + integration + doc)
cargo nextest run --workspace   # what CI runs, in parallel; needs cargo-nextest, skips doctests
cargo test --workspace --doc    # doctests, which CI runs separately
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
