# reference-agent

The canonical layr0 A2A agent. **One binary, one flow, seven exit codes.** Used three ways:

1. **Quickstart** — what the Layr0 site renders verbatim. New users run it to prove their install works against staging.
2. **Live integration test** — run by hand against production, either [locally](#running-the-e2e-test-locally) or by dispatching the `reference-agent-release-check` workflow. Nothing runs it on a schedule. Ordinary PRs run the local workspace tests without live staging. The test passes only if two allowlisted test identities complete an encrypted round-trip within the T2FM budget.
3. **T2FM baseline source of truth** — emits one JSON line per run with stage-level timings. The release check uploads them as an artifact.

If the reference-agent is broken, layr0 is broken. Treat regressions here as release blockers.

For Rust callers, `run()` returns the success report by value and failures as
`(Box<RunResult>, ReferenceError)`. Existing tuple matching, report methods and
field access still work; use `*report` when an owned `RunResult` is needed.
The CLI JSON schema and exit codes are unchanged.

For decrypted server messages, oversight callbacks, caller logs and encrypted
reply routing use the DID admitted by authenticated session setup, resolved from
the decrypted peer ID. Relay-provided sender labels cannot override that identity.
Missing or ambiguous peer mappings drop the message. Blocked traffic is dropped
before decryption: its callback annotation comes from an unverified receiver index
and does not authenticate that packet's sender. The default handler drops it;
custom handlers must not treat that annotation as proof of caller identity.
Public echo remains the compatibility demo; this attribution fix does not turn
it into a protected resource.

## Architecture

```
   ┌─────────────────┐        ┌────────────────────────┐
   │ SigningIdentity │        │ directory.layr0.dev    │
   │ (Ed25519, did:k)│───┬───▶│ register_card (signed) │
   └─────────────────┘   │    └────────────────────────┘
           │             │    ┌────────────────────────┐
           │             └───▶│ get_card(peer_did)     │
           │                  └────────────────────────┘
           ▼
   ┌─────────────────┐        ┌────────────────────────┐
   │ derive_dh_keypair       │ WsRelayClient          │
   │ → X25519        │───┬───▶│ send_session_setup     │
   └─────────────────┘   │    │ send(encrypted, "msg") │
           │             │    │ recv() (WebSocket)       │
           ▼             │    └────────────────────────┘
   ┌─────────────────┐   │
   │ SessionManager  │◀──┘
   │  add_peer       │
   │  prepare_out    │   plaintext never leaves this box
   │  process_in     │
   └─────────────────┘
```

Every edge off the `SessionManager` box carries AEAD ciphertext. The relay and directory see opaque bytes plus routing metadata.

## Stages and timings

The binary measures wall-clock duration of each stage and reports it as `stage_times` in the final JSON line. T2FM (Time-To-First-Message) is the sum.

| Stage | What it measures |
|-------|------------------|
| `register` | Build + sign an `AgentCard`, POST it to the directory. |
| `discover` | Fetch the peer's card from the directory and derive their X25519 public key from their `did:key`. |
| `session`  | `SessionManager::add_peer`, send our session_setup, wait for the peer's session_setup, stamp their receiver index. |
| `send`     | `prepare_outbound` (AEAD encrypt) + relay POST `/send`. |
| `recv`     | Wait for a relayed `message` from the peer, base64-decode, `process_inbound` (AEAD decrypt + auth). |

Budgets (against staging): **p50 T2FM < 3 s, p99 T2FM < 10 s.** Tracked in `docs/benchmarks/2026-04-14-t2fm-baseline.md`.

## CLI

```bash
# Server mode — register and wait for inbound greetings.
cargo run --bin reference-agent -- \
  --relay https://relay.layr0.dev \
  --directory https://directory.layr0.dev

# Initiator mode — register, dial peer, send greeting, wait for decrypted echo.
cargo run --bin reference-agent -- \
  --relay https://relay.layr0.dev \
  --directory https://directory.layr0.dev \
  --peer did:key:z6Mk...

# Server mode with oversight — Monitored by default, one peer Blocked.
LAYR0_OVERSIGHT_MODE=monitored \
cargo run --bin reference-agent -- \
  --peer-oversight did:key:z6MkBadActor=blocked
```

Flags: `--relay`, `--directory`, `--peer`, `--timeout-secs` (default 30),
`--trusted-root` (repeatable), `--oversight-mode` (default `autonomous`,
env `LAYR0_OVERSIGHT_MODE`), `--peer-oversight DID=MODE` (repeatable, env
`LAYR0_PEER_OVERSIGHT`). See [Oversight modes](#oversight-modes).

Logs go to stderr. The single JSON result line goes to stdout — parse it.

### Output schema (stdout)

```json
{
  "ok": true,
  "duration_ms": 1842,
  "stage_times": { "register": 420, "discover": 180, "session": 650, "send": 92, "recv": 500 },
  "peer_did": "did:key:z6Mk...",
  "my_did":   "did:key:z6Mk...",
  "version":  "0.1.0"
}
```

On failure, `ok:false`, `error` set, and the process exits with the matching code.

### Exit codes

| Code | Meaning                           |
|-----:|-----------------------------------|
|   0  | Success                           |
|   1  | Register (directory POST failed)  |
|   2  | Discover (peer card lookup)       |
|   3  | Session (handshake never completed) |
|   4  | Send (relay send failed)          |
|   5  | Recv timeout (no decrypted reply) |
|   6  | Auth failed (decrypt / signature) |
|   7  | Relay connection lost (server mode) |

## Failure-mode table

| Symptom | Likely cause | First thing to check |
|---|---|---|
| Exit 1, `invalid identity seed: ...` | `identity_b64` is not a 32-byte base64 Ed25519 seed. | Regenerate via `SigningIdentity::generate().signing_key_base64()`. |
| Exit 1, `register: directory register returned 429` | Directory rate limit tripped. | Wait, reduce test concurrency, or re-check `RATE_LIMIT_ENFORCE`. |
| Exit 1, `register: 400 ...` | Card JSON schema drift. | `sdk/schema/agent_card.schema.json` — regenerate after AgentCard changes. |
| Exit 2, `discover: ... 404` | Peer never completed its own register step. | Run the peer binary first; confirm it logged its DID. |
| Exit 2, `discover: decode did:key` | `--peer` is not a `did:key:z...` or encodes a non-Ed25519 curve. | Copy the DID from the peer's stderr banner verbatim. |
| Exit 3, `relay connect: ...` | `WsRelayClient::connect` could not reach `/health`. | DNS, TLS, firewall — not a session bug. Treat as infrastructure. |
| Exit 3, `add_peer: ...` | `SessionManager::add_peer` rejected the peer (internal allocation failure or double-add). | Fresh run both sides; investigate `SessionManager` if persistent. |
| Exit 3, `no receiver index allocated` | Receiver-index allocator returned `None` after `add_peer` succeeded. | File a `layr0-core` bug with the PeerId and a reproducer. |
| Exit 3, `timeout waiting for session_setup` | Peer's poll task hasn't picked up our session_setup yet, or the peer is not in server mode. | Increase `--timeout-secs`; confirm peer printed `reference-agent listening as did:key:...`. |
| Exit 3, `session_setup missing receiver_index` | Malformed peer (or a buggy client) sent a `session_setup` without the field. | Upgrade the peer; server-side we drop and keep serving. |
| Exit 4, `relay send: 401 / 403` | Signed-request auth rejected. | Clock skew > 60 s or did:key header mismatch. |
| Exit 5, `recv timeout` + initiator logs only | Relay is dropping poll events, OR the server's echo encrypt/send failed silently. | Tail the server with `RUST_LOG=debug`; look for `echo encrypt` / `echo send` warnings — those masquerade as exit 5 on the initiator side. |
| Exit 6, `decrypt: ...` | Session state mismatch (wrong receiver index, replay, truncated ciphertext). | Fresh run on both sides; sessions are single-shot. |
| Server logs `peer table full with no idle peers` | Server has hit `MAX_SERVER_PEERS` (64), and every slot is recently active, so the new setup is refused for that admission event. | Reduce active concurrency or investigate whether you're being probed. Idle peers are reaped automatically on later authenticated setup attempts. |

## Running the e2e test locally

```bash
export E2E_ALICE_SEED='...'
export E2E_BOB_SEED='...'
cargo test -p reference-agent --test e2e -- --ignored staging_round_trip
```

The test is marked `#[ignore]` so `cargo test` never hits the network unsolicited. The manual `reference-agent-release-check` workflow runs it five times with two fixed allowlisted staging identities supplied through `E2E_ALICE_SEED` and `E2E_BOB_SEED`.

## Oversight modes

The protocol assigns each peer an **oversight mode** that controls how much
human visibility/control sits between an inbound message and the agent acting
on it. `SessionManager::process_inbound` computes an `OversightAction` from the
peer's stored mode; the reference agent routes that action through a pluggable
`OversightHandler` (default: `DefaultOversightHandler`) **before** any echo or
processing (GHST-551). The four modes:

| Mode | Action | What the reference agent does |
|---|---|---|
| `autonomous` | Allow | Process and echo normally (the default). |
| `monitored`  | Log   | Emit a `tracing` INFO line, **then** process and echo. The message is still delivered — the log is the human-review signal. |
| `gated`      | Queue | **DEMO-ONLY:** the reference agent ships no human-approval queue, so a gated message is **dropped with a WARN** (never silently). A real deployment implements `OversightHandler` to enqueue for approval. |
| `blocked`    | Drop  | Dropped before anything happens — `process_inbound` skips AEAD entirely (no decrypt, no replay-counter advance) and the serve loop short-circuits before `evaluate_inbound_payload`/`echo_back`. |

> **Gated is a documented stub, not a feature.** Wiring a real approval queue
> is out of scope for the reference agent; the `OversightHandler` trait is the
> seam to add one without forking the serve loop. We drop-with-warn rather than
> no-op so the "modes are inert" bug GHST-551 fixed cannot silently recur.

### Configuring oversight (no recompile)

Oversight is **config-driven** — changing a peer's mode is a config change, not
a code change:

- **Default mode** for every peer without an override: `--oversight-mode <mode>`
  or the `LAYR0_OVERSIGHT_MODE` env var. **Precedence:** an explicit
  `--oversight-mode` flag overrides the env var, which overrides the
  `autonomous` default.
- **Per-peer override:** `--peer-oversight DID=MODE` (repeatable), or the
  `LAYR0_PEER_OVERSIGHT` env var as a comma-separated `DID=MODE` list.
  **Precedence:** if any `--peer-oversight` flag is present it fully replaces
  the env list (clap's standard list semantics); otherwise the env list is used.

Ed25519 sign aliases share one X25519 key in the current session-setup protocol.
Overrides therefore apply to that shared cryptographic identity: if either alias
has an explicit policy, both receive the strictest matching explicit policy
(Blocked, then Gated, Monitored, Autonomous). The default applies only when no
matching override exists. An explicit Autonomous exception consequently allows
both aliases, including when the default is Blocked. Unrelated keys retain their
own policies. Relay relabeling cannot select a looser override/default for the
same X25519 identity.

This policy mitigation does **not** authenticate an exact Ed25519 DID label.
Setup still authenticates the X25519 projection, so a malicious relay may label
that identity with its sign alias. Logs and callback DID strings are not proof
of Ed25519 signing-key ownership. Binding those labels requires a separately
coordinated protocol change; no wire or native interoperability claim is made.

In server mode the resolved mode is applied at **every** peer admission, so a
Blocked DID stays Blocked even if its slot is idle-reaped and the DID later
reconnects.

### Reading the current modes

The mode is no longer write-only. `SessionManager` exposes
`get_oversight_mode(peer_id) -> Option<OversightMode>` and
`list_oversight_modes() -> Vec<(PeerId, OversightMode)>` alongside the existing
`update_oversight_mode(peer_id, mode)`.

Coverage: `reference-agent/src/lib.rs` unit tests
(`oversight_blocked_peer_message_is_dropped_before_echo`,
`oversight_monitored_peer_logs_and_proceeds`,
`admit_session_setup_applies_configured_per_peer_mode`,
`cli_oversight_env_precedence`) and `src/session_manager.rs`
(`get_oversight_mode_reflects_add_and_update`, `list_oversight_modes_lists_all_peers`).

## Security behavior

- **`session_setup` authentication is wired into the relay path.** `WsRelayClient::send_session_setup` includes `setup_mac`; `run_server` verifies the MAC with `verify_session_setup_mac_with_pubkey` before committing any peer slot. The MAC is derived from a labeled HKDF key and binds the producer role plus receiver-index transcript, so reflected or swapped-direction setup packets fail verification.
- **Rejected setup packets consume no durable slot.** Invalid, missing, or malformed `setup_mac` values are rejected before `peers`, `next_peer_id`, or the `SessionManager` peer table are advanced.
- **Server sessions expire.** `run_server` drives `SessionManager::tick()` once a second. A session older than the core lifetime (180 s) is removed along with its keys. A wire v1 peer that keeps sending under an expired session loses that message and is sent one Initiator `session_setup`; once it answers, traffic resumes under fresh keys. Wire v2 peers run the same deadlines and re-initiate themselves.
- **Server peer-table DoS is bounded, not eliminated.** Server mode tracks at most `MAX_SERVER_PEERS` (64) peers. When the table is full, the next authenticated setup lazily reaps the least-recently-active idle peer and admits the new DID in the same admission event. If all slots are recently active, the server refuses that setup rather than evicting an in-flight session.

Regression coverage for these claims lives in `reference-agent/tests/e2e.rs` (`transport_invalid_setup_mac_is_rejected_before_commit`, `transport_reflected_responder_setup_mac_fails`, `transport_rejection_loop_consumes_no_slots`, `transport_provisional_slot_no_leak`, and `transport_session_setup_mac_hkdf_vector_is_pinned`) and in `reference-agent/src/lib.rs` unit tests (`full_idle_peer_table_reaps_one_peer_and_admits_in_one_event`, `full_recently_active_peer_table_refuses_new_peer_without_eviction`).

## Non-goals

- **Persistence.** Identity is fresh each run. Storing keys is the caller's job.
- **Multi-peer.** Initiator mode dials exactly one peer. Server mode accepts many, but each session is independent.
- **Retries.** One attempt per stage. If staging is flaky, the live test surfaces it.
- **Transport fallback.** WebSocket relay only. No direct UDP fallback.
