# Security Policy

## Reporting Vulnerabilities

If you discover a security vulnerability, please report it privately via GitHub's [Security Advisories](https://github.com/ghstparticle/layr0-core/security/advisories) feature. Do not open a public issue.

We aim to acknowledge reports within 48 hours and provide a fix or mitigation within 7 days for critical issues.

## Audit Status

layr0-core has **not been formally audited** by a third-party security firm. It has undergone internal adversarial review and automated scanning (gitleaks, cargo-audit, clippy). The cryptographic primitives are delegated to well-audited Rust crates (`x25519-dalek`, `ed25519-dalek`, `chacha20poly1305` via `aws-lc-rs`, `blake2`, `hkdf`).

Use in production at your own risk. We welcome external review and will credit responsible disclosures.

## Threat Model

### What layr0-core protects against

- **Man-in-the-middle**: X25519 key exchange with Ed25519 identity binding. Peers verify each other's `did:key` identity during session setup.
- **Message forgery**: ChaCha20-Poly1305 AEAD authenticates every message. Tampered ciphertext is rejected before decryption.
- **Replay attacks**: 2048-bit sliding window per session rejects duplicate nonces. Pre-decryption nonce validation prevents processing replayed ciphertexts.
- **Identity impersonation**: UCAN authorization tokens bind actions to `did:key` identities via Ed25519 signatures. The active `session_setup` transports carry a `setup_mac` computed from the static X25519 shared secret and bound to the producer role, receiver index, and the sender's session ephemeral (a Responder also binds the initiator ephemeral it answers); malformed or forged setup packets are rejected before the reference-agent server commits a durable peer slot.
- **Retroactive decryption (forward secrecy)**: every session derives its traffic keys from four X25519 DHs — static-static plus the per-session ephemerals (ss, ee, se, es). Recorded traffic stays confidential if either party's long-term key is later compromised, and two sessions between the same agents never share keys, so restarting counters never reuses a (key, nonce) pair. Sessions refuse to carry traffic until this upgrade completes; there is no static-only fallback.
- **Secret key exposure**: All secret key material uses `zeroize`-on-drop. Secret-dependent comparisons use `subtle::ConstantTimeEq`.

### What layr0-core does NOT protect against

- **Traffic analysis**: Message timing, sizes, and frequency are observable to network observers.
- **Metadata privacy**: Peer identities (`did:key`) are visible in plaintext during session setup.
- **Denial of service**: Core replay windows are a fixed 2048-packet bitmap per session (constant memory). The reference-agent server also bounds its peer table at `MAX_SERVER_PEERS` and, when full, lazily reaps the least-recently-active idle peer before admitting a new authenticated setup. If every slot is recently active, the new setup is refused for that admission event. Broader network rate limiting remains the responsibility of the deployment transport.
- **Endpoint compromise**: An attacker holding an agent's long-term key can impersonate that agent in new sessions (and, because the setup MAC is keyed from the static-static secret, forge setup messages to it). They cannot read past sessions or complete a session while impersonating a peer *to* the compromised agent (the `es`/`se` terms need a key they lack). There is no post-compromise recovery mechanism.
- **Long-lived sessions**: forward secrecy is per session. A session is not periodically rekeyed; it lasts until either side restarts or re-runs `session_setup`. Compromise of a live process's memory exposes that session's traffic.
- **Relay-level setup replay**: a `session_setup` carries no timestamp. The relay (the only party that can inject authenticated setups within its 5-minute setup TTL) can replay a peer's earlier Initiator setup and force the receiver to rebuild its session, stalling that pair until one side re-runs setup. This is a denial of service only — the replayer cannot derive the rebuilt session's keys.
- **Quantum adversaries**: X25519 and Ed25519 are not quantum-resistant.

## Security Properties

| Property | Mechanism | Location |
|----------|-----------|----------|
| AEAD encryption | ChaCha20-Poly1305 via `aws-lc-rs` | `src/crypto/aead.rs` |
| Key derivation | HKDF-SHA256 with session-unique context | `src/crypto/kdf.rs` |
| Session setup authentication | `setup_mac` uses a labeled HKDF key from the static DH secret and binds producer role + receiver index | `src/session_manager.rs`, `reference-agent/src/lib.rs` |
| Key exchange | X25519: static-static at add, then per-session ephemeral upgrade (ss/ee/se/es) carried in `session_setup` | `src/crypto/kdf.rs`, `src/crypto/session.rs`, `src/session_manager.rs` |
| Identity | Ed25519 signing + `did:key` encoding | `src/identity/` |
| Replay protection | 2048-bit sliding window, pre-decryption check | `src/crypto/replay.rs` |
| Authorization | UCAN tokens with Ed25519 delegation chains | `src/auth/` |
| Secret zeroization | `zeroize` derive on all key material | Throughout |
| Constant-time comparison | `subtle::ConstantTimeEq` for all secret-dependent branches | Throughout |
| No `unsafe` code | Zero `unsafe` blocks in `layr0-core`, `layr0-sdk`, and `layr0-relay`. The `layr0` and `layr0-mcp` crates use it for operating system calls | `src/`, `sdk/src/`, `relay/src/` |

## Transport Status

layr0-core provides cryptographic primitives; transport is handled by `layr0-sdk`. The current transport landscape:

| Transport | Status | Module |
|-----------|--------|--------|
| WebSocket Relay | **Active** | `sdk/src/ws_relay.rs` |
| HTTP Relay (polling) | **Deprecated** | `sdk/src/http_relay.rs` |
| UDP Direct (`StandaloneAgent`) | **Dormant** | `sdk/src/standalone.rs` |

The WebSocket relay (`WsRelayClient`) via `relay.layr0.dev` is the active transport. `HttpRelayClient` is deprecated in favor of the WebSocket path. "Dormant" means the code compiles and has tests, but is not used in production deployments.

Forward secrecy comes from the per-session ephemeral upgrade: each side's `session_setup` carries its session ephemeral in `payload` (`version=1 ‖ ephemeral[32]`), bound into the `setup_mac`, and both sides complete the ss/ee/se/es derivation before any traffic flows. `SessionManager` refuses to encrypt or decrypt application data on a session that has not upgraded, on every transport, so a transport that stops performing the exchange fails loudly instead of silently falling back to static keys. The UDP direct path has no setup message; callers exchange ephemerals out of band.

**History (corrected September 2026):** between 2026-04-29 and this fix, the relay transport did not perform the ephemeral upgrade — a transport rewrite dropped the wiring — so sessions ran on static-static keys that repeated across sessions of the same agent pair, and this section overstated the protection. The session-layer gate above is the regression guard against a repeat.

`session_setup` authentication is active in the WebSocket relay path used by the reference agent: initiators and responders include `setup_mac`, and the server verifies it before adding a peer. Regression coverage lives in `reference-agent/tests/e2e.rs` (`transport_invalid_setup_mac_is_rejected_before_commit`, `transport_reflected_responder_setup_mac_fails`, `transport_rejection_loop_consumes_no_slots`, `transport_provisional_slot_no_leak`, and `transport_session_setup_mac_hkdf_vector_is_pinned`) plus `reference-agent/src/lib.rs` unit tests for idle peer-table reap and the active-peer guard.

### Remaining identity-binding limit

The setup MAC authenticates the derived X25519 key and session transcript, not
an Ed25519 DID signature. Distinct Ed25519 public keys can map to the same
X25519 key (including Edwards sign aliases). An adversarial relay can therefore
relabel a captured setup with such an alias; an admitted slot alone is not proof
of control of that alias's Ed25519 signing key. DID-based oversight and peer labels
inherit this limitation. Protected invocations still require their separately
verified Ed25519 UCAN chain. This session-freshness repair does not resolve the
identity-binding gap; it needs a separately reviewed DID-signed setup transcript.

## Wire-Format Compatibility & Deprecation Policy

Once `layr0-core` / `layr0-sdk` are published, **already-deployed clients are
effectively immortal** — there is no central kill switch, and an old agent binary may
keep speaking the protocol indefinitely. The wire format is therefore a compatibility
contract, not an implementation detail.

### What is pinned

The on-wire byte format is frozen by committed **golden vectors** and a
version-stability assertion, so any accidental change fails CI before it can ship:

| Pinned surface | Guard |
|----------------|-------|
| Envelope CBOR (with and without UCAN proof) | `tests/golden/envelope_v1_*.bin` + `tests/golden_wire_format.rs` |
| Wire packet headers `0x01` / `0x02` / `0x05` / `0x06` | `tests/golden/wire_type_*.bin` + `tests/golden_wire_format.rs` |
| Signed UCAN byte layout (CBOR payload + Ed25519 signature) | `tests/golden/signed_ucan_v1.bin` |
| `session_setup` MAC derivation/layout | `session_manager::tests::session_setup_mac_golden_vector` (+ `..._key_is_labeled_hkdf`) |
| Envelope version field | `Envelope::CURRENT_VERSION` + `message::envelope::tests::version_is_pinned_at_one` |

Each golden test both **decodes** the committed bytes and **byte-compares a fresh
encoding** against them, so a symmetric drift (e.g. a CBOR field reorder or an
endianness flip on both encode and decode) still fails — unlike a round-trip test.

### Versioning

Every `Envelope` carries an explicit `version: u8`. The current and only published
version is **`1`** (the `0.1.x` line), exposed as `Envelope::CURRENT_VERSION`. Bumping
it is a deliberate, coordinated protocol break — never a silent edit — and must be
paired with the negotiation/upgrade path below and a refreshed golden vector set.

### Support window

- **v1 (current)** is supported for the entire `0.x` line and will remain accepted by
  the relay for **at least 6 months after a successor wire version ships**. We will not
  retire a wire version without a published successor and an overlap window.
- When a wire version is deprecated, the relay/directory begins returning an
  **`upgrade_required`** response (HTTP `426 Upgrade Required`, or `400` for older
  proxies) with a JSON body:

  ```json
  { "error": "upgrade_required", "min_version": 2, "docs_url": "https://layr0.dev/upgrade" }
  ```

  `min_version` is the lowest wire version the relay still accepts; `docs_url` points at
  migration instructions. Both fields are optional.

### Client behavior

`layr0-sdk` parses that body and surfaces it as a typed
[`SdkError::UpgradeRequired`](sdk/src/error.rs) (carrying `status`, `min_version`,
`docs_url`) rather than an opaque error string, so callers can detect the condition
programmatically and prompt the operator to upgrade. Parsing is defensive: a
malformed, non-JSON, or wrong-typed body degrades to a generic error instead of being
misclassified.

> **Scope note (GHST-567).** This crate implements the **client-side** parse/surface
> path only. The relay/directory **server-side emission** of the `upgrade_required`
> body and the `GET /version` negotiation endpoints live in `layr0-infra` and are
> tracked separately — they are NOT part of this crate.

## No group messaging

Group messaging is **not supported**. The legacy
shared-nonce prototype shared one AEAD key and one counter across all senders,
so two members could emit the same (key, nonce) pair — a Critical
confidentiality failure — and has been removed from the repository. Any future
re-introduction requires a sender-bound-nonce redesign (per-sender HKDF
sub-keys or sender-id nonce bits plus per-sender replay windows). Until that
lands:

- there is no `group` cargo feature
- `cargo build --workspace --all-features` must not compile `GroupSession`
- consumers cannot `use layr0_core::group`

Do not re-introduce the module as an enableable feature. A flag anyone can
flip still ships the broken crypto.

## Known Limitations

The following findings were identified during internal adversarial review. All are assessed as P3 (low severity, no known exploit path). They are documented here for transparency.

### 1. SHA-512 intermediate not zeroized in `ed25519_to_x25519_secret`

**Location**: `src/identity/keypair.rs:205`

When converting an Ed25519 seed to an X25519 secret, the SHA-512 intermediate hash output is not explicitly zeroized. The conversion uses `sha2::Sha512` which does not implement `Zeroize`. The intermediate exists on the stack for the duration of the function call.

**Why P3**: Exploiting this requires reading process memory during the narrow window of the function call. The `x25519-dalek` crate's own internal conversion has the same property — fixing this would require forking the upstream crate. The final X25519 secret *is* zeroized on drop.

### 2. `identify_sender` timing side-channel

**Location**: `src/crypto/mac.rs:56`

The `identify_sender` function iterates over a list of peer keys to find which peer produced a given MAC. The iteration count (and thus timing) is proportional to the peer's position in the list and the total peer count.

**Why P3**: The peer table size is not a secret — it corresponds to the number of active peers, which is observable through other channels (connection count, discovery). An attacker who can measure sub-microsecond timing differences to determine peer ordering gains no actionable advantage.

### 3. `PeerTable::next_peer_id` race under concurrent `add_peer`

**Location**: `src/routing/peer_table.rs:45`

The `fetch_max` + `fetch_add` sequence in `next_peer_id()` is not a single atomic operation. Under extreme concurrent `add_peer` calls, two peers could theoretically receive the same ID.

**Why P3**: Peer IDs are local identifiers used for routing table indexing, not security-critical values. They are not transmitted over the wire or used in cryptographic operations. Duplicate IDs would cause a routing table collision (one peer unreachable), not a security breach. The race requires sub-microsecond concurrent `add_peer` calls, which does not occur in practice (peer addition is a rare, human-initiated operation).

## Dependency Security

Critical cryptographic dependencies and their audit status:

| Crate | Version | Audit Status |
|-------|---------|--------------|
| `x25519-dalek` | 2.x | Audited by NCC Group (2019) |
| `ed25519-dalek` | 2.1.x | Audited by NCC Group (2019), updated post-vulnerability (2024) |
| `aws-lc-rs` | 1.x | FIPS-validated (AWS-LC) |
| `blake2` | 0.10 | RustCrypto, widely reviewed |
| `hkdf` | 0.12 | RustCrypto, widely reviewed |
| `subtle` | 2.x | Constant-time operations, audited by community |
| `zeroize` | 1.7 | RustCrypto, widely reviewed |
