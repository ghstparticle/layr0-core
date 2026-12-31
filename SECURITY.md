# Security Policy

## Reporting Vulnerabilities

If you discover a security vulnerability, please report it privately via GitHub's [Security Advisories](https://github.com/ghstparticle/layr0-core/security/advisories) feature. Do not open a public issue.

We aim to acknowledge reports within 48 hours and provide a fix or mitigation within 7 days for critical issues.

## Audit Status

layr0-core has **not been formally audited** by a third-party security firm. It has undergone internal adversarial review and automated scanning (gitleaks, cargo-audit, clippy). The cryptographic primitives come from external crates: ML-DSA-65, ML-KEM-768 and ChaCha20-Poly1305 from `aws-lc-rs`, and the rest from `x25519-dalek`, `ed25519-dalek`, `blake2` and `hkdf`.

Use in production at your own risk. We welcome external review and will credit responsible disclosures.

## Protocol Versions

| Protocol | Identity | Key agreement | Used by |
|----------|----------|---------------|---------|
| Wire v2 | `did:webvh` | Hybrid X25519 + ML-KEM-768 | `layr0 agent`, and the CLI and `layr0 mcp` through it |
| `sealed-pq-v1` | `did:webvh` | Hybrid X25519 + ML-KEM-768, no handshake | `layr0 agent`, for offline recipients |
| Wire v1 (legacy) | Ed25519 `did:key` | X25519 only | The standalone `layr0-mcp` server, and `reference-agent` with a peer that does not advertise v2 |

The next section covers Wire v2, `sealed-pq-v1` and the custody daemon. The [Wire v1 Threat Model](#wire-v1-threat-model-legacy) after it covers the older protocol.

## Wire v2 and the Custody Daemon

### Wire v2 sessions

- **Handshake**: one round trip, `0x07` then `0x08`. HKDF-SHA256 combines four X25519 results (static-static, ephemeral-ephemeral and the two mixed ones) with a shared secret from a fresh ML-KEM-768 key. The keys are bound to a SHA-256 transcript of both static X25519 keys, the offered and selected versions, and both packets (except the cookie and the confirmation block). The initiator sends nothing until the encrypted confirmation block in `0x08` verifies. The responder sends nothing until the initiator's first valid packet arrives. If both sides start a handshake at once, the one with the lower static X25519 key stays the initiator. `layr0 agent` then sends an empty packet as soon as `0x08` verifies, so that the other side can send too. That packet is marked as fragment 0 of 2, which responder-only peers such as `examples/webhook-bot` refuse. It is therefore sent only to a peer that has itself sent an authentic `0x07`.
- **Encryption**: ChaCha20-Poly1305 with separate keys for each direction and a 2048-packet replay window for each key epoch.
- **Recorded traffic**: an attacker who records a session must break both X25519 and ML-KEM-768 to read it. The ML-KEM-768 key and the X25519 ephemerals are made for one handshake and then dropped, so later theft of the long-term keys does not expose past sessions.
- **Peer authentication is classical**: each side proves that it holds its static X25519 private key. **The handshake carries no ML-DSA-65 signature.** An attacker with a quantum computer able to break X25519 at the time of the handshake could impersonate a peer. The transcript binds the X25519 keys, not the DIDs, so a session proves control of the X25519 key registered for a DID and not of that DID's ML-DSA-65 key.
- **Rekey and lifetime**: a session is due for rekey 120 seconds after its current keys take effect, using fresh X25519 and ML-KEM-768 keys. An unanswered rekey is retried up to 3 times, 10 seconds apart. A session expires 180 seconds after it was created. A rekey does not extend that, so continued traffic needs a new handshake. The previous keys are kept for 5 seconds after the peer is seen using the new ones. These deadlines run only while the host calls `SessionManager::tick()`. `layr0 agent` does so every second. Library users must do it themselves.
- **Handshake replay**: the responder accepts a `0x07` only if its counter is higher than the last one from that peer. This record is held in memory. After a restart, an old `0x07` can open an unconfirmed session, which the replayer has no keys for and which expires after 10 seconds.
- **Denial of service**: the packet MAC is checked before any ML-KEM work. On direct UDP, 32 unknown handshakes within 10 seconds turn on address-bound cookies.
- **Downgrade**: version selection always picks v2 for a peer that advertises it. After a successful v2 handshake the peer is pinned to v2. `layr0 agent` saves the pins across restarts. `--require-pq` refuses peers that advertise only v1.

### `sealed-pq-v1` envelopes

- **Purpose**: one message to a recipient who may be offline. The sender combines a fresh X25519 key and a fresh ML-KEM-768 encapsulation against the recipient's long-term keys, and encrypts with ChaCha20-Poly1305.
- **Sender authentication**: the sender signs the header and ciphertext with ML-DSA-65. The recipient checks that signature before any decryption.
- **Replay**: an envelope lasts 7 days by default and 30 days at most. The daemon saves the sender and message ID of each accepted envelope until it expires, so replay protection survives a restart.
- **No forward secrecy**: anyone who later obtains the recipient's X25519 and ML-KEM-768 private keys can read recorded envelopes. When sending through a relay, `layr0 agent` uses this format automatically if no Wire v2 session is ready and it knows the peer's ML-KEM-768 key. Set `allow_sealed_fallback = false` in `policy.toml` to stop that.
- **Visible metadata**: sender DID, recipient DID, message ID and timestamps are not encrypted.

### `did:webvh` identity

- **Published keys**: the DID document of a `layr0 agent` identity lists an ML-DSA-65 signing key and separate X25519 and ML-KEM-768 key-agreement keys.
- **Log signatures (ML-DSA-65 by default, legacy Ed25519 upgradeable)**: entries in `did.jsonl` for new identities are signed with single-use, pre-rotated ML-DSA-65 (`mldsa65-jcs-2026`, empty context) update keys. Legacy Ed25519 (`eddsa-jcs-2022`) logs remain supported for backwards compatibility and can upgrade one-way via `layr0 rotate --pq-update-keys`. Once ML-DSA-65 update keys activate, verifiers enforce a strict fail-closed no-downgrade invariant and reject any subsequent Ed25519 update key or proof. Each update key is used for one entry, and its hash must appear in the entry before it. The verifier rejects a reused update key, a missing next-key commitment, a broken hash chain and any entry after deactivation.
- **What ML-DSA-65 signs**: sealed envelopes, RFC 9421 HTTP requests (including every request to the HTTP v2 relay), Agent Cards, and delegation and approval records. All use the empty context string.
- **Rotation and revocation**: `layr0 rotate`, `layr0 revoke` and `layr0 recover` run only through the CLI and `operator.sock`. A `layr0 agent` that gets a relayed message under an unknown key of a known peer reads that peer's log before it drops the message. It accepts only a log that continues the one it knows. If the log cannot be read, the message waits on the relay.
- **Recovery key**: an offline update key can be committed in advance. It helps only until someone with the operational update key publishes an entry that leaves it out. See [what recovery protects against](docs/identity-lifecycle.md#what-recovery-protects-against).
- **Freshness**: verification proves that a log is consistent. It cannot show that the host returned the newest version, so a host can hold back a recent key change or deactivation.

### Custody daemon

- **Isolation**: `layr0 agent` holds the private keys. The CLI and `layr0 mcp` ask it for specific operations over a Unix socket. No operation returns a private key or signs arbitrary bytes. The daemon checks the caller's user and group IDs through the operating system.
- **Storage**:

  | Level | Where the keys are |
  |-------|--------------------|
  | `secure-enclave` (macOS) | The ML-DSA-65 identity signing key is usable only by the Secure Enclave. The X25519, ML-KEM-768 and pre-rotated ML-DSA-65 (or legacy Ed25519) update keys are in the Keychain |
  | `keychain` (macOS) | All keys are in the Keychain |
  | `dedicated-uid` (Linux) | `keys.cbor`, mode `0600`, owned by a separate user |
  | `weak` | `keys.cbor`, mode `0600`, owned by the same user as the agent. Requires `--accept-weak-custody` |

  After a rotation, the replaced X25519 and ML-KEM-768 keys are kept next to the new ones for 7 days by default, so that sealed messages already on their way can be opened.

  In every level, the X25519 and ML-KEM-768 private keys are in the daemon's memory while it runs.
- **Limits**: by default any process running as the daemon's user can use `agent.sock`, so it can send and read messages as the agent. `layr0 init` writes `peer_mode = "open"`, which permits any peer; `peer_mode = "allowlist"` permits only the DIDs in `allowed_peers`, and nobody if that list is empty. The peers are changed only through `operator.sock` or the file itself, never through `agent.sock` or MCP; in same-user mode, any process of that user can do both. While a [pairing invite](docs/peers.md#what-an-open-invite-exposes) is open, the daemon authenticates a limited number of messages from unlisted senders, which includes fetching their DID logs. The hosts for signed HTTP requests and the mailboxes for email delegations are denied until listed in `policy.toml`.
- **Several identities in one daemon** (`--profiles-config`): each profile has its own keys, policy, sessions, lock and sockets, and a client connection reaches only the profile whose socket it opened. The profiles share one process, so code execution inside the daemon exposes the keys of all of them. `ipc_auth = "token"` adds a secret to `agent.sock`. It does not stop a process of the same user that can read the token file. See [Several profiles in one daemon](docs/multi-profile-daemon.md#what-the-isolation-covers).

## Wire v1 Threat Model (Legacy)

### What Wire v1 protects against

- **Man-in-the-middle**: X25519 key exchange with Ed25519 identity binding. Peers verify each other's `did:key` identity during session setup.
- **Message forgery**: ChaCha20-Poly1305 AEAD authenticates every message. Tampered ciphertext is rejected before decryption.
- **Replay attacks**: 2048-bit sliding window per session rejects duplicate nonces. Pre-decryption nonce validation prevents processing replayed ciphertexts.
- **Identity impersonation**: UCAN authorization tokens bind actions to `did:key` identities via Ed25519 signatures. The active `session_setup` transports carry a `setup_mac` computed from the static X25519 shared secret and bound to the producer role, receiver index, and the sender's session ephemeral (a Responder also binds the initiator ephemeral it answers); malformed or forged setup packets are rejected before the reference-agent server commits a durable peer slot.
- **Retroactive decryption (forward secrecy)**: every session derives its traffic keys from four X25519 DHs — static-static plus the per-session ephemerals (ss, ee, se, es). Recorded traffic stays confidential if either party's long-term key is later compromised, and two sessions between the same agents never share keys, so restarting counters never reuses a (key, nonce) pair. Sessions refuse to carry traffic until this upgrade completes; there is no static-only fallback.
- **Secret key exposure**: Session keys, X25519 and Ed25519 private keys, and shared secrets are zeroized on drop. Secret-dependent comparisons use `subtle::ConstantTimeEq`.

### What Wire v1 does NOT protect against

- **Traffic analysis**: Message timing, sizes, and frequency are observable to network observers.
- **Metadata privacy**: Peer identities (`did:key`) are visible in plaintext during session setup.
- **Denial of service**: Core replay windows are a fixed 2048-packet bitmap per session (constant memory). The reference-agent server also bounds its peer table at `MAX_SERVER_PEERS` and, when full, lazily reaps the least-recently-active idle peer before admitting a new authenticated setup. If every slot is recently active, the new setup is refused for that admission event. Broader network rate limiting remains the responsibility of the deployment transport.
- **Endpoint compromise**: An attacker holding an agent's long-term key can impersonate that agent in new sessions (and, because the setup MAC is keyed from the static-static secret, forge setup messages to it). They cannot read past sessions or complete a session while impersonating a peer *to* the compromised agent (the `es`/`se` terms need a key they lack). There is no post-compromise recovery mechanism.
- **Long-lived sessions**: forward secrecy is per session. A Wire v1 session is not rekeyed in place. The `reference-agent` server removes a session 180 seconds after it was created, and the next exchange runs a new `session_setup`. The standalone `layr0-mcp` server does not run these deadlines, so its sessions last until either side restarts or re-runs `session_setup`. Compromise of a live process's memory exposes that session's traffic.
- **Relay-level setup replay**: a `session_setup` carries no timestamp. The relay (the only party that can inject authenticated setups within its 5-minute setup TTL) can replay a peer's earlier Initiator setup and force the receiver to rebuild its session, stalling that pair until one side re-runs setup. This is a denial of service only — the replayer cannot derive the rebuilt session's keys.
- **Quantum adversaries**: Wire v1 uses only X25519 and Ed25519, which are not quantum-resistant. Recorded v1 traffic could be decrypted by a future quantum computer. Use Wire v2 where that matters.

## Security Properties

| Property | Mechanism | Location |
|----------|-----------|----------|
| AEAD encryption | ChaCha20-Poly1305 via `aws-lc-rs` | `src/crypto/aead.rs` |
| Key derivation | HKDF-SHA256 with session-unique context | `src/crypto/kdf.rs` |
| Wire v2 key exchange | X25519 (ss/ee/es/se) + ephemeral ML-KEM-768, with key confirmation | `src/crypto/kdf.rs`, `src/crypto/pq.rs`, `src/crypto/session.rs` |
| Offline envelopes | `sealed-pq-v1`: X25519 + ML-KEM-768, signed with ML-DSA-65 | `src/crypto/sealed.rs` |
| Wire v1 session setup authentication | `setup_mac` uses a labeled HKDF key from the static DH secret and binds producer role + receiver index | `src/session_manager.rs`, `reference-agent/src/lib.rs` |
| Wire v1 key exchange | X25519: static-static at add, then per-session ephemeral upgrade (ss/ee/se/es) carried in `session_setup` | `src/crypto/kdf.rs`, `src/crypto/session.rs`, `src/session_manager.rs` |
| Identity (v2) | ML-DSA-65 signing key in a `did:webvh` document; log entries signed with single-use ML-DSA-65 (`mldsa65-jcs-2026`) update keys by default (legacy `eddsa-jcs-2022` supported with one-way upgrade and no-downgrade) | `src/identity/mldsa.rs`, `sdk/src/webvh/` |
| Identity (v1) | Ed25519 signing + `did:key` encoding | `src/identity/keypair.rs` |
| Replay protection | 2048-bit sliding window, pre-decryption check | `src/crypto/replay.rs` |
| Authorization (v2) | ML-DSA-65 COSE delegations, `layr0-delegation-v1` and `layr0-approval-v1` records | `sdk/src/delegation_v2.rs`, `sdk/src/delegation_v1.rs` |
| Authorization (v1) | UCAN tokens with Ed25519 delegation chains | `src/auth/` |
| Secret zeroization | `zeroize` on session keys, X25519 and Ed25519 private keys, ML-DSA-65 seeds and shared secrets. AWS-LC owns and frees the expanded ML-DSA-65 and ML-KEM-768 private keys | Throughout |
| Constant-time comparison | `subtle::ConstantTimeEq` for all secret-dependent branches | Throughout |
| No `unsafe` code | Zero `unsafe` blocks in `layr0-core`, `layr0-sdk`, and `layr0-relay`. The `layr0` and `layr0-mcp` crates use it for operating system calls | `src/`, `sdk/src/`, `relay/src/` |

## Transport Status

`layr0-core` provides the cryptography and opens no connections. `layr0 agent` and `layr0-sdk` provide the transports:

| Transport | Status | Module |
|-----------|--------|--------|
| HTTP v2 relay (`layr0 agent`) | **Active** for Wire v2 and `sealed-pq-v1` | `layr0/src/agent/relay_http.rs` |
| Direct UDP (`layr0 agent`) | **Active** for Wire v2 | `layr0/src/agent/mod.rs` |
| WebSocket relay (`WsRelayClient`) | **Active** for `reference-agent` and standalone `layr0-mcp` | `sdk/src/ws_relay.rs` |
| HTTP v1 relay (`HttpRelayClient`, polling) | **Deprecated** | `sdk/src/http_relay.rs` |
| Direct UDP (`StandaloneAgent`) | **Dormant** | `sdk/src/standalone.rs` |

Each request to the HTTP v2 relay is signed with ML-DSA-65 (RFC 9421). A relay sees DIDs, sizes and timing, but no plaintext. `HttpRelayClient` is deprecated in favor of the WebSocket path. "Dormant" means the code compiles and has tests, but is not used in production deployments.

### Wire v1 over the WebSocket relay

In Wire v1, forward secrecy comes from the per-session ephemeral upgrade: each side's `session_setup` carries its session ephemeral in `payload` (`version=1 ‖ ephemeral[32]`), bound into the `setup_mac`, and both sides complete the ss/ee/se/es derivation before any traffic flows. `SessionManager` refuses to encrypt or decrypt application data on a session that has not upgraded, on every transport, so a transport that stops performing the exchange fails loudly instead of silently falling back to static keys. The UDP direct path has no setup message; callers exchange ephemerals out of band.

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
| Envelope v2 CBOR with a COSE delegation | `tests/golden/envelope_v2.hex` + `sdk/tests/delegation_v2.rs` |
| Wire packet headers `0x01` / `0x02` / `0x05` / `0x06` | `tests/golden/wire_type_*.bin` + `tests/golden_wire_format.rs` |
| Wire v2 handshake packets `0x07` / `0x08` | `tests/golden/wire_v2_*.hex` + `tests/golden_wire_format.rs` |
| Wire v2 handshake and rekey key derivation, and `sealed-pq-v1` | `tests/golden/wire_v2_and_sealed_vectors.json` + `tests/wire_v2_sealed_vectors.rs` |
| Signed UCAN byte layout (CBOR payload + Ed25519 signature) | `tests/golden/signed_ucan_v1.bin` |
| `session_setup` MAC derivation/layout | `session_manager::tests::session_setup_mac_golden_vector` (+ `..._key_is_labeled_hkdf`) |
| Default envelope version | `Envelope::CURRENT_VERSION` + `message::envelope::tests::version_is_pinned_at_one` |

Each golden test both **decodes** the committed bytes and **byte-compares a fresh
encoding** against them, so a symmetric drift (e.g. a CBOR field reorder or an
endianness flip on both encode and decode) still fails — unlike a round-trip test.

### Versioning

The wire version and the envelope version are separate numbers.

**Wire version** selects the handshake. Agents advertise the versions they support, and
`[2, 1]` is the default. The peers use 2 when both support it.

**Envelope version** is the `version: u8` field of the CBOR `Envelope`. There are two:

- **`1`** (`Envelope::CURRENT_VERSION`) carries an optional Ed25519 UCAN proof. It is what
  the SDK stamps by default.
- **`2`** (`Envelope::V2_VERSION`) carries an ML-DSA-65 COSE delegation. The SDK builds one
  only when the caller supplies such a delegation and the peer advertises wire version 2.
  The protected-permission and handoff checks accept only version 1.

Changing the default is a deliberate, coordinated protocol break — never a silent edit —
and must be paired with the negotiation/upgrade path below and a refreshed golden vector set.

### Support window

- **v1** (wire and envelope) is supported for the entire `0.x` line and will remain accepted by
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
| `aws-lc-rs` | 1.x | Built on AWS-LC. This project does not enable the crate's `fips` feature, so it does not use the FIPS-validated module |
| `blake2` | 0.10 | RustCrypto, widely reviewed |
| `hkdf` | 0.12 | RustCrypto, widely reviewed |
| `subtle` | 2.x | Constant-time operations, audited by community |
| `zeroize` | 1.7 | RustCrypto, widely reviewed |
