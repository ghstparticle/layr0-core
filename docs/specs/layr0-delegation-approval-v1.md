# `layr0-delegation-v1` & `layr0-approval-v1` Specification

**Status:** Canonical v1 specification (`multimail-v2` + `layr0`)  
**Cryptography:** 100% Post-Quantum — Pure FIPS 204 **ML-DSA-65** (`ctx = ""`) + **SHA-256** + **RFC 8785 JCS**  
**Transport Independence:** Identical record formats, canonical bytes, digests, and verifiers across MultiMail v2 (`X-MM-Proof` v4 email) and `layr0` direct/relay/MCP agent messaging.

---

## 1. Purpose & Core Thesis

Both MultiMail v2 and `layr0` answer one foundational question:

> *"Which agent acted here, which human owner delegated that authority, and (when required) did the human owner cryptographically approve this exact action?"*

This specification defines two strictly typed, versioned, domain-separated, JSON/JCS-canonicalized record formats signed exclusively with FIPS 204 ML-DSA-65:

1. **`layr0-delegation-v1`** — Owner-to-agent (and multi-hop attenuated agent-to-agent) capability delegation records.
2. **`layr0-approval-v1`** — Human-owner, single-use, exact-digest action approval records bound to a verified delegation chain.

### Non-Negotiable Cryptographic Policy

- **ML-DSA-65 ONLY (`alg = "ML-DSA-65"`):** All owner, delegate, and approval signatures MUST use pure FIPS 204 ML-DSA-65 with the **empty context string** (`ctx = ""`), 1,952-byte raw public keys, and 3,309-byte raw signatures.
- **Zero Classical Fallback:** Ed25519, ECDSA (`ES256`/`ES384`), RSA (`RS256`/`PS256`), and non-ML-DSA-65 PQ parameter sets (`ML-DSA-44`, `ML-DSA-87`) are unconditionally rejected on delegation and approval records.
- **Canonical Encoding (RFC 8785 JCS):** All signing inputs and record digests are computed over UTF-8 bytes of RFC 8785 JSON Canonicalization Scheme (JCS) output. Parsers MUST reject duplicate JSON object keys, `"__proto__"` / prototype-pollution keys, unknown fields, non-finite numbers, and trailing garbage (fail-closed).
- **Identity Layer:** All `issuer`, `subject`, `owner_did`, and `agent_did` identifiers MUST be syntactically valid printable-ASCII `did:webvh` identifiers (`did:webvh:<scid>:<host>[:<path>...]`, rejecting `@` userinfo, whitespace, control bytes, non-ASCII, and lone UTF-16 surrogates). Key resolvers MUST fail closed on deactivated DIDs and support multi-key rotation when `sig.kid` is omitted.

---

## 2. Cryptographic & Encoding Primitives

| Primitive | Format / Rule |
|---|---|
| Signature algorithm | Pure FIPS 204 ML-DSA-65, empty context string (`ctx = ""`) |
| Public key | Raw 1,952-byte ML-DSA-65 public key resolved from `did:webvh` |
| Signature bytes | Raw 3,309-byte ML-DSA-65 signature encoded as strict RFC 4648 base64url without padding (`base64url-nopad`, canonical trailing zero bits) |
| Optional `kid` | 34-byte `sha2-256` multihash (`0x12 0x20 || SHA-256(raw_pk)`) encoded in base58btc; when present, MUST match `H(pk)` in constant time |
| Record / action digests | 64-character lowercase hexadecimal `SHA-256` digest (`^[0-9a-f]{64}$`) |
| Record ID (`id`) | Strict Crockford Base32 ULID (`^[0-9A-HJKMNP-TV-Z]{26}$`) or canonical lowercase UUID (`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`) |
| Timestamps | Non-negative safe integer Unix epoch seconds (`0 <= t <= 2^53 - 1`) |
| Canonicalization | RFC 8785 JCS (UTF-16 code-unit key order, no whitespace, strict JSON string escaping) |

### Signature Object (`MlDsa65SignatureV1`)

Both record formats carry a top-level `sig` object:

```json
{
  "alg": "ML-DSA-65",
  "kid": "<optional 34-byte sha2-256 multihash in base58btc>",
  "value": "<base64url-nopad encoding of 3,309-byte raw ML-DSA-65 signature>"
}
```

- Unknown fields inside `sig` MUST be rejected.
- `sig.alg` MUST equal `"ML-DSA-65"`.
- `sig.kid`, when present, MUST decode to a 34-byte `sha2-256` multihash matching the resolved signer public key in constant time.

---

## 3. `layr0-delegation-v1` Format & Verification

### 3.1 Schema

```json
{
  "version": "layr0-delegation-v1",
  "id": "01JQX7W3K9M2N4P5Q6R7S8T9VW",
  "issuer": "did:webvh:QmaOwnerScid...:owner.example.com",
  "subject": "did:webvh:QmbAgentScid...:agents.example.com:bot1",
  "scopes": [
    {
      "capability": "email:send:bot1@example.com",
      "requires_approval": false,
      "max_per_hour": 30,
      "max_per_day": 200
    },
    {
      "capability": "deal:commit",
      "requires_approval": true,
      "max_amount_minor": 500000,
      "currency": "USD"
    }
  ],
  "not_before": 1770000000,
  "expires_at": 1770086400,
  "prf": "<optional 64-hex SHA-256 digest of parent signed layr0-delegation-v1>",
  "sig": {
    "alg": "ML-DSA-65",
    "value": "<base64url-nopad 3309-byte ML-DSA-65 signature>"
  }
}
```

#### Top-Level Fields (Fail-Closed on Unknown Fields)

| Field | Required | Type & Constraints |
|---|---|---|
| `version` | Yes | Literal `"layr0-delegation-v1"` |
| `id` | Yes | Valid ULID or canonical lowercase UUID |
| `issuer` | Yes | Valid `did:webvh` identifier (root human owner or parent delegate) |
| `subject` | Yes | Valid `did:webvh` identifier (delegate or leaf agent) |
| `scopes` | Yes | Non-empty array (`1..32` entries) of `DelegationScopeV1` with semantically unique capabilities (`<domain>:<action>` and `<domain>:<action>:*` collide as `DUPLICATE_CAPABILITY`; `email` mailbox resources are validated as strict RFC 5322 addr-specs and compared ASCII-case-insensitively) |
| `not_before` | Yes | Non-negative safe integer Unix seconds (`not_before <= expires_at`) |
| `expires_at` | Yes | Non-negative safe integer Unix seconds (`not_before <= expires_at`) |
| `prf` | No | 64-char lowercase hex SHA-256 digest of the parent signed `layr0-delegation-v1` record. Omitted on root delegations. |
| `sig` | Yes | `MlDsa65SignatureV1` signed by `issuer` |

#### `DelegationScopeV1` Fields (Fail-Closed on Unknown Fields)

| Field | Required | Type & Constraints |
|---|---|---|
| `capability` | Yes | `<domain>:<action>` or `<domain>:<action>:<resource>` (e.g. `email:send:bot@example.com`, `email:send:*`, `relay:message:*`, `relay:message:did:webvh:...`, `deal:propose`, `deal:commit`, `payment:authorize`). `domain` matches `^[a-z][a-z0-9_-]*$`; `action` is `"*"` or matches `^[a-z][a-z0-9_-]*$`; optional `resource` is non-empty printable ASCII (`0x21..0x7e`, max 512 chars). |
| `requires_approval` | Yes | Explicit boolean (`true` = requires `layr0-approval-v1`; `false` = autonomous execution permitted within bounds) |
| `max_amount_minor` | No | Non-negative safe integer in minor currency units (e.g. cents). MUST be paired with `currency`. |
| `currency` | No | ISO-4217 uppercase 3-letter code (`^[A-Z]{3}$`). Required iff `max_amount_minor` is present. |
| `max_per_hour` | No | Positive safe integer (`>= 1`). |
| `max_per_day` | No | Positive safe integer (`>= 1`). If `max_per_hour` is also present, `max_per_hour <= max_per_day`. |

### 3.2 Domain-Separated Signing Input & Digest

Let `unsignedPayload` be the `layr0-delegation-v1` object with `sig` removed (and optional fields omitted if unset).

- **Signing Input:**
  ```text
  signing_bytes = UTF8("layr0-delegation-v1") || 0x00 || UTF8(JCS(unsignedPayload))
  ```
- **Delegation Digest (`delegation_digest` / `prf`):**
  ```text
  digest_object = { ...unsignedPayload, sig: { alg: sig.alg, value: sig.value } }
  delegation_digest = hex_lower(SHA-256(UTF8(JCS(digest_object))))
  ```
  Because `digest_object` includes `version`, all unsigned fields, `sig.alg`, and `sig.value`, it commits to both the payload and the exact ML-DSA-65 signature while **excluding** the optional unauthenticated `sig.kid` lookup hint. Toggling `sig.kid` (present ↔ absent) on a signed delegation therefore produces the exact same `delegation_digest`, eliminating `prf` / revocation-list digest malleability.

### 3.3 Strict Monotonic Attenuation & Chain Invariants

A delegation chain `[d_0, d_1, ..., d_{k-1}]` (where `d_0` is the leaf and `d_{k-1}` is the root) is valid at timestamp `now` (with `0 <= clock_skew <= 300`, default `0`) iff ALL of the following hold:

1. **Bounded Depth (`1 <= k <= 4`):** Chains deeper than `MAX_DELEGATION_DEPTH_V1 = 4` records MUST be rejected (`CHAIN_TOO_DEEP`).
2. **Acyclicity & No Duplicate `prf`:** All digests `[digest(d_0), ..., digest(d_{k-1})]` MUST be pairwise distinct. Any cycle or repeated `prf` digest MUST be rejected (`CYCLE_DETECTED` / `DUPLICATE_PARENT_PROOF`).
3. **Root Trust:** The root record `d_{k-1}` MUST have `prf` omitted, and `d_{k-1}.issuer` MUST belong to `trustedRoots`.
4. **Signature & Time Validity (Every Hop):** For every `d_i`:
   - Schema validation passes (fail-closed on unknown fields, duplicate JSON keys, malformed DIDs/IDs/scopes).
   - `sig.alg === "ML-DSA-65"` and native ML-DSA-65 verification succeeds against `d_i.issuer`'s resolved key (plus constant-time `kid` check if `sig.kid` is present).
   - `d_i.not_before <= d_i.expires_at`.
   - `d_i.not_before - clock_skew <= now <= d_i.expires_at + clock_skew`.
5. **Hash & Authority Linkage (Every Edge `child = d_i`, `parent = d_{i+1}`):**
   - `child.prf` is present and equals `digest(parent)` in constant time.
   - `child.issuer === parent.subject`.
6. **Monotonic Time-Window Attenuation:**
   - `child.not_before >= parent.not_before`
   - `child.expires_at <= parent.expires_at`
7. **Monotonic Scope Attenuation (`scopesSubset(child.scopes, parent.scopes)`):**
   For every `cs` in `child.scopes`, there MUST exist at least one `ps` in `parent.scopes` such that `scopeAttenuates(cs, ps)` holds:
   - **Capability narrowing (`capAttenuates(cs.capability, ps.capability)`):**
     - `cs.domain === ps.domain`
     - `ps.action === "*"` OR `cs.action === ps.action`
     - `ps.resource === undefined` OR `ps.resource === "*"` OR `cs.resource === ps.resource`
   - **Approval monotonicity:** `ps.requires_approval === false` OR `cs.requires_approval === true` (a child may tighten `false -> true`, NEVER loosen `true -> false`).
   - **Monetary ceiling monotonicity:** If `ps.max_amount_minor !== undefined`, then `cs.max_amount_minor !== undefined`, `cs.max_amount_minor <= ps.max_amount_minor`, and `cs.currency === ps.currency`.
   - **Rate ceiling monotonicity:**
     - If `ps.max_per_hour !== undefined`, then `cs.max_per_hour !== undefined` and `cs.max_per_hour <= ps.max_per_hour`.
     - If `ps.max_per_day !== undefined`, then `cs.max_per_day !== undefined` and `cs.max_per_day <= ps.max_per_day`.

By transitivity (formally proved in `lean/MultiMailV2/DelegationApproval.lean`), valid chains guarantee:
- `scopesSubset(leaf.scopes, root.scopes)`
- `root.not_before <= leaf.not_before <= leaf.expires_at <= root.expires_at`
- Acyclicity and `1 <= depth <= 4`.

---

## 4. `layr0-approval-v1` Format & Verification

### 4.1 Schema

```json
{
  "version": "layr0-approval-v1",
  "id": "01JQX7Y8A1B2C3D4E5F6G7H8JK",
  "owner_did": "did:webvh:QmaOwnerScid...:owner.example.com",
  "agent_did": "did:webvh:QmbAgentScid...:agents.example.com:bot1",
  "delegation_digest": "<64-hex SHA-256 digest of verified leaf layr0-delegation-v1>",
  "action_kind": "deal:commit",
  "action_digest": "<64-hex SHA-256 digest of canonical proposed action payload>",
  "issued_at": 1770000100,
  "expires_at": 1770000700,
  "nonce": "n9f3c7e1a2b4d6f80123456789abcdef",
  "sig": {
    "alg": "ML-DSA-65",
    "value": "<base64url-nopad 3309-byte ML-DSA-65 signature>"
  }
}
```

#### Top-Level Fields (Fail-Closed on Unknown Fields)

| Field | Required | Type & Constraints |
|---|---|---|
| `version` | Yes | Literal `"layr0-approval-v1"` |
| `id` | Yes | Valid ULID or canonical lowercase UUID |
| `owner_did` | Yes | Valid `did:webvh` identifier of the human owner (MUST equal delegation chain `rootOwnerDid`) |
| `agent_did` | Yes | Valid `did:webvh` identifier of the acting agent (MUST equal verified leaf delegation `subject`) |
| `delegation_digest` | Yes | 64-char lowercase hex SHA-256 digest (MUST equal verified leaf delegation digest in constant time) |
| `action_kind` | Yes | Concrete `<domain>:<action>` (`^[a-z][a-z0-9_-]*:[a-z][a-z0-9_-]*$`, wildcards forbidden; e.g. `email:send`, `deal:commit`, `payment:authorize`, `relay:message`) |
| `action_digest` | Yes | 64-char lowercase hex SHA-256 digest of the canonical proposed action payload |
| `issued_at` | Yes | Non-negative safe integer Unix seconds (`issued_at <= expires_at`) |
| `expires_at` | Yes | Non-negative safe integer Unix seconds (`issued_at <= expires_at`) |
| `nonce` | Yes | Single-use anti-replay token (`^[A-Za-z0-9_-]{16,128}$`) |
| `sig` | Yes | `MlDsa65SignatureV1` signed by `owner_did` |

### 4.2 Domain-Separated Signing Input & Action Digest

- **Signing Input:**
  ```text
  signing_bytes = UTF8("layr0-approval-v1") || 0x00 || UTF8(JCS(unsignedApproval))
  ```
  where `unsignedApproval` is the `layr0-approval-v1` object with `sig` removed.
- **Canonical Action Digest Helper:**
  For JSON-structured proposed actions (deals, payments, relay payloads, prepared emails):
  ```text
  action_digest = hex_lower(SHA-256(UTF8(JCS(canonicalActionPayload))))
  ```

### 4.3 Approval Binding & Anti-Replay Verification

`verifyOwnerApproval` accepts an approval ONLY when ALL of the following hold:

1. **Schema & Algorithm:** Strict fail-closed schema validation and `sig.alg === "ML-DSA-65"`.
2. **Delegation Chain Validity & Freshness:** The referenced delegation chain MUST be a sealed `VerifiedDelegationChainV1` minted by `verifyDelegationChain`, yielding `(rootOwnerDid, leafSubjectDid, leafDigest, effectiveScopes, effectiveNotBefore, effectiveExpiresAt)`, AND its validity window MUST still be active at `now` (`effectiveNotBefore - now <= clock_skew` and `now - effectiveExpiresAt <= clock_skew`, overflow-safe subtraction) so cached expired delegations always fail closed.
3. **Root-Owner Binding:** `approval.owner_did === rootOwnerDid` (prevents intermediate delegates or other trusted roots from approving actions on `rootOwnerDid`'s chain).
4. **Agent Binding:** `approval.agent_did === leafSubjectDid` and `approval.agent_did === expectedAgentDid`.
5. **Delegation Binding:** `approval.delegation_digest === leafDigest` in constant time.
6. **Action Kind & Scope Authorization (No Escalation):**
   - `approval.action_kind === expectedActionKind`.
   - `actionResource`, when supplied, MUST be concrete (wildcard `"*"` forbidden).
   - The leaf delegation's `scopes` authorize `(expectedActionKind, actionResource?, actionAmountMinor?, actionCurrency?)`. By transitivity of monotonic attenuation, the root owner's scopes ALSO authorize this action — an approval cannot escalate beyond root owner authority.
7. **Exact Action Digest Binding:** `approval.action_digest === expectedActionDigest` in constant time.
8. **Approval Time Validity:** `approval.issued_at <= approval.expires_at` and `approval.issued_at - now <= clock_skew` and `now - approval.expires_at <= clock_skew`.
9. **ML-DSA-65 Signature Verification:** Pure ML-DSA-65 (`ctx = ""`) verification of `approval.sig.value` over `signing_bytes` succeeds using `approval.owner_did`'s resolved active ML-DSA-65 public key(s) (with constant-time `kid` filtering if `sig.kid` is present).
10. **Post-Signature Single-Use Anti-Replay (`nonce`):** Checked **after** ML-DSA-65 verification succeeds (eliminating unauthenticated nonce-existence probing). `usedNonces` is required; `approval.nonce` MUST NOT be present in `usedNonces`. Callers executing side effects MUST atomically record `approval.nonce` (e.g., a unique constraint in a persistent atomic store, or DO atomic transaction) before executing the action.

---

## 5. Transport Mapping: MultiMail v2 & `layr0`

### 5.1 MultiMail v2 (`X-MM-Proof` v4 & `SendGate`)

Existing `X-MM-Proof` v4 email bundles (`COSE_Sign1` + CBOR UCAN delegation in `src/proof/delegation.ts` & `src/proof/mm-proof.ts`) remain 100% backward-compatible. `layr0-delegation-v1` and `layr0-approval-v1` unify the owner authorization layer cleanly:

| Unified Record Concept | MultiMail v2 (`X-MM-Proof` v4 / `SendGate`) Mapping |
|---|---|
| `layr0-delegation-v1` root `issuer` | Mailbox `owner_did` (`did:webvh`) in the persistent atomic store (`mailboxes`) |
| `layr0-delegation-v1` leaf `subject` | Authenticated `agent_did` (`did:webvh`) in the persistent atomic store (`agent_bindings`) |
| Scope `email:send:<mailbox>` | UCAN `cmd = "/email/send"` + `pol = [["==", ".from", "<mailbox>"]]` (enforcing `expires_at - not_before <= 86,400 s` when bridged to email) |
| Scope `max_per_hour` / `max_per_day` | `AgentDO` SQLite rate buckets (`send:hour:<mailbox>`, `send:day:<mailbox>`) |
| Scope `requires_approval: true` (or tainted session) | `SendGate.authorize` → `pendingApproval` |
| `layr0-approval-v1` (`action_kind = "email:send"`) | Cryptographic human-owner approval for `SendGate` `PreparedDigest` (or `layr0-mm-msg-v2` canonical hash) |
| `layr0-approval-v1.nonce` | Atomic single-use consumption in a persistent atomic store (`SendGate.approval_single_use`) |

### 5.2 `layr0` Direct / Relay Agent Messaging & Deals

In `layr0` direct/relay messaging and MCP tool invocation, the exact same JSON records travel inside encrypted envelopes or MCP metadata without email-specific header chunking:

| Scope / Action Kind | Semantics in `layr0` |
|---|---|
| `relay:message:*` / `relay:message:<peer_did>` | Authorizes sending encrypted relay messages to any peer or a specific `did:webvh` peer; bounded by `max_per_hour`/`max_per_day`. |
| `deal:propose` | Authorizes proposing structured terms (optionally capped by `max_amount_minor` + `currency`). |
| `deal:commit` | Authorizes binding deal execution; with `requires_approval: true`, counterparty verifies both the agent's `layr0-delegation-v1` chain AND the human owner's `layr0-approval-v1` matching `SHA-256(JCS(dealPayload))`. |
| `payment:authorize` | Authorizes payment release up to `max_amount_minor` + `currency`, bound to exact canonical payment payload digest. |

---

## 6. Cross-Language Interoperability (`layr0-core` Rust Port)

Golden test vectors committed at `test/vectors/delegation-approval-v1.json` are generated from deterministic 32-byte FIPS 204 ML-DSA-65 seeds and cross-verified by both native Cloudflare `workerd` WebCrypto and `@noble/post-quantum`.

The follow-up Rust implementation in `layr0-core` MUST pass every vector byte-for-byte using:
- RFC 8785 JCS (`serde_jcs`)
- Pure FIPS 204 ML-DSA-65 with empty context `b""`
- Standard `SHA-256` lowercase hex digests
- Strict `base64url` no-pad (`URL_SAFE_NO_PAD`) and base58btc multihash `kid` verification
- Fail-closed `#[serde(deny_unknown_fields)]` plus duplicate-key rejection on JSON parse.

---

## 7. Formal Verification (`lean/MultiMailV2/DelegationApproval.lean`)

The core structural invariants are formally proved inside the Lean 4 kernel with zero `sorry`, zero `native_decide`, and standard axioms only (`propext`, `Classical.choice`, `Quot.sound`):

- `MultiMailV2.scope_attenuates_trans` (T1) — Preorder transitivity of capability, approval, monetary, and rate attenuation.
- `MultiMailV2.chain_scope_attenuation_monotone` (T1) — Valid multi-hop chain implies leaf scopes ⊆ root owner scopes.
- `MultiMailV2.chain_window_attenuation_monotone` (T1) — Valid multi-hop chain implies leaf `[not_before, expires_at]` ⊆ root owner `[not_before, expires_at]`.
- `MultiMailV2.chain_bounded_depth_and_acyclic` (T1) — Valid chain has `1 ≤ depth ≤ 4` and strictly duplicate-free (acyclic) `prf` digests.
- `MultiMailV2.prf_walk_rejects_cycle_and_overflow` (T1) — Bounded recursive `prf` walk terminates within 4 steps, rejects cycles and depth > 4, and only accepts valid acyclic chains.
- `MultiMailV2.approval_digest_binding_sound` (T1) — Over executable `verifyApprovalBool`, an approval for `action_digest_1` NEVER authorizes `action_digest_2 ≠ action_digest_1`.
- `MultiMailV2.approval_agent_binding_sound` (T1) — Over executable `verifyApprovalBool`, an approval for `agent_1` binds `leaf.subject` and NEVER authorizes `agent_2 ≠ agent_1`.
- `MultiMailV2.approval_root_owner_and_no_escalation` (T1) — Over executable `verifyApprovalBool` with multi-root `trustedRoots`, every accepted approval binds `owner_did = root.issuer ∈ trustedRoots` (rejecting any other trusted root), binds `action_kind ↔ reqCap`, enforces an active delegation window, and NEVER escalates beyond root owner scope authority.
- `MultiMailV2.approval_nonce_replay_rejected` (T1) — After executable `consumeApprovalNonce` succeeds, both `verifyApprovalBool` and `consumeApprovalNonce` reject any replay of that nonce.
- `MultiMailV2.approval_expired_delegation_rejected` (T1) — Over executable `verifyApprovalBool`, an inactive/expired delegation window at `now ± skew` is unconditionally rejected even when the approval itself is unexpired.
