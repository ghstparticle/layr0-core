# Layr0 Agent Identity v2 & MultiMail v2 Interoperability Specification

- **Status:** Normative (PR2 / U11)
- **Scope:** Unified post-quantum agent identity (`did:webvh`), COSE delegations, JCS A2A Agent Cards, RFC 9421 HTTP signatures, and MultiMail v2 `X-MM-Proof` email proof bundles.
- **Label Registry:** [domain-labels.md](domain-labels.md)

---

## 1. Normative References (Adopted by Citation)

This specification binds directly to the following standards and defines only Layr0-specific profiles and deltas:

- **FIPS 204** — Module-Lattice-Based Digital Signature Standard (ML-DSA-65: raw `pk` = 1,952 B, SPKI = 1,974 B, `sig` = 3,309 B, seed `ξ` = 32 B).
- **RFC 9052** — CBOR Object Signing and Encryption (`COSE_Sign1` tag 18, `COSE_Sign` tag 98, `Sig_structure`).
- **RFC 9964** — ML-DSA for JOSE (`"ML-DSA-65"`, JWK `kty: "AKP"`) and COSE (`alg = -49`, `kty = 7`).
- **RFC 9864** — Fully-Specified Algorithms for JOSE (`"Ed25519"`) and COSE (`alg = -19`; deprecated `EdDSA` / `-8` MUST NOT be accepted).
- **RFC 9596** — COSE `typ` header parameter (label `16`).
- **RFC 9421** + **C2SP `httpsig-pq` v1.0.1** — HTTP Message Signatures (`alg="ml-dsa-65"` and `alg="ed25519"`).
- **RFC 8785** — JSON Canonicalization Scheme (JCS, UTF-16 code-unit key sorting, ES2015 `Number::toString`).
- **`did:webvh` v1.0** — Verifiable History DID Method (`did.jsonl`, SCID, `entryHash`, `mldsa65-jcs-2026` post-quantum and legacy `eddsa-jcs-2022` Data Integrity proofs, pre-rotation `nextKeyHashes`, `did-witness.json`).

---

## 2. Algorithm Policy & ML-DSA Context Pinning

1. **Primary signing algorithm:** Pure **ML-DSA-65** (FIPS 204 Algorithms 2 & 3) with the **empty context string (`ctx = ""`)**.
   - HashML-DSA, application prehashing, and non-empty context strings are forbidden.
   - Cross-runtime verification (`aws-lc-rs`, Cloudflare `workerd` `webcrypto_modern_algorithms`, Apple CryptoKit `SecureEnclave.MLDSA65`) is proven in CI (`tests/xruntime/`).
2. **Prohibited algorithms:** NIST **P-384** (multicodec `0x1201`), deprecated COSE `-8` / JWS `"EdDSA"`, and composite signatures MUST be rejected.
3. **Transition overlap (Ed25519):**
   - Ed25519 is permitted ONLY (a) for legacy single-use, pre-rotated `did:webvh` v1.0 update keys (`eddsa-jcs-2022`) prior to upgrading a log to `mldsa65-jcs-2026`, and (b) as a separate parallel signature in `COSE_Sign`, A2A `signatures[]`, or RFC 9421 `sig1` during transition overlap.
   - Proposed Ed25519 overlap retirement date: **2027-06-30** (set by policy, not hard-coded into verification defaults).
4. **Offline key anchor (`kid`):** `kid = multihash(sha2-256, raw_pk) = 0x12 || 0x20 || SHA-256(raw_pk)` (34 raw bytes in COSE header `4`, base58btc `Qm...` in JWS/RFC 9421).

---

## 3. `did:webvh` v1.0 Profile (Post-Quantum `mldsa65-jcs-2026` + Legacy `eddsa-jcs-2022`)

- Identifier: `did:webvh:<SCID>:<host>[:path...]` (directory default: `did:webvh:<SCID>:directory.layr0.dev:agents:<name>`).
- `parameters.method` MUST equal `"did:webvh:1.0"`.
- **Mandatory pre-rotation & single-use update keys:** Every non-deactivating entry in a Layr0 `did:webvh` log (including entry 1) MUST carry non-empty `nextKeyHashes` and use single-use update keys (`mldsa65-jcs-2026` or legacy `eddsa-jcs-2022` ONLY). Every subsequent entry MUST explicitly carry `updateKeys` (whose hashes ALL appear in the previous entry's `nextKeyHashes` and NONE of which were used in any earlier entry) and non-empty `nextKeyHashes` (unless deactivating). Deactivated DIDs yield zero active signing keys and MUST fail verification.
- **Post-quantum `mldsa65-jcs-2026` Data Integrity proof format:**
  - `type`: `"DataIntegrityProof"`
  - `cryptosuite`: `"mldsa65-jcs-2026"`
  - `proofPurpose`: `"assertionMethod"`
  - `verificationMethod`: `"did:key:z...#z..."` where the multibase key encodes ML-DSA-65 (`multicodec 0x1211`, varint `0x91 0x24`, 1,952-byte FIPS 204 public key).
  - Canonical signing input (64 bytes): `SHA-256(JCS(proofOptionsWithoutProofValue)) || SHA-256(JCS(documentWithoutProof))`, signed with pure FIPS 204 ML-DSA-65 using the **empty context (`ctx = ""`)** (directly verifiable via WebCrypto `crypto.subtle.verify({ name: "ML-DSA-65" }, key, sig, hashData)`).
  - `proofValue`: multibase base58btc (`z...`) encoding of the exact 3,309-byte ML-DSA-65 signature (strict length enforcement).
  - `updateKeys` / `nextKeyHashes`: `updateKeys` carries bare `z...` Multikey strings; `nextKeyHashes` commits via `base58btc(0x12 0x20 || SHA-256(utf8(multikey)))` identically for both Ed25519 and ML-DSA-65.
- **Upgrade & strict NO-DOWNGRADE invariant (fail closed):**
  - Existing Ed25519 (`eddsa-jcs-2022`) logs remain valid for backwards compatibility.
  - An Ed25519 log MAY upgrade seamlessly to ML-DSA-65 by committing an ML-DSA-65 `nextKeyHashes` entry under its current Ed25519 update key and signing the next entry with that ML-DSA-65 key (`mldsa65-jcs-2026`).
  - Mixing Ed25519 and ML-DSA-65 keys inside the same entry's `updateKeys`, or cross-algorithm mismatches (`mldsa65-jcs-2026` with an Ed25519 key or `eddsa-jcs-2022` with an ML-DSA-65 key), MUST fail closed.
  - **No-downgrade:** Once any entry activates ML-DSA-65 `updateKeys` / `mldsa65-jcs-2026` proofs (at inception or after an upgrade rotation), verifiers MUST reject any subsequent entry that re-introduces an Ed25519 `updateKey` or `eddsa-jcs-2022` proof. This invariant governs `parameters.updateKeys` and entry proofs; witness proofs in `did-witness.json` remain independent and may use either `eddsa-jcs-2022` or `mldsa65-jcs-2026` bound to each witness's `did:key` algorithm.
- **Log size & entry caps with emergency headroom:** Maximum `did.jsonl` size is **1 MiB (`1,048,576` bytes)** and **100 entries** across `layr0-sdk`, `layr0`, `layr0-relay`, and `directory.layr0.dev` (~50 ML-DSA-65 entries at ~19–20 KiB/entry, or 100 Ed25519 entries at ~6–7 KiB/entry). Routine rotations (`layr0 rotate`) reserve both **48 KiB** of byte headroom (`MAX_ROTATION_DID_LOG_BYTES = 999,424` bytes) and **2 emergency entries** (`MAX_ROTATION_DID_LOG_ENTRIES = 98` entries) inside those hard limits so `layr0 recover` and `layr0 revoke` remain publishable even after rotations fill capacity.
- **Recovery key (optional):** `nextKeyHashes` MAY contain the hash of one offline recovery update key (`layr0-recovery-key-mldsa65-v1` 32-byte ML-DSA-65 seed, or legacy `layr0-recovery-key-v1` Ed25519 seed before PQ activation) next to that of the operational one. Either key alone may sign the next entry (subject to the no-downgrade invariant). An entry signed by the operational key SHOULD repeat the hash of the unused recovery key. Verifiers treat both keys alike.
- **Deactivation:** the final entry sets `parameters.deactivated` to `true` and `nextKeyHashes` to `[]`, and its `updateKeys` holds the key that signs it. Verifiers MUST reject any later entry.
- **DID Document keys:**
  - `authentication` / `assertionMethod`: ML-DSA-65 Multikey (`multicodec 0x1211`, varint `0x91 0x24`, base58btc `z...`) + optional legacy Ed25519 Multikey (`0xed01`) during overlap.
  - `keyAgreement`: Independent static X25519 Multikey (`0xec01`). **No static ML-KEM key** is published in v2.
  - `service`: `Layr0AgentTransport` entry carrying `wire_versions: [2, 1]`.
  - `alsoKnownAs`: Optional legacy `did:key:z6Mk...`, trusted ONLY when accompanied by a valid reciprocal Ed25519 signature over `"layr0-alias-v1\n" || did_webvh`.

---

## 4. COSE Delegations (`application/layr0-dlg+cbor`) & Strip Resistance

- **Single-signature (standard):** Tagged `COSE_Sign1` (tag `18`) with protected `{ 1: -49, 4: kid_34B, 16: "application/layr0-dlg+cbor" }`.
- **Dual-signature (overlap):** Tagged `COSE_Sign` (tag `98`) with body protected `{ 16: "application/layr0-dlg+cbor" }` and two `COSE_Signature` entries:
  1. ML-DSA-65: protected `{ 1: -49, 4: pq_kid_34B }`
  2. Ed25519: protected `{ 1: -19, 4: ed_kid_34B, -65537: pq_kid_34B }`
- **Strip-resistance rule:** Whenever the issuer's DID Document lists an ML-DSA-65 key OR any Ed25519 signature carries `-65537` (`pq-companion`), verification MUST require a valid ML-DSA-65 signature matching that `kid`. Accepting "any one of two signatures" is forbidden.
- **Payload CBOR map:** UCAN v1 fields `{ iss, aud, sub, cmd, pol, nonce (bstr), nbf?, exp, prf ([bstr(34)]), meta? }` (unknown fields MUST be rejected).
  - `prf` entries are unique 34-byte `sha2-256` multihashes of parent COSE bytes (at most 8 per node, no duplicates within a node, global DAG visit budget <= 64 with verified-node memoization); parents are never embedded.
  - `pol` grammar subset (fail-closed): ONLY `["==", ".from", "<addr-spec>"]` is permitted. Any other predicate operator, selector, or arity MUST fail closed.
  - `nbf` and `exp` enforce `±300 s` clock skew (`nbf <= exp`). TTL for `/email/*` MUST be `<= 86,400 s` (24 h).

---

## 5. MultiMail v2 `X-MM-Proof` Header Protocol

### 5.1 Bundle Layout
```cbor
[
  service_cose_sign1 : bstr,   ; COSE_Sign1 (-49), typ = "application/layr0-mm-svc+cbor"
  agent_dlg_cose     : bstr,   ; COSE_Sign1 (-49) or COSE_Sign (-49/-19), typ = "application/layr0-dlg+cbor"
  ? agent_mldsa65_pk : bstr .size 1952 ; optional offline-verifiable raw pk
]
```

### 5.2 Service Claim Payload (`application/layr0-mm-svc+cbor`)
CBOR map `{ iss, agent, from, msg (bstr .size 32), dlg_hash (bstr .size 34), iat, exp }` (unknown fields MUST be rejected) where:
```text
msg = SHA-256(
  "layr0-mm-msg-v1\n" ||
  "message-id="  || trim(Message-ID) || "\n" ||
  "from="        || lower(trim(From_addr_spec)) || "\n" ||
  "date="        || trim(Date) || "\n" ||
  "to="          || join(",", sort(map(lower(trim), To_addr_specs))) || "\n" ||
  "subject="     || trim(Subject) || "\n" ||
  "body-sha256=" || lower_hex(SHA-256(canonical_body)) || "\n"
)
```

### 5.3 Header Chunking & Size Rule (Cloudflare Email Service Caps)
- Manifest header:
  ```text
  X-MM-Proof: v=3; n=<k>; pk=<0|1>; h=<b64url(SHA-256(bundle))>; svc=<did:webvh>; agent=<did:webvh>
  ```
- Chunk headers: `X-MM-Proof-1` through `X-MM-Proof-<k>`, each carrying `<= 1,900` base64url chars (no padding) of `base64url(bundle)`.
- **Budget enforcement:** Total custom headers are conservatively measured as `sum(name.len + 2 + value.len + 2)`.
  - Default: include `agent_mldsa65_pk` (`pk=1`; ~12.9 KB total headers across 7 chunks).
  - If `other_custom_headers + proof_headers > 16,384 B`, the sender MUST omit `agent_mldsa65_pk` (`pk=0`; ~10.3 KB across 6 chunks) and NEVER truncate any signature.
- **Verifier strictness:**
  - Strip RFC 5322 folding whitespace (`SP`, `HTAB`, `CR`, `LF`) inside chunk values before decoding.
  - Missing chunk, duplicate chunk (`X-MM-Proof-3` twice), or extra chunk (`X-MM-Proof-0` or `> n`) -> **Invalid**.
  - Reassembled `SHA-256(bundle) != h` -> **Invalid**.
  - Leaf delegation issuer binding: `delegation.iss == manifest.agent` and `agent_pk` MUST be derived strictly from the verifying ML-DSA-65 key matched by the leaf delegation's `kid` -> otherwise **Invalid**.
  - Capability binding: `delegation.cmd` MUST authorize `/email/send` (or the caller-supplied `required_cmd`, e.g., `/email/read` is rejected) and delegation TTL MUST be `<= 86,400 s` -> otherwise **Invalid**.
  - Triple `From` check: `lower(From) == lower(service_claim.from) == pol.from` -> otherwise **Invalid**.

### 5.4 `mm-body-v1` Canonical Body Hash

To survive MTA re-wrapping and `Content-Transfer-Encoding` re-encoding (e.g. `base64` <-> `quoted-printable`), MultiMail v2 defines `mm-body-v1` strictly over the **CTE-decoded MIME leaf parts**:

1. **Depth-first leaf walk:** Traverse the MIME tree depth-first in document order, visiting ONLY leaf parts. `multipart/*` container structures and MIME boundary strings are NEVER bound; passing a `multipart/*` content type as a leaf MUST fail closed. Embedded `message/rfc822` and `message/global` parts MUST be hashed as opaque leaf parts (their CTE-decoded bytes are hashed verbatim; implementations MUST NOT recurse into `message/*` parts as containers). `Content-Disposition`, attachment `filename`/`name` parameters, and `multipart/*` container shape are explicitly out of scope for `mm-body-v1` (attachment metadata and quarantine are handled at the transport/ingress layer).
2. **Non-empty requirement:** Messages with zero leaf parts (`n = 0`) MUST be rejected with a typed error.
3. **Content-Type canonicalization (`ct`):**
   - Reject any `Content-Type` containing ASCII control characters (`< 0x20` or `0x7F`, including `\r`, `\n`, `\0`).
   - Strip parameters starting at the first `;`, trim ASCII `SP` (`0x20`) and `HTAB` (`0x09`), and lowercase ASCII.
   - Require exact `type/subtype` shape (exactly one `/`, both `type` and `subtype` non-empty RFC 2045 tokens: printable ASCII `0x21..=0x7E` excluding tspecials `()<>@,;:\"/[]?=`). Reject `type == "multipart"`.
4. **CTE decoding & `text/*` canonicalization:**
   - Start with `bytes` = CTE-decoded content of the leaf.
   - If `ct` starts with `text/`:
     - Resolve the declared charset (trimmed of ASCII `SP`/`HTAB`, lowercased; if omitted/`None`, default to `"utf-8"`). Allowlist (exact IANA names): `utf-8`, `us-ascii`, `iso-8859-1`, `windows-1252`. Any unknown or empty charset MUST fail closed with a typed error.
     - Transcode `bytes` to UTF-8:
       - `utf-8`: strict UTF-8 validation (reject invalid byte sequences).
       - `us-ascii`: every byte MUST be `<= 0x7F` (reject bytes `>= 0x80`).
       - `iso-8859-1`: strict ISO/IEC 8859-1 mapping (`byte b -> U+0000..=U+00FF`; implementations MUST NOT use the WHATWG `TextDecoder("iso-8859-1")` alias for `windows-1252`).
       - `windows-1252`: standard CP1252 mapping (`0x80..=0x9F` mapped per the WHATWG/Microsoft CP1252 table; unassigned C1 slots `0x81, 0x8D, 0x8F, 0x90, 0x9D` map to `U+0081..U+009D`).
     - Normalize all line endings (`\r\n`, `\r`, `\n`) to `\r\n`.
     - Split on `\r\n`, strip trailing `SP` (`0x20`) and `HTAB` (`0x09`) on each line, and remove all trailing empty lines (`""`).
     - If zero lines remain, canonical `bytes` is the empty byte string `""`; otherwise join remaining lines with `\r\n` and append a single terminating `\r\n` (matching DKIM RFC 6376 §3.4.4 relaxed body line-termination after decoding, without collapsing internal whitespace).
   - If `ct` does NOT start with `text/`, `bytes` is hashed verbatim (no transcoding or whitespace normalization).
5. **Leaf & aggregate digest:**
   ```text
   leaf_i    = SHA-256("layr0-mm-body-v1\n" || ct || "\n" || bytes)
   body_hash = SHA-256(leaf_1 || leaf_2 || ... || leaf_n)
   ```

### 5.5 Header Unfolding & RFC 2047 Subject Decoding

Because MTAs and email providers fold long subjects and RFC 2047-encode non-ASCII subjects in transit, verifiers MUST canonicalize `Subject` as follows before message-hash computation:

1. **Reject NUL:** If the raw input contains `\0` (`0x00`), reject fail-closed.
2. **Unfold (RFC 5322 §2.2.3):** Remove every `\r\n` that is immediately followed by `SP` (`0x20`) or `HTAB` (`0x09`), leaving the following `SP`/`HTAB` in place. Bare `\r`, bare `\n`, and `\r\n` not followed by `SP`/`HTAB` are NOT unfolded and therefore fail closed in Step 5.
3. **Decode RFC 2047 encoded-words:** Split the unfolded field into alternating runs of linear whitespace (`SP`/`HTAB`) and non-whitespace tokens:
   - Any token beginning with `=?` and ending with `?=` (UTF-8 byte length `>= 7`) MUST parse strictly as `=?<charset>?<encoding>?<encoded-text>?=`:
     - `<charset>` (ASCII-lowercased) MUST be in the allowlist `{utf-8, us-ascii, iso-8859-1, windows-1252}`.
     - `<encoding>` MUST be `B`/`b` (strict RFC 4648 standard Base64 with required `=` padding and canonical zero pad bits — non-zero trailing pad bits MUST be rejected) or `Q`/`q` (`_` -> `SP`, `=HH` hex octet, remaining bytes printable ASCII `0x21..=0x7E` excluding `?`).
     - `<encoded-text>` MUST contain only printable ASCII `0x21..=0x7E` excluding `?`.
     - Transcode decoded bytes to UTF-8 using the exact §5.4 charset rules. Any malformed syntax, unknown charset, invalid encoding, or invalid bytes MUST fail closed (never silently passed through).
   - Per RFC 2047 §6.2, collapse (drop) any linear-whitespace run that appears **strictly between two adjacent encoded-words**. Preserve whitespace between plain text and encoded-words or between plain tokens.
4. **Trim:** Strip leading and trailing `SP` (`0x20`) and `HTAB` (`0x09`) ONLY (do NOT trim `\r` or `\n`).
5. **Control-character guard (fail closed):** Reject if the decoded string contains `\r` (`0x0D`), `\n` (`0x0A`), or `\0` (`0x00`).

### 5.6 `X-MM-Proof` v4 Binding (`v=4` Manifest)

Cloudflare Email Service treats `Message-ID` and `Date` as platform-controlled headers (`E_HEADER_NOT_ALLOWED` on structured `send()`). `X-MM-Proof` v4 (`v=4`) replaces `Message-ID`/`Date` with a service-minted `X-MM-Msg-Id` (`<ulid>@<domain>`) and the signed service claim's `iat`, binds sorted `Cc` alongside `To`, binds the §5.5 decoded `Subject`, and binds `mm-body-v1` (§5.4):

- **Manifest header:**
  ```text
  X-MM-Proof: v=4; n=<k>; pk=<0|1>; h=<b64url(SHA-256(bundle))>; svc=<did:webvh>; agent=<did:webvh>
  ```
  `pk` is mandatory (`0` or `1`), and `v` and `n` MUST be canonical positive decimal integers (no leading zeros, no `+`). Chunk headers are strictly `X-MM-Proof-1` through `X-MM-Proof-<n>` (`1 <= n <= 16`, no leading zeros, no `0`, no duplicates, no `> n`). Outbound v4 encoders chunk at `<= 980` base64url chars (`len("X-MM-Proof-16: ") + 980 = 995 <= 998`, satisfying RFC 5322 §2.1.1's hard 998-octet line limit for unfolded headers), while verifiers accept up to `1,900` base64url chars per chunk (`<= 2,048 B` per-header value cap) for backwards compatibility with existing v4 vectors and external senders. Bare CR/LF inside chunk values MUST be rejected (only valid RFC 5322 `\r\n[ \t]` folding is unfolded), and total custom header budget measured as `sum(len(name) + 2 + len(value) + 2) <= 16,384 B`.
- **Pure ML-DSA-65 enforcement:** Both `service_cose_sign1` and `agent_dlg_cose` MUST be `COSE_Sign1` (tag `18`, `alg = -49`, `ctx = ""`). Dual-signature `COSE_Sign` (tag `98`) delegations MUST be rejected in v4.
- **Canonical message binding hash (`layr0-mm-msg-v2`):**
  ```text
  msg = SHA-256(
    "layr0-mm-msg-v2\n" ||
    "mm-msg-id=" || mm_msg_id || "\n" ||
    "from="      || from || "\n" ||
    "to="        || sorted_to_comma_joined || "\n" ||
    "cc="        || sorted_cc_comma_joined || "\n" ||
    "subject="   || decoded_subject || "\n" ||
    "iat="       || decimal_iat || "\n" ||
    "body="      || lowercase_hex_body_sha256 || "\n"
  )
  ```
- **Injectivity & validation rules (fail closed):**
  - `mm_msg_id`, `from`, every element of `to[]` and `cc[]`, and `decoded_subject` MUST NOT contain `\r`, `\n`, or `\0` (checked BEFORE trimming).
  - Every element of `to[]` and `cc[]` MUST NOT contain `,` and MUST be non-empty after trimming `SP`/`HTAB` and ASCII-lowercasing (`normalize_addr_spec`).
  - `mm_msg_id` (trimmed of `SP`/`HTAB`) and `from` (`normalize_addr_spec`) MUST be non-empty. At least one recipient MUST be present across `to[] ∪ cc[]`.
  - `to[]` and `cc[]` are sorted lexicographically by Unicode scalar / UTF-8 byte order and joined with `,` (an empty `cc[]` encodes as `cc=\n`).
  - `decoded_subject` is trimmed of leading/trailing `SP`/`HTAB` only (empty subject encodes as `subject=\n`).
  - `decimal_iat` is the unsigned decimal UTC epoch seconds and MUST equal `service_claim.iat` (with `service_claim.iat <= service_claim.exp`).
  - Because no field contains `\n` and no list element contains `,`, the canonical preimage is provably prefix-free / injective over `(mm_msg_id, from, multiset(to), multiset(cc), decoded_subject, iat, body_sha256)`.
  - **Mandatory single `X-MM-Msg-Id`:** Exactly one `X-MM-Msg-Id` header MUST be present in the raw headers passed to the v4 verifier (missing or duplicate `X-MM-Msg-Id` MUST fail closed). Its value MUST NOT contain `\r`, `\n`, or `\0`, and its `SP`/`HTAB`-trimmed value MUST equal `mm_msg_id`.

---

## 6. Security Invariants

The Rust implementation enforces the following invariants. The last column names the tests that cover each one:

| ID | Invariant Statement | Enforcement Location | Verification Test |
|---|---|---|---|
| **INV-1** | **Empty-context ML-DSA-65 pinning:** Every ML-DSA-65 sign/verify uses pure FIPS 204 with `ctx = ""`; non-empty `ctx` and HashML-DSA are rejected. | `src/identity/mldsa.rs` | `tests/mldsa_vectors.rs`, `tests/xruntime/run.sh` |
| **INV-2** | **Multicodec policy gate:** Core accepts ONLY `0xed` (Ed25519) and `0x1211` (ML-DSA-65); P-384 (`0x1201`) and all other codes fail closed. | `src/identity/keypair.rs` | `tests/mldsa_vectors.rs` |
| **INV-3** | **Received-bytes COSE verification:** `Sig_structure` is computed strictly over verbatim received `protected` and `payload` bstrs, never re-encoded maps. | `sdk/src/cose.rs` | `sdk/tests/cose_vectors.rs` |
| **INV-4** | **PQ strip-resistance:** If issuer lists an ML-DSA-65 key OR an Ed25519 sig carries `pq-companion` (`-65537` / `pq_companion`), a verified ML-DSA-65 sig matching that `kid` is mandatory (across COSE, A2A Agent Cards, and RFC 9421 HTTP `sig2`). | `sdk/src/cose.rs`, `sdk/src/agent_card.rs`, `sdk/src/httpsig.rs` | `sdk/tests/cose_vectors.rs`, `sdk/tests/httpsig_c2sp.rs` |
| **INV-5** | **Key-ID binding (`H(pk) == kid`):** Whenever `kid` is present, `0x12 0x20 \|\| SHA-256(raw_pk) == kid` is verified in constant time before trusting the key. | `src/identity/mldsa.rs`, `sdk/src/cose.rs`, `sdk/src/mm_proof.rs` | `sdk/tests/cose_vectors.rs`, `sdk/tests/mm_proof.rs` |
| **INV-6** | **Mandatory pre-rotation, single-use update keys & PQ no-downgrade:** Every non-deactivating entry carries non-empty `nextKeyHashes`; subsequent entries carry explicit homogeneous `updateKeys` (no inheritance, no key reuse, no mixed Ed25519+ML-DSA-65) whose EVERY key hashes into previous `nextKeyHashes`; only `mldsa65-jcs-2026` (strictly bound to `0x1211` ML-DSA-65, 3,309 B sig, empty ctx) and legacy `eddsa-jcs-2022` (strictly bound to `0xed` Ed25519, 64 B sig) proofs are accepted; once ML-DSA-65 update keys activate, any downgrade to Ed25519 fails closed; `entryHash` and `SCID` are immutable; deactivated DIDs expose zero active keys. | `sdk/src/webvh/{resolve,eddsa_jcs,log}.rs`, `sdk/src/agent_card.rs`, `relay/src/did_resolver.rs` | `sdk/tests/webvh_spec_vectors.rs`, `sdk/tests/webvh_mldsa65_vectors.rs`, `sdk/tests/httpsig_c2sp.rs` |
| **INV-7** | **Reciprocal alias integrity:** `alsoKnownAs` legacy `did:key` is trusted ONLY with a valid `layr0-alias-v1` signature from that legacy key. | `sdk/src/webvh/resolve.rs` | `sdk/tests/webvh_spec_vectors.rs` |
| **INV-8** | **Hash-linked `prf` DAG & attenuation:** Every parent delegation in `prf` MUST match its unique 34-byte `sha2-256` multihash (`<= 8` per node, global visit budget `<= 64` with memoization), `parent.aud == child.iss`, `parent.sub == child.sub`, and `child.cmd ⊆ parent.cmd`. | `sdk/src/delegation_v2.rs` | `sdk/tests/delegation_v2.rs` |
| **INV-9** | **Fail-closed `pol`, unknown fields, & time bounds:** Unknown CBOR/JSON/JWS-header fields and unknown `pol` predicates fail closed; `nbf <= exp`, `nbf - 300 <= now <= exp + 300`, `/email/*` TTL `<= 86,400 s`; JCS rejects duplicate JSON keys and excessive nesting. | `sdk/src/delegation_v2.rs`, `sdk/src/jcs.rs`, `sdk/src/jws.rs` | `sdk/tests/delegation_v2.rs`, `sdk/tests/jcs_vectors.rs`, `sdk/tests/cose_vectors.rs` |
| **INV-10** | **RFC 9421 verbatim `@signature-params`, algorithm binding & HTTP strip resistance:** Verifier signs over exact received `@signature-params` (preserving `tag` and param order), rejects duplicate covered components/params and CR/LF, enforces `expires - created <= 300`, mandatory `Content-Digest`, and requires valid `sig2` (`ml-dsa-65`) whenever issuer lists an ML-DSA-65 key. | `sdk/src/httpsig.rs`, `sdk/src/signed_request.rs` | `sdk/tests/httpsig_c2sp.rs` |
| **INV-11** | **Chunk completeness, uniqueness & header caps:** Each `X-MM-Proof-k <= 2,048 B` (`<= 980` b64url chars emitted in v4 for RFC 5322 `<= 998`-octet lines; `<= 1,900` b64url chars accepted on decode), total custom headers `<= 16,384 B`, missing/duplicate/extra/reordered chunks fail closed. | `sdk/src/mm_proof.rs` | `sdk/tests/mm_proof.rs`, `sdk/tests/mm_proof_v4.rs` |
| **INV-12** | **Triple `From`, issuer/capability, & full message binding:** `From == service_claim.from == pol.from`, `delegation.iss == manifest.agent`, `delegation.cmd` authorizes `/email/send`, `service_claim.msg == H(...)` (`layr0-mm-msg-v1` for v3; `layr0-mm-msg-v2` binding `X-MM-Msg-Id`, `From`, sorted `To`, sorted `Cc`, §5.5 decoded `Subject`, claim `iat`, and §5.4 `mm-body-v1` for v4), and `service_claim.dlg_hash == multihash(delegation_cose)`. | `sdk/src/mm_proof.rs` | `sdk/tests/mm_proof.rs` |

---

## 7. Conformance Vectors

Implementations conforming to this specification (including MultiMail v2) MUST pass all committed golden and adversarial vector files:

| Vector File | Coverage |
|---|---|
| `tests/golden/c2sp_httpsig_pq_mldsa65.json` | C2SP `httpsig-pq` v1.0.1 ML-DSA-65 seed `ξ`, raw `pk`, signature base, and deterministic signature |
| `tests/golden/envelope_v2.hex` | CBOR Envelope `version = 2` carrying ML-DSA-65 COSE_Sign1 delegation |
| `sdk/tests/vectors/mm_proof/valid_with_pk.json` | Valid `X-MM-Proof` v3 bundle with embedded `agent_pk` (`pk=1`, `<= 12,900 B`, 7 chunks, each `<= 1,900` chars) |
| `sdk/tests/vectors/mm_proof/valid_without_pk_budget_drop.json` | Valid `X-MM-Proof` v3 bundle where extra custom headers triggered automatic `pk=0` drop (`<= 16,384 B`) |
| `sdk/tests/vectors/mm_proof/adversarial_fixtures.json` | Adversarial `X-MM-Proof` v3 `Invalid` fixtures |
| `sdk/tests/vectors/mm_proof/v4_valid.json` | Valid `X-MM-Proof` v4 golden vectors (`v=4`, `pk=1`, `pk=0` budget drop, folded chunks, non-ASCII SMTPUTF8 `From`/`To`/`Cc`, `X-MM-Msg-Id`, `Cc`, `iat`, `mm-body-v1`, RFC 2047 Subject) |
| `sdk/tests/vectors/mm_proof/v4_negative.json` | Adversarial `X-MM-Proof` v4 fixtures with explicit `expected_error_tag` (tampered `Cc`, `X-MM-Msg-Id`, `iat`, Subject, body, missing/duplicate `X-MM-Msg-Id`, missing/dup/extra/zero/reordered/oversized/bare-LF chunks, non-canonical `n`, `h` mismatch, tampered sig, `From != pol.from`, TTL > 86,400 s, `v=3` rejection, `COSE_Sign` rejection) |
| `sdk/tests/vectors/mm_proof/mm_body_v1.json` | `mm-body-v1` canonical MIME leaf body hash vectors (text normalization, charset transcoding, binary leaf, multi-leaf ordering, negative cases) |
| `sdk/tests/vectors/mm_proof/subject_decode.json` | §5.5 Header unfolding & RFC 2047 Subject decoding vectors (B/Q encoding, charsets, adjacent word collapse, embedded CR/LF/NUL & malformed rejections) |
| `test-vectors/webvh-mldsa65-update-proofs.json` | Cross-runtime `mldsa65-jcs-2026` `did:webvh` proof unit vector (64 B JCS hash input, 1,974 B SPKI, 3,309 B empty-context sig), pure ML-DSA-65 lifecycle (inception -> rotate -> recover -> deactivate), seamless Ed25519 -> ML-DSA-65 upgrade, legacy Ed25519 backwards compatibility, and 11 fail-closed negative vectors (downgrades, mixed keys, cross-algorithm mismatches, tampered/truncated sigs, uncommitted/reused keys) |
| `tests/xruntime/run.sh` | Bidirectional Rust ↔ Cloudflare `workerd` (`webcrypto_modern_algorithms`) ML-DSA-65 raw, COSE_Sign1, RFC 9421 `sig2`, `mm-body-v1`, Subject decoding, and `X-MM-Proof` v4 golden vector verification |
