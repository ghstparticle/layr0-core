# Layr0 Domain Separation Label Registry

Authoritative registry of all cryptographic domain-separation labels, COSE `typ` media types, and private header parameters across Layr0 v1 (frozen) and Layr0 PQC v2 (including MultiMail v2 interop).

> **Immutability Rule (R20):** Frozen v1 wire labels (`proofnet-*`) MUST NEVER be renamed or reused for v2 protocols. Every new v2 domain label uses the `layr0-` prefix.

---

## 1. Frozen v1 Wire Labels (Immutable)

| Label | Protocol Surface | Status | Reference |
|---|---|---|---|
| `proofnet-initial-v1` | Wire v1 Phase-0 HKDF salt | Frozen (v1) | `src/crypto/kdf.rs` |
| `proofnet-upgraded-v1` | Wire v1 Phase-1 HKDF salt | Frozen (v1) | `src/crypto/kdf.rs` |
| `proofnet-http-request-v1` | Legacy HTTP request signing canonical prefix | Deprecated (overlap) | `sdk/src/signed_request.rs` |
| `proofnet-ws-reauth-v1` | Legacy WebSocket re-auth label | Deprecated (overlap) | `layr0-infra/relay` |
| `layr0-ws-reauth-v1` | Dual-accepted v1 WebSocket re-auth label | Overlap | `layr0-infra/relay` |

---

## 2. Layr0 PQC v2 Wire & Key-Exchange Labels

| Label | Protocol Surface | Status | Reference |
|---|---|---|---|
| `layr0-v2-handshake` | Wire v2 (`0x07`/`0x08`) hybrid X25519 + ML-KEM-768 HKDF salt/label | Active (PR1) | `src/crypto/kdf.rs` |
| `layr0-v2-rekey` | Wire v2 fresh ML-KEM-768 rekey HKDF label | Active (PR1) | `src/crypto/kdf.rs` |
| `layr0-v2-confirm` | Wire v2 `0x08` AEAD key-confirmation label | Active (PR1) | `src/crypto/kdf.rs` |
| `layr0-sealed-pq-v1` | Async offline `sealed-pq-v1` hybrid X25519 + ML-KEM-768 HKDF salt/label | Active (Item 246) | `src/crypto/sealed.rs` |
| `layr0-sealed-pq-v1-aad` | Async offline `sealed-pq-v1` canonical AEAD AAD prefix (`\0`-terminated) | Active (Item 246) | `src/crypto/sealed.rs` |
| `layr0-sealed-pq-v1-sig` | Async offline `sealed-pq-v1` ML-DSA-65 signature transcript prefix (`\0`-terminated) | Active (Item 246) | `src/crypto/sealed.rs` |

---

## 3. Layr0 PQC v2 Identity, Delegation & Interop Labels

| Label / Value | Context | Exact Encoding / Input | Reference |
|---|---|---|---|
| `layr0-alias-v1` | Reciprocal legacy `did:key` `alsoKnownAs` proof | `Ed25519.Sign(sk_legacy, "layr0-alias-v1\n" \|\| did_webvh)` | `sdk/src/webvh/log.rs` |
| `layr0-mm-msg-v1` | MultiMail v2 (`X-MM-Proof` v3) canonical message binding hash (`msg`) | `SHA-256("layr0-mm-msg-v1\nmessage-id=<id>\nfrom=<from>\ndate=<date>\nto=<sorted_to>\nsubject=<subject>\nbody-sha256=<hex>\n")` | `sdk/src/mm_proof.rs` |
| `layr0-mm-body-v1` | MultiMail v2 canonical MIME leaf body hash (`mm-body-v1`) | `leaf_i = SHA-256("layr0-mm-body-v1\n" \|\| ct \|\| "\n" \|\| bytes)`, `body = SHA-256(leaf_1 \|\| ... \|\| leaf_n)` | `sdk/src/mm_proof.rs` |
| `layr0-mm-msg-v2` | MultiMail v2 (`X-MM-Proof` v4) canonical message binding hash (`msg`) | `SHA-256("layr0-mm-msg-v2\nmm-msg-id=<id>\nfrom=<from>\nto=<sorted_to>\ncc=<sorted_cc>\nsubject=<decoded_subject>\niat=<decimal_iat>\nbody=<hex>\n")` | `sdk/src/mm_proof.rs` |
| `layr0-ws-reauth-v2` | ML-DSA-65 WebSocket re-auth (PR4 relay) | Pure ML-DSA-65 (`ctx = ""`) | `layr0-infra/relay` (PR4) |
| `layr0-delegation-v1` | JSON owner-to-agent delegation record (`version` + ML-DSA-65 signing domain) | `ML-DSA-65.Sign(sk_issuer, "layr0-delegation-v1" \|\| 0x00 \|\| JCS(unsigned))`; digest = `SHA-256(JCS({...unsigned, sig: {alg, value}}))` | `sdk/src/delegation_v1.rs`, [spec](layr0-delegation-approval-v1.md) |
| `layr0-approval-v1` | JSON human-owner single-use action approval record (`version` + ML-DSA-65 signing domain) | `ML-DSA-65.Sign(sk_owner, "layr0-approval-v1" \|\| 0x00 \|\| JCS(unsigned))` | `sdk/src/delegation_v1.rs`, [spec](layr0-delegation-approval-v1.md) |
| `layr0-receipt-v1` | JSON message receipt record (`version` + ML-DSA-65 signing domain) | `ML-DSA-65.Sign(sk_recipient, "layr0-receipt-v1" \|\| 0x00 \|\| JCS(unsigned))` | `sdk/src/receipt.rs`, [spec](../message-contract.md) |
| `layr0-local-message-id-v1` | Id a receiver gives a Wire v2 message that carries none | `SHA-256("layr0-local-message-id-v1" \|\| 0x00 \|\| len64(sender_did) \|\| sender_did \|\| len64(recipient_did) \|\| recipient_did \|\| len64(packet) \|\| packet)[0..16]`, lengths big-endian | `src/message/contract.rs`, [spec](../message-contract.md) |

---

## 4. COSE Media Types (`typ`, Header 16, RFC 9596) & Private Headers

| Header / Constant | Value | Meaning | Reference |
|---|---|---|---|
| `COSE_ALG_ML_DSA_65` | `-49` | IANA ML-DSA-65 (RFC 9964, pure FIPS 204, `ctx = ""`) | `sdk/src/cose.rs` |
| `COSE_ALG_ED25519` | `-19` | IANA Ed25519 (RFC 9864; replaces deprecated `-8`) | `sdk/src/cose.rs` |
| `COSE_HDR_KID` | `4` | `multihash(sha2-256, raw_pk)` (`34 B`: `0x12 0x20 \|\| SHA-256(pk)`) | `sdk/src/cose.rs` |
| `COSE_HDR_TYP` | `16` | COSE media type (RFC 9596) | `sdk/src/cose.rs` |
| `COSE_HDR_PQ_COMPANION` | `-65537` | Private-use (`< -65536`) protected header on Ed25519 overlap signature holding the companion ML-DSA-65 34-byte `kid` | `sdk/src/cose.rs` |
| `TYP_LAYR0_DELEGATION` | `application/layr0-dlg+cbor` | Layr0 v2 UCAN capability delegation | `sdk/src/delegation_v2.rs` |
| `TYP_LAYR0_MM_SERVICE` | `application/layr0-mm-svc+cbor` | MultiMail v2 service message-binding claim | `sdk/src/mm_proof.rs` |

---

## 5. ML-DSA-65 Context String Pinning

**Normative:** Every ML-DSA-65 signature in Layr0 v2 and MultiMail v2 uses **pure FIPS 204 ML-DSA-65 with the empty context string (`ctx = ""`, length 0)**. HashML-DSA, external-`mu` prehashing, and non-empty context strings are forbidden and MUST be rejected.
