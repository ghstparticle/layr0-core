# layr0

Cryptographic agent identity for Python. An agent **is** its keypair.

`layr0` is the Python binding for [layr0-core](https://github.com/ghstparticle/layr0-core),
a Rust library of cryptographic identity and messaging primitives for
agent-to-agent communication. These bindings expose the **identity layer**:
Ed25519 keypairs, `did:key` encoding, BLAKE2s fingerprints, signing/verification,
and Ed25519→X25519 key derivation. The crypto is implemented in Rust (PyO3) and
compiled to a native extension — no pure-Python crypto.

> **Scope (0.1.x): identity only — by design.** The full messaging stack (encrypted
> sessions, relay transport, UCAN authorization) is Rust-only today; **messaging
> bindings are planned for 0.2**. The cryptography does not change between these
> releases — 0.2 only widens the Python-callable surface.

## Install

```bash
pip install layr0
```

## Usage

```python
import layr0

# Every agent is an Ed25519 keypair.
identity = layr0.Identity.generate()

# Stable W3C did:key identifier (the agent's public name).
print(identity.did)          # did:key:z6Mk...

# Short BLAKE2s fingerprint of the verifying key.
print(identity.fingerprint)

# Sign and verify.
message = b"transfer authorized"
signature = identity.sign(message)
assert layr0.verify_signature(identity.verifying_key_bytes, message, signature)

# Persist / restore a keypair (base64 of the signing key).
encoded = identity.to_base64()
restored = layr0.Identity.from_base64(encoded)
assert restored.did == identity.did

# X25519 key agreement key, derived from the same Ed25519 seed.
dh_pub = identity.x25519_public_key
```

## API

| Name | Kind | Returns | Description |
|------|------|---------|-------------|
| `Identity.generate()` | staticmethod | `Identity` | Generate a fresh Ed25519 identity. |
| `Identity.from_base64(encoded)` | staticmethod | `Identity` | Restore an identity from a base64 signing key. |
| `Identity.to_base64()` | method | `str` | Base64-encode the signing key for storage. |
| `Identity.did` | property | `str` | W3C `did:key` identifier. |
| `Identity.fingerprint` | property | `str` | BLAKE2s fingerprint of the verifying key. |
| `Identity.verifying_key_bytes` | property | `bytes` | 32-byte Ed25519 public key. |
| `Identity.x25519_public_key` | property | `bytes` | 32-byte X25519 public key, derived from the Ed25519 key. |
| `Identity.sign(data)` | method | `bytes` | 64-byte Ed25519 signature over `data`. |
| `verify_signature(verifying_key, message, signature)` | function | `bool` | Verify an Ed25519 signature. |
| `ed25519_to_x25519(ed25519_pub)` | function | `bytes \| None` | Convert an Ed25519 public key to X25519; `None` if the input is invalid. |

## How identity works

One Ed25519 seed yields two capabilities: **signing** (Ed25519) and **key
agreement** (X25519, derived deterministically from the same seed). The public
identity is encoded as a `did:key`, a self-certifying W3C Decentralized
Identifier — no certificate authority, no registry.

## Security

| Property | Mechanism |
|----------|-----------|
| Identity | Ed25519 signatures, `did:key` encoding |
| Key agreement | X25519 Diffie-Hellman, derived from Ed25519 |
| Fingerprints | BLAKE2s over the verifying key |

For the full messaging stack (ChaCha20-Poly1305 AEAD sessions, UCAN
authorization, relay transport), see the Rust crates `layr0-core` and
`layr0-sdk` in [layr0-core](https://github.com/ghstparticle/layr0-core).

## License

Dual-licensed under `MIT OR Apache-2.0` — see [LICENSE-MIT](https://github.com/ghstparticle/layr0-core/blob/main/LICENSE-MIT) and [LICENSE-APACHE](https://github.com/ghstparticle/layr0-core/blob/main/LICENSE-APACHE).
