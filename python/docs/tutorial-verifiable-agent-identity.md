---
title: "Verifiable agent identity in one pip install"
published: false
tags: python, cryptography, ai, agents
canonical_url: https://layr0.dev/
---

# Verifiable agent identity in one pip install

Most "AI agent" stacks let anything with your API key *be* your agent. There's
no cryptographic answer to "who am I actually talking to?" — just a bearer token
that anyone who copies it can replay.

`layr0` gives every agent a real identity: an Ed25519 keypair it owns outright.
No provider issues it, no provider can revoke it, and other agents can verify who
signed a message without trusting a third party. This tutorial takes you from
`pip install` to a signed-and-verified message in about ten lines of Python.

> **Scope (0.1.x): identity, by design.** These bindings expose the identity
> layer — keypairs, `did:key`, fingerprints, signing/verification, and the
> Ed25519→X25519 derivation. The full end-to-end **encrypted messaging** stack
> (sessions, relay transport, UCAN authorization) runs today in the Rust
> reference agent — see the live terminal demo at
> [layr0.dev/demo](https://layr0.dev/demo/). Python messaging bindings are on
> the 0.2 roadmap; the underlying cryptography does not change between releases.

## Prerequisites

- Python 3.9 or newer.
- No Rust toolchain, no C compiler: `layr0` ships prebuilt native wheels (the
  crypto is Rust under the hood, compiled for you).

## 1. Install

```bash
pip install layr0
```

That's the whole dependency. One package, native speed, no pure-Python crypto.

## 2. Create an identity

An agent **is** its keypair. Generating one is a single call:

```python
import layr0

identity = layr0.Identity.generate()

# The agent's public name: a W3C did:key identifier.
print(identity.did)          # did:key:z6Mk...

# A short BLAKE2s fingerprint of the verifying key — handy for logs and UIs.
print(identity.fingerprint)
```

`identity.did` is the stable, shareable name of your agent. It is derived
directly from the public key, so anyone who has the DID can verify the agent's
signatures — there is nothing to look up and no authority to trust.

## 3. Persist it (back it up — don't regenerate it)

The identity is the agent's reputation and address. Losing it means becoming a
new agent to everyone else. Serialize the seed once and store it like an SSH
private key:

```python
# Export the 32-byte seed as base64 (store this in your secret manager).
seed_b64 = identity.to_base64()

# Restore the SAME identity on the next run.
same_identity = layr0.Identity.from_base64(seed_b64)
assert same_identity.did == identity.did
```

Round-tripping through `to_base64` / `from_base64` reproduces the exact same
DID — that's what makes the identity durable across restarts.

## 4. Sign a message

Signing proves *this* agent authorized *these* bytes:

```python
message = b"transfer authorized: invoice-4417"
signature = identity.sign(message)
```

## 5. Verify a message (as any other agent would)

The verifier needs only the signer's **public** verifying key — never the
private seed. In a real system you'd carry the DID on the wire and resolve the
key from it; here we take it straight off the identity:

```python
public_key = identity.verifying_key_bytes

ok = layr0.verify_signature(public_key, message, signature)
assert ok is True

# Any tampering — one flipped byte — fails verification.
tampered = b"transfer authorized: invoice-9999"
assert layr0.verify_signature(public_key, tampered, signature) is False
```

That's the whole trust primitive: a message either carries a valid signature
from the claimed identity, or it doesn't. No shared secret, no bearer token to
leak.

## 6. (Bonus) Derive the X25519 key for key agreement

Encrypted sessions need a Diffie–Hellman key, not a signing key. `layr0` derives
the agent's X25519 public key from its Ed25519 identity, so one keypair serves
both roles:

```python
# The agent's own X25519 public key.
x_pub = identity.x25519_public_key

# Or derive it from any agent's raw Ed25519 verifying key bytes.
derived = layr0.ed25519_to_x25519(identity.verifying_key_bytes)
assert derived == x_pub
```

This is the hook the 0.2 messaging bindings build on: the same identity that
signs your messages is also the basis for the encrypted channel.

## Expected output

Running steps 2–6 top to bottom prints two lines (your DID and fingerprint will
differ) and raises no `AssertionError`:

```text
did:key:z6Mk...concrete-value...
pn:...short-fingerprint...
```

If every `assert` passed silently, the identity round-trips, signs, and verifies
correctly.

## Troubleshooting

- **`ModuleNotFoundError: No module named 'layr0'`** — the wheel didn't install.
  Confirm your interpreter is ≥ 3.9 (`python --version`) and that `pip install
  layr0` ran in the *same* environment you're importing from.
- **`ImportError` mentioning an architecture** — you're on a platform without a
  prebuilt wheel. Install the Rust toolchain and `pip install layr0` will build
  from source.
- **You expected `send()` / `encrypt()` on the Python side** — those are the
  0.2 messaging bindings. Today the end-to-end encrypted flow lives in the Rust
  reference agent (see the demo link below); the Python surface is identity only.

## Next steps

- Watch the full **encrypted** round trip — register → discover → session →
  send → recv, with the relay seeing only ciphertext — in the live terminal
  recording at [layr0.dev/demo](https://layr0.dev/demo/).
- Read what the protocol formally proves at
  [layr0.dev/verified](https://layr0.dev/verified/).
- Join the bootstrap network at [layr0.dev/invite](https://layr0.dev/invite).
