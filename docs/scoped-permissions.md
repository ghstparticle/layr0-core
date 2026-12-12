# Scoped permissions for protected operations

`layr0_sdk::permissions` provides an explicit receiver-local gate. A host must
call `PermissionPolicy::authorize` after authenticated decryption and immediately
before dispatching every protected operation. Use one policy across requests and
handlers; creating a new policy per request forgets replay and revocation state.

The authenticated session supplies the caller DID. The router supplies the exact
resource DID and operation path; neither value should come from untrusted payload
claims. Bind the router to `policy.receiver()`. Authorization does not dispatch an
operation or make raw messaging automatically protected.

## Review a grant

`GrantSpec` requires an explicit recipient, exact resource DID, operation and Unix
expiry. `Display` shows these fields together. Operations cover their named path
and slash-separated descendants: `/reports/read` covers `/reports/read/weekly`,
while `/reports/read/weekly` is narrower. The root path `/` is rejected. Canonical
segments use ASCII letters, digits, `_`, `-` or `.`; empty, `.` and `..` segments,
escaped paths and trailing slashes are rejected. Resource namespaces do not widen
through delegation. Choose the smallest path and shortest useful lifetime.

A receiver starts with no trusted authority roots and no intermediary delegation.
Configure `trust_root` through the host administration boundary. This trusts that
authority's signatures; a presented proof must still cover the exact dispatch.
`set_delegation_limit(N)` permits at most N intermediaries beyond the first grantee.
This limit is receiver-local, not a portable restriction in a v1 token. The final
invocation leaf is signed by the authenticated caller and addressed to the receiver.
Each child must narrow its operation and never outlive its parent. Unsupported
`pol` and embedded `prf` fields are rejected rather than treated as satisfied.

Successful authorization returns a `PermissionSummary` showing authority, initial
recipient, caller, receiver, resource, dispatched and granted operations, expiry
and delegation usage. It is an authorization decision, not an execution receipt or
owner endorsement. No login, OIDC account or personal owner information grants
permission. Existing Ed25519 DIDs and encrypted transport remain independent.

## Replay and revocation

Each invocation needs a fresh 16–64 byte nonce and an expiry within one year.
The nonce is single-use per leaf issuer across operations. A rejected scope check
does not consume it. Parent grants may be reused with fresh invocation leaves.
Protected operations enforce exact expiry without the general validator's clock
skew tolerance. Proofs are limited to 64 KiB and 16 signed tokens; trailing bytes
are rejected.

`revoke(&signed_grant)` revokes those exact signed bytes and any presented chain
containing them at this receiver. It does not revoke independently issued grants
with similar claims. `remove_root` stops future authorization rooted in that
identity. Neither action undoes dispatched work or broadcasts global revocation.
Revocation is separate from transport blocking, account logout and entitlements.
Host administrators must protect policy mutations; peer requests cannot manage it.

## Optional durable state

`PermissionPolicy::new` keeps bounded replay and revocation state in memory.
`create_persistent(receiver, directory)` explicitly creates a new private directory;
`open_persistent` only reopens existing state. Use open on restart: never recover a
missing or corrupt store by silently creating a replacement. Reconfigure trusted
roots and delegation limits after opening; those choices are not stored.

Persistence requires Unix and a trusted local filesystem with rename and sync.
One cooperating writer holds `writer.lock`; a stale lock fails closed. An operator
may remove it only after establishing that the former writer has stopped. Valid
committed state is required before an interrupted pending write can be cleaned up.
Directories use mode 0700 and state/lock files 0600. No private keys, full tokens,
trusted roots or owner data are persisted.

Authorization records replay state and syncs it before returning success;
revocation similarly commits before success. Write failures poison that open
policy. Missing, corrupt, mismatched, insecure, oversized, clock-rollback or locked
state denies access. Capacity is 10,000 live nonce entries and 10,000 revocations;
revocations are not evicted to make room. A crash may consume an invocation without
executing it. This is not exactly-once execution, authenticated storage against a
malicious same-user process, or protection against restoring an older valid snapshot.

Run the synthetic example with `cargo run -p layr0-sdk --example scoped_permissions`.
It demonstrates default denial, wrong-operation denial, allowed read and local
revocation without accounts, network access, persisted credentials or live grants.
