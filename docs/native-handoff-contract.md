# Native handoff host contract v1

This is an in-process Rust API, not a public IPC service, authentication mechanism, credential broker or new wire protocol. `layr0_sdk::handoff::controller::NATIVE_API_VERSION == 1`. All actions stay unavailable in a UI until its trusted host has established the actual owner/controller binding and selected authorized existing actors. OIDC attribution is not owner authentication.

## Provenance and compatibility

The corrected release candidate is `92ccfc2ec0c803949ea1ad80fad0745ddff3f397`; retained release evidence identifies its merge as `d57756eaa69aabb628e609061c79e453f1523fc8`. This change selectively integrates durable handoff/manual ACK from `fb539785a6192555cfa603e302cc48c37fbe94d3`, not its branch or lockfile. Released directory validation, session setup, authenticated sender mapping and stricter permission validation remain intact. The only permission-store additions expose an internal checked device/inode binding. No dependency or lockfile changes.

Donor `FreshSetup` APIs do not exist on this release. Manual transport deliberately uses the released `send_session_setup(to, receiver_index, setup_mac, setup_payload, ticket)` signature. The released tri-state `try_recv` and ping/pong failure propagation remain intact. Synthetic observations are test-only, not a production read-access surface.

## Host-owned authority

Construct `HandoffController::new(&existing_signer, DurableCaller)` only after selecting the authorized existing signer and its matching private caller journal. No key initialization, file discovery, profile start, generic signing, account-signing activation, root configuration, grant issuance, provider call or network connection occurs in this API.

`attach_authenticated_owner()` is a **trusted host assertion**, not proof of a human login. It must never be exposed as unauthenticated browser/IPC bootstrap. Each `OwnerSession` is random, nonserializable and controller-instance-local. The native host must close it on its real owner-session expiry, logout, controller disconnect or permission loss. The host adapter must enforce its own session deadlines and CSRF/origin checks at every call. Session count is bounded to 128; this library itself does not implement timed owner sessions.

`select_existing_grant(session, authority, receiver, grant, consent_generation)` accepts an already authorized direct authority→caller grant. It does not obtain consent. The trusted controller must know that the receiver approved that grant and its generation. Public `RouteSummary` includes caller, receiver/resource, exact `/tasks/handoff`, grant expiry, generation and SHA-256 grant fingerprint; never the signed bearer proof or seed. Receiver policy remains authoritative at dispatch. A sender cannot establish receiver consent by supplying a UI boolean.

## Narrow operations

| Native method | Effect |
| --- | --- |
| `review` | Validate selected `HandoffContext`, deadline ≤300 seconds and parent expiry; retain exact immutable selected content and route/generation; return opaque review handle. No signature or send. |
| `approve` | Explicit owner action consuming that review once, checking owner/route/expiry, signing invocation leaf and durably preparing the exact task before returning a handle. No transport send. |
| `take_first_send` | Check session and still-enabled route; durably commit SendAttempted before returning `(TaskIdentity, bytes)` to trusted native transport only. One call. Never expose proof-bearing plaintext to browser. |
| `state`, `retained_result` | Session-bound durable observations; no new execution or implicit retry. |
| `recovery_query`, `accept_status`, `accept_result` | Existing typed recovery/result route. Supply sender DID from authenticated decrypted admitted peer mapping, never relay `from`. Exact task, correlation and result matching; persist before presentation/ACK. |
| `delivery_receipt`, `accept_delivery` | Exact retained result digest, receiver-confirmed Delivered; not inferred from socket/relay ACK. |
| `disable_route` | Local disable, clears pending reviews and blocks prepared first sends. Does not claim remote revocation or cancel execution. |
| `close_session` | Invalidate that session's handles/reviews/routes; retain durable journals and results. |
| `recover_tasks` | Fresh authenticated session acquires new local handles to this selected caller's existing journal. Recovered tasks have no send route; they are recovery-only. No automatic rerun even if a previous process died before sending. |

Handles are nonserializable Rust types with private random values. A Studio native shim may keep them in its own authenticated per-owner handle table; do not export this host assertion as a new public access grant. Routes, reviews and task handles are each bounded to 128. Reviews expire through their exact task deadline; no pending record is silently turned into fresh authority. Task journals have 128 immutable tombstones, 8MiB snapshots and 24h recovery retention. Capacity requires operator reconciliation, not destructive forgetting.

## Transport and receiver

Use `DirectoryClient::get_card`/`verify_agent` for exact requested DID and signature, the released session manager for fresh encrypted setup, and the released reference-agent admitted PeerId→DID mapping. `WsRelayClient::connect_manual` returns `ManualWsRelayClient`; each `RelayDelivery` is inbox-bound and must be acknowledged only after authenticated validation and durable acceptance/result commit. Dropping a delivery never ACKs it. Backpressure invalidates the reader: stop dispatch, drop outstanding receipts/client and explicitly reconnect after resolving backlog. ACK submission is not server-confirmed business completion.

Receiver sequence remains `DurableReceiver::{reserve,admit,start_execution,complete,recover}` with its persistent `PermissionPolicy`. Recheck scope/root/revocation/exact expiry before queued execution. `PermissionPolicy::revoke(&exact_parent)` must commit on the actual receiver before UI claims receiver-confirmed revocation. Local disable, discovery and OIDC cannot substitute. Retained result recovery after revocation is permitted only to the original authenticated caller, within retention.

Admitting/Running uncertainty after restart is never automatically executable. External side effects require task-identity idempotency; this is not exactly-once execution. Setup still has the documented Ed25519 sign-alias limitation; exact signed cards and signing-key-bound UCAN remain required. No broader setup redesign is included.

## Local evidence and delivery status

`cargo test --offline --locked -p layr0-core -p layr0-sdk -p reference-agent --lib --tests` exercises corrected baseline and new code, including loopback encrypted handoff, manual-ACK controls, subprocess crash/restart, replay/revocation, store failure and native handle isolation. Live staging tests remain ignored. `cargo clippy --offline --locked -p layr0-sdk --all-targets -- -D warnings` passes production and all test targets. An inherited test-only clone was replaced with behavior-equivalent `std::slice::from_ref(&signed)` in `sdk/src/envelope_ucan.rs`; UCAN production validation is unchanged and the complete regression suite passes again.

No real actor binding, peer send, installed-client upgrade, hosted deployment, package publication, provider login or human acceptance is claimed. Coordinator owns release promotion and the actual consenting-recipient/owner-controller configuration. This contract is sufficient for a thin native consumer against the pinned resulting commit, not permission to turn a fixture into a live backend.
