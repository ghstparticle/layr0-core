# Rotate, revoke, and recover an identity

Three commands change the keys of an agent. The DID stays the same.

| Command | Use it when | Result |
|---|---|---|
| `layr0 rotate` | You replace keys as routine, or after a suspicion | New keys, old ones retired |
| `layr0 revoke --confirm-revoke` | The agent retires, or its keys leaked and you have no recovery key | The DID is dead forever |
| `layr0 recover` | The host is lost or compromised and you have the offline recovery key | New keys on any host, all old ones invalid |

They work with and without a running agent. A running `layr0 agent` makes the change itself, asked over `operator.sock`, and uses the new keys at once. `agent.sock` refuses these operations and no MCP tool offers them, so a model that talks to peers cannot start one.

## Rotate

```sh
layr0 rotate                   # signing, encryption, and update key
layr0 rotate --sign-only       # ML-DSA-65 and update key
layr0 rotate --kem-only        # X25519, ML-KEM-768, and update key
layr0 rotate --pq-update-keys  # commit ML-DSA-65 (mldsa65-jcs-2026) next update key
```

The command writes the new keys next to the old ones, publishes the new entry of the DID log, and only then switches. If it fails halfway, the old keys stay in use. Run the same command again to finish. `layr0 status` and `layr0 doctor` report an unfinished change. A change that is prepared cannot be cancelled, because each update key may sign one entry only and the entry may already be public.

After a rotation:

- **Sealed messages to the old encryption keys** can be opened for 7 more days, which is how long a sealed message lasts by default. `--kem-grace-days` sets 0 to 30 days. The old keys are then erased. At most four sets are kept, so a fifth rotation within that time erases the oldest set early. Until then, someone who steals the state directory gets them too.
- **Live sessions** made with the old X25519 key still receive for up to 3 minutes and send nothing more. The agent starts new ones by itself.
- **Sealed messages that you signed with the old key** and that a peer has not read yet are the exception. Once that peer has seen the new DID log, it refuses them, because it cannot tell them from forgeries made with a stolen key. If your peers are often offline, rotate the signing key when nothing important is waiting, or send again afterwards.
- **An Agent Card** in a directory still carries the old signature. Publish the card again.

Peers need no action. When something arrives that does not match the keys they know, they read the DID log again and follow it. This needs `layr0` with this feature on their side. Older versions drop the first message under the new key. A relay also has to notice the new signing key. The relay in this repository reads the log again when it sees an unknown key, at most every 5 seconds for one DID. An older relay may refuse the agent until its cached copy expires, which takes up to 5 minutes by default.

### Post-quantum `did:webvh` update keys (`mldsa65-jcs-2026`)

Both verification and issuance of ML-DSA-65 (`mldsa65-jcs-2026`) `did:webvh` logs are enabled by default in post-`v0.5.0` builds of `layr0-sdk`, `layr0`, and `layr0-relay`, as well as hosted `directory.layr0.dev` and `relay.layr0.dev`:

- **New identities:** `layr0 init` creates ML-DSA-65 (`mldsa65-jcs-2026`) update keys and, with `--recovery-key-out`, an ML-DSA-65 offline recovery key (`layr0-recovery-key-mldsa65-v1`) by default. Passing `--pq-update-keys` to `layr0 init` remains accepted as a no-op for script compatibility.
- **Compatibility (`layr0 <= v0.5.0`):** peers and self-hosted relays running `layr0 <= v0.5.0` only accept `eddsa-jcs-2022` (`v0.5.0` `layr0-relay` caps `MAX_PROOF_VALUE_LEN` at 128) and will reject newly created default ML-DSA-65 (`mldsa65-jcs-2026`) `did:webvh` logs until upgraded to a post-`v0.5.0` build/release. Hosted `directory.layr0.dev` and `relay.layr0.dev` already support `mldsa65-jcs-2026`. Because of the strict no-downgrade invariant, once a DID activates ML-DSA-65 update keys the choice is permanent for that DID.
- **Upgrading an existing Ed25519 `did:webvh` identity:**
  1. Run `layr0 rotate --pq-update-keys`. If the identity carries an existing Ed25519 recovery key, the command refuses unless you also pass `--recovery-key-out new-recovery.json` (replacing it with a fresh ML-DSA-65 recovery key) or `--drop-recovery-key` (removing it explicitly), because an Ed25519 recovery key cannot sign once ML-DSA-65 activates. This entry is signed by your existing Ed25519 update key and commits an ML-DSA-65 key hash in `nextKeyHashes`.
  2. The next `layr0 rotate` (even without `--pq-update-keys`) signs with `mldsa65-jcs-2026` and keeps all subsequent rotations, recoveries, and deactivation strictly on ML-DSA-65.
- **Log capacity & emergency headroom:** `did.jsonl` logs are capped at 1 MiB (`1,048,576` bytes) and 100 entries. Because ML-DSA-65 entries are ~20 KiB each (vs ~7.5 KiB for Ed25519), ML-DSA-65 identities hit the 1 MiB byte ceiling near ~50 entries while compact Ed25519 logs reach the 100-entry ceiling first. `layr0 rotate` reserves both 48 KiB of byte headroom (covering one `layr0 recover` + one `layr0 revoke` even at the ML-DSA-65 byte ceiling) and 2 emergency entries (inside the 100-entry cap) and warns once the log reaches 80% of either rotation capacity.
- **No downgrade:** once a `did:webvh` log activates ML-DSA-65 update keys, verifiers reject any subsequent entry that attempts to re-introduce Ed25519 `updateKeys` or `eddsa-jcs-2022` proofs.

Options for all three commands:

| Option | Effect |
|---|---|
| `--offline` | Change the local keys only. Publish later with `layr0 publish`. Until then peers and relays know only the old keys |
| `--directory URL` | Publish to another address than the one in the DID |
| `--state-dir DIR`, `--operator-socket PATH` | Choose the agent, for example one [profile](multi-profile-daemon.md) of several |
| `--accept-weak-custody` | Accept keys in a file owned by your user. Needed only if no agent is running and the identity uses this custody level |
| `--json` | Machine-readable result |

If the DID is not hosted at `/agents/<name>` or `/dids/<scid>`, use `--offline` and upload `did.jsonl` yourself.

## Revoke

```sh
layr0 revoke --confirm-revoke    # or --yes
```

This publishes a final log entry, erases the private keys, and closes all sessions. The agent keeps running only to hand over messages that it has already decrypted. **Nothing can undo it**, and no key can continue the log.

Without the confirmation flag, the command refuses. If the directory cannot be reached, nothing is revoked. `--offline` then stops this agent at once, but peers still trust the DID until you run `layr0 publish`.

If the keys cannot be erased, for example because the Keychain is locked, the command fails. A running agent has stopped using them by then. Run the command again until it succeeds. Before that, a copy may still be on the disk or in the Keychain. A state directory that was revoked, also with `--offline`, cannot be recovered.

Peers notice at different times:

- A peer that sends to the agent looks at the DID log first and stops.
- A peer that receives a sealed message in its name looks at the log if its last look is more than 5 minutes ago or it has restarted since. If the host cannot be reached, it goes on with the keys it knows.
- A peer with a live session looks at the log every 5 minutes or so, and closes the session.
- A relay can serve a cached copy of the log for up to 5 minutes by default.

## Recover

Recovery needs a key that you created **before** the incident. Create it with a new identity or add it to an existing one:

```sh
layr0 init --name my-agent --recovery-key-out recovery.json
layr0 rotate --recovery-key-out recovery.json
```

The file holds an offline update key seed (32-byte FIPS 204 ML-DSA-65 `layr0-recovery-key-mldsa65-v1` by default, or legacy 32-byte Ed25519 `layr0-recovery-key-v1` on pre-upgrade Ed25519 logs). The DID log contains only a hash of it. **Move the file off the machine at once**, for example into a password manager. Whoever has it can take over the DID. Routine rotations keep it valid; upgrading an Ed25519 identity with `layr0 rotate --pq-update-keys` refuses to carry a legacy Ed25519 recovery key and requires `--recovery-key-out` (to mint an ML-DSA-65 replacement) or `--drop-recovery-key`. `layr0 rotate --recovery-key-out` replaces an existing recovery key at any time.

After an incident, on a clean machine or in the old state directory:

```sh
layr0 recover --recovery-key recovery.json --recovery-key-out next-recovery.json
```

This continues the published log with an entry signed by the recovery key. It installs new signing, encryption, and update keys, and commits to the next recovery key. The old recovery key is used up. The legacy Ed25519 alias of the DID is dropped, because its key was on the compromised host. Old encryption keys are not kept unless you pass `--kem-grace-days`. A new state directory has no peers, aliases, or `policy.toml`, so the agent starts with the defaults, which let any peer write to it. Restore those files from a backup if you have one.

### What recovery protects against

- **A lost or destroyed host:** always, as long as the DID's host still serves the log.
- **A thief who copied the operational keys and has not published anything:** yes. After your recovery the copied keys sign nothing that a peer with a current log accepts, and the copied update key cannot continue the log.
- **A thief who rotated the keys and left the recovery hash in place:** yes.
- **A thief who published an entry without your recovery hash:** **no.** The operational update key is allowed to do that, and `did:webvh` has no rank among update keys. The command then says that the log does not commit to your key. Whoever publishes first wins, so act quickly. If you can still reach the directory's operator, ask them to intervene.
- **A stolen recovery key:** no. It is as powerful as the update key.
- **Messages already recorded:** no. Sealed messages have no forward secrecy, so a thief with the old encryption keys can read copies of those sent to them.

Peers cannot tell a recovery from a rotation. They accept nothing new under the old keys once they have read the new log. A session that the thief had already opened with a peer can still deliver to that peer for up to 3 minutes after that.

## How a peer decides

When a sealed message or a Wire v2 handshake from a known `did:webvh` peer does not match the stored keys, the receiving agent reads that peer's DID log before it drops anything.

| The log | What happens |
|---|---|
| continues the known one and names the key | The stored keys are updated and the message is delivered |
| is valid and does not name the key | The message is dropped |
| is deactivated | The message is dropped, the session is closed, and the peer's keys are forgotten |
| is older than the known one, or forks from it | The message is dropped and the stored keys stay |
| cannot be read now | The message stays on the relay. The agent tries again later: a sealed message until it expires, a handshake for 10 minutes |

One peer causes at most one such look every 5 seconds, and it counts against the limits for all DID fetches: a 3-second timeout, and a fixed number per poll. After a failed look, the next one waits 30 seconds. Keys that you registered by hand, without a DID log, are never replaced this way.

Direct UDP handshakes are the exception. They name no sender, so one made with an unknown key cannot start a look. The peer's next message over a relay, or your next message to it, does.

## Where the keys are

The change is prepared in `<state_dir>/pending/`, with mode `0600` for key files. On macOS, new keys get their own Keychain item, and the old item is deleted after the switch. If the process dies in the middle of the switch, the next start completes it. Files with keys are overwritten before they are deleted. Copy-on-write file systems, SSDs, and backups may still hold old versions.
