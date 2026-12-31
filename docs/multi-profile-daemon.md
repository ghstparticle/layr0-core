# Several profiles in one daemon

`layr0 agent --profiles-config` hosts several identities in one process. Each profile is an existing Layr0 state directory. Its keys and its DID stay as they are, and so do its sockets, so clients need no change.

Without `--profiles-config`, `layr0 agent` serves one identity, as before.

## Set it up

Create an identity for each profile, if you have none:

```sh
layr0 init --scid-path --state-dir ~/.config/layr0/profiles/alpha
layr0 init --scid-path --state-dir ~/.config/layr0/profiles/beta
```

Save this as `~/.config/layr0/profiles.toml`:

```toml
version = 1

[[profiles]]
name = "alpha"
state_dir = "~/.config/layr0/profiles/alpha"

[[profiles]]
name = "beta"
state_dir = "~/.config/layr0/profiles/beta"
require_pq = true
ipc_auth = "token"
```

```sh
chmod 600 ~/.config/layr0/profiles.toml
layr0 agent --profiles-config ~/.config/layr0/profiles.toml --relay-url https://relay.layr0.dev
```

Use each profile through its state directory:

```sh
layr0 status --state-dir ~/.config/layr0/profiles/alpha
layr0 mcp --state-dir ~/.config/layr0/profiles/alpha
layr0 mcp --state-dir ~/.config/layr0/profiles/beta \
  --ipc-token-file ~/.config/layr0/profiles/beta/ipc.token
```

To move identities from separate daemons, stop those daemons first. Each holds `<state_dir>/lock`, and a profile whose lock is taken waits until it is free.

## Configuration

An unknown key, a wrong type, or any other error refuses the whole file. The file must be a regular file, not a symbolic link, that belongs to you or root and that group and others cannot write.

| `[[profiles]]` key | Default | Notes |
|---|---|---|
| `name` | required | `[a-z0-9][a-z0-9_-]{0,63}`, unique. |
| `state_dir` | required | An existing directory. Absolute, or starting with `~/`. Two profiles cannot share a directory, also not through a link, or a DID. |
| `relay_url` | `--relay-url` | |
| `require_pq` | `--require-pq` | |
| `ipc_auth` | `"peer_cred"` | `"peer_cred"` checks the caller's user ID. `"token"` also requires a token. |
| `ipc_token_file` | `<state_dir>/ipc.token` | Only with `ipc_auth = "token"`. Created with mode `0600` and a random token if it does not exist. |
| `allowed_uids` | the daemon's own | Added to `allowed_uids` in the profile's `policy.toml`, with the same rules. |

`[daemon]` has one key, `control_socket`. The default is `daemon.sock` next to the configuration file.

The other flags of `layr0 agent` apply to every profile. `--state-dir`, `--socket`, `--operator-socket`, `--listen`, `--allow-uid` and `--allow-gid` cannot be used with `--profiles-config`. Every profile listens for direct UDP on a free loopback port.

## Rotate or revoke one profile

`layr0 rotate`, `revoke` and `recover` change the profile whose `--state-dir` you pass, while the daemon runs. The other profiles are not affected.

```sh
layr0 rotate --state-dir ~/.config/layr0/profiles/alpha
```

See [Rotate, revoke, and recover an identity](identity-lifecycle.md). A revoked profile keeps running until you remove its entry. After a restart of the daemon it is reported as `failed`.

## Health

```sh
layr0 agent status --profiles-config ~/.config/layr0/profiles.toml --json
```

This reports each profile's name, state (`starting`, `running` or `failed`), DID, boot ID, relay, WebSocket state, and number of peers, and the reason if it is not running. It exits with 1 if the daemon does not answer. The control socket has mode `0600`, answers only the daemon's own user, and knows no other request.

A profile that cannot start, for example because of an error in its `policy.toml` or because its relay does not answer, is retried after 1 second, then at growing intervals of up to 1 minute. The other profiles keep running.

## Change the profiles while it runs

Edit the file and send SIGHUP to the daemon:

```sh
kill -HUP <pid>    # `layr0 agent status --json` shows the pid
```

- The daemon checks the whole file first. If it is invalid, the daemon logs why and changes nothing.
- New profiles start. Removed profiles stop, close their sockets and release their locks. A profile whose entry changed restarts.
- All other profiles keep their sessions and connections.
- `control_socket` cannot change without a restart.
- SIGHUP does not read `policy.toml` or a token file again. For peers, use `layr0 peer reload`. For a new token, remove the profile, send SIGHUP, add it back, and send SIGHUP again.

SIGTERM and SIGINT stop all profiles. The daemon removes only the sockets that it created.

## IPC tokens

With `ipc_auth = "token"`, every request on `agent.sock` must carry the profile's token. A missing token, a wrong one, and the token of another profile are all refused as `unauthorized`.

`layr0` takes the token from the first of these that is set:

1. `--ipc-token-file <path>`
2. `LAYR0_IPC_TOKEN`, the token itself
3. `LAYR0_IPC_TOKEN_FILE`, a path

It does not look for the file in the state directory. A client must be given the token.

`operator.sock` accepts no token. For a profile that uses tokens, it serves only [operator operations](peers.md) and `status`, so it is not a way to send, read or sign without the token.

A client with a token cannot talk to a profile that uses none, or to a version before this one. The error says so.

## What the isolation covers

- **Between clients of different profiles:** a connection reaches only the profile whose socket it opened. Keys, sessions, peers, messages, replay protection, approvals and the audit log are separate.
- **In the macOS Keychain:** each item is named after the DID and key of its profile. The Secure Enclave key has no name of its own: the daemon stores its encrypted form in that item.
- **Between processes of the same user:** by default, any process of the daemon's user can open every socket. A token stops a client from using a profile that it was not given, but not a process that can read the token file. To confine an agent that you do not trust, run it in a sandbox that can reach only its own `agent.sock`, or under another user with `allowed_uids`.
- **Inside the daemon:** the profiles share one process. Code execution in it exposes the keys of all profiles, and a crash stops all of them. Run separate daemons for identities that must not share that risk.

To wake several Orca bots from one process, see [Several bots in one watcher](adapters/orca.md#several-bots-in-one-watcher).
