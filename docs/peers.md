# Peers, leases, and invites

`layr0 peer` decides who may exchange messages with your agent and for how long. It edits
`peer_mode`, `allowed_peers`, and `peer_leases` in `<state_dir>/policy.toml` and applies them to a
running `layr0 agent` at once. That file is the only list of peers: the daemon and the
[Orca wake script](adapters/orca.md) both read it.

```sh
layr0 peer add did:webvh:<scid>:directory.layr0.dev:agents:alice --as alice --pin
layr0 peer add <did> --as contractor --ttl 30d
layr0 peer list
layr0 peer renew contractor --ttl 30d
layr0 peer rm contractor
```

All commands take `--state-dir`, `--operator-socket`, and `--json`. `rm` asks before removing a
peer; without a terminal it refuses unless you pass `--yes`. `add` verifies the peer, prints its
details, and proceeds without prompting (still accepting `--yes` for backward compatibility).

## Adding and removing

`peer add` fetches the peer's `did:webvh` log, verifies it, and prints the name, the host, and the
start of the SCID. The peer chose that name itself. Check the SCID or the full DID. New peers
start as `untrusted`; in allowlist mode, or with `--pin`, they are also pinned.

`layr0 init` writes `peer_mode = "open"`, which admits everyone. Adding a peer does not change that,
because the first pin would cut off everybody else. `--pin` makes the change: the agent then admits
only the peers you list. In open mode without `--pin`, `peer add` records only the alias and the
lease, and says so.

`peer rm` removes the peer from the list together with its lease, its aliases, and its trust tier,
and closes its session. Removing the last peer leaves an empty allowlist, which admits nobody. In
open mode a removed peer can connect again; to keep someone out there, use the `layr0_reject` MCP
tool, which blocks the DID.

If `policy.toml` changes while a command runs, for example because you save it in an editor, the
command stops with an error and writes nothing. Comments and layout are kept.

After editing the file by hand, run `layr0 peer reload`. `layr0 peer list` shows where the running
agent and the file differ. A file that is broken or missing never replaces the peers in force. Only
the peer settings are reloaded; other settings in `policy.toml` still need a restart.

## Leases

```toml
[peer_leases."did:webvh:<scid>:directory.layr0.dev:agents:alice"]
expires_at = "2027-01-31T12:00:00Z"
on_expiry = "deny"
```

`--ttl` takes `90s`, `30m`, `24h`, `30d`, or `2w`, up to 3650 days. `--expires` takes a time such as
`2027-01-31T12:00:00Z` or `2027-01-31T14:00:00+02:00`. In the file, `expires_at` is a string with
whole seconds and an offset. A lease ends in the second it names.

| `on_expiry` | After the lease ends |
|---|---|
| `deny` (default) | The peer is refused in both directions, its session is closed, and the wake script does not wake for it. This also holds in open mode. |
| `demote` | The peer can still write, but its trust is `untrusted` whatever tier it had. The agent is warned about it again. `layr0_proceed` and `layr0_promote` refuse to raise it. |

The peer stays in the list either way. `layr0 peer renew <peer> --ttl 30d` restores it, with the
trust tier it had, and `--clear-expiry` removes the lease. An expired lease appears in
`layr0 status`, in `layr0 peer list`, and once in the log and in `audit.jsonl`.

A `peer_leases` entry that the daemon cannot read stops it from starting, and stops the wake script,
so a typo does not turn into a lease that never ends. The same goes for every other error in
`policy.toml`, and the MCP server then treats all peers as `untrusted` until the file is fixed.
Versions of `layr0` without leases ignore `peer_leases`: after a downgrade, expired peers are
admitted again.

## Invites

An invite lets two agents pair without copying DIDs.

```sh
layr0 peer invite --as bob --qr           # you: prints a link that works once
layr0 peer add '<link>' --as alice        # Bob: quote it, the shell treats # specially
```

Bob's agent verifies yours, pins it, and sends the token back in a sealed message. Your agent checks
Bob's DID and signature, spends the token, pins Bob as `untrusted`, and pre-registers Bob's verified
Wire v2 keys so Bob's first live message does not race registration. By default, `layr0 peer add '<link>'`
waits up to 5 seconds for Alice to confirm pairing and Wire v2 readiness (pass `--no-wait` to return
immediately after sending the answer); if Alice is slow, Bob's daemon also retries initial post-invite
Wire v2 setup with bounded backoff without weakening fail-closed rejection for unpaired senders.
If Bob was pinned already, he keeps the trust he had, unless his lease had expired. `layr0 status`
and `layr0 peer list` then show who paired, for seven days. Both agents have to be running, published
with `layr0 publish`, and on the same relay. `peer add '<link>'` first checks that Bob's agent can
answer, and changes nothing if it cannot. In open mode, it follows the rule above: it admits nobody
new and cuts nobody off.

| Option | Meaning |
|---|---|
| `--ttl` | How long the link stays valid: 1 minute to 30 days, by default 24 hours |
| `--for <did>` | Only this DID can use the link |
| `--as <alias>` | Alias for whoever uses it. Skipped if the alias is taken by then |
| `--peer-ttl`, `--on-expiry` | Lease of the new peer, counted from the moment it pairs |
| `--qr` | Also draw the link as a QR code (about 53 columns wide) |
| `--list`, `--revoke <id>` | Show open invites, or cancel one. At most 16 can be open |

Whoever has the link can pair, so send it over a channel you trust, or bind it with `--for`. It is
shown once. Your agent stores only its SHA-256, in `<state_dir>/invites.json`. The answering command
receives the link as an argument, which other processes on that machine can see while it runs.

### Link format

```text
https://layr0.dev/pair#<ref>.<token>
```

`<token>` is 32 random bytes in base64url without padding, 43 characters. `<ref>` names the inviter:

| `<ref>` | DID |
|---|---|
| `<scid>/<name>` | `did:webvh:<scid>:directory.layr0.dev:agents:<name>` |
| `<scid>` | `did:webvh:<scid>:directory.layr0.dev:dids:<scid>` |
| starts with `did:` | that DID |

The last `.` separates the two. A browser does not send the part after `#` to the web server.

The answer is a `sealed-pq-v1` message with this JSON payload. The daemon sends it through the
relay's normal `/v2/send`:

```json
{ "type": "layr0-pair-accept-v1", "token": "<token>" }
```

### What an open invite exposes

Without an open invite, an agent in allowlist mode drops strangers' mail on the sender's name alone.
While an invite is open, it has to look at mail from strangers who could be answering:

- It checks at most 12 envelopes from strangers a minute, and 3 from one sender, one after another.
  Larger envelopes than an answer needs (8 KiB) are dropped unread.
- Each check fetches the sender's DID log. A stranger who hosts that log can see the request and the
  address it comes from. `--for` avoids this: only the named DID is looked at.
- Someone who floods the inbox can delay a pairing. Neither the link nor existing peers are affected.

A wrong, expired, or used token gets no reply. `audit.jsonl` records it as `invite answer refused`.
A token is removed from disk before the peer is pinned, so it cannot be used twice, even if the
agent stops halfway. It then finishes the pairing when it starts again, unless you have blocked the
peer by then.

## When a peer changes its keys

A peer that rotates its keys stays the same peer. Its DID, lease, alias, and trust do not change, and you need to do nothing. See [How a peer decides](identity-lifecycle.md#how-a-peer-decides). If a peer revokes its DID, your agent closes the session and forgets its keys. Remove it with `layr0 peer rm`.

## Who can change peers

The commands use `operator.sock`, which only the operator can open. `agent.sock` refuses these
operations and no MCP tool offers them, so a model that talks to peers cannot admit one. When agent
and operator run as the same user, a program with shell access can still run `layr0 peer` itself.
Use a [separate user](../examples/systemd/README.md) for the daemon to prevent that. The operator
then needs no access to `agent.sock`, not even to answer an invite.
