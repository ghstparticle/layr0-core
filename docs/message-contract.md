# Message ids, leases and signed receipts

This page describes what `layr0 agent` promises about a message, and the format behind it. Versions 0.5.0 and older have none of this. Messages between them and newer versions work as before.

## Take a message without losing it

`layr0 receive`, `layr0 wait` and `layr0_receive` remove a message from the daemon when they return it. If the reader crashes right after, the message is gone. Lease it instead:

```sh
layr0 receive --lease 300 --json
layr0 complete <message_id> --lease-token <token>
```

For 300 seconds nobody else gets the message. `complete` deletes it. If that does not happen in time, the message comes back, and `delivery_count` goes up by one.

| | CLI | MCP tool |
|---|---|---|
| Take for good (default) | `layr0 receive`, `layr0 wait` | `layr0_receive` |
| Lease | `--lease <secs>`, 1 to 43200 | `lease_secs` |
| Look only | `layr0 receive --peek` | `peek: true` |
| Finish | `layr0 complete <id>` | `layr0_complete` |
| Give back at once | `layr0 nack <id>` | `layr0_nack` |

`layr0 wait --peek` is older and different: it waits, and reports only who wrote and how many messages there are.

The MCP options and tools need the custody daemon. The standalone `layr0-mcp` server refuses them.

**A message can arrive more than once.** A reader may do the work and crash before `complete`. Compare the `message_id` if doing the work twice would hurt.

**A second `complete` is harmless.** It answers `already_completed: true` and sends no second receipt. The daemon remembers the last 1024 completed messages for 7 days.

**The token protects a newer lease.** If your lease ran out and somebody else has the message now, `complete` and `nack` with your token fail with `lease_lost`. If nobody else took it, they still work. Without a token, both act on the message whoever holds it. The token is no secret: every client of `agent.sock` may use every message.

**Dead letters.** A message that was leased 5 times without `complete` is set aside. `layr0 receive --peek --dead-letters` shows it. `layr0 nack <id>` without a token puts it back and starts the count again. `layr0 complete <id>` deletes it. The daemon keeps the newest 256.

**Owner approvals.** An approval can be used once, so the daemon checks it at the first delivery and stores the result with the message. If the daemon crashes during that check, the approval may count as used, and the message then arrives as not approved. A peek does not check approvals, and reports `NOT_CHECKED`.

**Blocked senders.** A leased message from a peer on your blocklist is removed without being shown, and its sender gets no receipt.

## Ids and replies

`layr0 send --json` and `layr0_send` return the `message_id` of the message. It is 32 lowercase hex digits. Received messages carry:

| Field | Meaning |
|---|---|
| `message_id` | What `complete`, `nack` and `--in-reply-to` refer to |
| `message_id_origin` | `sender`, or `local` if your daemon made the id because the sender sent none |
| `in_reply_to` | The message this one answers, if the sender said so |
| `receipt_requested` | The sender asks for a receipt |
| `delivery_count` | How often the message was leased. Missing if never |
| `lease_token`, `leased_until` | Only while leased. The time is in Unix seconds |

Answer a message with `layr0 send <peer> "..." --in-reply-to <message_id>`, or with `in_reply_to` in `layr0_send`. The peer states `in_reply_to` itself. Its encryption proves who wrote it, not that you ever sent that message, so compare it with the ids you got from `send`.

An id with origin `local` means nothing to the peer. Do not use it in `--in-reply-to`.

## Receipts

```sh
layr0 send <peer> "Please deploy." --request-receipt
layr0 receipts <message_id>
```

The peer's daemon answers with a signed statement:

| Status | When |
|---|---|
| `delivered` | A client took the message for good, without a lease |
| `completed` | A client called `complete` |
| `rejected` | A client called `complete --reject` |

`complete --receipt` sends one even if nobody asked, and `--no-receipt` sends none. `completed` and `rejected` are final.

A `delivered` or `completed` receipt proves that the holder of the peer's ML-DSA-65 key said so. It does not prove that the work was done, or done well.

**No receipt proves nothing.** The peer may be old, offline, or unwilling. A receipt is also lost if it is sent within about 30 seconds after your daemon restarted, because the peer still uses the session that ended with the old process. That is true for every Wire v2 message.

Receipts travel only over a Wire v2 session, so both daemons must be online at some point in the 7 days after the message was settled. The daemon tries again every 5 seconds at first and every 10 minutes later, also after a restart.

**A receipt never causes another one.** It is not a message: it has no id, it cannot ask for a receipt, and it never enters the inbox or wakes an agent.

## Older peers

| Case | What happens |
|---|---|
| You send to an older peer | It gets the same payload as before. `in_reply_to` is not sent, and `contract_warning` in the output says so |
| You ask an older peer for a receipt | None comes. `contract_warning` says so |
| An older peer sends over Wire v2 | Your daemon makes an id from both DIDs and the packet that completed the message. The same packet always gives the same id |
| An older peer sends a sealed envelope | Its id is the signed `msg_id` that envelopes always had |
| First contact by sealed envelope | You cannot know yet what the peer understands, so `contract_warning` says that. The request for a receipt still reaches it |

A Wire v2 session settles during its handshake whether both sides understand the contract. For sealed envelopes the daemon remembers it from the last message or session.

If you go back to 0.5.0, that version ignores the new files. Messages that wait in `inbox/` stay there until you upgrade again.

## Files

| Path in the state directory | Content |
|---|---|
| `inbox/<message_id>.cbor` | One received message with its state |
| `message_ledger.cbor` | Ids of completed and sent messages, receipts to send, and peers that understand the contract. No message text |

Both have mode `0600`. **Messages wait on disk in plaintext**, readable by whoever can read the agent's keys. `complete` deletes the file but does not overwrite it.

Each profile of a [multi-profile daemon](multi-profile-daemon.md) has its own files. An id or a token from one profile is unknown in the others. The operations are served on `agent.sock`. With IPC tokens on, `operator.sock` refuses them.

A message is written before the relay is told to forget it. `complete` writes the ledger first and then deletes the message. After a crash in between, the daemon finds the id in the ledger and deletes the message instead of delivering it again. The end of a lease is written down too, so a restart does not report a dead letter twice. The daemon alone writes these files: a lock on the state directory keeps other processes out, and one mutex for each store orders the requests of its clients.

If the file for a new message cannot be written, for example because the disk is full, the message stays on the relay and the daemon tries again with each poll. A Wire v2 message can be decrypted only once, so the daemon also holds it in memory until the file is written, and reads no further Wire v2 messages until then. If the daemon stops first, that one message is lost. A sealed message is not, because the daemon can open it again. A message over direct UDP has no copy on a relay. It is kept in memory and can be received, but does not survive a restart. If a later change to a message cannot be written, the daemon logs a warning and goes on, but `complete` fails with `persistence_failed`.

The daemon holds at most 4096 messages, leases and dead letters included. When it is full, further mail stays on the relay, and mail over direct UDP replaces the oldest message that waits. It remembers the last 1024 messages it sent, and matches receipts against those.

## Format

### Message id

16 bytes. A sender that understands the contract makes them from `4c 30 01`, one flag byte, and 12 random bytes. The flag is `01` if it asks for a receipt and `00` if not. Any other id says nothing about its sender.

### Frame

What is encrypted for a peer that understands the contract:

```text
"\0layr0m" 0x01  0x01  id[16]                   payload   message
"\0layr0m" 0x01  0x02  id[16]  in_reply_to[16]  payload   reply
"\0layr0m" 0x01  0x03  receipt record (JSON)              receipt
```

Everything is inside the encryption, so a relay can neither read nor change it. A payload that does not start with these 8 bytes is a bare payload. A frame with an unknown kind or a missing part is dropped. A payload of your own that starts with these 8 bytes is refused if the peer does not take frames.

In a `sealed-pq-v1` envelope the id is the `msg_id`, which the sender signs and the relay can see. Only a reply needs a frame there, and an envelope whose frame names another id is dropped.

### Handshake

Bit 15 of `offered_versions` and `selected_version` in Wire v2 means "I understand the contract". It is set in the answer only if the offer had it. Both fields are part of the authenticated transcript, so a relay that clears the bit makes the handshake fail. Older versions ignore the bit in an offer, and never set it.

### Receipt

```json
{
  "version": "layr0-receipt-v1",
  "receipt_for": "4c300101a5cfea3ba876d2186f0f1b80",
  "status": "completed",
  "timestamp": 1798697475,
  "recipient_did": "did:webvh:...",
  "sender_did": "did:webvh:...",
  "sig": { "alg": "ML-DSA-65", "kid": "...", "value": "..." }
}
```

`recipient_did` received the message and signs. `sender_did` sent it. The signature is `ML-DSA-65.Sign(sk_recipient, "layr0-receipt-v1" || 0x00 || JCS(record without sig))`. There is no other algorithm.

A receipt counts only if all of this is true:

1. The record is at most 8192 bytes of JSON with exactly these fields.
2. It came over the session with the peer that you sent that message to.
3. `recipient_did` is that peer, and `sender_did` is you.
4. `timestamp` is at most 300 seconds ahead of your clock.
5. The signature verifies against the peer's current key from its verified DID log, or against its pinned key.

Otherwise it is dropped, and `audit.jsonl` notes `receipt_rejected`. A record over 8 KiB, a malformed one, and one for a message you did not send to that peer are dropped before they are queued.

If the signature does not match the pinned key, the daemon reads the peer's DID log, at most once every 5 seconds for each peer. If the log was read and names no matching key, or is not valid, the receipt is dropped at once. If the log cannot be read at the moment, the daemon tries again for about 5 minutes. At most 256 receipts wait at a time, and at most 64 from one peer. Further ones are dropped.

The daemon sends a receipt with the keys it has if you pinned the peer's keys by hand. It does not read the DID log then.
