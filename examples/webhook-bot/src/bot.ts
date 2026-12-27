/**
 * The bot: reads its relay inbox, authenticates and decrypts messages, calls your handler and
 * sends back encrypted replies.
 *
 * One instance owns the store and is its only writer, but other work runs during every `await`.
 * These rules keep that safe:
 *   - One inbox pass runs at a time. A wake during a pass asks for one more.
 *   - A message is claimed in the same transaction that records its replay state and spends its
 *     budget, so it is answered and charged once.
 *   - A send counter is taken and stored with its ciphertext in one transaction, before anything
 *     is sent. A retry sends the stored bytes again, so no counter encrypts two messages.
 *   - Handlers run outside the inbox pass, so a slow model does not hold up another peer's
 *     handshake. Each peer gets its replies in order.
 *
 * Message text is only ever in memory. It is not stored or logged.
 */
import type { Config } from "./config.ts";
import {
  equalBytes,
  fromBase64,
  fromUtf8,
  loadIdentity,
  randomBytes,
  sha256,
  toBase64,
  toHex,
  utf8,
  x25519,
  type Bytes,
  type Identity,
} from "./crypto.ts";
import { DidResolver, ResolveError, type Fetcher } from "./did-resolver.ts";
import { RelayClient, RelayError, type RelayMessage, type SendBody } from "./relay.ts";
import { openSealed, parseSealed, sealTo } from "./sealed-pq.ts";
import type { PeerKeys } from "./webvh.ts";
import {
  advanceWindow,
  OLD_KEY_RETENTION_MS,
  openData,
  parseData,
  parseInit,
  respondToInit,
  sealData,
  SESSION_LIFETIME_MS,
  verifyInitMac,
  type Init,
} from "./wire-v2.ts";

export type SqlValue = string | number | null;

/** SQLite with synchronous transactions: a Durable Object's storage, or `node:sqlite`. */
export interface Store {
  run(sql: string, ...params: SqlValue[]): Record<string, SqlValue>[];
  /** Commits when `fn` returns and rolls back when it throws. */
  transaction<T>(fn: () => T): T;
}

export type Protocol = "wire-v2" | "sealed-pq-v1";

/** Returns the reply, or null to stay silent. */
export type Answer = (
  peerDid: string,
  message: string,
  context: { protocol: Protocol; signal: AbortSignal },
) => Promise<string | null>;

export const NOTICES = {
  limited: "You have reached this bot's hourly limit. Please try again later.",
  resting: "This bot has reached its daily limit. Please try again tomorrow.",
  too_long: "That message is too long for this bot.",
  failed: "This bot could not answer just now. Please try again.",
};
type Plan = "answer" | "limited" | "resting" | "too_long";

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const HANDLER_TIMEOUT_MS = 25_000;
const MAX_REPLY_BYTES = 16_384;
/** Runs of the handler for one message, if the instance dies during the first. */
const MAX_ATTEMPTS = 2;
const MAX_SEND_ATTEMPTS = 5;
const MAX_PAGES = 20;
/** Packets of any kind per peer and hour, counted before any key lookup or decryption. */
const MAX_PACKETS_PER_HOUR = 1_000;
/** How long to keep retrying a sender whose DID host is down. */
const MAX_DEFER_MS = 10 * 60_000;
/** Sessions waiting for a first message, over all peers. The oldest are dropped first. */
const MAX_UNCONFIRMED = 1_000;
const UPKEEP_MS = HOUR_MS;
/** Longer than the relay keeps a message, so a claimed id cannot come back. */
const INBOX_TTL_MS = 8 * DAY_MS;
const PEER_TTL_MS = 30 * DAY_MS;

const SCHEMA = [
  // state: claimed (handler running), ready (encrypted reply waiting to be sent) or done.
  `CREATE TABLE IF NOT EXISTS inbox (
     id INTEGER PRIMARY KEY, state TEXT NOT NULL, plan TEXT, attempts INTEGER NOT NULL DEFAULT 1,
     reply TEXT, at INTEGER NOT NULL)`,
  // state: new or rekeyed (receive-only until the peer uses it), current, or old.
  `CREATE TABLE IF NOT EXISTS sessions (
     our_index INTEGER PRIMARY KEY, peer TEXT NOT NULL, state TEXT NOT NULL,
     their_index INTEGER NOT NULL, their_ephemeral TEXT NOT NULL,
     recv_key TEXT NOT NULL, send_key TEXT NOT NULL,
     send_counter INTEGER NOT NULL DEFAULT 0,
     window_top TEXT, window_bits TEXT NOT NULL DEFAULT '0', expires_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS sessions_peer ON sessions (peer, state)`,
  // The highest 0x07 counter accepted from each X25519 key, zero-padded so text order works.
  `CREATE TABLE IF NOT EXISTS handshakes (
     static_key TEXT PRIMARY KEY, counter TEXT NOT NULL, at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS sealed_seen (
     sender TEXT NOT NULL, msg_id TEXT NOT NULL, relay_id INTEGER NOT NULL, exp INTEGER NOT NULL,
     PRIMARY KEY (sender, msg_id))`,
  `CREATE TABLE IF NOT EXISTS usage (
     name TEXT NOT NULL, period INTEGER NOT NULL, n INTEGER NOT NULL, at INTEGER NOT NULL,
     PRIMARY KEY (name, period))`,
  `CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
];

interface InboxRow {
  state: "claimed" | "ready" | "done";
  plan: Plan | null;
  attempts: number;
  reply: string | null;
}

interface SessionRow {
  our_index: number;
  peer: string;
  state: "new" | "rekeyed" | "current" | "old";
  their_index: number;
  their_ephemeral: string;
  recv_key: string;
  send_key: string;
  send_counter: number;
  window_top: string | null;
  window_bits: string;
  expires_at: number;
}

/** A message the bot drops without a reply: invalid, replayed or for a session that is gone. */
class Drop extends Error {}

const drop = (): never => {
  throw new Drop();
};

/** Codes, counts and statuses only. The type keeps text, such as an error message, out. */
export function log(event: string, fields: Record<string, number | boolean> = {}): void {
  console.log(JSON.stringify({ event, ...fields }));
}

function truncateUtf8(text: string, maxBytes: number): Bytes {
  const bytes = utf8(text);
  if (bytes.length <= maxBytes) return bytes;
  let end = maxBytes;
  while ((bytes[end]! & 0xc0) === 0x80) end--;
  return bytes.slice(0, end);
}

export class Bot {
  private readonly config: Config;
  private readonly store: Store;
  private readonly answer: Answer;
  private readonly now: () => number;
  private readonly dids: DidResolver;
  private readonly fetcher: Fetcher;
  private runtime: Promise<{ me: Identity; relay: RelayClient }> | null = null;

  private pass: Promise<void> | null = null;
  private passAgain = false;
  /** Messages whose handler is running in this instance. */
  private readonly working = new Map<number, Promise<void>>();
  /** The last queued reply for each peer. */
  private readonly queues = new Map<string, Promise<void>>();
  private readonly sending = new Set<number>();

  constructor(deps: {
    config: Config;
    store: Store;
    answer: Answer;
    fetcher: Fetcher;
    now: () => number;
  }) {
    this.config = deps.config;
    this.store = deps.store;
    this.answer = deps.answer;
    this.fetcher = deps.fetcher;
    this.now = deps.now;
    this.dids = new DidResolver(deps.fetcher, deps.now, deps.config.allowLoopback);
    for (const statement of SCHEMA) this.store.run(statement);
    // Message ids belong to one relay, so a new relay starts with a clean list.
    if (this.getMeta("relay") !== this.config.relayUrl) {
      this.store.run("DELETE FROM inbox");
      this.setMeta("relay", this.config.relayUrl);
    }
  }

  /** Read the inbox and answer it. Resolves when every reply is sent or stored for a retry. */
  async drain(): Promise<void> {
    try {
      await this.readInbox();
    } catch (e) {
      log("inbox_read_failed", { status: e instanceof RelayError ? e.status : -1 });
    }
    while (this.working.size > 0) await Promise.all(this.working.values());
  }

  /** Delete expired state and, once an hour, check the webhook and the published keys. */
  async upkeep(): Promise<void> {
    const now = this.now();
    this.store.run("DELETE FROM sessions WHERE expires_at <= ?", now);
    this.store.run("DELETE FROM inbox WHERE at < ?", now - INBOX_TTL_MS);
    this.store.run("DELETE FROM handshakes WHERE at < ?", now - PEER_TTL_MS);
    this.store.run("DELETE FROM sealed_seen WHERE exp < ?", Math.floor(now / 1000));
    this.store.run("DELETE FROM usage WHERE at < ?", now - 2 * DAY_MS);
    if (now - Number(this.getMeta("upkeep_at") ?? 0) < UPKEEP_MS) return;
    try {
      await this.checkWebhook();
      this.setMeta("upkeep_at", String(now));
    } catch (e) {
      log("webhook_check_failed", { status: e instanceof RelayError ? e.status : -1 });
    }
    await this.checkPublishedKeys();
  }

  private open(): Promise<{ me: Identity; relay: RelayClient }> {
    this.runtime ??= loadIdentity(this.config.did, this.config.seeds).then(
      (me) => ({ me, relay: new RelayClient(this.config.relayUrl, me, this.fetcher, this.now) }),
      () => {
        this.runtime = null;
        log("bot_keys_invalid");
        throw new Error("the bot's keys could not be loaded");
      },
    );
    return this.runtime;
  }

  // --- Reading the inbox ---------------------------------------------------------

  private readInbox(): Promise<void> {
    // A running pass may already be past the message behind this call.
    this.passAgain = true;
    this.pass ??= (async () => {
      try {
        while (this.passAgain) {
          this.passAgain = false;
          await this.readInboxOnce();
        }
      } finally {
        this.pass = null;
      }
    })();
    return this.pass;
  }

  private async readInboxOnce(): Promise<void> {
    const { relay } = await this.open();
    for (const row of this.store.run("SELECT id FROM inbox WHERE state = 'ready'")) {
      await this.deliver(row["id"] as number);
    }
    // Always from the start: whatever the relay still holds is new or unfinished.
    let after = 0;
    for (let page = 0; page < MAX_PAGES; page++) {
      const { messages, more } = await relay.list(after);
      after = Math.max(after, ...messages.map((m) => m.id));
      // Handshakes first, because the peer's CLI waits only a few seconds for an answer.
      const rank = (m: RelayMessage) => (m.type === "session_setup" ? 0 : 1);
      messages.sort((a, b) => rank(a) - rank(b) || a.id - b.id);
      const finished: number[] = [];
      for (const message of messages) {
        if (await this.receive(message)) finished.push(message.id);
      }
      await this.acknowledge(finished);
      if (!more) break;
    }
  }

  /** A failed ACK does no harm: the id is on record, and is acknowledged again next time. */
  private async acknowledge(ids: number[]): Promise<void> {
    if (ids.length === 0) return;
    const { relay } = await this.open();
    await relay.ack(ids).catch(() => log("ack_failed"));
  }

  /** Returns true when the relay may delete the message. */
  private async receive(message: RelayMessage): Promise<boolean> {
    // Before anything else, so a stranger costs no lookup, decryption or storage.
    if (!this.config.allows(message.from)) {
      log("peer_not_allowed");
      return true;
    }
    const known = this.inboxRow(message.id);
    if (known && known.state !== "claimed") return known.state === "done";
    if (known) {
      if (this.working.has(message.id)) return false;
      // An earlier instance stopped while its handler ran.
      if (known.attempts >= MAX_ATTEMPTS) return this.finish(message.id);
      this.store.run("UPDATE inbox SET attempts = attempts + 1 WHERE id = ?", message.id);
    }
    try {
      const packets = this.count(`packets ${message.from}`, HOUR_MS);
      if (packets > MAX_PACKETS_PER_HOUR) drop();
      if (message.type === "session_setup") await this.receiveInit(message);
      else if (message.type === "message") this.receiveData(message);
      else if (message.type === "sealed_pq_v1") await this.receiveSealed(message);
      else drop();
      return this.inboxRow(message.id)?.state === "done";
    } catch (e) {
      if (e instanceof ResolveError) {
        log("peer_did_unresolved", { transient: e.transient });
        if (e.transient && this.now() - message.ts < MAX_DEFER_MS) return false;
      } else {
        log(e instanceof Drop ? "message_dropped" : "message_invalid");
      }
      return this.finish(message.id);
    }
  }

  // --- Wire v2 handshakes ----------------------------------------------------------

  private async receiveInit(message: RelayMessage): Promise<void> {
    const { me } = await this.open();
    // The bot never starts a session, so any other setup packet, such as a 0x08, is invalid.
    const init = parseInit(fromBase64(message.payload));
    const { keys, staticShared } = await this.withPeerKeys(message.from, async (keys) => {
      const staticShared = await x25519(me.x25519.privateKey, keys.x25519);
      return (await verifyInitMac(init, staticShared)) ? { keys, staticShared } : null;
    });
    this.checkInit(message.from, keys, init);
    const ourIndex = this.newIndex();
    const accepted = await respondToInit({
      init,
      ours: me.x25519,
      peerStatic: keys.x25519,
      staticShared,
      ourIndex,
    });

    const now = this.now();
    this.store.transaction(() => {
      // Again, because another message may have changed the state during the awaits.
      const parent = this.checkInit(message.from, keys, init);
      this.store.run(
        `INSERT INTO handshakes (static_key, counter, at) VALUES (?, ?, ?)
         ON CONFLICT (static_key) DO UPDATE SET counter = excluded.counter, at = excluded.at`,
        toHex(keys.x25519),
        init.counter.toString().padStart(20, "0"),
        now,
      );
      // Only a peer that has the rekeyed session can ask to rekey it again.
      if (parent?.state === "rekeyed") this.promote(parent);
      const state = parent ? "rekeyed" : "new";
      this.store.run("DELETE FROM sessions WHERE peer = ? AND state = ?", message.from, state);
      this.store.run(
        `INSERT INTO sessions (our_index, peer, state, their_index, their_ephemeral, recv_key,
           send_key, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        ourIndex,
        message.from,
        state,
        init.senderIndex,
        toBase64(init.ephemeral),
        toBase64(accepted.recvKey),
        toBase64(accepted.sendKey),
        parent ? parent.expires_at : now + SESSION_LIFETIME_MS,
      );
      this.store.run(
        `DELETE FROM sessions WHERE our_index IN (SELECT our_index FROM sessions
           WHERE state = 'new' ORDER BY expires_at DESC LIMIT -1 OFFSET ?)`,
        MAX_UNCONFIRMED,
      );
      this.stage(message.id, {
        from: me.did,
        to: message.from,
        type: "session_setup",
        payload: toBase64(accepted.response),
        receiver_index: init.senderIndex,
      });
    });
    await this.deliver(message.id);
  }

  /** Replay and target checks. Returns the session that a rekey replaces. */
  private checkInit(did: string, keys: PeerKeys, init: Init): SessionRow | null {
    const [last] = this.store.run(
      "SELECT counter FROM handshakes WHERE static_key = ?",
      toHex(keys.x25519),
    );
    if (last && init.counter <= BigInt(last["counter"] as string)) drop();
    if (init.receiverIndex === 0) return null;
    const parent = this.liveSession(init.receiverIndex, did);
    if (!parent || (parent.state !== "current" && parent.state !== "rekeyed")) return drop();
    if (equalBytes(fromBase64(parent.their_ephemeral), init.ephemeral)) drop();
    return parent;
  }

  private newIndex(): number {
    for (;;) {
      const index = new DataView(randomBytes(4).buffer).getUint32(0);
      const taken = this.store.run("SELECT 1 FROM sessions WHERE our_index = ?", index);
      if (index !== 0 && taken.length === 0) return index;
    }
  }

  private liveSession(ourIndex: number, did: string): SessionRow | null {
    const [row] = this.store.run(
      "SELECT * FROM sessions WHERE our_index = ? AND peer = ? AND expires_at > ?",
      ourIndex,
      did,
      this.now(),
    );
    return (row as SessionRow | undefined) ?? null;
  }

  private currentSession(did: string): SessionRow | null {
    const [row] = this.store.run(
      "SELECT * FROM sessions WHERE peer = ? AND state = 'current' AND expires_at > ?",
      did,
      this.now(),
    );
    return (row as SessionRow | undefined) ?? null;
  }

  /** The peer has shown that it holds these keys, so the bot may send with them. */
  private promote(session: SessionRow): void {
    const { peer } = session;
    this.store.run("DELETE FROM sessions WHERE peer = ? AND state = 'old'", peer);
    if (session.state === "new") {
      this.store.run("DELETE FROM sessions WHERE peer = ? AND state = 'rekeyed'", peer);
    }
    this.store.run(
      `UPDATE sessions SET state = 'old', expires_at = MIN(expires_at, ?)
       WHERE peer = ? AND state = 'current'`,
      this.now() + OLD_KEY_RETENTION_MS,
      peer,
    );
    this.store.run("UPDATE sessions SET state = 'current' WHERE our_index = ?", session.our_index);
  }

  // --- Messages ----------------------------------------------------------------------

  /** No awaits, so nothing can run between the replay check and the claim. */
  private receiveData(message: RelayMessage): void {
    const packet = parseData(fromBase64(message.payload));
    const session = this.liveSession(packet.receiverIndex, message.from) ?? drop();
    const window = advanceWindow(
      {
        top: session.window_top === null ? null : BigInt(session.window_top),
        bits: BigInt(session.window_bits),
      },
      packet.counter,
    );
    // A message claimed by an instance that died is already in the window.
    if (!window && !this.inboxRow(message.id)) drop();
    const plaintext = openData(packet, fromBase64(session.recv_key));
    this.claim(message, "wire-v2", plaintext, () => {
      if (window) {
        this.store.run(
          "UPDATE sessions SET window_top = ?, window_bits = ? WHERE our_index = ?",
          window.top!.toString(),
          window.bits.toString(),
          session.our_index,
        );
      }
      if (session.state === "new" || session.state === "rekeyed") this.promote(session);
    });
  }

  private async receiveSealed(message: RelayMessage): Promise<void> {
    const { me } = await this.open();
    const envelope = parseSealed(fromBase64(message.payload));
    const msgId = toHex(envelope.msgId);
    const nowSecs = Math.floor(this.now() / 1000);
    const plaintext = await this.withPeerKeys(message.from, (keys) =>
      openSealed(envelope, me, keys, nowSecs).catch(() => null),
    );
    this.claim(message, "sealed-pq-v1", plaintext, () => {
      this.store.run(
        "INSERT OR IGNORE INTO sealed_seen (sender, msg_id, relay_id, exp) VALUES (?, ?, ?, ?)",
        message.from,
        msgId,
        message.id,
        envelope.exp,
      );
      const [seen] = this.store.run(
        "SELECT relay_id FROM sealed_seen WHERE sender = ? AND msg_id = ?",
        message.from,
        msgId,
      );
      if (seen!["relay_id"] !== message.id) drop();
    });
  }

  /** Try `use` with the peer's keys. If cached keys fail, fetch them once more: they may be old. */
  private async withPeerKeys<T>(did: string, use: (k: PeerKeys) => Promise<T | null>): Promise<T> {
    for (const fresh of [false, true]) {
      const { keys, cached } = await this.dids.resolve(did, fresh);
      const result = await use(keys);
      if (result !== null) return result;
      if (!cached) break;
    }
    return drop();
  }

  /** Record the message, its replay state and its cost together, then answer it. */
  private claim(
    message: RelayMessage,
    protocol: Protocol,
    plaintext: Bytes,
    recordReplayState: () => void,
  ): void {
    const text = fromUtf8(plaintext);
    const plan = this.store.transaction((): Plan | null => {
      recordReplayState();
      const known = this.inboxRow(message.id);
      if (known) return known.plan; // A second attempt was already charged.
      const decided = text.trim() === "" ? null : this.decide(message.from, plaintext.length);
      this.store.run(
        "INSERT INTO inbox (id, state, plan, at) VALUES (?, ?, ?, ?)",
        message.id,
        decided ? "claimed" : "done",
        decided,
        this.now(),
      );
      return decided;
    });
    if (!plan) return;

    const job = (this.queues.get(message.from) ?? Promise.resolve())
      .then(() => this.reply(message, protocol, text, plan))
      .catch(() => log("reply_failed"))
      .finally(() => {
        this.working.delete(message.id);
        if (this.queues.get(message.from) === job) this.queues.delete(message.from);
      });
    this.working.set(message.id, job);
    this.queues.set(message.from, job);
  }

  /** What a message gets. A peer over its limit is told once an hour, then ignored. */
  private decide(did: string, bytes: number): Plan | null {
    const n = this.count(`messages ${did}`, HOUR_MS);
    if (n > this.config.peerHourlyLimit + 1) return null;
    if (n > this.config.peerHourlyLimit) return "limited";
    if (bytes > this.config.maxMessageBytes) return "too_long";
    return this.count("answers", DAY_MS) > this.config.dailyLimit ? "resting" : "answer";
  }

  private count(name: string, periodMs: number): number {
    const now = this.now();
    const [row] = this.store.run(
      `INSERT INTO usage (name, period, n, at) VALUES (?, ?, 1, ?)
       ON CONFLICT (name, period) DO UPDATE SET n = n + 1, at = excluded.at RETURNING n`,
      name,
      Math.floor(now / periodMs),
      now,
    );
    return row!["n"] as number;
  }

  // --- Replies -------------------------------------------------------------------------

  private async reply(
    message: RelayMessage,
    protocol: Protocol,
    text: string,
    plan: Plan,
  ): Promise<void> {
    const did = message.from;
    const answer =
      plan === "answer" ? await this.callHandler(did, text, protocol) : NOTICES[plan];
    if (answer === null || answer.trim() === "") {
      this.finish(message.id);
      return this.acknowledge([message.id]);
    }
    const plaintext = truncateUtf8(answer, MAX_REPLY_BYTES);

    // Answer the way the peer wrote. A session that has ended since falls back to sealed.
    const { me } = await this.open();
    const useSession = protocol === "wire-v2" && this.currentSession(did) !== null;
    const envelope = useSession ? null : await this.sealFor(me, did, plaintext);
    this.store.transaction(() => {
      if (envelope) {
        const payload = toBase64(envelope);
        this.stage(message.id, { from: me.did, to: did, type: "sealed_pq_v1", payload });
        return;
      }
      const session = this.currentSession(did)!;
      const counter = session.send_counter;
      this.store.run(
        "UPDATE sessions SET send_counter = send_counter + 1 WHERE our_index = ?",
        session.our_index,
      );
      const key = fromBase64(session.send_key);
      this.stage(message.id, {
        from: me.did,
        to: did,
        type: "message",
        payload: toBase64(sealData(key, session.their_index, BigInt(counter), plaintext)),
        receiver_index: session.their_index,
      });
    });
    await this.deliver(message.id);
  }

  private async callHandler(did: string, text: string, protocol: Protocol): Promise<string | null> {
    const signal = AbortSignal.timeout(HANDLER_TIMEOUT_MS);
    // For a handler that ignores the signal.
    const timeout = new Promise<never>((_, reject) => {
      signal.addEventListener("abort", () => reject(new Error("timeout")));
    });
    try {
      return await Promise.race([this.answer(did, text, { protocol, signal }), timeout]);
    } catch {
      // The error may quote the message or a key, so it is not logged.
      log("handler_failed", { timeout: signal.aborted });
      return NOTICES.failed;
    }
  }

  private async sealFor(me: Identity, did: string, plaintext: Bytes): Promise<Bytes> {
    const { keys } = await this.dids.resolve(did);
    if (!keys.mlkem768) throw new Error("peer has no ML-KEM-768 key");
    const recipient = { did, x25519: keys.x25519, mlkem768: keys.mlkem768 };
    return sealTo(me, recipient, plaintext, Math.floor(this.now() / 1000));
  }

  /** Store an encrypted reply. Call it in the transaction that made the reply. */
  private stage(id: number, body: SendBody): void {
    this.store.run(
      `INSERT INTO inbox (id, state, attempts, reply, at) VALUES (?, 'ready', 0, ?, ?)
       ON CONFLICT (id) DO UPDATE SET state = 'ready', attempts = 0, reply = excluded.reply`,
      id,
      JSON.stringify(body),
      this.now(),
    );
  }

  /** Send a stored reply. If the relay cannot be reached, a later pass tries again. */
  private async deliver(id: number): Promise<void> {
    const row = this.inboxRow(id);
    if (row?.state !== "ready" || this.sending.has(id)) return;
    this.sending.add(id);
    try {
      const { relay } = await this.open();
      await relay.send(JSON.parse(row.reply!) as SendBody);
    } catch (e) {
      const status = e instanceof RelayError ? e.status : -1;
      const retry =
        e instanceof RelayError && e.transient && row.attempts + 1 < MAX_SEND_ATTEMPTS;
      log("send_failed", { status, retry });
      if (retry) {
        this.store.run("UPDATE inbox SET attempts = attempts + 1 WHERE id = ?", id);
        return;
      }
    } finally {
      this.sending.delete(id);
    }
    this.finish(id);
    await this.acknowledge([id]);
  }

  // --- Upkeep and small helpers ----------------------------------------------------------

  /** The relay drops a webhook after repeated failures, so confirm that it is still there. */
  private async checkWebhook(): Promise<void> {
    const { wakeUrl, webhookSecret } = this.config;
    if (!wakeUrl) return;
    const { relay } = await this.open();
    // Notices a new secret without storing it.
    const tag = toHex(await sha256(utf8(`${wakeUrl}\n${webhookSecret}`)));
    const current = await relay.webhook();
    const healthy =
      current.registered === true &&
      current.url === wakeUrl &&
      (current.consecutive_failures ?? 0) === 0 &&
      this.getMeta("webhook") === tag;
    if (healthy) return;
    await relay.registerWebhook(wakeUrl, webhookSecret);
    this.setMeta("webhook", tag);
    log("webhook_registered");
  }

  /** Peers encrypt to the published keys. If the secrets do not match them, say so in the log. */
  private async checkPublishedKeys(): Promise<void> {
    try {
      const { me } = await this.open();
      const { keys } = await this.dids.resolve(me.did);
      const ok =
        keys.mldsa65.some((k) => equalBytes(k, me.mldsa.publicKey)) &&
        equalBytes(keys.x25519, me.x25519.publicKey) &&
        keys.mlkem768 !== null &&
        equalBytes(keys.mlkem768, me.mlkem.publicKey);
      if (!ok) log("bot_keys_do_not_match_did");
    } catch {
      log("bot_did_unresolved");
    }
  }

  private inboxRow(id: number): InboxRow | null {
    const [row] = this.store.run("SELECT * FROM inbox WHERE id = ?", id);
    return (row as InboxRow | undefined) ?? null;
  }

  private finish(id: number): true {
    this.store.run(
      `INSERT INTO inbox (id, state, at) VALUES (?, 'done', ?)
       ON CONFLICT (id) DO UPDATE SET state = 'done', reply = NULL`,
      id,
      this.now(),
    );
    return true;
  }

  private getMeta(key: string): string | null {
    const [row] = this.store.run("SELECT value FROM meta WHERE key = ?", key);
    return (row?.["value"] as string | undefined) ?? null;
  }

  private setMeta(key: string, value: string): void {
    this.store.run("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", key, value);
  }
}
