/** The whole bot against a relay and DID host in memory. Every packet is really encrypted. */
import assert from "node:assert/strict";
import { afterEach, beforeEach, test } from "node:test";
import { NOTICES } from "../src/bot.ts";
import { fromBase64, generateX25519, loadIdentity, toBase64 } from "../src/crypto.ts";
import { parseData } from "../src/wire-v2.ts";
import { documentFor, makeLog, newSeeds, Peer, signEntry, World } from "./helpers.ts";

const MINUTE = 60_000;
const realLog = console.log;
let logged: string[] = [];
beforeEach(() => {
  logged = [];
  console.log = (...args) => void logged.push(args.join(" "));
});
afterEach(() => {
  console.log = realLog;
});
async function until(done: () => boolean): Promise<void> {
  const deadline = Date.now() + 10_000;
  while (!done()) {
    if (Date.now() > deadline) throw new Error("timed out");
    await new Promise((resolve) => setTimeout(resolve, 1));
  }
}
const events = () => logged.map((l) => JSON.parse(l).event as string);

// --- Conversations --------------------------------------------------------------------

test("wire v2: handshake, question, answer, and an empty inbox after", async () => {
  const w = await World.create();
  const peer = await Peer.create(w);
  const session = await peer.connect();
  peer.say(session, "héllo 🙂");
  peer.say(session, "again");
  assert.deepEqual(await peer.exchange(), ["wire: re: héllo 🙂", "wire: re: again"]);
  assert.equal(w.waiting, 0);
});

test("sealed-pq-v1: a sealed question gets a sealed answer, with no session", async () => {
  const w = await World.create();
  const peer = await Peer.create(w);
  await peer.saySealed("hello");
  assert.deepEqual(await peer.exchange(), ["sealed: re: hello"]);
  assert.equal(w.waiting, 0);
});

test("a handshake and its first message can arrive in one pass, in any order", async () => {
  const w = await World.create();
  const [a, b] = [await Peer.create(w), await Peer.create(w)];
  const session = await a.connect();
  a.say(session, "from a");
  const init = await b.makeInit();
  w.post(b.me.did, "session_setup", init.packet);
  await b.saySealed("from b");
  await w.bot.drain();
  assert.deepEqual(await a.read(), ["wire: re: from a"]);
  assert.equal(w.take(b.me.did).length, 2);
});

test("one slow answer does not hold up another peer, and each peer is answered in order", async () => {
  const w = await World.create();
  const [slow, quick] = [await Peer.create(w), await Peer.create(w)];
  let release!: () => void;
  const gate = new Promise<void>((resolve) => (release = resolve));
  w.answer = async (_did, message) => {
    if (message === "slow") await gate;
    return `re: ${message}`;
  };
  await slow.saySealed("slow");
  await slow.saySealed("next");
  const first = w.bot.drain();
  await until(() => w.requests.some((r) => r.includes("/v2/messages")));
  await quick.saySealed("quick");
  const second = w.bot.drain();
  await until(() => w.inbox.some((m) => m.to === quick.me.did));
  assert.deepEqual(await quick.read(), ["sealed: re: quick"]);
  assert.deepEqual(await slow.read(), []);
  release();
  await Promise.all([first, second]);
  assert.deepEqual(await slow.read(), ["sealed: re: slow", "sealed: re: next"]);
});

test("a handler may stay silent, fail or answer at length", async () => {
  const w = await World.create();
  const peer = await Peer.create(w);
  w.answer = async () => null;
  await peer.saySealed("a");
  assert.deepEqual(await peer.exchange(), []);
  assert.equal(w.waiting, 0);
  w.answer = async () => {
    throw new Error("xai-secret and the peer's words");
  };
  await peer.saySealed("b");
  assert.deepEqual(await peer.exchange(), [`sealed: ${NOTICES.failed}`]);
  assert.ok(!logged.join().includes("xai-secret"));
  w.answer = async () => "€".repeat(10_000);
  await peer.saySealed("c");
  const [long] = await peer.exchange();
  assert.match(long!, /^sealed: €+$/);
  assert.ok(Buffer.byteLength(long!) <= 16_384 + "sealed: ".length);
});

// --- Sessions -------------------------------------------------------------------------

test("a new session is receive-only until its first valid packet", async () => {
  const w = await World.create();
  const peer = await Peer.create(w);
  const one = await peer.connect();
  peer.say(one, "on one");
  await peer.exchange();
  // Someone restarts their client. Until it speaks, the bot keeps answering on the old session.
  const two = await peer.connect();
  peer.say(one, "still on one");
  await w.bot.drain();
  const [reply] = w.take(peer.me.did);
  assert.equal(parseData(fromBase64(reply!.payload)).receiverIndex, one.ourIndex);
  peer.say(two, "on two");
  await w.bot.drain();
  const [next] = w.take(peer.me.did);
  assert.equal(parseData(fromBase64(next!.payload)).receiverIndex, two.ourIndex);
});

test("an unused session still accepts its first message after 179 s, and not after 180 s", async () => {
  for (const [wait, want] of [[179_000, ["wire: re: late"]], [180_000, []]] as const) {
    const w = await World.create();
    const peer = await Peer.create(w);
    const session = await peer.connect();
    w.now += wait;
    await w.bot.upkeep();
    peer.say(session, "late");
    assert.deepEqual(await peer.exchange(), want);
    assert.equal(w.waiting, 0);
  }
});

test("a session ends 180 s after its first handshake, and a rekey does not extend it", async () => {
  const w = await World.create();
  const peer = await Peer.create(w);
  const first = await peer.connect();
  peer.say(first, "one");
  await peer.exchange();
  w.now += 2 * MINUTE;
  const second = await peer.connect(first);
  peer.say(second, "two");
  assert.deepEqual(await peer.exchange(), ["wire: re: two"]);
  w.now += MINUTE;
  peer.say(second, "three");
  assert.deepEqual(await peer.exchange(), []);
});

test("rekey: old keys work until the new ones are used, then for 5 s more", async () => {
  const w = await World.create();
  const peer = await Peer.create(w);
  const old = await peer.connect();
  peer.say(old, "a");
  await peer.exchange();
  const fresh = await peer.connect(old);
  w.now += 30_000;
  peer.say(old, "b");
  assert.deepEqual(await peer.exchange(), ["wire: re: b"]);
  peer.say(fresh, "c");
  assert.deepEqual(await peer.exchange(), ["wire: re: c"]);
  w.now += 4_999;
  peer.say(old, "in flight");
  assert.deepEqual(await peer.exchange(), ["wire: re: in flight"]);
  w.now += 1;
  peer.say(old, "too late");
  assert.deepEqual(await peer.exchange(), []);
});

test("a handshake is refused when replayed, forged, or aimed at another peer's session", async () => {
  const w = await World.create();
  const [peer, other] = [await Peer.create(w), await Peer.create(w)];
  const session = await peer.connect();
  peer.say(session, "a");
  await peer.exchange();
  const post = async (from: Peer, packet: Uint8Array) => {
    w.post(from.me.did, "session_setup", toBase64(packet));
    await w.bot.drain();
    return w.take(from.me.did).length;
  };
  const init = await peer.makeInit();
  assert.equal(await post(peer, init.packet), 1);
  assert.equal(await post(peer, init.packet), 0, "replay");
  assert.equal(await post(peer, (await peer.makeInit({ counter: 1n })).packet), 0, "old counter");
  assert.equal(await post(other, (await peer.makeInit()).packet), 0, "sent under another DID");
  assert.equal(await post(other, (await other.makeInit({ rekey: session })).packet), 0, "other's session");
  // A rekey must bring a new ephemeral key.
  const ephemeral = await generateX25519();
  const first = await peer.makeInit({ ephemeral });
  w.post(peer.me.did, "session_setup", first.packet);
  await w.bot.drain();
  const parent = await first.finish(fromBase64(w.take(peer.me.did)[0]!.payload));
  peer.say(parent, "b");
  await peer.exchange();
  assert.equal(await post(peer, (await peer.makeInit({ rekey: parent, ephemeral })).packet), 0, "reused key");
  assert.equal(await post(peer, (await peer.makeInit({ rekey: parent })).packet), 1);
  assert.equal(w.waiting, 0);
});

test("a data packet is refused when replayed, forged or sent by another peer", async () => {
  const w = await World.create();
  const [peer, other] = [await Peer.create(w), await Peer.create(w)];
  const session = await peer.connect();
  peer.say(session, "once");
  const { payload } = w.inbox.at(-1)!;
  assert.deepEqual(await peer.exchange(), ["wire: re: once"]);
  w.post(peer.me.did, "message", payload);
  assert.deepEqual(await peer.exchange(), []);
  peer.say(session, "theirs");
  w.inbox.at(-1)!.from = other.me.did;
  await w.bot.drain();
  assert.equal(w.take(other.me.did).length + w.take(peer.me.did).length, 0);
  peer.say(session, "forged", 40n);
  const forged = fromBase64(w.inbox.at(-1)!.payload);
  forged[forged.length - 1]! ^= 1;
  w.inbox.at(-1)!.payload = toBase64(forged);
  assert.deepEqual(await peer.exchange(), []);
  // A forgery moves no state, so the real packet with that counter still works.
  peer.say(session, "still here", 40n);
  assert.deepEqual(await peer.exchange(), ["wire: re: still here"]);
});

test("a sealed message is refused when replayed, relabelled or out of its lifetime", async () => {
  const w = await World.create();
  const [peer, other] = [await Peer.create(w), await Peer.create(w)];
  const raw = await peer.saySealed("once");
  assert.deepEqual(await peer.exchange(), ["sealed: re: once"]);
  w.post(peer.me.did, "sealed_pq_v1", raw);
  assert.deepEqual(await peer.exchange(), []);
  await peer.saySealed("not mine");
  w.inbox.at(-1)!.from = other.me.did;
  await w.bot.drain();
  assert.equal(w.take(other.me.did).length, 0);
  await peer.saySealed("stale", w.now / 1000 - 8 * 86_400);
  await peer.saySealed("early", w.now / 1000 + 3_600);
  assert.deepEqual(await peer.exchange(), []);
  assert.equal(w.waiting, 0);
});

test("junk is dropped and deleted from the relay", async () => {
  const w = await World.create();
  const peer = await Peer.create(w);
  for (const type of ["message", "session_setup", "sealed_pq_v1", "other"]) {
    for (const payload of ["", "!!", "AA==", toBase64(new Uint8Array(1254))]) {
      w.post(peer.me.did, type, payload);
    }
  }
  assert.deepEqual(await peer.exchange(), []);
  assert.equal(w.waiting, 0);
});

// --- Who may talk, and how much -----------------------------------------------------------

test("allowlist: strangers cost no lookup, no handler call and no reply", async () => {
  for (const ALLOWED_PEERS of ["", undefined] as const) {
    const w = await World.create({ ALLOWED_PEERS: ALLOWED_PEERS ?? "" });
    if (ALLOWED_PEERS === undefined) {
      delete w.settings.ALLOWED_PEERS;
      w.restart();
    }
    w.answer = async () => assert.fail("handler called");
    const stranger = await Peer.create(w);
    await stranger.saySealed("hi");
    w.post(stranger.me.did, "session_setup", (await stranger.makeInit()).packet);
    assert.deepEqual(await stranger.exchange(), []);
    assert.equal(w.waiting, 0);
    assert.ok(!w.requests.some((r) => r.includes("did.jsonl") || r.includes("/v2/send")));
  }
});

test("allowlist: a listed peer is answered and an unlisted one is not", async () => {
  const w = await World.create();
  const [friend, stranger] = [await Peer.create(w), await Peer.create(w)];
  w.restart({ ALLOWED_PEERS: friend.me.did });
  await friend.saySealed("hi");
  await stranger.saySealed("hi");
  await w.bot.drain();
  assert.deepEqual(await friend.read(), ["sealed: re: hi"]);
  assert.deepEqual(await stranger.read(), []);
});

test("hourly limit: per peer, one notice, then silence until the next hour", async () => {
  const w = await World.create({ PEER_HOURLY_LIMIT: "2" });
  const [peer, other] = [await Peer.create(w), await Peer.create(w)];
  for (let i = 0; i < 5; i++) await peer.saySealed(`m${i}`);
  await other.saySealed("other");
  await w.bot.drain();
  assert.deepEqual(await peer.read(), [
    "sealed: re: m0", "sealed: re: m1", `sealed: ${NOTICES.limited}`,
  ]);
  assert.deepEqual(await other.read(), ["sealed: re: other"]);
  w.restart(); // The count is stored, so a restart does not reset it.
  await peer.saySealed("more");
  assert.deepEqual(await peer.exchange(), []);
  w.now += 60 * MINUTE;
  await peer.saySealed("later");
  assert.deepEqual(await peer.exchange(), ["sealed: re: later"]);
});

test("daily limit: caps handler calls over all peers", async () => {
  const w = await World.create({ DAILY_LIMIT: "2" });
  let calls = 0;
  w.answer = async () => `answer ${++calls}`;
  const got: string[] = [];
  for (let i = 0; i < 4; i++) {
    const peer = await Peer.create(w);
    await peer.saySealed("hi");
    got.push(...(await peer.exchange()));
  }
  assert.equal(calls, 2);
  assert.deepEqual(got.slice(2), Array(2).fill(`sealed: ${NOTICES.resting}`));
});

test("size limit: counted in bytes, and the handler never sees the message", async () => {
  const w = await World.create({ MAX_MESSAGE_BYTES: "10" });
  const seen: string[] = [];
  w.answer = async (_did, message) => {
    seen.push(message);
    return "ok";
  };
  const peer = await Peer.create(w);
  await peer.saySealed("0123456789");
  await peer.saySealed("€€€€");
  assert.deepEqual(await peer.exchange(), ["sealed: ok", `sealed: ${NOTICES.too_long}`]);
  assert.deepEqual(seen, ["0123456789"]);
});

// --- Failures and restarts --------------------------------------------------------------------

test("a reply the relay refuses for now is sent again, byte for byte, and made once", async () => {
  const w = await World.create();
  const peer = await Peer.create(w);
  const session = await peer.connect();
  let calls = 0;
  w.answer = async () => `answer ${++calls}`;
  const attempts: string[] = [];
  w.fail = (_method, url) => {
    if (url.pathname !== "/v2/send") return null;
    attempts.push(String(w.store.run("SELECT reply FROM inbox WHERE state = 'ready'")[0]!["reply"]));
    return attempts.length <= 2 ? 503 : null;
  };
  peer.say(session, "hi");
  assert.deepEqual(await peer.exchange(), []);
  w.restart();
  assert.deepEqual(await peer.exchange(), []);
  assert.deepEqual(await peer.exchange(), ["wire: answer 1"]);
  assert.equal(calls, 1);
  assert.equal(attempts.length, 3);
  assert.equal(new Set(attempts).size, 1);
  peer.say(session, "next");
  assert.deepEqual(await peer.exchange(), ["wire: answer 2"]);
});

test("sending stops after five tries, and at once when the relay says no", async () => {
  for (const [status, tries] of [[503, 5], [402, 1]] as const) {
    const w = await World.create();
    const peer = await Peer.create(w);
    let sends = 0;
    w.fail = (_method, url) => (url.pathname === "/v2/send" ? (sends++, status) : null);
    await peer.saySealed("hi");
    for (let i = 0; i < 8; i++) await w.bot.drain();
    assert.equal(sends, tries);
    assert.equal(w.waiting, 0);
  }
});

test("an instance that dies in the handler is replaced once, without a second charge", async () => {
  const w = await World.create({ PEER_HOURLY_LIMIT: "1" });
  const peer = await Peer.create(w);
  const session = await peer.connect();
  let calls = 0;
  const dies = () => new Promise<string>(() => void calls++);
  w.answer = dies;
  peer.say(session, "hi");
  void w.bot.drain();
  await until(() => calls === 1);
  w.answer = async () => `answer ${++calls}`;
  w.restart();
  assert.deepEqual(await peer.exchange(), ["wire: answer 2"]);

  // Two deaths are enough. The message is dropped, not tried for ever.
  w.now += 60 * MINUTE;
  await peer.saySealed("poison");
  w.answer = dies;
  for (const upTo of [3, 4]) {
    w.restart();
    void w.bot.drain();
    await until(() => calls === upTo);
  }
  w.restart();
  assert.deepEqual(await peer.exchange(), []);
  assert.equal(calls, 4);
  assert.equal(w.waiting, 0);
});

test("a lost ACK does not answer a message twice", async () => {
  const w = await World.create();
  const peer = await Peer.create(w);
  w.fail = (_method, url) => (url.pathname.endsWith("/ack-batch") ? 503 : null);
  await peer.saySealed("hi");
  assert.deepEqual(await peer.exchange(), ["sealed: re: hi"]);
  w.restart();
  assert.deepEqual(await peer.exchange(), []);
  assert.equal(w.waiting, 1);
  w.fail = () => null;
  await w.bot.drain();
  assert.equal(w.waiting, 0);
});

test("a peer whose DID host is down is retried for ten minutes", async () => {
  const w = await World.create();
  const [a, b] = [await Peer.create(w), await Peer.create(w)];
  let down = true;
  w.fail = (_method, url) => (down && url.pathname.endsWith("did.jsonl") ? 503 : null);
  await a.saySealed("hi");
  assert.deepEqual(await a.exchange(), []);
  assert.equal(w.waiting, 1);
  down = false;
  w.now += MINUTE;
  assert.deepEqual(await a.exchange(), ["sealed: re: hi"]);
  down = true;
  await b.saySealed("hi");
  await w.bot.drain();
  w.now += 11 * MINUTE;
  await w.bot.drain();
  assert.equal(w.waiting, 0);
});

test("a peer that rotates its keys is recognised at once", async () => {
  const w = await World.create();
  const keys = await loadIdentity("", newSeeds());
  const { did, log, next } = await makeLog(keys);
  w.publish(did, log, { ...keys, did });
  const before = new Peer(w, { ...keys, did });
  await before.saySealed("old key");
  assert.deepEqual(await before.exchange(), ["sealed: re: old key"]);

  const rotated = { ...(await loadIdentity("", newSeeds())), did };
  const entry = {
    versionTime: "2026-02-01T00:00:00Z",
    parameters: { updateKeys: [next.multikey], nextKeyHashes: ["Qm" + "1".repeat(8)] },
    state: documentFor(did, rotated),
  };
  const second = await signEntry(entry, JSON.parse(log).versionId, next);
  w.publish(did, `${log}\n${second}\n`, rotated);
  const after = new Peer(w, rotated);
  await after.saySealed("new key");
  assert.deepEqual(await after.exchange(), ["sealed: re: new key"]);
  await before.saySealed("old key again");
  assert.deepEqual(await after.exchange(), []);
});

// --- Webhook and storage ------------------------------------------------------------------------

test("upkeep registers the webhook once, and again when the URL or secret changes", async () => {
  const w = await World.create();
  const posts = () => w.requests.filter((r) => r.startsWith("POST") && r.endsWith("/v2/webhooks")).length;
  await w.bot.upkeep();
  assert.deepEqual(w.webhook, { url: "https://bot.example.com/wake", secret: "s".repeat(32) });
  await w.bot.upkeep();
  w.now += 61 * MINUTE;
  await w.bot.upkeep();
  assert.equal(posts(), 1);
  w.webhook = null; // The relay deletes a webhook that keeps failing.
  w.now += 61 * MINUTE;
  await w.bot.upkeep();
  assert.equal(posts(), 2);
  w.restart({ WEBHOOK_SECRET: "t".repeat(32) });
  w.now += 61 * MINUTE;
  await w.bot.upkeep();
  assert.equal(w.webhook!.secret, "t".repeat(32));
  assert.ok(!events().includes("bot_keys_do_not_match_did"));
});

test("upkeep says so when the secrets do not match the published DID", async () => {
  const w = await World.create();
  w.restart({ BOT_X25519_KEY: newSeeds().x25519 });
  await w.bot.upkeep();
  assert.ok(events().includes("bot_keys_do_not_match_did"));
});

test("upkeep deletes expired sessions and old records", async () => {
  const w = await World.create();
  const peer = await Peer.create(w);
  peer.say(await peer.connect(), "hi");
  await peer.saySealed("hi");
  await peer.exchange();
  w.now += 31 * 24 * 60 * MINUTE;
  await w.bot.upkeep();
  for (const table of ["sessions", "inbox", "handshakes", "sealed_seen", "usage"]) {
    assert.deepEqual(w.store.run(`SELECT * FROM ${table}`), [], table);
  }
});

test("no message text, reply, DID, key or secret reaches the logs or, for text, storage", async () => {
  const w = await World.create();
  const peer = await Peer.create(w);
  w.answer = async () => "REPLYTEXT";
  w.fail = (_method, url) => (url.pathname === "/v2/send" ? 503 : null);
  await peer.saySealed("PLAINTEXT");
  await w.bot.drain();
  w.fail = () => null;
  const session = await peer.connect();
  peer.say(session, "PLAINTEXT");
  w.answer = async () => {
    throw new Error("REPLYTEXT PLAINTEXT");
  };
  await w.bot.drain();
  await w.bot.upkeep();
  w.post(peer.me.did, "message", "junk");
  await w.bot.drain();

  assert.ok(logged.length >= 3);
  const { BOT_MLDSA65_SEED, BOT_X25519_KEY, BOT_MLKEM768_SEED, WEBHOOK_SECRET } = w.settings;
  const secrets = [BOT_MLDSA65_SEED!, BOT_X25519_KEY!, BOT_MLKEM768_SEED!, WEBHOOK_SECRET!];
  for (const word of ["PLAINTEXT", "REPLYTEXT", "did:webvh", ...secrets]) {
    assert.ok(!logged.join("\n").includes(word), `log has ${word.slice(0, 9)}`);
  }
  const tables = ["inbox", "sessions", "handshakes", "sealed_seen", "usage", "meta"];
  const stored = JSON.stringify(tables.map((t) => w.store.run(`SELECT * FROM ${t}`)));
  for (const word of ["PLAINTEXT", "REPLYTEXT", ...secrets]) assert.ok(!stored.includes(word));
});
