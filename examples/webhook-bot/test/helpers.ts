/**
 * A peer, a relay and a DID host for tests. The peer is the Wire v2 initiator that the `layr0`
 * CLI implements in Rust. `golden.test.ts` checks it against packets that layr0-core made.
 */
import { sqliteStore } from "../node-server.ts";
import { Bot, type Answer } from "../src/bot.ts";
import { aeadOpen } from "../src/chacha20poly1305.ts";
import { parseConfig, type Settings } from "../src/config.ts";
import {
  base58Encode,
  concat,
  equalBytes,
  fromBase64,
  fromUtf8,
  generateX25519,
  importMlkem,
  loadIdentity,
  mldsaVerify,
  mlkemDecapsulate,
  multihash,
  randomBytes,
  sha256,
  toBase64,
  uint,
  utf8,
  x25519,
  type Bytes,
  type Identity,
  type KeyPair,
} from "../src/crypto.ts";
import type { RelayMessage, SendBody } from "../src/relay.ts";
import { openSealed, parseSealed, sealTo } from "../src/sealed-pq.ts";
import { canonicalize, entryHash } from "../src/webvh.ts";
import {
  counterNonce,
  deriveKeys,
  initMac,
  openData,
  parseData,
  RESP_HEADER_LEN,
  sealData,
  transcriptHash,
} from "../src/wire-v2.ts";

// --- did:webvh logs ----------------------------------------------------------------

const multikey = (a: number, b: number, key: Uint8Array) =>
  `z${base58Encode(concat(Uint8Array.of(a, b), key))}`;

export interface UpdateKey {
  multikey: string;
  privateKey: CryptoKey;
}

export async function newUpdateKey(): Promise<UpdateKey> {
    const pair = (await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const raw = (await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer;
  return { multikey: multikey(0xed, 0x01, new Uint8Array(raw)), privateKey: pair.privateKey };
}

export const commitTo = (key: UpdateKey) => multihash(utf8(key.multikey));

type Entry = Record<string, any>;

/** Hash, chain and sign one log entry. */
export async function signEntry(entry: Entry, previous: string, key: UpdateKey): Promise<string> {
  const number = previous.includes("-") ? Number(previous.split("-")[0]) + 1 : 1;
  const versionId = `${number}-${await entryHash({ ...entry, versionId: previous })}`;
  const body = { ...entry, versionId };
  const options = {
    type: "DataIntegrityProof",
    cryptosuite: "eddsa-jcs-2022",
    proofPurpose: "assertionMethod",
    verificationMethod: `did:key:${key.multikey}#${key.multikey}`,
  };
  const signed = concat(
    await sha256(utf8(canonicalize(options))),
    await sha256(utf8(canonicalize(body))),
  );
  const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", key.privateKey, signed));
  return JSON.stringify({
    ...body,
    proof: [{ ...options, proofValue: `z${base58Encode(signature)}` }],
  });
}

export function documentFor(did: string, keys: Pick<Identity, "mldsa" | "x25519" | "mlkem">): Entry {
  const method = (name: string, key: string) => ({ id: `${did}#${name}`, publicKeyMultibase: key });
  return {
    id: did,
    verificationMethod: [
      method("sig", multikey(0x91, 0x24, keys.mldsa.publicKey)),
      method("x25519", multikey(0xec, 0x01, keys.x25519.publicKey)),
      method("mlkem768", multikey(0x8e, 0x24, keys.mlkem.publicKey)),
    ],
    assertionMethod: [`${did}#sig`],
    keyAgreement: ["#x25519", `${did}#mlkem768`],
  };
}

export async function makeLog(
  keys: Pick<Identity, "mldsa" | "x25519" | "mlkem">,
  options: { host?: string; edit?: (entry: Entry) => void } = {},
): Promise<{ did: string; log: string; next: UpdateKey }> {
  const first = await newUpdateKey();
  const next = await newUpdateKey();
  const template: Entry = {
    versionId: "{SCID}",
    versionTime: "2026-01-01T00:00:00Z",
    parameters: {
      method: "did:webvh:1.0",
      scid: "{SCID}",
      updateKeys: [first.multikey],
      nextKeyHashes: [await commitTo(next)],
    },
    state: documentFor(`did:webvh:{SCID}:${options.host ?? "peers.layr0.dev"}:dids:{SCID}`, keys),
  };
  options.edit?.(template);
  const scid = await entryHash(template);
  const entry = JSON.parse(JSON.stringify(template).replaceAll("{SCID}", scid)) as Entry;
  return { did: entry["state"].id, log: await signEntry(entry, scid, first), next };
}

export function newSeeds() {
  return {
    mldsa65: toBase64(randomBytes(32)),
    x25519: toBase64(randomBytes(32)),
    mlkem768: toBase64(randomBytes(64)),
  };
}

// --- The world: a relay, a DID host, a clock and the bot -------------------------------

export class World {
  now = Date.parse("2026-12-01T12:00:00Z");
  readonly store = sqliteStore(":memory:");
  readonly logs = new Map<string, string>();
  readonly peers = new Map<string, Identity>();
  inbox: (RelayMessage & { to: string })[] = [];
  nextId = 1;
  requests: string[] = [];
  webhook: { url: string; secret: string } | null = null;
  /** Return a status to make the relay or DID host fail that request. */
  fail: (method: string, url: URL) => number | null = () => null;
  answer: Answer = async (_did, message) => `re: ${message}`;
  me!: Identity;
  settings!: Settings;
  bot!: Bot;

  static async create(settings: Settings = {}): Promise<World> {
    const w = new World();
    const seeds = newSeeds();
    const keys = await loadIdentity("", seeds);
    const { did, log } = await makeLog(keys);
    w.me = { ...keys, did };
    w.publish(did, log, w.me);
    w.settings = {
      BOT_DID: did,
      BOT_MLDSA65_SEED: seeds.mldsa65,
      BOT_X25519_KEY: seeds.x25519,
      BOT_MLKEM768_SEED: seeds.mlkem768,
      WEBHOOK_SECRET: "s".repeat(32),
      WAKE_URL: "https://bot.example.com/wake",
      RELAY_URL: "https://relay.layr0.dev",
      ALLOWED_PEERS: "*",
      PEER_HOURLY_LIMIT: "20",
      DAILY_LIMIT: "200",
      MAX_MESSAGE_BYTES: "4000",
      ...settings,
    };
    w.restart();
    return w;
  }

  /** A new instance on the same storage, as after an eviction. */
  restart(settings: Settings = {}): void {
    Object.assign(this.settings, settings);
    this.bot = new Bot({
      config: parseConfig(this.settings),
      store: this.store,
      answer: (did, message, context) => this.answer(did, message, context),
      fetcher: (request) => this.fetch(request),
      now: () => this.now,
    });
  }

  publish(did: string, log: string, keys: Identity): void {
    const [, , , host, ...path] = did.split(":");
    this.logs.set(`https://${host}/${path.join("/")}/did.jsonl`, log);
    this.peers.set(did, keys);
  }

  post(from: string, type: string, payload: Bytes | string): number {
    const text = typeof payload === "string" ? payload : toBase64(payload);
    this.inbox.push({ id: this.nextId, from, to: this.me.did, type, payload: text, ts: this.now });
    return this.nextId++;
  }

  /** Messages waiting for a peer. Taking them removes them. */
  take(did: string): RelayMessage[] {
    const mine = this.inbox.filter((m) => m.to === did);
    this.inbox = this.inbox.filter((m) => m.to !== did);
    return mine;
  }

  get waiting(): number {
    return this.inbox.filter((m) => m.to === this.me.did).length;
  }

  private async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    this.requests.push(`${request.method} ${url.origin}${url.pathname}`);
    const status = this.fail(request.method, url);
    if (status !== null) return new Response("", { status });
    if (url.pathname.endsWith("/did.jsonl")) {
      const log = this.logs.get(request.url);
      return new Response(log ?? "", { status: log ? 200 : 404 });
    }
    const body = await request.text();
    const caller = await this.authenticate(request, body);
    if (!caller) return new Response("", { status: 401 });
    const json = body ? JSON.parse(body) : {};
    switch (`${request.method} ${url.pathname}`) {
      case "GET /v2/messages": {
        const after = Number(url.searchParams.get("after_id"));
        const limit = Number(url.searchParams.get("limit"));
        const all = this.inbox.filter((m) => m.to === caller && m.id > after);
        return Response.json({ messages: all.slice(0, limit), has_more: all.length > limit });
      }
      case "POST /v2/messages/ack-batch": {
        const ids = new Set((json.ids as string[]).map(Number));
        this.inbox = this.inbox.filter((m) => !(m.to === caller && ids.has(m.id)));
        return Response.json({ ok: true });
      }
      case "POST /v2/send": {
        const { from, to, type, payload } = json as SendBody;
        if (from !== caller) return new Response("", { status: 403 });
        this.inbox.push({ id: this.nextId++, from, to, type, payload, ts: this.now });
        return Response.json({ ok: true });
      }
      case "GET /v2/webhooks":
        return Response.json({ registered: this.webhook !== null, url: this.webhook?.url });
      case "POST /v2/webhooks":
        this.webhook = json as { url: string; secret: string };
        return Response.json({ ok: true });
    }
    return new Response("", { status: 404 });
  }

  /** Rebuild the RFC 9421 signature base from the request and check `sig2`. */
  private async authenticate(request: Request, body: string): Promise<string | null> {
    const header = (name: string) => request.headers.get(name) ?? "";
    const did = header("layr0-did");
    const params = header("signature-input").replace(/^sig2=/, "");
    const digest = `sha-256=:${toBase64(await sha256(utf8(body)))}:`;
    const base = [
      `"@method": ${request.method}`,
      `"@target-uri": ${request.url}`,
      `"content-digest": ${digest}`,
      `"date": ${header("date")}`,
      `"layr0-did": ${did}`,
      `"@signature-params": ${params}`,
    ].join("\n");
    const signature = fromBase64(/^sig2=:(.+):$/.exec(header("signature"))![1]!);
    const key = this.peers.get(did);
    const ok =
      key !== undefined &&
      header("content-digest") === digest &&
      params.includes(`keyid="${key.keyId}"`) &&
      (await mldsaVerify(key.mldsa.publicKey, signature, utf8(base)));
    return ok ? did : null;
  }
}

// --- A peer ------------------------------------------------------------------------------

export interface Session {
  ourIndex: number;
  theirIndex: number;
  sendKey: Bytes;
  recvKey: Bytes;
  counter: bigint;
}

/** Finish a handshake from the initiator's side. Throws unless the 0x08 confirms the keys. */
export async function finishHandshake(args: {
  ours: KeyPair;
  ephemeral: KeyPair;
  mlkem: KeyPair;
  responderStatic: Uint8Array;
  init: Bytes;
  response: Bytes;
}): Promise<{ session: Session; transcript: Bytes }> {
  const { ours, ephemeral, mlkem, responderStatic, init, response } = args;
  if (response[0] !== 0x08 || response.length !== 1188 || response[1]! & 0x80) {
    throw new Error("0x08: malformed");
  }
  const header = response.slice(0, RESP_HEADER_LEN);
  const v = new DataView(header.buffer);
  const sent = new DataView(init.buffer, init.byteOffset);
  if (v.getUint16(2) !== 2 || v.getUint32(4) !== sent.getUint32(8)) throw new Error("0x08: echo");
  if (v.getBigUint64(12) !== sent.getBigUint64(12)) throw new Error("0x08: echo");
  const theirEphemeral = header.slice(20, 52);
  const secrets = {
    ss: await x25519(ours.privateKey, responderStatic),
    ee: await x25519(ephemeral.privateKey, theirEphemeral),
    es: await x25519(ephemeral.privateKey, responderStatic),
    se: await x25519(ours.privateKey, theirEphemeral),
    mlkem: await mlkemDecapsulate(mlkem.privateKey, header.slice(52)),
  };
  const offered = { offeredVersions: sent.getUint16(20), prefix: init };
  const transcript = await transcriptHash(ours.publicKey, responderStatic, offered, header);
  const keys = await deriveKeys(secrets, transcript, sent.getUint32(4) !== 0);
  const nonce = counterNonce(sent.getBigUint64(12));
  const tag = aeadOpen(keys.confirmKey, nonce, header, response.slice(RESP_HEADER_LEN));
  if (!equalBytes(tag, keys.confirmTag)) throw new Error("0x08: confirm");
  return {
    transcript,
    session: {
      ourIndex: v.getUint32(4),
      theirIndex: v.getUint32(8),
      sendKey: keys.initiatorToResponder,
      recvKey: keys.responderToInitiator,
      counter: 0n,
    },
  };
}

export class Peer {
  readonly world: World;
  readonly me: Identity;
  readonly sessions = new Map<number, Session>();
  private initCounter = 1n;

  constructor(world: World, me: Identity) {
    this.world = world;
    this.me = me;
  }

  static async create(world: World, options: { host?: string } = {}): Promise<Peer> {
    const keys = await loadIdentity("", newSeeds());
    const { did, log } = await makeLog(keys, options);
    const me = { ...keys, did };
    world.publish(did, log, me);
    return new Peer(world, me);
  }

  async makeInit(options: { rekey?: Session; counter?: bigint; ephemeral?: KeyPair } = {}) {
    const ephemeral = options.ephemeral ?? (await generateX25519());
    const mlkem = await importMlkem(randomBytes(64));
    const body = concat(
      Uint8Array.of(0x07, 0, 0, 0),
      uint(4, options.rekey?.theirIndex ?? 0),
      uint(4, new DataView(randomBytes(4).buffer).getUint32(0) || 1),
      uint(8, options.counter ?? this.initCounter++),
      uint(2, 3),
      ephemeral.publicKey,
      mlkem.publicKey,
    );
    const responderStatic = this.world.me.x25519.publicKey;
    const shared = await x25519(this.me.x25519.privateKey, responderStatic);
    const packet = concat(body, await initMac(shared, body));
    const finish = async (response: Bytes): Promise<Session> => {
      const { session } = await finishHandshake({
        ours: this.me.x25519,
        ephemeral,
        mlkem,
        responderStatic,
        init: packet,
        response,
      });
      this.sessions.set(session.ourIndex, session);
      return session;
    };
    return { packet, finish };
  }

  /** The whole handshake, through the relay. */
  async connect(rekey?: Session): Promise<Session> {
    const init = await this.makeInit(rekey ? { rekey } : {});
    this.world.post(this.me.did, "session_setup", init.packet);
    await this.world.bot.drain();
    const answer = this.world.take(this.me.did).find((m) => m.type === "session_setup");
    if (!answer) throw new Error("the bot did not answer the handshake");
    return init.finish(fromBase64(answer.payload));
  }

  say(session: Session, text: string, counter = session.counter++): number {
    const packet = sealData(session.sendKey, session.theirIndex, counter, utf8(text));
    return this.world.post(this.me.did, "message", packet);
  }

  async saySealed(text: string, nowSecs = Math.floor(this.world.now / 1000)): Promise<Bytes> {
    const { did, x25519, mlkem } = this.world.me;
    const bot = { did, x25519: x25519.publicKey, mlkem768: mlkem.publicKey };
    const raw = await sealTo(this.me, bot, utf8(text), nowSecs);
    this.world.post(this.me.did, "sealed_pq_v1", raw);
    return raw;
  }

  /** Decrypt everything waiting on the relay. */
  async read(): Promise<string[]> {
    const { did, mldsa } = this.world.me;
    const out: string[] = [];
    for (const m of this.world.take(this.me.did)) {
      const raw = fromBase64(m.payload);
      if (m.type === "sealed_pq_v1") {
        const bot = { did, mldsa65: [mldsa.publicKey] };
        const nowSecs = Math.floor(this.world.now / 1000);
        out.push(`sealed: ${fromUtf8(await openSealed(parseSealed(raw), this.me, bot, nowSecs))}`);
      } else {
        const packet = parseData(raw);
        const session = this.sessions.get(packet.receiverIndex);
        if (!session) throw new Error("reply for an unknown session");
        out.push(`wire: ${fromUtf8(openData(packet, session.recvKey))}`);
      }
    }
    return out;
  }

  async exchange(): Promise<string[]> {
    await this.world.bot.drain();
    return this.read();
  }
}
