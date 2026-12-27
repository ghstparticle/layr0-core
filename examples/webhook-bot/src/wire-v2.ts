/**
 * Layr0 Wire v2, the responder side. A peer starts a session with a 0x07 packet, the bot answers
 * with 0x08, and messages travel in 0x06 packets. Mirrors layr0-core `src/crypto/session.rs`.
 *
 * These functions hold no state. `bot.ts` stores sessions, counters and replay windows.
 */
import { aeadOpen, aeadSeal, TAG_LEN } from "./chacha20poly1305.ts";
import {
  concat,
  equalBytes,
  generateX25519,
  hkdfSha256,
  hmacSha256,
  mlkemEncapsulate,
  sha256,
  uint,
  utf8,
  x25519,
  type Bytes,
  type KeyPair,
} from "./crypto.ts";

const VERSION = 2;
const COOKIE_FLAG = 0x40;
const RESERVED_FLAG = 0x80;
const INIT_LEN = 1254;
const INIT_COOKIE_LEN = 1270;
const INIT_MAC_AT = 1238;
export const RESP_HEADER_LEN = 1140;
export const DATA_HEADER_LEN = 26;

/** Counters at or above 2^60 are refused, as in layr0-core. */
export const COUNTER_LIMIT = 1n << 60n;

/** After a rekey, packets already in flight under the old keys are accepted for this long. */
export const OLD_KEY_RETENTION_MS = 5_000;

/**
 * Counted from the first handshake; a rekey does not extend it. A new session also waits this
 * long, receive-only, for its first valid packet. A shorter wait would lose messages: the
 * `layr0` CLI starts using the keys when it gets the 0x08, and sends nothing to confirm them.
 */
export const SESSION_LIFETIME_MS = 180_000;

export interface Init {
  /** 0 for a new session, or the index of the bot's session that this packet rekeys. */
  receiverIndex: number;
  senderIndex: number;
  counter: bigint;
  offeredVersions: number;
  ephemeral: Bytes;
  mlkemPublic: Bytes;
  /** The packet without its cookie. This is what the MAC and the transcript cover. */
  prefix: Bytes;
}

/** Checks structure only. `verifyInitMac` checks who sent it. */
export function parseInit(raw: Uint8Array): Init {
  const flags = raw[1]!;
  if (raw[0] !== 0x07 || flags & RESERVED_FLAG) throw new Error("0x07: type or flags");
  if (raw.length !== (flags & COOKIE_FLAG ? INIT_COOKIE_LEN : INIT_LEN)) {
    throw new Error("0x07: length");
  }
  const prefix = raw.slice(0, INIT_LEN) as Bytes;
  prefix[1] = flags & ~COOKIE_FLAG;
  const v = new DataView(prefix.buffer);
  const init: Init = {
    receiverIndex: v.getUint32(4),
    senderIndex: v.getUint32(8),
    counter: v.getBigUint64(12),
    offeredVersions: v.getUint16(20),
    ephemeral: prefix.slice(22, 54),
    mlkemPublic: prefix.slice(54, INIT_MAC_AT),
    prefix,
  };
  if (!(init.offeredVersions & (1 << (VERSION - 1)))) throw new Error("0x07: v2 not offered");
  if (init.senderIndex === 0) throw new Error("0x07: zero sender index");
  if (init.counter === 0n || init.counter >= COUNTER_LIMIT) throw new Error("0x07: counter");
  return init;
}

/** `staticShared` is X25519 between the two long-term keys, so only the peer can make this. */
export async function initMac(staticShared: Uint8Array, prefix: Uint8Array): Promise<Bytes> {
  const salt = utf8("proofnet-sender-hint-v1");
  const key = await hkdfSha256(staticShared, salt, utf8("sender-hint"), 32);
  const covered = prefix.subarray(0, INIT_MAC_AT);
  return (await hmacSha256(key, concat(utf8("layr0-v2-init-mac"), covered))).slice(0, 16);
}

export async function verifyInitMac(init: Init, staticShared: Uint8Array): Promise<boolean> {
  return equalBytes(await initMac(staticShared, init.prefix), init.prefix.subarray(INIT_MAC_AT));
}

/** The five shared secrets: static-static, ephemeral-ephemeral, the two mixed, and ML-KEM. */
export interface HybridSecrets {
  ss: Uint8Array;
  ee: Uint8Array;
  es: Uint8Array;
  se: Uint8Array;
  mlkem: Uint8Array;
}

export function transcriptHash(
  initiatorStatic: Uint8Array,
  responderStatic: Uint8Array,
  init: Pick<Init, "offeredVersions" | "prefix">,
  respHeader: Uint8Array,
): Promise<Bytes> {
  return sha256(
    concat(
      utf8("layr0-v2-transcript"),
      initiatorStatic,
      responderStatic,
      uint(2, init.offeredVersions),
      respHeader.subarray(2, 4),
      init.prefix,
      respHeader,
    ),
  );
}

export interface SessionKeys {
  confirmKey: Bytes;
  confirmTag: Bytes;
  initiatorToResponder: Bytes;
  responderToInitiator: Bytes;
}

export async function deriveKeys(
  s: HybridSecrets,
  transcript: Uint8Array,
  rekey: boolean,
): Promise<SessionKeys> {
  const ikm = concat(s.ss, s.ee, s.es, s.se, s.mlkem);
  const confirm = await hkdfSha256(ikm, utf8("layr0-v2-confirm"), transcript, 64);
  const salt = utf8(`layr0-v2-${rekey ? "rekey" : "handshake"}`);
  const session = await hkdfSha256(ikm, salt, transcript, 64);
  return {
    confirmKey: confirm.slice(0, 32),
    confirmTag: confirm.slice(32),
    initiatorToResponder: session.slice(0, 32),
    responderToInitiator: session.slice(32),
  };
}

/** Four zero bytes, then the counter. */
export function counterNonce(counter: bigint): Bytes {
  return concat(new Uint8Array(4), uint(8, counter));
}

/** Answer a 0x07 whose MAC is already verified. Every answer uses fresh ephemeral keys. */
export async function respondToInit(args: {
  init: Init;
  ours: KeyPair;
  peerStatic: Uint8Array;
  staticShared: Uint8Array;
  ourIndex: number;
}): Promise<{ response: Bytes; recvKey: Bytes; sendKey: Bytes }> {
  const { init, ours, peerStatic, staticShared } = args;
  const ephemeral = await generateX25519();
  const kem = await mlkemEncapsulate(init.mlkemPublic);
  const secrets: HybridSecrets = {
    ss: staticShared,
    ee: await x25519(ephemeral.privateKey, init.ephemeral),
    es: await x25519(ours.privateKey, init.ephemeral),
    se: await x25519(ephemeral.privateKey, peerStatic),
    mlkem: kem.secret,
  };
  const header = concat(
    Uint8Array.of(0x08, 0),
    uint(2, VERSION),
    uint(4, init.senderIndex),
    uint(4, args.ourIndex),
    uint(8, init.counter),
    ephemeral.publicKey,
    kem.ciphertext,
  );
  const transcript = await transcriptHash(peerStatic, ours.publicKey, init, header);
  const keys = await deriveKeys(secrets, transcript, init.receiverIndex !== 0);
  const confirm = aeadSeal(keys.confirmKey, counterNonce(init.counter), header, keys.confirmTag);
  return {
    response: concat(header, confirm),
    recvKey: keys.initiatorToResponder,
    sendKey: keys.responderToInitiator,
  };
}

export interface DataPacket {
  receiverIndex: number;
  counter: bigint;
  header: Bytes;
  sealed: Bytes;
}

/** Relay messages are never split, so fragments are refused. */
export function parseData(raw: Uint8Array): DataPacket {
  if (raw[0] !== 0x06 || raw.length < DATA_HEADER_LEN + TAG_LEN) throw new Error("0x06: malformed");
  const header = raw.slice(0, DATA_HEADER_LEN) as Bytes;
  const v = new DataView(header.buffer);
  const counter = v.getBigUint64(6);
  if (counter >= COUNTER_LIMIT) throw new Error("0x06: counter");
  if (v.getUint16(22) !== 0 || v.getUint16(24) !== 1) throw new Error("0x06: fragmented");
  return {
    receiverIndex: v.getUint32(2),
    counter,
    header,
    sealed: raw.slice(DATA_HEADER_LEN) as Bytes,
  };
}

export function openData(packet: DataPacket, recvKey: Uint8Array): Bytes {
  return aeadOpen(recvKey, counterNonce(packet.counter), packet.header, packet.sealed);
}

/** Never call this twice with the same key and counter. */
export function sealData(
  sendKey: Uint8Array,
  theirIndex: number,
  counter: bigint,
  plaintext: Uint8Array,
): Bytes {
  const header = concat(
    Uint8Array.of(0x06, 0),
    uint(4, theirIndex),
    uint(8, counter),
    uint(8, 0), // message id, used only by fragments
    uint(2, 0), // fragment index
    uint(2, 1), // fragment count
  );
  return concat(header, aeadSeal(sendKey, counterNonce(counter), header, plaintext));
}

/** A 2,048-packet sliding window. Bit d records counter `top - d`. */
export interface ReplayWindow {
  top: bigint | null;
  bits: bigint;
}

const WINDOW = 2048n;
const WINDOW_MASK = (1n << WINDOW) - 1n;

/** Returns the advanced window, or null if the counter was seen before or is too old. */
export function advanceWindow(w: ReplayWindow, counter: bigint): ReplayWindow | null {
  if (w.top === null) return { top: counter, bits: 1n };
  if (counter > w.top) {
    const shift = counter - w.top;
    const kept = shift >= WINDOW ? 0n : (w.bits << shift) & WINDOW_MASK;
    return { top: counter, bits: kept | 1n };
  }
  const age = w.top - counter;
  const bit = 1n << age;
  return age >= WINDOW || w.bits & bit ? null : { top: w.top, bits: w.bits | bit };
}
