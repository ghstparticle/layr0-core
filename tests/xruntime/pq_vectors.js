// workerd side of tests/golden/wire_v2_and_sealed_vectors.json: opens every wire v2 and
// sealed-pq-v1 vector with native crypto only, and seals an envelope for Rust to open.
// Requires compatibilityFlags = ["webcrypto_modern_algorithms"], plus node:crypto for
// ChaCha20-Poly1305 (on by default from compatibility date 2026-08-04).

import { createCipheriv, createDecipheriv, timingSafeEqual } from "node:crypto";

const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = crypto.subtle;

const concat = (...parts) => new Uint8Array(Buffer.concat(parts.map((p) => Uint8Array.from(p))));
const unhex = (s) => new Uint8Array(Buffer.from(s, "hex"));
const unb64 = (s) => new Uint8Array(Buffer.from(s, "base64"));
const b64 = (b) => Buffer.from(b).toString("base64");
const view = (b) => new DataView(b.buffer, b.byteOffset, b.byteLength);

function uint(size, value) {
  const out = new Uint8Array(size);
  let v = BigInt(value);
  for (let i = size - 1; i >= 0; i--, v >>= 8n) out[i] = Number(v & 0xffn);
  return out;
}

// An error whose message is a fixture `expect` code.
class Reject extends Error {}
const reject = (code) => {
  throw new Reject(code);
};

// --- Primitives ---

const sha256 = async (b) => new Uint8Array(await subtle.digest("SHA-256", b));

async function hkdf(salt, ikm, info, length) {
  const k = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const params = { name: "HKDF", hash: "SHA-256", salt: enc.encode(salt), info };
  return new Uint8Array(await subtle.deriveBits(params, k, length * 8));
}

async function hmac(k, data) {
  const alg = { name: "HMAC", hash: "SHA-256" };
  const imported = await subtle.importKey("raw", k, alg, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", imported, data));
}

// workerd takes a raw X25519 scalar only inside PKCS#8.
const X25519_PKCS8_PREFIX = unhex("302e020100300506032b656e04220420");
async function dh(scalar, publicKey) {
  const sk = await subtle.importKey(
    "pkcs8", concat(X25519_PKCS8_PREFIX, scalar), { name: "X25519" }, false, ["deriveBits"]);
  const pk = await subtle.importKey("raw", publicKey, { name: "X25519" }, false, []);
  return new Uint8Array(await subtle.deriveBits({ name: "X25519", public: pk }, sk, 256));
}

async function decapsulate(seed, ct) {
  const sk = await subtle.importKey("raw-seed", seed, "ML-KEM-768", false, ["decapsulateBits"]);
  return new Uint8Array(await subtle.decapsulateBits("ML-KEM-768", sk, ct));
}

const CHACHA = "chacha20-poly1305";
function aeadOpen(k, nonce, aad, body, code) {
  if (body.length < 16) reject(code);
  const d = createDecipheriv(CHACHA, k, nonce, { authTagLength: 16 });
  d.setAAD(aad);
  d.setAuthTag(body.subarray(body.length - 16));
  try {
    return concat(d.update(body.subarray(0, body.length - 16)), d.final());
  } catch {
    reject(code);
  }
}

function aeadSeal(k, nonce, aad, text) {
  const c = createCipheriv(CHACHA, k, nonce, { authTagLength: 16 });
  c.setAAD(aad);
  const body = c.update(text);
  c.final();
  return concat(body, c.getAuthTag());
}

const counterNonce = (counter) => concat(new Uint8Array(4), counter);

// --- Wire v2 ---

async function checkInit(raw, hintKey) {
  if (raw[0] !== 7 || raw[1] & 0x80) reject("malformed");
  if (raw.length !== (raw[1] & 0x40 ? 1270 : 1254)) reject("malformed");
  // The cookie and its flag are outside the MAC and the transcript.
  const prefix = raw.slice(0, 1254);
  prefix[1] &= ~0x40;
  const mac = await hmac(hintKey, concat(enc.encode("layr0-v2-init-mac"), prefix.subarray(0, 1238)));
  if (!timingSafeEqual(mac.subarray(0, 16), prefix.subarray(1238))) reject("mac");
  if (!(view(raw).getUint16(20) & 2)) reject("version");
  if (view(raw).getBigUint64(12) === 0n) reject("replay");
  return prefix;
}

async function openResp(wire, epoch, init, raw) {
  if (raw[0] !== 8 || raw.length !== 1188 || raw[1] & 0x80) reject("malformed");
  if (view(raw).getUint16(2) !== 2) reject("confirm");
  if (!timingSafeEqual(raw.subarray(4, 8), init.subarray(8, 12))) reject("confirm");
  if (!timingSafeEqual(raw.subarray(12, 20), init.subarray(12, 20))) reject("confirm");
  const header = raw.subarray(0, 1140);
  const responderEph = raw.subarray(20, 52);
  const staticSk = unhex(wire.initiator_static_scalar_hex);
  const ephSk = unhex(epoch.initiator_ephemeral_scalar_hex);
  const responderPk = unhex(wire.responder_static_pk_hex);
  const ikm = concat(
    await dh(staticSk, responderPk),
    await dh(ephSk, responderEph),
    await dh(ephSk, responderPk),
    await dh(staticSk, responderEph),
    await decapsulate(unhex(epoch.initiator_mlkem768_seed_hex), raw.subarray(52, 1140)),
  );
  const transcript = await sha256(concat(
    enc.encode("layr0-v2-transcript"),
    unhex(wire.initiator_static_pk_hex),
    responderPk,
    init.subarray(20, 22),
    raw.subarray(2, 4),
    init,
    header,
  ));
  const confirm = await hkdf("layr0-v2-confirm", ikm, transcript, 64);
  const nonce = counterNonce(raw.subarray(12, 20));
  const text = aeadOpen(confirm.subarray(0, 32), nonce, header, raw.subarray(1140), "confirm");
  if (!timingSafeEqual(text, confirm.subarray(32))) reject("confirm");
  const salt = `layr0-v2-${epoch.is_rekey ? "rekey" : "handshake"}`;
  const okm = await hkdf(salt, ikm, transcript, 64);
  return {
    transcript,
    initiator_to_responder: okm.subarray(0, 32),
    responder_to_initiator: okm.subarray(32),
  };
}

function openData(keys, direction, raw) {
  if (raw[0] !== 6 || raw.length < 42 || view(raw).getUint32(22) !== 1) reject("malformed");
  const nonce = counterNonce(raw.subarray(6, 14));
  return aeadOpen(keys[direction], nonce, raw.subarray(0, 26), raw.subarray(26), "aead");
}

// --- sealed-pq-v1 ---

// Strict decoder for the one shape allowed: a definite-length map of ten known fields.
const SEALED_FIELDS = {
  version: 0, sender_did: 3, recipient_did: 3, msg_id: 2, iat: 0, exp: 0,
  ephemeral_x25519_pk: 2, mlkem_ct: 2, ciphertext: 2, signature: 2,
};
function decodeSealed(raw) {
  let at = 0;
  const item = () => {
    if (at >= raw.length) reject("malformed");
    const major = raw[at] >> 5;
    let arg = raw[at++] & 31;
    if (arg > 27) reject("malformed");
    if (arg >= 24) {
      const size = 1 << (arg - 24);
      if (at + size > raw.length) reject("malformed");
      arg = Number(BigInt("0x" + Buffer.from(raw.subarray(at, at + size)).toString("hex")));
      at += size;
    }
    if (major === 0 || major === 5) return { major, value: arg };
    if ((major !== 2 && major !== 3) || at + arg > raw.length) reject("malformed");
    const bytes = raw.subarray(at, (at += arg));
    return { major, value: major === 3 ? dec.decode(bytes) : bytes };
  };
  const map = item();
  if (map.major !== 5 || map.value !== 10) reject("malformed");
  const env = {};
  for (let i = 0; i < 10; i++) {
    const name = item();
    const field = item();
    if (name.major !== 3 || !Object.hasOwn(SEALED_FIELDS, name.value)) reject("malformed");
    if (Object.hasOwn(env, name.value)) reject("malformed");
    if (field.major !== SEALED_FIELDS[name.value]) reject("malformed");
    env[name.value] = field.value;
  }
  if (at !== raw.length) reject("trailing_bytes");
  return env;
}

function encodeSealed(env) {
  const head = (major, n) => {
    const size = n < 24 ? 0 : n < 0x100 ? 1 : n < 0x10000 ? 2 : n < 0x100000000 ? 4 : 8;
    const ai = size ? 24 + Math.log2(size) : n;
    return concat([(major << 5) | ai], size ? uint(size, n) : []);
  };
  const parts = [head(5, 10)];
  for (const [name, major] of Object.entries(SEALED_FIELDS)) {
    parts.push(head(3, name.length), enc.encode(name));
    const value = major === 3 ? enc.encode(env[name]) : env[name];
    parts.push(major === 0 ? head(0, value) : concat(head(major, value.length), value));
  }
  return concat(...parts);
}

const lp = (b) => concat(uint(4, b.length), b);
const lpText = (s) => lp(enc.encode(s));

async function sealedHeader(env) {
  return concat(
    [env.version], lpText(env.sender_did), lpText(env.recipient_did), env.msg_id,
    uint(8, env.iat), uint(8, env.exp), env.ephemeral_x25519_pk, await sha256(env.mlkem_ct));
}
const sealedAad = (header) => concat(enc.encode("layr0-sealed-pq-v1-aad\0"), header);
const sealedTranscript = (header, env) =>
  concat(enc.encode("layr0-sealed-pq-v1-sig\0"), header, lp(env.ciphertext));

function sealedOkm(env, kemShared, dhShared, recipientX25519, recipientMlkem) {
  const domain = "layr0-sealed-pq-v1";
  const info = concat(
    enc.encode(domain), [0], env.ephemeral_x25519_pk, env.mlkem_ct, recipientX25519,
    recipientMlkem, lpText(env.sender_did), lpText(env.recipient_did), env.msg_id,
    uint(8, env.iat), uint(8, env.exp));
  return hkdf(domain, concat(kemShared, dhShared), info, 44);
}

async function openSealed(s, raw, now) {
  const env = decodeSealed(raw);
  if (env.version !== 1) reject("version");
  if (env.exp <= env.iat || env.exp - env.iat > 30 * 86400) reject("ttl");
  if (env.recipient_did !== s.recipient_did) reject("recipient");
  if (env.iat > now + 300) reject("not_yet_valid");
  if (now > env.exp) reject("expired");
  const header = await sealedHeader(env);
  const senderPk = await subtle.importKey(
    "raw-public", unb64(s.sender_mldsa65_pk_b64), "ML-DSA-65", false, ["verify"]);
  const signed = sealedTranscript(header, env);
  if (!(await subtle.verify("ML-DSA-65", senderPk, env.signature, signed))) reject("signature");
  const okm = await sealedOkm(
    env,
    await decapsulate(unhex(s.recipient_mlkem768_seed_hex), env.mlkem_ct),
    await dh(unhex(s.recipient_x25519_scalar_hex), env.ephemeral_x25519_pk),
    unhex(s.recipient_x25519_pk_hex),
    unb64(s.recipient_mlkem768_pk_b64),
  );
  return aeadOpen(
    okm.subarray(0, 32), okm.subarray(32), sealedAad(header), env.ciphertext, "aead");
}

// --- Entry points ---

/** Check every vector. Returns counts, or throws naming the first vector that misbehaves. */
export async function verifyVectors({ wire_v2: wire, sealed_pq_v1: sealed }) {
  const count = { positives: 0, negatives: 0 };
  const opens = (name, got, want) => {
    if (dec.decode(got) !== want) throw new Error(`${name}: wrong plaintext`);
    count.positives++;
  };
  const rejects = async (name, expect, run) => {
    let got = "accepted";
    try {
      await run();
    } catch (e) {
      if (!(e instanceof Reject)) throw new Error(`${name}: ${e}`);
      got = e.message;
    }
    if (got !== expect) throw new Error(`${name}: expected ${expect}, got ${got}`);
    count.negatives++;
  };

  // As the responder would derive it: its own static scalar, the initiator's public key.
  const ss = await dh(
    unhex(wire.responder_static_scalar_hex), unhex(wire.initiator_static_pk_hex));
  const hintKey = await hkdf("proofnet-sender-hint-v1", ss, enc.encode("sender-hint"), 32);
  for (const epoch of wire.epochs) {
    const init = await checkInit(unb64(epoch.init_packet_b64), hintKey);
    if (epoch.init_with_cookie_packet_b64) {
      const same = await checkInit(unb64(epoch.init_with_cookie_packet_b64), hintKey);
      if (!timingSafeEqual(same, init)) throw new Error("cookie changed the transcript");
    }
    const keys = await openResp(wire, epoch, init, unb64(epoch.resp_packet_b64));
    if (!timingSafeEqual(keys.transcript, unhex(epoch.transcript_hash_hex))) {
      throw new Error(`${epoch.name}: transcript mismatch`);
    }
    for (const d of epoch.data) {
      opens(`${epoch.name} ${d.direction}`,
        openData(keys, d.direction, unb64(d.packet_b64)), d.plaintext_utf8);
    }
    for (const n of wire.negatives.filter((n) => n.epoch === epoch.name)) {
      const raw = unb64(n.packet_b64);
      await rejects(n.name, n.expect, () => {
        if (n.kind === "init") return checkInit(raw, hintKey);
        if (n.kind === "resp") return openResp(wire, epoch, init, raw);
        return openData(keys, n.direction, raw);
      });
    }
  }
  for (const p of sealed.positives) {
    for (const now of p.valid_at) {
      opens(`sealed by ${p.producer} at ${now}`,
        await openSealed(sealed, unb64(p.envelope_cbor_b64), now), p.plaintext_utf8);
    }
  }
  for (const n of sealed.negatives) {
    await rejects(n.name, n.expect, () => openSealed(sealed, unb64(n.envelope_cbor_b64), n.now));
  }
  return count;
}

/** Seal to the fixture's recipient. Returns an entry for `sealed_pq_v1.positives`. */
export async function sealVector({ sealed_pq_v1: s }) {
  const plaintext = "sealed hello from workerd";
  const recipientX25519 = unhex(s.recipient_x25519_pk_hex);
  const recipientMlkem = unb64(s.recipient_mlkem768_pk_b64);
  const kemPk = await subtle.importKey(
    "raw-public", recipientMlkem, "ML-KEM-768", false, ["encapsulateBits"]);
  const kem = await subtle.encapsulateBits("ML-KEM-768", kemPk);
  const eph = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const recipientPk = await subtle.importKey(
    "raw", recipientX25519, { name: "X25519" }, false, []);
  const dhShared = await subtle.deriveBits(
    { name: "X25519", public: recipientPk }, eph.privateKey, 256);
  const iat = 1_800_000_000;
  const env = {
    version: 1,
    sender_did: s.sender_did,
    recipient_did: s.recipient_did,
    msg_id: crypto.getRandomValues(new Uint8Array(16)),
    iat,
    exp: iat + 7 * 86400,
    ephemeral_x25519_pk: new Uint8Array(await subtle.exportKey("raw", eph.publicKey)),
    mlkem_ct: new Uint8Array(kem.ciphertext),
  };
  const okm = await sealedOkm(
    env, new Uint8Array(kem.sharedKey), new Uint8Array(dhShared), recipientX25519, recipientMlkem);
  const header = await sealedHeader(env);
  env.ciphertext = aeadSeal(
    okm.subarray(0, 32), okm.subarray(32), sealedAad(header), enc.encode(plaintext));
  const signer = await subtle.importKey(
    "raw-seed", unhex(s.sender_mldsa65_seed_hex), "ML-DSA-65", false, ["sign"]);
  env.signature = new Uint8Array(
    await subtle.sign("ML-DSA-65", signer, sealedTranscript(header, env)));
  return {
    producer: "workerd",
    envelope_cbor_b64: b64(encodeSealed(env)),
    plaintext_utf8: plaintext,
    valid_at: [iat - 300, iat, env.exp],
  };
}

/** Generate an ML-KEM-768 pair in the formats `mint_workerd_webvh` documents. */
export async function mintMlkem768() {
  const kp = await subtle.generateKey("ML-KEM-768", true, ["encapsulateBits", "decapsulateBits"]);
  return {
    seed: new Uint8Array(await subtle.exportKey("raw-seed", kp.privateKey)),
    pub: new Uint8Array(await subtle.exportKey("raw-public", kp.publicKey)),
  };
}
