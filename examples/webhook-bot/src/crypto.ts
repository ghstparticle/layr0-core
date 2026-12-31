/**
 * Byte helpers and native WebCrypto: ML-DSA-65, ML-KEM-768, X25519, Ed25519, HKDF, HMAC and
 * SHA-256. No crypto packages.
 *
 * On Cloudflare this needs the `webcrypto_modern_algorithms` compatibility flag. Key formats:
 *   - ML-DSA-65 and ML-KEM-768 private keys import only from their seeds (32 and 64 bytes).
 *   - X25519 private keys import only as PKCS8, never as raw bytes.
 *   - Decapsulating a bad ML-KEM ciphertext returns a different secret, not an error. The AEAD
 *     tag is what detects tampering.
 */
export type Bytes = Uint8Array<ArrayBuffer>;

export const X25519_LEN = 32;
export const MLKEM768_EK_LEN = 1184;
export const MLKEM768_CT_LEN = 1088;
export const MLDSA65_PK_LEN = 1952;
export const MLDSA65_SIG_LEN = 3309;

const MLKEM = { name: "ML-KEM-768" };
const MLDSA = { name: "ML-DSA-65" };
const HMAC = { name: "HMAC", hash: "SHA-256" };

/** The parts of WebCrypto that are newer than the published TypeScript types. */
interface ModernSubtle {
  importKey(
    format: string,
    data: Uint8Array,
    algorithm: { name: string },
    extractable: boolean,
    usages: string[],
  ): Promise<CryptoKey>;
  exportKey(format: string, key: CryptoKey): Promise<ArrayBuffer>;
  getPublicKey(key: CryptoKey, usages: string[]): Promise<CryptoKey>;
  encapsulateBits(
    algorithm: { name: string },
    key: CryptoKey,
  ): Promise<{ sharedKey: ArrayBuffer; ciphertext: ArrayBuffer }>;
  decapsulateBits(alg: { name: string }, key: CryptoKey, ct: Uint8Array): Promise<ArrayBuffer>;
  deriveBits(
    algorithm: { name: string; public: CryptoKey },
    key: CryptoKey,
    bits: number,
  ): Promise<ArrayBuffer>;
}
const modern = crypto.subtle as unknown as ModernSubtle;

// --- Bytes -------------------------------------------------------------------

export function utf8(s: string): Bytes {
  return new TextEncoder().encode(s) as Bytes;
}

/** Throws on invalid UTF-8. */
export function fromUtf8(b: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(b);
}

export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** Big-endian unsigned integer of 2, 4 or 8 bytes. */
export function uint(size: 2 | 4 | 8, value: number | bigint): Bytes {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(value));
  return b.slice(8 - size);
}

export function toHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function toBase64(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

/** Strict standard base64: refuses whitespace, the URL-safe alphabet and non-canonical text. */
export function fromBase64(s: string): Bytes {
  const raw = atob(s);
  if (btoa(raw) !== s) throw new Error("base64: not canonical");
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}

export function randomBytes(n: number): Bytes {
  return crypto.getRandomValues(new Uint8Array(n));
}

/** Compares every byte. Only the lengths, which are public, can end it early. */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

// --- Hashes ------------------------------------------------------------------

export async function sha256(data: Uint8Array): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data as Bytes));
}

export async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Bytes> {
  const k = await crypto.subtle.importKey("raw", key as Bytes, HMAC, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data as Bytes));
}

/** The runtime compares the tag in constant time. */
export async function hmacSha256Verify(
  key: Uint8Array,
  tag: Uint8Array,
  data: Uint8Array,
): Promise<boolean> {
  const k = await crypto.subtle.importKey("raw", key as Bytes, HMAC, false, ["verify"]);
  return crypto.subtle.verify("HMAC", k, tag as Bytes, data as Bytes);
}

/**
 * RFC 5869 over native HMAC. Node's own HKDF refuses an `info` over 1024 bytes, and sealed-pq-v1
 * puts an ML-KEM ciphertext in there.
 */
export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length: number,
): Promise<Bytes> {
  const prk = await hmacSha256(salt.length > 0 ? salt : new Uint8Array(32), ikm);
  let block: Bytes = new Uint8Array(0);
  let out: Bytes = block;
  for (let i = 1; out.length < length; i++) {
    block = await hmacSha256(prk, concat(block, info, Uint8Array.of(i)));
    out = concat(out, block);
  }
  return out.slice(0, length);
}

// --- X25519 ------------------------------------------------------------------

const X25519_PKCS8_PREFIX = Uint8Array.of(
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
);

export interface KeyPair {
  privateKey: CryptoKey;
  publicKey: Bytes;
}

export async function importX25519(scalar: Uint8Array): Promise<KeyPair> {
  if (scalar.length !== X25519_LEN) throw new Error("x25519: bad private key length");
  const der = concat(X25519_PKCS8_PREFIX, scalar);
  const privateKey = await modern.importKey("pkcs8", der, { name: "X25519" }, false, ["deriveBits"]);
  const pub = await modern.getPublicKey(privateKey, []);
  return { privateKey, publicKey: new Uint8Array(await modern.exportKey("raw", pub)) };
}

export async function generateX25519(): Promise<KeyPair> {
  const pair = (await crypto.subtle.generateKey({ name: "X25519" }, false, [
    "deriveBits",
  ])) as CryptoKeyPair;
  return {
    privateKey: pair.privateKey,
    publicKey: new Uint8Array(await modern.exportKey("raw", pair.publicKey)),
  };
}

/** Throws for a low-order public key, whose shared secret is all zero. */
export async function x25519(privateKey: CryptoKey, peerPublic: Uint8Array): Promise<Bytes> {
  if (peerPublic.length !== X25519_LEN) throw new Error("x25519: bad public key length");
  const pub = await modern.importKey("raw", peerPublic, { name: "X25519" }, true, []);
  const secret = new Uint8Array(
    await modern.deriveBits({ name: "X25519", public: pub }, privateKey, 256),
  );
  if (equalBytes(secret, new Uint8Array(32))) throw new Error("x25519: low-order public key");
  return secret;
}

// --- ML-KEM-768 and ML-DSA-65 ------------------------------------------------

export async function importMlkem(seed: Uint8Array): Promise<KeyPair> {
  if (seed.length !== 64) throw new Error("ml-kem: bad seed length");
  const privateKey = await modern.importKey("raw-seed", seed, MLKEM, false, ["decapsulateBits"]);
  const pub = await modern.getPublicKey(privateKey, ["encapsulateBits"]);
  return { privateKey, publicKey: new Uint8Array(await modern.exportKey("raw-public", pub)) };
}

export async function mlkemEncapsulate(
  publicKey: Uint8Array,
): Promise<{ secret: Bytes; ciphertext: Bytes }> {
  if (publicKey.length !== MLKEM768_EK_LEN) throw new Error("ml-kem: bad public key length");
  const k = await modern.importKey("raw-public", publicKey, MLKEM, false, ["encapsulateBits"]);
  const { sharedKey, ciphertext } = await modern.encapsulateBits(MLKEM, k);
  return { secret: new Uint8Array(sharedKey), ciphertext: new Uint8Array(ciphertext) };
}

export async function mlkemDecapsulate(key: CryptoKey, ciphertext: Uint8Array): Promise<Bytes> {
  if (ciphertext.length !== MLKEM768_CT_LEN) throw new Error("ml-kem: bad ciphertext length");
  return new Uint8Array(await modern.decapsulateBits(MLKEM, key, ciphertext));
}

export async function importMldsa(seed: Uint8Array): Promise<KeyPair> {
  if (seed.length !== 32) throw new Error("ml-dsa: bad seed length");
  const privateKey = await modern.importKey("raw-seed", seed, MLDSA, false, ["sign"]);
  const pub = await modern.getPublicKey(privateKey, ["verify"]);
  return { privateKey, publicKey: new Uint8Array(await modern.exportKey("raw-public", pub)) };
}

export async function mldsaSign(key: CryptoKey, message: Uint8Array): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.sign(MLDSA, key, message as Bytes));
}

export async function mldsaVerify(
  publicKey: Uint8Array,
  signature: Uint8Array,
  message: Uint8Array,
): Promise<boolean> {
  if (publicKey.length !== MLDSA65_PK_LEN || signature.length !== MLDSA65_SIG_LEN) return false;
  try {
    const k = await modern.importKey("raw-public", publicKey, MLDSA, false, ["verify"]);
    return await crypto.subtle.verify(MLDSA, k, signature as Bytes, message as Bytes);
  } catch {
    return false;
  }
}

// --- Ed25519, used only to verify did:webvh log entries ------------------------

/** The small-order points, with the sign bit cleared. A signature under one proves nothing. */
const SMALL_ORDER = new Set([
  "00".repeat(32),
  `01${"00".repeat(31)}`,
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  `ec${"ff".repeat(30)}7f`,
  `ed${"ff".repeat(30)}7f`,
  `ee${"ff".repeat(30)}7f`,
]);

export async function ed25519Verify(
  publicKey: Uint8Array,
  signature: Uint8Array,
  message: Uint8Array,
): Promise<boolean> {
  if (publicKey.length !== 32 || signature.length !== 64) return false;
  const y = Uint8Array.from(publicKey);
  y[31]! &= 0x7f;
  if (SMALL_ORDER.has(toHex(y))) return false;
  try {
    const k = await modern.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, k, signature as Bytes, message as Bytes);
  } catch {
    return false;
  }
}

// --- Base58btc and the bot's identity ------------------------------------------

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/** The longest value is an ML-DSA-65 proofValue signature, about 4,521 characters. */
const B58_MAX_CHARS = 4800;

export function base58Encode(bytes: Uint8Array): string {
  const digits: number[] = [];
  for (const byte of bytes) {
    let carry = byte;
    for (let i = 0; i < digits.length; i++) {
      carry += digits[i]! << 8;
      digits[i] = carry % 58;
      carry = (carry / 58) | 0;
    }
    for (; carry > 0; carry = (carry / 58) | 0) digits.push(carry % 58);
  }
  const zeros = bytes.findIndex((b) => b !== 0);
  const pad = "1".repeat(zeros < 0 ? bytes.length : zeros);
  return pad + digits.reverse().map((d) => B58[d]).join("");
}

export function base58Decode(s: string): Bytes {
  if (s.length > B58_MAX_CHARS) throw new Error("base58: too long");
  const bytes: number[] = [];
  for (const ch of s) {
    let carry = B58.indexOf(ch);
    if (carry < 0) throw new Error("base58: invalid character");
    for (let i = 0; i < bytes.length; i++) {
      carry += bytes[i]! * 58;
      bytes[i] = carry & 0xff;
      carry >>= 8;
    }
    for (; carry > 0; carry >>= 8) bytes.push(carry & 0xff);
  }
  for (let i = 0; i < s.length && s[i] === "1"; i++) bytes.push(0);
  return Uint8Array.from(bytes.reverse());
}

/** base58 of the sha2-256 multihash. did:webvh and the relay's `keyid` both use it. */
export async function multihash(data: Uint8Array): Promise<string> {
  return base58Encode(concat(Uint8Array.of(0x12, 0x20), await sha256(data)));
}

/** The bot's long-term keys, imported as non-extractable. */
export interface Identity {
  did: string;
  keyId: string;
  mldsa: KeyPair;
  x25519: KeyPair;
  mlkem: KeyPair;
}

export async function loadIdentity(
  did: string,
  seeds: { mldsa65: string; x25519: string; mlkem768: string },
): Promise<Identity> {
  const mldsa = await importMldsa(fromBase64(seeds.mldsa65));
  return {
    did,
    keyId: await multihash(mldsa.publicKey),
    mldsa,
    x25519: await importX25519(fromBase64(seeds.x25519)),
    mlkem: await importMlkem(fromBase64(seeds.mlkem768)),
  };
}
