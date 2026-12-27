/**
 * ChaCha20-Poly1305 (RFC 8439). The Workers runtime has no WebCrypto version of it, so this is
 * the one cipher the starter carries itself.
 *
 * It uses only additions, multiplications, shifts and masks on small integers: no branch or
 * table lookup depends on a key or plaintext. JavaScript engines do not promise constant time.
 * The tests check it against RFC 8439, Node's OpenSSL and packets made by layr0-core.
 */
import { concat, equalBytes, type Bytes } from "./crypto.ts";

export const TAG_LEN = 16;

const rotl = (x: number, n: number): number => (x << n) | (x >>> (32 - n));

function quarterRound(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a]! += s[b]!;
  s[d] = rotl(s[d]! ^ s[a]!, 16);
  s[c]! += s[d]!;
  s[b] = rotl(s[b]! ^ s[c]!, 12);
  s[a]! += s[b]!;
  s[d] = rotl(s[d]! ^ s[a]!, 8);
  s[c]! += s[d]!;
  s[b] = rotl(s[b]! ^ s[c]!, 7);
}

function chacha20(key: Uint8Array, nonce: Uint8Array, counter: number, data: Uint8Array): Bytes {
  if (key.length !== 32 || nonce.length !== 12) throw new Error("chacha20: bad key or nonce");
  const word = (b: Uint8Array, i: number): number =>
    b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16) | (b[i + 3]! << 24);
  const init = new Uint32Array(16);
  init.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
  for (let i = 0; i < 8; i++) init[4 + i] = word(key, i * 4);
  init[12] = counter;
  for (let i = 0; i < 3; i++) init[13 + i] = word(nonce, i * 4);

  const out = new Uint8Array(data.length);
  const s = new Uint32Array(16);
  for (let at = 0; at < data.length; at += 64) {
    s.set(init);
    for (let round = 0; round < 10; round++) {
      quarterRound(s, 0, 4, 8, 12);
      quarterRound(s, 1, 5, 9, 13);
      quarterRound(s, 2, 6, 10, 14);
      quarterRound(s, 3, 7, 11, 15);
      quarterRound(s, 0, 5, 10, 15);
      quarterRound(s, 1, 6, 11, 12);
      quarterRound(s, 2, 7, 8, 13);
      quarterRound(s, 3, 4, 9, 14);
    }
    for (let i = 0; i < 16; i++) s[i]! += init[i]!;
    const n = Math.min(64, data.length - at);
    for (let i = 0; i < n; i++) out[at + i] = data[at + i]! ^ (s[i >> 2]! >>> ((i & 3) * 8));
    init[12]!++;
  }
  return out;
}

/** 17 little-endian bytes as ten 13-bit limbs, so every product below stays under 2^32. */
function toLimbs(b: Uint8Array): number[] {
  return Array.from({ length: 10 }, (_, i) => {
    const at = (13 * i) >> 3;
    const bits = b[at]! | (b[at + 1]! << 8) | ((b[at + 2] ?? 0) << 16);
    return (bits >>> ((13 * i) & 7)) & 0x1fff;
  });
}

function poly1305(key: Uint8Array, message: Uint8Array): Bytes {
  const rBytes = new Uint8Array(17);
  rBytes.set(key.subarray(0, 16));
  for (const i of [3, 7, 11, 15]) rBytes[i]! &= 15;
  for (const i of [4, 8, 12]) rBytes[i]! &= 252;
  const r = toLimbs(rBytes);

  let h: number[] = new Array(10).fill(0);
  for (let at = 0; at < message.length; at += 16) {
    const block = new Uint8Array(17);
    const chunk = message.subarray(at, at + 16);
    block.set(chunk);
    block[chunk.length] = 1;
    const m = toLimbs(block);
    const sum = h.map((x, i) => x + m[i]!);
    // h = (h + m) * r mod 2^130 - 5
    const next: number[] = [];
    let carry = 0;
    for (let i = 0; i < 10; i++) {
      let d = carry;
      for (let j = 0; j < 10; j++) d += sum[j]! * (j <= i ? r[i - j]! : 5 * r[i + 10 - j]!);
      carry = Math.floor(d / 0x2000);
      next.push(d % 0x2000);
    }
    next[0]! += carry * 5;
    next[1]! += next[0]! >>> 13;
    next[0]! &= 0x1fff;
    h = next;
  }

  // Finish the carries, then subtract 2^130 - 5 if h is not below it.
  for (let pass = 0; pass < 2; pass++) {
    let carry = 0;
    for (let i = 0; i < 10; i++) {
      const v = h[i]! + carry;
      h[i] = v & 0x1fff;
      carry = v >>> 13;
    }
    h[0]! += carry * 5;
  }
  const g: number[] = [];
  let carry = 5;
  for (let i = 0; i < 10; i++) {
    const v = h[i]! + carry;
    g.push(v & 0x1fff);
    carry = v >>> 13;
  }
  const useG = -carry;
  const f = h.map((x, i) => (x & ~useG) | (g[i]! & useG));

  // tag = (h + s) mod 2^128
  const tag = new Uint8Array(TAG_LEN);
  let acc = 0;
  for (let i = 0; i < 8; i++) {
    const k = Math.floor((16 * i) / 13);
    const shift = (16 * i) % 13;
    const w = (f[k]! >>> shift) | (f[k + 1]! << (13 - shift)) | ((f[k + 2] ?? 0) << (26 - shift));
    acc += (w & 0xffff) + (key[16 + 2 * i]! | (key[17 + 2 * i]! << 8));
    tag[2 * i] = acc;
    tag[2 * i + 1] = acc >>> 8;
    acc >>>= 16;
  }
  return tag;
}

function computeTag(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, body: Uint8Array): Bytes {
  const pad = (n: number) => new Uint8Array((16 - (n % 16)) % 16);
  const lengths = new Uint8Array(16);
  const view = new DataView(lengths.buffer);
  view.setUint32(0, aad.length, true);
  view.setUint32(8, body.length, true);
  const oneTimeKey = chacha20(key, nonce, 0, new Uint8Array(32));
  return poly1305(oneTimeKey, concat(aad, pad(aad.length), body, pad(body.length), lengths));
}

/** Returns ciphertext followed by the 16-byte tag. */
export function aeadSeal(
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Bytes {
  const body = chacha20(key, nonce, 1, plaintext);
  return concat(body, computeTag(key, nonce, aad, body));
}

/** Checks the tag before decrypting. Throws if it does not match. */
export function aeadOpen(
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  sealed: Uint8Array,
): Bytes {
  const split = sealed.length - TAG_LEN;
  if (split < 0) throw new Error("aead: too short");
  const body = sealed.subarray(0, split);
  if (!equalBytes(computeTag(key, nonce, aad, body), sealed.subarray(split))) {
    throw new Error("aead: authentication failed");
  }
  return chacha20(key, nonce, 1, body);
}
