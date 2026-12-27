import assert from "node:assert/strict";
import { createCipheriv, createHmac, hkdfSync, randomBytes } from "node:crypto";
import { test } from "node:test";
import { decodeMap, encodeMap } from "../src/cbor.ts";
import { aeadOpen, aeadSeal } from "../src/chacha20poly1305.ts";
import {
  base58Decode,
  base58Encode,
  ed25519Verify,
  fromBase64,
  hkdfSha256,
  importX25519,
  toHex,
  utf8,
  x25519,
} from "../src/crypto.ts";
import { isFromRelay } from "../src/wake.ts";
import { advanceWindow, type ReplayWindow } from "../src/wire-v2.ts";

const unhex = (s: string) => new Uint8Array(Buffer.from(s.replace(/\s/g, ""), "hex"));

test("HKDF: matches OpenSSL, and takes a long info", async () => {
  for (const [salt, info, length] of [[0, 0, 32], [18, 20, 44], [64, 1000, 200]] as const) {
    const [k, s, i] = [randomBytes(32), randomBytes(salt), randomBytes(info)];
    assert.equal(
      toHex(await hkdfSha256(k, s, i, length)),
      Buffer.from(hkdfSync("sha256", k, s, i, length)).toString("hex"),
    );
  }
  assert.equal((await hkdfSha256(randomBytes(32), randomBytes(8), randomBytes(3000), 44)).length, 44);
});

test("ChaCha20-Poly1305: RFC 8439 section 2.8.2", () => {
  const key = Uint8Array.from({ length: 32 }, (_, i) => 0x80 + i);
  const nonce = unhex("070000004041424344454647");
  const aad = unhex("50515253c0c1c2c3c4c5c6c7");
  const text =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
  const sealed = aeadSeal(key, nonce, aad, utf8(text));
  assert.equal(toHex(sealed.subarray(0, 16)), "d31a8d34648e60db7b86afbc53ef7ec2");
  assert.equal(toHex(sealed.subarray(-16)), "1ae10b594f09e26a7e902ecbd0600691");
  assert.equal(Buffer.from(aeadOpen(key, nonce, aad, sealed)).toString(), text);
});

test("ChaCha20-Poly1305: matches OpenSSL on random and extreme input", () => {
  const compare = (key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, text: Uint8Array) => {
    const c = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    c.setAAD(aad, { plaintextLength: text.length });
    const want = Buffer.concat([c.update(text), c.final(), c.getAuthTag()]);
    const got = aeadSeal(key, nonce, aad, text);
    assert.equal(toHex(got), want.toString("hex"));
    assert.deepEqual(aeadOpen(key, nonce, aad, got), new Uint8Array(text));
  };
  for (let n = 0; n < 1500; n++) {
    compare(randomBytes(32), randomBytes(12), randomBytes(n % 40), randomBytes(n % 300));
  }
  for (const n of [0, 1, 15, 16, 17, 63, 64, 65, 65_536]) {
    for (const fill of [0x00, 0xff]) {
      const b = (size: number) => new Uint8Array(size).fill(fill);
      compare(b(32), b(12), b(n % 64), b(n));
    }
  }
});

test("ChaCha20-Poly1305: a change to any byte is refused", () => {
  const [key, nonce, aad] = [randomBytes(32), randomBytes(12), randomBytes(5)];
  const sealed = aeadSeal(key, nonce, aad, randomBytes(40));
  for (let i = 0; i < sealed.length; i++) {
    const bad = Uint8Array.from(sealed);
    bad[i]! ^= 1;
    assert.throws(() => aeadOpen(key, nonce, aad, bad));
  }
  assert.throws(() => aeadOpen(key, nonce, randomBytes(5), sealed));
  assert.throws(() => aeadOpen(key, nonce, aad, sealed.subarray(0, 15)));
});

test("X25519: refuses low-order public keys", async () => {
  const { privateKey } = await importX25519(randomBytes(32));
  for (const point of ["00".repeat(32), `01${"00".repeat(31)}`]) {
    await assert.rejects(x25519(privateKey, unhex(point)));
  }
});

test("Ed25519: refuses a small-order key that would verify anything", async () => {
  const identity = unhex(`01${"00".repeat(31)}`);
  const signature = unhex(`01${"00".repeat(63)}`);
  assert.equal(await ed25519Verify(identity, signature, utf8("anything")), false);
});

test("base58 and base64 round-trip and refuse bad text", () => {
  for (const hex of ["", "00", "0000ff", "1220aabb"]) {
    assert.equal(toHex(base58Decode(base58Encode(unhex(hex)))), hex);
  }
  assert.equal(base58Encode(utf8("Hello World!")), "2NEpo7TZRRrLZSi2U");
  assert.throws(() => base58Decode("0OIl"));
  assert.throws(() => base58Decode("z".repeat(5000)));
  for (const bad of ["YQ", "YR==", "Y Q=", "-_8="]) assert.throws(() => fromBase64(bad));
});

test("CBOR: round-trips a map and refuses anything unusual", () => {
  const entries: [string, number | string][] = [["a", 23], ["b", 24], ["c", 2 ** 40], ["d", "é"]];
  assert.deepEqual([...decodeMap(encodeMap(entries))], entries);
  const refused = {
    "duplicate key": "a2616101616102",
    "trailing byte": "a161610100",
    "non-minimal length": "a16161 1801",
    "indefinite map": "bf616101ff",
    "not a map": "01",
    "nested list": "a1616180",
    "truncated bytes": "a1616145aa",
    "huge length": "a161615bffffffffffffffff",
    "number as key": "a10101",
  };
  for (const [name, hex] of Object.entries(refused)) {
    assert.throws(() => decodeMap(unhex(hex)), /^Error: cbor: /, name);
  }
});

test("replay window: accepts each counter once, within 2,048", () => {
  let w: ReplayWindow = { top: null, bits: 0n };
  const accept = (n: bigint) => {
    const next = advanceWindow(w, n);
    if (next) w = next;
    return next !== null;
  };
  assert.deepEqual([5n, 5n, 3n, 3n, 6n, 0n].map(accept), [true, false, true, false, true, true]);
  assert.ok(accept(3000n));
  assert.equal(accept(952n), false, "2,048 behind");
  assert.ok(accept(953n), "2,047 behind");
  assert.ok(accept(1_000_000n));
  assert.equal(accept(1_000_000n), false);
});

// --- POST /wake ----------------------------------------------------------------------

const SECRET = "k".repeat(32);
const sign = (body: string, secret = SECRET) =>
  `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;
const wake = (body: string, signature?: string) =>
  new Request("https://bot.example.com/wake", {
    method: "POST",
    body,
    headers: signature === undefined ? {} : { "x-layr0-signature": signature },
  });

test("/wake: accepts the relay's HMAC", async () => {
  assert.ok(await isFromRelay(wake("{}", sign("{}")), SECRET));
  assert.ok(await isFromRelay(wake("", sign("")), SECRET));
});

test("/wake: refuses a wrong, short, long or malformed signature", async () => {
  const good = sign("{}");
  const flipped = good.slice(0, -1) + (good.endsWith("0") ? "1" : "0");
  const bad = [undefined, "", "sha256=", flipped, good.slice(0, -2), `${good}00`, good.slice(7),
    good.toUpperCase(), good.replace("=", "= "), good.slice(0, -1) + "g", sign("{} "), sign("{}", "x".repeat(32))];
  for (const signature of bad) {
    assert.equal(await isFromRelay(wake("{}", signature), SECRET), false, signature);
  }
});

test("/wake: refuses a missing secret or one under 32 bytes, even with a valid HMAC", async () => {
  const short = SECRET.slice(1);
  assert.equal(await isFromRelay(wake("{}", sign("{}", short)), short), false);
  assert.equal(await isFromRelay(wake("{}", sign("{}", "")), ""), false);
  assert.equal(await isFromRelay(wake("{}", sign("{}")), undefined), false);
});

test("/wake: checks the signature format before it reads the body", async () => {
  const request = wake("{}", "sha256=abc");
  await isFromRelay(request, SECRET);
  assert.equal(request.bodyUsed, false);
});

test("/wake: refuses a body over 128 KiB", async () => {
  const body = "x".repeat(128 * 1024 + 1);
  assert.equal(await isFromRelay(wake(body, sign(body)), SECRET), false);
  assert.ok(await isFromRelay(wake(body.slice(1), sign(body.slice(1))), SECRET));
});
