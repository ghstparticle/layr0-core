/**
 * The CBOR subset sealed-pq-v1 uses: one definite-length map with text keys and unsigned
 * integer, text or byte-string values. Everything else is refused.
 */
import { concat, fromUtf8, uint, utf8, type Bytes } from "./crypto.ts";

export type CborValue = number | string | Bytes;

function head(major: number, n: number): Bytes {
  const m = major << 5;
  if (n < 24) return Uint8Array.of(m | n);
  if (n < 0x100) return Uint8Array.of(m | 24, n);
  if (n < 0x10000) return concat(Uint8Array.of(m | 25), uint(2, n));
  if (n < 0x100000000) return concat(Uint8Array.of(m | 26), uint(4, n));
  return concat(Uint8Array.of(m | 27), uint(8, n));
}

function encodeValue(v: CborValue): Bytes {
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) throw new Error("cbor: bad integer");
    return head(0, v);
  }
  const body = typeof v === "string" ? utf8(v) : v;
  return concat(head(typeof v === "string" ? 3 : 2, body.length), body);
}

export function encodeMap(entries: [string, CborValue][]): Bytes {
  return concat(head(5, entries.length), ...entries.flat().map(encodeValue));
}

export function decodeMap(input: Uint8Array): Map<string, CborValue> {
  let at = 0;
  const take = (n: number): Bytes => {
    if (n > input.length - at) throw new Error("cbor: truncated");
    at += n;
    return input.slice(at - n, at) as Bytes;
  };
  const readHead = (): [major: number, n: number] => {
    const first = take(1)[0]!;
    const info = first & 31;
    if (info < 24) return [first >> 5, info];
    if (info > 27) throw new Error("cbor: indefinite or reserved length");
    const size = 1 << (info - 24);
    let n = 0;
    for (const b of take(size)) n = n * 256 + b;
    if (!Number.isSafeInteger(n)) throw new Error("cbor: integer too large");
    if (n < (size === 1 ? 24 : 256 ** (size / 2))) throw new Error("cbor: non-minimal length");
    return [first >> 5, n];
  };
  const readValue = (): CborValue => {
    const [major, n] = readHead();
    if (major === 0) return n;
    if (major === 2) return take(n);
    if (major === 3) return fromUtf8(take(n));
    throw new Error("cbor: unsupported type");
  };

  const [major, size] = readHead();
  if (major !== 5) throw new Error("cbor: not a map");
  const out = new Map<string, CborValue>();
  for (let i = 0; i < size; i++) {
    const key = readValue();
    if (typeof key !== "string" || out.has(key)) throw new Error("cbor: bad or duplicate key");
    out.set(key, readValue());
  }
  if (at !== input.length) throw new Error("cbor: trailing bytes");
  return out;
}
