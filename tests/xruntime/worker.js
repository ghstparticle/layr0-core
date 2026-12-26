// Cloudflare workerd cross-runtime ML-DSA-65 interop harness (U12 / R15).
// Requires compatibilityFlags = ["webcrypto_modern_algorithms"].

import { mintMlkem768, sealVector, verifyVectors } from "./pq_vectors.js";

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

// --- Minimal RFC 8949 CBOR decoder & encoder (independent of Rust ciborium) ---

function decodeCborItem(buf, offset) {
  if (offset >= buf.length) throw new Error("CBOR unexpected EOF");
  const initial = buf[offset++];
  const major = initial >> 5;
  const ai = initial & 0x1f;

  function readArg() {
    if (ai < 24) return ai;
    if (ai === 24) return buf[offset++];
    if (ai === 25) {
      const v = (buf[offset] << 8) | buf[offset + 1];
      offset += 2;
      return v;
    }
    if (ai === 26) {
      const v =
        ((buf[offset] << 24) >>> 0) +
        (buf[offset + 1] << 16) +
        (buf[offset + 2] << 8) +
        buf[offset + 3];
      offset += 4;
      return v;
    }
    if (ai === 27) {
      let v = 0n;
      for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(buf[offset + i]);
      offset += 8;
      return Number(v);
    }
    throw new Error(`unsupported CBOR additional info ${ai}`);
  }

  if (major === 7) {
    if (ai === 20) return { value: false, offset };
    if (ai === 21) return { value: true, offset };
    if (ai === 22) return { value: null, offset };
    if (ai === 23) return { value: undefined, offset };
    throw new Error(`unsupported CBOR simple/float ai ${ai}`);
  }

  const arg = readArg();
  switch (major) {
    case 0:
      return { value: arg, offset };
    case 1:
      return { value: -1 - arg, offset };
    case 2: {
      const slice = buf.slice(offset, offset + arg);
      return { value: slice, offset: offset + arg };
    }
    case 3: {
      const slice = buf.slice(offset, offset + arg);
      return { value: new TextDecoder().decode(slice), offset: offset + arg };
    }
    case 4: {
      const arr = [];
      for (let i = 0; i < arg; i++) {
        const res = decodeCborItem(buf, offset);
        arr.push(res.value);
        offset = res.offset;
      }
      return { value: arr, offset };
    }
    case 5: {
      const map = new Map();
      for (let i = 0; i < arg; i++) {
        const k = decodeCborItem(buf, offset);
        offset = k.offset;
        const v = decodeCborItem(buf, offset);
        offset = v.offset;
        map.set(k.value, v.value);
      }
      return { value: map, offset };
    }
    case 6: {
      const inner = decodeCborItem(buf, offset);
      return { value: { tag: arg, inner: inner.value }, offset: inner.offset };
    }
    default:
      throw new Error(`unsupported CBOR major type ${major}`);
  }
}

function encodeCborHead(major, len) {
  const prefix = major << 5;
  if (len < 24) return Uint8Array.of(prefix | len);
  if (len < 256) return Uint8Array.of(prefix | 24, len);
  if (len < 65536) return Uint8Array.of(prefix | 25, (len >> 8) & 0xff, len & 0xff);
  return Uint8Array.of(
    prefix | 26,
    (len >>> 24) & 0xff,
    (len >>> 16) & 0xff,
    (len >>> 8) & 0xff,
    len & 0xff
  );
}

function concatBytes(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

function encodeCborSig1Structure(protectedBytes, externalAad, payloadBytes) {
  const label = new TextEncoder().encode("Signature1");
  return concatBytes([
    encodeCborHead(4, 4), // array(4)
    encodeCborHead(3, label.length),
    label,
    encodeCborHead(2, protectedBytes.length),
    protectedBytes,
    encodeCborHead(2, externalAad.length),
    externalAad,
    encodeCborHead(2, payloadBytes.length),
    payloadBytes,
  ]);
}

async function importMldsa65Public(rawBytes, spkiBytes) {
  const keyRaw = await crypto.subtle.importKey(
    "raw-public",
    rawBytes,
    { name: "ML-DSA-65" },
    false,
    ["verify"]
  );
  let keySpki = null;
  if (spkiBytes) {
    keySpki = await crypto.subtle.importKey(
      "spki",
      spkiBytes,
      { name: "ML-DSA-65" },
      false,
      ["verify"]
    );
  }
  return { keyRaw, keySpki };
}

function buildRfc9421SigBase(method, targetUri, contentDigest, date, sigInputHeader, label) {
  const prefix = `${label}=`;
  const members = sigInputHeader.split(",").map((s) => s.trim());
  const member = members.find((m) => m.startsWith(prefix));
  if (!member) throw new Error(`missing Signature-Input label ${label}`);
  const paramsVal = member.slice(prefix.length);
  const openIdx = paramsVal.indexOf("(");
  const closeIdx = paramsVal.indexOf(")");
  const comps = paramsVal
    .slice(openIdx + 1, closeIdx)
    .trim()
    .split(/\s+/)
    .map((tok) => tok.replace(/^"|"$/g, ""));

  const lookup = {
    "@method": method.toUpperCase(),
    "@target-uri": targetUri,
    "content-digest": contentDigest,
    date: date,
  };
  const lines = comps.map((c) => `"${c}": ${lookup[c]}`);
  lines.push(`"@signature-params": ${paramsVal}`);
  return new TextEncoder().encode(lines.join("\n"));
}

function extractRfc9421SignatureBytes(sigHeader, label) {
  const prefix = `${label}=:`;
  const members = sigHeader.split(",").map((s) => s.trim());
  const member = members.find((m) => m.startsWith(prefix) && m.endsWith(":"));
  if (!member) throw new Error(`missing Signature label ${label}`);
  return b64ToBytes(member.slice(prefix.length, -1));
}

// --- Independent JS implementation of mm-body-v1 (§5.4), Subject decode (§5.5), & X-MM-Proof v4 (§5.6) ---

const utf8Enc = new TextEncoder();

class CodedError extends Error {
  constructor(code, message) {
    super(message || code);
    this.code = code;
  }
}

function asciiLower(s) {
  return s.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

function compareUtf8(a, b) {
  const ba = utf8Enc.encode(a);
  const bb = utf8Enc.encode(b);
  const len = Math.min(ba.length, bb.length);
  for (let i = 0; i < len; i++) {
    if (ba[i] !== bb[i]) return ba[i] - bb[i];
  }
  return ba.length - bb.length;
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function sha256Bytes(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

function bytesToB64UrlNoPad(bytes) {
  return bytesToB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlNoPadToBytes(str, errorCode = "InvalidBase64") {
  if (!/^[A-Za-z0-9_-]*$/.test(str)) throw new CodedError(errorCode, "invalid base64url chars");
  if (str.length % 4 === 1) throw new CodedError(errorCode, "invalid base64url length");
  const std = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const decoded = b64ToBytes(std);
  // Enforce canonical zero pad bits (RFC 4648 §3.5).
  if (bytesToB64UrlNoPad(decoded) !== str) {
    throw new CodedError(errorCode, "non-canonical base64url pad bits");
  }
  return decoded;
}

function b64StdStrictToBytes(str, errorCode = "MalformedSubject") {
  if (str.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(str)) {
    throw new CodedError(errorCode, "invalid standard base64");
  }
  const decoded = b64ToBytes(str);
  // Enforce canonical zero pad bits (RFC 4648 §3.5).
  if (bytesToB64(decoded) !== str) {
    throw new CodedError(errorCode, "non-canonical RFC 4648 base64 pad bits");
  }
  return decoded;
}

function trimSpHtab(s) {
  return s.replace(/^[ \t]+|[ \t]+$/g, "");
}

function isRfc2045Token(s) {
  if (!s.length) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
    if ('()<>@,;:\\"/[]?='.includes(s[i])) return false;
  }
  return true;
}

function canonicalizeContentType(raw) {
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) {
      throw new CodedError("InvalidContentType", "control char in content-type");
    }
  }
  const media = asciiLower(trimSpHtab(raw.split(";")[0]));
  const parts = media.split("/");
  if (parts.length !== 2 || !isRfc2045Token(parts[0]) || !isRfc2045Token(parts[1])) {
    throw new CodedError("InvalidContentType", `malformed content-type: ${raw}`);
  }
  if (parts[0] === "multipart") {
    throw new CodedError(
      "InvalidContentType",
      "multipart/* containers are not MIME leaf parts"
    );
  }
  return `${parts[0]}/${parts[1]}`;
}

function transcodeToUtf8(charset, bytes) {
  switch (charset) {
    case "utf-8":
      try {
        return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      } catch (e) {
        throw new CodedError("InvalidCharsetBytes", `invalid utf-8: ${e}`);
      }
    case "us-ascii":
      for (let i = 0; i < bytes.length; i++) {
        if (bytes[i] > 0x7f) {
          throw new CodedError("InvalidCharsetBytes", `non-ASCII byte 0x${bytes[i].toString(16)}`);
        }
      }
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    case "iso-8859-1": {
      // Strict ISO/IEC 8859-1 (byte -> U+0000..U+00FF), NOT WHATWG windows-1252 alias.
      let out = "";
      for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
      return out;
    }
    case "windows-1252":
      return new TextDecoder("windows-1252", { fatal: true }).decode(bytes);
    default:
      throw new CodedError("UnsupportedCharset", `unsupported charset: ${charset}`);
  }
}

function canonicalizeTextBody(text) {
  const normalized = text.replace(/\r\n|\r|\n/g, "\r\n");
  const lines = normalized.split("\r\n").map((line) => line.replace(/[ \t]+$/, ""));
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  if (lines.length === 0) return new Uint8Array(0);
  return utf8Enc.encode(lines.join("\r\n") + "\r\n");
}

async function computeMmBodyV1(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) {
    throw new CodedError("EmptyBodyLeaves", "body has zero MIME leaf parts");
  }
  const leafDigests = [];
  for (const leaf of leaves) {
    const ct = canonicalizeContentType(leaf.content_type);
    const rawBytes = b64ToBytes(leaf.content_b64);
    let bodyBytes;
    if (ct.startsWith("text/")) {
      let cs = "utf-8";
      if (leaf.charset !== null && leaf.charset !== undefined) {
        for (let i = 0; i < leaf.charset.length; i++) {
          const c = leaf.charset.charCodeAt(i);
          if (c < 0x20 || c === 0x7f) {
            throw new CodedError("UnsupportedCharset", "control char in charset");
          }
        }
        cs = asciiLower(trimSpHtab(leaf.charset));
      }
      const utf8 = transcodeToUtf8(cs, rawBytes);
      bodyBytes = canonicalizeTextBody(utf8);
    } else {
      bodyBytes = rawBytes;
    }
    const preimage = concatBytes([utf8Enc.encode(`layr0-mm-body-v1\n${ct}\n`), bodyBytes]);
    leafDigests.push(await sha256Bytes(preimage));
  }
  return await sha256Bytes(concatBytes(leafDigests));
}

function unfoldCrlfWsp(raw) {
  return raw.replace(/\r\n(?=[ \t])/g, "");
}

function decodeRfc2047Q(text) {
  const out = [];
  for (let i = 0; i < text.length; ) {
    const ch = text[i];
    if (ch === "_") {
      out.push(0x20);
      i += 1;
    } else if (ch === "=") {
      if (i + 2 >= text.length) throw new CodedError("MalformedSubject", "truncated Q escape");
      const hex = text.slice(i + 1, i + 3);
      if (!/^[0-9A-Fa-f]{2}$/.test(hex)) throw new CodedError("MalformedSubject", "invalid Q hex");
      out.push(parseInt(hex, 16));
      i += 3;
    } else {
      out.push(text.charCodeAt(i));
      i += 1;
    }
  }
  return new Uint8Array(out);
}

function decodeRfc2047Word(tok) {
  const inner = tok.slice(2, -2);
  const parts = inner.split("?");
  if (parts.length !== 3) throw new CodedError("MalformedSubject", "malformed encoded-word");
  const [charsetRaw, enc, text] = parts;
  if (!charsetRaw.length) throw new CodedError("UnsupportedCharset", "empty charset");
  for (let i = 0; i < charsetRaw.length; i++) {
    const c = charsetRaw.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) throw new CodedError("UnsupportedCharset", "invalid charset char");
  }
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x21 || c > 0x7e || c === 0x3f) {
      throw new CodedError("MalformedSubject", "invalid encoded-text char");
    }
  }
  let bytes;
  if (enc === "B" || enc === "b") {
    bytes = b64StdStrictToBytes(text, "MalformedSubject");
  } else if (enc === "Q" || enc === "q") {
    bytes = decodeRfc2047Q(text);
  } else {
    throw new CodedError("MalformedSubject", `unsupported encoding ${enc}`);
  }
  return transcodeToUtf8(asciiLower(charsetRaw), bytes);
}

function decodeSubjectJs(raw) {
  if (raw.includes("\0")) throw new CodedError("MalformedSubject", "raw NUL");
  const unfolded = unfoldCrlfWsp(raw);
  const segments = [];
  let i = 0;
  while (i < unfolded.length) {
    if (unfolded[i] === " " || unfolded[i] === "\t") {
      const start = i;
      while (i < unfolded.length && (unfolded[i] === " " || unfolded[i] === "\t")) i++;
      segments.push({ kind: "wsp", val: unfolded.slice(start, i) });
    } else {
      const start = i;
      while (i < unfolded.length && unfolded[i] !== " " && unfolded[i] !== "\t") i++;
      const tok = unfolded.slice(start, i);
      if (utf8Enc.encode(tok).length >= 7 && tok.startsWith("=?") && tok.endsWith("?=")) {
        segments.push({ kind: "enc", val: decodeRfc2047Word(tok) });
      } else {
        segments.push({ kind: "plain", val: tok });
      }
    }
  }
  let out = "";
  for (let idx = 0; idx < segments.length; idx++) {
    const seg = segments[idx];
    if (seg.kind === "wsp") {
      const prevEnc = idx > 0 && segments[idx - 1].kind === "enc";
      const nextEnc = idx + 1 < segments.length && segments[idx + 1].kind === "enc";
      if (!(prevEnc && nextEnc)) out += seg.val;
    } else {
      out += seg.val;
    }
  }
  const trimmed = trimSpHtab(out);
  if (/[\r\n\0]/.test(trimmed)) {
    throw new CodedError("MalformedSubject", "decoded subject contains CR/LF/NUL");
  }
  return trimmed;
}

async function computeMessageHashV4Js(h) {
  for (const raw of [h.mm_msg_id, h.from, h.subject]) {
    if (/[\r\n\0]/.test(raw)) {
      throw new CodedError("MalformedEmailHeaders", "CR/LF/NUL in v4 header field");
    }
  }
  const mmMsgId = trimSpHtab(h.mm_msg_id);
  const from = asciiLower(trimSpHtab(h.from));
  const subject = trimSpHtab(h.subject);
  if (!mmMsgId.length || !from.length) {
    throw new CodedError("MalformedEmailHeaders", "empty mm_msg_id or from");
  }

  const normList = (arr) => {
    const out = [];
    for (const raw of arr || []) {
      if (/[\r\n\0,]/.test(raw)) {
        throw new CodedError("MalformedEmailHeaders", "invalid char in recipient");
      }
      const n = asciiLower(trimSpHtab(raw));
      if (!n.length) throw new CodedError("MalformedEmailHeaders", "empty recipient");
      out.push(n);
    }
    out.sort(compareUtf8);
    return out;
  };
  const sortedTo = normList(h.to);
  const sortedCc = normList(h.cc);
  if (sortedTo.length === 0 && sortedCc.length === 0) {
    throw new CodedError("MalformedEmailHeaders", "no recipients");
  }
  if (!/^[0-9a-f]{64}$/.test(h.body_sha256)) {
    throw new CodedError("MalformedEmailHeaders", "bad body_sha256 hex");
  }

  const canonical =
    `layr0-mm-msg-v2\n` +
    `mm-msg-id=${mmMsgId}\n` +
    `from=${from}\n` +
    `to=${sortedTo.join(",")}\n` +
    `cc=${sortedCc.join(",")}\n` +
    `subject=${subject}\n` +
    `iat=${h.iat}\n` +
    `body=${h.body_sha256}\n`;
  return await sha256Bytes(utf8Enc.encode(canonical));
}

function parseManifestV4(raw) {
  if (raw.includes("\0")) throw new CodedError("MalformedManifest", "manifest NUL");
  const unfolded = unfoldCrlfWsp(raw);
  if (/[\r\n]/.test(unfolded)) throw new CodedError("MalformedManifest", "manifest bare CR/LF");
  const seen = new Set();
  const kv = {};
  for (const part of unfolded.split(";")) {
    const t = part.trim();
    if (!t) continue;
    const eq = t.indexOf("=");
    if (eq === -1) throw new CodedError("MalformedManifest", "bad manifest pair");
    const k = t.slice(0, eq).trim();
    const v = t.slice(eq + 1).trim();
    if (seen.has(k)) throw new CodedError("MalformedManifest", `dup key ${k}`);
    seen.add(k);
    kv[k] = v;
  }
  const allowed = new Set(["v", "n", "pk", "h", "svc", "agent"]);
  for (const k of seen) {
    if (!allowed.has(k)) throw new CodedError("MalformedManifest", `unknown key ${k}`);
  }
  if (kv.v === undefined) throw new CodedError("MalformedManifest", "missing v");
  if (!/^(0|[1-9][0-9]*)$/.test(kv.v)) {
    throw new CodedError("MalformedManifest", `non-canonical v '${kv.v}'`);
  }
  const vNum = Number(kv.v);
  if (!Number.isInteger(vNum) || vNum > 255) {
    throw new CodedError("MalformedManifest", `invalid v '${kv.v}'`);
  }
  if (kv.n === undefined) throw new CodedError("MalformedManifest", "missing n");
  if (!/^(0|[1-9][0-9]*)$/.test(kv.n)) {
    throw new CodedError("MalformedManifest", `non-canonical n '${kv.n}'`);
  }
  const n = Number(kv.n);
  if (kv.pk !== undefined && kv.pk !== "0" && kv.pk !== "1") {
    throw new CodedError("MalformedManifest", `invalid pk '${kv.pk}'`);
  }
  let bundleSha = null;
  if (kv.h !== undefined) {
    bundleSha = b64urlNoPadToBytes(kv.h, "MalformedManifest");
    if (bundleSha.length !== 32) {
      throw new CodedError("MalformedManifest", "h must be 32 bytes");
    }
  }
  if (kv.svc !== undefined && !kv.svc.length) {
    throw new CodedError("MalformedManifest", "empty svc");
  }
  if (kv.agent !== undefined && !kv.agent.length) {
    throw new CodedError("MalformedManifest", "empty agent");
  }
  if (vNum !== 4) {
    throw new CodedError("UnsupportedVersion", `unsupported version ${vNum}`);
  }
  if (!Number.isInteger(n) || n < 1 || n > 16) {
    throw new CodedError("MalformedManifest", `invalid n ${kv.n}`);
  }
  if (kv.pk !== "0" && kv.pk !== "1") {
    throw new CodedError("MalformedManifest", "missing pk");
  }
  if (!bundleSha || !kv.svc || !kv.agent) {
    throw new CodedError("MalformedManifest", "missing required manifest key");
  }
  return {
    version: 4,
    chunkCount: n,
    includesPk: kv.pk === "1",
    bundleSha,
    svcDid: kv.svc,
    agentDid: kv.agent,
  };
}

function capCovers(required, granted) {
  if (granted === "/") return true;
  if (granted === required) return true;
  const gPrefix = granted.endsWith("/") ? granted : `${granted}/`;
  return required.startsWith(gPrefix);
}

async function verifyMmProofV4Fixture(fx) {
  // 1. Extract headers, enforce per-header <= 2048 B & total proof headers <= 16384 B
  let manifestRaw = null;
  let headerMsgId = null;
  const chunks = new Map();
  let proofBytes = 0;
  for (const [name, value] of fx.headers) {
    const lower = asciiLower(name);
    if (lower === "x-mm-proof") {
      if (manifestRaw !== null) throw new CodedError("DuplicateManifest");
      if (value.length > 2048) throw new CodedError("ChunkTooLarge");
      proofBytes += name.length + 2 + value.length + 2;
      manifestRaw = value;
    } else if (lower === "x-mm-msg-id") {
      if (headerMsgId !== null) {
        throw new CodedError("MalformedEmailHeaders", "duplicate X-MM-Msg-Id header");
      }
      if (value.length > 2048) throw new CodedError("ChunkTooLarge");
      proofBytes += name.length + 2 + value.length + 2;
      headerMsgId = value;
    } else if (lower.startsWith("x-mm-proof-")) {
      if (value.length > 2048) throw new CodedError("ChunkTooLarge");
      const suffix = name.slice("x-mm-proof-".length);
      if (!/^[1-9][0-9]*$/.test(suffix)) throw new CodedError("ExtraChunk");
      const idx = Number(suffix);
      if (chunks.has(idx)) throw new CodedError("DuplicateChunk");
      proofBytes += name.length + 2 + value.length + 2;
      if (value.includes("\0")) throw new CodedError("InvalidBase64", "NUL in chunk");
      const unfoldedCrlf = unfoldCrlfWsp(value);
      if (/[\r\n]/.test(unfoldedCrlf)) {
        throw new CodedError("InvalidBase64", "bare CR/LF in chunk");
      }
      chunks.set(idx, unfoldedCrlf.replace(/[ \t]/g, ""));
    }
  }
  if (proofBytes > 16384) throw new CodedError("HeaderBudgetExceeded");
  if (manifestRaw === null) throw new CodedError("MissingManifest");

  const manifest = parseManifestV4(manifestRaw);

  // Mandatory single X-MM-Msg-Id header in v4
  if (headerMsgId === null) {
    throw new CodedError("MalformedEmailHeaders", "missing X-MM-Msg-Id header");
  }
  if (/[\r\n\0]/.test(headerMsgId)) {
    throw new CodedError("MalformedEmailHeaders", "X-MM-Msg-Id contains CR/LF/NUL");
  }

  for (const idx of chunks.keys()) {
    if (idx > manifest.chunkCount) throw new CodedError("ExtraChunk");
  }
  let b64 = "";
  for (let i = 1; i <= manifest.chunkCount; i++) {
    if (!chunks.has(i)) throw new CodedError("MissingChunk");
    b64 += chunks.get(i);
  }
  const rawBundle = b64urlNoPadToBytes(b64, "InvalidBase64");
  if (rawBundle.length > 16384) throw new CodedError("MalformedBundle", "bundle > 16 KiB");
  const actualBundleHash = await sha256Bytes(rawBundle);
  if (!bytesEqual(actualBundleHash, manifest.bundleSha)) {
    throw new CodedError("BundleHashMismatch");
  }

  // 2. Decode CBOR bundle array [service_cose, delegation_cose, agent_pk?]
  const decBundle = decodeCborItem(rawBundle, 0);
  if (decBundle.offset !== rawBundle.length) {
    throw new CodedError("MalformedBundle", "trailing bundle bytes");
  }
  if (!Array.isArray(decBundle.value)) throw new CodedError("MalformedBundle", "bundle not array");
  const expectedLen = manifest.includesPk ? 3 : 2;
  if (decBundle.value.length !== expectedLen) {
    throw new CodedError("MalformedBundle", "bundle arity mismatch");
  }
  const [serviceCose, delegationCose, embeddedPk] = decBundle.value;

  // 3. Verify service COSE_Sign1 (-49, empty ctx)
  const svcDec = decodeCborItem(serviceCose, 0);
  if (svcDec.offset !== serviceCose.length || svcDec.value.tag !== 18) {
    throw new CodedError("ServiceClaimInvalid", "service COSE not Sign1");
  }
  const [svcProt, _svcUnprot, svcPayloadBytes, svcSig] = svcDec.value.inner;
  const svcProtMap = decodeCborItem(svcProt, 0).value;
  if (svcProtMap.get(1) !== -49 || svcProtMap.get(16) !== "application/layr0-mm-svc+cbor") {
    throw new CodedError("ServiceClaimInvalid", "service COSE headers invalid");
  }
  const svcPkRaw = b64ToBytes(fx.service_pk_b64);
  const { keyRaw: svcKey } = await importMldsa65Public(svcPkRaw, null);
  const svcSigStruct = encodeCborSig1Structure(svcProt, new Uint8Array(0), svcPayloadBytes);
  const svcOk = await crypto.subtle.verify({ name: "ML-DSA-65" }, svcKey, svcSig, svcSigStruct);
  if (!svcOk) throw new CodedError("ServiceClaimInvalid");
  const svcBadCtx = await crypto.subtle.verify(
    { name: "ML-DSA-65", context: new Uint8Array([0x78]) },
    svcKey,
    svcSig,
    svcSigStruct
  );
  if (svcBadCtx) throw new CodedError("ServiceClaimInvalid", "non-empty ctx accepted");

  // 4. Verify service claim fields (deny unknown fields), iat, X-MM-Msg-Id, msg hash, dlg_hash
  const claimDec = decodeCborItem(svcPayloadBytes, 0);
  if (claimDec.offset !== svcPayloadBytes.length || !(claimDec.value instanceof Map)) {
    throw new CodedError("ServiceClaimInvalid", "service claim malformed");
  }
  const claim = claimDec.value;
  const claimAllowed = new Set(["iss", "agent", "from", "msg", "dlg_hash", "iat", "exp"]);
  if (claim.size !== claimAllowed.size) {
    throw new CodedError("ServiceClaimInvalid", "service claim key count mismatch");
  }
  for (const k of claim.keys()) {
    if (!claimAllowed.has(k)) {
      throw new CodedError("ServiceClaimInvalid", `service claim unknown key ${k}`);
    }
  }
  const now = fx.now_unix_secs;
  const iat = claim.get("iat");
  const exp = claim.get("exp");
  if (iat > exp || now > exp + 300 || now + 300 < iat) {
    throw new CodedError("ServiceClaimTimeInvalid");
  }
  if (claim.get("iss") !== manifest.svcDid || claim.get("agent") !== manifest.agentDid) {
    throw new CodedError("ManifestClaimMismatch");
  }
  if (trimSpHtab(headerMsgId) !== trimSpHtab(fx.email_headers.mm_msg_id)) {
    throw new CodedError("MessageHashMismatch");
  }
  if (iat !== fx.email_headers.iat) throw new CodedError("MessageHashMismatch");
  const expectedMsg = await computeMessageHashV4Js(fx.email_headers);
  if (!bytesEqual(claim.get("msg"), expectedMsg)) throw new CodedError("MessageHashMismatch");

  const dlgHash = concatBytes([Uint8Array.of(0x12, 0x20), await sha256Bytes(delegationCose)]);
  if (!bytesEqual(claim.get("dlg_hash"), dlgHash)) throw new CodedError("DelegationHashMismatch");

  // 5. Verify pure ML-DSA-65 COSE_Sign1 (-49) delegation (reject COSE_Sign tag 98!)
  const dlgDec = decodeCborItem(delegationCose, 0);
  if (dlgDec.offset !== delegationCose.length || dlgDec.value.tag !== 18) {
    throw new CodedError("MalformedBundle", "v4 requires pure ML-DSA-65 COSE_Sign1 (-49)");
  }
  const [dlgProt, _dlgUnprot, dlgPayloadBytes, dlgSig] = dlgDec.value.inner;
  const dlgProtMap = decodeCborItem(dlgProt, 0).value;
  if (dlgProtMap.get(1) !== -49 || dlgProtMap.get(16) !== "application/layr0-dlg+cbor") {
    throw new CodedError("MalformedBundle", "delegation headers invalid");
  }
  const agentPkRaw = manifest.includesPk ? embeddedPk : b64ToBytes(fx.agent_pk_b64);
  if (agentPkRaw.length !== 1952) throw new CodedError("MalformedBundle", "invalid agent pk len");
  const expectedKid = concatBytes([Uint8Array.of(0x12, 0x20), await sha256Bytes(agentPkRaw)]);
  if (!bytesEqual(dlgProtMap.get(4), expectedKid)) throw new CodedError("AgentKeyMismatch");
  const { keyRaw: agentKey } = await importMldsa65Public(agentPkRaw, null);
  const dlgSigStruct = encodeCborSig1Structure(dlgProt, new Uint8Array(0), dlgPayloadBytes);
  const dlgOk = await crypto.subtle.verify({ name: "ML-DSA-65" }, agentKey, dlgSig, dlgSigStruct);
  if (!dlgOk) throw new CodedError("DelegationInvalid", "delegation signature invalid");

  // 6. Delegation payload checks: iss, aud, pol, cmd, TTL <= 86400, triple From
  const dlgPayload = decodeCborItem(dlgPayloadBytes, 0).value;
  if (dlgPayload.get("aud") !== manifest.svcDid) {
    throw new CodedError("DelegationInvalid", "delegation audience mismatch");
  }
  const dlgNbf = dlgPayload.get("nbf");
  const dlgExp = dlgPayload.get("exp");
  const ttl = dlgNbf !== null && dlgNbf !== undefined ? dlgExp - dlgNbf : dlgExp - now;
  if (now > dlgExp + 300 || (dlgNbf && now + 300 < dlgNbf)) {
    throw new CodedError("DelegationInvalid", "delegation time invalid");
  }
  const headerFrom = asciiLower(trimSpHtab(fx.email_headers.from));
  const pol = dlgPayload.get("pol") || [];
  let polFrom = null;
  for (const stmt of pol) {
    if (!Array.isArray(stmt) || stmt.length !== 3 || stmt[0] !== "==" || stmt[1] !== ".from") {
      throw new CodedError("DelegationInvalid", "unsupported policy predicate");
    }
    polFrom = asciiLower(trimSpHtab(stmt[2]));
    if (polFrom !== headerFrom) {
      throw new CodedError("DelegationInvalid", "policy .from mismatch");
    }
  }
  if (dlgPayload.get("iss") !== manifest.agentDid) {
    throw new CodedError("DelegationIssuerMismatch");
  }
  if (!capCovers("/email/send", dlgPayload.get("cmd"))) {
    throw new CodedError("InsufficientCapability");
  }
  if (ttl > 86400) {
    throw new CodedError("DelegationInvalid", "delegation TTL exceeds 86400s");
  }
  const claimFromRaw = claim.get("from");
  if (/[\r\n\0]/.test(claimFromRaw)) {
    throw new CodedError("MalformedEmailHeaders", "claim from contains CR/LF/NUL");
  }
  const claimFrom = asciiLower(trimSpHtab(claimFromRaw));
  if (headerFrom !== claimFrom || polFrom !== headerFrom) {
    throw new CodedError("FromMismatch");
  }

  // Extra cross-checks for valid vectors carrying raw_subject / body_leaves / expected hashes
  if (fx.raw_subject !== null && fx.raw_subject !== undefined) {
    if (decodeSubjectJs(fx.raw_subject) !== fx.email_headers.subject) {
      throw new CodedError("RawSubjectMismatch");
    }
  }
  if (fx.body_leaves !== null && fx.body_leaves !== undefined) {
    const bodyHashHex = bytesToHex(await computeMmBodyV1(fx.body_leaves));
    if (bodyHashHex !== fx.email_headers.body_sha256) {
      throw new CodedError("MmBodyV1Mismatch");
    }
  }
  if (fx.expected_msg_hash_hex && bytesToHex(expectedMsg) !== fx.expected_msg_hash_hex) {
    throw new CodedError("ExpectedMsgHashMismatch");
  }
  if (
    fx.expected_bundle_sha256_hex &&
    bytesToHex(actualBundleHash) !== fx.expected_bundle_sha256_hex
  ) {
    throw new CodedError("ExpectedBundleHashMismatch");
  }

  return {
    msg_hash_hex: bytesToHex(expectedMsg),
    bundle_sha256_hex: bytesToHex(actualBundleHash),
  };
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/health") {
        return Response.json({ ok: true });
      }

      if (url.pathname === "/verify-raw" && request.method === "POST") {
        const body = await request.json();
        const rawPk = b64ToBytes(body.pk_raw_b64);
        const spkiPk = b64ToBytes(body.pk_spki_b64);
        const msg = b64ToBytes(body.raw_msg_b64);
        const sig = b64ToBytes(body.raw_sig_b64);

        const { keyRaw, keySpki } = await importMldsa65Public(rawPk, spkiPk);
        const okRaw = await crypto.subtle.verify({ name: "ML-DSA-65" }, keyRaw, sig, msg);
        const okSpki = await crypto.subtle.verify({ name: "ML-DSA-65" }, keySpki, sig, msg);

        // Non-empty context ("x") MUST fail!
        const nonEmptyCtx = await crypto.subtle.verify(
          { name: "ML-DSA-65", context: new Uint8Array([0x78]) },
          keyRaw,
          sig,
          msg
        );

        return Response.json({
          ok: okRaw && okSpki && !nonEmptyCtx,
          ok_raw: okRaw,
          ok_spki: okSpki,
          non_empty_ctx_rejected: !nonEmptyCtx,
        });
      }

      if (url.pathname === "/verify-cose" && request.method === "POST") {
        const body = await request.json();
        const rawPk = b64ToBytes(body.pk_raw_b64);
        const coseBytes = b64ToBytes(body.cose_sign1_b64);

        const decoded = decodeCborItem(coseBytes, 0);
        if (decoded.offset !== coseBytes.length) {
          throw new Error("trailing bytes in COSE_Sign1");
        }
        if (decoded.value.tag !== 18) {
          throw new Error(`expected COSE tag 18, got ${decoded.value.tag}`);
        }
        const [protectedBytes, _unprotected, payloadBytes, sigBytes] = decoded.value.inner;
        const protMap = decodeCborItem(protectedBytes, 0).value;
        if (protMap.get(1) !== -49) {
          throw new Error(`expected COSE alg -49, got ${protMap.get(1)}`);
        }
        if (protMap.get(16) !== "application/layr0-dlg+cbor") {
          throw new Error(`unexpected COSE typ ${protMap.get(16)}`);
        }

        const sigStructure = encodeCborSig1Structure(
          protectedBytes,
          new Uint8Array(0),
          payloadBytes
        );
        const { keyRaw } = await importMldsa65Public(rawPk, null);
        const ok = await crypto.subtle.verify({ name: "ML-DSA-65" }, keyRaw, sigBytes, sigStructure);
        const badCtx = await crypto.subtle.verify(
          { name: "ML-DSA-65", context: new Uint8Array([0x78]) },
          keyRaw,
          sigBytes,
          sigStructure
        );
        return Response.json({ ok: ok && !badCtx, non_empty_ctx_rejected: !badCtx });
      }

      if (url.pathname === "/verify-httpsig" && request.method === "POST") {
        const body = await request.json();
        const rawPk = b64ToBytes(body.pk_raw_b64);
        const sigBase = buildRfc9421SigBase(
          body.httpsig_method,
          body.httpsig_target_uri,
          body.httpsig_content_digest,
          body.httpsig_date,
          body.httpsig_signature_input,
          "sig2"
        );
        const sigBytes = extractRfc9421SignatureBytes(body.httpsig_signature, "sig2");
        const { keyRaw } = await importMldsa65Public(rawPk, null);
        const ok = await crypto.subtle.verify({ name: "ML-DSA-65" }, keyRaw, sigBytes, sigBase);
        return Response.json({ ok });
      }

      if (url.pathname === "/sign" && request.method === "POST") {
        const msg = new TextEncoder().encode("workerd-to-rust-mldsa65-v2");
        const kp = await crypto.subtle.generateKey({ name: "ML-DSA-65" }, true, [
          "sign",
          "verify",
        ]);
        const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
        const raw = spki.slice(22);
        const sig = new Uint8Array(
          await crypto.subtle.sign({ name: "ML-DSA-65" }, kp.privateKey, msg)
        );
        return Response.json({
          pk_spki_b64: bytesToB64(spki),
          pk_raw_b64: bytesToB64(raw),
          msg_b64: bytesToB64(msg),
          sig_b64: bytesToB64(sig),
          spki_len: spki.length,
          raw_len: raw.length,
          sig_len: sig.length,
        });
      }

      if (url.pathname === "/verify-mm-body-v1" && request.method === "POST") {
        const body = await request.json();
        const failures = [];
        let checked = 0;
        for (const c of body.cases) {
          checked++;
          try {
            const hex = bytesToHex(await computeMmBodyV1(c.leaves));
            if (!c.expected_valid) {
              failures.push(`${c.name}: expected invalid (${c.expected_error_tag}), got ${hex}`);
            } else if (hex !== c.expected_sha256_hex) {
              failures.push(`${c.name}: hash mismatch ${hex} != ${c.expected_sha256_hex}`);
            }
          } catch (err) {
            if (c.expected_valid) {
              failures.push(`${c.name}: unexpected error ${err}`);
            } else if (!c.expected_error_tag) {
              failures.push(`${c.name}: negative case missing expected_error_tag`);
            } else if (err.code !== c.expected_error_tag) {
              failures.push(
                `${c.name}: error code mismatch: got ${err.code || err}, expected ${c.expected_error_tag}`
              );
            }
          }
        }
        return Response.json({ ok: failures.length === 0, checked, failures });
      }

      if (url.pathname === "/verify-subject-decode" && request.method === "POST") {
        const body = await request.json();
        const failures = [];
        let checked = 0;
        for (const c of body.cases) {
          checked++;
          try {
            const decoded = decodeSubjectJs(c.raw);
            if (!c.expected_valid) {
              failures.push(
                `${c.name}: expected invalid (${c.expected_error_tag}), got ${JSON.stringify(decoded)}`
              );
            } else if (decoded !== c.expected_decoded) {
              failures.push(
                `${c.name}: mismatch ${JSON.stringify(decoded)} != ${JSON.stringify(c.expected_decoded)}`
              );
            }
          } catch (err) {
            if (c.expected_valid) {
              failures.push(`${c.name}: unexpected error ${err}`);
            } else if (!c.expected_error_tag) {
              failures.push(`${c.name}: negative case missing expected_error_tag`);
            } else if (err.code !== c.expected_error_tag) {
              failures.push(
                `${c.name}: error code mismatch: got ${err.code || err}, expected ${c.expected_error_tag}`
              );
            }
          }
        }
        return Response.json({ ok: failures.length === 0, checked, failures });
      }

      if (url.pathname === "/verify-mm-proof-v4" && request.method === "POST") {
        const body = await request.json();
        const failures = [];
        let checked = 0;
        for (const fx of body.fixtures) {
          checked++;
          try {
            await verifyMmProofV4Fixture(fx);
            if (!fx.expected_valid) {
              failures.push(
                `${fx.name}: negative fixture unexpectedly verified (expected ${fx.expected_error_tag})`
              );
            }
          } catch (err) {
            if (fx.expected_valid) {
              failures.push(`${fx.name}: valid fixture failed with ${err}`);
            } else if (!fx.expected_error_tag) {
              failures.push(`${fx.name}: negative fixture missing expected_error_tag`);
            } else if (err.code !== fx.expected_error_tag) {
              failures.push(
                `${fx.name}: error code mismatch: got ${err.code || err}, expected ${fx.expected_error_tag}`
              );
            }
          }
        }
        return Response.json({ ok: failures.length === 0, checked, failures });
      }

      if (url.pathname === "/verify-pq-vectors" && request.method === "POST") {
        return Response.json({ ok: true, ...(await verifyVectors(await request.json())) });
      }

      if (url.pathname === "/seal-pq-vector" && request.method === "POST") {
        return Response.json(await sealVector(await request.json()));
      }

      if (url.pathname === "/mint-mlkem768" && request.method === "POST") {
        const { seed, pub } = await mintMlkem768();
        return Response.json({ seed_len: seed.length, pub_b64: bytesToB64(pub) });
      }

      return new Response("not found", { status: 404 });
    } catch (err) {
      return Response.json({ ok: false, error: String(err) }, { status: 500 });
    }
  },
};
