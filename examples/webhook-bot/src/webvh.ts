/**
 * Verify a did:webvh v1.0 log and return the DID's current public keys. Any doubt is an error.
 * Follows layr0-sdk `sdk/src/webvh/resolve.rs`.
 *
 * Log entries are signed with Ed25519 update keys, as the did:webvh specification requires. The
 * ML-DSA-65 keys that sign Layr0 messages are inside the log. Logs that use witnesses are
 * refused, because this resolver does not fetch witness proofs.
 */
import {
  base58Decode,
  concat,
  ed25519Verify,
  MLDSA65_PK_LEN,
  MLKEM768_EK_LEN,
  multihash,
  sha256,
  utf8,
  X25519_LEN,
  type Bytes,
} from "./crypto.ts";

const MAX_ENTRIES = 100;
const MAX_KEYS_PER_RELATIONSHIP = 16;
const MAX_DEPTH = 64;
const MAX_FUTURE_SKEW_SECS = 300;
const METHOD = "did:webvh:1.0";

type Json = null | boolean | number | string | Json[] | JsonObject;
type JsonObject = { [key: string]: Json };

function assert(ok: boolean, what: string): asserts ok {
  if (!ok) throw new Error(`did:webvh: ${what}`);
}

const isObject = (v: Json | undefined): v is JsonObject =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const isStrings = (v: Json | undefined): v is string[] =>
  Array.isArray(v) && v.every((x) => typeof x === "string");

// --- JSON ----------------------------------------------------------------------

/** JSON.parse keeps the last of two equal keys. Another verifier may keep the first. */
export function parseJson(text: string): Json {
  const value = JSON.parse(text) as Json;
  // The text is valid JSON, so these tokens are enough to follow its structure.
  const open: (Set<string> | null)[] = [];
  const tokens = text.match(/"(?:[^"\\]|\\.)*"|[{}[\]:]/g) ?? [];
  tokens.forEach((token, i) => {
    if (token === "{") open.push(new Set());
    else if (token === "[") open.push(null);
    else if (token === "}" || token === "]") open.pop();
    else if (token !== ":" && tokens[i + 1] === ":") {
      const key = JSON.parse(token) as string;
      const keys = open.at(-1)!;
      assert(!keys!.has(key), "duplicate JSON key");
      keys!.add(key);
    }
  });
  return value;
}

/** RFC 8785 canonical JSON. */
export function canonicalize(v: Json, depth = 0): string {
  assert(depth <= MAX_DEPTH, "JSON nested too deeply");
  if (typeof v === "string") {
    assert(!/\p{Surrogate}/u.test(v), "unpaired surrogate");
    return JSON.stringify(v);
  }
  if (typeof v === "number") {
    assert(Number.isFinite(v), "number out of range");
    return JSON.stringify(v);
  }
  if (v === null || typeof v === "boolean") return String(v);
  if (Array.isArray(v)) return `[${v.map((x) => canonicalize(x, depth + 1)).join(",")}]`;
  // The default sort compares UTF-16 code units, which is what RFC 8785 asks for.
  const members = Object.keys(v)
    .sort()
    .map((k) => `${canonicalize(k)}:${canonicalize(v[k]!, depth + 1)}`);
  return `{${members.join(",")}}`;
}

export const entryHash = (entry: Json): Promise<string> => multihash(utf8(canonicalize(entry)));

function replaceStrings(v: Json, from: string, to: string): Json {
  if (typeof v === "string") return v.replaceAll(from, to);
  if (Array.isArray(v)) return v.map((x) => replaceStrings(x, from, to));
  if (!isObject(v)) return v;
  return Object.fromEntries(
    Object.entries(v).map(([k, x]) => [k.replaceAll(from, to), replaceStrings(x, from, to)]),
  );
}

// --- DIDs, times and keys --------------------------------------------------------

export interface WebvhDid {
  scid: string;
  /** Still percent-encoded, so a port appears as `%3A`. */
  host: string;
  path: string[];
}

function assertMultihash(s: string): void {
  assert(s.length <= 64, "multihash too long");
  const raw = base58Decode(s);
  assert(raw.length === 34 && raw[0] === 0x12 && raw[1] === 0x20, "not a sha2-256 multihash");
}

export function parseDid(did: string): WebvhDid {
  assert(did.length <= 1024 && did.startsWith("did:webvh:"), "not a did:webvh DID");
  const [scid = "", host = "", ...path] = did.split(":").slice(2);
  assertMultihash(scid);
  assert(/^[A-Za-z0-9.%-]+$/.test(host) && !host.includes(".."), "bad host");
  assert(path.every((s) => /^[A-Za-z0-9._-]+$/.test(s) && !/^\.+$/.test(s)), "bad path");
  return { scid, host, path };
}

function parseUtc(s: Json | undefined): number {
  assert(typeof s === "string", "versionTime missing");
  const m = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(?:Z|\+00:00)$/.exec(s);
  assert(m !== null, "versionTime must be UTC");
  const ms = Date.parse(`${m[1]}Z`);
  // Date.parse may accept a day such as 30 February and roll it over.
  assert(!Number.isNaN(ms) && new Date(ms).toISOString().startsWith(m[1]!), "bad versionTime");
  return ms / 1000;
}

const MULTICODECS = {
  ed25519: { prefix: [0xed, 0x01], length: 32 },
  x25519: { prefix: [0xec, 0x01], length: X25519_LEN },
  mldsa65: { prefix: [0x91, 0x24], length: MLDSA65_PK_LEN },
  // 0x120e, the code layr0-core writes.
  mlkem768: { prefix: [0x8e, 0x24], length: MLKEM768_EK_LEN },
} as const;
type KeyType = keyof typeof MULTICODECS;

function decodeMultikey(multibase: string): { type: KeyType; key: Bytes } {
  assert(multibase.startsWith("z"), "key is not base58btc");
  const raw = base58Decode(multibase.slice(1));
  for (const [type, { prefix, length }] of Object.entries(MULTICODECS)) {
    if (raw[0] === prefix[0] && raw[1] === prefix[1]) {
      assert(raw.length === length + 2, "bad key length");
      return { type: type as KeyType, key: raw.slice(2) };
    }
  }
  throw new Error("did:webvh: unsupported key type");
}

/** The keys in one section of the document. A reference that does not resolve is an error. */
function documentKeys(doc: JsonObject, section: string): { type: KeyType; key: Bytes }[] {
  const absolute = (id: string) => (id.startsWith("#") ? `${String(doc["id"])}${id}` : id);
  const methods = new Map<string, string>();
  const listed = doc["verificationMethod"] ?? [];
  assert(Array.isArray(listed), "verificationMethod is not a list");
  for (const m of listed) {
    if (!isObject(m)) continue;
    const { id, publicKeyMultibase: key } = m;
    if (typeof id === "string" && typeof key === "string") methods.set(absolute(id), key);
  }
  const entries = doc[section] ?? [];
  assert(Array.isArray(entries), `${section} is not a list`);
  assert(entries.length <= MAX_KEYS_PER_RELATIONSHIP, `too many ${section} keys`);
  return entries.map((entry) => {
    const key =
      typeof entry === "string"
        ? methods.get(absolute(entry))
        : isObject(entry)
          ? entry["publicKeyMultibase"]
          : undefined;
    assert(typeof key === "string", `unresolved ${section} key`);
    return decodeMultikey(key);
  });
}

// --- Log verification --------------------------------------------------------------

/** Check one eddsa-jcs-2022 proof and return the multikey that made it. */
async function verifyProof(document: Json, proof: Json): Promise<string> {
  assert(isObject(proof), "proof is not an object");
  const { proofValue, ...options } = proof;
  assert(options["type"] === "DataIntegrityProof", "proof type");
  assert(options["cryptosuite"] === "eddsa-jcs-2022", "proof cryptosuite");
  assert(options["proofPurpose"] === "assertionMethod", "proof purpose");
  const method = options["verificationMethod"];
  assert(typeof method === "string", "proof has no verificationMethod");
  const [multikey = "", fragment = multikey] = method.replace(/^did:key:/, "").split("#");
  assert(fragment === multikey, "proof key fragment");
  const { type, key } = decodeMultikey(multikey);
  assert(type === "ed25519", "update key is not Ed25519");
  assert(typeof proofValue === "string" && proofValue.startsWith("z"), "proofValue");
  const signed = concat(
    await sha256(utf8(canonicalize(options))),
    await sha256(utf8(canonicalize(document))),
  );
  const signature = base58Decode(proofValue.slice(1));
  assert(await ed25519Verify(key, signature, signed), "bad proof signature");
  return multikey;
}

/** A peer's current keys. */
export interface PeerKeys {
  did: string;
  mldsa65: readonly Bytes[];
  x25519: Bytes;
  mlkem768: Bytes | null;
}

/** Verify every entry of `did.jsonl`, then read the keys from the last one. */
export async function verifyDidLog(did: string, jsonl: string, nowSecs: number): Promise<PeerKeys> {
  const { scid } = parseDid(did);
  const lines = jsonl.split("\n").filter((l) => l.trim() !== "");
  assert(lines.length > 0 && lines.length <= MAX_ENTRIES, "number of entries");

  let previous: { versionId: string; time: number; id: Json } | null = null;
  let committed: string[] = [];
  let portable = false;
  let latest: JsonObject = {};
  const usedKeys = new Set<string>();

  for (const [i, line] of lines.entries()) {
    const parsed = parseJson(line);
    assert(isObject(parsed), "entry is not an object");
    const { proof, ...entry } = parsed;
    const { versionId, versionTime, parameters, state } = entry;
    assert(isObject(parameters) && isObject(state), "entry has no parameters or state");

    // Method, and the SCID that ties the DID to its first entry.
    if (i === 0) {
      assert(parameters["method"] === METHOD, "unsupported method version");
      assert(parameters["scid"] === scid, "SCID mismatch");
      portable = parameters["portable"] === true;
      const template = replaceStrings({ ...entry, versionId: "{SCID}" }, scid, "{SCID}");
      assert((await entryHash(template)) === scid, "SCID does not match the first entry");
    } else {
      assert((parameters["method"] ?? METHOD) === METHOD, "unsupported method version");
    }

    // Each entry's hash covers the previous entry's versionId, so the chain cannot be edited.
    const hashed = await entryHash({ ...entry, versionId: previous?.versionId ?? scid });
    assert(versionId === `${i + 1}-${hashed}`, "broken entry hash chain");

    const time = parseUtc(versionTime);
    assert(time <= nowSecs + MAX_FUTURE_SKEW_SECS, "entry is from the future");
    assert(previous === null || time > previous.time, "entry times do not increase");

    const id = state["id"];
    assert(typeof id === "string" && parseDid(id).scid === scid, "SCID changed");
    assert(previous === null || id === previous.id || portable, "DID moved but is not portable");

    // Pre-rotation: each entry reveals update keys that the entry before it committed to.
    const updateKeys = parameters["updateKeys"];
    assert(isStrings(updateKeys) && updateKeys.length > 0, "updateKeys missing");
    for (const key of updateKeys) {
      assert(!usedKeys.has(key), "update key used twice");
      usedKeys.add(key);
      assert(i === 0 || committed.includes(await multihash(utf8(key))), "update key not committed");
    }
    const deactivated = parameters["deactivated"] === true;
    const next = parameters["nextKeyHashes"] ?? [];
    assert(isStrings(next) && (deactivated || next.length > 0), "nextKeyHashes missing");
    committed = next;

    assert(Array.isArray(proof) && proof.length > 0, "entry has no proof");
    const signers = await Promise.all(proof.map((p) => verifyProof(entry, p)));
    assert(signers.some((s) => updateKeys.includes(s)), "not signed by an update key");

    const witness = parameters["witness"] ?? {};
    assert(isObject(witness) && Object.keys(witness).length === 0, "witnesses are not supported");
    // Also refuses any entry after a deactivation.
    assert(!deactivated, "DID is deactivated");

    previous = { versionId, time, id };
    latest = state;
  }

  assert(latest["id"] === did, "DID has moved");
  const signing = documentKeys(latest, "assertionMethod");
  assert(signing.every((k) => k.type === "mldsa65" || k.type === "ed25519"), "not a signing key");
  const mldsa65 = signing.filter((k) => k.type === "mldsa65").map((k) => k.key);
  const agreement = documentKeys(latest, "keyAgreement");
  const x25519 = agreement.find((k) => k.type === "x25519")?.key;
  const mlkem768 = agreement.find((k) => k.type === "mlkem768")?.key ?? null;
  assert(mldsa65.length > 0 && x25519 !== undefined, "document lacks Layr0 keys");
  return { did, mldsa65, x25519, mlkem768 };
}
