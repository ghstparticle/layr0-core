/**
 * sealed-pq-v1 envelopes: a message that needs no session, so the peer can open it later.
 * Mirrors layr0-core `src/crypto/sealed.rs`.
 *
 * `openSealed` verifies the sender's ML-DSA-65 signature before it uses any private key.
 */
import { decodeMap, encodeMap, type CborValue } from "./cbor.ts";
import { aeadOpen, aeadSeal, TAG_LEN } from "./chacha20poly1305.ts";
import {
  concat,
  generateX25519,
  hkdfSha256,
  MLDSA65_SIG_LEN,
  mldsaSign,
  mldsaVerify,
  MLKEM768_CT_LEN,
  mlkemDecapsulate,
  mlkemEncapsulate,
  randomBytes,
  sha256,
  uint,
  utf8,
  X25519_LEN,
  x25519,
  type Bytes,
  type Identity,
} from "./crypto.ts";

const DEFAULT_TTL_SECS = 7 * 86_400;
const MAX_TTL_SECS = 30 * 86_400;
const MAX_SKEW_SECS = 300;
const MAX_DID_BYTES = 1024;
const DOMAIN = "layr0-sealed-pq-v1";

interface Header {
  senderDid: string;
  recipientDid: string;
  msgId: Bytes;
  iat: number;
  exp: number;
  ephemeral: Bytes;
  mlkemCt: Bytes;
}

export interface SealedEnvelope extends Header {
  ciphertext: Bytes;
  signature: Bytes;
}

const prefixed = (b: Uint8Array): Bytes => concat(uint(4, b.length), b);

/** Checks structure only. Nothing in the result is authenticated until `openSealed` returns. */
export function parseSealed(raw: Uint8Array): SealedEnvelope {
  const map = decodeMap(raw);
  if (map.size !== 10) throw new Error("sealed: wrong number of fields");
  const field = <T extends CborValue>(name: string, ok: (v: CborValue) => v is T): T => {
    const v = map.get(name);
    if (v === undefined || !ok(v)) throw new Error("sealed: missing or invalid field");
    return v;
  };
  const isUint = (v: CborValue): v is number => typeof v === "number";
  const isDid = (v: CborValue): v is string =>
    typeof v === "string" && v !== "" && utf8(v).length <= MAX_DID_BYTES;
  const isBytes = (min: number, max = min) => (v: CborValue): v is Bytes =>
    v instanceof Uint8Array && v.length >= min && v.length <= max;

  if (field("version", isUint) !== 1) throw new Error("sealed: version");
  return {
    senderDid: field("sender_did", isDid),
    recipientDid: field("recipient_did", isDid),
    msgId: field("msg_id", isBytes(16)),
    iat: field("iat", isUint),
    exp: field("exp", isUint),
    ephemeral: field("ephemeral_x25519_pk", isBytes(X25519_LEN)),
    mlkemCt: field("mlkem_ct", isBytes(MLKEM768_CT_LEN)),
    ciphertext: field("ciphertext", isBytes(TAG_LEN, Infinity)),
    signature: field("signature", isBytes(MLDSA65_SIG_LEN)),
  };
}

async function canonicalHeader(h: Header): Promise<Bytes> {
  return concat(
    Uint8Array.of(1),
    prefixed(utf8(h.senderDid)),
    prefixed(utf8(h.recipientDid)),
    h.msgId,
    uint(8, h.iat),
    uint(8, h.exp),
    h.ephemeral,
    await sha256(h.mlkemCt),
  );
}

const aadOf = (canonical: Bytes): Bytes => concat(utf8(`${DOMAIN}-aad\0`), canonical);
const signedBytes = (canonical: Bytes, ciphertext: Bytes): Bytes =>
  concat(utf8(`${DOMAIN}-sig\0`), canonical, prefixed(ciphertext));

async function deriveKey(
  h: Header,
  mlkemSecret: Bytes,
  x25519Secret: Bytes,
  recipient: { x25519: Uint8Array; mlkem768: Uint8Array },
): Promise<{ key: Bytes; nonce: Bytes }> {
  const info = concat(
    utf8(`${DOMAIN}\0`),
    h.ephemeral,
    h.mlkemCt,
    recipient.x25519,
    recipient.mlkem768,
    prefixed(utf8(h.senderDid)),
    prefixed(utf8(h.recipientDid)),
    h.msgId,
    uint(8, h.iat),
    uint(8, h.exp),
  );
  const okm = await hkdfSha256(concat(mlkemSecret, x25519Secret), utf8(DOMAIN), info, 44);
  return { key: okm.slice(0, 32), nonce: okm.slice(32) };
}

/** True if one of the sender's current keys signed this envelope. */
async function verifySealed(
  env: SealedEnvelope,
  senderKeys: readonly Uint8Array[],
): Promise<boolean> {
  const signed = signedBytes(await canonicalHeader(env), env.ciphertext);
  for (const key of senderKeys) {
    if (await mldsaVerify(key, env.signature, signed)) return true;
  }
  return false;
}

/**
 * Check who sent it, who it is for and when it is valid, then decrypt. The caller must also
 * refuse a `msgId` it has already seen from this sender.
 */
export async function openSealed(
  env: SealedEnvelope,
  me: Pick<Identity, "did" | "x25519" | "mlkem">,
  sender: { did: string; mldsa65: readonly Uint8Array[] },
  nowSecs: number,
): Promise<Bytes> {
  if (env.senderDid !== sender.did) throw new Error("sealed: sender");
  if (env.recipientDid !== me.did) throw new Error("sealed: recipient");
  if (env.exp <= env.iat || env.exp - env.iat > MAX_TTL_SECS) throw new Error("sealed: lifetime");
  if (env.iat > nowSecs + MAX_SKEW_SECS) throw new Error("sealed: not yet valid");
  if (nowSecs > env.exp) throw new Error("sealed: expired");
  if (!(await verifySealed(env, sender.mldsa65))) throw new Error("sealed: signature");

  const { key, nonce } = await deriveKey(
    env,
    await mlkemDecapsulate(me.mlkem.privateKey, env.mlkemCt),
    await x25519(me.x25519.privateKey, env.ephemeral),
    { x25519: me.x25519.publicKey, mlkem768: me.mlkem.publicKey },
  );
  return aeadOpen(key, nonce, aadOf(await canonicalHeader(env)), env.ciphertext);
}

export async function sealTo(
  me: Pick<Identity, "did" | "mldsa">,
  recipient: { did: string; x25519: Uint8Array; mlkem768: Uint8Array },
  plaintext: Uint8Array,
  nowSecs: number,
): Promise<Bytes> {
  const ephemeral = await generateX25519();
  const kem = await mlkemEncapsulate(recipient.mlkem768);
  const header: Header = {
    senderDid: me.did,
    recipientDid: recipient.did,
    msgId: randomBytes(16),
    iat: nowSecs,
    exp: nowSecs + DEFAULT_TTL_SECS,
    ephemeral: ephemeral.publicKey,
    mlkemCt: kem.ciphertext,
  };
  const shared = await x25519(ephemeral.privateKey, recipient.x25519);
  const { key, nonce } = await deriveKey(header, kem.secret, shared, recipient);
  const canonical = await canonicalHeader(header);
  const ciphertext = aeadSeal(key, nonce, aadOf(canonical), plaintext);
  return encodeMap([
    ["version", 1],
    ["sender_did", header.senderDid],
    ["recipient_did", header.recipientDid],
    ["msg_id", header.msgId],
    ["iat", header.iat],
    ["exp", header.exp],
    ["ephemeral_x25519_pk", header.ephemeral],
    ["mlkem_ct", header.mlkemCt],
    ["ciphertext", ciphertext],
    ["signature", await mldsaSign(me.mldsa.privateKey, signedBytes(canonical, ciphertext))],
  ]);
}
