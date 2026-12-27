/**
 * Check that a `POST /wake` came from the relay. The relay sends
 * `X-Layr0-Signature: sha256=<hex>`, an HMAC-SHA256 of the raw body under a shared secret.
 *
 * The signature has no timestamp, so a captured request can be replayed. All that does is make
 * the bot check its inbox. The body is hashed and dropped: nothing in it is parsed or trusted.
 */
import { hmacSha256Verify, utf8 } from "./crypto.ts";
import { readBounded } from "./did-resolver.ts";

export const MIN_SECRET_BYTES = 32;
/** A 64 KiB payload in base64, plus the relay's JSON fields. */
const MAX_BODY_BYTES = 128 * 1024;

export async function isFromRelay(request: Request, secret: string | undefined): Promise<boolean> {
  const key = utf8(secret ?? "");
  if (key.length < MIN_SECRET_BYTES) return false;
  // Exactly 32 bytes of lowercase hex. Any other length or format ends here.
  const header = request.headers.get("x-layr0-signature") ?? "";
  if (header.length !== 71 || !/^sha256=[0-9a-f]{64}$/.test(header)) return false;
  const tag = Uint8Array.from(header.slice(7).match(/../g)!, (h) => Number.parseInt(h, 16));
  const body = await readBounded(request, MAX_BODY_BYTES);
  return body !== null && hmacSha256Verify(key, tag, body);
}
