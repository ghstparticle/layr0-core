/**
 * Fetch and verify a peer's did:webvh log.
 *
 * The host in a DID is chosen by whoever sent the message. So a fetch goes only to a public DNS
 * name, over HTTPS on port 443, follows no redirect, and has a time and size limit.
 *
 * Fetch does not show which address a name resolves to. On Cloudflare, Workers cannot reach
 * your private network this way. On a server inside one, block outbound private addresses too.
 */
import { fromUtf8 } from "./crypto.ts";
import { parseDid, verifyDidLog, type PeerKeys } from "./webvh.ts";

export type Fetcher = (request: Request) => Promise<Response>;

const MAX_LOG_BYTES = 1024 * 1024;
const FETCH_TIMEOUT_MS = 5_000;
const CACHE_TTL_MS = 5 * 60_000;
/** One broken host must not cost a fetch for every message. */
const FAILURE_TTL_MS = 30_000;
const CACHE_MAX = 200;

/** `transient` failures are worth retrying later. The others are about the DID itself. */
export class ResolveError extends Error {
  readonly transient: boolean;
  constructor(message: string, transient: boolean) {
    super(message);
    this.transient = transient;
  }
}

const RESERVED_TLDS = new Set(
  "localhost local internal intranet lan home corp test example invalid onion arpa alt".split(" "),
);

/**
 * True for a public DNS name of two or more labels. No IP address qualifies: IPv6 has colons,
 * and every way to write IPv4 ends in a label that is not an alphabetic TLD.
 */
export function isPublicHostname(host: string): boolean {
  const labels = host.toLowerCase().split(".");
  const tld = labels.at(-1)!;
  return (
    host.length <= 253 &&
    labels.length >= 2 &&
    labels.every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l)) &&
    /^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld) &&
    !RESERVED_TLDS.has(tld)
  );
}

/** With `allowLoopback`, `127.0.0.1` and `localhost` resolve over plain HTTP. For local tests. */
export function didLogUrl(did: string, allowLoopback = false): string {
  const { host, path } = parseDid(did);
  const file = `${path.length > 0 ? path.join("/") : ".well-known"}/did.jsonl`;
  const loopback = /^(127\.0\.0\.1|localhost)(?:%3A(\d{1,5}))?$/i.exec(host);
  if (allowLoopback && loopback) {
    return `http://${loopback[1]}${loopback[2] ? `:${loopback[2]}` : ""}/${file}`;
  }
  if (!isPublicHostname(host)) throw new ResolveError("DID host is not public", false);
  return `https://${host.toLowerCase()}/${file}`;
}

/** Read a body, giving up as soon as it passes the limit. */
export async function readBounded(
  body: Request | Response,
  maxBytes: number,
): Promise<Uint8Array | null> {
  const reader = body.body?.getReader();
  const out = new Uint8Array(maxBytes);
  let size = 0;
  while (reader) {
    const { done, value } = await reader.read();
    if (done) break;
    if (size + value.length > maxBytes) {
      await reader.cancel();
      return null;
    }
    out.set(value, size);
    size += value.length;
  }
  return out.subarray(0, size);
}

export class DidResolver {
  private readonly cache = new Map<string, { at: number; result: PeerKeys | ResolveError }>();
  private readonly fetcher: Fetcher;
  private readonly now: () => number;
  private readonly allowLoopback: boolean;

  constructor(fetcher: Fetcher, now: () => number, allowLoopback = false) {
    this.fetcher = fetcher;
    this.now = now;
    this.allowLoopback = allowLoopback;
  }

  /** `fresh` skips cached keys, for when they fail to verify and may have been rotated. */
  async resolve(did: string, fresh = false): Promise<{ keys: PeerKeys; cached: boolean }> {
    const hit = this.cache.get(did);
    if (hit) {
      const age = this.now() - hit.at;
      if (hit.result instanceof ResolveError) {
        if (age < FAILURE_TTL_MS) throw hit.result;
      } else if (!fresh && age < CACHE_TTL_MS) {
        return { keys: hit.result, cached: true };
      }
    }
    let result: PeerKeys | ResolveError;
    try {
      result = await this.load(did);
    } catch (e) {
      result = e instanceof ResolveError ? e : new ResolveError("DID log did not verify", false);
    }
    this.cache.delete(did);
    this.cache.set(did, { at: this.now(), result });
    if (this.cache.size > CACHE_MAX) this.cache.delete(this.cache.keys().next().value!);
    if (result instanceof ResolveError) throw result;
    return { keys: result, cached: false };
  }

  private async load(did: string): Promise<PeerKeys> {
    const url = didLogUrl(did, this.allowLoopback);
    let raw: Uint8Array | null;
    try {
      const signal = AbortSignal.timeout(FETCH_TIMEOUT_MS);
      const response = await this.fetcher(new Request(url, { redirect: "manual", signal }));
      if (response.status !== 200) {
        await response.body?.cancel();
        const transient = response.status >= 500 || response.status === 429;
        throw new ResolveError("DID log not available", transient);
      }
      raw = await readBounded(response, MAX_LOG_BYTES);
    } catch (e) {
      throw e instanceof ResolveError ? e : new ResolveError("DID log fetch failed", true);
    }
    if (!raw) throw new ResolveError("DID log too large", false);
    return verifyDidLog(did, fromUtf8(raw), Math.floor(this.now() / 1000));
  }
}
