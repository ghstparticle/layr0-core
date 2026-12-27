/**
 * Client for the Layr0 HTTP v2 relay. Each request carries an RFC 9421 signature, `sig2`, made
 * with the bot's ML-DSA-65 key over the method, URL, body digest, date and DID.
 */
import { mldsaSign, sha256, toBase64, utf8, type Identity } from "./crypto.ts";
import type { Fetcher } from "./did-resolver.ts";

const SIGNATURE_TTL_SECS = 300;
const TIMEOUT_MS = 10_000;
const PAGE_LIMIT = 25;
const MAX_ACK_BATCH = 100;

export interface RelayMessage {
  id: number;
  /** The relay checked this DID's signature. The bot checks the message itself. */
  from: string;
  type: string;
  payload: string;
  /** When the relay accepted it, in milliseconds. */
  ts: number;
}

export interface SendBody {
  from: string;
  to: string;
  type: "session_setup" | "message" | "sealed_pq_v1";
  payload: string;
  receiver_index?: number;
}

export interface WebhookStatus {
  registered?: boolean;
  url?: string;
  consecutive_failures?: number;
}

export class RelayError extends Error {
  /** 0 when no usable response arrived. */
  readonly status: number;
  constructor(status: number) {
    super(`relay request failed (${status})`);
    this.status = status;
  }
  get transient(): boolean {
    return this.status === 0 || this.status === 429 || this.status >= 500;
  }
}

async function signedRequest(
  me: Pick<Identity, "did" | "keyId" | "mldsa">,
  method: "GET" | "POST",
  url: string,
  body: string,
  nowMs: number,
): Promise<Request> {
  const target = new URL(url).toString();
  const created = Math.floor(nowMs / 1000);
  const digest = `sha-256=:${toBase64(await sha256(utf8(body)))}:`;
  const date = new Date(created * 1000).toUTCString();
  const params =
    `("@method" "@target-uri" "content-digest" "date" "layr0-did")` +
    `;created=${created};expires=${created + SIGNATURE_TTL_SECS};nonce="${crypto.randomUUID()}"` +
    `;keyid="${me.keyId}";alg="ml-dsa-65"`;
  const base = [
    `"@method": ${method}`,
    `"@target-uri": ${target}`,
    `"content-digest": ${digest}`,
    `"date": ${date}`,
    `"layr0-did": ${me.did}`,
    `"@signature-params": ${params}`,
  ].join("\n");
  const signature = await mldsaSign(me.mldsa.privateKey, utf8(base));
  const headers: Record<string, string> = {
    "layr0-did": me.did,
    "content-digest": digest,
    date,
    "signature-input": `sig2=${params}`,
    signature: `sig2=:${toBase64(signature)}:`,
  };
  if (method === "POST") headers["content-type"] = "application/json";
  return new Request(target, {
    method,
    headers,
    // Following a redirect would send a signed request to another URL.
    redirect: "manual",
    signal: AbortSignal.timeout(TIMEOUT_MS),
    ...(method === "POST" ? { body } : {}),
  });
}

export class RelayClient {
  private readonly origin: string;
  private readonly me: Identity;
  private readonly fetcher: Fetcher;
  private readonly now: () => number;

  constructor(origin: string, me: Identity, fetcher: Fetcher, now: () => number) {
    this.origin = origin;
    this.me = me;
    this.fetcher = fetcher;
    this.now = now;
  }

  /** `limit` and `after_id` keep messages on the relay until they are acknowledged. */
  async list(afterId: number): Promise<{ messages: RelayMessage[]; more: boolean }> {
    const path = `/v2/messages?limit=${PAGE_LIMIT}&after_id=${afterId}`;
    const page = await this.call<{ messages?: unknown; has_more?: unknown }>("GET", path);
    if (!Array.isArray(page.messages)) throw new RelayError(0);
    const messages = page.messages.filter(
      (m): m is RelayMessage =>
        Number.isSafeInteger(m?.id) &&
        typeof m.from === "string" &&
        typeof m.type === "string" &&
        typeof m.payload === "string" &&
        typeof m.ts === "number",
    );
    return { messages, more: page.has_more === true && messages.length > 0 };
  }

  async ack(ids: readonly number[]): Promise<void> {
    for (let i = 0; i < ids.length; i += MAX_ACK_BATCH) {
      const batch = ids.slice(i, i + MAX_ACK_BATCH).map(String);
      await this.call("POST", "/v2/messages/ack-batch", { ids: batch });
    }
  }

  async send(body: SendBody): Promise<void> {
    await this.call("POST", "/v2/send", body);
  }

  webhook(): Promise<WebhookStatus> {
    return this.call("GET", "/v2/webhooks");
  }

  async registerWebhook(url: string, secret: string): Promise<void> {
    await this.call("POST", "/v2/webhooks", { url, secret });
  }

  private async call<T>(method: "GET" | "POST", path: string, body?: object): Promise<T> {
    const text = body ? JSON.stringify(body) : "";
    const request = await signedRequest(this.me, method, this.origin + path, text, this.now());
    try {
      const response = await this.fetcher(request);
      if (response.ok) return (await response.json()) as T;
      await response.body?.cancel();
      throw new RelayError(response.status);
    } catch (e) {
      throw e instanceof RelayError ? e : new RelayError(0);
    }
  }
}
