/** Settings from environment variables. Anything missing or invalid stops the bot. */
import { utf8 } from "./crypto.ts";
import { parseDid } from "./webvh.ts";
import { MIN_SECRET_BYTES } from "./wake.ts";

/** Plain values only, so the same names work outside Workers. */
export interface Settings {
  BOT_ENABLED?: string;
  BOT_DID?: string;
  WAKE_URL?: string;
  RELAY_URL?: string;
  ALLOWED_PEERS?: string;
  PEER_HOURLY_LIMIT?: string;
  DAILY_LIMIT?: string;
  MAX_MESSAGE_BYTES?: string;
  ALLOW_INSECURE_LOCAL?: string;
  BOT_MLDSA65_SEED?: string;
  BOT_X25519_KEY?: string;
  BOT_MLKEM768_SEED?: string;
  WEBHOOK_SECRET?: string;
}

export interface Config {
  did: string;
  seeds: { mldsa65: string; x25519: string; mlkem768: string };
  relayUrl: string;
  /** Empty when the bot should only poll. */
  wakeUrl: string;
  webhookSecret: string;
  allows: (did: string) => boolean;
  peerHourlyLimit: number;
  dailyLimit: number;
  maxMessageBytes: number;
  allowLoopback: boolean;
}

/** Names the setting at fault. Never includes its value, which may be a secret. */
export class ConfigError extends Error {}

export function parseConfig(s: Settings): Config {
  const need = (name: keyof Settings): string => {
    const value = s[name]?.trim();
    if (!value) throw new ConfigError(`${name} is not set`);
    return value;
  };
  const count = (name: keyof Settings, max: number): number => {
    const text = need(name);
    const n = Number(text);
    if (!/^\d+$/.test(text) || n < 1 || n > max) {
      throw new ConfigError(`${name} must be a whole number from 1 to ${max}`);
    }
    return n;
  };
  const allowLoopback = s.ALLOW_INSECURE_LOCAL === "1";
  const url = (name: keyof Settings): URL => {
    let u: URL;
    try {
      u = new URL(need(name));
    } catch {
      throw new ConfigError(`${name} is not a URL`);
    }
    const local = allowLoopback && ["127.0.0.1", "localhost"].includes(u.hostname);
    if (u.protocol !== "https:" && !local) throw new ConfigError(`${name} must use https://`);
    return u;
  };
  const checkDid = (name: keyof Settings, did: string): string => {
    try {
      parseDid(did);
    } catch {
      throw new ConfigError(`${name} must hold did:webvh DIDs`);
    }
    return did;
  };

  const webhookSecret = need("WEBHOOK_SECRET");
  if (utf8(webhookSecret).length < MIN_SECRET_BYTES) {
    throw new ConfigError(`WEBHOOK_SECRET must be at least ${MIN_SECRET_BYTES} bytes`);
  }
  // Empty means nobody. Only a lone "*" means everybody.
  const peers = (s.ALLOWED_PEERS ?? "").split(/[\s,]+/).filter(Boolean);
  const everyone = peers.length === 1 && peers[0] === "*";
  const allowed = new Set(everyone ? [] : peers.map((p) => checkDid("ALLOWED_PEERS", p)));

  return {
    did: checkDid("BOT_DID", need("BOT_DID")),
    seeds: {
      mldsa65: need("BOT_MLDSA65_SEED"),
      x25519: need("BOT_X25519_KEY"),
      mlkem768: need("BOT_MLKEM768_SEED"),
    },
    relayUrl: url("RELAY_URL").origin,
    wakeUrl: s.WAKE_URL?.trim() ? url("WAKE_URL").toString() : "",
    webhookSecret,
    allows: (did) => everyone || allowed.has(did),
    peerHourlyLimit: count("PEER_HOURLY_LIMIT", 10_000),
    dailyLimit: count("DAILY_LIMIT", 1_000_000),
    maxMessageBytes: count("MAX_MESSAGE_BYTES", 32_768),
    allowLoopback,
  };
}
