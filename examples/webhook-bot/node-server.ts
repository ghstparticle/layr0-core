/**
 * The same bot as one Node process, for a server that stays up. Node 24.7 or later, no packages.
 *
 *   node --env-file=.env node-server.ts
 *
 * `.env` takes the names in wrangler.toml.example, both the vars and the secrets. Put a TLS
 * reverse proxy in front and expose only `POST /wake`. Run one copy: the database has one writer.
 */
import { closeSync, openSync } from "node:fs";
import { createServer } from "node:http";
import { Readable } from "node:stream";
import { DatabaseSync } from "node:sqlite";
import { Bot, type SqlValue, type Store } from "./src/bot.ts";
import { parseConfig } from "./src/config.ts";
import { reply, type HandlerEnv } from "./src/handler.ts";
import { isFromRelay } from "./src/wake.ts";

const POLL_MS = 60_000;

export function sqliteStore(file: string): Store {
  // The file holds session keys, so only this user may read it.
  if (file !== ":memory:") closeSync(openSync(file, "a", 0o600));
  const db = new DatabaseSync(file);
  return {
    run: (sql, ...params) => db.prepare(sql).all(...params) as Record<string, SqlValue>[],
    transaction(fn) {
      db.exec("BEGIN IMMEDIATE");
      try {
        const result = fn();
        db.exec("COMMIT");
        return result;
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      }
    },
  };
}

function main(): void {
  const env = process.env;
  if (env["BOT_ENABLED"] !== "1") {
    console.error("The bot is off. Set BOT_ENABLED=1 to start it.");
    process.exit(1);
  }
  const config = parseConfig(env);
  const bot = new Bot({
    config,
    store: sqliteStore(env["BOT_DB"] ?? "bot.sqlite"),
    answer: (did, message, context) => reply(did, message, { env: env as HandlerEnv, ...context }),
    fetcher: (request) => fetch(request),
    now: () => Date.now(),
  });
  const poll = async () => {
    await bot.drain();
    await bot.upkeep();
  };

  createServer(async (incoming, outgoing) => {
    const status = (code: number) => void outgoing.writeHead(code).end();
    if (incoming.method !== "POST" || incoming.url !== "/wake") return status(404);
    const signature = incoming.headers["x-layr0-signature"];
    const request = new Request("http://localhost/wake", {
      method: "POST",
      headers: typeof signature === "string" ? { "x-layr0-signature": signature } : {},
      body: Readable.toWeb(incoming) as unknown as ReadableStream,
      duplex: "half",
    } as RequestInit);
    if (!(await isFromRelay(request, config.webhookSecret).catch(() => false))) return status(401);
    status(202);
    void bot.drain();
  }).listen(Number(env["PORT"] ?? 8787), env["HOST"] ?? "127.0.0.1");

  void poll();
  setInterval(() => void poll(), POLL_MS);
}

if (import.meta.main) main();
