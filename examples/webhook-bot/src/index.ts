/**
 * The Cloudflare Worker. It answers one route, `POST /wake`, and passes the work to a Durable
 * Object, which holds the sessions and runs the bot.
 */
import { DurableObject } from "cloudflare:workers";
import { Bot, log, type SqlValue, type Store } from "./bot.ts";
import { ConfigError, parseConfig, type Settings } from "./config.ts";
import { reply, type HandlerEnv } from "./handler.ts";
import { isFromRelay } from "./wake.ts";

export interface Env extends Settings, HandlerEnv {
  BOT: DurableObjectNamespace<BotObject>;
}

/** Also finds messages whose webhook never arrived. */
const POLL_MS = 60_000;

const enabled = (env: Env): boolean => env.BOT_ENABLED === "1";
const botObject = (env: Env) => env.BOT.get(env.BOT.idFromName("bot"));

export default {
  async fetch(request, env, ctx): Promise<Response> {
    const isWake = request.method === "POST" && new URL(request.url).pathname === "/wake";
    if (!isWake || !enabled(env)) return new Response("Not found", { status: 404 });
    if (!(await isFromRelay(request, env.WEBHOOK_SECRET))) {
      return new Response("Unauthorized", { status: 401 });
    }
    // Answer now, because the relay waits only 5 seconds. If this work is cut short, the
    // Durable Object's next alarm finishes it.
    ctx.waitUntil(botObject(env).wake());
    return new Response(null, { status: 202 });
  },

  /** Starts the polling alarm after a deploy, and again if it ever stops. */
  async scheduled(_controller, env): Promise<void> {
    if (enabled(env)) await botObject(env).start();
  },
} satisfies ExportedHandler<Env>;

export class BotObject extends DurableObject<Env> {
  private bot: Bot | null = null;

  async wake(): Promise<void> {
    await this.start();
    await this.getBot()?.drain();
  }

  async start(): Promise<void> {
    if (!enabled(this.env) || (await this.ctx.storage.getAlarm()) !== null) return;
    await this.ctx.storage.setAlarm(Date.now() + 1_000);
  }

  override async alarm(): Promise<void> {
    if (!enabled(this.env)) return; // The alarm lapses. The cron trigger starts it again.
    await this.ctx.storage.setAlarm(Date.now() + POLL_MS);
    const bot = this.getBot();
    await bot?.drain();
    await bot?.upkeep();
  }

  private getBot(): Bot | null {
    if (!enabled(this.env)) return null;
    if (this.bot) return this.bot;
    const { sql } = this.ctx.storage;
    const store: Store = {
      run: (query, ...params) => sql.exec<Record<string, SqlValue>>(query, ...params).toArray(),
      transaction: (fn) => this.ctx.storage.transactionSync(fn),
    };
    try {
      this.bot = new Bot({
        config: parseConfig(this.env),
        store,
        answer: (did, message, context) => reply(did, message, { env: this.env, ...context }),
        fetcher: (request) => fetch(request),
        now: () => Date.now(),
      });
    } catch (e) {
      if (!(e instanceof ConfigError)) throw e;
      // Names the setting, never its value.
      console.error(JSON.stringify({ event: "config_invalid", problem: e.message }));
      log("bot_not_started");
    }
    return this.bot;
  }
}
