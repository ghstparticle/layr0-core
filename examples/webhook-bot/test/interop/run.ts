/**
 * The released `layr0` CLI talks to this bot in workerd, through this repository's own Rust
 * relay, with a bot identity made by the Rust mint example. Everything stays on 127.0.0.1.
 *
 *   cargo build -p layr0-relay && cargo build -p layr0-sdk --example mint_workerd_webvh
 *   LAYR0_BIN=$(command -v layr0) bun run interop
 *
 * It takes about four minutes, because it waits for a real rekey and a real session expiry.
 *
 * A small proxy sits in front of the relay. It serves the DID logs, notes the kind of each
 * packet, and calls `/wake` as the managed relay does, which the self-hosted relay does not.
 */
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseConfig } from "../../src/config.ts";

const HERE = `${import.meta.dirname}/../..`;
const TARGET = process.env["CARGO_TARGET_DIR"] ?? `${HERE}/../../target`;
const CLI = process.env["LAYR0_BIN"] ?? "layr0";
const [PROXY, RELAY, WORKER] = [18_810, 18_811, 18_812];
const ORIGIN = `http://127.0.0.1:${PROXY}`;
const HOST = `127.0.0.1%3A${PROXY}`;

const dir = mkdtempSync(join(tmpdir(), "layr0-bot-"));
const children: ChildProcess[] = [];
const start = Date.now();
const say = (line: string) =>
  console.log(`${((Date.now() - start) / 1000).toFixed(1).padStart(6)}s  ${line}`);
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
async function until(what: string, ms: number, done: () => unknown): Promise<void> {
  for (const end = Date.now() + ms; !(await done()); await sleep(100)) {
    if (Date.now() > end) throw new Error(`timed out: ${what}`);
  }
}
let failures = 0;
function check(what: string, ok: boolean, detail = ""): void {
  if (!ok) failures++;
  say(`${ok ? "PASS" : "FAIL"}  ${what}${ok || !detail ? "" : `: ${detail}`}`);
}

// --- The proxy: DID host, packet log and webhook ----------------------------------------

const logs = new Map<string, string>(); // URL path -> did.jsonl
const frames: { from: string; kind: string; nonce: string; at: number }[] = [];
const refused: string[] = [];
const secret = randomBytes(32).toString("hex");
let botDid = "";
let webhook = true;

function kindOf(type: string, b: Buffer): string {
  if (type === "sealed_pq_v1") return "sealed";
  if (b[0] === 0x07) return b.readUInt32BE(4) === 0 ? "init" : "rekey";
  return b[0] === 0x08 ? "response" : "data";
}

const wake = (body: string, signature?: string) =>
  fetch(`http://127.0.0.1:${WORKER}/wake`, {
    method: "POST",
    body,
    headers: {
      "x-layr0-signature":
        signature ?? `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`,
    },
  });

const proxy = createServer(async (request, response) => {
  try {
    const log = logs.get(request.url!);
    if (log) return void response.end(log);
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk as Buffer);
    const body = Buffer.concat(chunks);
    const { host: _host, connection: _connection, ...headers } = request.headers;
    const answer = await fetch(`http://127.0.0.1:${RELAY}${request.url}`, {
      method: request.method!,
      headers: headers as Record<string, string>,
      ...(body.length > 0 ? { body } : {}),
    });
    const text = await answer.text();
    if (!answer.ok) refused.push(`${answer.status} ${request.method} ${request.url} ${text}`);
    response.writeHead(answer.status, { "content-type": "application/json" }).end(text);
    if (answer.ok && request.url === "/v2/send") {
      const sent = JSON.parse(body.toString());
      const raw = Buffer.from(sent.payload, "base64");
      const from = sent.from === botDid ? "bot" : "cli";
      const kind = kindOf(sent.type, raw);
      // Receiver index and counter: one session never uses the same pair twice.
      frames.push({ from, kind, nonce: raw.subarray(2, 14).toString("hex"), at: Date.now() });
      if (sent.to === botDid && webhook) await wake(JSON.stringify({ event: "message" }));
    }
  } catch (e) {
    refused.push(String(e));
    response.destroy();
  }
});

// --- Processes ------------------------------------------------------------------------------

function run(command: string, args: string[], env: NodeJS.ProcessEnv = {}) {
  const child = spawn(command, args, { cwd: HERE, env: { ...process.env, ...env } });
  children.push(child);
  const out = { text: "" };
  child.stdout.on("data", (d) => (out.text += d));
  child.stderr.on("data", (d) => (out.text += d));
  return { child, out };
}

/** Set up the bot as docs/adapters/webhook-bot.md describes, and return its secrets. */
function mintBot(): Record<string, string> {
  const seed = join(dir, "mlkem768.seed");
  const minted = join(dir, "minted");
  const mlkem = execFileSync("node", [`${HERE}/scripts/generate-mlkem.mjs`, seed]).toString().trim();
  const time = `${new Date(Date.now() - 1_000).toISOString().slice(0, 19)}Z`;
  execFileSync(`${TARGET}/debug/examples/mint_workerd_webvh`, [
    "--host", HOST, "--path", "dids/{SCID}", "--mlkem768-pub-b64", mlkem,
    "--version-time", time, "--out-dir", minted,
  ]);
  const keys = JSON.parse(readFileSync(join(minted, "private.json"), "utf8"));
  botDid = keys.did;
  serve(botDid, join(minted, "did.jsonl"));
  return {
    BOT_MLDSA65_SEED: keys.mldsa65_seed_b64,
    BOT_X25519_KEY: keys.x25519_scalar_b64,
    BOT_MLKEM768_SEED: readFileSync(seed, "utf8"),
    WEBHOOK_SECRET: secret,
  };
}

const serve = (did: string, file: string) =>
  logs.set(`/${did.split(":").slice(4).join("/")}/did.jsonl`, readFileSync(file, "utf8"));

/** The shipped wrangler.toml.example, with only the settings that a local run needs. */
async function startWorker(secrets: Record<string, string>, vars: Record<string, string>) {
  const config = join(dir, "wrangler.toml");
  let toml = readFileSync(`${HERE}/wrangler.toml.example`, "utf8");
  toml = toml.replace('main = "src/index.ts"', `main = ${JSON.stringify(`${HERE}/src/index.ts`)}`);
  toml = toml.replace(/\[\[routes\]\]\npattern.*\ncustom_domain.*\n/, "");
  for (const [name, value] of Object.entries(vars)) {
    const line = new RegExp(`^${name} = .*$`, "m");
    const next = `${name} = ${JSON.stringify(value)}`;
    toml = line.test(toml) ? toml.replace(line, next) : toml.replace("[vars]", `[vars]\n${next}`);
  }
  writeFileSync(config, toml);
  writeFileSync(
    join(dir, ".dev.vars"),
    Object.entries(secrets).map(([k, v]) => `${k}="${v}"\n`).join(""),
    { mode: 0o600 },
  );
  parseConfig({ ...secrets, ...vars, PEER_HOURLY_LIMIT: "1", DAILY_LIMIT: "1", MAX_MESSAGE_BYTES: "1" });
  const args = ["dev", "--local", "--config", config, "--ip", "127.0.0.1", "--port", String(WORKER)];
  const worker = run(`${HERE}/node_modules/.bin/wrangler`, args, { WRANGLER_SEND_METRICS: "false" });
  await until("wrangler dev", 60_000, () =>
    fetch(`http://127.0.0.1:${WORKER}/`).then((r) => r.status === 404, () => false),
  ).catch((e) => {
    console.error(worker.out.text);
    throw e;
  });
  return worker;
}

class Cli {
  readonly state: string;
  readonly env: NodeJS.ProcessEnv;
  did = "";

  constructor(name: string) {
    this.state = join(dir, name);
    mkdirSync(this.state, { mode: 0o700 });
    this.env = {
      LAYR0_SKIP_KEYCHAIN: "1",
      LAYR0_STATE_DIR: this.state,
      LAYR0_AGENT_SOCKET: join(this.state, "agent.sock"),
    };
  }

  async start(): Promise<void> {
    const state = ["--state-dir", this.state];
    execFileSync(
      CLI,
      ["init", ...state, "--host", HOST, "--scid-path", "--accept-weak-custody"],
      { env: { ...process.env, ...this.env }, stdio: "ignore" },
    );
    const log = readFileSync(join(this.state, "did.jsonl"), "utf8");
    this.did = JSON.parse(log.trim().split("\n").at(-1)!).state.id;
    serve(this.did, join(this.state, "did.jsonl"));
    run(
      CLI,
      ["agent", ...state, "--accept-weak-custody", "--allow-insecure-local-relay", "--relay-url", ORIGIN],
      this.env,
    );
    await sleep(2_000);
  }

  /** `layr0 ask`. Returns its exit code, its output and the packets that crossed the relay. */
  async ask(message: string, ...options: string[]) {
    const from = frames.length;
    const args = ["ask", "--state-dir", this.state, "--allow-insecure-local-did", ...options, botDid, message];
    const { child, out } = run(CLI, args, this.env);
    const code = await new Promise<number | null>((resolve) => child.on("close", resolve));
    const packets = frames.slice(from).map((f) => `${f.from} ${f.kind}`);
    say(`layr0 ask ${options.join(" ")}: exit ${code}; ${packets.join(", ")}`);
    return { code, text: out.text, packets };
  }
}

// --- The scenario ---------------------------------------------------------------------------

const answered = (r: { code: number | null; text: string }, message: string) =>
  r.code === 0 && r.text.includes(`You said: ${message}`);

try {
  await new Promise<void>((resolve) => proxy.listen(PROXY, "127.0.0.1", resolve));
  run(`${TARGET}/debug/layr0-relay`, [
    "--bind", `127.0.0.1:${RELAY}`, "--db", ":memory:", "--public-url", ORIGIN,
    "--allow-insecure-local-did",
  ]);
  await until("layr0-relay", 10_000, () =>
    fetch(`http://127.0.0.1:${RELAY}/health`).then((r) => r.ok, () => false),
  );
  const secrets = mintBot();
  const [alice, stranger] = [new Cli("alice"), new Cli("stranger")];
  await alice.start();
  await stranger.start();
  const vars = {
    BOT_DID: botDid, RELAY_URL: ORIGIN, WAKE_URL: "", ALLOWED_PEERS: alice.did,
    ALLOW_INSECURE_LOCAL: "1",
  };

  const off = await startWorker(secrets, vars);
  check("with BOT_ENABLED left at 0, a correctly signed /wake gets 404", (await wake("{}")).status === 404);
  off.child.kill();
  await until("the worker to stop", 10_000, () =>
    fetch(`http://127.0.0.1:${WORKER}/`).then(() => false, () => true),
  );

  const worker = await startWorker(secrets, { ...vars, BOT_ENABLED: "1" });
  check("a signed /wake gets 202", (await wake("{}")).status === 202);
  check("an unsigned /wake gets 401", (await wake("{}", "")).status === 401);
  check("a wrong signature gets 401", (await wake("{}", `sha256=${"0".repeat(64)}`)).status === 401);

  const first = await alice.ask("walrus one");
  const firstAt = Date.now();
  check("layr0 ask is answered over Wire v2", answered(first, "walrus one"), first.text);
  check(
    "the packets were 0x07, 0x08, 0x06, 0x06",
    first.packets.join() === "cli init,bot response,cli data,bot data",
    first.packets.join(),
  );
  const sealed = await alice.ask("walrus two", "--sealed");
  check("layr0 ask --sealed gets a sealed answer", answered(sealed, "walrus two"), sealed.text);
  check("both packets were sealed-pq-v1", sealed.packets.join() === "cli sealed,bot sealed");

  const denied = await stranger.ask("walrus three", "--sealed", "--timeout", "8");
  check("a peer that is not on the allowlist gets no answer", denied.code === 3 && !denied.packets.some((p) => p.startsWith("bot")), denied.text);

  webhook = false;
  const polled = await alice.ask("walrus four", "--timeout", "75");
  check("without the webhook, polling finds the message", answered(polled, "walrus four"), polled.text);
  webhook = true;

  // `layr0 ask` reuses a session only if it carried a reply in the last 30 s, so keep talking.
  say("waiting for the CLI to rekey, about 120 s after the first handshake");
  const lastIndex = () => frames.findLast((f) => f.from === "cli" && f.kind === "data")!.nonce.slice(0, 8);
  while (!frames.some((f) => f.kind === "rekey")) {
    if (Date.now() - firstAt > 150_000) throw new Error("the CLI did not rekey");
    await alice.ask("still there?");
    await sleep(10_000);
  }
  const before = lastIndex();
  await sleep(10_000);
  const later = await alice.ask("walrus five");
  check("the first message, 10 s or more after the rekey, is answered", answered(later, "walrus five"), later.text);
  check(
    "it used the rekeyed session",
    later.packets.join() === "cli data,bot data" && lastIndex() !== before,
    later.packets.join(),
  );

  await sleep(Math.max(0, firstAt + 190_000 - Date.now()));
  const expired = await alice.ask("walrus six");
  check("after the 180 s session lifetime, layr0 ask still works", answered(expired, "walrus six"), expired.text);

  const nonces = frames.filter((f) => f.kind === "data" && f.from === "bot").map((f) => f.nonce);
  check("the bot never used a session counter twice", nonces.length >= 3 && new Set(nonces).size === nonces.length);
  check("the Rust relay accepted every signed request", refused.length === 0, refused.join("\n"));
  const shown = worker.out.text;
  const leaks = ["walrus", "You said", alice.did, ...Object.values(secrets)].filter((s) => shown.includes(s));
  check("the Worker logged no text, peer DID or secret", shown.includes("peer_not_allowed") && leaks.length === 0);
} catch (e) {
  failures++;
  say(`ERROR ${String(e)}`);
} finally {
  for (const child of children) child.kill();
  proxy.close();
  proxy.closeAllConnections();
  await sleep(1_000);
  rmSync(dir, { recursive: true, force: true });
}
console.log(failures === 0 ? "\nInterop passed." : `\n${failures} failed.`);
process.exit(failures === 0 ? 0 : 1);
