import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { newSeeds } from "./helpers.ts";

const PORT = "18820";
const SECRET = "n".repeat(32);

function serve(env: NodeJS.ProcessEnv) {
  const seeds = newSeeds();
  return spawn(process.execPath, [`${import.meta.dirname}/../node-server.ts`], {
    env: {
      PATH: process.env["PATH"],
      PORT,
      BOT_DID: "did:webvh:QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG:example.net:bot",
      BOT_MLDSA65_SEED: seeds.mldsa65,
      BOT_X25519_KEY: seeds.x25519,
      BOT_MLKEM768_SEED: seeds.mlkem768,
      WEBHOOK_SECRET: SECRET,
      RELAY_URL: "http://127.0.0.1:9", // Nothing listens here, so the test stays offline.
      ALLOW_INSECURE_LOCAL: "1",
      PEER_HOURLY_LIMIT: "1",
      DAILY_LIMIT: "1",
      MAX_MESSAGE_BYTES: "1",
      ...env,
    },
  });
}

test("node server: stays off without BOT_ENABLED=1", async () => {
  const code = await new Promise((resolve) => serve({}).on("exit", resolve));
  assert.equal(code, 1);
});

test("node server: answers only a signed POST /wake", async () => {
  const dir = mkdtempSync(join(tmpdir(), "layr0-node-"));
  const db = join(dir, "bot.sqlite");
  const server = serve({ BOT_ENABLED: "1", BOT_DB: db });
  try {
    const call = (path: string, init?: RequestInit) =>
      fetch(`http://127.0.0.1:${PORT}${path}`, init).then((r) => r.status);
    for (let i = 0; (await call("/").catch(() => 0)) !== 404; i++) {
      assert.ok(i < 100, "server did not start");
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    const mac = createHmac("sha256", SECRET).update("{}").digest("hex");
    const post = (signature?: string) =>
      call("/wake", {
        method: "POST",
        body: "{}",
        headers: signature ? { "x-layr0-signature": signature } : {},
      });
    assert.equal(await post(`sha256=${mac}`), 202);
    assert.equal(await post(), 401);
    assert.equal(await post(`sha256=${"0".repeat(64)}`), 401);
    assert.equal(await call("/wake"), 404);
    assert.equal(statSync(db).mode & 0o077, 0);
  } finally {
    server.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});
