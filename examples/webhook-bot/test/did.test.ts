import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { base58Decode, loadIdentity, toHex } from "../src/crypto.ts";
import { didLogUrl, DidResolver, isPublicHostname, ResolveError } from "../src/did-resolver.ts";
import { canonicalize, parseDid, parseJson, verifyDidLog } from "../src/webvh.ts";
import { commitTo, documentFor, makeLog, newSeeds, newUpdateKey, signEntry } from "./helpers.ts";

const NOW = Date.parse("2026-12-01T12:00:00Z") / 1000;
const keys = await loadIdentity("", newSeeds());

// --- Logs ------------------------------------------------------------------------------

test("did:webvh: verifies a log minted by layr0-core's Rust example", async () => {
  const log = readFileSync(`${import.meta.dirname}/fixtures/rust-minted-did.jsonl`, "utf8");
  const state = JSON.parse(log.split("\n")[0]!).state;
  const found = await verifyDidLog(state.id, log, Date.now() / 1000);
  const published = state.verificationMethod.map((m: { publicKeyMultibase: string }) =>
    toHex(base58Decode(m.publicKeyMultibase.slice(1)).slice(2)),
  );
  assert.ok(published.includes(toHex(found.mldsa65[0]!)));
  assert.ok(published.includes(toHex(found.x25519)));
  assert.ok(published.includes(toHex(found.mlkem768!)));

  // One changed character anywhere in the signed part breaks it.
  const bad = log.replace(/"versionTime":"20(\d\d)/, (_, y) => `"versionTime":"20${Number(y) - 1}`);
  assert.notEqual(bad, log);
  await assert.rejects(verifyDidLog(state.id, bad, Date.now() / 1000), /SCID does not match/);
});

/** A second entry for `log`, changed by `edit` before it is hashed and signed. */
async function append(
  log: string,
  signer: Awaited<ReturnType<typeof newUpdateKey>>,
  edit: (entry: any) => void = () => {},
) {
  const last = JSON.parse(log.trim().split("\n").at(-1)!);
  const next = await newUpdateKey();
  const entry = {
    versionId: "",
    versionTime: "2026-02-01T00:00:00Z",
    parameters: { updateKeys: [signer.multikey], nextKeyHashes: [await commitTo(next)] },
    state: last.state,
  };
  edit(entry);
  return { log: `${log}\n${await signEntry(entry, last.versionId, signer)}\n`, next };
}

test("did:webvh: follows a key rotation", async () => {
  const { did, log, next } = await makeLog(keys);
  const rotated = await loadIdentity("", newSeeds());
  const { log: two } = await append(log, next, (e) => (e.state = documentFor(did, rotated)));
  const found = await verifyDidLog(did, two, NOW);
  assert.deepEqual(found.mldsa65, [rotated.mldsa.publicKey]);
  assert.deepEqual(found.x25519, rotated.x25519.publicKey);
  assert.deepEqual(found.mlkem768, rotated.mlkem.publicKey);
});

test("did:webvh: refuses a bad second entry", async () => {
  const { did, log, next } = await makeLog(keys);
  const other = await makeLog(keys);
  const stranger = await newUpdateKey();
  const refuse = async (reason: RegExp, signer: typeof next, edit?: (e: any) => void) =>
    assert.rejects(verifyDidLog(did, (await append(log, signer, edit)).log, NOW), reason);

  await refuse(/not committed/, stranger);
  await refuse(/not signed by an update key/, stranger, (e) => {
    e.parameters.updateKeys = [next.multikey];
  });
  await refuse(/deactivated/, next, (e) => (e.parameters.deactivated = true));
  await refuse(/nextKeyHashes missing/, next, (e) => (e.parameters.nextKeyHashes = []));
  await refuse(/witnesses/, next, (e) => (e.parameters.witness = { threshold: 1 }));
  await refuse(/times do not increase/, next, (e) => (e.versionTime = "2026-01-01T00:00:00Z"));
  await refuse(/future/, next, (e) => (e.versionTime = "2027-01-01T00:00:00Z"));
  await refuse(/SCID changed/, next, (e) => (e.state = documentFor(other.did, keys)));
  await refuse(/not portable/, next, (e) => {
    e.state = documentFor(did.replace("peers.layr0.dev", "elsewhere.example.net"), keys);
  });
  await refuse(/unresolved/, next, (e) => (e.state = { ...e.state, assertionMethod: ["#none"] }));
  await refuse(/lacks Layr0 keys/, next, (e) => (e.state = { ...e.state, assertionMethod: [] }));
});

test("did:webvh: refuses an edited, reordered or cut log", async () => {
  const { did, log, next } = await makeLog(keys);
  const { log: two } = await append(log, next);
  const [first, second] = two.trim().split("\n") as [string, string];
  await verifyDidLog(did, `${first}\n${second}`, NOW);
  const { proof, ...unsigned } = JSON.parse(first);
  for (const bad of [
    "",
    second,
    `${second}\n${first}`,
    `${first}\n${first}`,
    JSON.stringify(unsigned),
    JSON.stringify({ ...unsigned, proof: [] }),
    JSON.stringify({ ...unsigned, proof: [{ ...proof[0], proofPurpose: "authentication" }] }),
    first.replace('"versionTime"', '"versionTime":"2025-01-01T00:00:00Z","versionTime"'),
  ]) {
    await assert.rejects(verifyDidLog(did, bad, NOW));
  }
  const other = await makeLog(keys);
  await assert.rejects(verifyDidLog(other.did, log, NOW), /SCID mismatch/);
});

test("JSON: refuses duplicate keys at any depth, and canonicalizes as RFC 8785", () => {
  assert.deepEqual(parseJson('{"a":{"b":"x:{\\"a\\":"},"b":[{"a":1},{"a":2}]}'), {
    a: { b: 'x:{"a":' },
    b: [{ a: 1 }, { a: 2 }],
  });
  assert.throws(() => parseJson('{"a":{"b":1,"b":2}}'), /duplicate/);
  assert.throws(() => parseJson('{"a":1,"\\u0061":2}'), /duplicate/);
  assert.equal(
    canonicalize({ "\u20ac": 1, "\r": 2, "1": 333333333.3333333, a: [true, null, "\u000f\"é"] }),
    '{"\\r":2,"1":333333333.3333333,"a":[true,null,"\\u000f\\"é"],"\u20ac":1}',
  );
  assert.throws(() => canonicalize("\ud800"));
});

// --- Where the bot will fetch from --------------------------------------------------------

test("SSRF: only public DNS names qualify", () => {
  for (const host of ["directory.layr0.dev", "a.co", "xn--bcher-kva.example.net", "a.xn--p1ai"]) {
    assert.ok(isPublicHostname(host), host);
  }
  for (const host of [
    "localhost", "127.0.0.1", "10.0.0.1", "169.254.169.254", "0x7f.1", "0177.0.0.1", "2130706433",
    "127.1", "1.2.3.0x4", "[::1]", "::1", "intranet", "db.internal", "printer.local", "x.localhost",
    "router.lan", "a..com", ".com", "com.", "a.com.", "-a.com", "a_b.com", "a.com:22", "a.com/x",
    "user@a.com", "a.com%2Fx", "", `${"a".repeat(64)}.com`, "metadata.google.internal",
  ]) {
    assert.equal(isPublicHostname(host), false, host);
  }
});

test("SSRF: a DID maps to one HTTPS URL, and ports or loopback need the local switch", async () => {
  const { did } = await makeLog(keys);
  const { scid } = parseDid(did);
  assert.equal(didLogUrl(did), `https://peers.layr0.dev/dids/${scid}/did.jsonl`);
  const at = (host: string, path = "") => `did:webvh:${scid}:${host}${path}`;
  assert.equal(didLogUrl(at("example.net")), "https://example.net/.well-known/did.jsonl");
  for (const bad of ["127.0.0.1", "localhost", "example.net%3A8443", "10.0.0.1", "a.com%2Fb", "a.com%40b"]) {
    assert.throws(() => didLogUrl(at(bad)), ResolveError, bad);
  }
  for (const path of [":..", ":a%2Fb", ":a/b", ":", ":?x"]) {
    assert.throws(() => didLogUrl(at("example.net", path)), /bad path/, path);
  }
  assert.equal(didLogUrl(at("127.0.0.1%3A80", ":x"), true), "http://127.0.0.1:80/x/did.jsonl");
  assert.throws(() => didLogUrl(at("10.0.0.1%3A80", ":x"), true), ResolveError);
});

function resolver(respond: (request: Request) => Promise<Response>) {
  const clock = { now: NOW * 1000, fetches: 0 };
  const dids = new DidResolver(
    async (request) => {
      clock.fetches++;
      return respond(request);
    },
    () => clock.now,
  );
  return { dids, clock };
}

test("resolver: refuses redirects and oversized logs, and never follows either", async () => {
  const { did, log } = await makeLog(keys);
  const redirect = resolver(async (request) => {
    assert.equal(request.redirect, "manual");
    return new Response(null, { status: 302, headers: { location: "http://169.254.169.254/" } });
  });
  await assert.rejects(redirect.dids.resolve(did), { transient: false });
  assert.equal(redirect.clock.fetches, 1);

  let pulled = 0;
  const endless = new ReadableStream({
    pull(c) {
      pulled++;
      c.enqueue(new Uint8Array(65_536).fill(32));
    },
  });
  const big = resolver(async () => new Response(endless));
  await assert.rejects(big.dids.resolve(did), /too large/);
  assert.ok(pulled <= 18, "stopped reading early");

  const good = resolver(async () => new Response(log));
  assert.equal((await good.dids.resolve(did)).keys.did, did);
});

test("resolver: caches keys for five minutes and failures for thirty seconds", async () => {
  const { did, log } = await makeLog(keys);
  let up = false;
  const { dids, clock } = resolver(async () =>
    up ? new Response(log) : new Response("", { status: 503 }),
  );
  await assert.rejects(dids.resolve(did), { transient: true });
  await assert.rejects(dids.resolve(did, true), { transient: true });
  assert.equal(clock.fetches, 1);
  up = true;
  clock.now += 30_000;
  assert.equal((await dids.resolve(did)).cached, false);
  assert.equal((await dids.resolve(did)).cached, true);
  assert.equal(clock.fetches, 2);
  assert.equal((await dids.resolve(did, true)).cached, false);
  clock.now += 5 * 60_000;
  assert.equal((await dids.resolve(did)).cached, false);
  assert.equal(clock.fetches, 4);
});

test("did:webvh: verifies mldsa65-jcs-2026 golden negatives fail closed", async () => {
  const vectors = JSON.parse(
    readFileSync(`${import.meta.dirname}/../../../test-vectors/webvh-mldsa65-update-proofs.json`, "utf8"),
  );
  for (const neg of vectors.negatives) {
    const jsonl = neg.entries.map((e: unknown) => JSON.stringify(e)).join("\n") + "\n";
    await assert.rejects(verifyDidLog(neg.did, jsonl, vectors.now_unix_secs), neg.name);
  }
});
