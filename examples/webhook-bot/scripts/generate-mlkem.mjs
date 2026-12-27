#!/usr/bin/env node
/**
 * Make the bot's ML-KEM-768 key pair with native WebCrypto. Node 24.7 or later.
 *
 *   node scripts/generate-mlkem.mjs mlkem768.seed
 *
 * Writes the private 64-byte seed, as base64, to a new file that only you can read. Prints the
 * public key, which is the --mlkem768-pub-b64 argument of the mint_workerd_webvh example.
 */
import { writeFileSync } from "node:fs";

const file = process.argv[2];
if (!file) {
  console.error("usage: generate-mlkem.mjs <new file for the private seed>");
  process.exit(2);
}
const { subtle } = globalThis.crypto;
const usages = ["encapsulateBits", "decapsulateBits"];
const pair = await subtle.generateKey("ML-KEM-768", true, usages);
const base64 = async (format, key) =>
  Buffer.from(await subtle.exportKey(format, key)).toString("base64");
writeFileSync(file, await base64("raw-seed", pair.privateKey), { mode: 0o600, flag: "wx" });
console.log(await base64("raw-public", pair.publicKey));
