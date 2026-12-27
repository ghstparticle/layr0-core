/**
 * Interop with layr0-core: the same golden files that its own Rust tests use, read from
 * `tests/golden/` at the top of this repository.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  concat,
  equalBytes,
  fromBase64,
  fromUtf8,
  importMldsa,
  importMlkem,
  importX25519,
  mldsaSign,
  mldsaVerify,
  toHex,
  uint,
  utf8,
  x25519,
  type Bytes,
} from "../src/crypto.ts";
import { openSealed, parseSealed, sealTo } from "../src/sealed-pq.ts";
import {
  deriveKeys,
  initMac,
  openData,
  parseData,
  parseInit,
  respondToInit,
  sealData,
  transcriptHash,
  verifyInitMac,
} from "../src/wire-v2.ts";
import { finishHandshake } from "./helpers.ts";

const read = (name: string) =>
  readFileSync(`${import.meta.dirname}/../../../tests/golden/${name}`, "utf8");
const unhex = (s: string): Bytes => new Uint8Array(Buffer.from(s, "hex"));
const { wire_v2: wire, sealed_pq_v1: sealed } = JSON.parse(
  read("wire_v2_and_sealed_vectors.json"),
);

const responder = await importX25519(unhex(wire.responder_static_scalar_hex));
const initiator = await importX25519(unhex(wire.initiator_static_scalar_hex));
const staticShared = await x25519(responder.privateKey, initiator.publicKey);

type Epoch = any;
const epochKeys = async (epoch: Epoch) => ({
  ephemeral: await importX25519(unhex(epoch.initiator_ephemeral_scalar_hex)),
  mlkem: await importMlkem(unhex(epoch.initiator_mlkem768_seed_hex)),
});
const finish = async (epoch: Epoch, response: Bytes) =>
  finishHandshake({
    ...(await epochKeys(epoch)),
    ours: initiator,
    responderStatic: responder.publicKey,
    init: fromBase64(epoch.init_packet_b64),
    response,
  });

for (const epoch of wire.epochs) {
  test(`wire v2 ${epoch.name}: opens every packet layr0-core made`, async () => {
    const init = parseInit(fromBase64(epoch.init_packet_b64));
    assert.ok(await verifyInitMac(init, staticShared));
    if (epoch.init_with_cookie_packet_b64) {
      const cookie = parseInit(fromBase64(epoch.init_with_cookie_packet_b64));
      assert.ok(equalBytes(cookie.prefix, init.prefix));
    }
    const { session, transcript } = await finish(epoch, fromBase64(epoch.resp_packet_b64));
    assert.equal(toHex(transcript), epoch.transcript_hash_hex);
    assert.equal(epoch.data.length, 2);
    for (const d of epoch.data) {
      const raw = fromBase64(d.packet_b64);
      const packet = parseData(raw);
      const key = d.direction === "initiator_to_responder" ? session.sendKey : session.recvKey;
      assert.equal(fromUtf8(openData(packet, key)), d.plaintext_utf8);
      // Sealing the same text again gives the same bytes.
      const again = sealData(key, packet.receiverIndex, packet.counter, utf8(d.plaintext_utf8));
      assert.ok(equalBytes(again, raw));
    }
  });

  test(`wire v2 ${epoch.name}: answers layr0-core's 0x07`, async () => {
    const init = parseInit(fromBase64(epoch.init_packet_b64));
    const ourIndex = 0x01020304;
    const accepted = await respondToInit({
      init,
      ours: responder,
      peerStatic: initiator.publicKey,
      staticShared,
      ourIndex,
    });
    const { session } = await finish(epoch, accepted.response);
    assert.equal(session.theirIndex, ourIndex);
    assert.ok(equalBytes(session.sendKey, accepted.recvKey));
    assert.ok(equalBytes(session.recvKey, accepted.sendKey));
  });
}

test("wire v2: refuses every bad packet in the golden file", async () => {
  const reasons: Record<string, RegExp> = {
    mac: /^mac$/,
    malformed: /^0x0[78]: (malformed|type or flags|length)$/,
    version: /^0x07: v2 not offered$/,
    replay: /^0x07: counter$/,
    confirm: /^(0x08: echo|aead: authentication failed)$/,
    aead: /^aead: authentication failed$/,
  };
  let checked = 0;
  for (const n of wire.negatives) {
    const epoch = wire.epochs.find((e: Epoch) => e.name === n.epoch);
    const raw = fromBase64(n.packet_b64);
    const { session } = await finish(epoch, fromBase64(epoch.resp_packet_b64));
    const attempt = async () => {
      if (n.kind === "init") {
        assert.ok(await verifyInitMac(parseInit(raw), staticShared), "mac");
      } else if (n.kind === "resp") {
        await finish(epoch, raw);
      } else {
        const toUs = n.direction === "initiator_to_responder";
        openData(parseData(raw), toUs ? session.sendKey : session.recvKey);
      }
    };
    await assert.rejects(attempt, (e: Error) => {
      assert.match(e.message, reasons[n.expect]!, n.name);
      return true;
    });
    checked++;
  }
  assert.equal(checked, 46);
});

test("wire v2: the transcript hash and key schedule match the transcript vector", async () => {
  const t = JSON.parse(read("handshake_v2_transcript.json"));
  const fill = (n: number, length: number) => new Uint8Array(length).fill(n);
  // The same rule as `deterministic_x25519` in tests/pq_handshake.rs.
  const key = (seed: number) =>
    importX25519(Uint8Array.from({ length: 32 }, (_, i) => seed * i + seed));
  const aStatic = await key(t.alice_static_seed);
  const aEph = await key(t.alice_eph_seed);
  const bStatic = await key(t.bob_static_seed);
  const bEph = await key(t.bob_eph_seed);

  const ss = await x25519(aStatic.privateKey, bStatic.publicKey);
  const body = concat(
    Uint8Array.of(0x07, 0, 0, 0), uint(4, 0), uint(4, 0x01020304), uint(8, 1),
    uint(2, t.offered_versions), aEph.publicKey, fill(t.mlkem_ek_fill, 1184),
  );
  const init = concat(body, await initMac(ss, body));
  const response = concat(
    Uint8Array.of(0x08, 0), uint(2, t.selected_version), uint(4, 0x01020304), uint(4, 0x05060708),
    uint(8, 1), bEph.publicKey, fill(t.mlkem_ct_fill, 1088),
  );
  const offered = { offeredVersions: t.offered_versions, prefix: init };
  const transcript = await transcriptHash(aStatic.publicKey, bStatic.publicKey, offered, response);
  assert.equal(toHex(transcript), t.expected_transcript_hash_hex);

  const secrets = {
    ss,
    ee: await x25519(aEph.privateKey, bEph.publicKey),
    es: await x25519(aEph.privateKey, bStatic.publicKey),
    se: await x25519(aStatic.privateKey, bEph.publicKey),
    mlkem: unhex(t.mlkem_ss_hex),
  };
  const first = await deriveKeys(secrets, transcript, false);
  assert.equal(toHex(first.confirmKey), t.expected_confirm_key_hex);
  assert.equal(toHex(first.confirmTag), t.expected_confirm_tag_hex);
  assert.equal(toHex(first.initiatorToResponder), t.expected_initiator_send_hex);
  assert.equal(toHex(first.responderToInitiator), t.expected_initiator_recv_hex);
  const rekey = await deriveKeys(secrets, transcript, true);
  assert.equal(toHex(rekey.initiatorToResponder), t.expected_rekey_send_hex);
  assert.equal(toHex(rekey.responderToInitiator), t.expected_rekey_recv_hex);
});

// --- sealed-pq-v1 ----------------------------------------------------------------------

const recipient = {
  did: sealed.recipient_did as string,
  x25519: await importX25519(unhex(sealed.recipient_x25519_scalar_hex)),
  mlkem: await importMlkem(unhex(sealed.recipient_mlkem768_seed_hex)),
};
const sender = { did: sealed.sender_did, mldsa65: [fromBase64(sealed.sender_mldsa65_pk_b64)] };
const open = async (raw: Bytes, now: number) =>
  fromUtf8(await openSealed(parseSealed(raw), recipient, sender, now));

test("sealed-pq-v1: opens the envelopes made by Rust and by workerd", async () => {
  assert.deepEqual(sealed.positives.map((p: any) => p.producer), ["rust", "workerd"]);
  for (const p of sealed.positives) {
    for (const now of p.valid_at) {
      assert.equal(await open(fromBase64(p.envelope_cbor_b64), now), p.plaintext_utf8);
    }
  }
});

test("sealed-pq-v1: refuses every bad envelope in the golden file", async () => {
  // The file's own rejection codes, so that nothing is refused for the wrong reason.
  const reasons: Record<string, RegExp> = {
    signature: /^sealed: signature$/,
    aead: /^aead: authentication failed$/,
    recipient: /^sealed: recipient$/,
    ttl: /^sealed: lifetime$/,
    version: /^sealed: version$/,
    expired: /^sealed: expired$/,
    not_yet_valid: /^sealed: not yet valid$/,
    trailing_bytes: /^cbor: trailing bytes$/,
  };
  assert.equal(sealed.negatives.length, 15);
  for (const n of sealed.negatives) {
    const wanted = (e: Error) => {
      assert.match(e.message, reasons[n.expect]!, n.name);
      return true;
    };
    await assert.rejects(open(fromBase64(n.envelope_cbor_b64), n.now), wanted, n.name);
  }
});

test("sealed-pq-v1: seals to the golden recipient with the golden sender key", async () => {
  const mldsa = await importMldsa(unhex(sealed.sender_mldsa65_seed_hex));
  assert.ok(equalBytes(mldsa.publicKey, sender.mldsa65[0]!));
  const to = {
    did: recipient.did,
    x25519: unhex(sealed.recipient_x25519_pk_hex),
    mlkem768: fromBase64(sealed.recipient_mlkem768_pk_b64),
  };
  const raw = await sealTo({ did: sender.did, mldsa }, to, utf8("héllo"), 1_800_000_000);
  assert.equal(await open(raw, 1_800_000_000), "héllo");
  raw[raw.length - 1]! ^= 1;
  await assert.rejects(open(raw, 1_800_000_000));
});

// --- RFC 9421 ----------------------------------------------------------------------------

test("ML-DSA-65: agrees with the C2SP httpsig-pq vector", async () => {
  const { vector } = JSON.parse(read("c2sp_httpsig_pq_mldsa65.json"));
  const key = await importMldsa(unhex(vector.private_key_seed_hex));
  const base = fromBase64(vector.signature_base_base64);
  assert.ok(equalBytes(key.publicKey, fromBase64(vector.public_key_base64)));
  assert.ok(await mldsaVerify(key.publicKey, fromBase64(vector.deterministic_signature_base64), base));
  const ours = await mldsaSign(key.privateKey, base);
  assert.ok(await mldsaVerify(key.publicKey, ours, base));
  base[0]! ^= 1;
  assert.equal(await mldsaVerify(key.publicKey, ours, base), false);
});
