// Checks the puzzle-hash vectors of docs/vectors/vectors.json with Node's built-in
// crypto, so the JavaScript side of the protocol is tested from day one.
// Run with: node --test assets/tests/*.test.mjs   (no npm dependencies)

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

const vectors = JSON.parse(
  readFileSync(new URL("../../docs/vectors/vectors.json", import.meta.url), "utf8"),
);

const K = vectors.parameters.k;

function sha256(bytes) {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

function hex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

// Strict unpadded base64url decoding (PROTOCOL.md section 2.3).
function b64urlDecode(s, expectedLength) {
  assert.match(s, /^[A-Za-z0-9_-]*$/);
  const bytes = new Uint8Array(Buffer.from(s, "base64url"));
  assert.equal(bytes.length, expectedLength);
  assert.equal(Buffer.from(bytes).toString("base64url"), s, "canonical encoding");
  return bytes;
}

// seed (32) || u32be(j) || u64be(nonce): 44 bytes (PROTOCOL.md section 4.3).
function puzzleMessage(seed, j, nonceHex) {
  assert.match(nonceHex, /^[0-9a-f]{16}$/);
  const msg = new Uint8Array(44);
  msg.set(seed, 0);
  const view = new DataView(msg.buffer);
  view.setUint32(32, j, false);
  view.setBigUint64(36, BigInt("0x" + nonceHex), false);
  return msg;
}

// Leading zero bits of a digest read as a big-endian bit string (section 4.4).
function leadingZeroBits(hash) {
  let n = 0;
  for (const byte of hash) {
    if (byte === 0) {
      n += 8;
      continue;
    }
    return n + Math.clz32(byte) - 24;
  }
  return n;
}

test("leading zero bit counting rule", () => {
  for (const v of vectors.leading_zero_bits) {
    assert.equal(leadingZeroBits(Buffer.from(v.hash_hex, "hex")), v.leading_zero_bits, v.hash_hex);
  }
});

test("puzzle messages and hashes", () => {
  for (const v of vectors.puzzle_hashes) {
    const seed = b64urlDecode(v.seed_b64, 32);
    const msg = puzzleMessage(seed, v.j, v.nonce_hex);
    assert.equal(hex(msg), v.message_hex);
    const hash = sha256(msg);
    assert.equal(hex(hash), v.hash_hex);
    assert.equal(leadingZeroBits(hash), v.leading_zero_bits);
  }
});

test("solved challenge: embedded JSON, nonces and verify body", () => {
  const s = vectors.solved_challenge;
  const challenge = JSON.parse(s.challenge_json);
  assert.deepEqual(Object.keys(challenge), ["v", "ts", "bits", "k", "rand", "seed", "lang"]);
  assert.equal(challenge.v, 1);
  assert.equal(challenge.k, K);
  assert.equal(challenge.bits, s.bits);
  const seed = b64urlDecode(challenge.seed, 32);
  b64urlDecode(challenge.rand, 16);
  assert.equal(hex(seed), s.seed_hex);

  const difficulty = challenge.bits - 2;
  assert.equal(s.nonces.length, K);
  s.nonces.forEach((nonceHex, j) => {
    const hash = sha256(puzzleMessage(seed, j, nonceHex));
    assert.equal(hex(hash), s.hashes[j].hash_hex);
    assert.ok(leadingZeroBits(hash) >= difficulty, `puzzle ${j}`);
  });

  const body = JSON.stringify({
    v: 1,
    ts: challenge.ts,
    bits: challenge.bits,
    rand: challenge.rand,
    seed: challenge.seed,
    nonces: s.nonces,
  });
  assert.equal(body, s.verify_body);
});
