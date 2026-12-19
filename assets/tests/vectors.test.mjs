// Checks the challenge and puzzle vectors of docs/vectors/vectors.json: first with
// node's built-in crypto alone (the vectors themselves), then against the browser
// client in assets/ (sha256.js and challenge.js).
// Run with: node --test assets/tests/*.test.mjs   (no npm dependencies)

import { test } from "node:test";
import assert from "node:assert/strict";
import { client, hex, nodeSha256, referenceZeros, sha, vectors } from "./support.mjs";

const K = vectors.parameters.k;

// Strict unpadded base64url decoding with Buffer (PROTOCOL.md §2.3).
function b64urlDecode(s, expectedLength) {
  assert.match(s, /^[A-Za-z0-9_-]*$/);
  const bytes = new Uint8Array(Buffer.from(s, "base64url"));
  assert.equal(bytes.length, expectedLength);
  assert.equal(Buffer.from(bytes).toString("base64url"), s, "canonical encoding");
  return bytes;
}

// seed (32) ‖ u32be(j) ‖ u64be(nonce): 44 bytes (PROTOCOL.md §4.3).
function puzzleMessage(seed, j, nonceHex) {
  assert.match(nonceHex, /^[0-9a-f]{16}$/);
  const msg = new Uint8Array(44);
  msg.set(seed, 0);
  const view = new DataView(msg.buffer);
  view.setUint32(32, j, false);
  view.setBigUint64(36, BigInt("0x" + nonceHex), false);
  return msg;
}

function nonceHalves(nonceHex) {
  return [parseInt(nonceHex.slice(0, 8), 16), parseInt(nonceHex.slice(8), 16)];
}

// --- The vectors, checked with node's crypto only -----------------------------------

test("vectors: leading zero bit counting rule", () => {
  for (const v of vectors.leading_zero_bits) {
    assert.equal(referenceZeros(Buffer.from(v.hash_hex, "hex")), v.leading_zero_bits, v.hash_hex);
  }
});

test("vectors: puzzle messages and hashes", () => {
  for (const v of vectors.puzzle_hashes) {
    const seed = b64urlDecode(v.seed_b64, 32);
    const msg = puzzleMessage(seed, v.j, v.nonce_hex);
    assert.equal(hex(msg), v.message_hex);
    const hash = nodeSha256(msg);
    assert.equal(hex(hash), v.hash_hex);
    assert.equal(referenceZeros(hash), v.leading_zero_bits);
  }
});

test("vectors: solved challenge, embedded JSON, nonces and verify body", () => {
  const s = vectors.solved_challenge;
  const challenge = JSON.parse(s.challenge_json);
  assert.deepEqual(Object.keys(challenge), ["v", "ts", "bits", "k", "rand", "seed", "lang"]);
  assert.equal(challenge.v, 1);
  assert.equal(challenge.k, K);
  assert.equal(challenge.bits, s.bits);
  const seed = b64urlDecode(challenge.seed, 32);
  b64urlDecode(challenge.rand, 16);
  assert.equal(hex(seed), s.seed_hex);
  s.nonces.forEach((nonceHex, j) => {
    const hash = nodeSha256(puzzleMessage(seed, j, nonceHex));
    assert.equal(hex(hash), s.hashes[j].hash_hex);
    assert.ok(referenceZeros(hash) >= challenge.bits - 2, `puzzle ${j}`);
  });
});

// --- The browser client against the vectors -----------------------------------------

test("client: leadingZeroBits matches the leading_zero_bits vectors", () => {
  for (const v of vectors.leading_zero_bits) {
    assert.equal(sha.leadingZeroBits(Buffer.from(v.hash_hex, "hex")), v.leading_zero_bits, v.hash_hex);
  }
});

test("client: general sha256 matches the puzzle_hashes vectors", () => {
  for (const v of vectors.puzzle_hashes) {
    const digest = sha.sha256(Buffer.from(v.message_hex, "hex"));
    assert.equal(hex(digest), v.hash_hex);
    assert.equal(sha.leadingZeroBits(digest), v.leading_zero_bits);
  }
});

test("client: the puzzle kernel agrees with every puzzle_hashes vector", () => {
  // A one-nonce search starting at the vector's nonce must succeed for exactly the
  // difficulties d <= leading_zero_bits (d <= 32 is all the kernel supports).
  for (const v of vectors.puzzle_hashes) {
    const seed = client.decodeBase64Url(v.seed_b64, 32);
    assert.ok(seed, v.seed_b64);
    const [hi, lo] = nonceHalves(v.nonce_hex);
    const zeros = v.leading_zero_bits;
    for (let d = 0; d <= Math.min(32, zeros + 1); d++) {
      const r = sha.searchPuzzle(seed, v.j, d, hi, lo, 1);
      assert.equal(r.found, d <= zeros, `${v.nonce_hex} j=${v.j} d=${d}`);
      assert.equal(r.hashes, 1);
      if (r.found) assert.equal(r.nonce, v.nonce_hex);
    }
  }
});

test("client: solving solved_challenge yields the smallest nonces and the exact verify body", () => {
  const s = vectors.solved_challenge;
  const parsed = client.parseChallenge(s.challenge_json);
  assert.equal(parsed.ok, true);
  const ch = parsed.challenge;
  assert.equal(ch.d, s.puzzle_bits);
  assert.equal(hex(ch.seedBytes), s.seed_hex);
  const nonces = [];
  for (let j = 0; j < K; j++) {
    const r = sha.searchPuzzle(ch.seedBytes, j, ch.d, 0, 0, 1 << 20);
    assert.equal(r.found, true);
    assert.equal(r.hashes, parseInt(r.nonce, 16) + 1, "hashes counted from nonce 0");
    nonces.push(r.nonce);
  }
  assert.deepEqual(nonces, s.nonces);
  assert.equal(client.buildVerifyBody(ch, nonces), s.verify_body);
});

test("client: challenge_seed JSON in both languages parses and decodes", () => {
  const c = vectors.challenge_seed;
  for (const [json, lang] of [[c.challenge_json_en, "en"], [c.challenge_json_tr, "tr"]]) {
    const parsed = client.parseChallenge(json);
    assert.equal(parsed.ok, true, json);
    assert.equal(parsed.challenge.lang, lang);
    assert.equal(parsed.challenge.ts, c.ts);
    assert.equal(parsed.challenge.bits, c.bits);
    assert.equal(hex(parsed.challenge.seedBytes), c.seed_hex);
    assert.equal(hex(client.decodeBase64Url(c.rand_b64, 16)), c.rand_hex);
  }
});

test("client: base64url decoding agrees with the verify-body vectors", () => {
  for (const v of vectors.valid_verify_bodies) {
    const body = JSON.parse(v.body);
    assert.ok(client.decodeBase64Url(body.rand, 16), v.description);
    assert.ok(client.decodeBase64Url(body.seed, 32), v.description);
  }
  let checked = 0;
  for (const v of vectors.invalid_verify_bodies) {
    const field = /^(rand|seed)\b/.exec(v.description);
    if (field === null) continue;
    const body = JSON.parse(v.body);
    assert.equal(client.decodeBase64Url(body[field[1]], field[1] === "rand" ? 16 : 32), null, v.description);
    checked += 1;
  }
  assert.ok(checked >= 6, `only ${checked} rand/seed vectors found`);
});
