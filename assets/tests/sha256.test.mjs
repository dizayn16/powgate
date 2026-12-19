// assets/sha256.js against node's crypto module: the general SHA-256, the §4.4 bit
// count, and the puzzle kernel behind searchPuzzle (PROTOCOL.md §4.3).

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomInt } from "node:crypto";
import {
  hex, nodeSha256, puzzleMessage, randomSeed, referenceZeros, referenceZerosOfNonce, sha,
} from "./support.mjs";

const U32_EDGES = [0, 1, 2, 0x7ffffffe, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff];

test("sha256: known answers", () => {
  const cases = [
    ["", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
    ["abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
    [
      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ],
    ["a".repeat(1000000), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"],
  ];
  for (const [text, digest] of cases) {
    assert.equal(hex(sha.sha256(Buffer.from(text, "latin1"))), digest, `length ${text.length}`);
  }
});

test("sha256: every length 0..200 with random bytes, twice", () => {
  for (let round = 0; round < 2; round++) {
    for (let len = 0; len <= 200; len++) {
      const bytes = new Uint8Array(randomBytes(len));
      assert.equal(hex(sha.sha256(bytes)), hex(nodeSha256(bytes)), `length ${len}`);
    }
  }
});

test("sha256: random lengths up to 5000 and plain arrays", () => {
  for (let i = 0; i < 60; i++) {
    const bytes = new Uint8Array(randomBytes(randomInt(201, 5001)));
    assert.equal(hex(sha.sha256(bytes)), hex(nodeSha256(bytes)), `length ${bytes.length}`);
  }
  const bytes = new Uint8Array(randomBytes(77));
  assert.equal(hex(sha.sha256(Array.from(bytes))), hex(nodeSha256(bytes)));
});

test("leadingZeroBits: every count 0..256", () => {
  for (let zeros = 0; zeros <= 256; zeros++) {
    const digest = new Uint8Array(randomBytes(32));
    for (let bit = 0; bit < 256; bit++) {
      const mask = 0x80 >> (bit & 7);
      if (bit < zeros) digest[bit >> 3] &= ~mask;
      else if (bit === zeros) digest[bit >> 3] |= mask;
    }
    assert.equal(sha.leadingZeroBits(digest), zeros);
    assert.equal(referenceZeros(digest), zeros);
  }
});

test("nonceHex: 16 lowercase hex digits, high half first", () => {
  assert.equal(sha.nonceHex(0, 0), "0000000000000000");
  assert.equal(sha.nonceHex(0, 0x84), "0000000000000084");
  assert.equal(sha.nonceHex(0x01234567, 0x89abcdef), "0123456789abcdef");
  assert.equal(sha.nonceHex(0xffffffff, 0xffffffff), "ffffffffffffffff");
  assert.equal(sha.nonceHex(1, 0), "0000000100000000");
});

// The first hash word exactly as the kernel computes it: a one-nonce searchPuzzleBelow
// succeeds iff word < limit, so the smallest succeeding limit is word + 1.
function kernelWord(seed, j, hi, lo) {
  let low = 1, high = 2 ** 32;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    if (sha.searchPuzzleBelow(seed, j, mid, hi, lo, 1).found) high = mid;
    else low = mid + 1;
  }
  return low - 1;
}

function assertKernelMatches(seed, j, hi, lo) {
  const digest = nodeSha256(puzzleMessage(seed, j, hi, lo));
  const word = digest[0] * 2 ** 24 + (digest[1] << 16) + (digest[2] << 8) + digest[3];
  const label = `j=${j} hi=${hi.toString(16)} lo=${lo.toString(16)}`;
  assert.equal(kernelWord(seed, j, hi, lo), word, label);
  // searchPuzzle: at least `zeros` leading zero bits, and no more than that.
  const zeros = Math.min(32, referenceZeros(digest));
  const hit = sha.searchPuzzle(seed, j, zeros, hi, lo, 1);
  assert.deepEqual([hit.found, hit.nonce, hit.hashes], [true, sha.nonceHex(hi, lo), 1], label);
  if (zeros < 32) assert.equal(sha.searchPuzzle(seed, j, zeros + 1, hi, lo, 1).found, false, label);
}

test("kernel: the exact first hash word against node crypto, random and edge nonces", () => {
  for (let i = 0; i < 300; i++) {
    const seed = randomSeed();
    const j = i % 4;
    const hi = i % 5 === 0 ? U32_EDGES[i % U32_EDGES.length] : randomInt(0, 2 ** 32);
    const lo = i % 3 === 0 ? U32_EDGES[(i >> 2) % U32_EDGES.length] : randomInt(0, 2 ** 32);
    assertKernelMatches(seed, j, hi, lo);
  }
  const seed = randomSeed();
  for (const hi of U32_EDGES) {
    for (const lo of U32_EDGES) assertKernelMatches(seed, 3, hi, lo);
  }
  // j is a full u32 in the message even though the protocol only uses 0..3.
  assertKernelMatches(seed, 0xffffffff, 7, 7);
});

test("kernel: a hash word of exactly 0 meets the full 32-bit difficulty", () => {
  // No known puzzle hash starts with 32 zero bits, so this checks the limit arithmetic:
  // limit 1 accepts only the word 0, limit 2^32 accepts every word.
  const seed = randomSeed();
  const word = kernelWord(seed, 0, 0, 0);
  assert.equal(sha.searchPuzzleBelow(seed, 0, 1, 0, 0, 1).found, word === 0);
  assert.equal(sha.searchPuzzleBelow(seed, 0, 2 ** 32, 0, 0, 1).found, true);
  assert.equal(sha.searchPuzzleBelow(seed, 0, word + 1, 0, 0, 1).found, true);
  assert.equal(sha.searchPuzzleBelow(seed, 0, word, 0, 0, 1).found, false);
});

// Every hit of a d = 6 search over `count` nonces from hi:lo, found by repeated
// searchPuzzle calls and by brute force with node's crypto.
function hitsBySearch(seed, j, d, hi, lo, count) {
  const hits = [];
  let left = count;
  while (left > 0) {
    const r = sha.searchPuzzle(seed, j, d, hi, lo, left);
    left -= r.hashes;
    if (!r.found) break;
    hits.push(r.nonce);
    // continue after the hit
    if (r.lo === 0xffffffff) {
      hi = r.hi + 1;
      lo = 0;
    } else {
      hi = r.hi;
      lo = r.lo + 1;
    }
  }
  return hits;
}

function hitsByBruteForce(seed, j, d, hi, lo, count) {
  const hits = [];
  for (let i = 0; i < count; i++) {
    if (referenceZerosOfNonce(seed, j, hi, lo) >= d) hits.push(sha.nonceHex(hi, lo));
    if (lo === 0xffffffff) {
      hi += 1;
      lo = 0;
    } else {
      lo += 1;
    }
  }
  return hits;
}

test("searchPuzzle: finds every solution in order, across the int32 sign and the u32 carry", () => {
  const starts = [
    [0, 0],
    [0, 0x7fffff00],          // lo crosses 0x7fffffff -> 0x80000000
    [5, 0xffffff00],          // lo wraps to 0 and hi becomes 6
    [0x7fffffff, 0xfffffff0],  // hi crosses into the upper half
    [randomInt(0, 2 ** 32 - 1), randomInt(0, 2 ** 32)],
  ];
  for (const [hi, lo] of starts) {
    const seed = randomSeed();
    const j = randomInt(0, 4);
    const expected = hitsByBruteForce(seed, j, 6, hi, lo, 1500);
    assert.ok(expected.length > 5, "enough hits to compare");
    assert.deepEqual(hitsBySearch(seed, j, 6, hi, lo, 1500), expected, `start ${hi}:${lo}`);
  }
});

test("searchPuzzle: returns the next nonce to try and counts hashes", () => {
  const seed = randomSeed();
  // d = 32 practically never hits; pick nonces where it provably does not.
  const missAt = (hi, lo) => referenceZerosOfNonce(seed, 1, hi, lo) < 32;
  assert.ok(missAt(9, 0xfffffffe) && missAt(9, 0xffffffff) && missAt(10, 0));
  let r = sha.searchPuzzle(seed, 1, 32, 9, 0xfffffffe, 2);
  assert.deepEqual([r.found, r.exhausted, r.hi, r.lo, r.hashes], [false, false, 10, 0, 2]);
  r = sha.searchPuzzle(seed, 1, 32, 9, 0xfffffffe, 3);
  assert.deepEqual([r.found, r.hi, r.lo, r.hashes], [false, 10, 1, 3]);
  r = sha.searchPuzzle(seed, 1, 32, 9, 100, 1000);
  assert.deepEqual([r.found, r.hi, r.lo, r.hashes], [false, 9, 1100, 1000]);
  // d = 0 accepts the first nonce tried.
  r = sha.searchPuzzle(seed, 1, 0, 9, 100, 1000);
  assert.deepEqual([r.found, r.hi, r.lo, r.nonce, r.hashes], [true, 9, 100, "0000000900000064", 1]);
});

test("searchPuzzle: stops at the end of the u64 nonce space", () => {
  const seed = randomSeed();
  const last = 0xffffffff;
  assert.ok(referenceZerosOfNonce(seed, 2, last, last - 1) < 32 && referenceZerosOfNonce(seed, 2, last, last) < 32);
  const r = sha.searchPuzzle(seed, 2, 32, last, last - 1, 10);
  assert.deepEqual([r.found, r.exhausted, r.hashes], [false, true, 2]);
});

test("searchPuzzle: smallest nonce from 0 equals brute force", () => {
  for (let i = 0; i < 12; i++) {
    const seed = randomSeed();
    const j = i % 4;
    const d = 6 + (i % 4);
    let n = 0;
    while (referenceZerosOfNonce(seed, j, 0, n) < d) n += 1;
    const r = sha.searchPuzzle(seed, j, d, 0, 0, 1 << 20);
    assert.equal(r.nonce, sha.nonceHex(0, n));
    assert.equal(r.hashes, n + 1);
  }
});

test("searchPuzzle: rejects bad arguments", () => {
  const seed = randomSeed();
  assert.throws(() => sha.searchPuzzle(seed.subarray(1), 0, 8, 0, 0, 1), TypeError);
  assert.throws(() => sha.searchPuzzle(null, 0, 8, 0, 0, 1), TypeError);
  assert.throws(() => sha.searchPuzzle([...seed.subarray(0, 31), 256], 0, 8, 0, 0, 1), TypeError);
  assert.throws(() => sha.searchPuzzle("x".repeat(32), 0, 8, 0, 0, 1), TypeError);
  assert.throws(() => sha.searchPuzzle(seed, -1, 8, 0, 0, 1), RangeError);
  assert.throws(() => sha.searchPuzzle(seed, 0, 33, 0, 0, 1), RangeError);
  assert.throws(() => sha.searchPuzzle(seed, 0, 1.5, 0, 0, 1), RangeError);
  assert.throws(() => sha.searchPuzzle(seed, 0, 8, 2 ** 32, 0, 1), RangeError);
  assert.throws(() => sha.searchPuzzle(seed, 0, 8, 0, -1, 1), RangeError);
  assert.throws(() => sha.searchPuzzle(seed, 0, 8, 0, 0, 0), RangeError);
  assert.throws(() => sha.searchPuzzleBelow(seed, 0, 0, 0, 0, 1), RangeError);
  assert.throws(() => sha.searchPuzzleBelow(seed, 0, 2 ** 32 + 1, 0, 0, 1), RangeError);
  assert.throws(() => sha.searchPuzzleBelow(seed, 0, 0.5, 0, 0, 1), RangeError);
});
