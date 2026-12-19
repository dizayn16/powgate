// Measures the puzzle search rate of assets/sha256.js on one core of this machine.
// Run with: node assets/tests/bench.mjs   (not a test: it asserts nothing)
// d = 32 almost never finds a nonce, so every run hashes its full count.

import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const sha = require("../sha256.js");

const seed = new Uint8Array(32).map((_, i) => (i * 37 + 11) & 0xff);
const RUN = 1 << 22;

function rate(fn) {
  const start = process.hrtime.bigint();
  const hashes = fn();
  return hashes / (Number(process.hrtime.bigint() - start) / 1e9);
}

function puzzleRun(chunk) {
  let hi = 0, lo = 0, hashes = 0;
  while (hashes < RUN) {
    const r = sha.searchPuzzle(seed, 1, 32, hi, lo, chunk);
    hashes += r.hashes;
    hi = r.hi;
    lo = r.lo;
  }
  return hashes;
}

function generalRun() {
  const msg = new Uint8Array(44);
  msg.set(seed);
  const n = RUN / 8;
  for (let i = 0; i < n; i++) {
    msg[43] = i;
    msg[42] = i >> 8;
    sha.sha256(msg);
  }
  return n;
}

puzzleRun(65536);  // warm-up
generalRun();
const runs = (fn) => Array.from({ length: 5 }, () => rate(fn)).sort((a, b) => a - b);
const fmt = (rates) => `median ${(rates[2] / 1e6).toFixed(2)} MH/s (min ${(rates[0] / 1e6).toFixed(2)}, max ${(rates[4] / 1e6).toFixed(2)})`;
console.log(`node ${process.version}, ${process.arch}`);
console.log(`puzzle search, worker chunks (65536):     ${fmt(runs(() => puzzleRun(65536)))}`);
console.log(`puzzle search, main-thread chunks (4096): ${fmt(runs(() => puzzleRun(4096)))}`);
console.log(`general sha256 of 44 bytes:               ${fmt(runs(generalRun))}`);
