/*
 * powgate: Web Worker that solves puzzles for challenge.js (docs/PROTOCOL.md §4.3).
 * Created from the same-origin URL /.powgate/worker.js; classic script, ES2017.
 *
 * One message is one puzzle; a worker may be given several, one after another.
 *   in:  { seed, j, d }   seed: the 32 seed bytes (Uint8Array or array), j: puzzle index,
 *                         d: leading zero bits required (bits - 2)
 *   out: { type: "progress", j, hashes }        at most every 250 ms while searching
 *        { type: "done", j, nonce, hashes }     nonce: 16 lowercase hex digits
 *        { type: "error", j, message }          bad input
 * Nonces are searched upward from 0, so the result is the smallest valid nonce, as in
 * the reference solver; `hashes` counts the hashes computed so far for this puzzle
 * (nonce + 1 when done).
 */
"use strict";

importScripts("/.powgate/sha256.js");

(function (scope) {
  const CHUNK = 65536;        // nonces per searchPuzzle call
  const PROGRESS_MS = 250;    // minimum interval between progress messages

  function solve(seed, j, d) {
    const sha = scope.PowgateSha256;
    let hi = 0, lo = 0, hashes = 0;
    let lastPost = Date.now();
    for (;;) {
      const r = sha.searchPuzzle(seed, j, d, hi, lo, CHUNK);
      hashes += r.hashes;
      if (r.found) {
        scope.postMessage({ type: "done", j: j, nonce: r.nonce, hashes: hashes });
        return;
      }
      if (r.exhausted) {
        throw new Error("no nonce below 2^64 solves this puzzle");
      }
      hi = r.hi;
      lo = r.lo;
      const now = Date.now();
      if (now - lastPost >= PROGRESS_MS) {
        lastPost = now;
        scope.postMessage({ type: "progress", j: j, hashes: hashes });
      }
    }
  }

  scope.onmessage = function (event) {
    const msg = event.data;
    const j = msg !== null && typeof msg === "object" ? msg.j : undefined;
    try {
      if (j === undefined) throw new TypeError("expected { seed, j, d }");
      solve(msg.seed, j, msg.d);
    } catch (err) {
      scope.postMessage({ type: "error", j: j, message: String(err && err.message ? err.message : err) });
    }
  };
})(self);
