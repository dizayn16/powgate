// Shared helpers for the asset tests (imported by the *.test.mjs files; not a test).
// Paths are resolved from this file's URL, so the tests do not depend on the working
// directory (the repository path may contain spaces).

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createHash, randomBytes } from "node:crypto";

const require = createRequire(import.meta.url);

export function readAsset(name) {
  return readFileSync(new URL("../" + name, import.meta.url), "utf8");
}

export const vectors = JSON.parse(
  readFileSync(new URL("../../docs/vectors/vectors.json", import.meta.url), "utf8"),
);

// The browser files loaded through their CommonJS branch.
export const sha = require("../sha256.js");
export const client = require("../challenge.js");

export function hex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

export function nodeSha256(bytes) {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

export function randomSeed() {
  return new Uint8Array(randomBytes(32));
}

// seed (32) ‖ u32be(j) ‖ u64be(hi:lo), PROTOCOL.md §4.3.
export function puzzleMessage(seed, j, hi, lo) {
  const msg = new Uint8Array(44);
  msg.set(seed, 0);
  const view = new DataView(msg.buffer);
  view.setUint32(32, j);
  view.setUint32(36, hi);
  view.setUint32(40, lo);
  return msg;
}

// Leading zero bits computed independently of sha256.js (PROTOCOL.md §4.4).
export function referenceZeros(digest) {
  let bits = 0;
  for (const byte of digest) {
    for (let mask = 0x80; mask > 0; mask >>= 1) {
      if (byte & mask) return bits;
      bits += 1;
    }
  }
  return bits;
}

export function referenceZerosOfNonce(seed, j, hi, lo) {
  return referenceZeros(nodeSha256(puzzleMessage(seed, j, hi, lo)));
}

// Renders a page template the way the server does (PROTOCOL.md §4.5): every occurrence
// of each placeholder is replaced literally.
export function render(template, values) {
  let out = template;
  for (const [name, value] of Object.entries(values)) {
    out = out.split("{{" + name + "}}").join(value);
  }
  return out;
}
