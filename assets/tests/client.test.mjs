// The pure functions of assets/challenge.js: challenge validation (§4.6 step 1), the
// verify body (§5.2), response handling (§4.6 step 5) and the reload counter (step 6).

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { client, hex, vectors } from "./support.mjs";

const solved = vectors.solved_challenge;
const good = JSON.parse(solved.challenge_json);

function withFields(fields) {
  return JSON.stringify(Object.assign({}, good, fields));
}

function without(key) {
  const copy = Object.assign({}, good);
  delete copy[key];
  return JSON.stringify(copy);
}

const B64U = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

test("decodeBase64Url: round trips canonical encodings", () => {
  for (const size of [1, 2, 3, 16, 32]) {
    for (let i = 0; i < 50; i++) {
      const bytes = randomBytes(size);
      const text = bytes.toString("base64url");
      assert.equal(hex(client.decodeBase64Url(text, size)), bytes.toString("hex"), text);
    }
  }
});

test("decodeBase64Url: only 4 of 64 last characters are canonical for 16 bytes, 16 for 32", () => {
  for (const [size, accepted] of [[16, "AQgw"], [32, "AEIMQUYcgkosw048"]]) {
    const prefix = randomBytes(size).toString("base64url").slice(0, -1);
    const ok = [...B64U].filter((c) => client.decodeBase64Url(prefix + c, size) !== null).join("");
    assert.equal(ok, accepted, `size ${size}`);
  }
});

test("decodeBase64Url: rejects everything else (§2.3)", () => {
  const rand = good.rand;  // 22 characters, 16 bytes
  const seed = good.seed;  // 43 characters, 32 bytes
  const bad = [
    [rand + "==", 16], [rand.slice(0, -1), 16], [rand + "A", 16], ["", 16],
    ["+" + rand.slice(1), 16], ["/" + rand.slice(1), 16], [" " + rand.slice(1), 16],
    [rand.slice(0, -1) + "=", 16], [rand.slice(0, 10) + "\n" + rand.slice(11), 16],
    [rand.slice(0, -1) + "\u00e9", 16], [rand.slice(0, -1) + "\ud83d", 16],
    [seed, 16], [rand, 32], [seed + "A", 32], [seed.slice(0, -1), 32],
    [null, 16], [undefined, 16], [12, 16], [[rand], 16], [{}, 32],
  ];
  for (const [text, size] of bad) {
    assert.equal(client.decodeBase64Url(text, size), null, JSON.stringify(text));
  }
});

test("parseChallenge: accepts the vector challenges", () => {
  const parsed = client.parseChallenge(solved.challenge_json);
  assert.equal(parsed.ok, true);
  const ch = parsed.challenge;
  assert.deepEqual(
    [ch.ts, ch.bits, ch.d, ch.rand, ch.seed, ch.lang],
    [good.ts, good.bits, good.bits - 2, good.rand, good.seed, "en"],
  );
  assert.equal(hex(ch.seedBytes), solved.seed_hex);
});

test("parseChallenge: boundaries that are valid", () => {
  for (const fields of [
    { bits: 8 }, { bits: 32 }, { ts: 0 }, { ts: Number.MAX_SAFE_INTEGER },
    { lang: "tr" }, { lang: "TR" }, { lang: "de" }, { lang: 5 },
    { extra: "ignored" },
  ]) {
    assert.equal(client.parseChallenge(withFields(fields)).ok, true, JSON.stringify(fields));
  }
  assert.equal(client.parseChallenge(without("lang")).ok, true, "lang missing");
  assert.equal(client.parseChallenge(withFields({ lang: "tr" })).challenge.lang, "tr");
  assert.equal(client.parseChallenge(withFields({ lang: "TR" })).challenge.lang, "tr");
  assert.equal(client.parseChallenge(withFields({ lang: "de" })).challenge.lang, "en");
  assert.equal(client.parseChallenge(without("lang")).challenge.lang, "en");
  // JSON numbers like 16.0 are the integer 16 once parsed; the body re-serializes them.
  assert.equal(client.parseChallenge(solved.challenge_json.replace('"bits":12', '"bits":12.0')).ok, true);
});

test("parseChallenge: rejects invalid challenges and names the field", () => {
  const cases = [
    ["", "json"], ["{", "json"], ["null", "json"], ["[]", "json"], ['"x"', "json"], ["1", "json"],
    [solved.challenge_json + "x", "json"], [null, "json"], [undefined, "json"],
    [withFields({ v: 2 }), "v"], [withFields({ v: "1" }), "v"], [withFields({ v: true }), "v"],
    [withFields({ v: 1.5 }), "v"], [without("v"), "v"],
    [withFields({ k: 3 }), "k"], [withFields({ k: "4" }), "k"], [without("k"), "k"],
    [withFields({ bits: 7 }), "bits"], [withFields({ bits: 33 }), "bits"], [withFields({ bits: 0 }), "bits"],
    [withFields({ bits: 16.5 }), "bits"], [withFields({ bits: "16" }), "bits"],
    [withFields({ bits: null }), "bits"], [without("bits"), "bits"],
    [withFields({ ts: -1 }), "ts"], [withFields({ ts: 1.5 }), "ts"], [withFields({ ts: "1767225600" }), "ts"],
    [withFields({ ts: 2 ** 53 }), "ts"], [without("ts"), "ts"],
    [withFields({ rand: good.rand + "==" }), "rand"], [withFields({ rand: good.rand.slice(1) }), "rand"],
    [withFields({ rand: good.rand.slice(0, -1) + "x" }), "rand"], [withFields({ rand: null }), "rand"],
    [withFields({ rand: good.seed }), "rand"], [without("rand"), "rand"],
    [withFields({ seed: good.seed.slice(1) }), "seed"], [withFields({ seed: good.seed.slice(0, -1) + "V" }), "seed"],
    [withFields({ seed: good.rand }), "seed"], [withFields({ seed: 7 }), "seed"], [without("seed"), "seed"],
  ];
  for (const [text, error] of cases) {
    assert.deepEqual(client.parseChallenge(text), { ok: false, error }, String(text));
  }
});

test("buildVerifyBody: byte-identical to the vector and canonical", () => {
  const ch = client.parseChallenge(solved.challenge_json).challenge;
  assert.equal(client.buildVerifyBody(ch, solved.nonces), solved.verify_body);
  const trCh = client.parseChallenge(solved.challenge_json.replace('"lang":"en"', '"lang":"tr"')).challenge;
  assert.equal(client.buildVerifyBody(trCh, solved.nonces), solved.verify_body, "lang is not in the body");
  const body = client.buildVerifyBody(ch, ["0".repeat(16), "f".repeat(16), "0123456789abcdef", "fedcba9876543210"]);
  assert.deepEqual(Object.keys(JSON.parse(body)), ["v", "ts", "bits", "rand", "seed", "nonces"]);
  for (const nonces of [
    solved.nonces.slice(0, 3), solved.nonces.concat(["0".repeat(16)]), "x",
    ["0000000000000084", "000000000000008C", "0000000000000118", "000000000000038b"],
    ["000000000000084", "000000000000008c", "0000000000000118", "000000000000038b"],
    [132, "000000000000008c", "0000000000000118", "000000000000038b"],
  ]) {
    assert.throws(() => client.buildVerifyBody(ch, nonces), TypeError, JSON.stringify(nonces));
  }
});

test("retryAfterSeconds: plain non-negative integers, capped at 60, else 5", () => {
  const cases = [
    [null, 5], [undefined, 5], ["", 5], [" ", 5], ["1e1", 5], ["0x10", 5], ["-1", 5], ["+5", 5],
    ["5.0", 5], ["5 ", 5], [" 5", 5], ["5, 7", 5], ["Wed, 21 Oct 2015 07:28:00 GMT", 5], [7, 5],
    ["0", 0], ["1", 1], ["7", 7], ["007", 7], ["59", 59], ["60", 60], ["61", 60], ["999", 60],
    ["9".repeat(400), 60],
  ];
  for (const [value, seconds] of cases) {
    assert.equal(client.retryAfterSeconds(value), seconds, JSON.stringify(value));
  }
});

test("responseAction: 204 reloads, 429 resubmits three times, everything else reloads", () => {
  assert.deepEqual(client.responseAction(204, null, 0), { action: "reload", verified: true });
  assert.deepEqual(client.responseAction(204, null, 3), { action: "reload", verified: true });
  assert.deepEqual(client.responseAction(429, null, 0), { action: "resubmit", delayMs: 5000 });
  assert.deepEqual(client.responseAction(429, "0", 1), { action: "resubmit", delayMs: 0 });
  assert.deepEqual(client.responseAction(429, "999", 2), { action: "resubmit", delayMs: 60000 });
  assert.deepEqual(client.responseAction(429, "1", 3), { action: "reload", verified: false });
  for (const status of [400, 403, null, 200, 302, 404, 405, 413, 500, 502, 503, 504]) {
    assert.deepEqual(client.responseAction(status, "1", 0), { action: "reload", verified: false }, String(status));
  }
});

// Drives responseAction like the page does; returns the number of POSTs and the outcome.
function runSequence(statuses) {
  let posts = 0;
  for (let resubmits = 0; ; resubmits++) {
    const status = statuses[posts];
    posts += 1;
    const next = client.responseAction(status, null, resubmits);
    if (next.action !== "resubmit") return { posts, verified: next.verified };
  }
}

test("responseAction: at most 3 resubmissions per challenge", () => {
  assert.deepEqual(runSequence([204]), { posts: 1, verified: true });
  assert.deepEqual(runSequence([429, 204]), { posts: 2, verified: true });
  assert.deepEqual(runSequence([429, 429, 429, 204]), { posts: 4, verified: true });
  assert.deepEqual(runSequence([429, 429, 429, 429, 204]), { posts: 4, verified: false });
  assert.deepEqual(runSequence([429, 403]), { posts: 2, verified: false });
  assert.deepEqual(runSequence([null]), { posts: 1, verified: false });
});

class MemoryStorage {
  constructor(entries) {
    this.map = new Map(Object.entries(entries || {}));
  }
  getItem(key) {
    return this.map.has(key) ? this.map.get(key) : null;
  }
  setItem(key, value) {
    this.map.set(key, String(value));
  }
  removeItem(key) {
    this.map.delete(key);
  }
}

test("reloadKey: path and query", () => {
  assert.equal(client.reloadKey("/a/b", "?q=1&r=2"), "powgate-reloads:/a/b?q=1&r=2");
  assert.equal(client.reloadKey("/", ""), "powgate-reloads:/");
});

test("noteReload: three automatic reloads, then the limit", () => {
  const storage = new MemoryStorage();
  const key = client.reloadKey("/page", "?x=1");
  const t = 1767225600000;
  assert.equal(client.noteReload(storage, key, t), "reload");
  assert.equal(storage.getItem(key), `{"count":1,"last":${t}}`);
  assert.equal(client.noteReload(storage, key, t + 1000), "reload");
  assert.equal(client.noteReload(storage, key, t + 2000), "reload");
  assert.equal(storage.getItem(key), `{"count":3,"last":${t + 2000}}`);
  assert.equal(client.noteReload(storage, key, t + 3000), "limit");
  assert.equal(client.noteReload(storage, key, t + 4000), "limit");
  assert.equal(storage.getItem(key), `{"count":3,"last":${t + 2000}}`, "not written at the limit");
  // Other pages have their own counter.
  assert.equal(client.noteReload(storage, client.reloadKey("/page", ""), t + 5000), "reload");
});

test("noteReload: an entry more than 10 minutes old counts as 0", () => {
  const key = "powgate-reloads:/";
  const t = 1767225600000;
  const storage = new MemoryStorage({ [key]: `{"count":3,"last":${t}}` });
  assert.equal(client.noteReload(storage, key, t + 600000), "limit", "exactly 10 minutes still counts");
  assert.equal(client.noteReload(storage, key, t + 600001), "reload");
  assert.equal(storage.getItem(key), `{"count":1,"last":${t + 600001}}`);
  // A `last` in the future (the clock went back) is not "more than 10 minutes old".
  const future = new MemoryStorage({ [key]: `{"count":3,"last":${t + 5000}}` });
  assert.equal(client.noteReload(future, key, t), "limit");
});

test("noteReload: malformed entries count as 0", () => {
  const key = "powgate-reloads:/p";
  const t = 1767225600000;
  for (const raw of [
    "", "x", "null", "[]", "3", '"3"', "{}", `{"count":"3","last":${t}}`, `{"count":-1,"last":${t}}`,
    `{"count":2.5,"last":${t}}`, '{"count":3}', '{"count":3,"last":"now"}', '{"count":3,"last":null}',
  ]) {
    const storage = new MemoryStorage({ [key]: raw });
    assert.equal(client.noteReload(storage, key, t), "reload", raw);
    assert.equal(storage.getItem(key), `{"count":1,"last":${t}}`, raw);
  }
});

test("noteReload: without usable sessionStorage it never allows a reload", () => {
  const key = "powgate-reloads:/";
  const throwing = (what) => ({
    getItem() {
      if (what === "get") throw new Error("SecurityError");
      return null;
    },
    setItem() {
      throw new Error("QuotaExceededError");
    },
  });
  assert.equal(client.noteReload(null, key, 1), "unavailable");
  assert.equal(client.noteReload(undefined, key, 1), "unavailable");
  assert.equal(client.noteReload(throwing("get"), key, 1), "unavailable");
  assert.equal(client.noteReload(throwing("set"), key, 1), "unavailable");
});

test("forgetReloads: the button's reset of this page's counter", () => {
  const key = "powgate-reloads:/p?x=1";
  const other = "powgate-reloads:/q";
  const full = '{"count":3,"last":1767225600000}';
  const storage = new MemoryStorage({ [key]: full, [other]: full });
  assert.equal(client.noteReload(storage, key, 1767225601000), "limit");
  client.forgetReloads(storage, key);
  assert.equal(storage.getItem(key), null);
  assert.equal(storage.getItem(other), full, "other pages keep their counters");
  assert.equal(client.noteReload(storage, key, 1767225602000), "reload", "automatic reloads allowed again");
  // Without usable storage there is nothing to forget, and nothing throws.
  assert.doesNotThrow(() => client.forgetReloads(null, key));
  assert.doesNotThrow(() => client.forgetReloads(undefined, key));
  assert.doesNotThrow(() => client.forgetReloads({ removeItem() { throw new Error("SecurityError"); } }, key));
});

test("workerCount: min(4, hardwareConcurrency || 2)", () => {
  const cases = [
    [undefined, 2], [null, 2], [0, 2], [1, 1], [2, 2], [3, 3], [4, 4], [16, 4], [Infinity, 4],
    [NaN, 2], ["8", 2], [2.5, 2], [-3, 2],
  ];
  for (const [hc, n] of cases) assert.equal(client.workerCount(hc), n, String(hc));
});

test("progressFraction: solved share or hash share, below 1 until done", () => {
  assert.equal(client.progressFraction(0, 0, 16), 0);
  assert.equal(client.progressFraction(2, 0, 16), 0.5);
  assert.equal(client.progressFraction(1, 2 ** 15, 16), 0.5);
  assert.equal(client.progressFraction(3, 2 ** 20, 16), 0.99);
  assert.equal(client.progressFraction(4, 0, 16), 1);
});

test("strings: both languages have the same keys and fill every placeholder", () => {
  const en = client.STRINGS.en, tr = client.STRINGS.tr;
  assert.deepEqual(Object.keys(tr).sort(), Object.keys(en).sort());
  const vars = { done: 2, total: 4, elapsed: "3 s", seconds: 5, n: 7 };
  for (const lang of ["en", "tr"]) {
    for (const key of Object.keys(en)) {
      const text = client.message(lang, key, vars);
      assert.ok(text.length > 0, `${lang}.${key}`);
      assert.doesNotMatch(text, /[{}]/, `${lang}.${key}`);
    }
  }
  assert.equal(client.message("en", "working", vars), "Checking your browser: 2 of 4 steps done (3 s).");
  assert.equal(client.message("tr", "seconds", { n: 12 }), "12 sn");
  assert.equal(client.message("xx", "reload"), "Reload", "unknown languages fall back to English");
});

test("solveLogLine: one key=value line for calibration", () => {
  assert.equal(
    client.solveLogLine(16, 4, 1234.4, 65536),
    "powgate: solved bits=16 d=14 puzzles=4 workers=4 time_ms=1234 hashes=65536 rate_hps=53109",
  );
  assert.match(client.solveLogLine(12, 0, 0, 10), / time_ms=1 hashes=10 rate_hps=10000$/);
});
