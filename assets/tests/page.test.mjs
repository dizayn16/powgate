// The browser side of assets/: sha256.js, challenge.js and worker.js run as classic
// scripts in vm contexts (no `module`, so their browser branch runs). challenge.js starts
// by itself on a fake window: a document built from the rendered challenge.html, fetch,
// sessionStorage, location, timers, and a Worker that runs worker.js in its own context.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { client, readAsset, render, sha, vectors } from "./support.mjs";

const SHA_SRC = readAsset("sha256.js");
const CLIENT_SRC = readAsset("challenge.js");
const WORKER_SRC = readAsset("worker.js");
const TEMPLATE = readAsset("challenge.html");

const solved = vectors.solved_challenge;
const SOLVED_HASHES = solved.nonces.reduce((sum, n) => sum + parseInt(n, 16) + 1, 0);
const EN = client.STRINGS.en;
const TR = client.STRINGS.tr;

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

// Fake elements for every id in the rendered page, with the page's initial `hidden`
// state and the text of the JSON data block.
function elementsFromPage(html, onShow, progressValues) {
  const elements = new Map();
  for (const match of html.matchAll(/<([a-z]+)\s[^>]*\bid="([^"]+)"[^>]*>/g)) {
    const [tag, name, id] = [match[0], match[1], match[2]];
    let hidden = /\shidden[\s>]/.test(tag);
    const el = {
      tagName: name.toUpperCase(),
      textContent: "",
      onclick: null,
      focused: false,
      attributes: {},
      setAttribute(attr, v) {
        this.attributes[attr] = String(v);
      },
      focus() {
        this.focused = true;
      },
    };
    Object.defineProperty(el, "hidden", {
      get: () => hidden,
      set: (v) => {
        hidden = Boolean(v);
        if (!hidden) onShow(id);
      },
    });
    let value = 0;
    Object.defineProperty(el, "value", {
      get: () => value,
      set: (v) => {
        value = v;
        progressValues.push(v);
      },
    });
    elements.set(id, el);
  }
  const data = /<script id="powgate-challenge" type="application\/json">([\s\S]*?)<\/script>/.exec(html);
  elements.get("powgate-challenge").textContent = data[1];
  return elements;
}

// A Worker running worker.js in its own context. mode: "ok", "throws" (constructor),
// "error" (importScripts fails), "bad-result" (done messages carry an invalid nonce).
function workerClass(mode, created, fastClock) {
  return class FakeWorker {
    constructor(url) {
      if (mode === "throws") throw new Error("SecurityError: workers are blocked");
      this.url = url;
      this.received = [];
      this.imported = [];
      this.terminated = false;
      this.onmessage = null;
      this.onerror = null;
      created.push(this);
      const scope = {};
      scope.self = scope;
      if (fastClock) {
        let now = 0;
        scope.Date = { now: () => (now += 300) };
      }
      scope.importScripts = (src) => {
        this.imported.push(src);
        if (mode === "error") throw new Error("NetworkError: failed to load " + src);
        vm.runInContext(SHA_SRC, scope, { filename: "sha256.js" });
      };
      scope.postMessage = (data) => {
        const copy = structuredClone(data);
        if (mode === "bad-result" && copy.type === "done") copy.nonce = copy.nonce.toUpperCase() + "0";
        setImmediate(() => {
          if (!this.terminated && this.onmessage) this.onmessage({ data: copy });
        });
      };
      vm.createContext(scope);
      this.scope = scope;
      try {
        vm.runInContext(WORKER_SRC, scope, { filename: "worker.js" });
      } catch (err) {
        setImmediate(() => {
          if (!this.terminated && this.onerror) this.onerror({ message: String(err.message) });
        });
      }
    }
    postMessage(data) {
      this.received.push(data.j);
      const copy = structuredClone(data);
      setImmediate(() => {
        if (!this.terminated && typeof this.scope.onmessage === "function") this.scope.onmessage({ data: copy });
      });
    }
    terminate() {
      this.terminated = true;
    }
  };
}

// Loads challenge.html with `json`, runs the scripts and waits until the page reloads or
// shows its button. Returns what happened.
async function runPage(options) {
  const opts = Object.assign({
    htmlLang: "en",
    json: solved.challenge_json,
    responses: [{ status: 204 }],
    storage: new MemoryStorage(),
    workers: "none",
    hardwareConcurrency: 4,
    fastWorkerClock: false,
    messageChannel: false,
  }, options);
  let settle;
  const settled = new Promise((resolve) => {
    settle = resolve;
  });
  const page = {
    fetches: [], logs: [], reloads: 0, timeouts: [], intervals: [], workers: [], title: "",
    progress: [], storage: opts.storage, channelPosts: 0,
  };
  const html = render(TEMPLATE, { POWGATE_LANG: opts.htmlLang, POWGATE_CHALLENGE: opts.json });
  const elements = elementsFromPage(html, (id) => {
    if (id === "powgate-reload") settle("button");
  }, page.progress);
  page.elements = elements;
  const log = (level) => (...args) => page.logs.push([level, args.join(" ")]);
  const win = {
    console: { info: log("info"), warn: log("warn"), error: log("error"), log: log("log") },
    document: {
      getElementById: (id) => elements.get(id) || null,
      documentElement: { getAttribute: (name) => (name === "lang" ? opts.htmlLang : null) },
      get title() {
        return page.title;
      },
      set title(v) {
        page.title = v;
      },
    },
    location: {
      pathname: "/page",
      search: "?q=1",
      reload() {
        page.reloads += 1;
        settle("reload");
      },
    },
    navigator: { hardwareConcurrency: opts.hardwareConcurrency },
    fetch(url, init) {
      page.fetches.push({ url, init: JSON.parse(JSON.stringify(init)) });
      const r = opts.responses[Math.min(page.fetches.length, opts.responses.length) - 1];
      if (r === "network-error") return Promise.reject(new TypeError("Failed to fetch"));
      const headers = { get: (name) => (name.toLowerCase() === "retry-after" && "retryAfter" in r ? r.retryAfter : null) };
      return Promise.resolve({ status: r.status, headers });
    },
    setTimeout(fn, ms) {
      page.timeouts.push(ms);
      setImmediate(fn);
      return page.timeouts.length;
    },
    setInterval(fn) {
      const entry = { cleared: false, ticks: 0 };
      page.intervals.push(entry);
      const tick = () => {
        if (entry.cleared || entry.ticks >= 3) return;
        entry.ticks += 1;
        fn();
        setImmediate(tick);
      };
      setImmediate(tick);
      return page.intervals.length;
    },
    clearInterval(id) {
      page.intervals[id - 1].cleared = true;
    },
  };
  if (opts.storage === "throws") {
    Object.defineProperty(win, "sessionStorage", {
      get() {
        throw new Error("SecurityError: the operation is insecure");
      },
    });
  } else if (opts.storage !== "missing") {
    win.sessionStorage = opts.storage;
  }
  if (opts.workers !== "none") win.Worker = workerClass(opts.workers, page.workers, opts.fastWorkerClock);
  if (opts.messageChannel) {
    win.MessageChannel = function MessageChannel() {
      const port1 = { onmessage: null };
      this.port1 = port1;
      this.port2 = {
        postMessage(data) {
          page.channelPosts += 1;
          setImmediate(() => port1.onmessage && port1.onmessage({ data }));
        },
      };
    };
  }
  win.self = win;
  vm.createContext(win);
  vm.runInContext(SHA_SRC, win, { filename: "sha256.js" });
  vm.runInContext(CLIENT_SRC, win, { filename: "challenge.js" });
  let timer;
  const timeout = new Promise((resolve) => {
    timer = setTimeout(() => resolve("timeout"), 20000);
  });
  page.outcome = await Promise.race([settled, timeout]);
  clearTimeout(timer);
  await new Promise((resolve) => setImmediate(resolve));
  assert.notEqual(page.outcome, "timeout", JSON.stringify(page.logs));
  page.status = elements.get("powgate-status").textContent;
  page.button = elements.get("powgate-reload");
  page.win = win;
  return page;
}

const VERIFY_INIT = {
  method: "POST",
  credentials: "same-origin",
  headers: { "Content-Type": "application/json" },
  body: solved.verify_body,
};

function assertSolvedAndPosted(page, posts) {
  assert.equal(page.fetches.length, posts);
  for (const f of page.fetches) {
    assert.equal(f.url, "/.powgate/verify");
    assert.deepEqual(f.init, VERIFY_INIT);
  }
  const solvedLine = page.logs.find(([level, text]) => level === "info" && text.startsWith("powgate: solved "));
  assert.ok(solvedLine, JSON.stringify(page.logs));
  assert.match(solvedLine[1], new RegExp(` hashes=${SOLVED_HASHES} rate_hps=\\d+$`));
  assert.ok(page.intervals.length > 0 && page.intervals.every((i) => i.cleared), "elapsed ticker stopped");
  assert.ok(page.workers.every((w) => w.terminated), "workers terminated");
}

function storedCount(storage) {
  const raw = storage.getItem("powgate-reloads:/page?q=1");
  return raw === null ? null : JSON.parse(raw).count;
}

test("page: classic scripts define their globals and only start on a challenge page", () => {
  const win = { console, document: { getElementById: () => null } };
  win.self = win;
  vm.createContext(win);
  vm.runInContext(SHA_SRC, win, { filename: "sha256.js" });
  vm.runInContext(CLIENT_SRC, win, { filename: "challenge.js" });
  assert.equal(typeof win.PowgateSha256.searchPuzzle, "function");
  assert.equal(typeof win.PowgateClient.parseChallenge, "function");
  // Loaded with require() (the CommonJS branch), nothing is global and nothing starts.
  assert.equal(globalThis.PowgateClient, undefined);
  assert.equal(globalThis.PowgateSha256, undefined);
  assert.equal(typeof client.start, "function");
});

test("page: without Web Workers it solves on the main thread, posts once and reloads", async () => {
  const page = await runPage({ workers: "none" });
  assert.equal(page.outcome, "reload");
  assert.equal(page.reloads, 1);
  assertSolvedAndPosted(page, 1);
  assert.match(page.logs.find(([, t]) => t.startsWith("powgate: solved "))[1], / workers=0 /);
  assert.ok(page.logs.some(([level, t]) => level === "warn" && t.includes("no Web Worker support")));
  assert.equal(storedCount(page.storage), 1);
  assert.equal(page.title, EN.title);
  assert.equal(page.status, EN.reloading);
  assert.equal(page.elements.get("powgate-working").hidden, false);
  assert.equal(page.elements.get("powgate-progress").attributes["aria-label"], EN.progressLabel);
  assert.equal(page.progress[page.progress.length - 1], 1);
});

test("page: workers = min(4, hardwareConcurrency), extra puzzles are queued", async () => {
  for (const hc of [1, 2, 3, 8]) {
    const page = await runPage({ workers: "ok", hardwareConcurrency: hc });
    assert.equal(page.outcome, "reload", `hc=${hc}`);
    assertSolvedAndPosted(page, 1);
    assert.equal(page.workers.length, Math.min(4, hc), `hc=${hc}`);
    for (const w of page.workers) {
      assert.equal(w.url, "/.powgate/worker.js");
      assert.deepEqual(w.imported, ["/.powgate/sha256.js"]);
    }
    const given = page.workers.flatMap((w) => w.received).sort();
    assert.deepEqual(given, [0, 1, 2, 3], `each puzzle once, hc=${hc}`);
    if (hc === 1) assert.deepEqual(page.workers[0].received, [0, 1, 2, 3]);
    assert.match(page.logs.find(([, t]) => t.startsWith("powgate: solved "))[1], new RegExp(` workers=${Math.min(4, hc)} `));
  }
});

test("page: a failing worker falls back to the main thread and still posts once", async () => {
  for (const mode of ["throws", "error", "bad-result"]) {
    const page = await runPage({ workers: mode, hardwareConcurrency: 2 });
    assert.equal(page.outcome, "reload", mode);
    assertSolvedAndPosted(page, 1);
    assert.ok(page.logs.some(([level, t]) => level === "warn" && t.includes("main thread")), mode);
    assert.match(page.logs.find(([, t]) => t.startsWith("powgate: solved "))[1], / workers=0 /, mode);
  }
});

test("page: progress from workers and main-thread slices, at a higher difficulty", async () => {
  // bits = 20 (d = 18) with the vector seed: the fake fetch does not check the seed MAC.
  const json = solved.challenge_json.replace('"bits":12', '"bits":20');
  const ch = client.parseChallenge(json).challenge;
  const nonces = [0, 1, 2, 3].map((j) => sha.searchPuzzle(ch.seedBytes, j, 18, 0, 0, 2 ** 26).nonce);
  const body = client.buildVerifyBody(ch, nonces);
  for (const [workers, messageChannel] of [["ok", false], ["none", false], ["none", true]]) {
    const label = `workers=${workers} messageChannel=${messageChannel}`;
    const page = await runPage({ json, workers, messageChannel, fastWorkerClock: true });
    assert.equal(page.outcome, "reload", label);
    assert.equal(page.fetches.length, 1);
    assert.equal(page.fetches[0].init.body, body, label);
    const partial = page.progress.filter((v) => v > 0 && v < 1);
    assert.ok(partial.length > 0, `progress between 0 and 1 (${label})`);
    for (let i = 1; i < page.progress.length; i++) {
      assert.ok(page.progress[i] >= page.progress[i - 1], "progress never goes back");
    }
    assert.equal(page.progress[page.progress.length - 1], 1);
    // Main-thread slices yield through a MessageChannel when there is one, else setTimeout.
    const timerYields = page.timeouts.filter((ms) => ms === 0).length;
    if (workers === "none" && messageChannel) {
      assert.ok(page.channelPosts > 0 && timerYields === 0, label);
    } else if (workers === "none") {
      assert.ok(timerYields > 0 && page.channelPosts === 0, label);
    }
  }
});

test("page: 429 resubmits the same body with Retry-After delays, at most 3 times", async () => {
  let page = await runPage({
    workers: "ok",
    responses: [{ status: 429 }, { status: 429, retryAfter: "999" }, { status: 429, retryAfter: "0" }, { status: 204 }],
  });
  assert.equal(page.outcome, "reload");
  assertSolvedAndPosted(page, 4);
  assert.deepEqual(page.timeouts, [5000, 60000, 0]);
  assert.equal(page.status, EN.reloading);
  assert.equal(storedCount(page.storage), 1);

  page = await runPage({ workers: "ok", responses: [{ status: 429, retryAfter: "1" }] });
  assert.equal(page.outcome, "reload", "a fourth 429 is handled like 403");
  assertSolvedAndPosted(page, 4);
  assert.deepEqual(page.timeouts, [1000, 1000, 1000]);
  assert.equal(page.status, EN.restarting);
});

test("page: 400, 403, other statuses and network errors reload for a fresh challenge", async () => {
  for (const response of [{ status: 400 }, { status: 403 }, { status: 502 }, "network-error"]) {
    const page = await runPage({ workers: "ok", responses: [response] });
    assert.equal(page.outcome, "reload", JSON.stringify(response));
    assertSolvedAndPosted(page, 1);
    assert.equal(page.status, EN.restarting);
    assert.equal(storedCount(page.storage), 1);
  }
});

test("page: after 3 automatic reloads in 10 minutes it explains and offers a button", async () => {
  const key = "powgate-reloads:/page?q=1";
  for (const [response, text] of [[{ status: 204 }, EN.cookies], [{ status: 403 }, EN.repeated]]) {
    const storage = new MemoryStorage({ [key]: JSON.stringify({ count: 3, last: Date.now() - 1000 }) });
    const page = await runPage({ workers: "ok", storage, responses: [response] });
    assert.equal(page.outcome, "button");
    assert.equal(page.reloads, 0);
    assert.equal(page.status, text);
    assert.equal(page.button.textContent, EN.reload);
    assert.equal(page.button.focused, true);
    assert.equal(page.elements.get("powgate-working").hidden, true);
    assert.equal(storedCount(storage), 3, "unchanged");
    page.button.onclick();
    assert.equal(page.reloads, 1, "the button reloads");
    assert.equal(storedCount(storage), null, "after clearing this page's counter");
  }
  // An entry older than 10 minutes counts as 0.
  const old = new MemoryStorage({ [key]: JSON.stringify({ count: 3, last: Date.now() - 600001 }) });
  const page = await runPage({ workers: "ok", storage: old });
  assert.equal(page.outcome, "reload");
  assert.equal(storedCount(old), 1);
});

test("page: without sessionStorage it never reloads by itself", async () => {
  for (const storage of ["throws", "missing"]) {
    let page = await runPage({ workers: "ok", storage, responses: [{ status: 204 }] });
    assert.equal(page.outcome, "button", storage);
    assert.equal(page.reloads, 0);
    assert.equal(page.status, EN.manualDone);
    assert.equal(page.button.textContent, EN.proceed);
    page.button.onclick();
    assert.equal(page.reloads, 1);

    page = await runPage({ workers: "ok", storage, responses: [{ status: 403 }] });
    assert.equal(page.outcome, "button", storage);
    assert.equal(page.status, EN.manualRetry);
    assert.equal(page.button.textContent, EN.reload);
  }
});

test("page: an invalid challenge shows an error in the page language and stops", async () => {
  for (const [json, error] of [
    [solved.challenge_json.replace('"v":1', '"v":2'), "v"],
    [solved.challenge_json.replace('"bits":12', '"bits":40'), "bits"],
    ["", "json"],
  ]) {
    const storage = new MemoryStorage({ "powgate-reloads:/page?q=1": '{"count":2,"last":1}' });
    const page = await runPage({ htmlLang: "tr", json, workers: "ok", storage });
    assert.equal(page.outcome, "button");
    assert.equal(page.fetches.length, 0);
    assert.equal(page.workers.length, 0);
    assert.equal(page.reloads, 0);
    assert.equal(page.status, TR.invalid);
    assert.equal(page.button.textContent, TR.reload);
    assert.ok(page.logs.some(([level, t]) => level === "error" && t.includes(`(${error})`)), error);
    page.button.onclick();
    assert.deepEqual([page.reloads, storedCount(storage)], [1, null], "the button clears and reloads");
  }
});

test("page: Turkish strings follow the challenge JSON", async () => {
  const json = solved.challenge_json.replace('"lang":"en"', '"lang":"tr"');
  const page = await runPage({ htmlLang: "tr", json, workers: "ok" });
  assert.equal(page.outcome, "reload");
  assertSolvedAndPosted(page, 1);
  assert.equal(page.title, TR.title);
  assert.equal(page.status, TR.reloading);
});

// --- worker.js on its own ----------------------------------------------------------

function loadWorker(clockStep) {
  const messages = [];
  const imported = [];
  const scope = {};
  scope.self = scope;
  if (clockStep) {
    let now = 0;
    scope.Date = { now: () => (now += clockStep) };
  }
  scope.importScripts = (src) => {
    imported.push(src);
    vm.runInContext(SHA_SRC, scope, { filename: "sha256.js" });
  };
  scope.postMessage = (data) => messages.push(structuredClone(data));
  vm.createContext(scope);
  vm.runInContext(WORKER_SRC, scope, { filename: "worker.js" });
  return { messages, imported, post: (data) => scope.onmessage({ data: structuredClone(data) }) };
}

test("worker: solves one puzzle per message, smallest nonce, reusable", () => {
  const w = loadWorker(0);
  assert.deepEqual(w.imported, ["/.powgate/sha256.js"]);
  const seed = Buffer.from(solved.seed_hex, "hex");
  for (const j of [2, 0, 3, 1]) {
    w.post({ seed: new Uint8Array(seed), j, d: solved.puzzle_bits });
  }
  assert.deepEqual(w.messages, [2, 0, 3, 1].map((j) => ({
    type: "done", j, nonce: solved.nonces[j], hashes: parseInt(solved.nonces[j], 16) + 1,
  })));
  w.messages.length = 0;
  w.post({ seed: Array.from(seed), j: 0, d: solved.puzzle_bits });
  assert.equal(w.messages[0].nonce, solved.nonces[0], "a plain array seed works too");
});

test("worker: reports progress at most every 250 ms with cumulative hash counts", () => {
  const w = loadWorker(100);  // the fake clock advances 100 ms per reading
  const seed = Buffer.from(solved.seed_hex, "hex");
  const expected = sha.searchPuzzle(seed, 1, 18, 0, 0, 2 ** 26);
  w.post({ seed, j: 1, d: 18 });
  const done = w.messages.pop();
  assert.deepEqual(done, { type: "done", j: 1, nonce: expected.nonce, hashes: expected.hashes });
  assert.ok(w.messages.length > 0, "some progress");
  let last = 0;
  for (const m of w.messages) {
    assert.equal(m.type, "progress");
    assert.equal(m.j, 1);
    assert.ok(m.hashes > last && m.hashes % 65536 === 0 && m.hashes < done.hashes);
    last = m.hashes;
  }
  // 100 ms per chunk and a 250 ms minimum interval: every third chunk reports.
  assert.equal(w.messages[0].hashes, 3 * 65536);
});

test("worker: bad input yields an error message, not an exception", () => {
  const w = loadWorker(0);
  w.post({ seed: [1, 2, 3], j: 0, d: 10 });
  w.post({ seed: new Uint8Array(32), j: 1, d: 40 });
  w.post({ seed: new Uint8Array(32), j: -1, d: 10 });
  w.post(null);
  w.post({ seed: new Uint8Array(32), d: 10 });
  assert.deepEqual(w.messages.map((m) => [m.type, m.j]), [
    ["error", 0], ["error", 1], ["error", -1], ["error", undefined], ["error", undefined],
  ]);
  for (const m of w.messages) assert.equal(typeof m.message, "string");
});
