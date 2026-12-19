/*
 * powgate: challenge page script, the client algorithm of docs/PROTOCOL.md §4.6.
 *
 * Classic script, ES2017, no dependencies. The page loads /.powgate/sha256.js and then
 * this file, both with `defer`. In a page it defines `self.PowgateClient` and starts when
 * the document holds <script id="powgate-challenge" type="application/json">. Under node
 * (CommonJS) it only exports its functions for the tests; nothing starts.
 *
 * The decisions (challenge validation, verify body, response handling, reload counter)
 * are pure functions; `start(win)` is the browser glue and reaches every host API through
 * the window object it is given.
 */
(function (root, factory) {
  "use strict";
  const api = factory();
  if (typeof module === "object" && module !== null && typeof module.exports === "object") {
    module.exports = api;
  } else {
    root.PowgateClient = api;
    api.start(root);
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const PUZZLES = 4;                        // K, §4.1
  const MIN_BITS = 8;
  const MAX_BITS = 32;
  const MAX_RESUBMITS = 3;                  // §4.6 step 5
  const RETRY_AFTER_DEFAULT = 5;            // seconds
  const RETRY_AFTER_MAX = 60;               // seconds
  const MAX_RELOADS = 3;                    // §4.6 step 6
  const RELOAD_WINDOW_MS = 10 * 60 * 1000;
  const RELOAD_KEY_PREFIX = "powgate-reloads:";
  const VERIFY_URL = "/.powgate/verify";
  const WORKER_URL = "/.powgate/worker.js";
  const MAX_WORKERS = 4;
  const SLICE_MS = 50;                      // main-thread solving: work per slice
  const SLICE_NONCES = 4096;                // nonces per searchPuzzle call on the main thread
  const ANNOUNCE_MS = 10000;                // live-region update interval while solving

  // Elements of assets/challenge.html used by this script.
  const ELEMENT_IDS = {
    data: "powgate-challenge",
    working: "powgate-working",
    progress: "powgate-progress",
    elapsed: "powgate-elapsed",
    status: "powgate-status",
    button: "powgate-reload",
  };

  const STRINGS = {
    en: {
      title: "Checking your browser…",
      progressLabel: "Progress of the browser check",
      seconds: "{n} s",
      working: "Checking your browser: {done} of {total} steps done ({elapsed}).",
      sending: "Almost done…",
      busy: "The server is busy. Trying again in {seconds} s…",
      reloading: "Done. Loading the page…",
      restarting: "The check has to start again. Reloading…",
      invalid: "The check could not start because this page is damaged. Please reload the page.",
      failed: "Something went wrong during the check. Please reload the page.",
      cookies: "Your browser passed the check but did not keep its access cookie. " +
        "Please allow cookies for this site, then select Reload.",
      repeated: "The check failed several times in a row. This can happen when your network " +
        "connection changes. Select Reload to try again.",
      manualDone: "Done. Select Continue to open the page.",
      manualRetry: "The check did not succeed. Select Reload to try again.",
      reload: "Reload",
      proceed: "Continue",
    },
    tr: {
      title: "Tarayıcınız kontrol ediliyor…",
      progressLabel: "Tarayıcı kontrolünün ilerlemesi",
      seconds: "{n} sn",
      working: "Tarayıcınız kontrol ediliyor: {total} adımdan {done} tanesi tamamlandı ({elapsed}).",
      sending: "Neredeyse bitti…",
      busy: "Sunucu şu an meşgul. {seconds} sn sonra yeniden denenecek…",
      reloading: "Tamamlandı. Sayfa yükleniyor…",
      restarting: "Kontrolün yeniden başlaması gerekiyor. Sayfa yenileniyor…",
      invalid: "Bu sayfa bozuk olduğu için kontrol başlatılamadı. Lütfen sayfayı yeniden yükleyin.",
      failed: "Kontrol sırasında bir sorun oluştu. Lütfen sayfayı yeniden yükleyin.",
      cookies: "Tarayıcınız kontrolü geçti ancak erişim çerezini saklamadı. " +
        "Lütfen bu site için çerezlere izin verin, ardından Yeniden yükle düğmesine basın.",
      repeated: "Kontrol üst üste birkaç kez başarısız oldu. Bu, ağ bağlantınız değiştiğinde " +
        "olabilir. Yeniden denemek için Yeniden yükle düğmesine basın.",
      manualDone: "Tamamlandı. Sayfayı açmak için Devam düğmesine basın.",
      manualRetry: "Kontrol başarısız oldu. Yeniden denemek için Yeniden yükle düğmesine basın.",
      reload: "Yeniden yükle",
      proceed: "Devam",
    },
  };

  // ---------------------------------------------------------------------------------
  // Pure functions

  function pickLang(value) {
    return typeof value === "string" && value.toLowerCase() === "tr" ? "tr" : "en";
  }

  // The string `key` in language `lang`, with every {name} replaced by vars[name].
  function message(lang, key, vars) {
    const table = STRINGS[lang] || STRINGS.en;
    return table[key].replace(/\{(\w+)\}/g, function (all, name) {
      return vars && Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : all;
    });
  }

  function formatSeconds(lang, ms) {
    return message(lang, "seconds", { n: Math.floor(ms / 1000) });
  }

  const B64U_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  // §2.3: the bytes of `text` if it is the canonical unpadded base64url form of exactly
  // `size` bytes, otherwise null.
  function decodeBase64Url(text, size) {
    if (typeof text !== "string") return null;
    const rest = size % 3;
    if (text.length !== (size - rest) / 3 * 4 + (rest === 0 ? 0 : rest + 1)) return null;
    const out = new Uint8Array(size);
    let acc = 0, bits = 0, n = 0;
    for (let i = 0; i < text.length; i++) {
      const v = B64U_ALPHABET.indexOf(text.charAt(i));
      if (v < 0) return null;
      acc = (acc << 6) | v;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out[n++] = acc >>> bits;
        acc &= (1 << bits) - 1;
      }
    }
    return acc === 0 ? out : null;  // the unused low bits of the last character must be 0
  }

  function isIntegerIn(x, min, max) {
    return typeof x === "number" && Math.floor(x) === x && x >= min && x <= max;
  }

  // §4.6 step 1: validates the text of #powgate-challenge. Returns
  // { ok: true, challenge: { ts, bits, d, rand, seed, seedBytes, lang } } or
  // { ok: false, error } where error names the first field that failed.
  // `ts` must also be an integer in 0..2^53 - 1 (§2.6), as the verify body requires.
  // `lang` is informational: anything but "tr" means English.
  function parseChallenge(text) {
    let data;
    try {
      data = JSON.parse(text);
    } catch (err) {
      return { ok: false, error: "json" };
    }
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      return { ok: false, error: "json" };
    }
    if (data.v !== 1) return { ok: false, error: "v" };
    if (data.k !== PUZZLES) return { ok: false, error: "k" };
    if (!isIntegerIn(data.bits, MIN_BITS, MAX_BITS)) return { ok: false, error: "bits" };
    if (!isIntegerIn(data.ts, 0, Number.MAX_SAFE_INTEGER)) return { ok: false, error: "ts" };
    if (decodeBase64Url(data.rand, 16) === null) return { ok: false, error: "rand" };
    const seedBytes = decodeBase64Url(data.seed, 32);
    if (seedBytes === null) return { ok: false, error: "seed" };
    return {
      ok: true,
      challenge: {
        ts: data.ts,
        bits: data.bits,
        d: data.bits - 2,
        rand: data.rand,
        seed: data.seed,
        seedBytes: seedBytes,
        lang: pickLang(data.lang),
      },
    };
  }

  const NONCE_PATTERN = /^[0-9a-f]{16}$/;

  // §5.2: the canonical verify body. `rand` and `seed` are echoed as received; they are
  // validated base64url, so they need no escaping.
  function buildVerifyBody(challenge, nonces) {
    if (!Array.isArray(nonces) || nonces.length !== PUZZLES) {
      throw new TypeError("expected " + PUZZLES + " nonces");
    }
    for (let j = 0; j < PUZZLES; j++) {
      if (typeof nonces[j] !== "string" || !NONCE_PATTERN.test(nonces[j])) {
        throw new TypeError("nonce " + j + " is not 16 lowercase hex digits");
      }
    }
    return '{"v":1,"ts":' + challenge.ts + ',"bits":' + challenge.bits +
      ',"rand":"' + challenge.rand + '","seed":"' + challenge.seed +
      '","nonces":["' + nonces.join('","') + '"]}';
  }

  // §4.6 step 5: seconds to wait after a 429. `value` is the Retry-After header (null if
  // absent); only a plain non-negative integer counts, capped at 60, else 5.
  function retryAfterSeconds(value) {
    if (typeof value !== "string" || !/^[0-9]+$/.test(value)) return RETRY_AFTER_DEFAULT;
    return Math.min(Number(value), RETRY_AFTER_MAX);
  }

  // §4.6 step 5: what to do with a verify response. `status` is the HTTP status, or null
  // after a network error; `resubmits` counts the resubmissions of this body so far.
  //   { action: "resubmit", delayMs }  a 429 while fewer than 3 resubmissions were made
  //   { action: "reload", verified }   everything else; `verified` only for 204
  // A 400, a 403, a network error, a further 429 (handled like 403) and any status the
  // protocol does not name all lead to a reload for a fresh challenge.
  function responseAction(status, retryAfter, resubmits) {
    if (status === 204) return { action: "reload", verified: true };
    if (status === 429 && resubmits < MAX_RESUBMITS) {
      return { action: "resubmit", delayMs: retryAfterSeconds(retryAfter) * 1000 };
    }
    return { action: "reload", verified: false };
  }

  // §4.6 step 6: the sessionStorage key of the reload counter.
  function reloadKey(pathname, search) {
    return RELOAD_KEY_PREFIX + pathname + search;
  }

  // Automatic reloads recorded in the stored entry `raw` that still count at `now`: 0 for a
  // missing or malformed entry and for one whose `last` is more than 10 minutes old.
  function countedReloads(raw, now) {
    if (typeof raw !== "string") return 0;
    let entry;
    try {
      entry = JSON.parse(raw);
    } catch (err) {
      return 0;
    }
    if (entry === null || typeof entry !== "object") return 0;
    const count = entry.count, last = entry.last;
    if (!isIntegerIn(count, 0, Number.MAX_SAFE_INTEGER)) return 0;
    if (typeof last !== "number" || !isFinite(last) || now - last > RELOAD_WINDOW_MS) return 0;
    return count;
  }

  // §4.6 step 6, called before every automatic reload with the page's sessionStorage (or
  // null), the counter key and the time in milliseconds. Returns
  //   "reload"       the reload was counted ({"count":n,"last":now} stored): reload now;
  //   "limit"        it would be the fourth within the window: do not reload;
  //   "unavailable"  sessionStorage cannot be used: never reload automatically.
  // Nothing is written when the limit is reached.
  function noteReload(storage, key, now) {
    let raw;
    try {
      raw = storage.getItem(key);
    } catch (err) {
      return "unavailable";
    }
    const count = countedReloads(raw, now) + 1;
    if (count > MAX_RELOADS) return "limit";
    try {
      storage.setItem(key, JSON.stringify({ count: count, last: now }));
    } catch (err) {
      return "unavailable";
    }
    return "reload";
  }

  // Called by the reload button: forgets the automatic reloads counted for this page, so
  // the page the user asks for starts with a fresh counter (for example after allowing
  // cookies). Without usable sessionStorage there is nothing to forget.
  function forgetReloads(storage, key) {
    try {
      storage.removeItem(key);
    } catch (err) {
      // no usable sessionStorage
    }
  }

  // §4.6 step 3: min(4, navigator.hardwareConcurrency || 2), ignoring nonsense values.
  function workerCount(hardwareConcurrency) {
    const n = typeof hardwareConcurrency === "number" && hardwareConcurrency >= 1 ?
      Math.floor(hardwareConcurrency) : 2;
    return Math.min(MAX_WORKERS, n);
  }

  // Progress bar estimate: the share of solved puzzles or the share of the expected
  // 2^bits hashes already computed, whichever is larger; below 1 until all are solved.
  function progressFraction(solved, hashes, bits) {
    if (solved >= PUZZLES) return 1;
    return Math.min(0.99, Math.max(solved / PUZZLES, hashes / Math.pow(2, bits)));
  }

  // The console line logged after solving, used to calibrate the default difficulty.
  // workers = 0 means the puzzles were solved on the main thread.
  function solveLogLine(bits, workers, ms, hashes) {
    const time = Math.max(1, Math.round(ms));
    return "powgate: solved bits=" + bits + " d=" + (bits - 2) + " puzzles=" + PUZZLES +
      " workers=" + workers + " time_ms=" + time + " hashes=" + hashes +
      " rate_hps=" + Math.round(hashes * 1000 / time);
  }

  // ---------------------------------------------------------------------------------
  // Browser glue

  function setText(el, text) {
    if (el) el.textContent = text;
  }

  function sessionStorageOf(win) {
    try {
      return win.sessionStorage || null;
    } catch (err) {
      return null;  // reading the property throws when the browser blocks storage
    }
  }

  function delay(win, ms) {
    return new Promise(function (resolve) {
      win.setTimeout(resolve, ms);
    });
  }

  // Returns a function that calls `fn` in a new task, after the event loop has had its
  // turn. A MessageChannel message is not delayed like setTimeout(fn, 0), which browsers
  // clamp to 4 ms and throttle to about once per second in background tabs.
  function taskScheduler(win) {
    if (typeof win.MessageChannel !== "function") {
      return function (fn) {
        win.setTimeout(fn, 0);
      };
    }
    const channel = new win.MessageChannel();
    let pending = null;
    channel.port1.onmessage = function () {
      const fn = pending;
      pending = null;
      if (fn) fn();
    };
    return function (fn) {
      pending = fn;
      channel.port2.postMessage(0);
    };
  }

  // Solves the four puzzles with Web Workers or, without them, on the main thread.
  // onProgress(solved, hashes) reports progress. Resolves to { nonces, hashes, workers }.
  function solvePuzzles(win, challenge, onProgress) {
    return new Promise(function (resolve, reject) {
      const nonces = [null, null, null, null];
      const hashes = [0, 0, 0, 0];
      const workers = [];
      let solved = 0;
      let workersUsed = 0;
      let settled = false;
      let onMainThread = false;

      function totalHashes() {
        return hashes[0] + hashes[1] + hashes[2] + hashes[3];
      }

      function stopWorkers() {
        workers.forEach(function (worker) {
          worker.terminate();
        });
        workers.length = 0;
      }

      function solvedPuzzle(j, nonce, count) {
        if (settled || nonces[j] !== null) return;
        nonces[j] = nonce;
        hashes[j] = count;
        solved += 1;
        onProgress(solved, totalHashes());
        if (solved === PUZZLES) {
          settled = true;
          stopWorkers();
          resolve({ nonces: nonces, hashes: totalHashes(), workers: workersUsed });
        }
      }

      function fail(err) {
        if (settled) return;
        settled = true;
        stopWorkers();
        reject(err);
      }

      // Main-thread solving: the unsolved puzzles one after another, each from nonce 0,
      // in slices of about SLICE_MS that yield to the event loop.
      function solveOnMainThread(reason) {
        if (settled || onMainThread) return;
        onMainThread = true;
        stopWorkers();
        workersUsed = 0;
        win.console.warn("powgate: solving on the main thread (" + reason + ")");
        const sha = win.PowgateSha256;
        if (!sha || typeof sha.searchPuzzle !== "function") {
          fail(new Error("sha256.js is not loaded"));
          return;
        }
        for (let k = 0; k < PUZZLES; k++) {
          if (nonces[k] === null) hashes[k] = 0;  // unsolved puzzles restart from nonce 0
        }
        const later = taskScheduler(win);
        let j = nonces.indexOf(null), hi = 0, lo = 0, count = 0;
        function slice() {
          if (settled) return;
          const until = Date.now() + SLICE_MS;
          try {
            do {
              const r = sha.searchPuzzle(challenge.seedBytes, j, challenge.d, hi, lo, SLICE_NONCES);
              count += r.hashes;
              if (r.found) {
                solvedPuzzle(j, r.nonce, count);
                if (settled) return;
                j = nonces.indexOf(null);
                hi = 0;
                lo = 0;
                count = 0;
              } else if (r.exhausted) {
                throw new Error("no nonce below 2^64 solves puzzle " + j);
              } else {
                hi = r.hi;
                lo = r.lo;
              }
            } while (Date.now() < until);
          } catch (err) {
            fail(err);
            return;
          }
          hashes[j] = count;
          onProgress(solved, totalHashes());
          later(slice);
        }
        slice();
      }

      // One worker: gives it the next queued puzzle whenever it is idle.
      function startWorker(worker, queue) {
        let current = -1;
        function next() {
          current = queue.length > 0 ? queue.shift() : -1;
          if (current >= 0) {
            worker.postMessage({ seed: challenge.seedBytes, j: current, d: challenge.d });
          }
        }
        worker.onmessage = function (event) {
          if (settled || onMainThread) return;
          const msg = event.data;
          const valid = msg !== null && typeof msg === "object" && msg.j === current;
          if (valid && msg.type === "progress") {
            hashes[current] = typeof msg.hashes === "number" ? msg.hashes : hashes[current];
            onProgress(solved, totalHashes());
          } else if (valid && msg.type === "done" && typeof msg.nonce === "string" && NONCE_PATTERN.test(msg.nonce)) {
            solvedPuzzle(current, msg.nonce, typeof msg.hashes === "number" ? msg.hashes : 0);
            if (!settled) next();
          } else if (valid && msg.type === "error") {
            solveOnMainThread("worker error: " + msg.message);
          } else {
            solveOnMainThread("unexpected message from a worker");
          }
        };
        worker.onerror = function (event) {
          solveOnMainThread("worker error: " + (event && event.message ? event.message : "unknown"));
        };
        worker.onmessageerror = function () {
          solveOnMainThread("worker message error");
        };
        next();
      }

      if (typeof win.Worker !== "function") {
        solveOnMainThread("no Web Worker support");
        return;
      }
      const count = workerCount(win.navigator ? win.navigator.hardwareConcurrency : undefined);
      try {
        for (let i = 0; i < count; i++) workers.push(new win.Worker(WORKER_URL));
      } catch (err) {
        solveOnMainThread("cannot start Web Workers: " + (err && err.message ? err.message : err));
        return;
      }
      workersUsed = workers.length;
      const queue = [0, 1, 2, 3];
      workers.slice().forEach(function (worker) {
        startWorker(worker, queue);
      });
    });
  }

  // Posts the body and resubmits it after a 429 (§4.6 steps 4 and 5). Resolves to the
  // final { action: "reload", verified }.
  async function submit(win, els, lang, body) {
    for (let resubmits = 0; ; resubmits++) {
      let status = null, retryAfter = null;
      try {
        const response = await win.fetch(VERIFY_URL, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: body,
        });
        status = response.status;
        retryAfter = response.headers.get("Retry-After");
      } catch (err) {
        status = null;
      }
      win.console.info("powgate: verify status=" + (status === null ? "network-error" : status));
      const next = responseAction(status, retryAfter, resubmits);
      if (next.action !== "resubmit") return next;
      setText(els.status, message(lang, "busy", { seconds: next.delayMs / 1000 }));
      await delay(win, next.delayMs);
    }
  }

  // Shows an explanation and the reload button; no automatic action follows. The button
  // clears this page's reload counter, then reloads.
  function showProblem(win, els, lang, textKey, buttonKey) {
    if (els.working) els.working.hidden = true;
    setText(els.status, message(lang, textKey));
    const button = els.button;
    if (!button) return;
    button.textContent = message(lang, buttonKey);
    button.onclick = function () {
      const loc = win.location;
      forgetReloads(sessionStorageOf(win), reloadKey(loc.pathname, loc.search));
      loc.reload();
    };
    button.hidden = false;
    button.focus();
  }

  // §4.6 step 6: reload if the counter allows it, otherwise explain and offer the button.
  function reloadOrExplain(win, els, lang, verified) {
    const loc = win.location;
    const decision = noteReload(sessionStorageOf(win), reloadKey(loc.pathname, loc.search), Date.now());
    if (decision === "reload") {
      setText(els.status, message(lang, verified ? "reloading" : "restarting"));
      loc.reload();
    } else if (decision === "limit") {
      showProblem(win, els, lang, verified ? "cookies" : "repeated", "reload");
    } else {
      showProblem(win, els, lang, verified ? "manualDone" : "manualRetry", verified ? "proceed" : "reload");
    }
  }

  async function run(win, els, challenge) {
    const lang = challenge.lang;
    const started = Date.now();
    let solved = 0, hashes = 0, announced = 0;

    function render(announce) {
      const ms = Date.now() - started;
      setText(els.elapsed, formatSeconds(lang, ms));
      if (els.progress) els.progress.value = progressFraction(solved, hashes, challenge.bits);
      if (announce) {
        announced = ms;
        setText(els.status, message(lang, "working",
          { done: solved, total: PUZZLES, elapsed: formatSeconds(lang, ms) }));
      }
    }

    win.document.title = message(lang, "title");
    if (els.progress) els.progress.setAttribute("aria-label", message(lang, "progressLabel"));
    if (els.working) els.working.hidden = false;
    render(true);
    const ticker = win.setInterval(function () {
      render(Date.now() - started - announced >= ANNOUNCE_MS);
    }, 1000);

    let result;
    try {
      result = await solvePuzzles(win, challenge, function (nowSolved, nowHashes) {
        const milestone = nowSolved > solved;
        solved = nowSolved;
        hashes = nowHashes;
        render(milestone);
      });
    } catch (err) {
      win.clearInterval(ticker);
      win.console.error("powgate: " + (err && err.message ? err.message : err));
      showProblem(win, els, lang, "failed", "reload");
      return;
    }
    win.clearInterval(ticker);
    win.console.info(solveLogLine(challenge.bits, result.workers, Date.now() - started, result.hashes));
    setText(els.status, message(lang, "sending"));
    const outcome = await submit(win, els, lang, buildVerifyBody(challenge, result.nonces));
    reloadOrExplain(win, els, lang, outcome.verified);
  }

  // Starts the client on a challenge page; does nothing on any other document.
  function start(win) {
    const doc = win.document;
    if (!doc || typeof doc.getElementById !== "function") return;
    const els = {};
    Object.keys(ELEMENT_IDS).forEach(function (name) {
      els[name] = doc.getElementById(ELEMENT_IDS[name]);
    });
    if (!els.data) return;
    const parsed = parseChallenge(els.data.textContent);
    if (!parsed.ok) {
      // §4.6 step 1: show an error and stop. The text follows <html lang>.
      const html = doc.documentElement;
      win.console.error("powgate: invalid challenge (" + parsed.error + ")");
      showProblem(win, els, pickLang(html ? html.getAttribute("lang") : null), "invalid", "reload");
      return;
    }
    run(win, els, parsed.challenge).catch(function (err) {
      win.console.error("powgate: " + (err && err.message ? err.message : err));
    });
  }

  return {
    ELEMENT_IDS: ELEMENT_IDS,
    STRINGS: STRINGS,
    pickLang: pickLang,
    message: message,
    decodeBase64Url: decodeBase64Url,
    parseChallenge: parseChallenge,
    buildVerifyBody: buildVerifyBody,
    retryAfterSeconds: retryAfterSeconds,
    responseAction: responseAction,
    reloadKey: reloadKey,
    noteReload: noteReload,
    forgetReloads: forgetReloads,
    workerCount: workerCount,
    progressFraction: progressFraction,
    solveLogLine: solveLogLine,
    start: start,
  };
});
