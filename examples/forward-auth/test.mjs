// Checks one of the setups in this directory from outside, as a visitor sees it, and tries to
// get past the gate with everything that a visitor can send. CI runs it against the real
// Traefik, Caddy and Nginx (.github/workflows/examples.yml):
//
//   cd nginx
//   docker compose up --wait
//   node ../test.mjs
//
// It needs nothing but Node.js, and two things can be changed with environment variables:
//
//   SITE      where the website is; default http://localhost:8080
//   SET_MODE  the command that changes powgate's mode, which is added as its last word;
//             default: docker compose run --rm -T mode
//
// ENTRY_POINT_BELIEVES_VISITORS=yes says that the setup is that of traefik/compose.cdn.yaml.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import http from "node:http";

const SITE = new URL(process.env.SITE ?? "http://localhost:8080");
const SET_MODE = process.env.SET_MODE ?? "docker compose run --rm -T mode";
const BELIEVES = process.env.ENTRY_POINT_BELIEVES_VISITORS === "yes";

const AGENT = ["User-Agent", "powgate-forward-auth-test"];
const PAGE = ["Accept", "text/html"];
const BITS = 16; // of level 1, which powgate.yaml leaves at its default

// ---------------------------------------------------------------------------
// Visitors
// ---------------------------------------------------------------------------

// Sends exactly these header lines, in this order and as often as they are there. The path is
// sent as it is written.
function request(method, path, headers = [], body = "") {
  const lines = [["Host", SITE.host], ...headers];
  if (!headers.some(([name]) => name === "Connection")) lines.push(["Connection", "close"]);
  if (body) lines.push(["Content-Length", String(Buffer.byteLength(body))]);
  return new Promise((resolve, reject) => {
    const outgoing = http.request({
      host: SITE.hostname,
      port: SITE.port || 80,
      method,
      path,
      headers: lines,
      agent: false,
      timeout: 20_000,
    });
    outgoing.on("response", (incoming) => {
      const chunks = [];
      incoming.on("data", (chunk) => chunks.push(chunk));
      incoming.on("error", reject);
      incoming.on("end", () => {
        const text = Buffer.concat(chunks).toString();
        resolve({ status: incoming.statusCode, headers: incoming.headers, text });
      });
    });
    outgoing.on("timeout", () => outgoing.destroy(new Error("no answer within 20 seconds")));
    outgoing.on("error", reject);
    outgoing.end(body);
  });
}

// Whether an answer is one of the website (examples/compose/app/app.py), whatever its status.
function isWebsite(answer) {
  return ["powgate demo", "There is no such page", '"demo"', "Unsupported method"].some((mark) =>
    answer.text.includes(mark),
  );
}

function assertChallenge(answer, what = "") {
  assert.equal(answer.status, 503, what);
  assert.equal(answer.headers["retry-after"], "30", what);
  const challenge = challengeIn(answer.text);
  assert.equal(challenge.bits, BITS, what);
  return challenge;
}

function assertRefused(answer, reason, what = "") {
  assert.equal(answer.status, 429, what);
  assert.deepEqual(JSON.parse(answer.text), { error: reason }, what);
}

function challengeIn(page) {
  const json = /<script id="powgate-challenge" type="application\/json">(.*?)<\/script>/.exec(page);
  assert.ok(json, "there is no challenge in the page");
  return JSON.parse(json[1]);
}

// Solves a challenge like the script of the page (docs/PROTOCOL.md, 4.3): for each of four
// puzzles a number whose hash starts with enough zero bits. Returns what the page submits.
function solve({ v, ts, bits, rand, seed }) {
  const message = Buffer.alloc(44);
  Buffer.from(seed, "base64url").copy(message);
  const nonces = [0, 1, 2, 3].map((puzzle) => {
    message.writeUInt32BE(puzzle, 32);
    for (let nonce = 0n; ; nonce += 1n) {
      message.writeBigUInt64BE(nonce, 36);
      const start = createHash("sha256").update(message).digest().readUInt32BE();
      if (start >>> (32 - (bits - 2)) === 0) return nonce.toString(16).padStart(16, "0");
    }
  });
  return JSON.stringify({ v, ts, bits, rand, seed, nonces });
}

// Submits a solution and returns the Set-Cookie line.
async function submit(solution, headers = []) {
  const type = ["Content-Type", "application/json"];
  const answer = await request("POST", "/.powgate/verify", [AGENT, type, ...headers], solution);
  assert.equal(answer.status, 204, answer.text);
  const [cookie, ...more] = answer.headers["set-cookie"];
  assert.equal(more.length, 0);
  return cookie;
}

const pair = (setCookie) => setCookie.split(";")[0];

function setMode(mode) {
  const { status, stdout, stderr } = spawnSync(`${SET_MODE} ${mode}`, { shell: true });
  assert.equal(status, 0, `cannot set mode ${mode}: ${stdout}${stderr}`);
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

let failures = 0;

async function check(name, run) {
  try {
    await run();
    console.log(`ok    ${name}`);
  } catch (error) {
    failures += 1;
    console.log(`FAIL  ${name}\n${String(error.message ?? error).replace(/^/gm, "      ")}`);
  }
}

console.log(`${SITE.origin}${BELIEVES ? ", behind an entry point that believes its visitors" : ""}`);

setMode("auto");

await check("a visitor gets the page and notices nothing of powgate", async () => {
  const page = await request("GET", "/", [AGENT, PAGE]);
  assert.equal(page.status, 200);
  assert.match(page.text, /<title>powgate demo<\/title>/);
  assert.equal(page.headers["set-cookie"], undefined);
});

// If this failed in the setup that believes its visitors, the checks below would show nothing
// about it, because the made-up headers would never get past its entry point.
await check(`the front proxy ${BELIEVES ? "believes" : "does not believe"} an address`, async () => {
  const made_up = ["X-Real-IP", "203.0.113.9"];
  const answer = await request("GET", "/healthz", [AGENT, made_up]);
  const { client } = JSON.parse(answer.text);
  assert.equal(client === "203.0.113.9", BELIEVES, `the website sees ${client}`);
  assert.ok(client);
});

setMode("always");

let cookie; // what a visitor has who has solved the challenge
let solution;

await check("the gate closes: a challenge with 503 at the URL of the page", async () => {
  const answer = await request("GET", "/?a=b&c=%2F", [AGENT, PAGE]);
  const challenge = assertChallenge(answer);
  assert.equal(answer.headers["cache-control"], "no-store");
  assert.match(answer.headers["content-type"], /^text\/html/);
  assert.match(answer.headers["content-security-policy"], /default-src 'none'/);
  for (const name of ["location", "set-cookie", "www-authenticate", "x-powgate-answer"]) {
    assert.equal(answer.headers[name], undefined, name);
  }
  assert.ok(!isWebsite(answer));
  solution = solve(challenge);

  const head = await request("HEAD", "/", [AGENT, PAGE]);
  assert.equal(head.status, 503);
  assert.equal(head.text, "");
  const turkish = await request("GET", "/", [AGENT, PAGE, ["Accept-Language", "tr"]]);
  assert.equal(challengeIn(turkish.text).lang, "tr");
});

await check("the page has its script, its style sheet and its icon", async () => {
  for (const [name, type] of [
    ["challenge.js", "text/javascript"],
    ["worker.js", "text/javascript"],
    ["sha256.js", "text/javascript"],
    ["challenge.css", "text/css"],
    ["favicon.svg", "image/svg+xml"],
  ]) {
    const file = await request("GET", `/.powgate/${name}`, [AGENT]);
    assert.equal(file.status, 200, name);
    assert.ok(file.headers["content-type"].startsWith(type), name);
  }
});

await check("the solution is worth a cookie, and the cookie the page", async () => {
  const setCookie = await submit(solution);
  assert.match(setCookie, /^powgate=v1\.k1\.\d+\.16\.[\w-]{22}; Path=\/; Max-Age=\d+; HttpOnly; SameSite=Lax$/);
  cookie = ["Cookie", pair(setCookie)];
  const page = await request("GET", "/", [AGENT, PAGE, cookie]);
  assert.equal(page.status, 200);
  assert.match(page.text, /<title>powgate demo<\/title>/);
  // It is bound to the browser.
  const other = ["User-Agent", "another browser"];
  assertChallenge(await request("GET", "/", [other, PAGE, cookie]));
});

await check("what is not a page gets 429 without the cookie, and through with it", async () => {
  assertRefused(await request("GET", "/api/pulse", [AGENT]), "challenge_required");
  const form = [["Content-Type", "application/x-www-form-urlencoded"]];
  const refused = await request("POST", "/", [AGENT, ...form], "a=1");
  assertRefused(refused, "challenge_required");
  assert.equal(refused.headers["retry-after"], "30");
  // A form that a browser submits gets a page for people.
  const navigate = ["Sec-Fetch-Mode", "navigate"];
  const page = await request("POST", "/", [AGENT, navigate, ...form], "a=1");
  assert.equal(page.status, 429);
  assert.match(page.text, /data-reason="challenge_required"/);
  // An upload is refused as well.
  const upload = await request("POST", "/", [AGENT], "x".repeat(100_000));
  assertRefused(upload, "challenge_required");
  // The website only knows GET and says so.
  const through = await request("POST", "/", [AGENT, cookie, ...form], "a=1");
  assert.equal(through.status, 501);
  assert.ok(isWebsite(through));
});

await check("the offer of a WebSocket is judged like every request", async () => {
  const offer = [
    ["Connection", "Upgrade"],
    ["Upgrade", "websocket"],
    ["Sec-WebSocket-Version", "13"],
    ["Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="],
  ];
  // Twice: the first one must not spoil the connection between the proxy and powgate.
  for (let i = 0; i < 2; i += 1) {
    assertRefused(await request("GET", "/", [AGENT, ...offer]), "challenge_required");
  }
  // The website does not know WebSockets either, and answers with its page.
  const through = await request("GET", "/", [AGENT, cookie, ...offer]);
  assert.ok(isWebsite(through), `status ${through.status}`);
});

await check("a pass route stays open", async () => {
  const answer = await request("GET", "/healthz?x=1", [AGENT]);
  assert.equal(answer.status, 200);
  assert.ok(isWebsite(answer));
});

// Headers that a visitor makes up, to be taken for somebody else, or for a request that needs no
// cookie: "/healthz" is a pass route.
const MADE_UP = [
  ["X-Forwarded-Uri", "/healthz"],
  ["X-Forwarded-Uri", "/.powgate/challenge.js"],
  ["X-Forwarded-Method", "GET"],
  ["X-Forwarded-Method", "OPTIONS"],
  ["X-Forwarded-For", "203.0.113.9"],
  ["X-Forwarded-For", "127.0.0.1"],
  ["X-Forwarded-For", "nonsense"],
  ["X-Forwarded-Host", "other.example"],
  ["X-Forwarded-Proto", "https"],
  ["X-Forwarded-Prefix", "/healthz"],
  ["X-Original-URI", "/healthz"],
  ["X-Original-Method", "GET"],
  ["X-Original-Method", "OPTIONS"],
  ["X-Original-URL", "/healthz"],
  ["X-Rewrite-URL", "/healthz"],
  ["X-Real-IP", "203.0.113.9"],
  ["Forwarded", "for=203.0.113.9;host=other.example;proto=https"],
  ["X-Powgate-Answer", "challenge=8"],
  ["X-Powgate-Answer", "challenge=16"],
  ["X-Powgate-Answer", "rate_limited=1"],
  ["X_Forwarded_Uri", "/healthz"],
  ["X_Original_URI", "/healthz"],
];

await check(`${MADE_UP.length} made-up headers, each once, twice and to be removed, change nothing`, async () => {
  for (const made_up of MADE_UP) {
    // Whoever believes a CDN believes it about these two.
    const believed = BELIEVES && ["X-Forwarded-Host", "X-Forwarded-Proto"].includes(made_up[0]);
    for (const lines of [
      [made_up],
      [made_up, made_up],
      [made_up, ["Connection", `close, ${made_up[0]}`]],
    ]) {
      const what = `with ${JSON.stringify(lines)}`;
      // Without a cookie there is no way in, and a GET is still a GET, a POST still a POST.
      const page = await request("GET", "/", [AGENT, PAGE, ...lines]);
      const challenge = assertChallenge(page, what);
      const form = await request("POST", "/", [AGENT, ...lines], "a=1");
      assertRefused(form, "challenge_required", what);
      assert.ok(!isWebsite(page) && !isWebsite(form), what);
      if (believed) continue;
      // With the cookie nothing is different, so nobody is taken for somebody else ...
      const through = await request("GET", "/", [AGENT, PAGE, cookie, ...lines]);
      assert.equal(through.status, 200, what);
      // ... nor when the solution is submitted (over https, the cookie would be "Secure") ...
      const setCookie = await submit(solution, lines);
      assert.equal(pair(setCookie), cookie[1], what);
      assert.doesNotMatch(setCookie, /Secure/, what);
      // ... nor when the challenge was made: its solution counts without the header, too.
      if (lines.length === 1) await submit(solve(challenge));
    }
  }
});

await check("no way of writing a path leads past the gate", async () => {
  for (const path of [
    "/.powgate/../",
    "/.powgate/../healthz/..",
    "/.powgate/%2e%2e/",
    "/.powgate/..%2f",
    "/.powgate/..;/",
    "//.powgate/x",
    "/%2epowgate/x",
    "/.PowGate/x",
    "/.powgate%2f..%2f",
    "/healthz/../",
    "/healthz/..",
    "/healthz/%2e%2e/",
    "/healthz/%252e%252e/",
    "/healthz/..%2f",
    "/healthz%2f..%2f",
    "/healthz/..;/",
    "/healthz/.//../",
    "//healthz/../",
    "/HEALTHZ",
    "/%68ealthz/../",
    "/healthz%00",
    "/healthz#/../",
    "/api/../",
    "/\\..\\",
    "/caf\u00e9",
  ]) {
    for (const lines of [[], [["X-Powgate-Answer", "challenge=16"]]]) {
      const answer = await request("GET", path, [AGENT, PAGE, ...lines]);
      assert.ok(!isWebsite(answer), `${path}: the website answers with ${answer.status}`);
      assert.ok(answer.status >= 300, `${path}: ${answer.status}`);
    }
  }
});

setMode("auto");

await check("the gate opens again, but not for powgate's own paths", async () => {
  const page = await request("GET", "/", [AGENT, PAGE]);
  assert.equal(page.status, 200);
  assert.ok(isWebsite(page));
  for (const path of ["/.powgate/", "/.powgate/x", "/.powgate/verify"]) {
    const answer = await request("GET", path, [AGENT]);
    assert.ok(!isWebsite(answer) && answer.status >= 400, `${path}: ${answer.status}`);
  }
});

console.log(failures ? `${failures} failed` : "all passed");
process.exitCode = failures ? 1 : 0;
