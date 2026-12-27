// What the tests in this directory have in common: a visitor who can send anything, and the
// list of checks. It needs nothing but Node.js. Environment variables:
//
//   SITE      where the website is; default http://localhost:8080
//   SERVER    the address to connect to, if that is not the host in SITE
//   SET_MODE  the command that changes powgate's mode, which is added as its last word;
//             default: docker compose run --rm -T mode

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import http from "node:http";
import https from "node:https";

export const SITE = new URL(process.env.SITE ?? "http://localhost:8080");
export const SECURE = SITE.protocol === "https:";
const SERVER = process.env.SERVER ?? SITE.hostname;
const SET_MODE = process.env.SET_MODE ?? "docker compose run --rm -T mode";

export const AGENT = ["User-Agent", "powgate-forward-auth-test"];
export const PAGE = ["Accept", "text/html"];
const BITS = 16; // of level 1, which powgate.yaml leaves at its default

// Sends exactly these header lines, in this order and as often as they are there. The path is
// sent as it is written. If the server switches protocols, the answer has the socket.
export function request(method, path, headers = [], { body = "", seconds = 20 } = {}) {
  const lines = [["Host", SITE.host], ...headers];
  if (!headers.some(([name]) => name === "Connection")) lines.push(["Connection", "close"]);
  if (body) lines.push(["Content-Length", String(Buffer.byteLength(body))]);
  return new Promise((resolve, reject) => {
    const outgoing = (SECURE ? https : http).request({
      host: SERVER,
      port: SITE.port || (SECURE ? 443 : 80),
      servername: SITE.hostname,
      rejectUnauthorized: false, // these sites only exist on this computer
      method,
      path,
      headers: lines,
      agent: false,
      timeout: seconds * 1000,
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
    outgoing.on("upgrade", ({ statusCode, headers }, socket) =>
      resolve({ status: statusCode, headers, text: "", socket }),
    );
    outgoing.on("timeout", () => outgoing.destroy(new Error(`no answer within ${seconds} s`)));
    outgoing.on("error", reject);
    outgoing.end(body);
  });
}

// Whether an answer is one of the website (examples/compose/app/app.py), whatever its status.
export function isWebsite(answer) {
  return ["powgate demo", "There is no such page", '"demo"', "Unsupported method"].some((mark) =>
    answer.text.includes(mark),
  );
}

export function assertChallenge(answer, what = "") {
  assert.equal(answer.status, 503, what);
  assert.equal(answer.headers["retry-after"], "30", what);
  const challenge = challengeIn(answer.text);
  assert.equal(challenge.bits, BITS, what);
  return challenge;
}

export function assertRefused(answer, reason, what = "") {
  assert.equal(answer.status, 429, what);
  assert.deepEqual(JSON.parse(answer.text), { error: reason }, what);
}

export function challengeIn(page) {
  const json = /<script id="powgate-challenge" type="application\/json">(.*?)<\/script>/.exec(page);
  assert.ok(json, "there is no challenge in the page");
  return JSON.parse(json[1]);
}

// Solves a challenge like the script of the page (docs/PROTOCOL.md, 4.3): for each of four
// puzzles a number whose hash starts with enough zero bits. Returns what the page submits.
export function solve({ v, ts, bits, rand, seed }) {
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
export async function submit(solution, headers = []) {
  const type = ["Content-Type", "application/json"];
  const all = [AGENT, type, ...headers];
  const answer = await request("POST", "/.powgate/verify", all, { body: solution });
  assert.equal(answer.status, 204, answer.text);
  const [cookie, ...more] = answer.headers["set-cookie"];
  assert.equal(more.length, 0);
  return cookie;
}

export function setMode(mode) {
  const { status, stdout, stderr } = spawnSync(`${SET_MODE} ${mode}`, { shell: true });
  assert.equal(status, 0, `cannot set mode ${mode}: ${stdout}${stderr}`);
}

let failures = 0;

export async function check(name, run) {
  try {
    await run();
    console.log(`ok    ${name}`);
  } catch (error) {
    failures += 1;
    console.log(`FAIL  ${name}\n${String(error.message ?? error).replace(/^/gm, "      ")}`);
  }
}

export function finish() {
  console.log(failures ? `${failures} failed` : "all passed");
  // A check that has failed may have left a connection open, which would keep Node.js waiting.
  process.exit(failures ? 1 : 0);
}
