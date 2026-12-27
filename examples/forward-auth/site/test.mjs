// Checks a setup of this directory (see compose.yaml), after ../test.mjs. That one is about
// powgate. This one is about what else a real site has: none of it may lead around powgate, or
// ask it twice.
//
//   node test.mjs            while everything runs
//   node test.mjs stopped    after "docker compose stop powgate"
//   node test.mjs frozen     after "docker compose pause powgate": it accepts and says nothing
//
// METRICS is the command that prints powgate's metrics; ../visitor.mjs has the other variables.

import assert from "node:assert/strict";
import { execSync } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";

import {
  AGENT,
  PAGE,
  SITE,
  assertChallenge,
  assertRefused,
  check,
  finish,
  isWebsite,
  request,
  setMode,
} from "../visitor.mjs";

const PROXY = /^PROXY=(\w+)$/m.exec(readFileSync(new URL(".env", import.meta.url), "utf8"))[1];
const METRICS =
  process.env.METRICS ??
  "docker compose exec -T app wget -q -O - http://127.0.0.1:9090/metrics";

// The setup for Nginx refuses what the others delete.
const isRefused = ({ status }) => PROXY === "nginx" && status === 400;

const PASSWORD = ["Authorization", `Basic ${Buffer.from("somebody:secret").toString("base64")}`];

// Addresses that the proxies answer in different ways, see extras/. The comments are about
// Nginx; for the others most of them are pages like any other.
const ADDRESSES = [
  "/",
  "/request",
  "/shop/request", // after an internal redirect
  "/old/request",
  "/about-us", // after a rewrite
  "/site.css", // a file
  "/no-such-page", // after an error page
];

// Whether an answer has something of the site, wherever that comes from.
function isOfTheSite(answer) {
  const marks = ['"target"', "A file of the site"];
  return isWebsite(answer) || marks.some((mark) => answer.text.includes(mark));
}

// How many requests powgate has judged. It shows a new number every 250 ms.
async function judged() {
  await sleep(300);
  const lines = execSync(METRICS, { encoding: "utf8" }).split("\n");
  const counts = lines.filter((line) => line.startsWith("powgate_requests_total{"));
  assert.ok(counts.length > 0, "there are no metrics");
  return counts.reduce((sum, line) => sum + Number(line.split(" ")[1]), 0);
}

// Offers to switch to these protocols, one line for each.
function offer(...protocols) {
  return [
    ["Connection", "Upgrade, HTTP2-Settings"],
    ...protocols.map((protocol) => ["Upgrade", protocol]),
    ["HTTP2-Settings", "AAMAAABkAAQAAP__"],
    ["Sec-WebSocket-Version", "13"],
    ["Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="],
  ];
}

const state = process.argv[2] ?? "running";
console.log(`${SITE.origin}, ${PROXY}, powgate ${state}`);

if (state === "running") {
  setMode("auto");

  await check("powgate judges every request once, whatever the proxy makes of it", async () => {
    for (const address of ADDRESSES) {
      const before = await judged();
      const answer = await request("GET", address, [AGENT, PAGE]);
      assert.ok(isOfTheSite(answer), `${address}: ${answer.status} ${answer.text.slice(0, 200)}`);
      assert.equal((await judged()) - before, 1, address);
    }
  });

  await check("no header that stands in for the URL gets to the application", async () => {
    // Nginx has a location of its own for each of these.
    for (const address of ["/request", "/shop/request", "/private/request"]) {
      const shown = async (...lines) => {
        const answer = await request("GET", address, [AGENT, PASSWORD, ...lines]);
        if (isRefused(answer)) return undefined;
        assert.equal(answer.status, 200, `${address} ${lines}`);
        return JSON.parse(answer.text);
      };
      const { target } = await shown();
      for (const name of [
        "X-Original-URL",
        "x-original-url",
        "X-Rewrite-URL",
        "X_Original_URL",
        "X_Original-URL",
        "X_Rewrite_URL",
        "X-Rewrite_URL",
        "X.Original.URL", // PHP reads a dot like an underscore
        "X.Rewrite.URL",
        "X.Original_URL",
      ]) {
        for (const lines of [[[name, "/admin"]], [[name, ""], [name, "/admin"]]]) {
          const arrived = await shown(...lines);
          if (!arrived) continue;
          assert.equal(arrived.target, target);
          const urls = arrived.headers
            .map(([header]) => header.toLowerCase().replace(/[^a-z0-9]/g, "-"))
            .filter((header) => /^x-(original|rewrite)-url$/.test(header));
          assert.deepEqual(urls, [], `${address} ${name}`);
        }
      }
    }
  });

  await check("a WebSocket gets through, in any spelling", async () => {
    for (const protocol of ["websocket", "WebSocket"]) {
      const answer = await request("GET", "/socket", [AGENT, ...offer(protocol)]);
      assert.equal(answer.status, 101, protocol);
      assert.equal(answer.headers.upgrade.toLowerCase(), "websocket");
      answer.socket.write("hello");
      const [echo] = await once(answer.socket, "data");
      assert.equal(echo.toString(), "hello");
      answer.socket.destroy();
    }
  });

  await check("no other protocol does", async () => {
    for (const protocols of [
      ["h2c"],
      ["H2C"],
      ["websocket, h2c"],
      ["h2c, websocket"],
      ["websocket", "h2c"],
      ["h2c", "websocket"],
    ]) {
      const what = JSON.stringify(protocols);
      const answer = await request("GET", "/socket", [AGENT, ...offer(...protocols)]);
      if (answer.status === 101) {
        answer.socket.destroy();
        // Fine if the proxy has made a WebSocket of it.
        assert.equal(answer.headers.upgrade.toLowerCase(), "websocket", what);
      }
      const shown = await request("GET", "/request", [AGENT, ...offer(...protocols)]);
      if (isRefused(shown)) continue;
      assert.equal(shown.status, 200, what);
      // An old Nginx passes on HTTP2-Settings, which means nothing without an offer of h2c.
      const { headers } = JSON.parse(shown.text);
      const offers = headers.filter(([header]) => header.toLowerCase() === "upgrade");
      for (const [, value] of offers) assert.equal(value.toLowerCase(), "websocket", what);
    }
  });

  setMode("always");

  await check("the gate closes for every address", async () => {
    // "/healthz" is a pass route, but this address is another one, although the application
    // may only see the end of it.
    for (const address of [...ADDRESSES, "/shop/healthz", "/private/request"]) {
      assertChallenge(await request("GET", address, [AGENT, PAGE, PASSWORD]), address);
      const refused = await request("GET", address, [AGENT, PASSWORD]);
      assertRefused(refused, "challenge_required", address);
    }
  });

  setMode("auto");

  if (PROXY === "nginx") {
    await check("a password still works, and is still needed", async () => {
      const locked = await request("GET", "/private/request", [AGENT, PAGE]);
      assert.equal(locked.status, 401);
      assert.equal(locked.headers["www-authenticate"], 'Basic realm="private"');
      const open = await request("GET", "/private/request", [AGENT, PAGE, PASSWORD]);
      assert.equal(open.status, 200);
      assert.ok(isOfTheSite(open));
    });
  }
}

if (state === "stopped") {
  await check("nothing of the site gets through without powgate", async () => {
    const status = { traefik: 500, caddy: 502, nginx: 500 }[PROXY];
    for (const address of [...ADDRESSES, "/healthz", "/shop/healthz", "/private/request"]) {
      for (const headers of [[PAGE], [], offer("websocket")]) {
        const answer = await request("GET", address, [AGENT, PASSWORD, ...headers]);
        assert.ok(!isOfTheSite(answer), `${address}: ${answer.status} ${answer.text}`);
        assert.equal(answer.status, status, address);
      }
    }
    const socket = await request("GET", "/socket", [AGENT, ...offer("websocket")]);
    assert.equal(socket.status, status);
  });
}

if (state === "frozen") {
  await check("the proxy does not wait for ever, and lets nobody in", async () => {
    // Caddy and Nginx try the older server afterwards, and ask powgate about that as well.
    const [status, seconds] = { traefik: [500, 35], caddy: [504, 15], nginx: [500, 15] }[PROXY];
    for (const address of ["/request", "/healthz"]) {
      const began = Date.now();
      const answer = await request("GET", address, [AGENT, PAGE], { seconds });
      console.log(`      ${address}: ${answer.status} after ${Math.round((Date.now() - began) / 1000)} s`);
      assert.ok(!isOfTheSite(answer), address);
      assert.equal(answer.status, status, address);
    }
  });
}

finish();
