// Compatibility guard for the browser scripts: classic scripts (no modules), ES2017
// syntax and built-ins, and the CSP of PROTOCOL.md §7.3 (no eval, no inline style, no
// other origins). Node parses newer syntax too, so after compiling each file as a
// classic script this scans its code, with comments and string literals removed, for
// the constructs older browsers lack. It is a heuristic for code written in this style
// (no template literals with expressions, no quotes inside regular expressions).

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readAsset } from "./support.mjs";

const FILES = ["sha256.js", "worker.js", "challenge.js"];

function stripCommentsAndStrings(src) {
  let out = "";
  for (let i = 0; i < src.length;) {
    const c = src[i], next = src[i + 1];
    if (c === "/" && next === "/") {
      const end = src.indexOf("\n", i);
      i = end < 0 ? src.length : end;
    } else if (c === "/" && next === "*") {
      i = src.indexOf("*/", i + 2) + 2;
      out += " ";
    } else if (c === '"' || c === "'" || c === "`") {
      let j = i + 1;
      while (j < src.length && src[j] !== c) j += src[j] === "\\" ? 2 : 1;
      out += c + c;
      i = j + 1;
    } else {
      out += c;
      i += 1;
    }
  }
  return out;
}

const NEWER_THAN_ES2017 = [
  [/\?\.(?!\d)/, "optional chaining (ES2020)"],
  [/\?\?/, "nullish coalescing (ES2020)"],
  [/\|\|=|&&=/, "logical assignment (ES2021)"],
  [/\bBigInt\b|\b\d+n\b/, "BigInt (ES2020)"],
  [/\d_\d/, "numeric separators (ES2021)"],
  [/\bcatch\s*\{/, "optional catch binding (ES2019)"],
  [/\.\.\./, "spread/rest (object spread is ES2018)"],
  [/\bimport\b|\bexport\b/, "modules and dynamic import"],
  [/\bfor\s+await\b|\basync\s+function\s*\*|\basync\s*\*/, "async iteration (ES2018)"],
  [/#[A-Za-z_$]/, "private class members (ES2022)"],
  [/\bstatic\s*\{/, "class static blocks (ES2022)"],
  [/\(\?<|\\p\{/, "regex named groups, lookbehind or property escapes (ES2018)"],
  [/\.finally\s*\(/, "Promise.prototype.finally (ES2018)"],
  [/\.(flat|flatMap|matchAll|replaceAll|at|findLast|findLastIndex)\s*\(/, "methods newer than ES2017"],
  [/\b(fromEntries|allSettled|hasOwn|structuredClone|queueMicrotask|WeakRef|AggregateError|globalThis)\b/,
    "built-ins newer than ES2017"],
  [/\bPromise\.any\b/, "Promise.any (ES2021)"],
];

const CSP_UNSAFE = [
  [/\beval\s*\(|\bFunction\s*\(/, "eval or the Function constructor (CSP has no 'unsafe-eval')"],
  [/\.(innerHTML|outerHTML)\b|insertAdjacentHTML|document\.write/, "HTML injection"],
  [/\.style\b|\.cssText\b/, "inline style (CSP has no 'unsafe-inline')"],
  [/\blocalStorage\b|\bdocument\.cookie\b/, "storage the protocol does not use"],
];

for (const file of FILES) {
  test(`${file}: a classic ES2017 script within the CSP`, () => {
    const src = readAsset(file);
    assert.doesNotThrow(() => new vm.Script(src, { filename: file }), "compiles as a classic script");
    assert.ok(src.startsWith("/*\n * powgate: "), "starts with its description");
    assert.match(src, /"use strict";/);
    const code = stripCommentsAndStrings(src);
    for (const [pattern, what] of [...NEWER_THAN_ES2017, ...CSP_UNSAFE]) {
      const m = pattern.exec(code);
      assert.equal(m, null, `${what}: ${m && code.slice(Math.max(0, m.index - 40), m.index + 40)}`);
    }
    assert.doesNotMatch(src, /\b(https?|blob|data):\/?\//i, "no URLs of other origins, blob: or data:");
    assert.doesNotMatch(src, /setAttribute\(\s*["']style/, "no style attribute");
  });
}

test("the scripts reach only the same-origin powgate URLs", () => {
  const worker = readAsset("worker.js");
  assert.match(stripCommentsAndStrings(worker), /^\s*""\s*;\s*importScripts\(""\);/, "importScripts first");
  assert.ok(worker.includes('importScripts("/.powgate/sha256.js");'));
  const challenge = readAsset("challenge.js");
  for (const url of ['"/.powgate/verify"', '"/.powgate/worker.js"']) assert.ok(challenge.includes(url), url);
  const urls = [...FILES.map(readAsset).join("\n").matchAll(/"(\/[^"]*)"/g)].map((m) => m[1]);
  assert.deepEqual([...new Set(urls)].sort(), ["/.powgate/sha256.js", "/.powgate/verify", "/.powgate/worker.js"]);
});

test("the guard itself notices newer syntax", () => {
  const samples = [
    "a?.b", "a ?? b", "a ||= b", "10n", "1_000", "try {} catch {}", "f(...xs)", "({ ...o })",
    "import('x')", "for await (const x of y) {}", "class A { #p = 1 }", "/(?<y>\\d)/", "p.finally(f)",
    "xs.flat()", "Object.fromEntries(e)", "globalThis.x", "eval('1')", "new Function('')", "el.style.color = 1",
    "el.innerHTML = s",
  ];
  for (const sample of samples) {
    const code = stripCommentsAndStrings(sample);
    const hit = [...NEWER_THAN_ES2017, ...CSP_UNSAFE].some(([pattern]) => pattern.test(code));
    assert.ok(hit, sample);
  }
  for (const fine of ["a ? .5 : 1", "x ? y : z", "'a?.b' + \"??\"", "// a?.b\nx", "/* ... */ y", "a ** 2"]) {
    const code = stripCommentsAndStrings(fine);
    assert.ok(!NEWER_THAN_ES2017.some(([pattern]) => pattern.test(code)), fine);
  }
});
