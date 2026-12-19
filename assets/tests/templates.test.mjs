// The page templates (PROTOCOL.md §4.5) and the stylesheet: placeholders, the CSP
// constraints of §7.3 (no inline script or style, nothing from other origins), the
// language and reason switches, and the contrast of the colour palette.

import { test } from "node:test";
import assert from "node:assert/strict";
import { client, readAsset, render, vectors } from "./support.mjs";

const CHALLENGE = readAsset("challenge.html");
const BLOCKED = readAsset("blocked.html");
const CSS = readAsset("challenge.css");

function count(text, needle) {
  return text.split(needle).length - 1;
}

function placeholders(text) {
  return [...text.matchAll(/\{\{[^}]*\}\}/g)].map((m) => m[0]);
}

function attributeValues(html, name) {
  return [...html.matchAll(new RegExp(`\\s${name}="([^"]*)"`, "gi"))].map((m) => m[1]);
}

// Checks shared by both templates.
function assertCommon(html, label) {
  assert.ok(html.startsWith("<!DOCTYPE html>\n"), `${label}: doctype first`);
  assert.ok(!html.startsWith("\ufeff"), `${label}: no BOM`);
  assert.match(html.slice(0, 200), /<head>\n<meta charset="utf-8">/, `${label}: charset first in head`);
  assert.match(html, /<meta name="viewport" content="width=device-width, initial-scale=1">/);
  assert.doesNotMatch(html, /\sstyle\s*=/i, `${label}: no style attributes`);
  assert.doesNotMatch(html, /<style\b/i, `${label}: no style elements`);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i, `${label}: no inline event handlers`);
  assert.doesNotMatch(html, /javascript:/i, `${label}: no javascript: URLs`);
  assert.doesNotMatch(html, /http-equiv/i, `${label}: no http-equiv (refresh, CSP) meta`);
  assert.doesNotMatch(html, /<(img|iframe|object|embed|form|base|link(?![^>]*rel="(stylesheet|icon)"))\b/i, label);
  for (const url of [...attributeValues(html, "src"), ...attributeValues(html, "href")]) {
    assert.ok(url.startsWith("/.powgate/"), `${label}: reserved powgate path, got ${url}`);
  }
  // Two links: the stylesheet and the icon, which keeps browsers from requesting
  // /favicon.ico, a tokenless request the gate would refuse and count.
  assert.deepEqual(attributeValues(html, "href"), ["/.powgate/challenge.css", "/.powgate/favicon.svg"], label);
  assert.equal(count(html, '<link rel="stylesheet" href="/.powgate/challenge.css">'), 1, label);
  assert.equal(count(html, '<link rel="icon" href="/.powgate/favicon.svg" type="image/svg+xml">'), 1, label);
  const ids = attributeValues(html, "id");
  assert.equal(new Set(ids).size, ids.length, `${label}: unique ids`);
  assert.equal(count(html, ' lang="en"'), count(html, ' lang="tr"'), `${label}: every text in both languages`);
  for (const cls of attributeValues(html, "class").flatMap((c) => c.split(/\s+/))) {
    assert.ok(CSS.includes("." + cls), `${label}: class ${cls} is styled`);
  }
}

// What the stylesheet leaves visible for a page language and reason: removes the
// elements that the language and reason rules of challenge.css hide, then the tags.
function visibleText(html, lang, reason) {
  let out = html.replace(/<head>[\s\S]*<\/head>/, "");
  const other = lang === "tr" ? "en" : "tr";
  const hiddenClass = reason === "rate_limited" ? "pg-if-challenge" : "pg-if-limited";
  const hide = [
    new RegExp(`<(\\w+)[^>]*\\slang="${other}"[^>]*>[\\s\\S]*?</\\1>`, "g"),
    new RegExp(`<(\\w+)[^>]*\\sclass="[^"]*\\b${hiddenClass}\\b[^"]*"[^>]*>[\\s\\S]*?</\\1>`, "g"),
  ];
  for (const re of hide) out = out.replace(re, "");
  return out.replace(/<noscript>[\s\S]*?<\/noscript>/, "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
}

test("challenge.html: each placeholder exactly once", () => {
  assert.deepEqual(placeholders(CHALLENGE).sort(), ["{{POWGATE_CHALLENGE}}", "{{POWGATE_LANG}}"]);
  assert.match(CHALLENGE, /^<!DOCTYPE html>\n<html lang="\{\{POWGATE_LANG\}\}">\n/);
  assert.equal(
    count(CHALLENGE, '<script id="powgate-challenge" type="application/json">{{POWGATE_CHALLENGE}}</script>'),
    1,
  );
});

test("challenge.html: no inline script except the JSON block, scripts deferred in order", () => {
  assertCommon(CHALLENGE, "challenge.html");
  const scripts = [...CHALLENGE.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  assert.equal(count(CHALLENGE.toLowerCase(), "<script"), scripts.length, "every script element is closed");
  const external = scripts.filter((m) => !/id="powgate-challenge"/.test(m[1]));
  assert.equal(scripts.length - external.length, 1, "one JSON block");
  assert.deepEqual(external.map((m) => m[1].trim()), [
    'src="/.powgate/sha256.js" defer',
    'src="/.powgate/challenge.js" defer',
  ]);
  for (const m of external) assert.equal(m[2], "", "no inline code");
  assert.doesNotMatch(CHALLENGE, /type="module"/);
});

test("challenge.html: the elements challenge.js uses, accessibility and noscript", () => {
  for (const id of Object.values(client.ELEMENT_IDS)) {
    assert.equal(count(CHALLENGE, ` id="${id}"`), 1, id);
  }
  assert.match(CHALLENGE, /<main\b/);
  assert.match(CHALLENGE, /<h1\b/);
  assert.match(CHALLENGE, /<p id="powgate-status"[^>]* role="status" aria-live="polite" aria-atomic="true">/);
  assert.match(CHALLENGE, /<div id="powgate-working"[^>]* hidden>/, "progress hidden until the script runs");
  assert.match(CHALLENGE, /<button id="powgate-reload"[^>]* type="button"[^>]* aria-describedby="powgate-status" hidden>/);
  assert.match(CHALLENGE, /<span id="powgate-elapsed"[^>]* aria-hidden="true">/, "the ticking counter is not announced");
  const noscript = /<noscript>([\s\S]*?)<\/noscript>/.exec(CHALLENGE);
  assert.ok(noscript, "noscript element");
  assert.match(noscript[1], /lang="en"[^>]*>[^<]*JavaScript/);
  assert.match(noscript[1], /lang="tr"[^>]*>[^<]*JavaScript/);
});

test("challenge.html: rendered with a challenge, the script finds it", () => {
  const c = vectors.challenge_seed;
  for (const [lang, json] of [["en", c.challenge_json_en], ["tr", c.challenge_json_tr]]) {
    const html = render(CHALLENGE, { POWGATE_LANG: lang, POWGATE_CHALLENGE: json });
    assert.doesNotMatch(html, /\{\{|\}\}/);
    const data = /<script id="powgate-challenge" type="application\/json">([^<]*)<\/script>/.exec(html);
    assert.equal(data[1], json);
    const parsed = client.parseChallenge(data[1]);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.challenge.lang, lang);
    const text = visibleText(html, lang, "");
    assert.ok(text.includes(lang === "tr" ? "Bir saniye" : "Just a moment"), text);
    assert.ok(!text.includes(lang === "tr" ? "Just a moment" : "Bir saniye"), text);
  }
});

test("blocked.html: each placeholder exactly once, on <html> and in one shared number", () => {
  assert.deepEqual(placeholders(BLOCKED).sort(), [
    "{{POWGATE_LANG}}", "{{POWGATE_REASON}}", "{{POWGATE_RETRY_AFTER}}",
  ]);
  assert.match(BLOCKED, /^<!DOCTYPE html>\n<html lang="\{\{POWGATE_LANG\}\}" data-reason="\{\{POWGATE_REASON\}\}">\n/);
  assert.equal(count(BLOCKED, "<strong>{{POWGATE_RETRY_AFTER}}</strong>"), 1);
});

test("blocked.html: no JavaScript, no refresh, loads only the stylesheet and the icon", () => {
  assertCommon(BLOCKED, "blocked.html");
  assert.doesNotMatch(BLOCKED, /<script/i);
  assert.doesNotMatch(BLOCKED, /refresh/i);
  assert.deepEqual(attributeValues(BLOCKED, "src"), []);
});

test("blocked.html: shows one language and one reason, with the wait time", () => {
  const expected = {
    "en challenge_required": ["One more step needed", "Please wait 30 s, then try again."],
    "tr challenge_required": ["Bir adım daha gerekiyor", "Lütfen 30 saniye bekleyip yeniden deneyin."],
    "en rate_limited": ["Too many requests", "Please wait 7 s, then try again."],
    "tr rate_limited": ["Çok fazla istek", "Lütfen 7 saniye bekleyip yeniden deneyin."],
  };
  const phrases = Object.values(expected).map((p) => p[0]);
  for (const [combo, [title, retry]] of Object.entries(expected)) {
    const [lang, reason] = combo.split(" ");
    const seconds = reason === "rate_limited" ? "7" : "30";
    const html = render(BLOCKED, { POWGATE_LANG: lang, POWGATE_REASON: reason, POWGATE_RETRY_AFTER: seconds });
    assert.doesNotMatch(html, /\{\{|\}\}/);
    const text = visibleText(html, lang, reason);
    assert.ok(text.startsWith(title + " "), `${combo}: ${text}`);
    assert.ok(text.endsWith(retry), `${combo}: ${text}`);
    for (const other of phrases.filter((p) => p !== title)) assert.ok(!text.includes(other), `${combo}: ${text}`);
  }
});

test("favicon.svg: tiny, static, self-contained, for light and dark tab strips", () => {
  const svg = readAsset("favicon.svg");
  assert.ok(Buffer.byteLength(svg) <= 1024, `${Buffer.byteLength(svg)} bytes`);
  assert.match(svg, /^[\t\n\x20-\x7e]*$/, "ASCII only");
  assert.ok(svg.startsWith('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'));
  assert.ok(svg.endsWith("</svg>\n"));
  // Nothing that runs or loads: no scripts, handlers, links, external CSS or embedded
  // documents; the namespace URI is the only URL and is never fetched.
  assert.doesNotMatch(svg, /<script|<foreignObject|<image|<use|<a\b|<!|<\?|\son[a-z]+\s*=|href|url\(|@import|javascript:/i);
  assert.doesNotMatch(svg.replace('xmlns="http://www.w3.org/2000/svg"', ""), /https?:|\/\//);
  assert.equal(count(svg, "<style>"), 1);
  assert.match(svg, /@media \(prefers-color-scheme:dark\)\{/);
});

test("challenge.css: self-contained, switches language and reason, dark mode and reduced motion", () => {
  assert.doesNotMatch(CSS, /@import|url\(|@font-face|https?:/i);
  assert.equal(count(CSS, "{"), count(CSS, "}"), "balanced braces");
  for (const rule of [
    'html:lang(tr) [lang="en"],\nhtml:not(:lang(tr)) [lang="tr"] {\n  display: none;\n}',
    '[data-reason="rate_limited"] .pg-if-challenge,\n[data-reason="challenge_required"] .pg-if-limited {\n  display: none;\n}',
    "[hidden] {\n  display: none !important;\n}",
    "@media (prefers-color-scheme: dark) {",
    "@media (prefers-reduced-motion: reduce) {",
    ".pg-button:focus {\n  outline: 3px solid var(--pg-accent);",
  ]) {
    assert.ok(CSS.includes(rule), rule);
  }
});

// WCAG 2 relative luminance and contrast ratio of two #rrggbb colours.
function luminance(color) {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(color.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a, b) {
  const [l1, l2] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (l1 + 0.05) / (l2 + 0.05);
}

function palette(block) {
  return Object.fromEntries([...block.matchAll(/--pg-([a-z-]+): (#[0-9a-f]{6});/g)].map((m) => [m[1], m[2]]));
}

test("challenge.css: readable contrast in light and dark mode", () => {
  const light = palette(/^:root \{[\s\S]*?\}/m.exec(CSS)[0]);
  const dark = palette(/@media \(prefers-color-scheme: dark\) \{[\s\S]*?\}\n\}/.exec(CSS)[0]);
  for (const [name, colors] of [["light", light], ["dark", dark]]) {
    assert.deepEqual(Object.keys(colors).sort(), ["accent", "bg", "muted", "on-accent", "surface", "text", "track"]);
    const pairs = [
      ["text", "surface", 4.5], ["muted", "surface", 4.5], ["text", "bg", 4.5],
      ["on-accent", "accent", 4.5],   // button label
      ["accent", "surface", 3],      // focus ring, progress bar, notice border
      ["accent", "track", 3],        // progress value against its track
    ];
    for (const [fg, bg, min] of pairs) {
      const ratio = contrast(colors[fg], colors[bg]);
      assert.ok(ratio >= min, `${name}: ${fg} on ${bg} is ${ratio.toFixed(2)}:1, need ${min}:1`);
    }
  }
});
