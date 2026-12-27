# powgate protocol, version 1

This document is the wire contract between the powgate server (Rust) and the
challenge page client (JavaScript), and the reference for every byte the server
signs or parses. The two sides are implemented independently; where this text and
an implementation disagree, this text wins, and the test vectors in
[`vectors/vectors.json`](vectors/vectors.json) are its executable form.

The key words MUST, MUST NOT, SHOULD and MAY are to be read as in RFC 2119 and
RFC 8174.

Contents:

1. [Overview](#1-overview)
2. [Encodings](#2-encodings)
3. [Client context](#3-client-context)
4. [Challenge](#4-challenge)
5. [Verification](#5-verification)
6. [Token and cookie](#6-token-and-cookie)
7. [HTTP behaviour](#7-http-behaviour)
8. [Security notes](#8-security-notes)
9. [Test vectors](#9-test-vectors)

## 1. Overview

powgate sits between a TLS-terminating front proxy (Caddy, Nginx) and one
application. While the protection level is 0 it forwards everything, within the
limits of `ratelimit` routes and the concurrency caps (§7.4). When the
adaptive engine raises the level, for everyone or only for a client group that floods
by itself, requests to protected routes need a cookie **token** that proves the
browser solved a proof-of-work **challenge**. Those of clients on a list of suspects need one
at any time (§7.4).

```text
browser                         powgate                                  upstream
   | GET /page (no token)          |                                        |
   |------------------------------>|  level >= 1, navigation                |
   |  503 challenge page           |  seed = HMAC(secret, params ‖ context) |
   |<------------------------------|                                        |
   |  (Web Workers solve 4 puzzles)                                         |
   | POST /.powgate/verify         |                                        |
   |------------------------------>|  recompute seed, check the 4 hashes    |
   |  204 + Set-Cookie: powgate=…  |                                        |
   |<------------------------------|                                        |
   | GET /page (reload, token)     |                                        |
   |------------------------------>|  token MAC valid, bits >= required     |
   |                               |--------------------------------------->|
   |<-------------------------------------------- 200 (streamed) -----------|
```

Responsibilities:

* The **server** computes everything that involves the secret or the client's
  identity: the client context (§3), the seed (§4.2), verification (§5) and tokens
  (§6). It keeps no per-challenge state.
* The **client** only parses the challenge JSON (§4.5), finds nonces (§4.3, §4.4)
  and submits them (§5.1). It never computes hosts, IP blocks, User-Agent digests,
  seeds or MACs; it echoes `ts`, `bits`, `rand` and `seed` unchanged.

powgate can also stand beside the front proxy instead of between it and the application.
The front proxy then asks powgate about every request before it passes the request on. The
browser notices no difference. §7.11 says how the two talk to each other and what is
different from the rest of this document.

Time: `ts`, `exp` and `now` are unix seconds (UTC) from the server's wall clock.

## 2. Encodings

### 2.1 Notation

| Notation    | Meaning                                                                  |
|-------------|--------------------------------------------------------------------------|
| `a ‖ b`     | concatenation of byte strings                                            |
| `u8(n)`     | 1 byte                                                                   |
| `u16be(n)`  | 2 bytes, unsigned, big-endian                                            |
| `u32be(n)`  | 4 bytes, unsigned, big-endian                                            |
| `u64be(n)`  | 8 bytes, unsigned, big-endian                                            |
| `lp(x)`     | `u16be(len(x)) ‖ x`; `x` is at most 65 535 bytes                         |
| `HMAC(k, m)`| HMAC-SHA256 (RFC 2104, FIPS 180-4), 32 bytes                             |
| `SHA256(m)` | SHA-256, 32 bytes                                                        |
| `b64u(x)`   | unpadded base64url of `x` (§2.3)                                         |
| SP/HTAB     | the bytes `0x20` and `0x09`; "trim" removes them from both ends          |

### 2.2 MAC inputs

Every MAC input starts with an ASCII domain-separation label followed by one `0x00`
byte. Integers are fixed-width big-endian. Variable-length fields are wrapped in
`lp()`; fixed-length fields are not.

| Field       | Encoding                                     | Length    |
|-------------|----------------------------------------------|-----------|
| label       | ASCII, then `0x00`                           | fixed     |
| `ts`, `exp` | `u64be`                                      | 8         |
| `bits`      | `u8`                                         | 1         |
| `rand`      | raw bytes                                    | 16        |
| `kid`       | `lp(ASCII)`                                  | 2 + 1..8  |
| `host`      | `lp(bytes)` (§3.2)                           | 2 + 0..1024 |
| `ipblock`   | `lp(canonical encoding)` (§3.3)              | 2 + 6 or 2 + 18 |
| `ua_digest` | raw bytes (§3.3)                             | 32        |

The secret (the HMAC key) is the raw byte string configured by the operator
(`POWGATE_SECRET` or `secret_file`, see `CONFIG.md`), at least 32 bytes. The same
key serves both MACs; the labels keep them apart.

### 2.3 base64url

Binary values in JSON and in cookies use the URL-safe alphabet of RFC 4648 §5
(`A`–`Z`, `a`–`z`, `0`–`9`, `-`, `_`) **without padding**. Encoders always produce
the canonical form. Decoders MUST reject:

* any character outside the alphabet, including `=`, `+`, `/` and whitespace;
* any length other than the expected one: 16 bytes are exactly 22 characters,
  32 bytes are exactly 43 characters;
* non-canonical encodings, i.e. a last character whose unused low bits are not zero
  (for 16 bytes the last character must be one of `A`, `Q`, `g`, `w`; for 32 bytes
  its value must be a multiple of 4).

### 2.4 Decimal integers in tokens

`exp` and `bits` in a token (§6.1) are written in canonical decimal: ASCII digits
only, no sign, no leading zero unless the value is `0`, and within range
(`exp` ≤ 2^64 − 1, `bits` ≤ 255).

### 2.5 Nonces

In JSON a nonce is a string of exactly 16 characters from `0`–`9`, `a`–`f`
(lowercase), the big-endian hexadecimal form of a `u64`. Strings are used because
JavaScript numbers cannot represent every `u64`.

### 2.6 JSON

JSON texts are UTF-8 (RFC 8259) without a byte-order mark. Integers are written
without fraction or exponent. `ts` values stay within 0..2^53 − 1 so that
JavaScript represents them exactly.

### 2.7 Header values

HTTP header values are handled as bytes. "The field lines" of a header are all of
its lines in the order received. Where a header holds a comma-separated list, the
lines are read as one list in that order (RFC 9110 §5.3) and elements are trimmed of
SP/HTAB. "The first field line" is the first line only.

## 3. Client context

Challenges and tokens are bound to a **client context**: the effective host, the
client's IP block and a digest of its User-Agent.

### 3.1 Client IP

Input: the TCP peer address, the `X-Forwarded-For` field lines, and the
`trusted_proxies` networks. "Normalize" turns an IPv4-mapped IPv6 address
(`::ffff:a.b.c.d`) into the IPv4 address `a.b.c.d`; all other addresses are kept.
Membership tests use normalized addresses.

1. Normalize the peer. If it is not trusted, the client IP is the peer. Stop.
2. If there is no `X-Forwarded-For` field line, the client IP is the peer. Stop.
3. Walk the list (§2.7) **from right to left**. For each element:
   1. Trim SP/HTAB and parse it as a bare IP address: dotted-quad IPv4 without
      leading zeros, or IPv6 text form (RFC 4291 §2.2). Ports, brackets, zone
      identifiers (`%eth0`), empty elements and anything else are malformed.
   2. If it is malformed, the client IP is the peer. Stop.
   3. Normalize it. If it is not trusted, it is the client IP. Stop.
4. If every element was trusted, the client IP is the leftmost element.

Elements to the left of the client hop are never inspected, so a client cannot
influence the result by sending its own `X-Forwarded-For`.
Vectors: `client_ip_cases`.

### 3.2 Effective host and scheme

`peer_trusted` means the normalized TCP peer is in `trusted_proxies`.

**Effective host** (raw):

1. If `peer_trusted` and there is at least one `X-Forwarded-Host` field line: take
   the last line, take the part after its last comma (the whole line if there is
   none), trim SP/HTAB. If the result is not empty, it is the effective host.
2. Otherwise the value of the first `Host` field line; if there is no `Host`
   header, the authority of an absolute-form request target; otherwise the empty
   string.

The port, if present, is kept (`example.com:8443` and `example.com` are different
hosts). For MAC inputs the host is **lowercased**: bytes `A`–`Z` become `a`–`z`, all
other bytes are kept. A lowercased host longer than 1024 bytes cannot form a
context; the server answers `400` wherever it needs one (§7.1).
Vectors: `effective_host_cases`, `contexts`.

**Effective scheme**: `https` if `peer_trusted` and the part after the last comma of
the last `X-Forwarded-Proto` field line, trimmed, equals `https`
ASCII-case-insensitively; otherwise `http`. It only decides the cookie's `Secure`
attribute and the forwarded `X-Forwarded-Proto` (§7.8).
Vectors: `effective_scheme_cases`.

### 3.3 IP block, User-Agent digest, context encoding

**IP block**: normalize the client IP, then keep its first `p` bits and clear the
rest, where `p` is `cookie.ipv4_prefix` (default 24) for IPv4 and
`cookie.ipv6_prefix` (default 64) for IPv6. Canonical encoding:

```text
ipblock = u8(tag) ‖ u8(p) ‖ masked address
tag     = 0x04 (IPv4, 4 address bytes) or 0x06 (IPv6, 16 address bytes)
```

Examples (from `ip_blocks`):

| Client IP                              | Prefixes | Encoding (hex)                          |
|----------------------------------------|----------|-----------------------------------------|
| `203.0.113.77`                         | /24      | `0418cb007100`                          |
| `203.0.113.77`                         | /20      | `0414cb007000`                          |
| `::ffff:198.51.100.200`                | /24      | `0418c6336400`                          |
| `2001:db8:abcd:12:3456:789a:bcde:f012` | /64      | `064020010db8abcd00120000000000000000`  |
| `2001:db8:abcd:12:3456:789a:bcde:f012` | /60      | `063c20010db8abcd00100000000000000000`  |

**User-Agent digest**: `ua_digest = SHA256(value of the first User-Agent field
line, as raw bytes)`; if the header is absent, `SHA256("")`.

**Context encoding**, the common tail of every MAC input:

```text
ctx = lp(host) ‖ lp(ipblock) ‖ ua_digest
```

Vectors: `ip_blocks`, `ua_digests`, `contexts` (`encoding_hex`).

## 4. Challenge

### 4.1 Parameters

| Name                  | Value                                                         |
|-----------------------|---------------------------------------------------------------|
| `K`                   | 4 puzzles per challenge                                       |
| `bits`                | total difficulty, `MIN_BITS` ≤ `bits` ≤ `adaptive.max_bits`  |
| `MIN_BITS`            | 8                                                             |
| `MAX_BITS`            | 32 (upper bound for `adaptive.max_bits`)                      |
| `d`                   | per-puzzle difficulty, `bits − 2`                             |
| challenge TTL         | `challenge.ttl`, default 300 s                                |
| future skew allowance | 30 s                                                          |

Each puzzle needs on average `2^d` hashes, so a challenge needs on average
`K · 2^(bits − 2) = 2^bits` hashes. Splitting the work into four puzzles keeps the
mean and makes long solving times much rarer than one puzzle of `bits` bits would.

### 4.2 Seed

```text
seed = HMAC(secret, "powgate-chal-v1" ‖ 0x00 ‖ u64be(ts) ‖ u8(bits) ‖ rand ‖ ctx)
```

* `ts`: the server's current time when it issues the challenge;
* `bits`: the required total difficulty for the request (see `adaptive`);
* `rand`: 16 bytes from a cryptographically secure RNG, fresh per challenge;
* `ctx`: the context encoding of the requesting client (§3.3).

Vector `challenge_seed` gives the full MAC input in hex; `other_contexts` and
`other_parameters` show that changing any input changes the seed.

### 4.3 Puzzles

For `j` in 0..3 the client looks for a `nonce` (any `u64`) such that
`leading_zero_bits(H_j) ≥ d`, where

```text
H_j = SHA256(seed ‖ u32be(j) ‖ u64be(nonce))      ; 32 + 4 + 8 = 44 bytes
```

The 44-byte message fits in a single SHA-256 block (44 + 1 + 8 ≤ 64), so an
implementation can hash it with exactly one compression function call.
Vectors: `puzzle_hashes` (`message_hex`, `hash_hex`).

### 4.4 Leading zero bits

A 32-byte digest is read as a big-endian bit string: bit 0 is the most significant
bit (`0x80`) of byte 0, bit 255 the least significant bit of byte 31.
`leading_zero_bits` is the number of consecutive zero bits starting at bit 0, from
0 to 256; equivalently, `256 − bitlength(digest as a big-endian unsigned integer)`.
A digest satisfies difficulty `d` iff `leading_zero_bits ≥ d`.

Examples: `00 00 1f …` has 19; `0f …` has 4; `80 …` has 0.
Vectors: `leading_zero_bits`.

### 4.5 Challenge JSON and page templates

The challenge page embeds exactly this JSON (no whitespace, keys in this order,
integers in canonical decimal):

```text
{"v":1,"ts":<ts>,"bits":<bits>,"k":4,"rand":"<b64u(rand)>","seed":"<b64u(seed)>","lang":"<en|tr>"}
```

inside

```html
<script id="powgate-challenge" type="application/json">…</script>
```

`lang` is the page language (§7.3). Vector: `solved_challenge.challenge_json`.

powgate renders two HTML pages from UTF-8 templates in `assets/`, replacing every
occurrence of each placeholder literally. The values contain only ASCII letters,
digits and `_`, `-`, `"`, `:`, `,`, `{`, `}`, so no escaping is needed. A future
placeholder carrying arbitrary text would have to be HTML-escaped, and `<` inside
the JSON written as `\u003c`. Neither template is served under its own URL.

**Challenge page**, `assets/challenge.html` (body of the `503` of §7.3):

| Placeholder             | Occurs                                    | Replaced with                       |
|-------------------------|-------------------------------------------|-------------------------------------|
| `{{POWGATE_CHALLENGE}}` | exactly once, inside the script element   | the challenge JSON above            |
| `{{POWGATE_LANG}}`      | at least once                             | `en` or `tr` (e.g. `<html lang="…">`) |

**Blocked page**, `assets/blocked.html` (HTML body of the `429` responses of §7.7):

| Placeholder               | Occurs        | Replaced with                                        |
|---------------------------|---------------|------------------------------------------------------|
| `{{POWGATE_LANG}}`        | at least once | `en` or `tr`                                         |
| `{{POWGATE_REASON}}`      | at least once | `challenge_required` or `rate_limited`               |
| `{{POWGATE_RETRY_AFTER}}` | at least once | the `Retry-After` value in seconds, canonical decimal |

The blocked page contains no JavaScript, loads nothing but `/.powgate/challenge.css`
and `/.powgate/favicon.svg`, and does not refresh itself (no
`<meta http-equiv="refresh">`). It carries its text in both languages and for both
reasons and shows the right one through attributes and CSS, for example
`<html lang="{{POWGATE_LANG}}" data-reason="{{POWGATE_REASON}}">` with selectors such
as `html:lang(tr)` and `[data-reason="rate_limited"]`.

**Icon.** Both templates link the reserved icon
`<link rel="icon" href="/.powgate/favicon.svg" type="image/svg+xml">` (§7.1), so that
browsers showing a powgate page do not request `/favicon.ico`: that is an ordinary
path, which would be gated like any other request (`429 challenge_required` while
the level is at least 1) and counted by the adaptive engines. Browsers without SVG
favicon support (some older Safari versions) may still request `/favicon.ico`; such
a request is handled like any other request (§7.4).

### 4.6 Client algorithm

The bundled client (`assets/`) MUST:

1. Parse the text of `#powgate-challenge` as JSON. If `v` is not 1, `k` is not 4,
   `ts` is not an integer in 0..2^53 − 1, `bits` is not an integer in 8..32, or
   `seed` / `rand` are not valid base64url of 32 / 16 bytes (§2.3), show an error and
   stop (no automatic retry).
2. Find, for each `j` in 0..3, a nonce meeting §4.3 with `d = bits − 2`. Any valid
   nonce is accepted; the reference solver returns the smallest one.
3. Use at most 4 Web Workers, created from the same-origin URL
   `/.powgate/worker.js` (the CSP forbids `blob:` and `data:` workers). Without Web
   Worker support, solve on the main thread in slices that yield to the event loop.
4. Submit with `fetch("/.powgate/verify", { method: "POST", credentials:
   "same-origin", headers: { "Content-Type": "application/json" }, body })`, where
   `body` is the canonical JSON of §5.2.
5. Handle the response:
   * `204`: reload the page (`location.reload()`); the server has set the cookie.
   * `429`: wait `Retry-After` seconds, capped at 60 (5 if the header is missing or
     not a non-negative integer), then resubmit **the same body**; the solution
     stays valid until the challenge TTL. At most 3 resubmissions per challenge; a
     further `429` is handled like `403`.
   * `400`, `403` or a network error: reload to obtain a fresh challenge.
   * Any other status is handled like `403`.
6. Count automatic reloads in `sessionStorage` under the key
   `"powgate-reloads:" + location.pathname + location.search`, as JSON
   `{"count":<n>,"last":<milliseconds since the epoch>}`. An entry whose `last` is
   more than 10 minutes old counts as 0, so a later attack in the same tab starts
   afresh. Before every automatic reload (including the one after `204`, which
   catches browsers that refuse the cookie) increment `count` and set `last`; if
   `count` would exceed 3, do not reload: explain the problem (for example blocked
   cookies or a changing network) and offer a reload button. Without
   `sessionStorage`, never reload automatically; offer the button instead. The
   reload button first removes this page's entry from `sessionStorage` (if
   available) and then reloads, so a manual reload starts a fresh count.
7. Load nothing from other origins, use no inline scripts or styles (the CSP of
   §7.3 blocks them), and report progress in an `aria-live` region.

## 5. Verification

### 5.1 Request

```text
POST /.powgate/verify HTTP/1.1
Content-Type: application/json

{"v":1,"ts":…,"bits":…,"rand":"…","seed":"…","nonces":["…","…","…","…"]}
```

### 5.2 Body

The canonical body (what the client sends; vector `solved_challenge.verify_body`):

```text
{"v":1,"ts":<ts>,"bits":<bits>,"rand":"<b64u>","seed":"<b64u>","nonces":["<hex16>","<hex16>","<hex16>","<hex16>"]}
```

`nonces[j]` is the nonce of puzzle `j`. The server parses strictly. A body is
**bad** (→ `bad_request`) unless all of the following hold:

* it is at most 2048 bytes, valid UTF-8, without a byte-order mark, and holds
  exactly one JSON value, optionally surrounded by JSON whitespace;
* the value is an object with exactly the six keys `v`, `ts`, `bits`, `rand`,
  `seed`, `nonces`, each exactly once, in any order;
* `v` is the integer `1`;
* `ts` is an integer in 0..2^53 − 1, `bits` an integer in 0..255 (no fraction,
  exponent, sign, quotes, `true`/`false`, `null`, `NaN`);
* `rand` and `seed` are strings that decode to 16 and 32 bytes under §2.3;
* `nonces` is an array of exactly four strings, each matching §2.5.

Range checks on `bits` beyond 0..255 belong to §5.3, not to parsing.
Vectors: `valid_verify_bodies`, `invalid_verify_bodies`.

### 5.3 Server processing

The server handles `POST /.powgate/verify` in this order and stops at the first
failure:

| Step | Check                                                                                       | Failure                     |
|------|---------------------------------------------------------------------------------------------|-----------------------------|
| 1    | method is `POST`                                                                            | `405`, `Allow: POST`        |
| 2    | the verify rate limit of the client's IP block admits the request (`limits.verify_per_ip_per_min`), and its client group has a place left for a request in flight (`limits.per_block_in_flight`, §7.4), which it then holds until its response is complete | `429 rate_limited`   |
| 3    | `Content-Type` media type (before `;`, trimmed) is `application/json`, case-insensitively   | `400 bad_request`           |
| 4    | body size ≤ 2048 bytes (a larger `Content-Length` is refused before reading), received within `timeouts.header_read` | `400 bad_request` |
| 5    | strict parsing (§5.2)                                                                       | `400 bad_request`           |
| 6    | the client context can be formed (§3.2)                                                     | `400 bad_request`           |
| 7    | freshness: `ts ≤ now + 30` and `now − ts ≤ challenge.ttl`                                   | `403 expired`               |
| 8    | seed: `HMAC` of §4.2 over the submitted `ts`, `bits`, `rand` and this request's context equals the submitted `seed` (constant-time comparison) | `403 context_mismatch` |
| 9    | `MIN_BITS ≤ bits ≤ adaptive.max_bits`                                                       | `403 expired`               |
| 10   | for every `j`: `leading_zero_bits(SHA256(seed ‖ u32be(j) ‖ u64be(nonces[j]))) ≥ bits − 2`   | `403 invalid_solution`      |
| 11   | issue a token (§6) with `exp = ts + cookie.ttl` and this `bits`                             | –                           |

Step 9 comes after step 8 because only an authentic `bits` is worth judging; an
authentic value outside the range means the challenge was issued under a
configuration that no longer accepts it, which the client handles like an expired
challenge. Step 7 uses saturating arithmetic (no overflow for any `ts`). The place of
step 2 bounds how many connections one client group can hold with bodies that arrive
slowly; the rate limit cannot, because it counts per IP block, of which an IPv6 client
group has thousands.
Vectors: `verify_cases`, `content_type_cases`.

### 5.4 Responses

All JSON bodies are sent with `Content-Type: application/json`,
`Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

| Status | Body                              | When                                   |
|--------|-----------------------------------|----------------------------------------|
| `204`  | none, plus `Set-Cookie` (§6.5)    | success                                |
| `400`  | `{"error":"bad_request"}`         | steps 3–6                              |
| `403`  | `{"error":"expired"}`             | steps 7 and 9                          |
| `403`  | `{"error":"context_mismatch"}`    | step 8                                 |
| `403`  | `{"error":"invalid_solution"}`    | step 10                                |
| `405`  | `{"error":"method_not_allowed"}`  | step 1, with `Allow: POST`             |
| `429`  | `{"error":"rate_limited"}`        | step 2, with `Retry-After` (§7.7)      |

The `204` response also carries `Cache-Control: no-store`.

### 5.5 Replay

The server keeps no record of solved challenges. A solution can be submitted again
while the challenge is fresh, from the same context. This is harmless by design:

* the seed binds the solution to one context, so a replay elsewhere fails step 8;
* `exp` is derived from the challenge's `ts`, not from the time of submission, so
  every replay of one solution yields the **same** token and therefore the same
  rate-limit id (§6.6); replays cannot multiply the per-token rate limit;
* replays are limited by the verify rate limit (step 2);
* solves are not an input of the adaptive engines (`src/adaptive.rs`), so replays
  cannot talk the protection level down.

### 5.6 Context changes

If the client's IP block, User-Agent or host changes between receiving the
challenge and submitting it (for example a phone switching networks), step 8 fails
with `context_mismatch` and the client reloads to obtain a challenge for its new
context.

## 6. Token and cookie

### 6.1 Format

```text
token = "v1" "." kid "." exp "." bits "." mac
kid   = 1*8( %x61-7A / %x30-39 )        ; [a-z0-9], powgate issues "k1"
exp   = "0" / ( %x31-39 *19DIGIT )      ; unix seconds, value ≤ 2^64 − 1
bits  = "0" / ( %x31-39 *2DIGIT )       ; value ≤ 255
mac   = 22( ALPHA / DIGIT / "-" / "_" ) ; b64u of 16 bytes, canonical (§2.3)
```

A well-formed token is at most 59 bytes. Example (vector `solved_challenge.token`):
`v1.k1.1767227400.12.LiUZ-gqOAYyM_7b0eKat3Q`.

### 6.2 MAC

```text
mac = first 16 bytes of HMAC(secret, "powgate-tok-v1" ‖ 0x00 ‖ lp(kid) ‖ u64be(exp) ‖ u8(bits) ‖ ctx)
```

`ctx` is the context encoding (§3.3) of the request that solved the challenge. The
host, IP block and User-Agent are covered by the MAC but not written into the token.
Including the host keeps a token from one site from working on another site that
shares the secret.

### 6.3 Verification

A cookie value is checked in this order:

1. It matches the grammar of §6.1 exactly: no surrounding whitespace, no quotes,
   no other characters, all values in range. Otherwise **malformed**.
2. Its `kid` is a key id the server has (so far only `k1`). Otherwise **unknown kid**.
3. The MAC recomputed for this request's context equals `mac`, compared in
   constant time. Otherwise **bad MAC**.
4. `now < exp`. Otherwise **expired**.

The MAC is checked before expiry, so "expired" always describes an authentic token.
Vectors: `token_verification_cases`.

### 6.4 Cookies on a request

The cookie name is `cookie.name` (default `powgate`). The server splits every
`Cookie` field line on `;` and trims each piece of SP/HTAB; a piece is a token
cookie iff it starts with `<name>=` (exact bytes, case-sensitive); its value is the
rest of the piece. There may be several (for example one set by a sibling
subdomain for a parent domain), so the server:

1. verifies the first 8 token cookies in order of appearance and ignores the rest;
2. uses the valid one with the highest `bits` (the first one on ties);
3. if none is valid: "expired" if at least one failed only because it expired,
   otherwise "invalid"; with no token cookie at all, "missing".

A request **satisfies** the gate iff its result is a valid token with
`bits ≥ B`, where `B` is the currently required difficulty (§7.4).
Vectors: `cookie_header_cases`.

### 6.5 Set-Cookie

```text
Set-Cookie: <name>=<token>; Path=/; Max-Age=<exp − now>; HttpOnly; SameSite=Lax
```

followed by `; Secure` when the effective scheme (§3.2) is `https`. No `Domain`
attribute is sent, so the cookie is host-only. Because `exp = ts + cookie.ttl` and
the challenge was at most `challenge.ttl` old, `Max-Age` lies between
`cookie.ttl − challenge.ttl` and `cookie.ttl + 30`.
Vectors: `solved_challenge.token.set_cookie_http` and `set_cookie_https`.

### 6.6 Token id

The per-token rate limiter is keyed by the first 8 MAC bytes read as a big-endian
`u64` (`id_hex` in the vectors).

## 7. HTTP behaviour

### 7.1 Reserved paths

Requests whose path is `/.powgate` or starts with `/.powgate/` are handled by
powgate and **never forwarded**. They are not subject to routes, the allowlist, the
gate or the adaptive engines.

| Path                       | Methods     | Purpose                               |
|----------------------------|-------------|---------------------------------------|
| `/.powgate/verify`         | `POST`      | submit a solution (§5)                |
| `/.powgate/challenge.js`   | `GET, HEAD` | page script                           |
| `/.powgate/worker.js`      | `GET, HEAD` | Web Worker script                     |
| `/.powgate/sha256.js`      | `GET, HEAD` | SHA-256 used by the scripts           |
| `/.powgate/challenge.css`  | `GET, HEAD` | page style                            |
| `/.powgate/favicon.svg`    | `GET, HEAD` | page icon, linked by both templates (§4.5) |

Any other reserved path: `404` with `{"error":"not_found"}`. A wrong method on an
asset: `405` with `Allow: GET, HEAD` and `{"error":"method_not_allowed"}`. The page
templates (`assets/challenge.html`, `assets/blocked.html`) are not served as files.

Whenever the server needs a client context (the verify endpoint, and `challenge`
routes at level ≥ 1 except in mode `observe`, §7.4) and cannot form one (§3.2), it
answers `400` with `{"error":"bad_request"}`.

Outside `/.powgate/`, a request in asterisk form (`OPTIONS *`), which has no path to
route, and every `CONNECT` request also get `400` with `{"error":"bad_request"}`,
before the route is looked up: they are neither forwarded nor counted by the
adaptive engines. So does a path longer than 8 KiB (8192 bytes; the query does not
count), with `414` and `{"error":"uri_too_long"}`, which bounds the work of route
matching (§7.6). (With `forward_auth`, paths outside `/.powgate/` have another meaning,
§7.11.) On every listener, a request head larger than 64 KiB or with more
than 100 header lines gets `431 Request Header Fields Too Large`, without a body,
before any rule of this section.

### 7.2 Static assets

The five asset files are embedded in the binary from `assets/` and served with:

| Header                   | Value                                                     |
|--------------------------|-----------------------------------------------------------|
| `Content-Type`           | `text/javascript; charset=utf-8` (`.js`), `text/css; charset=utf-8` (`.css`), `image/svg+xml` (`.svg`) |
| `Cache-Control`          | `no-cache`                                                |
| `ETag`                   | `"<first 8 bytes of SHA256(content), 16 lowercase hex digits>"` |
| `X-Content-Type-Options` | `nosniff`                                                 |

A request whose `If-None-Match` contains that exact entity tag (or `*`) gets `304`
without a body. Query strings are ignored.

### 7.3 Challenge response

Sent for decision `Challenge` (§7.4):

```text
HTTP/1.1 503 Service Unavailable
Retry-After: 30
<page headers>
```

The **page headers** below are sent with both HTML responses of powgate, this one
and the HTML `429` of §7.7:

```text
Content-Type: text/html; charset=utf-8
Cache-Control: no-store
X-Robots-Tag: noindex, nofollow
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Content-Security-Policy: default-src 'none'; script-src 'self'; worker-src 'self'; child-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'
```

`child-src 'self'` repeats `worker-src` for Safari before 15.5, which does not
support `worker-src` and applies `child-src` to workers instead. `img-src 'self'`
allows the icon (§4.5).

The body is the rendered challenge template (§4.5) for a fresh challenge with
`bits = B`. A `HEAD` request gets the same status and headers without a body.
The challenge is served at the requested URL; there is no redirect and no
return-URL parameter.

**Language**: `tr` if the first comma-separated element of the first
`Accept-Language` field line, cut at its first `;`, trimmed, then cut at its first
`-`, equals `tr` case-insensitively; otherwise `en`. Vectors: `lang_cases`.

### 7.4 Decision table

For every request on a non-reserved path the server evaluates these rules in order;
the first matching row decides. `L` and `B` are the effective level and required
difficulty for the request (`Requirement` in the `adaptive` module): in mode `off`
`L = 0`; in mode `always` `L ≥ 1`; otherwise the adaptive engines decide, from the
levels that hold for everyone and those of the request's own client group (both below).
For a client on a list of suspects (below), `L ≥ 1` in every mode but `off`.
"Challenge route" includes unmatched requests (§7.6). A suspicious path is only
excluded from `pass` routes; it gets whichever other route matches it, or none.

| # | Allowlisted | Route action | `L`  | Token (§6.4)                                  | Navigation (§7.5) | Decision         | Response                                  |
|---|-------------|--------------|------|-----------------------------------------------|-------------------|------------------|-------------------------------------------|
| 1 | any         | `pass`       | any  | any                                           | any               | `Pass`           | forwarded                                 |
| 2 | any         | `ratelimit`  | any  | any                                           | any               | `RateLimitIp`    | forwarded, or `429 rate_limited`          |
| 3 | yes         | `challenge`  | any  | any                                           | any               | `Pass`           | forwarded                                 |
| 4 | no          | `challenge`  | 0    | any                                           | any               | `Pass`           | forwarded                                 |
| 5 | no          | `challenge`  | ≥ 1  | valid with `bits ≥ B`                         | any               | `RateLimitToken` | forwarded, or `429 rate_limited`          |
| 6 | no          | `challenge`  | ≥ 1  | missing, invalid, expired, or `bits < B`      | yes               | `Challenge{B}`   | `503` challenge page (§7.3)               |
| 7 | no          | `challenge`  | ≥ 1  | missing, invalid, expired, or `bits < B`      | no                | `TooManyRequests`| `429 challenge_required` (§7.7)           |

`RateLimitIp` consults the route's per-IP-block limiter (`per_ip_rps`, `burst`).
`RateLimitToken` consults the per-token limiter (`limits.per_token_rps`,
`limits.per_token_burst`) and, only if that admits, the per-IP-block cap for
verified traffic (`limits.per_block_rps`, `limits.per_block_burst`, unless
disabled); both must admit. The cap exists because a native solver can mint many
tokens per IP block (up to the verify limit every minute, each valid for
`cookie.ttl`), and per-token limits add up. Users behind one CGNAT address share
the cap, which is why it applies only in row 5: on `challenge` routes, at `L ≥ 1`,
to verified traffic. No other row consumes rate-limit quota. No request header ever
grants access: `Accept`, `Sec-Fetch-*` and `User-Agent` only choose between rows 6
and 7 and between HTML and JSON bodies (§7.7), or enter the context.

**Mode `observe`** is a dry run of mode `auto`. `L`, `B` and the matching row are found
as in `auto`, but rows 5 to 7 all mean `Pass`: the request is forwarded as at `L = 0`, no
limiter for verified traffic is consulted, and what would have been the answer of row 6
or 7 is only counted (§7.9), not reported to the adaptive engines. A request for which no
client context can be formed (§7.1) is treated as one without a token. `ratelimit` routes,
the caps below and the verify endpoint work as in every mode.

The mode can change at any time (§7.9). It is read once per request, so that a request is
treated either as in the old mode or as in the new one.

**Requests in flight.** A request that is to be forwarded (rows 1, 3 and 4, and rows
2 and 5 once the limiter has admitted it, which spends its quota) first takes one
of its client group's `limits.per_block_in_flight` places and holds it until the
response is complete. If the group holds all of them, the request gets
`429 rate_limited` with `Retry-After: 1` (§7.7) instead. This applies at every
level, on `pass` routes and to allowlisted clients too. An upgrade request also
needs a tunnel place (§7.8). A submission to the verify endpoint takes one of the same
places, before its body is read (§5.3, step 2). Other requests on reserved paths (§7.1)
and those that the gate or a limiter refuses take none: powgate answers them at once,
without reading a body, and closes the connection if a part of it is still missing. Nor
does a check of a front proxy (§7.11): what it lets through is not in powgate's hands.
The **client group** of the concurrency caps is the client IP's IP block for IPv4 (§3.3,
`cookie.ipv4_prefix`), and its network of `limits.ipv6_concurrency_prefix` bits
(default 48) for IPv6: wider than the /64 of tokens, which one allocation holds by
the thousands.

**What the adaptive engines measure.** Only requests with the `challenge` action from
clients that are not allowlisted (rows 4–7) are reported to the adaptive engines, with an
exception for those of suspects (**Suspects**, below).
Traffic on `pass` and `ratelimit` routes (rows 1–2) and that of allowlisted clients
(row 3), which the gate cannot stop, never influences a level. Every engine has a
**shared level** for everyone. Unless `adaptive.source_share` is `null`, it also
measures each client group (as defined above) by itself: a group that reaches
`source_share` times a threshold gets a level **of its own**, starting with the very
request that crosses the line, and from then on its requests do not count towards the
shared level of that engine. `L` and `B` are the largest level and the largest
difficulty among the shared levels and the group's own levels, in the global engine and
in that of the route, if it has one. The full rules are in CONFIG.md (`adaptive`) and
`src/adaptive.rs`; they are not part of the wire contract.
Vectors: `decision_cases` (the complete table, 192 rows).

**Suspects.** With `suspects` (CONFIG.md), a client is a suspect if its IP (§3.1) lies in a
network of at least one of the lists, unless it is allowlisted or its address is not public
(loopback, private, shared, link-local, unique local). In every mode but `off`, a request of a
suspect with the `challenge` action has `L ≥ 1` and `B ≥ suspects.bits`: the larger of this
and of what the levels ask for counts, as between two engines. This concerns the request, not
its client group.

The adaptive engines hear of such a request only if it has a valid token with
`bits ≥ suspects.bits`. Then it is reported like any other, and if a level asks for more bits,
so is the refusal. Without such a token, row 6 or 7 applies with the levels of that moment, and
nothing is reported, neither the request nor the refusal. In mode `observe`, where the request
is forwarded all the same, that includes the upstream's answer.

### 7.5 Navigation

A request is **navigation-like** iff

* if a `Sec-Fetch-Mode` header is present: its first field line, trimmed, equals
  `navigate` case-insensitively;
* otherwise: some `Accept` field line contains `text/html` case-insensitively.

It is a **navigation** iff it is navigation-like and its method is exactly `GET` or
`HEAD`. Navigations get the challenge page (row 6 of §7.4); navigation-like
requests with other methods, such as form submissions, get HTML `429` bodies
(§7.7). Vectors: `navigation_cases` (`expected` is "navigation", `wants_html` is
"navigation-like").

### 7.6 Route matching and suspicious paths

The request path is the path component of the request target (before `?`), as raw
bytes. Route matching only reads it; the request target is forwarded unchanged
(§7.8).

Upstreams disagree about which spellings name the same path: WSGI and ASGI servers
percent-decode it, Express and ASP.NET compare it case-insensitively, Rails merges
`//`, Tomcat drops `;` path parameters, and servers such as nginx resolve
dot-segments. Some applications decode a path that their server has decoded
already, IIS reads `%u0061` as `a`, lenient UTF-8 decoders read overlong forms such
as `%c1%a1` as `a`, and Windows ignores trailing dots and spaces in names. So
`/%61pi/x`, `/API/x`, `//api/x`, `/api;v=1/x`, `/x/../api/x`, `/%2561pi/x`,
`/%u0061pi/x`, `/%c1%a1pi/x` and `/api./x` may all reach the application's
`/api/x`. The two kinds of route therefore match differently:

* `ratelimit` and `challenge` routes add protection. They match every spelling
  whose normal forms `N1`, `N∞` or `Nw` (below) lie under the normal forms of their
  prefix.
* `pass` routes remove protection. They match only the exact raw spelling of their
  prefix, as whole path segments, and only when the path is not suspicious (below),
  that is, has none of the forms that upstreams commonly resolve to somewhere else.

Normalization can therefore only widen protection: it moves other spellings onto
`ratelimit` and `challenge` routes, but never onto a `pass` route. A spelling other
than the exact one falls through to the later routes, or matches no route.

**Matching.** Routes are tried in configuration order; the first one that matches
under its own rule decides:

* `pass`: the `prefix` is a byte-wise prefix of the raw path (case-sensitive) that
  ends at a segment boundary, and the path is not suspicious. At a segment boundary
  means that the `prefix` ends with `/`, or that the path equals the `prefix`, or
  that the byte of the path after the `prefix` is `/`;
* `ratelimit` and `challenge`: `N1(prefix)` covers `N1(path)`, `N∞(path)` or
  `Nw(path)`, or `N∞(prefix)` covers `N∞(path)`, where a form of the path also
  counts with a strip prefix removed (below). A normalized prefix covers a form if
  it is a byte-wise prefix of it, or if it ends with `/` and the form is the prefix
  without that `/`: `/admin/` also covers the bare directory `/admin`, as Express,
  Rails and ASP.NET route both alike. `/` has no bare form.

The two kinds of prefix differ on purpose. For a `pass` route, which forwards
without any check, the prefix is a path-segment prefix: `/oauth/callback` matches
`/oauth/callback` itself (with any query, which is not part of the path) and
`/oauth/callback/x`, but not `/oauth/callback-x`, `/oauth/callbackx` or
`/oauth/callback;x`, and `/webhooks/` matches what starts with it. For `ratelimit`
and `challenge` routes, which add protection, the prefix is a plain string prefix of
the normal forms, deliberately broad: `/api` also protects `/apix` and `/api-v2/x`,
and a trailing slash restricts it to a directory (and its bare name).

**Strip prefixes.** PHP front controllers (Symfony or Laravel behind nginx
`try_files ... /index.php`) route `/index.php/admin/x` as `/admin/x`. The
configuration key `path_normalization.strip_prefixes` lists such path prefixes, of
one or more whole segments (default `["/index.php"]`; an empty list turns this
off). When a form of the path (`N1`, `N∞` or `Nw`) equals one of them, after
normalization, or continues it with `/`, a `ratelimit` or `challenge` route also
compares the rest of that form, `/` if nothing is left: `/index.php/admin/x`,
`/INDEX.PHP/Admin/x` and `/index.php./admin/x` reach the route `/admin/`, and
`/index.php` itself counts as `/`. Only a leading prefix is removed, and only once:
`/app/index.php/admin/x` and `/index.php/index.php/admin/x` stay as they are. Strip
prefixes never apply to `pass` routes, and a `ratelimit` or `challenge` prefix must
be written without them (see `routes` in `CONFIG.md`).

The comparison of `N∞(path)` with `N∞(prefix)` lets a prefix that has to be written
with escapes that `N1` keeps match the spellings that decode to the same bytes: the
prefix `/%C3%BCr%C3%BCn/` (`/ürün/`) matches `/ürün/x` in raw UTF-8 and
`/%25C3%25BCr%25C3%25BCn/x`, and `/a%3Ab/` matches `/a:b/x`. The normal forms of
each prefix are computed when the configuration is loaded. If no route matches, the
request gets the `challenge` action without a route engine or route limiter (§7.4).
The normal forms of the path are only needed when a `ratelimit` or `challenge` route
is tried, and each is computed at most once per request.

**Normal form `N1`.** `N1(p)`, also written `N(p)`, is the result of these steps, in
order:

1. In one left-to-right pass, percent-decode every escape `%XX` (two hex digits,
   either case) whose byte is unreserved (`A`–`Z`, `a`–`z`, `0`–`9`, `-`, `.`, `_`,
   `~`), `/` (`%2F`), `\` (`%5C`) or `;` (`%3B`). Every other escape, `%25`
   included, and every `%` that is not followed by two hex digits stay as they are.
   One exception keeps `N1` idempotent: an escape whose byte is a hex digit
   (`0`–`9`, `A`–`F`, `a`–`f`) also stays encoded when the output of this step so
   far ends with `%`, or with `%` and one hex digit, because decoding it would form
   an escape that is not in the path. So `%%34%31` becomes `%%341`: its `%34` stays
   encoded instead of forming `%41`. As `%25` is never decoded, double encoding
   (`%2541`) stays too.
2. Replace every `\` with `/`.
3. Cut every segment (the pieces between `/` characters) at its first `;`, which
   drops path parameters: `/a;v=1/b` becomes `/a/b`.
4. Merge every run of `/` into one `/`, and prepend `/` if the path does not start
   with `/`. `N1` of the empty path is `/`.
5. Remove dot-segments as in RFC 3986 §5.2.4: `/a/b/../c` becomes `/a/c`, `/..`
   becomes `/`, `/a/.` becomes `/a/`.
6. Lowercase the ASCII letters `A`–`Z`; every other byte stays.

With the prefix `/api/`, the paths `/%61pi/x`, `//api/x`, `/API/x`, `/x/../api/y`,
`/api;v=1/x` and `/api%2Fx` match through `N1`, while `/api/../x` (`N1` is `/x`)
does not. If a prefix contains no `%` and is its own `N1`, a path that starts with
it and is not suspicious also has an `N1` under it: a `ratelimit` or `challenge`
route then matches every path that the strict rule would match, and other
spellings besides.

**Normal form `N∞`.** `N∞(p)` decodes like the most lenient upstream:

1. Decode in rounds until a round changes nothing, at most 4 rounds. A round is
   one left-to-right pass that replaces every escape `%XX` (two hex digits, either
   case; `%25` included) with its byte and every IIS escape `%uXXXX` (`u` in either
   case, four hex digits) with the UTF-8 encoding of U+XXXX (a surrogate on its
   own, in three bytes), followed by one left-to-right pass that replaces every
   overlong UTF-8 form of an ASCII byte with that byte. Such a form is `C0` or `C1`
   followed by a continuation byte (`80`–`BF`), or `E0`, `F0 80`, `F8 80 80` or
   `FC 80 80 80` followed by `80` or `81` and a continuation byte `c`; its byte is
   `((x & 1) << 6) | (c & 3F)`, where `x` is the byte before `c`. Bytes that a round
   produces are only decoded by the next round.
2. Steps 2 to 6 of `N1`.

So `/%2561pi/x`, `/%4%31pi/x`, `/%u0061pi/x` and `/%c1%a1pi/x` all have the `N∞`
`/api/x`, and `/webhooks/%%32e%%32e/admin` and `/webhooks/%e0%80%ae%e0%80%ae/admin`
have `/admin`. Four rounds resolve four levels of encoding (`%25252561` becomes `a`),
not five (`%2525252561` becomes `%61`).

**Normal form `Nw`.** `Nw(p)` is `N1(p)` with every segment read as Windows, IIS
and some Java servers read names, and then every run of `/` merged into one `/`. In
each segment, where `%20`, `%3a` and `%24` count as a space, `:` and `$`:

1. an NTFS stream suffix is cut off: the segment ends before its first `:` if `:$`
   follows later in it, as in `admin::$INDEX_ALLOCATION`, `file::$DATA` or
   `admin:$i30:$INDEX_ALLOCATION`;
2. the trailing run of `.` and spaces is removed;
3. the leading run of spaces is removed (as legacy Spring does).

So `/api./x`, `/api%20/x`, `/API.%20./x`, `/%20api/x`, `/api::$DATA/x` and
`/api%3A%3A%24DATA/x` all have the `Nw` `/api/x`, while `/a:b/x` and `/a::b/x` keep
their colons. The dot-segments are gone before the trimming, as in Windows path
normalization, which evaluates `.` and `..` segments before it trims trailing
periods and spaces (Microsoft, "File path formats on Windows systems"): a segment
such as `..%20` or `...` is trimmed to an empty segment, never resolved as `..`.

All three forms start with `/` and contain no `//`, no `.` or `..` segment, no `;`,
no `\` and no ASCII uppercase letter. `N1(N1(p)) = N1(p)` and `Nw(Nw(p)) = Nw(p)`;
`N∞(N∞(p)) = N∞(p)` unless four rounds did not decode everything in `p`.

**Suspicious paths.** A path is *suspicious* iff

1. it contains a backslash (`\`) or a byte above `7F`, or
2. it contains a `%` that is not followed by two hex digits, or
3. it contains an escape `%XX` (two hex digits, any letter case) of `/`, `\`, NUL,
   `%` or `;` (`%2f`, `%5c`, `%00`, `%25`, `%3b`), or of a byte above `7F` (`%80`
   to `%ff`), or
4. one of its segments (the pieces between `/` characters), after cutting it at its
   first `;` and replacing every `%2e` / `%2E` with `.`, equals `.` or `..`.

Rule 3 lists encoded separators (`%2f`, `%5c`), NUL (`%00`), double encoding
(`%25`) and the encoded path-parameter delimiter (`..%3b` is `..` to a server that
decodes before it drops path parameters). Rule 2 covers a `%` that a second
decoding pass may complete (`%%32e` and `%2%65` are `%2e` after one pass, then `.`)
and IIS escapes (`%u002e`). Rules 1 and 3 keep out every non-ASCII byte, escaped or
raw: overlong UTF-8 (`%c0%ae`, `%e0%80%ae`) is `.` to a lenient decoder, and a
fullwidth dot (`%ef%bc%8e`, or its raw bytes) is `.` after Unicode normalization.
After one decoding pass, a path that matches a `pass` route is therefore pure ASCII
without `%`, so no further decoding, lenient UTF-8 decoder or Unicode normalization
can give it a new dot-segment or separator. Thus `/webhooks/../admin`,
`/webhooks/%2e%2e/admin`, `/webhooks/%252e%252e/admin`, `/webhooks/%%32e%%32e/admin`
or `/webhooks/%ef%bc%8e%ef%bc%8e/admin` never match the `pass` prefix `/webhooks/`.
The price is that a path with non-ASCII characters (`/caf%C3%A9`) never matches a
`pass` route either.

**Limits.** These spellings can still reach a weaker route than the upstream would
give them:

* Unicode case folding and normalization. The normal forms only lowercase ASCII
  letters and only decode, so a `ratelimit` or `challenge` route does not match a
  spelling that needs Unicode rules to reach its prefix: `/adm%C4%B1n` for `/admin`
  (dotless `ı`, which .NET's case-insensitive comparison equates with `i`),
  `/%C5%BFearch` for `/search` (`ſ`, equated with `s`), or fullwidth letters such as
  `/%EF%BD%81pi/x` for `/api/` (NFKC). Such a path does not match a `pass` route
  either.
* Combinations of the forms. A spelling that needs two of them, such as
  `/api%252e/x` (decoded twice, then a trailing dot) or `/api%c0%ae/x` (an overlong
  dot, then trimmed), matches neither through `N∞` nor through `Nw`. `Nw(path)` is
  only compared with `N1(prefix)`, so the prefix `/a./b/` does not match `/a/b/x`.
* More than four levels of encoding.
* Windows 8.3 short names: `/ADMINI~1/x` may be `/administrator/x` on a FAT or
  NTFS volume that keeps short names, but depends on the files on the disk, so no
  normal form resolves it.
* Front controllers that are not strip prefixes, or that are not at the start of
  the path (`/app/index.php/admin`), and more than one of them in a row.
* The first route wins. A route matches under any of the forms, and routes are tried
  in configuration order, so when several `ratelimit` or `challenge` routes match a
  path under different forms, the first one decides, even if the upstream
  implements the form under which a later one matches: `/api/%252e%252e/search`
  matches `/api/` through `N1`, although an upstream that decodes twice serves
  `/search`. Likewise a path is matched by where it normalizes to:
  `/api/../search` matches `/search`, not `/api/`, even for an upstream that does
  not resolve dot-segments.

Vectors: `normalized_path_cases`, `path_variant_cases`, `suspicious_path_cases`,
`route_match_cases`.

### 7.7 `429` responses

| Reason               | Cause                                                                 | `Retry-After`                                   |
|----------------------|-----------------------------------------------------------------------|-------------------------------------------------|
| `challenge_required` | decision `TooManyRequests`                                            | `30`                                            |
| `rate_limited`       | a limiter refused: `RateLimitIp`, `RateLimitToken` (per-token limiter or per-IP-block cap), or the verify limiter; or the client group holds all its `limits.per_block_in_flight` places (§7.4) | for a limiter, seconds until it would admit the next request, rounded up, at least 1; for requests in flight, `1` |

The verify endpoint always answers with the JSON form. Every other `429` uses the
**HTML form** when the request is navigation-like (§7.5), whatever its method, and
the **JSON form** otherwise. A `HEAD` request gets the status and headers without a
body.

JSON form, with the body `{"error":"<reason>"}`:

```text
HTTP/1.1 429 Too Many Requests
Content-Type: application/json
Cache-Control: no-store
X-Content-Type-Options: nosniff
Retry-After: <seconds>
```

HTML form, with the rendered blocked page (§4.5) as body, `{{POWGATE_REASON}}` set
to the reason and `{{POWGATE_RETRY_AFTER}}` to the `Retry-After` value:

```text
HTTP/1.1 429 Too Many Requests
Retry-After: <seconds>
<page headers of §7.3>
```

powgate's other refusals and errors always use the JSON form above, with their own
status and code and without `Retry-After` unless stated: those of the verify
endpoint (§5.4), `400 bad_request` (§7.1),
`403 forbidden` (§7.9), `404 not_found`, `405 method_not_allowed` (with `Allow`),
`408 request_timeout` (the client's request body was too slow, §7.8),
`414 uri_too_long` (§7.1), `500 internal_error` (the operating system's random
number generator failed), `502 bad_gateway` and `504 gateway_timeout` (§7.8), and
`503 too_many_tunnels` (with `Retry-After: 30`, §7.8). Only `431` (§7.1) has no
body.

### 7.8 Forwarding

For decision `Pass`, and for `RateLimitIp` / `RateLimitToken` when the limiter
admits the request, once the request holds a place among its client group's
requests in flight (§7.4):

* Method, request target (path and query) and body are forwarded unchanged; powgate
  speaks HTTP/1.1 to the upstream given by `upstream`. An absolute-form target is
  sent in origin form, and if the request has no `Host`, the target's host becomes
  its `Host` header.
* `Host` is forwarded as received.
* Hop-by-hop headers are removed from requests and responses: `Connection`,
  `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`, `Proxy-Authorization`,
  `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`, and every header named in
  `Connection` except `Host`. Upgrade requests keep `Connection: upgrade` and
  `Upgrade` (see Upgrades below).
* These request headers are always removed: `Expect` (powgate answers
  `100-continue` itself, so an upstream that saw it could wait for a body that is
  already on its way), `X-Original-URL` and `X-Rewrite-URL` (some frameworks route
  by them, which would bypass the path that the gate judged), and `Forwarded`
  (RFC 7239; applications behind powgate should rely on the `X-Forwarded-*` headers
  below).
* When the peer is not a trusted proxy (§3.1), these request headers are removed
  too: every `X-Forwarded-*` header (powgate then sets its own `X-Forwarded-For`,
  `X-Forwarded-Proto` and `X-Forwarded-Host`, below), every `X-Original-*` header,
  `X-Host`, and the client-IP headers `X-Client-IP`, `True-Client-IP`, `Client-IP`,
  `CF-Connecting-IP`, `Fastly-Client-IP` and `X-Cluster-Client-IP`. Applications
  behind proxies believe these for the client's address, the original URL or host,
  and the user that an authenticating proxy vouches for (`X-Forwarded-User`,
  `X-Forwarded-Email`, `X-Forwarded-Groups`, `X-Forwarded-Client-Cert`). From a
  trusted proxy they are passed on, apart from the three that powgate sets.
* `X-Forwarded-For`: if the peer is trusted and the request has `X-Forwarded-For`
  field lines, those lines joined with `, ` and followed by `, <peer>`; otherwise
  exactly `<peer>` (an untrusted peer's `X-Forwarded-For` is dropped). `<peer>` is
  the normalized TCP peer address.
* `X-Real-IP`: the client IP (§3.1), replacing every received `X-Real-IP` line.
* `X-Forwarded-Proto`: the effective scheme (§3.2).
* `X-Forwarded-Host`: the effective host (§3.2) as received, not lowercased;
  omitted when empty.
* **Aliases** of the names above never reach the application, whoever sends them. A
  header name may also contain ``!#$%&'*+.^_`|~`` (RFC 9110 §5.6.2), and an alias has any
  of these characters in the place of at least one `-`: `X_Original_URL`,
  `X.Forwarded.User`, `X_Real-IP`. Applications that get headers as CGI variables (PHP,
  WSGI, Rack and others) read some or all of them like a `-`, and so cannot tell an
  alias from the name itself. Trusted proxies write the names with `-`, so an alias that
  comes through one of them is a client's. The names above are the hop-by-hop headers in
  the list (not those that only `Connection` names), the headers that are always removed,
  those that only trusted proxies can send, and the four that powgate sets. powgate
  itself only believes the names with `-` (§3).
* `Cookie`: every token cookie (§6.4) is removed; the remaining pieces are joined
  with `"; "` into one `Cookie` header, which is omitted when nothing remains.
  Vectors: `strip_cookie_cases`.
* All other request headers are forwarded unchanged, also `X_Request_Id`.
* Responses, including `text/event-stream`, are streamed without buffering.
  powgate adds no headers to proxied responses.
* If the upstream cannot be reached or fails before sending a response head:
  `502` with `{"error":"bad_gateway"}`.
* Until the response head arrives, three limits apply. When one runs out while
  powgate waits for the client's next piece of body, the client is the slow side:
  `408` with `{"error":"request_timeout"}`, the upstream request is abandoned, and
  the client connection is closed, as its body was not read to the end. Otherwise
  the upstream is: `504` with `{"error":"gateway_timeout"}`.
  * `timeouts.upstream` is a progress timeout: its deadline lies that long after the
    latest progress, which is sending the request (connecting included), each piece
    of the request body passed on, and the end of the body.
  * `timeouts.upload_min_rate` (unless `null`) bounds the time that the client may
    keep powgate waiting for the body, in all, to 10 seconds or `received ÷ rate`
    seconds, whichever is longer, where `received` is the body bytes delivered so
    far. Only waiting for the client counts, not time in which the upstream does
    not read. Running out of it is always the client's fault (`408`).
  * `timeouts.upload` (if set): the body must be complete that long after
    forwarding started.

**Upgrades.** A request is an upgrade request iff it is HTTP/1.1, some element of
its `Connection` lines is `upgrade` (case-insensitive), it has at least one
`Upgrade` line, and no element of its `Upgrade` lines is `h2c`. Such a request
keeps `Connection: upgrade` and its `Upgrade` lines. Before it is forwarded, it
takes one of the `limits.max_tunnels` places and one of its client group's (§7.4)
`limits.per_block_tunnels` places; without them it gets `503` with
`{"error":"too_many_tunnels"}` and `Retry-After: 30`, always as JSON. If the
upstream answers `101`, powgate returns the `101` and copies bytes in both
directions until either side closes, nothing moves in either direction for
`timeouts.tunnel_idle`, or shutdown starts (§7.10); the tunnel holds its places,
and its connection's place under `limits.max_connections`, until then. A `101` in
answer to any other request becomes `502`.

An offer of `h2c` is not forwarded as an upgrade: the request goes upstream as a
plain request, without `Upgrade` and the headers that `Connection` names (such as
`HTTP2-Settings`), because an HTTP/2 connection through powgate would carry
requests that the gate never sees.

### 7.9 Admin API and metrics

The admin API is served only on `admin_listen`, which is unset (disabled) by default and
must be a loopback address. There is no authentication: the `Host` check below only stops
web pages that use DNS rebinding, so every local process can use the API, and so can
a server-side request forgery (SSRF) bug in another service on the same machine.
Connections to it do not count against `limits.max_connections` (§7.10).

Every request is first checked for a loopback `Host`: the first `Host` field line
must be, case-insensitively, `localhost`, `127.0.0.1` or `[::1]`, optionally
followed by `:` and 1 to 5 digits, with nothing else (no whitespace, no trailing
dot). Otherwise, including when `Host` is absent, the answer is `403` with
`{"error":"forbidden"}` (`Content-Type: application/json`, `Cache-Control:
no-store`). This keeps a web page whose DNS name was rebound to `127.0.0.1` from
switching protection off. Vectors: `admin_host_cases`.

| Request                         | Response                                                                           |
|---------------------------------|------------------------------------------------------------------------------------|
| `GET /healthz`, `HEAD /healthz` | `200`, `text/plain; charset=utf-8`, `Cache-Control: no-store`, body `ok\n`         |
| `GET /status`, `HEAD /status`   | `200`, `application/json`, `Cache-Control: no-store`: `version`, `uptime_secs`, `mode`; `would_refuse`: `navigation` and `other`, the requests since the start that the gate would have refused if the mode had been `auto` and not `observe` (rows 6 and 7 of §7.4); the global engine (`global`) and every route engine (`routes`), see below; limiter statistics (`limiters`); and `connections`: `open` and `max` (connections of the proxy listener, `limits.max_connections`), `tunnels` and `max_tunnels`, `requests_in_flight` and `blocks_in_flight` (the requests that hold a place in flight, §7.4, and the client groups they come from), and only with `forward_auth` `check_open` and `check_max`, the same as `open` and `max` for the check listener (§7.11); and only with `suspects` the lists of suspects (`suspects`), see below. Informational; the shape may change before 1.0 |
| `GET /metrics`, `HEAD /metrics` | `200`, `text/plain; version=0.0.4; charset=utf-8`, `Cache-Control: no-store`: the metrics below |
| `PUT /mode`                     | a body of at most 64 bytes, received within `timeouts.header_read`: `off`, `observe`, `auto` or `always`, case-sensitive, surrounding ASCII whitespace ignored, whatever the `Content-Type`. `204`, effective immediately but not saved (a restart uses `mode` from the configuration); a change of mode is logged at `warn`. Any other body: `400 {"error":"bad_request"}` |

An engine in `/status` has these fields. Rates are per second, averaged over the
engine's window, as of its last one-second tick.

| Field | Meaning |
|-------|---------|
| `level`, `bits` | the shared level (whatever the mode) and its difficulty |
| `rps`, `not_found_per_sec`, `gated_per_sec` | everything the engine has measured: requests, upstream `404`s and requests refused for lack of a token |
| `counted` | an object with the same three rates for the part that the shared level is computed from: without what client groups with a level of their own have sent (§7.4) |
| `sources` | an object about client groups: `tracked`, how many are measured by themselves at the moment (at most `limits.max_keys`); `gated`, how many had a level of their own at the last tick; `untracked_hits`, how many events since the start came from a group that found the table full and therefore only counted together with everyone else's. All 0 if `adaptive.source_share` is `null` |
| `calm_for_secs` | since when the shared level has been calm, or `null` |
| `required` | `level` and `bits` that a request must meet with the mode applied, unless its group's own level or a list of suspects asks for more; 0 in the modes `off` and `observe` |
| `index`, `prefix` | only in `routes`: the route's position and prefix |

An element of `suspects` stands for one list (§7.4) and has these fields:

| Field | Meaning |
|-------|---------|
| `name` | its name in the configuration |
| `networks` | how many networks it has at the moment; one that is there twice counts once |
| `updated` | when the file that is in use was last modified, in unix seconds; `null` as long as none has been |
| `requests` | requests of its clients since the start by the row of §7.4 that applied to them, or in mode `observe` would have applied: `verified` (row 5), `navigation` (row 6) and `other` (row 7). A client on several lists counts on each |
| `problem` | what is wrong with the file, so that it is not in use as it is now, or `null` |

`/status` names no client networks; those of groups that get a level of their own are
only logged.

A `HEAD` request gets the status and headers without a body. Other paths: `404`;
other methods on these paths: `405` with `Allow`.

**Metrics listener.** `metrics_listen`, unset by default, may be any address. It serves
`GET` and `HEAD` of `/metrics` and `/healthz` with the answers above, and nothing else of
the admin API: `405` with `Allow: GET, HEAD` for other methods on these two paths, `404`
for every other path. It does not check the `Host`, because a scraper asks for the name
under which it knows powgate, and nothing can be changed here. It has no authentication:
whoever can connect can read the numbers below, the prefixes of the routes with engines
of their own, the names of the lists of suspects, and the mode.

**Metrics.** `/metrics` is in the Prometheus text format, version 0.0.4. The values of the
labels come from the fixed sets below and from the configuration, never from a request,
and every series exists from the start; those about checks (§7.11) only with
`forward_auth`, and those about lists of suspects only with `suspects`. A text is served for
up to 250 ms before a new one is rendered. The metrics may change before 1.0.

| Metric | Type | Labels and meaning |
|--------|------|--------------------|
| `powgate_build_info` | gauge | `version`; always 1 |
| `powgate_start_time_seconds` | gauge | when powgate started, in unix seconds |
| `powgate_mode` | gauge | `mode`: `off`, `observe`, `auto`, `always`; 1 for the current one, 0 for the others |
| `powgate_requests_total` | counter | requests on non-reserved paths by `action` and `outcome`, see below |
| `powgate_would_refuse_total` | counter | `kind`: `navigation`, `other`; requests that the gate would have refused if the mode had been `auto` and not `observe` (rows 6 and 7 of §7.4) |
| `powgate_suspect_requests_total` | counter | only with `suspects`: requests of clients on a list of suspects by `list` (its name) and `kind`: `verified`, `navigation`, `other`, as `requests` in `/status` |
| `powgate_suspect_list_networks` | gauge | only with `suspects`: networks by `list` |
| `powgate_suspect_list_modified_time_seconds` | gauge | only with `suspects`: when the file that is in use was last modified, in unix seconds, by `list`; 0 as long as none has been |
| `powgate_verifications_total` | counter | requests to the verify endpoint by `result`: `ok`, the error codes of §5.4 (`bad_request`, also for a body that breaks off, `expired`, `context_mismatch`, `invalid_solution`, `rate_limited` from the verify limiter, `method_not_allowed`), `in_flight_limited` for the `429 rate_limited` of a client group that has no place left for a request in flight, `internal_error`, and `aborted` if the connection was closed before there was an answer |
| `powgate_upstream_responses_total` | counter | `class`: `1xx` to `5xx`; answers of the upstream that were passed on. `1xx` is only `101`, and a status above 599 counts as `5xx` |
| `powgate_upstream_errors_total` | counter | `reason`: `connect` (no connection), `invalid_response` (the connection broke before there was a complete response head, or the answer was not valid, such as a `101` to a request that is no upgrade; both reasons `502`), `timeout` (`504`); requests that got no usable answer from the upstream |
| `powgate_protection_level` | gauge | per engine: the shared level, whatever the mode |
| `powgate_engine_rate` | gauge | per engine: events per second over the window by `kind`: `requests`, `not_found`, `gated`, and `scope`: `total`, or `counted` for the part that the shared level is computed from |
| `powgate_sources_tracked`, `powgate_sources_gated` | gauge | per engine: client groups that are measured by themselves, and those that had a level of their own at the last tick |
| `powgate_untracked_events_total` | counter | per engine: events of client groups that found the table full |
| `powgate_connections`, `powgate_connections_limit` | gauge | open connections of the proxy listener, and `limits.max_connections` |
| `powgate_check_connections`, `powgate_check_connections_limit` | gauge | only with `forward_auth`: the same for the check listener (§7.11), which has as many places of its own |
| `powgate_tunnels`, `powgate_tunnels_limit`, `powgate_tunnels_per_group_limit` | gauge | open tunnels (§7.8), `limits.max_tunnels` and `limits.per_block_tunnels` |
| `powgate_requests_in_flight`, `powgate_requests_in_flight_per_group_limit` | gauge | requests that hold a place in flight (§7.4): those that are forwarded and submissions to the verify endpoint; and `limits.per_block_in_flight` |
| `powgate_limiter_keys` | gauge | `limiter`: `per_token`, `per_block`, `verify`, `route` (all `ratelimit` routes together); keys held |
| `powgate_limiter_overflow_total` | counter | checks against the shared bucket of a limiter that is full |

*Per engine* means the labels `engine="global"`, or `engine="route"` with `route` (the
prefix as configured) and `index` (the position of the route), for every route with an
engine of its own. The numbers are those of `/status`.

Every request on a non-reserved path counts exactly once in `powgate_requests_total`,
when its answer is ready or when it is clear that there will be none. `action` is the
action of its route, `challenge` also for a request that matches no route, or `none` if
the request ended before a route was looked up: it was refused (§7.1), or its client was
already gone. `outcome` is one of these:

| `outcome` | Meaning |
|-----------|---------|
| `forwarded` | the upstream answered, whatever the status, and the answer was passed on; also an upgrade |
| `allowed` | only with `forward_auth`: `200` to a check (§7.11); the front proxy passes the request on |
| `challenged`, `challenge_required` | refused by the gate: the challenge page (row 6 of §7.4), `429 challenge_required` (row 7) |
| `rate_limited`, `in_flight_limited` | `429 rate_limited` from a rate limiter, or because the client group had no place left for a request in flight |
| `too_many_tunnels` | `503 too_many_tunnels` |
| `bad_request`, `uri_too_long` | `400`, `414` (§7.1; also of a check, §7.11) |
| `forbidden` | only with `forward_auth`: `403` to a check of a peer that is not in `trusted_proxies` (§7.11) |
| `request_timeout` | `408`, the client's request body was too slow (§7.8) |
| `bad_gateway`, `gateway_timeout` | `502`, `504` (§7.8); `powgate_upstream_errors_total` has the reasons |
| `internal_error` | `500` |
| `aborted` | there was nobody left to answer: the client closed the connection, or broke off its request body or sent an invalid one, before the upstream had answered; or shutdown closed the connection |

A request whose head powgate refuses to read (`431`, or a malformed one) has no path and
counts nowhere. The answer to a forwarded request counts when its head arrives, so a
client that goes away in the middle of the body still counts as `forwarded`.

With `forward_auth`, the checks are counted instead: each one once, as the request that it
is about. powgate cannot tell if a front proxy asks twice about one request: it then counts
twice, in the limits of the client as well. What comes to the proxy listener for a
non-reserved path, such as Nginx for the page of a refused request, is not counted again. As
powgate does not forward anything, `forwarded` and every other outcome of forwarding, the
metrics about the upstream and those about tunnels stay 0; so do the rates of upstream `404`s
(`kind="not_found"`). Only submissions to the verify endpoint are in flight.

### 7.10 Connections and shutdown

* The proxy listener holds at most `limits.max_connections` connections, upgraded
  ones included. At the cap it stops accepting, and new connections wait in the
  kernel's accept queue until one closes. The admin listener is not counted. The metrics
  listener has a cap of its own, 32 connections, which works in the same way. It closes a
  connection after one request, and the place of a connection is free again after 100 ms
  at the earliest, so it answers at most 320 requests per second. The check listener (§7.11)
  has `limits.max_connections` places of its own, so that those who fill the proxy listener,
  which visitors reach through the front proxy, cannot keep the checks waiting.
* A connection must deliver a complete request head within `timeouts.header_read`
  of being accepted, or of the first byte of a later request, and is closed after
  `timeouts.idle` without a request.
* A write to the client that stays blocked for `timeouts.write_stall` (the client
  does not read what powgate has for it) closes the connection, in every phase and
  in tunnels. A connection with nothing to send never stalls, however quiet it is.
  On Linux, client sockets get `TCP_NOTSENT_LOWAT` (16 KiB), so that a write blocks
  only once the client has stopped reading, not while a large kernel send buffer
  drains (CONFIG.md, `timeouts.write_stall`).
* **Shutdown.** On SIGTERM or SIGINT, powgate closes its listeners, closes idle
  keep-alive connections and tunnels at once, and lets every other connection
  finish the request it is serving for at most 10 seconds; then it closes the
  connections that are still open, such as server-sent event streams. A second
  signal ends the wait at once.

### 7.11 Checks of a front proxy (forward auth)

With `forward_auth` (CONFIG.md), powgate stands beside a front proxy instead of in front of
an application. Before the front proxy passes a request on to an application, it asks
powgate about it: it sends a **check** to `forward_auth.listen`. Only requests under
`/.powgate/` go to `listen` directly, without a check.

```text
browser            front proxy                                powgate          application
   | GET /page          |                                        |                  |
   |------------------->| GET /  (X-Forwarded-Uri: /page, ...)   |                  |
   |                    |---------- forward_auth.listen -------->|                  |
   |                    |  200, or the answer for the browser    |                  |
   |                    |<---------------------------------------|                  |
   |                    | GET /page, only after 200              |                  |
   |                    |---------------------------------------------------------->|
   | POST /.powgate/verify                                       |                  |
   |------------------->|--------------- listen ---------------->|                  |
```

`forward_auth.proxy` says which proxy asks. That decides which two headers describe the
request, and which form a refusal has:

| `proxy`            | Target               | Method               | Refusal                            |
|--------------------|----------------------|----------------------|------------------------------------|
| `traefik`, `caddy` | `X-Forwarded-Uri`    | `X-Forwarded-Method` | the answer for the client itself   |
| `nginx`            | `X-Original-URI`     | `X-Original-Method`  | `401` with `X-Powgate-Answer`      |

**The check.** These rules are evaluated in order; the first that applies decides:

1. The peer is not in `trusted_proxies` (§3.1): `403` with `{"error":"forbidden"}`, whatever
   the request is.
2. The check does not describe a request: `400` with `{"error":"bad_request"}`. It does
   if it has exactly one field line of each of the two headers; if the target is in origin
   form, starts with `/`, contains no `#`, and is one that powgate accepts in a request line;
   and if the method is a token (RFC 9110 §5.6.2).
3. The path of the target is reserved (§7.1): `404` with `{"error":"not_found"}`.
4. Otherwise powgate decides about the described request as in §7.4, including its length
   (§7.1), in every mode. The client IP, the effective host and the scheme follow from the
   headers of the check as in §3; there is no absolute-form target.
   * The request may pass: `200` without a body, with `Cache-Control: no-store`.
   * It is refused: for `traefik` and `caddy`, exactly the answer that the client would get
     from powgate in front of an application: the challenge page (§7.3), a `429` in one of its
     two forms (§7.7), or `400` or `414` (§7.1). For `nginx`, see below.

Everything else in a check means nothing: its own method, target and body, an offer of an
upgrade, and the two headers of the other kind of proxy. These may come from the client, so
they are never a substitute for missing ones, and never a contradiction to those that count.

Notes:

* *A fragment* (rule 2) is no part of a request target. In front of an application powgate
  cuts it off, and forwards what is left. A front proxy may pass it on, though: powgate would
  judge `/hooks/` where the application gets `/hooks/#/../../admin`.
* *Reserved paths* (rule 3) never go to an application, and to serve one here is not
  possible, because the front proxy takes a `200` for a yes. If a front proxy asks about them
  because it does not route them to `listen`, nobody can solve a challenge, and powgate says
  so in its log. But they also occur in a correct setup: a front proxy that resolves
  dot-segments before it chooses a route asks about `/.powgate/../admin`.
* *`CONNECT`* is judged by its path like any other method, unlike in §7.1. This is how Caddy
  describes a WebSocket over HTTP/3. It is not a navigation (§7.5).
* A check takes no place in flight (§7.4) and no tunnel (§7.8), and the adaptive engines
  hear nothing of the application's answer: no `404` counts.

**Refusals for `nginx`.** `auth_request` only knows a 2xx, `401` and `403`, and drops the
body. A refusal with a page therefore is `401` without a body, with `Cache-Control: no-store`
and one more header, which describes the page. There is no `WWW-Authenticate`. `400`, `404`,
`414` and `500` stay what they are: Nginx answers `500` then, and passes nothing on.

```text
X-Powgate-Answer = "challenge" "=" bits      ; 503 with the challenge page (§7.3)
                 / reason "=" seconds        ; 429 (§7.7) with this Retry-After
reason           = "challenge_required" / "rate_limited"
```

`bits` and `seconds` are canonical decimals (§2.4). `bits` is the difficulty of a level, in
`adaptive.levels` or in those of a route, or `suspects.bits`; `seconds` is 1 to 3600. Example:
`challenge=16`.
Vectors: `answer_header_cases`.

**`listen`.** Reserved paths are served as in §7.1. Every other path gets `404` with
`{"error":"not_found"}`, with one exception: with `proxy: nginx`, a request from a trusted
peer that has exactly one `X-Powgate-Answer` line with a valid value gets the answer that the
value describes, whatever its method. A challenge is a fresh one, for the context of *this*
request (`400` if none can be formed, §7.1); a `429` has the form that the headers of this
request ask for. This decides nothing, and the adaptive engines, the limiters and
`powgate_requests_total` do not hear of it.

The header is not an authorization, and not signed. A client that gets to send it to `listen`
through a trusted peer can find out which difficulties the levels have, but gets no further by
it: `listen` leads to no application, a challenge is bound to the client that asks for it, its
solution counts in every mode anyway, and a token with fewer bits than required does not open
the gate (§7.4, rows 6 and 7).

**Connections.** The front proxy keeps connections to the check listener open between its
checks. Answers `200` and `401` have no body, because Nginx only uses a connection again after
such an answer. powgate closes an idle one after `timeouts.idle`.

## 8. Security notes

* **What the MACs bind.** A seed binds `ts`, `bits`, `rand`, host, IP block and
  User-Agent; a token binds `kid`, `exp`, `bits` and the same context. Changing any
  of them invalidates the MAC. Domain-separation labels keep a seed from ever being
  valid as a token MAC and vice versa.
* **Constant time.** Seed (32 bytes) and token MAC (16 bytes) comparisons MUST be
  constant-time. Parsing happens before any MAC computation and never panics.
* **Proof-of-work is a cost, not a wall.** Native code solves SHA-256 puzzles about
  100 times faster than a browser and GPUs much faster still. The gate makes an
  attacker pay for every IP block and every token lifetime, and lets the
  rate limits act per token.
* **Replay** is harmless (§5.5): it yields the same token and does not affect the
  adaptive engines, which do not count solves. Two challenges issued in the same
  second with the same `bits` to the same context yield the same token, because
  `rand` is not part of the token; this is intended.
* **Clocks.** Several instances behind one load balancer need the same secret and
  synchronised clocks (the 30 s future allowance absorbs small skew).
* **Secret rotation** invalidates every token and every outstanding challenge;
  clients simply solve a new challenge. `kid` exists so that a later version can
  accept an old and a new key at the same time.
* **IP blocks.** Binding to a /24 or /64 (not to one address) tolerates address
  changes within a network but re-challenges users who switch networks. Users
  behind one CGNAT address share an IP block but not tokens; they do share the
  verify limit, `ratelimit` route limits, the per-block cap for verified traffic
  (§7.4) and the per-block caps on requests in flight and tunnels (§7.4, §7.8),
  which is why the defaults for these are generous.
* **IPv6 rotation (known limitation).** Holders of large IPv6 allocations can rotate
  /64 blocks (a /48 contains 65 536 of them, a /32 over four billion), which
  multiplies every per-block budget and makes each block a fresh context.
  Operators who see this can bind more coarsely with `cookie.ipv6_prefix: 56` or
  `48`, at the price of grouping more legitimate users. Limiter memory stays
  bounded either way: each limiter holds at most `limits.max_keys` keys, and new
  keys beyond that share one overflow bucket. The concurrency caps do not depend on
  `cookie.ipv6_prefix`: they group IPv6 clients by `limits.ipv6_concurrency_prefix`
  (default /48, §7.4), so rotating /64s does not multiply them.
* **No exemption by headers.** Allowlisting is by client network only and exempts
  from the challenge, not from `ratelimit` routes (§7.4) or the concurrency caps;
  the client IP comes only from the peer and trusted proxies (§3.1).
* **Trusted proxies.** Every peer in `trusted_proxies` chooses the client address
  that powgate believes, and with it the IP block, the allowlist status and the
  context that tokens are bound to; it is also the only kind of peer whose
  forwarding, client-IP and identity headers reach the application (§7.8). An entry
  broader than the front proxy, such as a container network, lets every host that
  can connect from it do the same; with an allowlist, that is a complete bypass of
  the gate, and an application that believes `X-Forwarded-User` from an
  authenticating proxy would believe it from them too. List single addresses. A
  list that misses the front proxy makes all visitors one IP block, and one client
  group whose own level (§7.4) then concerns everyone.
* **Checks.** With `forward_auth` (§7.11), everything is decided by headers, so a peer in
  `trusted_proxies` can not only choose the client address, but also the request that powgate
  judges. powgate cannot notice when the front proxy describes another request than the one
  that it passes on. That happens if the front proxy keeps an `X-Forwarded-Uri` that a client
  has sent, as Traefik does for clients that its entry point trusts, or if it passes on what
  powgate removes when it forwards a request itself (§7.8): `X-Original-URL`, `X-Rewrite-URL`
  and an offer of `h2c`. Requests that the front proxy does not ask about are not protected.
  If powgate does not answer, the front proxy must not take anything else for a `200`, such as
  an error page of its own. [FORWARD-AUTH.md](FORWARD-AUTH.md) has setups that ensure all of
  this.
* **Concurrency.** The caps on requests in flight and tunnels (§7.4, §7.8) bound what one
  client group can hold open, at every level, on every route and at the verify endpoint.
  The cap on connections (§7.10) only bounds what all clients together can. A connection
  without a request in flight, which is idle or has not sent a complete request head yet,
  counts towards nothing else. It is closed after `timeouts.idle` or
  `timeouts.header_read`, but until then a single client can hold all of
  `limits.max_connections` that way, if it can connect to powgate itself. Behind a front
  proxy these are the connections of the proxy, so let nobody else connect. A client that
  stops reading is cut off by `timeouts.write_stall`, one that uploads too slowly by
  `timeouts.upload_min_rate` (after a 10-second grace), one whose submission does not
  arrive by `timeouts.header_read`, and an idle tunnel by `timeouts.tunnel_idle`. The
  clients of a group share its places, so one of them can use up those of the others; it
  needs neither a token nor a solved challenge for that.
* **Escalation timing.** The shared level changes only at the one-second ticks: a
  burst from many client groups before the first tick reaches the application, and a
  pulsing attack gets through briefly whenever it resumes after the level dropped. A
  group's own level rises within its burst, so one group gets no more than about
  `source_share × threshold × window` requests through (500 with the defaults), plus
  those that hold a token. Tunnels opened before the level rose stay open while they
  carry traffic.
* **Who can close the gate for others.** With `adaptive.source_share`, one client group
  cannot raise the shared level by itself, but it shares its own level with everyone in
  the same network. Several groups together can raise the shared level (from three up
  with the defaults) or keep it up (from two up), because many small sources are what
  it is meant to recognize. An attacker who fills an engine's table (`limits.max_keys`
  groups) turns off the distinction for all further groups. CONFIG.md lists the known
  effects.
* **Admin API.** Unauthenticated (§7.9): open to every local process and to
  server-side request forgery in other services on the machine. The `Host` check
  only stops DNS rebinding from web pages.
* **Metrics listener.** Unauthenticated as well (§7.9), and not limited to loopback
  addresses. It can change nothing, but shows how much traffic the site has, which
  protection level an attack has reached and whether the gate is in force, all of which
  is useful to an attacker. It belongs in a private network. What others can make powgate
  do there is bounded: 32 connections at once, 320 requests and 4 newly rendered texts
  per second.
* **Mode `observe`** protects nothing: like `off`, it forwards every flood.
* **Paths.** `pass` routes match only the exact spelling of their prefix, and the
  suspicious-path rule (§7.6) keeps them from being used to reach other paths
  through dot-segments, encoded slashes, backslashes, double encoding, IIS `%u`
  escapes, overlong UTF-8 or other non-ASCII bytes. `ratelimit` and `challenge`
  routes match every spelling whose normal form `N1`, `N∞` or `Nw` lies under their
  prefix, so other spellings fall onto them rather than off them. What stays out of
  reach (Unicode case folding and normalization, spellings that need two of the
  forms, and the first-match order between protecting routes) is listed under
  Limits in §7.6.
* **Query strings.** Routes judge the path only (§7.6). An application that routes
  by a query parameter (WordPress's `/?rest_route=`) serves such requests outside
  the route of the path they name: they get the route of their own path, usually
  none.
* **Cookie.** `HttpOnly`, `SameSite=Lax`, host-only, `Secure` over HTTPS. The
  token cookie is never forwarded upstream. A sibling subdomain can set cookies of
  the same name for the parent domain; as only the first 8 token cookies are
  checked (§6.4), 8 of them sent before the real one hide it, and the visitor is
  challenged again and again. A `__Host-` cookie name prevents this on sites served
  only over HTTPS (`cookie.name` in CONFIG.md).

## 9. Test vectors

`docs/vectors/vectors.json` is generated by `docs/vectors/gen_vectors.py` (Python 3
standard library only, independent of the Rust and JavaScript code). The generator
contains a reference implementation of every rule above and asserts its hand-written
expectations. CI checks that the committed file is current
(`python3 docs/vectors/gen_vectors.py --check`).

Conventions: `*_hex` is lowercase hex, `*_b64` is unpadded base64url, strings that
may not be ASCII appear as `{"hex": …}`, `u64` values that may exceed 2^53 appear as
16 hex digits (`id_hex`, `nonce_hex`). A `context` field names an entry of
`contexts`. The secret, labels and the configuration the vectors assume (defaults)
are in `parameters`.

| Key                         | Pins                                                              |
|-----------------------------|-------------------------------------------------------------------|
| `ip_blocks`                 | §3.3 IP block encoding, IPv4-mapped normalization, masking         |
| `ua_digests`                | §3.3 User-Agent digest                                            |
| `contexts`                  | §3.2–3.3 host lowercasing and the context encoding                |
| `challenge_seed`            | §4.2 seed MAC input and output; the challenge JSON (§4.5)         |
| `leading_zero_bits`         | §4.4                                                              |
| `puzzle_hashes`             | §4.3 puzzle messages and hashes                                   |
| `solved_challenge`          | §4–§6 end to end: seed, smallest nonces, verify body, token, `Set-Cookie` |
| `token`                     | §6.2 token MAC input, MAC per context                             |
| `token_verification_cases`  | §6.1 grammar and §6.3 order of checks                             |
| `verify_cases`              | §5.3 steps 7–10 and their order                                   |
| `valid_verify_bodies`, `invalid_verify_bodies` | §5.2 strict parsing                            |
| `content_type_cases`        | §5.3 step 3                                                       |
| `cookie_header_cases`       | §6.4 cookie selection                                             |
| `strip_cookie_cases`        | §7.8 cookie removal before forwarding                             |
| `client_ip_cases`           | §3.1                                                              |
| `effective_host_cases`, `effective_scheme_cases` | §3.2                                         |
| `normalized_path_cases`     | §7.6 normal form `N1(path)`, step by step                         |
| `path_variant_cases`        | §7.6 normal forms `N1`, `N∞` and `Nw` of each path (`n1`, `ninf`, `nw`) |
| `suspicious_path_cases`     | §7.6 suspicious paths                                             |
| `route_match_cases`         | §7.6 route matching, in several route tables; a table's `strip_prefixes`, where present, replaces the default `["/index.php"]`; a case with a `target` shows that only its path (before `?`) is matched |
| `navigation_cases`          | §7.5 navigation (`expected`) and navigation-like (`wants_html`)   |
| `admin_host_cases`          | §7.9 loopback `Host` check                                        |
| `lang_cases`                | §7.3 language choice                                              |
| `decision_cases`            | §7.4, every combination                                           |
| `answer_header_cases`       | §7.11 values of `X-Powgate-Answer`, for a configuration whose levels have `level_bits` |
