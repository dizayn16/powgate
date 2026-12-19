# powgate configuration

powgate reads one YAML file, given with `powgate --config <path>`.
[`config.example.yaml`](../config.example.yaml) shows every key with its default.
The Rust types are in `src/config.rs`; their `Default` impls hold the defaults
listed here.

## File format

* YAML 1.2, one document whose top level is a mapping. powgate parses it with
  `serde-saphyr` (3.x).
* **Unknown keys are errors**, at every level, so typos cannot silently fall back to
  defaults. Duplicate keys are errors too.
* Every key is optional except `upstream`. To use a default, leave the key out.
* `null` (written `null`, `~` or as an empty value) is accepted only for
  `admin_listen`, `secret_file`, `limits.per_block_rps`, `limits.per_block_burst`,
  `timeouts.upload_min_rate` and `timeouts.upload`; for any other key it is an
  error. `admin_listen: null`, `secret_file: null` and `timeouts.upload: null` mean
  the same as leaving the key out. `limits.per_block_rps: null` disables the
  per-IP-block cap, whereas leaving it out keeps the default of 300;
  `limits.per_block_burst` may only be `null` when the cap is disabled (see
  [`limits`](#limits)). Likewise `timeouts.upload_min_rate: null` turns the minimum
  upload rate off, whereas leaving it out keeps the default of 1024.
* Errors name the key path, for example `adaptive.levels[1].bits` or
  `routes[2].prefix`.

## Value types

| Type           | Syntax                                                                                     |
|----------------|--------------------------------------------------------------------------------------------|
| duration       | string `<digits><unit>`, regex `^[0-9]{1,9}(ms\|s\|m\|h\|d)$`: `ms` milliseconds, `s` seconds, `m` minutes, `h` hours, `d` days. One number and one unit: `90m`, not `1h30m`; no spaces, signs or fractions. A bare YAML number such as `1800` is rejected; always give a unit. Keys marked **whole seconds** reject values such as `1500ms`. |
| socket address | string `IP:port`; IPv6 in brackets, e.g. `"[::1]:8080"`. Host names are not accepted.     |
| network        | string: an IPv4 or IPv6 address (meaning /32 or /128) or a CIDR `address/prefix`. Host bits must be zero (`10.0.0.0/8`, not `10.0.0.1/8`). IPv4-mapped IPv6 forms (`::ffff:10.0.0.0/104`) are rejected; write the IPv4 form. Quote IPv6 values in YAML. |
| integer        | YAML integer                                                                               |
| number         | YAML integer or decimal                                                                    |

## Keys

### Top level

| Key               | Type                     | Default                          | Validation | Meaning |
|-------------------|--------------------------|----------------------------------|------------|---------|
| `listen`          | socket address           | `"127.0.0.1:8080"`               | port 0 allowed (ephemeral port, for tests) | Address of the proxy listener. The front proxy (Caddy, Nginx) connects here. |
| `upstream`        | string (URL)             | **required**                     | `http://host[:port]` with an optional trailing `/`; scheme case-insensitive; `host` is a DNS name or IPv4 address (`[A-Za-z0-9.-]`, 1 to 253 characters) or a bracketed IPv6 literal; port 1–65535, default 80; no user info, no path other than `/`, no query, no fragment. `https://` is rejected in v0.1. | The application. powgate forwards to it over plain HTTP/1.1. |
| `admin_listen`    | socket address or null   | null (disabled)                  | must be a loopback address (`127.0.0.0/8` or `::1`); must differ from `listen` unless both use port 0 | Admin API (PROTOCOL.md §7.9): `GET`/`HEAD` `/healthz` and `/status`, `PUT /mode`. It has no authentication, hence loopback only, and its `Host` check stops only DNS rebinding from web pages: every local process can use it, and so can a server-side request forgery (SSRF) bug in another service on the machine. Leave it unset where that is not acceptable. Its connections do not count against `limits.max_connections`. |
| `trusted_proxies` | list of networks         | `["127.0.0.1/32", "::1/128"]`    | at most 1024 entries; may be empty | Peers whose `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` are believed (see PROTOCOL.md §3), and the only peers whose forwarding, client-IP and identity headers reach the application: every other `X-Forwarded-*` header (such as `X-Forwarded-Port`, or `X-Forwarded-User` from an authenticating proxy), every `X-Original-*` header, `X-Host`, and client-IP headers such as `True-Client-IP` are removed from requests of other peers (PROTOCOL.md §7.8). With an empty list these headers are ignored or removed, and every client is identified by its TCP address. List the front proxy's own addresses (`/32`, `/128`), never a network that other hosts or containers can connect from: they could fake any client address and, with an `allowlist`, bypass the gate. If the front proxy's address is missing, every visitor counts as the proxy: one IP block that shares every per-block limit and cap. |
| `secret_file`     | string (path) or null    | null                             | checked when the secret is loaded (see [Secret](#secret)) | File holding the HMAC secret. Ignored when `POWGATE_SECRET` is set. |
| `mode`            | `off` \| `auto` \| `always` | `auto`                        | exactly one of these lowercase words (unquoted `off` works) | Initial protection mode; the admin API can change it at runtime. `off`: never challenge (`ratelimit` routes and the concurrency caps still apply). `auto`: the adaptive levels decide. `always`: the effective level is at least 1 everywhere. |
| `cookie`          | mapping                  | see below                        |            |         |
| `challenge`       | mapping                  | see below                        |            |         |
| `limits`          | mapping                  | see below                        |            |         |
| `adaptive`        | mapping                  | see below                        |            |         |
| `path_normalization` | mapping               | see below                        |            | How the application rewrites paths before routing them; see [`path_normalization`](#path_normalization). |
| `routes`          | list of mappings         | `[]`                             | at most 256 entries; see [Routes](#routes) | Route table, first match wins. |
| `allowlist`       | list of networks         | `[]`                             | at most 10 000 entries | Client networks that are never challenged (for example a search engine's published ranges). `ratelimit` routes still apply their per-IP limits to them, and the concurrency caps of [`limits`](#limits) apply as to everyone. Matched against the resolved client IP. |
| `timeouts`        | mapping                  | see below                        |            |         |

### `cookie`

| Key           | Type     | Default     | Validation | Meaning |
|---------------|----------|-------------|------------|---------|
| `name`        | string   | `"powgate"` | 1–64 characters, each a letter, a digit or one of ``!#$%&'*+-.^_`\|~`` (an RFC 6265 token) | Cookie name. On a site served only over HTTPS, use a `__Host-` name such as `__Host-powgate`: browsers then refuse cookies of that name that are not `Secure`, host-only and set for `Path=/`, so another subdomain cannot plant copies (cookie tossing). Without it, a sibling subdomain can set cookies of the same name for the parent domain, and as powgate checks at most 8 token cookies per request (PROTOCOL.md §6.4), 8 planted ones sent before the real one hide it and the visitor is challenged again and again. A `__Host-` or `__Secure-` prefix only works if every request arrives over HTTPS (`X-Forwarded-Proto: https` from a trusted proxy): otherwise powgate sets the cookie without `Secure`, the browser rejects it, and the challenge repeats. |
| `ttl`         | duration | `30m`       | whole seconds, 1m–7d, greater than `challenge.ttl` | Token lifetime, counted from the challenge's timestamp. |
| `ipv4_prefix` | integer  | `24`        | 8–32       | IPv4 prefix length of the network a token is bound to. |
| `ipv6_prefix` | integer  | `64`        | 16–128     | IPv6 prefix length of the network a token is bound to. |

### `challenge`

| Key   | Type     | Default | Validation              | Meaning |
|-------|----------|---------|-------------------------|---------|
| `ttl` | duration | `5m`    | whole seconds, 30s–1h   | How long a served challenge can be submitted. |

### `limits`

| Key                     | Type    | Default | Validation  | Meaning |
|-------------------------|---------|---------|-------------|---------|
| `per_token_rps`         | integer | `50`    | 1–1 000 000 | Sustained requests per second per token on `challenge` routes while the gate is closed. One page view can easily make dozens of requests, so be generous. |
| `per_token_burst`       | integer | `200`   | 1–1 000 000 | Burst size per token. |
| `per_block_rps`         | integer or null | `300` | 1–1 000 000, or `null` to disable the cap | Aggregate cap for verified traffic per IP block: requests per second that all tokens of one IP block together may make on `challenge` routes while the level is at least 1. Checked after the per-token limit; both must admit. |
| `per_block_burst`       | integer or null | `600` | 1–1 000 000; must be absent or `null` when `per_block_rps` is `null`, and must not be `null` otherwise | Burst of the per-IP-block cap. |
| `verify_per_ip_per_min` | integer | `300`   | 1–1 000 000 | Solution submissions per IP block per minute (also the burst). Verifying is cheap; a low value can lock out a carrier's CGNAT range during an attack. |
| `max_keys`              | integer | `100000` | 1–10 000 000 | Most keys (tokens or IP blocks) one limiter holds; see below. |
| `max_connections`       | integer | `4096`  | 1–1 000 000 | Most client connections the proxy listener holds at once, upgraded (WebSocket) connections included. At the cap powgate stops accepting: new connections wait in the kernel's accept queue until one closes, and powgate logs a warning (at most once a minute). The admin listener is not counted. |
| `per_block_in_flight`   | integer | `256`   | 1–1 000 000 | Most forwarded requests of one client group at once (see `ipv6_concurrency_prefix`), from forwarding until the response is complete. Beyond it a request gets `429 rate_limited` with `Retry-After: 1` (PROTOCOL.md §7.4). |
| `max_tunnels`           | integer | `1024`  | 1–1 000 000 | Most upgraded (WebSocket) connections at once. Beyond it an upgrade request gets `503` with `{"error":"too_many_tunnels"}` and `Retry-After: 30` (PROTOCOL.md §7.8). |
| `per_block_tunnels`     | integer | `256`   | 1–1 000 000 | Most upgraded connections of one client group at once; beyond it, the same `503`. |
| `ipv6_concurrency_prefix` | integer | `48`  | 32–64       | Prefix length at which IPv6 clients form one group for `per_block_in_flight` and `per_block_tunnels`; an IPv4 client's group is its `cookie.ipv4_prefix` block. Tokens, client contexts and the rate limiters keep `cookie.ipv6_prefix`. A /48 holds 65 536 /64s, so caps per /64 would let one allocation take every place. In exchange, a carrier that gives many customers /64s from one /48 makes them share that /48's places: raise the two caps, or set 56 or 64. |

Where per-IP-block rate limits apply: `ratelimit` routes (`per_ip_rps`), the verify
endpoint (`verify_per_ip_per_min`) and the per-block cap above. Many users can share
one address behind CGNAT, so the cap only covers verified traffic on `challenge`
routes while the gate is closed (level 1 or higher), where an attacker with a native
solver could otherwise mint many tokens per IP block and add up their per-token
limits. Raise it if large NATs sit in front of your users.

**Concurrency caps.** `max_connections`, `per_block_in_flight`, `max_tunnels` and
`per_block_tunnels` bound what powgate holds open. Unlike the rate limits they apply
to all traffic, at every level and on every route: allowlisted clients and `pass`
routes are not exempt. In the worst case a held connection takes about 0.2 MB of
buffers, so the default 4096 connections can take about 0.8 GB; lower
`max_connections` on a small server. powgate needs about two file descriptors per
connection (client and upstream), so allow about 2 × `max_connections` open files
(`ulimit -n`, or `LimitNOFILE=` in a systemd unit). The per-block caps count client
groups: users behind one CGNAT address, or in one IPv6 /48 by default, share them,
and if `trusted_proxies` misses the front proxy, all visitors are one group and
share them. `/status` reports the open connections, tunnels and requests in flight
(PROTOCOL.md §7.9).

**Memory bound.** Every limiter (per token, per block, verify, and each `ratelimit`
route) holds at most `max_keys` keys. When a new key arrives at capacity, the
limiter drops expired keys (keys whose state equals a fresh one). This cleanup runs
inline, on the request that found the limiter full, at most once per second per
limiter; it scans every key, so its cost is proportional to the number of keys
(up to `max_keys`) and that one request per second waits for it. If the limiter is
still full, the request is checked against one shared overflow bucket with the
quota of a single key, and powgate logs a warning (at most once a minute per
limiter). An attacker rotating IPv6 /64 blocks therefore cannot grow memory without
bound, at the cost of sharing one bucket while the table is full.

### `adaptive`

The global adaptive engine. It measures challenge-action traffic over a sliding
window and picks a protection level; level 0 means that nothing is challenged
(`ratelimit` routes and the concurrency caps of [`limits`](#limits) still apply).

| Key          | Type     | Default | Validation | Meaning |
|--------------|----------|---------|------------|---------|
| `window`     | duration | `10s`   | whole seconds, 1s–300s | Length of the sliding window (1-second buckets) the rates are averaged over. |
| `cooldown`   | duration | `5m`    | whole seconds, 1s–24h | How long the current level must stay calm before it drops by one. Each further step down needs another full cooldown plus one tick (see below). |
| `hysteresis` | number   | `0.7`   | `0 < hysteresis ≤ 1` | Factor of the calm rule below: a rate counts as calm when it is below `hysteresis ×` its threshold. |
| `max_bits`   | integer  | `22`    | 8–32 | Upper limit for every `bits` value, global and per route. |
| `levels`     | list     | two levels, below | 1–8 entries; `bits` strictly increasing | Level 1 is the first entry, level 2 the second, and so on. |

Each entry of `levels`:

| Key                 | Type    | Validation | Meaning |
|---------------------|---------|------------|---------|
| `bits`              | integer | 8 ≤ bits ≤ `max_bits` | Total proof-of-work difficulty at this level: about `2^bits` SHA-256 hashes, split into 4 puzzles. Required. |
| `rps`               | number  | finite, > 0 | Requests per second (window average) that trigger this level. |
| `not_found_per_sec` | number  | finite, > 0 | Upstream `404` responses per second (window average) that trigger this level. |

Every level needs at least one of `rps` and `not_found_per_sec`. Default:

```yaml
levels:
  - { bits: 16, rps: 200, not_found_per_sec: 30 }
  - { bits: 20, rps: 800 }
```

Behaviour (full definition in `src/adaptive.rs`):

* Only **challenge-action traffic** counts: requests that match no route
  (including suspicious paths under a `pass` prefix that no other route matches)
  and requests on `challenge` routes. Requests on `pass` and `ratelimit` routes,
  and their upstream responses, are not counted at all, so bulk webhook or API
  traffic never triggers page challenges.
* A level is **triggered** when any of its thresholds is reached. The engine jumps
  straight to the highest triggered level at the next one-second tick.
* A level is **calm** when both hold:
  1. every rate is below `hysteresis ×` its own threshold on the current level:
     requests per second below `hysteresis × rps` (if the level has `rps`), and
     upstream 404s per second below `hysteresis × not_found_per_sec` (if it has
     that);
  2. the **gated rate** (requests refused for lack of a token: challenge pages and
     `429 challenge_required`) is below `hysteresis ×` the largest threshold of the
     current level.

  Refused requests are counted as requests too, so for a level with an `rps`
  threshold rule 2 follows from rule 1. It matters for a level that only has
  `not_found_per_sec`: there it keeps the level up while the gate absorbs an
  attack that no longer reaches the application and so causes no 404s. Solved
  challenges are not counted, so replaying a solution cannot lower the level. With
  the default level 1, calm means fewer than 140 requests and fewer than 21
  upstream 404s per second.
* After `cooldown` of uninterrupted calm the level drops by one. The calm timer
  starts again at the next tick, so each step down takes one `cooldown` plus one
  tick: with the defaults, level 2 is back at 0 about 10 minutes after traffic
  becomes calm.
* The engine works in one-second ticks: rates, levels and the calm timer only change
  at a tick. The metrics that the admin endpoint `/status` reports are those of the
  last tick, so they can be up to one second old.

Known effects:

* A 404 scanner that the gate is absorbing on a level that also has an `rps`
  threshold causes no 404s while it is gated, so the level can drop after
  `cooldown`. It re-triggers within about one `window`, so the scanner gets roughly
  one window of passthrough per cooldown.
* On a busy route, a level with only `not_found_per_sec` can be held up by the
  gating of new visitors (each is refused once before solving). Give such a level
  an `rps` threshold as well.
* Escalation happens at the one-second ticks, so a burst that arrives before the
  next tick reaches the application, and a pulsing attack gets through briefly at
  the start of every pulse that follows a drop of the level.
* The engines count all challenge-action traffic together, not per source: one
  client that sends enough requests can raise the level, or keep it raised, for
  every visitor. Attributing traffic to sources is on the roadmap.
* Upgraded (WebSocket) connections opened before the level rose stay open while
  they carry traffic; `timeouts.tunnel_idle` closes idle ones.

### `path_normalization`

| Key              | Type            | Default          | Validation | Meaning |
|------------------|-----------------|------------------|------------|---------|
| `strip_prefixes` | list of strings | `["/index.php"]` | at most 16 entries; each starts with `/`, is 1–256 bytes of visible ASCII without `%`, `\`, `;`, `?` and `#`, and is one or more whole path segments (no empty, `.` or `..` segment, no trailing `/`); `[]` turns stripping off | Path prefixes that the application removes before routing, such as the PHP front controller of Symfony or Laravel behind nginx `try_files ... /index.php`. `ratelimit` and `challenge` routes also match a path that starts with one of them, at a segment boundary and compared after normalization (so case-insensitively), with that prefix removed: with the default, `/index.php/admin/x` reaches the route `/admin/`. Only one leading prefix is removed. `pass` routes ignore this list. |

### `routes`

Each entry:

| Key          | Type    | Default | Validation | Meaning |
|--------------|---------|---------|------------|---------|
| `prefix`     | string  | **required** | starts with `/`; 1–1024 bytes of visible ASCII (`0x21`–`0x7E`) except `?` and `#`; every `%` followed by two hex digits (write a literal `%` as `%25`); must not be `/.powgate` or start with `/.powgate/`; with `pass`, must not be a suspicious path (see below); with `ratelimit` or `challenge`, must not start with a `path_normalization.strip_prefixes` entry (write `/admin/`, not `/index.php/admin/`); plus the route-order rules under [Cross-key rules](#cross-key-rules) | `pass`: a path-segment prefix of the raw request path, byte-wise and case-sensitive, and the path must not be suspicious. `/oauth/callback` matches the callback itself (whatever its query) and `/oauth/callback/x`, but not `/oauth/callback-x` or `/oauth/callbackx`; `/webhooks/` matches what starts with it. `ratelimit` and `challenge`: a plain string prefix, deliberately broad, of every spelling of the path as decoded, case-folded and resolved by the usual upstreams (PROTOCOL.md §7.6): with `/api/`, `/API/x`, `/%61pi/x`, `//api/x`, `/x/../api/x`, `/%2561pi/x`, `/api./x`, `/%20api/x`, `/api::$DATA/x` and `/index.php/api/x` match too, and `/api` also matches `/apiary`; use a trailing slash to protect a directory only (`/admin/` also matches the bare `/admin`). |
| `action`     | `pass` \| `ratelimit` \| `challenge` | **required** | | `pass`: forward without the gate or a rate limit (the concurrency caps of [`limits`](#limits) still apply). `ratelimit`: forward while the client's IP block stays within `per_ip_rps`/`burst`, else `429`. `challenge`: protect with the proof-of-work gate. |
| `per_ip_rps` | integer | required for `ratelimit` | 1–1 000 000; only allowed with `ratelimit` | Sustained requests per second per IP block. |
| `burst`      | integer | `2 × per_ip_rps` | 1–1 000 000; only allowed with `ratelimit` | Burst per IP block. |
| `adaptive`   | mapping | absent | only allowed with `challenge` | The route's own adaptive engine (below). |

Requests that match no route get the `challenge` action. A path is *suspicious* when
an upstream may resolve it to somewhere other than it seems (dot-segments, a
backslash, encoded slashes, double encoding, a `%` without two hex digits after it,
or any non-ASCII byte, escaped or raw; PROTOCOL.md §7.6). A suspicious path never
matches a `pass` route, so it gets the first `ratelimit` or `challenge` route that
matches it, or the `challenge` action. Paths with non-ASCII characters therefore
never match a `pass` route.

A route `adaptive` block accepts `levels` (required, same rules as above, `bits` at
most the global `max_bits`) and optionally `window`, `cooldown` and `hysteresis`,
which default to the global values. `max_bits` cannot be set per route. The route's
engine only counts requests matched to that route. For such a request the required
difficulty is the larger of the global engine's and the route engine's.

Callbacks that arrive without a browser (OAuth redirects handled by servers, payment
webhooks, health checks) should be `pass` routes.

### `timeouts`

| Key           | Type     | Default | Validation | Meaning |
|---------------|----------|---------|------------|---------|
| `header_read` | duration | `10s`   | 1s–5m      | Maximum time to receive a complete request head once a request has started (slow-header protection). |
| `upstream`    | duration | `60s`   | 1s–1h      | Progress timeout towards the upstream. The deadline is this long after the latest progress: sending the request (connecting included), each piece of the request body passed on, and the end of the body; after the body it covers the wait for the response head. If the deadline passes while powgate waits for the client's next piece of body, the client is the slow side: `408` with `{"error":"request_timeout"}`. Otherwise the upstream is: `504` with `{"error":"gateway_timeout"}`. A slow upload that keeps moving is not cut by this timeout, only by `upload_min_rate` and `upload`. Response bodies, including server-sent events, are streamed and not limited. |
| `upload_min_rate` | integer or null | `1024` | 1–1 000 000 000 bytes per second, or `null` to turn the check off | Slowest average rate at which a client may deliver a request body that powgate forwards. Only the time powgate spends waiting for the client counts, not time in which the upstream does not read yet. Once the client has kept powgate waiting for 10 seconds in all (a fixed grace period), it must have delivered at least this many bytes for every second of that waiting; otherwise `408` with `{"error":"request_timeout"}`, the upstream request is abandoned and the connection is closed. A fast start buys time for later, but every gap is still limited by `upstream`. |
| `upload`      | duration or null | null (no limit) | 1s–24h | Longest time a forwarded request body may take to arrive in full, counted from forwarding. When it runs out, `408` if powgate is waiting for the client at that moment, `504` if the upstream is the side not reading. |
| `idle`        | duration | `5m`    | 1s–1h      | Maximum idle time of a client connection between requests. Keep it longer than the front proxy's upstream keep-alive timeout (Nginx 60s, Caddy 2m), so powgate is never the side that closes a connection the proxy is about to reuse. |
| `write_stall` | duration | `30s`   | 1s–1h      | How long a write to a client may stay blocked (the client does not read what powgate has for it) before the connection is closed; this holds on every connection, upgraded ones included. A connection with nothing to send never stalls, however quiet it is, so server-sent events between events are not affected. On Linux, powgate sets `TCP_NOTSENT_LOWAT` (16 KiB) on client sockets, so that a write blocks only once the client has stopped reading; without it, a reader slower than about 45 KB/s could be cut behind a streaming front proxy while the kernel's large send buffer drained. macOS and other BSD-derived systems learn of a slow reader's progress only from zero-window probes at least 5 s apart, so a very small `write_stall` can cut slow readers there; the default is fine. |
| `tunnel_idle` | duration | `10m`   | 1s–24h     | How long an upgraded (WebSocket) connection may carry no bytes in either direction before it is closed. |

## Secret

powgate signs challenges and tokens with one HMAC key. It is loaded when the server
starts, in this order:

1. The environment variable `POWGATE_SECRET`. Its bytes, trimmed of ASCII whitespace
   at both ends, are the key. An empty (or whitespace-only) value counts as unset.
2. Otherwise `secret_file`: the file's bytes, trimmed of ASCII whitespace at both
   ends. A missing or unreadable file is an error.
3. Otherwise 32 random bytes are generated and powgate logs a warning: tokens stop
   working on every restart and differ between instances.

The key is used as raw bytes; it is not hex- or base64-decoded. After trimming it
must be at least 32 bytes long. A good way to create one:

```sh
openssl rand -base64 48 > /etc/powgate/secret
chmod 600 /etc/powgate/secret
```

Instances that serve the same site behind one load balancer need the same secret.
Changing the secret invalidates all tokens and outstanding challenges; visitors then
solve one new challenge.

## Cross-key rules

* `cookie.ttl` > `challenge.ttl`.
* `adaptive.levels[*].bits` and every route's `adaptive.levels[*].bits` ≤
  `adaptive.max_bits`.
* `admin_listen` ≠ `listen` (unless both use port 0).
* Route prefixes: no route may start with the prefix of an earlier route, which is
  tried first; list the more specific route first. After a `pass` route this only
  counts at a segment boundary, as for its matching: after `/oauth/callback`, the
  prefix `/oauth/callback/x` is rejected but `/oauth/callback-admin` is fine.
* Route prefixes: no route may lie under an earlier `ratelimit` or `challenge`
  route, which is tried first and takes every spelling of the paths under it, so
  the later route could never match them (PROTOCOL.md §7.6). A later `ratelimit` or
  `challenge` route lies under it when its normal form `N1` starts with that of the
  earlier prefix: `/API/v1` after `/api/` is rejected, `/api/v1` before `/api/` is
  fine. A later `pass` route lies under it when the earlier route matches the `pass`
  prefix itself, read as a path, in any of its normal forms, with a strip prefix
  removed or as a bare directory: `/a:b/` after `/a%3Ab/`, `/admin` after `/admin/`
  and `/index.php/admin/hooks` after `/admin/` are rejected.
* A `ratelimit` or `challenge` route may not lie under an earlier `pass` route in any
  spelling: when a normal form of the `pass` prefix (`N1`, `N∞` or `Nw`) is a
  path-segment prefix of the normalized or decoded prefix of the later route, as it
  is or behind a strip prefix, the `pass` route would forward such spellings first,
  unchecked. `[pass /Webhooks/, challenge /webhooks/admin]` is rejected, because
  `/Webhooks/admin` would be forwarded; list the protecting route first. A more
  specific `pass` route before a broader protecting one (`/webhooks/github` before
  `/webhooks/`) is fine.
* A `ratelimit` or `challenge` prefix must not start with an entry of
  `path_normalization.strip_prefixes` (such routes already look behind it): write
  `/admin/`, not `/index.php/admin/`.
* A `pass` route's prefix must not be a suspicious path (PROTOCOL.md §7.6), such as
  `/a/../b`, `/a%2fb`, `/a%25` or `/caf%C3%A9`: a `pass` prefix must be the exact,
  plain spelling of the paths it forwards. `ratelimit` and `challenge` prefixes may
  be suspicious.
* `per_ip_rps` / `burst` only with `ratelimit`; `adaptive` only with `challenge`.
* `limits.per_block_burst` is absent or `null` when `limits.per_block_rps` is
  `null`, and is not `null` when `limits.per_block_rps` is a number.
