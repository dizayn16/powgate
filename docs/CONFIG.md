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
* Every key is optional, except that exactly one of `upstream` and
  [`forward_auth`](#forward_auth) must be set. To use a default, leave the key out.
* `null` (written `null`, `~` or as an empty value) is accepted only for
  `admin_listen`, `metrics_listen`, `secret_file`, `limits.per_block_rps`,
  `limits.per_block_burst`, `source_share` (in `adaptive` and in a route's `adaptive`
  block), `timeouts.upload_min_rate` and `timeouts.upload`; for any other key it is an
  error. `admin_listen: null`, `metrics_listen: null`, `secret_file: null` and
  `timeouts.upload: null` mean the same as leaving the key out.
  `limits.per_block_rps: null` disables the per-IP-block cap, whereas leaving it out
  keeps the default of 300; `limits.per_block_burst` may only be `null` when the cap is
  disabled (see [`limits`](#limits)). Likewise `timeouts.upload_min_rate: null` turns the
  minimum upload rate off, whereas leaving it out keeps the default of 1024, and
  `adaptive.source_share: null` turns off the measuring of single client groups,
  whereas leaving it out keeps the default of 0.25.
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
| `listen`          | socket address           | `"127.0.0.1:8080"`               | port 0 allowed (ephemeral port, for tests) | Address of the proxy listener. The front proxy (Caddy, Nginx) connects here. With `forward_auth`, it only serves the reserved paths `/.powgate/...` and, for Nginx, the pages of refused requests; everything else gets `404`. |
| `upstream`        | string (URL)             | **required**, or `forward_auth`  | not together with `forward_auth`; `http://host[:port]` with an optional trailing `/`; scheme case-insensitive; `host` is a DNS name or IPv4 address (`[A-Za-z0-9.-]`, 1 to 253 characters) or a bracketed IPv6 literal; port 1–65535, default 80; no user info, no path other than `/`, no query, no fragment. `https://` is not supported yet. | The application. powgate forwards to it over plain HTTP/1.1. |
| `forward_auth`    | mapping                  | absent                           | not together with `upstream`; see [`forward_auth`](#forward_auth) | powgate stands beside a front proxy, which asks it about every request, instead of in front of an application. [FORWARD-AUTH.md](FORWARD-AUTH.md) says when to do that, and how. |
| `admin_listen`    | socket address or null   | null (disabled)                  | must be a loopback address (`127.0.0.0/8` or `::1`); must differ from `listen` unless both use port 0 | Admin API (PROTOCOL.md §7.9): `GET`/`HEAD` `/healthz`, `/status` and `/metrics`, `PUT /mode`. It has no authentication, hence loopback only, and its `Host` check stops only DNS rebinding from web pages: every local process can use it, and so can a server-side request forgery (SSRF) bug in another service on the machine. Leave it unset where that is not acceptable. Its connections do not count against `limits.max_connections`. |
| `metrics_listen`  | socket address or null   | null (disabled)                  | any address; must differ from `listen` and `admin_listen` unless its port is 0 | A listener that serves only `GET`/`HEAD` of `/metrics` (Prometheus text format) and `/healthz` (PROTOCOL.md §7.9), for a Prometheus or a probe that cannot reach the loopback address of `admin_listen`, such as one in another container. It works with and without `admin_listen`. **There is no authentication and no `Host` check: whoever can connect can read your request rates, route prefixes, the names of your lists of suspects and the mode. Bind it to a private network and never publish it to the internet.** It serves one request per connection, and at most 32 connections at once and 320 per second; these do not count against `limits.max_connections`, so nobody can take places away from visitors here. The `timeouts` apply as to every connection. |
| `trusted_proxies` | list of networks         | `["127.0.0.1/32", "::1/128"]`    | at most 1024 entries; may be empty, except with `forward_auth` | Peers whose `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` are believed (see PROTOCOL.md §3), and the only peers whose forwarding, client-IP and identity headers reach the application: every other `X-Forwarded-*` header (such as `X-Forwarded-Port`, or `X-Forwarded-User` from an authenticating proxy), every `X-Original-*` header, `X-Host`, and client-IP headers such as `True-Client-IP` are removed from requests of other peers (PROTOCOL.md §7.8). With an empty list these headers are ignored or removed, and every client is identified by its TCP address. List the front proxy's own addresses (`/32`, `/128`), never a network that other hosts or containers can connect from: they could fake any client address and, with an `allowlist`, bypass the gate. If the front proxy's address is missing, every visitor counts as the proxy: one IP block that shares every per-block limit and cap, and one client group that is challenged as a whole at a fraction of the thresholds (see [`adaptive`](#adaptive), `source_share`). To point this out, powgate logs a warning, at most once in 10 minutes, when a peer that is not in the list sends `X-Forwarded-For` and has an address that is not public (loopback, private, shared `100.64.0.0/10`, link-local or IPv6 unique local); it names the peer. Peers with public addresses are never named: any client can send the header. With `forward_auth`, these are also the only peers whose checks are answered; any other gets `403`, and the same kind of warning if its address is not public. |
| `secret_file`     | string (path) or null    | null                             | checked when the secret is loaded (see [Secret](#secret)) | File holding the HMAC secret. Ignored when `POWGATE_SECRET` is set. |
| `mode`            | `off` \| `observe` \| `auto` \| `always` | `auto`           | exactly one of these lowercase words (unquoted `off` works) | Initial protection mode; the admin API can change it at runtime. `off`: never challenge (`ratelimit` routes and the concurrency caps still apply). The engines go on measuring, and what the log says about their levels starts with `mode off, nothing is challenged:`. `observe`: a dry run of `auto` that challenges nobody, but counts what `auto` would refuse; see [Mode `observe`](#mode-observe). `auto`: the adaptive levels and the lists of [`suspects`](#suspects) decide. `always`: the effective level is at least 1 everywhere. |
| `cookie`          | mapping                  | see below                        |            |         |
| `challenge`       | mapping                  | see below                        |            |         |
| `limits`          | mapping                  | see below                        |            |         |
| `adaptive`        | mapping                  | see below                        |            |         |
| `path_normalization` | mapping               | see below                        |            | How the application rewrites paths before routing them; see [`path_normalization`](#path_normalization). |
| `routes`          | list of mappings         | `[]`                             | at most 256 entries; see [Routes](#routes) | Route table, first match wins. |
| `allowlist`       | list of networks         | `[]`                             | at most 10 000 entries | Client networks that are never challenged (for example a search engine's published ranges). The adaptive engines do not measure their requests, so they never raise a protection level either. `ratelimit` routes still apply their per-IP limits to them, and the concurrency caps of [`limits`](#limits) apply as to everyone. Matched against the resolved client IP. |
| `suspects`        | mapping                  | absent                           | see [`suspects`](#suspects) | Lists of networks that are known for bots. Their clients are challenged at any time, also while the gate is open for everybody else. |
| `timeouts`        | mapping                  | see below                        |            |         |

### `forward_auth`

Instead of `upstream`: a front proxy asks powgate about every request before it passes the
request on to an application (PROTOCOL.md §7.11). The complete setups for Traefik, Caddy and
Nginx are in [FORWARD-AUTH.md](FORWARD-AUTH.md). Both keys are required.

| Key      | Type                             | Validation | Meaning |
|----------|----------------------------------|------------|---------|
| `listen` | socket address                   | must differ from `listen`, `admin_listen` and `metrics_listen` unless its port is 0 | Address of the check listener, where the front proxy asks. Only peers in `trusted_proxies` get an answer other than `403`. Nobody but the front proxy has to reach it, so do not publish it. It has `limits.max_connections` places of its own. |
| `proxy`  | `traefik` \| `caddy` \| `nginx` | exactly one of these lowercase words | Which front proxy asks. `traefik` and `caddy`: `X-Forwarded-Uri` and `X-Forwarded-Method` describe the request, and a refusal is the answer that the client gets. `nginx`: the headers are `X-Original-URI` and `X-Original-Method`, and a refusal is a `401` that describes the page, which Nginx then fetches from `listen`. |

`traefik` also fits other proxies that work like it: they send a request with the headers of
the client, set the two headers themselves whatever the client has sent, pass the request on
only after a 2xx, and otherwise hand status, headers and body of the answer to the client.

**What is different with `forward_auth`.** powgate sees requests, but neither the
application's answers nor what happens to a request after the check. So these keys are
accepted and have no effect:

* `timeouts.upstream`, `timeouts.upload_min_rate`, `timeouts.upload` and
  `timeouts.tunnel_idle`;
* `limits.max_tunnels` and `limits.per_block_tunnels`;
* `not_found_per_sec` in a level that also has an `rps`. powgate says so in a warning, at
  startup and with `--check-config`. A level that has only `not_found_per_sec` could never
  rise, and is an error. The default levels have no `not_found_per_sec` here.

`limits.per_block_in_flight` only bounds submissions to the verify endpoint, and
`trusted_proxies` must not be empty.

### `cookie`

| Key           | Type     | Default     | Validation | Meaning |
|---------------|----------|-------------|------------|---------|
| `name`        | string   | `"powgate"` | 1–64 characters, each a letter, a digit or one of ``!#$%&'*+-.^_`\|~`` (an RFC 6265 token) | Cookie name. On a site served only over HTTPS, use a `__Host-` name such as `__Host-powgate`: browsers then refuse cookies of that name that are not `Secure`, host-only and set for `Path=/`, so another subdomain cannot plant copies (cookie tossing). Without it, a sibling subdomain can set cookies of the same name for the parent domain, and as powgate checks at most 8 token cookies per request (PROTOCOL.md §6.4), 8 planted ones sent before the real one hide it and the visitor is challenged again and again. A `__Host-` or `__Secure-` prefix only works if every request arrives over HTTPS (`X-Forwarded-Proto: https` from a trusted proxy): otherwise powgate sets the cookie without `Secure`, the browser rejects it, and the challenge repeats. |
| `ttl`         | duration | `30m`       | whole seconds, 1m–7d, greater than `challenge.ttl` | Token lifetime, counted from the challenge's timestamp. |
| `ipv4_prefix` | integer  | `24`        | 8–32       | IPv4 prefix length of the network a token is bound to. Also the size of an IPv4 client group: see `ipv6_concurrency_prefix` in [`limits`](#limits). |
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
| `max_keys`              | integer | `100000` | 1–10 000 000 | Most keys (tokens or IP blocks) one limiter holds, and most client groups one adaptive engine measures separately; see below. |
| `max_connections`       | integer | `4096`  | 1–1 000 000 | Most client connections the proxy listener holds at once, upgraded (WebSocket) connections included. At the cap powgate stops accepting: new connections wait in the kernel's accept queue until one closes, and powgate logs a warning (at most once a minute). The admin and metrics listeners are not counted. The check listener of `forward_auth` has as many places of its own; as the front proxy keeps idle connections to it, the number must be larger than that of its pool (with Nginx, `keepalive` × worker processes). |
| `per_block_in_flight`   | integer | `256`   | 1–1 000 000 | Most requests of one client group in flight at once (see `ipv6_concurrency_prefix`): forwarded requests and submissions to the verify endpoint together, each until its response is complete. Beyond it a request gets `429 rate_limited` with `Retry-After: 1` (PROTOCOL.md §7.4). With `forward_auth`: only the submissions. |
| `max_tunnels`           | integer | `1024`  | 1–1 000 000 | Most upgraded (WebSocket) connections at once. Beyond it an upgrade request gets `503` with `{"error":"too_many_tunnels"}` and `Retry-After: 30` (PROTOCOL.md §7.8). No effect with `forward_auth`. |
| `per_block_tunnels`     | integer | `256`   | 1–1 000 000 | Most upgraded connections of one client group at once; beyond it, the same `503`. No effect with `forward_auth`. |
| `ipv6_concurrency_prefix` | integer | `48`  | 32–64       | Prefix length at which IPv6 clients form one **client group** for `per_block_in_flight`, `per_block_tunnels` and `adaptive.source_share`; an IPv4 client's group is its `cookie.ipv4_prefix` block. Tokens, client contexts and the rate limiters keep `cookie.ipv6_prefix`. A /48 holds 65 536 /64s, so caps per /64 would let one allocation take every place, and pose as thousands of small clients to the adaptive engines. In exchange, a carrier that gives many customers /64s from one /48 makes them share that /48's places and its protection level: raise the two caps, or set 56 or 64. |

Where per-IP-block rate limits apply: `ratelimit` routes (`per_ip_rps`), the verify
endpoint (`verify_per_ip_per_min`) and the per-block cap above. Many users can share
one address behind CGNAT, so the cap only covers verified traffic on `challenge`
routes while the gate is closed (level 1 or higher, and at any time for clients on a
list of [`suspects`](#suspects)), where an attacker with a native solver could
otherwise mint many tokens per IP block and add up their per-token limits. Raise it if
large NATs sit in front of your users.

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
share them. `/status` and `/metrics` report the open connections, tunnels and requests
in flight (PROTOCOL.md §7.9).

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

Every adaptive engine with a `source_share` (the global one and one for each route with
an `adaptive` block) likewise measures at most `max_keys` client groups, at 100 to 200
bytes each: up to about 13 MB per engine at the default. Once a second it goes through
all of them, on a background thread; for 100 000 groups that takes about a millisecond
on a current processor. A group is forgotten after about two windows of silence (later
if it has sent much), and memory goes back once most groups are gone. Groups that find
the table full are not measured separately; what they send counts towards the level for
everyone, and `/status` (`untracked_hits`) and `/metrics`
(`powgate_untracked_events_total`) report how many of their events there were.

### `adaptive`

The global adaptive engine. It measures challenge-action traffic over a sliding
window and picks a protection level; level 0 means that nobody is challenged, except
clients on a list of [`suspects`](#suspects) (`ratelimit` routes and the concurrency
caps of [`limits`](#limits) still apply). There is one **shared level**, which holds for
everyone, and next to it every client group that floods by itself gets a level **of its
own**, so that nobody else is challenged because of it.

| Key          | Type     | Default | Validation | Meaning |
|--------------|----------|---------|------------|---------|
| `window`     | duration | `10s`   | whole seconds, 1s–300s | Length of the sliding window (1-second buckets) the rates are averaged over. |
| `cooldown`   | duration | `5m`    | whole seconds, 1s–24h | How long the current level must stay calm before it drops by one. Each further step down needs another full cooldown plus one tick (see below). |
| `hysteresis` | number   | `0.7`   | `0 < hysteresis ≤ 1` | Factor of the calm rule below: a rate counts as calm when it is below `hysteresis ×` its threshold. |
| `source_share` | number or null | `0.25` | `0 < source_share ≤ 0.5`, or `null` to turn it off | The share of a threshold at which one client group gets a level of its own. With the default levels that is 50 requests/s or 7.5 upstream `404`s/s for level 1 and 200 requests/s for level 2, on average over the window (so 500 requests or 75 `404`s at once). `null`: only all traffic together is measured, as in v0.1, and one client can raise the level for everyone. See [Client groups](#client-groups). |
| `max_bits`   | integer  | `22`    | 8–32 | Upper limit for every `bits` value, global and per route. |
| `levels`     | list     | two levels, below | 1–8 entries; `bits` strictly increasing | Level 1 is the first entry, level 2 the second, and so on. |

Each entry of `levels`:

| Key                 | Type    | Validation | Meaning |
|---------------------|---------|------------|---------|
| `bits`              | integer | 8 ≤ bits ≤ `max_bits` | Total proof-of-work difficulty at this level: about `2^bits` SHA-256 hashes, split into 4 puzzles. Required. |
| `rps`               | number  | finite, > 0 | Requests per second (window average) that trigger this level. |
| `not_found_per_sec` | number  | finite, > 0 | Upstream `404` responses per second (window average) that trigger this level. No effect with `forward_auth`. |

Every level needs at least one of `rps` and `not_found_per_sec`, and with `forward_auth` an
`rps`, because powgate does not see the application's answers there. Default (with
`forward_auth`, without `not_found_per_sec`):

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
  traffic never triggers page challenges. Neither are the requests of allowlisted
  clients, which the gate never stops, and those that are refused, or in mode `observe`
  would be, because their client is on a list of [`suspects`](#suspects).
* The **shared level** is computed from the events of client groups that have no level
  of their own (see [Client groups](#client-groups)); with `source_share: null`, from
  all of them.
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
* The engine works in one-second ticks: rates, the shared level and the calm timers
  only change at a tick (a group's own level also rises in between, see below). The
  rates that `/status` and `/metrics` report are those of the last tick, so they can be
  up to one second old.

#### Client groups

A **client group** is an IPv4 client's `cookie.ipv4_prefix` block (a /24 by default) or
an IPv6 client's network of `limits.ipv6_concurrency_prefix` bits (a /48 by default).
With a `source_share`, every engine also measures each group by itself, against its own
levels with every threshold multiplied by `source_share`:

* A group that reaches such a threshold gets a **level of its own, at once**: the
  request that crosses the line is the first one that needs a token, without waiting
  for the next tick. Only this group is challenged, with the difficulty of its level.
* What a group sends while it has a level of its own does not count towards the shared
  level of that engine; what it sent before does, in full. So the shared level is about
  the traffic of all other groups together. It does not see what a group with a level of
  its own gets through because its clients hold tokens (see the known effects below).
* A group's rates are moving averages: they rise with a burst as those of the window do
  (500 requests at once are 50 per second with a window of 10 seconds), settle at the
  same value, and fade out gradually instead of leaving the window all at once.
* A group's level falls by the same rules as the shared one, with the scaled
  thresholds: with the defaults, level 1 ends 5 minutes after the group has fallen
  below 35 requests and 5.25 upstream `404`s per second.
* A request has to meet the highest of the levels that concern it: the shared level and
  its group's own, in the global engine and in the engine of its route.
* At startup powgate logs from which rates on a group gets a level of its own. Later it
  logs the groups that do as a warning, at most one line per engine and second: how many
  there are, and up to three of them as networks (`203.0.113.0/24`) with their rates.
  `/status` only shows numbers: `counted` holds the rates that the shared level is
  computed from, next to the totals, and `sources` how many groups are `tracked` and
  `gated`. `/metrics` has the same numbers (PROTOCOL.md §7.9).

One group alone, whatever it sends, can therefore neither raise the shared level nor,
as long as `source_share` is at most half of `hysteresis`, keep it up. (The exception is a
level that has only `not_found_per_sec`: one group can keep it up, see below.) It
contributes less than `2 × source_share` of a threshold: with the defaults fewer than 95 of
the 200 requests per second and 15 of the 30 upstream `404`s per second.

Known effects:

* **Leave room above normal traffic.** What one group can contribute comes on top of
  what everyone else sends. On a site whose ordinary traffic already reaches half of a
  threshold, one group can still tip the balance. Set the thresholds to at least twice
  your normal peak, and on a small site no lower than a single page view needs (see
  "Low thresholds challenge ordinary visitors" below).
* **Several groups together can still raise the shared level.** Groups that each stay
  just below their own threshold look like many ordinary visitors, and so does the
  first burst of groups that start to flood at the same moment: with the defaults, three
  to five groups are enough to raise the shared level, and two or three to keep it up.
  Groups that flood on are soon gated by themselves, and the shared level then falls
  after `cooldown`. A smaller `source_share` takes more groups, but gates ordinary ones
  sooner.
* **Networks that solve the puzzles get through, however many there are.** The gate of a
  group does not stop its clients once they hold tokens. So networks that each exceed their
  own threshold and solve the puzzles are each let through, up to the limits for verified
  traffic: 50 requests per second for each token (`limits.per_token_rps`) and 300 for each
  IP block (`limits.per_block_rps`; a /24, or a /64 of IPv6, of which a group has many).
  Neither the shared level nor its difficulty reacts to that, whether it is one such
  network or a hundred. With the defaults, 40 networks with 190 requests per second each
  send 7 600 in all, stay at level 1 (16 bits), and the shared level stays at 0; all traffic
  measured together would be at level 2 from 800 on. (If such requests counted, one network
  could raise the level for everyone, and higher bits hardly slow down somebody who solves
  puzzles in native code.) You can see it: `powgate_sources_gated` in `/metrics` is the
  number of networks with a level of their own, and `powgate_engine_rate` is much higher
  with `scope="total"` than with `scope="counted"`; in `/status`, look at `sources`, and at
  `rps` next to `counted`. `powgate_requests_total` with `outcome="forwarded"` says how much
  of it gets through. To let less through, lower `limits.per_block_rps`. With
  `source_share: null` such traffic raises the level for everyone, as in v0.1.
* **Everyone in a group shares its level.** Visitors in the same network as a flooder are
  challenged with it.
* **A large group is not a flood, but looks like one.** An office, a campus, a carrier's
  NAT, or every visitor if `trusted_proxies` misses the front proxy, is now challenged
  at a quarter of the traffic that used to raise the level: from 50 requests per second
  or a burst of 500 on. Five people who open a page with 100 files at the same moment
  get there. If that happens (the log names the network), put a network you know into
  `allowlist`, raise the thresholds or `source_share` (up to 0.5), or set
  `source_share: null`. Fix `trusted_proxies` if the network is that of your proxy.
* **A full table brings the old behaviour back.** While an engine measures
  `limits.max_keys` groups, further ones are only counted together, so one of them can
  raise the shared level.
* **Low thresholds challenge ordinary visitors.** Most groups are a single visitor, and
  a browser can need 100 requests or more to open one page. A group that was silent
  before reaches its line with `source_share × rps × window` requests at once. With
  `rps: 20` and the default `source_share` and `window` that is 50: one visitor who
  opens one page with 80 files gets 32 of these 81 requests refused, in the middle of
  the page (in v0.1: none). Rule of thumb for the whole site with these defaults: no
  `rps` below 40, which puts the line at 100 requests. That also holds for a route with the
  prefix `/`, which takes whole pages like the global levels. powgate logs the numbers of
  every engine at startup, and it warns there and with `--check-config` if the line of the
  global levels or of such a route is below 100. Then raise `rps`, `window` or
  `source_share`, or set `source_share: null`. For other prefixes powgate cannot know
  whether whole pages lie under them, with all of their files; you do.
* **Very low thresholds gate at the first request.** If the same product,
  `source_share × threshold × window`, is 1 or less (a threshold of 0.4 per second with
  the defaults), the very first event crosses the line: every group is challenged from
  its first request on, or after its first `404`. As such a `404` does not count towards
  the shared level, a scan from ever new networks does not raise it either. powgate warns
  about this too, also for the levels of routes.
* **A scan from ever new networks counts for less than it is.** Whether a request ends
  in a `404` is only known afterwards. When a group's `404`s close its gate, those of
  its requests that are already on their way still reach the application, but no longer
  count towards the shared level. A scanner that keeps switching to fresh networks and
  sends many requests in parallel (`limits.per_block_in_flight`, 256, at most) can
  therefore cause about 100 upstream `404`s per second with the defaults before the
  shared level rises at 30 counted ones.
* A 404 scanner that the gate is absorbing on a level that also has an `rps`
  threshold causes no 404s while it is gated, so the level can drop after
  `cooldown`. It re-triggers within about one `window`, so the scanner gets roughly
  one window of passthrough per cooldown.
* A level with only `not_found_per_sec` can be held up by the gating of new visitors on
  a busy route (each is refused once before solving), and by a single group that keeps
  sending requests while it is refused: these cause no `404`s, so the group gets no
  level of its own. Give such a level an `rps` threshold as well.
* The shared level rises at the one-second ticks, so a burst from many groups that
  arrives before the next tick reaches the application, and a pulsing attack gets
  through briefly at the start of every pulse that follows a drop of the level.
* Upgraded (WebSocket) connections opened before the level rose stay open while
  they carry traffic; `timeouts.tunnel_idle` closes idle ones.

#### Mode `observe`

A dry run of `auto`, to find out on real traffic whether the thresholds fit before anybody
is challenged. The engines measure, client groups get levels of their own and every
request is decided exactly as in `auto`, tokens included; but the gate refuses nothing,
and the application receives what it would receive in mode `off`.

* A request that `auto` would answer with the challenge page or with
  `429 challenge_required` is forwarded and counted, as `navigation` or as `other`:
  `would_refuse` in `/status`, `powgate_would_refuse_total` in `/metrics`. (So is one
  that `auto` would answer with `400`, because its host is too long for a token; its
  method and headers decide which of the two it is.)
* Requests of clients on a list of [`suspects`](#suspects) are part of this count, although no
  level is up. How many there were, list by list, is in `suspects` in `/status` and in
  `powgate_suspect_requests_total`.
* `ratelimit` routes and the concurrency caps work as always. The limits for verified
  traffic (`per_token_rps`, `per_block_rps`) are a part of the gate: they are not applied,
  and powgate does not say whether they would have been reached.
* `/status` shows the levels as computed, but `required` is 0, because nothing is
  required.
* When a level changes, or a client group would get one of its own, the line in the log
  starts with `mode observe, nothing is challenged:` and says what "would" happen.
* powgate warns that nothing is challenged in this mode: at startup, with
  `--check-config`, and when the admin API sets it.

How to read the result:

* **The count is an upper bound.** With the gate closed, a visitor is asked once and then
  holds a token for `cookie.ttl`. In `observe` nobody gets a token, so everything they
  request while the level is up counts. (The exception is a level that has only
  `not_found_per_sec`: there `auto` can refuse more than that, for the last reason in the
  next point.)
* Refusals have effects of their own, which a dry run cannot show. A 404 scan that `auto`
  absorbs causes no more `404`s, so the level can fall while the scan goes on; in
  `observe` it stays up. And the refusals alone can hold up a level that has only
  `not_found_per_sec` (see the known effects above); in `observe` it falls.
* `adaptive.levels`, `source_share` and the other keys are read at startup, so changing
  them takes a restart; changing the mode does not. The levels carry over from one mode
  to the next: if one is above 0 when you change from `observe` to `auto`, the gate closes
  at once.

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
most the global `max_bits`) and optionally `window`, `cooldown`, `hysteresis` and
`source_share`, which default to the global values (`source_share: null` turns it off for
this route). `max_bits` cannot be set per route. The route's engine only counts
requests matched to that route, and measures client groups by itself: one that floods
only this route is challenged only there. For a request on the route the required
difficulty is the larger of the global engine's and the route engine's. Route levels
usually have low thresholds, and a single group reaches `source_share` of them soon: with
`rps: 30`, at 7.5 requests per second or 75 at once.

Callbacks that arrive without a browser (OAuth redirects handled by servers, payment
webhooks, health checks) should be `pass` routes.

### `suspects`

While it is calm, powgate challenges nobody, so a bot that sends little gets through. A client
on one of these lists is challenged at any time. It is never blocked: whoever solves the
challenge goes on with a token, as during an attack. [SUSPECT-LISTS.md](SUSPECT-LISTS.md) says
what such lists are good for, whom they hit besides bots, and how to get one and keep it up to
date.

```yaml
suspects:
  lists:
    - { name: scanners, file: /etc/powgate/lists/scanners.txt }
```

| Key     | Type             | Default | Validation | Meaning |
|---------|------------------|---------|------------|---------|
| `bits`  | integer          | the `bits` of the first level in `adaptive.levels` | 8 ≤ bits ≤ `adaptive.max_bits` | The least difficulty for a client on a list. If the levels ask for more at the moment, that counts. |
| `lists` | list of mappings | **required** | 1–8 entries | The lists; see below. |

Each entry of `lists`:

| Key    | Type          | Validation | Meaning |
|--------|---------------|------------|---------|
| `name` | string        | 1–32 characters from `a-z`, `0-9`, `_` and `-`; no name twice | What the list is called in the log, in `/status` and in `/metrics`. Required. |
| `file` | string (path) | not empty  | The file with the networks. It need not exist yet: powgate starts all the same, with a warning, and the list is empty until there is a good file. Required. |

**Who is a suspect.** A client whose resolved IP address, the one that is also compared with
the `allowlist`, is on at least one list. The `allowlist` wins, and an address that is not
public (loopback, private, shared `100.64.0.0/10`, link-local or IPv6 unique local) is never
one, whatever the lists say.

**What that means.** Only on `challenge` routes and for requests that match no route, and in
every mode but `off`: there powgate does not look at the lists. In mode `observe` nobody is
challenged, but powgate counts the requests that would have been refused. Requests that are
refused because of a list, or would have been, are not measured, so however often a suspect
comes, no level rises or stays up because of it, and its neighbours in the same network notice
nothing. Once it has solved the challenge, its requests get to your application, and count like
anybody's.

**The files.** Text with one IPv4 or IPv6 address or CIDR network per line:

```text
# A comment
192.0.2.0/24 ; another one
198.51.100.7
2001:db8::/32
```

* `#` and `;` begin a comment, at the start of a line or behind an entry. Empty lines do not
  matter, and neither do spaces, tabs and Windows line ends around an entry.
* Host bits may be set (unlike in `allowlist`): `192.0.2.7/24` is `192.0.2.0/24`. An
  IPv4-mapped IPv6 address is the IPv4 address.
* Networks wider than /8 (IPv4) or /16 (IPv6) are left out, with a warning that says how many:
  a list with a mistake in it must not challenge half of the internet.
* Anything else makes the whole file invalid, such as an HTML page with an error message. So
  does a file without a single network, with more than 1 000 000 entries, or with more than
  64 MB.

**New versions.** powgate looks at the files every two seconds. A file that has changed is read
as soon as it has stayed the same from one look to the next, and takes the place of the old list
at once and as a whole, without a restart. If the new file is missing or invalid, the old list
stays in use, and there is one warning about it. At startup, powgate waits up to 5 seconds for
the lists.

**What you see.** The log has a line for every list when it is read, with the number of its
networks (one that is there twice counts once). `/status` and `/metrics` have the same number,
the modification time of the file, and how many requests came from clients on the list
(PROTOCOL.md §7.9). `--check-config` reads the lists as well; a problem with one is a warning
there, not an error. A list takes up to 12 bytes of memory for each IPv4 network and up to 40
for each IPv6 network.

### `timeouts`

| Key           | Type     | Default | Validation | Meaning |
|---------------|----------|---------|------------|---------|
| `header_read` | duration | `10s`   | 1s–5m      | Maximum time to receive a complete request head once a request has started (slow-header protection), and then the body of a submission to the verify endpoint or of `PUT /mode`. |
| `upstream`    | duration | `60s`   | 1s–1h      | Progress timeout towards the upstream. The deadline is this long after the latest progress: sending the request (connecting included), each piece of the request body passed on, and the end of the body; after the body it covers the wait for the response head. If the deadline passes while powgate waits for the client's next piece of body, the client is the slow side: `408` with `{"error":"request_timeout"}`. Otherwise the upstream is: `504` with `{"error":"gateway_timeout"}`. A slow upload that keeps moving is not cut by this timeout, only by `upload_min_rate` and `upload`. Response bodies, including server-sent events, are streamed and not limited. No effect with `forward_auth`. |
| `upload_min_rate` | integer or null | `1024` | 1–1 000 000 000 bytes per second, or `null` to turn the check off | Slowest average rate at which a client may deliver a request body that powgate forwards. Only the time powgate spends waiting for the client counts, not time in which the upstream does not read yet. Once the client has kept powgate waiting for 10 seconds in all (a fixed grace period), it must have delivered at least this many bytes for every second of that waiting; otherwise `408` with `{"error":"request_timeout"}`, the upstream request is abandoned and the connection is closed. A fast start buys time for later, but every gap is still limited by `upstream`. No effect with `forward_auth`. |
| `upload`      | duration or null | null (no limit) | 1s–24h | Longest time a forwarded request body may take to arrive in full, counted from forwarding. When it runs out, `408` if powgate is waiting for the client at that moment, `504` if the upstream is the side not reading. No effect with `forward_auth`. |
| `idle`        | duration | `5m`    | 1s–1h      | Maximum idle time of a client connection between requests. Keep it longer than the front proxy's upstream keep-alive timeout (Nginx 60s, Traefik 90s, Caddy 2m), so powgate is never the side that closes a connection the proxy is about to reuse. The same goes for the connections on which a front proxy asks (`forward_auth`). |
| `write_stall` | duration | `30s`   | 1s–1h      | How long a write to a client may stay blocked (the client does not read what powgate has for it) before the connection is closed; this holds on every connection, upgraded ones included. A connection with nothing to send never stalls, however quiet it is, so server-sent events between events are not affected. On Linux, powgate sets `TCP_NOTSENT_LOWAT` (16 KiB) on client sockets, so that a write blocks only once the client has stopped reading; without it, a reader slower than about 45 KB/s could be cut behind a streaming front proxy while the kernel's large send buffer drained. macOS and other BSD-derived systems learn of a slow reader's progress only from zero-window probes at least 5 s apart, so a very small `write_stall` can cut slow readers there; the default is fine. |
| `tunnel_idle` | duration | `10m`   | 1s–24h     | How long an upgraded (WebSocket) connection may carry no bytes in either direction before it is closed. No effect with `forward_auth`. |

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

* Exactly one of `upstream` and `forward_auth` is set.
* `cookie.ttl` > `challenge.ttl`.
* `adaptive.levels[*].bits`, every route's `adaptive.levels[*].bits` and `suspects.bits` ≤
  `adaptive.max_bits`.
* `admin_listen` ≠ `listen` (unless both use port 0).
* `metrics_listen` ≠ `listen` and `metrics_listen` ≠ `admin_listen` (unless its port is
  0).
* `forward_auth.listen` ≠ `listen`, `admin_listen` and `metrics_listen` (unless its port is
  0).
* With `forward_auth`, `trusted_proxies` is not empty, and every level, global or of a
  route, has an `rps`.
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
