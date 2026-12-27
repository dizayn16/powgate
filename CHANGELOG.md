# Changelog

All notable changes to powgate are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, minor versions may change the configuration, the wire protocol and the
`/status` output.

## [Unreleased]

## [0.4.0] - 2026-12-27

powgate can now challenge the clients on lists of known bots at any time, also while the gate is
open for everybody else. That is for bots that send too little to raise a level.

**If you upgrade from v0.3.0,** nothing in the configuration has to change. Without the new key
`suspects`, powgate decides as before.

### Added

- **Lists of suspects** (`suspects`, new): powgate can read files with networks that are known
  for bots, and challenges their clients at any time, also while the gate is open for everybody
  else. That is for bots that send too little for the levels, such as scanners and those that
  guess passwords. Nobody is blocked: a visitor whose address is on a list solves one puzzle and
  goes on. What is refused because of a list does not raise any level, so the neighbours in the
  same network notice nothing. powgate notices new versions of the files without a restart, and
  keeps the old list if a new one is broken. It does not download anything:
  [docs/SUSPECT-LISTS.md](https://github.com/dizayn16/powgate/blob/v0.4.0/docs/SUSPECT-LISTS.md)
  says how to get a list, whom it hits besides bots, and how to begin.

  `/status` has `suspects`, and `/metrics` `powgate_suspect_requests_total`,
  `powgate_suspect_list_networks` and `powgate_suspect_list_modified_time_seconds`;
  `--check-config` reads the lists as well.

### Changed

- The pages for visitors whose browser has not solved a challenge no longer say that the site is
  under heavy load. In mode `always`, for a network that is challenged alone and for a client on
  a list, it need not be.

## [0.3.0] - 2026-12-27

powgate no longer has to stand between your proxy and your application: it can also stand
beside a Traefik, Caddy or Nginx that asks it about every request. And headers that powgate
removes, such as `X-Original-URL`, no longer get through under another spelling.

**If you upgrade from v0.2.0,** nothing in powgate's configuration has to change. But read
"Security" first if your front proxy sets a header such as `X_Forwarded_User`, with `_` instead
of `-`: powgate now removes it.

### Security

- Headers that powgate removes or sets no longer get to the application under another
  spelling. Applications that get headers as CGI variables (PHP, WSGI, Rack and others) take
  `X_Original_URL` for `X-Original-URL`, PHP also `X.Original.URL`, and a few servers do so with
  every character that is neither a letter nor a digit. Up to v0.2.0, powgate only looked for
  the names with `-`. If the application believes such headers, a visitor could get another page
  than the one that powgate had judged (`X_Original_URL`), or be taken for another user or
  another address (`X_Forwarded_User`, `X_Real_IP`).

  This matters if visitors connect to powgate directly, or through a front proxy that passes
  such names on. Traefik does, unless `aliasHeadersStrategy` is `delete` or `reject`. Caddy did
  before 2.11.4 with `_` and before 2.11.5 with `.`, and still does with the other characters.
  Nginx does not, unless its defaults are changed.

  Now powgate removes every other spelling of these names, also if a trusted proxy sends it. If
  yours sets a header such as `X_Forwarded_User`, write it with `-`. All other names, such as
  `X_Request_Id`, arrive as before. See
  [GHSA-545j-6ch5-c4xq](https://github.com/dizayn16/powgate/security/advisories/GHSA-545j-6ch5-c4xq).

  With `forward_auth`, requests do not come through powgate, so there the front proxy has to drop
  such names. The setups in `docs/FORWARD-AUTH.md` do.

### Added

- `forward_auth` (new, instead of `upstream`): powgate can stand beside a front proxy that
  asks about every request, instead of in the data path. It works with `forwardAuth` of
  Traefik, `forward_auth` of Caddy and `auth_request` of Nginx, decides exactly as in front of
  an application, and answers with the same pages. Checks come to a listener of their own
  (`forward_auth.listen`), only from `trusted_proxies`, and have their own places for
  connections. `/metrics` counts them as `allowed`, or as what they were refused for;
  `powgate_check_connections` and its limit are new, and so are `check_open` and `check_max`
  in `/status`. The log points out some mistakes in the setup of the proxy, such as a missing
  entry in `trusted_proxies`. Without `forward_auth` nothing changes. What powgate cannot do
  there (levels by upstream `404`s, caps on requests in flight and tunnels, upload timeouts) and
  the setup of each proxy are in `docs/FORWARD-AUTH.md`; `examples/forward-auth` has the three
  setups with Docker Compose, and CI tests them with the real proxies.

## [0.2.0] - 2026-12-27

One flooding client no longer closes the gate for everybody: powgate challenges the network
that floods, and nobody else notices. A dry run (`mode: observe`) shows on your real traffic
what powgate would do, Prometheus can read what it does, and a demo with Docker Compose lets
you attack a small website on your own computer.

**Before you upgrade from v0.1.0,** read "Changed", and run `powgate --check-config` with
your configuration: it warns if the new rules could hit ordinary visitors.

### Changed

- **A single client network is now challenged alone, from a quarter of a threshold on:** 50
  requests/s or 7.5 upstream `404`s/s with the default configuration, or 500 and 75 at once.
  In v0.1.0 there was only one level for everybody. This also concerns networks that are
  merely large: an office, a carrier's NAT, or all of your visitors if `trusted_proxies`
  misses your front proxy. Put such a network into `allowlist`, raise the thresholds or
  `adaptive.source_share`, or set `adaptive.source_share: null` to get the behaviour of
  v0.1.0 back.
- **Networks that are challenged alone and solve the challenges get through,** up to 300
  requests/s each (`limits.per_block_rps`), and no longer raise the level for everybody,
  however many there are. Lower that limit if it is too much for your application.
- **If your global levels have an `rps` below 40,** raise it or `adaptive.source_share`.
  Otherwise a visitor who opens one page with many files is challenged in the middle of it.
- The requests of allowlisted clients are no longer measured. The gate never stops them, so
  they must not raise the level for others.

### Security

- One IPv6 network could keep every visitor of v0.1.0 waiting: by submitting solutions whose
  bodies arrive slowly, a single `/48` could hold all connections of
  `limits.max_connections`. Submissions now count towards `limits.per_block_in_flight`, like
  forwarded requests. See
  [GHSA-2w35-rmw7-m588](https://github.com/dizayn16/powgate/security/advisories/GHSA-2w35-rmw7-m588).

### Added

- **Levels for single networks.** Every engine measures each client network by itself (an
  IPv4 client's `/24`, an IPv6 client's `/48` by default). One that reaches
  `adaptive.source_share` (new, default 0.25) times a threshold gets a level of its own, with
  the very request that crosses the line. What it sends from then on does not count towards
  the level for everybody. The log names such networks, and `/status` counts them.
- **Mode `observe`,** a dry run of `auto`: nothing is challenged, but powgate counts what it
  would have refused and logs which levels would have changed. The README recommends going
  live with it.
- **`/metrics`** in the Prometheus text format, on the admin API and on the new optional
  listener `metrics_listen`, which serves only `/metrics` and `/healthz` and may have any
  address. It has no authentication, so keep it in a private network. Three alerts to begin
  with are in `examples/compose/alerts.yml`.
- **A demo** in `examples/compose`: a small website behind Caddy and powgate, two attackers,
  and a Prometheus if you like.
- **Hints about configurations that go wrong:** a warning if one page view is enough to be
  challenged, and one if a peer with a private address sends `X-Forwarded-For` but is not in
  `trusted_proxies`, which is most likely your front proxy.
- **A container image** for every release since v0.1.0, `ghcr.io/dizayn16/powgate`, for
  `linux/amd64` and `linux/arm64`. It contains the binaries of the release and has a signed
  provenance attestation.

### Fixed

- The log can no longer stop powgate. In v0.1.0, a line that could not be written to stderr
  ended the task that lowers the levels again, so that a closed gate stayed closed, and a
  stderr that nobody read, such as that of a container whose log driver does not keep up,
  made powgate wait. Now nobody waits for the log. Lines that do not fit into 1 MB are
  dropped, and the log says how many.
- A second SIGTERM or SIGINT ends powgate at once, and a shutdown does not take longer than
  it should, also while a lookup of the upstream's name hangs.
- One late tick of the engines no longer makes all later ones late, which could make the
  measured rates too high.
- In mode `off`, the log no longer sounds as if the gate were closed.
- Connections that cannot be accepted, for example because there are no file descriptors
  left, are logged at most once a minute instead of ten times per second.

## [0.1.0] - 2026-12-19

The first release.

### Added

- Reverse proxy for one application behind a TLS front proxy (Caddy, Nginx): plain
  HTTP/1.1 to the upstream, streamed responses (including server-sent events),
  WebSocket upgrades, removal of hop-by-hop headers, and `X-Forwarded-For`,
  `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Real-IP` for the application.
  Unreachable upstreams get `502`, upstreams that do not answer in time `504`.
- Adaptive protection: a global engine, plus optional engines per route, measures
  requests per second and upstream `404` responses per second over a sliding window
  and selects a protection level. Levels rise as soon as a threshold is reached and
  fall one at a time after a cooldown of calm traffic (hysteresis). Traffic on
  `pass` and `ratelimit` routes never raises the level.
- Modes `off`, `auto` and `always`, switchable at runtime.
- Browser proof-of-work challenge: SHA-256, split into 4 puzzles, solved in up to 4
  Web Workers (main-thread fallback). The page is served as `503` with
  `Retry-After` at the requested URL (no redirect), in English and Turkish, with a
  strict Content Security Policy, an `aria-live` progress region, and no
  third-party requests.
- Stateless HMAC-SHA256 challenges and tokens bound to the host, the client's IP
  block (`/24` or `/64` by default) and a digest of its User-Agent. No database,
  no Redis.
- Token cookie with `HttpOnly`, `SameSite=Lax`, host-only scope and `Secure` over
  HTTPS; it is never forwarded to the application.
- Non-navigation requests without a valid token get `429 challenge_required`; no
  request header (`Accept`, `Sec-Fetch-*`, `User-Agent`) ever grants access.
- Route table with `pass`, `ratelimit` and `challenge` actions, matched by path
  prefix in order (see "Security" below for how paths are matched).
- Rate limits per token, per IP block for verified traffic, per IP block for the
  verify endpoint and per IP block on `ratelimit` routes, all with bounded memory
  (`limits.max_keys` plus a shared overflow bucket).
- Client IP from `X-Forwarded-For` only for peers in `trusted_proxies`;
  IPv4-mapped IPv6 addresses are normalized. CIDR allowlist for clients that are
  never challenged.
- Admin API on a loopback address, disabled by default and without authentication:
  `GET`/`HEAD` `/healthz` and `/status`, and `PUT /mode` (a body of at most 64
  bytes), with a `Host` check against DNS rebinding.
- Strictly validated YAML configuration: unknown and duplicate keys are errors.
  The secret comes from `POWGATE_SECRET`, `secret_file`, or is generated at
  startup with a warning. `powgate --check-config` validates the configuration and
  the secret without starting the server.
- Graceful shutdown on SIGTERM and SIGINT: the listeners close, idle connections
  and WebSocket tunnels close at once, and requests in flight get up to 10 seconds
  to finish; a second signal exits immediately.
- Wire protocol specification (`docs/PROTOCOL.md`) with test vectors from an
  independent Python reference implementation, checked by the Rust and JavaScript
  test suites.
- No `unsafe` code (`#![forbid(unsafe_code)]`).
- Dockerfile (static binary, distroless base, non-root user) and release binaries
  for Linux x86_64 and aarch64 (static, musl) and macOS arm64, with SHA-256
  checksums.

### Security

Hardening from a security review of the server, before the first release:

- Concurrency caps, which also apply to allowlisted clients and `pass` routes:
  `limits.max_connections` (default 4096; at the cap powgate stops accepting and
  new connections wait in the kernel's queue), `limits.per_block_in_flight` (256
  forwarded requests per client group at once; beyond it `429 rate_limited` with
  `Retry-After: 1`), and `limits.max_tunnels` (1024) and `limits.per_block_tunnels`
  (256) for WebSocket connections (beyond either, `503 {"error":"too_many_tunnels"}`
  with `Retry-After: 30`). `/status` reports them in a new `connections` object. The
  per-block caps group IPv6 clients by `limits.ipv6_concurrency_prefix` (default
  `/48`, not the `/64` of tokens), so that one allocation cannot take every place by
  rotating `/64`s.
- `timeouts.write_stall` (default 30 s) closes a connection whose writes to the
  client stay blocked that long; quiet streams such as server-sent events are not
  affected. On Linux, client sockets get `TCP_NOTSENT_LOWAT` (16 KiB), so that the
  timeout tracks what the client actually reads. `timeouts.tunnel_idle` (default
  10 min) closes a tunnel that carries no bytes in either direction for that long.
- `timeouts.upstream` is a progress timeout. When the client's request body stalls,
  the answer is `408 {"error":"request_timeout"}`; when the upstream is slow to
  answer, it is still `504`. `timeouts.upload_min_rate` (default 1024 bytes/s,
  `null` turns it off) makes a forwarded request body average at least that rate,
  counting only the time spent waiting for the client, after a 10-second grace; the
  optional `timeouts.upload` limits a body's total time. A body that is too slow
  gets `408`, its upstream request is abandoned and its connection closed.
- Forwarded requests: `Expect`, `X-Original-URL`, `X-Rewrite-URL` and `Forwarded` are
  always removed. From peers that are not trusted proxies, every other
  `X-Forwarded-*` header (identity headers such as `X-Forwarded-User` included),
  every `X-Original-*` header, `X-Host` and the client-IP headers (`True-Client-IP`,
  `CF-Connecting-IP` and others) are removed too. `h2c` upgrade offers are refused
  (the request is forwarded as plain HTTP/1.1). `OPTIONS *` and `CONNECT` get `400`,
  paths over 8 KiB `414 {"error":"uri_too_long"}` (before route matching), request
  heads over 64 KiB or 100 header lines `431`.
- Route matching: `ratelimit` and `challenge` routes match a normalized path
  (escapes decoded, case-insensitive, `\` read as `/`, path parameters dropped,
  slashes merged, dot-segments removed, double-encoded spellings, and the Windows
  variants: trailing dots and spaces, leading spaces and NTFS `::$DATA` stream
  suffixes), so other spellings of a path cannot escape them. They also match
  behind a leading front controller listed in the new
  `path_normalization.strip_prefixes` (default `["/index.php"]`, so
  `/index.php/admin/x` counts as `/admin/x`), and a prefix that ends in `/` also
  covers the bare directory (`/admin/` covers `/admin`); otherwise they stay plain
  string prefixes. `pass` routes match the raw path in whole segments and
  case-sensitively (`/oauth/callback` matches the callback, with any query, and
  `/oauth/callback/x`, but not `/oauth/callback-x`), never strip a front
  controller, and never match a suspicious path (dot-segments, encoded slashes or
  backslashes, double or unusual encodings, non-ASCII characters). The request
  target is forwarded unchanged.
- Route table validation: `--check-config` and startup reject a route that could
  never match, a `ratelimit` or `challenge` route that an earlier `pass` route would
  reach first under another spelling, a `pass` route made dead by an earlier
  `ratelimit` or `challenge` route, a `ratelimit` or `challenge` prefix that starts
  with a strip prefix (write `/admin/`, not `/index.php/admin/`), a suspicious `pass`
  prefix, and a `%` in a prefix that is not followed by two hex digits.

[Unreleased]: https://github.com/dizayn16/powgate/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/dizayn16/powgate/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/dizayn16/powgate/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/dizayn16/powgate/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/dizayn16/powgate/releases/tag/v0.1.0
