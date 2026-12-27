# Changelog

All notable changes to powgate are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, minor versions may change the configuration, the wire protocol and the
`/status` output.

## [Unreleased]

### Added

- Container image `ghcr.io/dizayn16/powgate` for `linux/amd64` and `linux/arm64`,
  published to the GitHub Container Registry for every release, starting with
  v0.1.0. It contains the static Linux binaries of the GitHub Release, checked
  against its `SHA256SUMS` and not recompiled, and has a signed provenance
  attestation (`gh attestation verify`).
- A demo with Docker Compose in `examples/compose`: a small website behind Caddy and
  powgate, and two attackers that show the two ways the gate can close. `flood` is one
  noisy client, `swarm` a hundred networks that send a few requests each.
- Attribution of traffic to its sources, so that one client no longer puts the gate in
  front of everyone. Every adaptive engine now also measures each client group (an
  IPv4 client's `cookie.ipv4_prefix` block, an IPv6 client's network of
  `limits.ipv6_concurrency_prefix` bits) by itself. A group that reaches
  `adaptive.source_share` (new, default 0.25, at most 0.5) times a threshold gets a
  protection level of its own with the very request that crosses the line. Only that
  group is challenged, and what it sends from then on does not count towards the level
  for everyone. Neither does what it gets through because its clients solve the
  challenges: only the limits for verified traffic bound that (`limits.per_token_rps`,
  `limits.per_block_rps`). Route engines inherit the key or set their own. At most
  `limits.max_keys` groups are measured per engine; further ones only count together.
- `/status`: every engine has `counted`, the rates that the level for everyone is
  computed from, and `sources`, how many client groups are tracked and gated by
  themselves. `rps`, `not_found_per_sec` and `gated_per_sec` stay the totals.
- A warning in the log when client groups get a level of their own, with up to three of
  their networks and rates; at most one line per engine and second.
- At startup, one log line per engine says from which rates on a client group gets a
  level of its own, and a warning follows if ordinary visitors reach them: if the global
  levels, or those of a route with the prefix `/`, leave a group less than 100 requests at
  once, which a single page can take, or if a single request or upstream `404` is enough in
  any engine. `powgate --check-config` prints the same warnings to stderr; its status and
  stdout are as before.
- Mode `observe`, a dry run of `auto`, in the configuration, `PUT /mode` and `/status`.
  The engines and the gate decide as in `auto`, but the gate refuses nothing: what it
  would refuse is forwarded and counted (`would_refuse` in `/status`,
  `powgate_would_refuse_total` in `/metrics`), and the log says which levels would have
  changed. powgate warns at startup and with `--check-config` that nothing is challenged in
  this mode. Use it to check the thresholds on real traffic.
- `GET`/`HEAD /metrics` in the Prometheus text format: every request on a non-reserved path
  by the action of its route and its outcome, solution submissions, answers and errors of
  the upstream, the protection levels and rates of every engine, connections, tunnels and
  requests in flight next to their limits, and the keys of the rate limiters. Three alerts
  to begin with are in `examples/compose/alerts.yml`.
- `metrics_listen` (new, default `null`): a listener on any address that serves only
  `/metrics` and `/healthz`, for a Prometheus or a probe in another container. It has no
  authentication; keep it in a private network. The admin API serves `/metrics` as well.
  The demo has an optional Prometheus that reads it.
- A warning in the log, at most once in 10 minutes, when a peer that is not in
  `trusted_proxies` sends `X-Forwarded-For` from a loopback, private, shared, link-local
  or unique local address: most likely that is the front proxy, and without the entry all
  visitors count as one client. Peers with public addresses are never named.

### Changed

- **With the default configuration, a single client group is now challenged from 50
  requests/s or 7.5 upstream `404`s/s on (500 or 75 at once), a quarter of what used to
  raise the level for everyone.** That also holds for a group that is merely large: an
  office, a carrier's NAT, or all visitors if `trusted_proxies` misses the front proxy.
  Allowlist such a network, raise the thresholds or `adaptive.source_share`, or set
  `adaptive.source_share: null` to get the behaviour of v0.1 back. **Sites with an `rps`
  below 40 in the global levels should raise it or `adaptive.source_share`:** otherwise a
  single visitor who opens one page with many files is challenged in the middle of it.
  `powgate --check-config` warns about such a configuration.
- The adaptive engines no longer measure the requests of allowlisted clients. The gate
  never stops them, so they must not raise the level for others.

### Fixed

- The log can no longer stop powgate. In v0.1.0, a line that could not be written to stderr,
  because whoever read it was gone, ended the task that lowers protection levels again, so
  that a closed gate stayed closed; and it ended the whole process at the limit of
  connections. If nobody read stderr, for example because a container's log driver did not
  keep up, powgate waited. Now a thread of its own writes the log. powgate never waits for
  it, keeps up to 1 MB of lines, drops what does not fit, and then says in the log how many
  lines are missing.
- A second SIGTERM or SIGINT ends powgate at once, also while a lookup of the upstream's
  name hangs. In v0.1.0 it waited for that, and so did the end of every shutdown.
- A one-second tick of the adaptive engines that came late made all later ones late, too.
  When they had shifted by almost a second, the measured rates could be too high by up to
  two seconds' requests, which could raise a level for no reason.
- In mode `off`, lines in the log about protection levels start with
  `mode off, nothing is challenged:` and say what would have happened. In v0.1.0 they said
  that the level was raised.
- Connections that cannot be accepted, for example because there are no file descriptors
  left, are logged at most once a minute, with their number, and no longer ten times per
  second.

### Security

- In v0.1.0, a single IPv6 client group (a `/48` by default) could hold all connections of
  `limits.max_connections` and so keep every visitor waiting, by submitting solutions to
  `/.powgate/verify` whose bodies arrive slowly. A submission now takes one of its client
  group's `limits.per_block_in_flight` places, like a forwarded request, before powgate
  reads its body, and gets `429 rate_limited` with `Retry-After: 1` if there is none left.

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

[Unreleased]: https://github.com/dizayn16/powgate/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/dizayn16/powgate/releases/tag/v0.1.0
