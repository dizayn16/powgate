# Changelog

All notable changes to powgate are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, minor versions may change the configuration, the wire protocol and the
`/status` output.

## [Unreleased]

The first release, v0.1.0, is in preparation. It will contain:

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
  forwarded requests per IP block at once; beyond it `429 rate_limited` with
  `Retry-After: 1`), and `limits.max_tunnels` (1024) and `limits.per_block_tunnels`
  (256) for WebSocket connections (beyond either, `503 {"error":"too_many_tunnels"}`
  with `Retry-After: 30`). `/status` reports them in a new `connections` object.
- `timeouts.write_stall` (default 30 s) closes a connection whose writes to the
  client stay blocked that long; quiet streams such as server-sent events are not
  affected. `timeouts.tunnel_idle` (default 10 min) closes a tunnel that carries no
  bytes in either direction for that long.
- `timeouts.upstream` is a progress timeout: a slow upload that keeps moving
  succeeds. When the client's request body stalls, the answer is
  `408 {"error":"request_timeout"}`; when the upstream is slow to answer, it is still
  `504`.
- Forwarded requests: `Expect`, `X-Original-URL`, `X-Rewrite-URL` and `Forwarded` are
  always removed; `X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Forwarded-Server`,
  `X-Forwarded-Ssl` and `X-Forwarded-Scheme` are kept only from trusted proxies.
  `h2c` upgrade offers are refused (the request is forwarded as plain HTTP/1.1).
  `OPTIONS *` and `CONNECT` get `400`, request heads over 64 KiB or 100 header lines
  `431`.
- Route matching: `ratelimit` and `challenge` routes match a normalized path
  (escapes decoded, case-insensitive, `\` read as `/`, path parameters dropped,
  slashes merged, dot-segments removed, and double-encoded and Windows
  trailing-dot and trailing-space variants), so other spellings of a path cannot
  escape them. `pass` routes match the raw path exactly (byte prefix,
  case-sensitive) and never match a suspicious path (dot-segments, encoded slashes
  or backslashes, double or unusual encodings, non-ASCII characters). The request
  target is forwarded unchanged.

[Unreleased]: https://github.com/dizayn16/powgate/commits/main
