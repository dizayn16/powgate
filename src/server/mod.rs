//! HTTP server: reverse proxy, powgate endpoints and admin endpoint (Phase 3).
//!
//! This is the only module that knows about HTTP frameworks (`axum`, `hyper`,
//! `hyper-util`, `tower`). The wire behaviour it must implement is
//! `docs/PROTOCOL.md` §5 and §7; the other modules provide the logic.
//!
//! # Request flow (non-reserved paths)
//!
//! 1. Peer address from the TCP connection; `peer_trusted =
//!    IpSet(trusted_proxies).contains(peer)`.
//! 2. `client_ip` ([`crate::clientip::client_ip`]), [`crate::clientip::IpBlock`]
//!    (cookie prefixes), effective host and scheme.
//! 3. [`crate::policy::match_route`] on the raw path.
//! 4. `Adaptive::record(route, Event::Request)` (it ignores `pass` and `ratelimit`
//!    routes itself, so the server may call it for every request).
//! 5. Build [`crate::policy::Facts`] (allowlist, requirement, token status,
//!    navigation) and call [`crate::policy::decide`].
//! 6. Execute the decision: forward (setting `X-Real-IP` and the `X-Forwarded-*`
//!    headers, PROTOCOL.md §7.8), consult the named limiter
//!    (`RateLimits::check_route`, or `RateLimits::check_verified` for
//!    `RateLimitToken`), serve the challenge page, or answer `429`; record
//!    `Event::Challenged` / `Event::UpstreamStatus` as described in
//!    [`crate::adaptive`].
//! 7. Every `429` outside the verify endpoint has an HTML body
//!    (`assets/blocked.html`) when [`crate::policy::wants_html`] holds, JSON
//!    otherwise (PROTOCOL.md §7.7).
//!
//! Paths under `/.powgate/` are handled here (assets, verify) and never forwarded.
//! On the admin listener, every request whose `Host` fails
//! [`crate::policy::is_loopback_host`] gets `403` (PROTOCOL.md §7.9).
//!
//! # Background tasks
//!
//! * `Adaptive::tick` once per second (log every level change at `warn`);
//! * `RateLimits::cleanup` every 10 seconds (limiters also clean up by themselves
//!   when they reach `limits.max_keys`).
//!
//! # Notes for the implementation
//!
//! * Resolve the secret first with `Config::load_secret`; log a `warn` when its
//!   source is `SecretSource::Generated`.
//! * Keep the upstream connection pool's idle timeout below common application
//!   keep-alive timeouts (Node.js defaults to 5 s), or retry requests that failed
//!   on a reused connection before any byte was written.

use crate::config::Config;

// Crates the Phase 3 implementation of this module needs; delete these lines once
// they are used for real (they only silence cargo's `unused_dependencies` lint).
use axum as _;
use bytes as _;
use http as _;
use http_body_util as _;
use hyper as _;
use hyper_util as _;
use tower as _;
use tower_http as _;
use tracing as _;

/// Runs powgate until the process receives SIGINT/SIGTERM: binds `listen` (and
/// `admin_listen` if set), serves requests, and shuts down gracefully.
pub async fn run(config: Config) -> anyhow::Result<()> {
    let _ = config;
    todo!("Phase 3")
}
