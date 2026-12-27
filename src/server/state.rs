//! Everything the request handlers share, built once at startup.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use http::uri::Authority;
use hyper::server::conn::http1;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};

use super::assets::Assets;
use super::capacity::{Capacity, Throttle};
use super::exposition::Exposition;
use super::metrics::Metrics;
use super::netset::PrefixSet;
use super::respond::Pages;
use super::upload::UploadBody;
use crate::adaptive::Adaptive;
use crate::clientip::IpSet;
use crate::config::{Config, Secret};
use crate::ratelimit::RateLimits;
use crate::token::{Kid, TokenKey};

/// How long an idle upstream connection stays in the pool. Shorter than the
/// keep-alive timeout of common application servers (Node.js and uvicorn 5 s,
/// gunicorn 2 s), so that powgate does not reuse a connection the application is
/// closing at that moment.
const UPSTREAM_POOL_IDLE: Duration = Duration::from_secs(1);

/// hyper's per-connection buffer limit, inbound and to the upstream: at most this
/// much data waits in powgate's buffers for a slow peer. Inbound it is also the
/// largest request head (`431` beyond). hyper's minimum is 8 KiB.
const MAX_BUF_SIZE: usize = 64 * 1024;

/// Most header lines of a request head (hyper's default, set explicitly).
const MAX_HEADERS: usize = 100;

/// Shortest time between two hints that `trusted_proxies` may miss the front proxy.
/// Without the entry, every request is a reason for one.
const PROXY_HINT_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// The upstream HTTP client: HTTP/1.1 over plain TCP, pooled.
pub(crate) type UpstreamClient = Client<HttpConnector, UploadBody>;

/// Shared server state.
pub(crate) struct State {
    pub(crate) config: Config,
    /// Token key; its secret also derives challenge seeds.
    pub(crate) key: TokenKey,
    /// `trusted_proxies`.
    pub(crate) trusted: IpSet,
    /// `allowlist`, indexed for constant-time lookups.
    pub(crate) allowlist: PrefixSet,
    pub(crate) adaptive: Adaptive,
    pub(crate) limits: RateLimits,
    /// Connection, in-flight and tunnel caps.
    pub(crate) capacity: Capacity,
    /// What became of the requests, for `/metrics` and `/status`. Shared with the tallies
    /// of the requests that are being handled.
    pub(crate) metrics: Arc<Metrics>,
    /// The text of `/metrics`.
    pub(crate) exposition: Exposition,
    /// Limits the hint about a front proxy that `trusted_proxies` misses.
    pub(crate) proxy_hint: Throttle,
    pub(crate) client: UpstreamClient,
    /// `host:port` of the upstream, for request URIs.
    pub(crate) upstream: Authority,
    pub(crate) assets: Assets,
    pub(crate) pages: Pages,
    /// Settings of every inbound HTTP/1.1 connection.
    pub(crate) http: http1::Builder,
    /// Origin of the monotonic clock of the adaptive engines.
    pub(crate) started: Instant,
    /// The same moment in wall-clock unix seconds.
    pub(crate) started_at: u64,
}

impl State {
    pub(crate) fn new(config: Config, secret: Secret) -> anyhow::Result<State> {
        let upstream =
            Authority::try_from(config.upstream.authority()).context("invalid upstream address")?;
        let started = Instant::now();
        // Monotonic seconds start at 0 here; see `State::monotonic_secs`.
        let adaptive = Adaptive::new(
            &config.adaptive,
            &config.routes,
            config.limits.max_keys,
            config.mode,
            0,
        );
        let limits = RateLimits::new(&config.limits, &config.routes);

        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(UPSTREAM_POOL_IDLE)
            // The client's `Host` is forwarded as received (PROTOCOL.md §7.8).
            .set_host(false)
            .http1_max_buf_size(MAX_BUF_SIZE)
            .build(connector);

        let mut http = http1::Builder::new();
        http.timer(TokioTimer::new())
            // hyper's single header timeout also runs between keep-alive requests;
            // `conn` implements `header_read` and `idle` separately instead.
            .header_read_timeout(None)
            .keep_alive(true)
            .max_buf_size(MAX_BUF_SIZE)
            // `max_buf_size` alone only stops heads that are still incomplete.
            .max_header_size(MAX_BUF_SIZE)
            .max_headers(MAX_HEADERS);

        Ok(State {
            key: TokenKey {
                kid: Kid::default(),
                secret,
            },
            trusted: IpSet::new(config.trusted_proxies.iter().copied()),
            allowlist: PrefixSet::new(&IpSet::new(config.allowlist.iter().copied())),
            adaptive,
            limits,
            capacity: Capacity::new(&config.limits),
            metrics: Arc::new(Metrics::new()),
            exposition: Exposition::new(),
            proxy_hint: Throttle::new(PROXY_HINT_INTERVAL),
            client,
            upstream,
            assets: Assets::new()?,
            pages: Pages::new(),
            http,
            started,
            started_at: unix_now(),
            config,
        })
    }

    /// Seconds since startup: the clock of the adaptive engines.
    pub(crate) fn monotonic_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }
}

/// Wall-clock unix seconds: the clock of challenge and token timestamps.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
