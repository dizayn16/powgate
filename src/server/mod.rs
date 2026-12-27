//! HTTP server: reverse proxy, powgate endpoints, admin endpoint and metrics.
//!
//! This is the only module that knows about HTTP (`hyper`, `hyper-util`). The wire
//! behaviour it implements is `docs/PROTOCOL.md` §5 and §7; the other modules
//! provide the logic.
//!
//! # Structure
//!
//! | Submodule  | Responsibility                                                        |
//! |------------|-----------------------------------------------------------------------|
//! | `mod.rs`   | [`run`], [`Server`]: listeners, connections, background tasks, shutdown |
//! | `state`    | Everything the handlers share, built once at startup                 |
//! | `conn`     | Per-connection `header_read`, `idle` and `write_stall` timeouts       |
//! | `capacity` | Caps on connections, requests in flight per IP block, and tunnels     |
//! | `visitor`  | Client IP, IP block, effective host and scheme, client context (§3)  |
//! | `gate`     | Non-reserved requests: route, adaptive engines, decision (§7.4–§7.7) |
//! | `forward`  | Forwarding upstream, request and response headers (§7.8)              |
//! | `upload`   | Limits until the response head: progress, upload rate, total time    |
//! | `tunnel`   | Upgraded (WebSocket) connections and `timeouts.tunnel_idle`           |
//! | `verify`   | `POST /.powgate/verify` (§5.3)                                        |
//! | `assets`   | The embedded static files (§7.2)                                      |
//! | `respond`  | JSON errors, the challenge page and the `429` responses               |
//! | `admin`    | `GET /healthz`, `GET /status`, `PUT /mode` (§7.9)                     |
//! | `metrics`  | Counters of what became of the requests                               |
//! | `exposition` | `GET /metrics` on the admin and the metrics listener (§7.9)         |
//! | `netset`   | Constant-time allowlist lookups                                       |
//! | `body`     | The response body type                                                |
//!
//! # Request flow (non-reserved paths)
//!
//! 1. Peer address from the TCP connection; client IP and IP block
//!    ([`crate::clientip`]). A path longer than [`crate::policy::MAX_PATH_LEN`]
//!    gets `414` before anything else.
//! 2. [`crate::policy::match_route`] on the raw path, then
//!    `Adaptive::record_request(route, group)`, which records the request for its
//!    client group and returns what it has to prove, and whether that is enforced (not in
//!    mode `observe`). Nothing is recorded for allowlisted clients on a challenge route,
//!    here or later.
//! 3. On a challenge route with the gate closed and a client that is not
//!    allowlisted: the client context and [`crate::token::evaluate`] (`400` if no
//!    context can be formed), and navigation detection.
//! 4. [`crate::policy::decide`], then: forward; consult the named limiter
//!    (`RateLimits::check_route` or `RateLimits::check_verified`); serve the
//!    challenge page; or answer `429 challenge_required`. Both refusals of the gate
//!    record `Event::Challenged`, forwarded requests `Event::UpstreamStatus`. In mode
//!    `observe` the last two and `RateLimits::check_verified` turn into forwarding.
//! 5. A request to be forwarded first takes one of its group's
//!    `limits.per_block_in_flight` places (`429 rate_limited` if there is none), held
//!    until the response is complete; an upgrade request also takes a tunnel place
//!    (`503 too_many_tunnels` if there is none).
//!
//! The client group of steps 2 and 5 is the client's IPv4 block, or its IPv6 network
//! of `limits.ipv6_concurrency_prefix` bits.
//!
//! Whatever the end, the request then counts once in `powgate_requests_total`, also if its
//! client goes away in the middle (see `metrics`).
//!
//! Paths under `/.powgate/` are handled here (assets, verify) and never forwarded or
//! counted by the engines. A submission to the verify endpoint takes one of the places of
//! step 5, too, before its body is read. Nothing else that powgate answers by itself here
//! needs one, because it reads no body for that. On the admin listener, every request whose
//! `Host` fails [`crate::policy::is_loopback_host`] gets `403`.
//!
//! # Resource bounds
//!
//! * The proxy listener accepts only while fewer than `limits.max_connections`
//!   connections are open (upgraded ones included); beyond that, new connections
//!   wait in the kernel's accept queue. The metrics listener has 32 places of its own,
//!   serves one request per connection and at most 320 connections per second; the admin
//!   listener is not capped.
//! * A write to a client that stays blocked for `timeouts.write_stall` closes the
//!   connection; quiet connections (server-sent events between events) are fine.
//! * A forwarded request body that arrives slower than `timeouts.upload_min_rate`
//!   on average (after a grace period), or not within `timeouts.upload`, ends the
//!   request with `408` (see `upload`). The body of a submission has to arrive within
//!   `timeouts.header_read`, or the answer is `400`.
//! * At most `limits.per_block_in_flight` requests of one client group are being forwarded
//!   or submit a solution at the same time.
//! * Tunnels are capped by `limits.max_tunnels` and `limits.per_block_tunnels` and
//!   closed after `timeouts.tunnel_idle` without traffic.
//!
//! # Background tasks
//!
//! * `Adaptive::tick` once per second, on a thread of its own (`powgate-tick`). It visits
//!   every client group the engines track (up to `limits.max_keys` for each engine),
//!   which is too long for a thread that serves requests; and it must come on time, so
//!   it does not share the blocking thread pool, where the lookups of the upstream's
//!   name can keep every thread waiting. Level changes, and groups that got a level of
//!   their own, are logged at `warn`. The thread ends when shutdown begins;
//! * `RateLimits::cleanup` every 10 seconds, on the blocking thread pool;
//! * the metrics listener, if there is one.
//!
//! # Shutdown
//!
//! On SIGINT or SIGTERM powgate closes its listeners, lets every connection finish
//! the request it is serving (idle keep-alive connections close at once), closes
//! upgraded (WebSocket) connections, and waits at most [`SHUTDOWN_GRACE`] before it
//! drops the connections that are still open (for example server-sent event
//! streams). A second signal ends the wait.

mod admin;
mod assets;
mod body;
mod capacity;
mod conn;
mod exposition;
mod forward;
mod gate;
mod headers;
mod metrics;
mod netset;
mod respond;
mod state;
mod tunnel;
mod upload;
mod verify;
mod visitor;

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use http::{Request, Response};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;

use self::body::ResBody;
use self::capacity::ConnectionPlace;
use self::conn::{ConnTimer, TimedStream};
use self::metrics::{Metrics, RequestTally, VerificationTally};
use self::state::State;
use crate::adaptive::{EngineSnapshot, LevelChange, Mode, NewlyGated, Tick};
use crate::config::{Config, RouteAction, Secret, SecretSource};
use crate::policy;

/// How long shutdown waits for open requests before it closes their connections.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Interval of `RateLimits::cleanup`.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(10);

/// Pause after a failed `accept` (for example when the process is out of file
/// descriptors), so that the accept loop does not spin.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// Most connections of the metrics listener at once. It may be reachable by other
/// machines, so it needs a cap; and one of its own, so that whoever fills it takes no
/// place away from visitors. A few scrapers and probes need no more.
const MAX_METRICS_CONNECTIONS: usize = 32;

/// How long a connection of the metrics listener keeps its place at least, however soon it
/// is closed. The cap alone does not bound what somebody can make powgate do who opens a
/// new connection after every answer; with this it is 320 answers per second at most.
const METRICS_PLACE_TIME: Duration = Duration::from_millis(100);

/// Runs powgate until the process receives SIGINT or SIGTERM: resolves the secret,
/// binds `listen` (and `admin_listen` and `metrics_listen` if set), serves requests, and
/// shuts down gracefully (see the module docs).
pub async fn run(config: Config) -> anyhow::Result<()> {
    let loaded = config
        .load_secret()
        .context("cannot load the HMAC secret")?;
    let secret_source = match &loaded.source {
        SecretSource::Env => format!("from {}", crate::config::SECRET_ENV_VAR),
        SecretSource::File(path) => format!("from {}", path.display()),
        SecretSource::Generated => {
            tracing::warn!(
                "no secret configured (POWGATE_SECRET or secret_file): using a random \
                 secret, so tokens stop working on every restart and differ between \
                 instances"
            );
            "generated at startup".to_owned()
        }
    };
    let server = Server::bind(config, loaded.secret).await?;
    server.log_summary(&secret_source);

    let (begin_shutdown, shutdown_begun) = tokio::sync::oneshot::channel::<()>();
    let serve = server.serve(async {
        // Also resolves if the sender is dropped, which only happens on return.
        let _ = shutdown_begun.await;
    });
    let mut serve = pin!(serve);
    tokio::select! {
        result = serve.as_mut() => return result,
        () = shutdown_signal() => {}
    }
    let _ = begin_shutdown.send(());
    tokio::select! {
        result = serve.as_mut() => result,
        () = shutdown_signal() => {
            tracing::warn!("second shutdown signal: exiting without waiting for open connections");
            Ok(())
        }
    }
}

/// A powgate instance whose listeners are bound; [`Server::serve`] runs it.
pub struct Server {
    state: Arc<State>,
    listener: TcpListener,
    local_addr: SocketAddr,
    admin: Option<(TcpListener, SocketAddr)>,
    metrics: Option<(TcpListener, SocketAddr)>,
    /// Makes the engines' thread tick; the thread ends when this is dropped.
    ticker: SyncSender<()>,
}

impl Server {
    /// Builds the shared state from `config` and `secret` (engines, limiters,
    /// upstream client, embedded assets), binds `listen` and, if set, `admin_listen` and
    /// `metrics_listen`, and starts the thread that ticks the engines. Port 0 binds an
    /// ephemeral port; see [`Server::local_addr`].
    pub async fn bind(config: Config, secret: Secret) -> anyhow::Result<Server> {
        let state = State::new(config, secret)?;
        let listen = state.config.listen;
        let listener = TcpListener::bind(listen)
            .await
            .with_context(|| format!("cannot listen on {listen}"))?;
        let local_addr = listener.local_addr()?;
        let admin = bind_optional(state.config.admin_listen, "admin API").await?;
        let metrics = bind_optional(state.config.metrics_listen, "metrics").await?;
        let state = Arc::new(state);
        let ticking = Arc::clone(&state);
        let ticker = start_ticker(move || tick(&ticking))
            .context("cannot start the thread that ticks the adaptive engines")?;
        Ok(Server {
            state,
            listener,
            local_addr,
            admin,
            metrics,
            ticker,
        })
    }

    /// The address of the proxy listener.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The address of the admin listener, if `admin_listen` is set.
    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin.as_ref().map(|(_, addr)| *addr)
    }

    /// The address of the metrics listener, if `metrics_listen` is set.
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics.as_ref().map(|(_, addr)| *addr)
    }

    /// Logs what the server does, without secrets.
    fn log_summary(&self, secret_source: &str) {
        let config = &self.state.config;
        let count = |kind: fn(&RouteAction) -> bool| {
            config
                .routes
                .iter()
                .filter(|route| kind(&route.action))
                .count()
        };
        let levels: Vec<String> = config
            .adaptive
            .levels
            .iter()
            .map(|level| level.bits.to_string())
            .collect();
        tracing::info!(
            "powgate {} listening on {}, forwarding to http://{}",
            env!("CARGO_PKG_VERSION"),
            self.local_addr,
            self.state.upstream,
        );
        match self.admin_addr() {
            Some(addr) => tracing::info!("admin API on {addr} (loopback only)"),
            None => tracing::info!("admin API disabled"),
        }
        if let Some(addr) = self.metrics_addr() {
            tracing::info!("/metrics and /healthz on {addr}, for everyone who can connect to it");
        }
        tracing::info!(
            "mode {}; levels require {} bits; routes: {} pass, {} ratelimit, {} challenge; \
             {} trusted proxy networks, {} allowlisted networks; cookie {:?}; secret {}",
            config.mode,
            levels.join("/"),
            count(|action| matches!(action, RouteAction::Pass)),
            count(|action| matches!(action, RouteAction::RateLimit { .. })),
            count(|action| matches!(action, RouteAction::Challenge { .. })),
            config.trusted_proxies.len(),
            config.allowlist.len(),
            config.cookie.name,
            secret_source,
        );
        if let Some(warning) = config.mode.warning() {
            tracing::warn!("{warning}");
        }
        let notes = config.client_group_notes();
        for line in &notes.info {
            tracing::info!("{line}");
        }
        for warning in &notes.warnings {
            tracing::warn!("{warning}");
        }
    }

    /// Serves until `shutdown` resolves, then shuts down gracefully: closes the
    /// listeners, lets open requests finish for at most [`SHUTDOWN_GRACE`], and
    /// closes the remaining connections.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> anyhow::Result<()> {
        let Server {
            state,
            listener,
            admin,
            metrics,
            ticker,
            ..
        } = self;
        let (stage, stop) = watch::channel(Stage::Running);
        let mut background = JoinSet::new();
        background.spawn(tick_loop(state.started, ticker, stop.clone()));
        background.spawn(cleanup_loop(Arc::clone(&state), stop.clone()));
        if let Some((listener, _)) = metrics {
            background.spawn(metrics_loop(Arc::clone(&state), listener, stop.clone()));
        }

        let mut connections = JoinSet::new();
        let admin_listener = admin.map(|(listener, _)| listener);
        let mut shutdown = pin!(shutdown);
        // A place under `limits.max_connections`, taken before the proxy listener
        // accepts: at the limit, new connections wait in the kernel's accept queue
        // (backpressure) until a connection closes. The admin listener is not
        // counted, so that the operator can always reach it.
        let mut place: Option<OwnedSemaphorePermit> = None;
        loop {
            if place.is_none()
                && state.capacity.connections.available_permits() == 0
                && state.capacity.full_warning.ready()
            {
                tracing::warn!(
                    "connection limit reached (limits.max_connections = {}): new \
                     connections wait until one closes",
                    state.capacity.max_connections()
                );
            }
            let (accepted, role) = tokio::select! {
                () = shutdown.as_mut() => break,
                acquired = Arc::clone(&state.capacity.connections).acquire_owned(),
                    if place.is_none() =>
                {
                    // The semaphore is never closed; if it were, nothing could be
                    // accepted any more, which is a shutdown.
                    let Ok(acquired) = acquired else { break };
                    place = Some(acquired);
                    continue;
                }
                accepted = listener.accept(), if place.is_some() => (accepted, Role::Proxy),
                accepted = accept(admin_listener.as_ref()) => (accepted, Role::Admin),
                // Reap finished connections so that the set does not grow.
                Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            };
            match accepted {
                Ok((stream, peer)) => {
                    let place = match role {
                        Role::Proxy => place
                            .take()
                            .map(|permit| Arc::new(state.capacity.occupy(permit))),
                        Role::Admin | Role::Metrics => None,
                    };
                    connections.spawn(serve_connection(
                        Arc::clone(&state),
                        stream,
                        ConnInfo {
                            peer,
                            stop: stop.clone(),
                            place,
                        },
                        role,
                    ));
                    // Forget finished connections, so that a flood of short ones
                    // cannot grow the set.
                    while connections.try_join_next().is_some() {}
                }
                Err(error) => {
                    tracing::warn!("cannot accept a connection: {error}");
                    tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                }
            }
        }
        drop(place);

        drop(listener);
        drop(admin_listener);
        tracing::info!(
            "shutting down: listeners closed; open connections: {}; waiting up to {} s \
             for requests in flight",
            connections.len(),
            SHUTDOWN_GRACE.as_secs(),
        );
        stage.send_replace(Stage::Draining);
        let drained = tokio::time::timeout(SHUTDOWN_GRACE, async {
            while connections.join_next().await.is_some() {}
            while background.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tracing::warn!(
                "closing the connections still open after {} s: {}",
                SHUTDOWN_GRACE.as_secs(),
                connections.len(),
            );
        }
        connections.shutdown().await;
        background.shutdown().await;
        tracing::info!("shutdown complete");
        Ok(())
    }
}

/// Which listener a connection came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Proxy,
    Admin,
    Metrics,
}

/// What the request handlers know about their connection.
pub(crate) struct ConnInfo {
    pub(crate) peer: SocketAddr,
    pub(crate) stop: watch::Receiver<Stage>,
    /// The connection's place under `limits.max_connections` (`None` on the other
    /// listeners). An upgraded connection's tunnel keeps a share of it.
    pub(crate) place: Option<Arc<ConnectionPlace>>,
}

/// Lifecycle of the server, watched by connections, tunnels and background tasks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Running,
    /// Shutdown started: finish what is in flight, accept nothing new.
    Draining,
}

/// Resolves once shutdown has started (immediately if it already has).
async fn stopping(stop: &mut watch::Receiver<Stage>) {
    // An error means the sender is gone, which only happens when `serve` returns.
    let _ = stop.wait_for(|stage| *stage != Stage::Running).await;
}

/// Binds an optional listener, `name` in the error message. Returns its address as well.
async fn bind_optional(
    addr: Option<SocketAddr>,
    name: &str,
) -> anyhow::Result<Option<(TcpListener, SocketAddr)>> {
    let Some(addr) = addr else {
        return Ok(None);
    };
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot listen on {addr} ({name})"))?;
    let local_addr = listener.local_addr()?;
    Ok(Some((listener, local_addr)))
}

/// `listener.accept()`, or never for an absent listener.
async fn accept(listener: Option<&TcpListener>) -> std::io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

/// Serves one TCP connection with HTTP/1.1 until it closes, times out (see `conn`)
/// or shutdown asks it to finish.
async fn serve_connection(state: Arc<State>, stream: TcpStream, conn: ConnInfo, role: Role) {
    if let Err(error) = stream.set_nodelay(true) {
        tracing::debug!("cannot set TCP_NODELAY: {error}");
    }
    conn::limit_unsent_data(&stream);
    let timeouts = &state.config.timeouts;
    let (timer, watchdog) = ConnTimer::new(timeouts.header_read, timeouts.idle);
    let io = TokioIo::new(TimedStream::new(
        stream,
        Arc::clone(&timer),
        timeouts.write_stall,
    ));
    let peer = conn.peer;
    let mut stop = conn.stop.clone();
    let conn = Arc::new(conn);
    let service = {
        let state = Arc::clone(&state);
        service_fn(move |request: Request<Incoming>| {
            let state = Arc::clone(&state);
            let timer = Arc::clone(&timer);
            let conn = Arc::clone(&conn);
            // Not in the future: hyper drops that without having polled it once if the
            // client is already gone, and the request has to count all the same.
            let handler = Handler::choose(role, &state.metrics, request.uri().path());
            async move {
                let in_flight = timer.begin();
                let mut response = handler.answer(&state, &conn, request).await;
                response.body_mut().attach(in_flight);
                Ok::<_, Infallible>(response)
            }
        })
    };
    let mut http = state.http.clone();
    if role == Role::Metrics {
        // One request per connection: 32 idle ones would keep everyone else out for as
        // long as `timeouts.idle`.
        http.keep_alive(false);
    }
    let connection = http.serve_connection(io, service).with_upgrades();
    let mut connection = pin!(connection);
    let mut watchdog = pin!(watchdog);
    let result = tokio::select! {
        result = connection.as_mut() => Some(result),
        () = watchdog.as_mut() => None,
        () = stopping(&mut stop) => {
            connection.as_mut().graceful_shutdown();
            tokio::select! {
                result = connection.as_mut() => Some(result),
                () = watchdog.as_mut() => None,
            }
        }
    };
    match result {
        Some(Ok(())) => {}
        Some(Err(error)) => tracing::debug!("connection from {peer} ended: {error}"),
        None => tracing::debug!("connection from {peer} timed out"),
    }
}

/// Who answers a request.
enum Handler {
    /// A non-reserved path of the proxy listener. The tally is running.
    Gate(RequestTally),
    /// The verify endpoint. The tally is running.
    Verify(VerificationTally),
    /// Any other reserved path: one of the static files, or nothing.
    Asset,
    Admin,
    Metrics,
}

impl Handler {
    /// The handler of a request for `path` on the listener with `role`.
    fn choose(role: Role, metrics: &Arc<Metrics>, path: &str) -> Handler {
        match role {
            Role::Proxy if !policy::is_reserved(path.as_bytes()) => {
                Handler::Gate(RequestTally::new(metrics))
            }
            // Reserved paths: never forwarded, never counted by the engines.
            Role::Proxy if path == verify::PATH => Handler::Verify(VerificationTally::new(metrics)),
            Role::Proxy => Handler::Asset,
            Role::Admin => Handler::Admin,
            Role::Metrics => Handler::Metrics,
        }
    }

    async fn answer(
        self,
        state: &State,
        conn: &ConnInfo,
        request: Request<Incoming>,
    ) -> Response<ResBody> {
        let (parts, body) = request.into_parts();
        match self {
            Handler::Gate(tally) => gate::handle(state, conn, parts, body, tally).await,
            Handler::Verify(tally) => verify::handle(state, conn.peer, parts, body, tally).await,
            Handler::Asset => match state.assets.get(parts.uri.path()) {
                Some(asset) => assets::serve(asset, &parts.method, &parts.headers),
                None => respond::not_found(),
            },
            Handler::Admin => admin::handle(state, parts, body).await,
            Handler::Metrics => exposition::handle(state, &parts).await,
        }
    }
}

/// Starts the thread that calls `tick` for every message on the returned channel, until
/// the sender is dropped.
fn start_ticker(mut tick: impl FnMut() + Send + 'static) -> std::io::Result<SyncSender<()>> {
    // One tick may wait for the one before it. More of them would be a backlog of ticks
    // that have nothing left to do: a late one covers all the time since the last.
    let (due, ticks) = sync_channel(1);
    std::thread::Builder::new()
        .name("powgate-tick".to_owned())
        .spawn(move || {
            for () in ticks {
                // Without ticks no level would ever fall again, so a panic must not end
                // the thread. The engines cope with a tick that was cut short.
                if let Err(panic) = catch_unwind(AssertUnwindSafe(&mut tick)) {
                    let message = panic
                        .downcast_ref::<&str>()
                        .copied()
                        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
                        .unwrap_or("unknown cause");
                    tracing::error!(
                        "adaptive engine tick failed (panic: {message}); the next one is due \
                         in a second"
                    );
                }
            }
        })?;
    Ok(due)
}

/// Has the engines' thread tick once per second, until shutdown begins.
async fn tick_loop(started: Instant, ticker: SyncSender<()>, mut stop: watch::Receiver<Stage>) {
    let period = Duration::from_secs(1);
    // Ticks land just after each whole second of the engines' clock.
    let start = tokio::time::Instant::from_std(started) + period;
    let mut interval = tokio::time::interval_at(start, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            () = stopping(&mut stop) => return,
        }
        match ticker.try_send(()) {
            // Full: the thread is busy, and the tick that waits for it will do.
            Ok(()) | Err(TrySendError::Full(())) => {}
            Err(TrySendError::Disconnected(())) => {
                tracing::error!(
                    "the thread that ticks the adaptive engines has ended: protection levels \
                     no longer follow the traffic; restart powgate"
                );
                return;
            }
        }
    }
}

/// One tick of the adaptive engines; logs what changed.
fn tick(state: &State) {
    let observing = state.adaptive.mode() == Mode::Observe;
    // The time is read on the thread that ticks, so that it is never an old one.
    for (route, tick) in state.adaptive.tick(state.monotonic_secs()) {
        log_tick(state, route, &tick, observing);
    }
}

/// Starts every line about protection levels in mode `observe`. These lines also say what
/// "would" happen instead of `raised`, `lowered` and `got`: nobody must take them for a gate
/// that is really closed, and neither must an alert that looks for these words.
const OBSERVING: &str = "mode observe, nothing is challenged: ";

/// Logs what a tick changed in the global engine (`None`) or that of a route: at most
/// one line for the level and one for the client groups.
fn log_tick(state: &State, route: Option<usize>, tick: &Tick, observing: bool) {
    let name = state.config.engine_name(route);
    let engine = match route {
        None => Some(state.adaptive.global()),
        Some(index) => state.adaptive.route_engine(index),
    };
    let prefix = if observing { OBSERVING } else { "" };
    if let (Some(change), Some(engine)) = (tick.change, engine) {
        let bits = engine.bits_at(change.to);
        let change = level_change(change, bits, &engine.snapshot(), observing);
        tracing::warn!("{prefix}{name} protection level {change}");
    }
    if tick.newly_gated.count > 0 {
        let groups = gated_groups(&state.config, &tick.newly_gated, observing);
        tracing::warn!("{prefix}{name}: {groups}");
    }
}

/// The log text about a change of a shared level, to one of `bits`, with the rates in
/// `snapshot`.
fn level_change(
    change: LevelChange,
    bits: u8,
    snapshot: &EngineSnapshot,
    observing: bool,
) -> String {
    let changed = match (observing, change.to > change.from) {
        (false, true) => "raised",
        (false, false) => "lowered",
        (true, true) => "would rise",
        (true, false) => "would fall",
    };
    // The rates that decide about the shared level, and the total next to them if
    // some groups have a level of their own.
    let total = if snapshot.rps > snapshot.counted.rps {
        format!(
            " (without client groups that have a level of their own; {:.1} requests/s in all)",
            snapshot.rps
        )
    } else {
        String::new()
    };
    format!(
        "{changed} from {} to {} ({bits} bits): {:.1} requests/s, {:.1} upstream 404s/s, \
         {:.1} gated/s{total}",
        change.from,
        change.to,
        snapshot.counted.rps,
        snapshot.counted.not_found_per_sec,
        snapshot.counted.gated_per_sec,
    )
}

/// The log text about client groups that got a protection level of their own: how
/// many, and the busiest of them as networks with their rates.
fn gated_groups(config: &Config, gated: &NewlyGated, observing: bool) -> String {
    let examples: Vec<String> = gated
        .examples
        .iter()
        .map(|group| {
            format!(
                "{} (level {}, {:.1} requests/s, {:.1} upstream 404s/s)",
                visitor::client_group(config, group.source),
                group.level,
                group.rps,
                group.not_found_per_sec,
            )
        })
        .collect();
    let got = match (observing, gated.count) {
        (false, 1) => "client group got a protection level of its own",
        (false, _) => "client groups got protection levels of their own",
        (true, 1) => "client group would get a protection level of its own",
        (true, _) => "client groups would get protection levels of their own",
    };
    let more = if gated.count > examples.len() {
        ", ..."
    } else {
        ""
    };
    format!("{} {got}: {}{more}", gated.count, examples.join(", "))
}

/// Serves the metrics listener until shutdown begins, then lets its open requests finish.
///
/// It has a loop of its own, so that whoever keeps connecting here does not hold up the
/// loop that accepts visitors and the operator.
async fn metrics_loop(state: Arc<State>, listener: TcpListener, mut stop: watch::Receiver<Stage>) {
    let places = Arc::new(Semaphore::new(MAX_METRICS_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        // A place first, as on the proxy listener. The semaphore is never closed.
        let accepted = async {
            let place = Arc::clone(&places).acquire_owned().await.ok();
            (listener.accept().await, place)
        };
        let (accepted, place) = tokio::select! {
            accepted = accepted => accepted,
            () = stopping(&mut stop) => break,
        };
        match accepted {
            Ok((stream, peer)) => {
                let conn = ConnInfo {
                    peer,
                    stop: stop.clone(),
                    place: None,
                };
                let serving = serve_connection(Arc::clone(&state), stream, conn, Role::Metrics);
                connections.spawn(async move {
                    tokio::join!(serving, tokio::time::sleep(METRICS_PLACE_TIME));
                    drop(place);
                });
                while connections.try_join_next().is_some() {}
            }
            Err(error) => {
                tracing::warn!("cannot accept a connection to the metrics listener: {error}");
                tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
            }
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
}

/// Drops idle rate-limiter keys every [`CLEANUP_INTERVAL`].
async fn cleanup_loop(state: Arc<State>, mut stop: watch::Receiver<Stage>) {
    let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick of `interval` completes immediately.
    interval.tick().await;
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            () = stopping(&mut stop) => return,
        }
        let state = Arc::clone(&state);
        if let Err(error) = tokio::task::spawn_blocking(move || state.limits.cleanup()).await {
            tracing::error!("rate limiter cleanup failed: {error}");
        }
    }
}

/// Resolves on SIGINT (Ctrl-C) or, on Unix, SIGTERM.
async fn shutdown_signal() {
    let interrupt = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!("cannot listen for SIGINT: {error}");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                terminate.recv().await;
            }
            Err(error) => {
                tracing::error!("cannot listen for SIGTERM: {error}");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => tracing::info!("received SIGINT"),
        () = terminate => tracing::info!("received SIGTERM"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{RecvTimeoutError, channel};

    use super::*;
    use crate::adaptive::GatedSource;
    use crate::clientip::IpBlock;

    #[test]
    fn the_tick_thread_survives_a_panic_and_ends_with_its_sender() {
        const LONG: Duration = Duration::from_secs(10);
        let (called, calls) = channel();
        let mut count = 0;
        let ticker = start_ticker(move || {
            count += 1;
            let name = std::thread::current().name().map(str::to_owned);
            called.send((count, name)).unwrap();
            // Both kinds of panic message, twice in a row.
            match count {
                2 => panic!("on purpose"),
                3 => panic!("on purpose, tick {count}"),
                _ => {}
            }
        })
        .unwrap();
        for count in 1..=5 {
            ticker.send(()).unwrap();
            let call = calls.recv_timeout(LONG);
            assert_eq!(call, Ok((count, Some("powgate-tick".to_owned()))));
        }
        // The thread drops its closure, and with it `called`, when it ends.
        assert_eq!(
            calls.recv_timeout(Duration::from_millis(100)),
            Err(RecvTimeoutError::Timeout)
        );
        drop(ticker);
        assert_eq!(
            calls.recv_timeout(LONG),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn ticks_do_not_pile_up_behind_a_slow_one() {
        let (called, calls) = channel();
        let (go_on, wait) = channel::<()>();
        let ticker = start_ticker(move || {
            called.send(()).unwrap();
            let _ = wait.recv();
        })
        .unwrap();
        ticker.send(()).unwrap();
        calls.recv().unwrap();
        // The first tick is still running: one may wait, the others are dropped.
        assert_eq!(ticker.try_send(()), Ok(()));
        for _ in 0..3 {
            assert_eq!(ticker.try_send(()), Err(TrySendError::Full(())));
        }
        drop((go_on, ticker));
        assert_eq!(calls.iter().count(), 1);
    }

    #[test]
    fn gated_groups_are_logged_as_networks() {
        let config = Config::from_yaml_str("upstream: http://127.0.0.1:3000\n").unwrap();
        let group = |ip: &str, level, rps, not_found_per_sec| GatedSource {
            source: IpBlock::new(ip.parse().unwrap(), 24, 48).key(),
            level,
            rps,
            not_found_per_sec,
        };
        let mut gated = NewlyGated {
            count: 1,
            examples: vec![group("203.0.113.7", 2, 812.34, 0.0)],
        };
        let one = "203.0.113.0/24 (level 2, 812.3 requests/s, 0.0 upstream 404s/s)";
        assert_eq!(
            gated_groups(&config, &gated, false),
            format!("1 client group got a protection level of its own: {one}")
        );
        assert_eq!(
            gated_groups(&config, &gated, true),
            format!("1 client group would get a protection level of its own: {one}")
        );
        gated.count = 57;
        gated.examples.push(group("2001:db8:1:2::3", 1, 60.0, 7.5));
        let more = "2001:db8:1::/48 (level 1, 60.0 requests/s, 7.5 upstream 404s/s), ...";
        assert_eq!(
            gated_groups(&config, &gated, false),
            format!("57 client groups got protection levels of their own: {one}, {more}")
        );
        assert_eq!(
            gated_groups(&config, &gated, true),
            format!("57 client groups would get protection levels of their own: {one}, {more}")
        );
    }

    #[test]
    fn level_changes_are_logged_with_the_rates_that_caused_them() {
        let mut snapshot = EngineSnapshot {
            rps: 253.12,
            not_found_per_sec: 1.0,
            ..EngineSnapshot::default()
        };
        snapshot.counted.rps = 253.12;
        snapshot.counted.not_found_per_sec = 1.0;
        let up = LevelChange { from: 0, to: 1 };
        let rates = "253.1 requests/s, 1.0 upstream 404s/s, 0.0 gated/s";
        assert_eq!(
            level_change(up, 16, &snapshot, false),
            format!("raised from 0 to 1 (16 bits): {rates}")
        );
        assert_eq!(
            level_change(up, 16, &snapshot, true),
            format!("would rise from 0 to 1 (16 bits): {rates}")
        );
        // Traffic that groups with a level of their own are to blame for.
        snapshot.rps = 1000.0;
        let down = LevelChange { from: 2, to: 1 };
        let rates = format!(
            "{rates} (without client groups that have a level of their own; 1000.0 requests/s \
             in all)"
        );
        assert_eq!(
            level_change(down, 16, &snapshot, false),
            format!("lowered from 2 to 1 (16 bits): {rates}")
        );
        assert_eq!(
            level_change(down, 16, &snapshot, true),
            format!("would fall from 2 to 1 (16 bits): {rates}")
        );
    }
}
