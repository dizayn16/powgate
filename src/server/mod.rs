//! HTTP server: reverse proxy, checks for a front proxy, powgate endpoints, admin endpoint
//! and metrics.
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
//! | `suspects` | The lists of suspects: look-ups, counters, and the threads that read the files |
//! | `forward`  | Forwarding upstream, request and response headers (§7.8)              |
//! | `check`    | The same decision for a front proxy that asks, with `forward_auth` (§7.11) |
//! | `upload`   | Limits until the response head: progress, upload rate, total time    |
//! | `tunnel`   | Upgraded (WebSocket) connections and `timeouts.tunnel_idle`           |
//! | `verify`   | `POST /.powgate/verify` (§5.3)                                        |
//! | `assets`   | The embedded static files (§7.2)                                      |
//! | `respond`  | JSON errors, the challenge page and the `429` responses               |
//! | `admin`    | `GET /healthz`, `GET /status`, `PUT /mode` (§7.9)                     |
//! | `metrics`  | Counters of what became of the requests                               |
//! | `exposition` | `GET /metrics` on the admin and the metrics listener (§7.9)         |
//! | `netset`   | Constant-time lookups in the allowlist and the lists of suspects      |
//! | `body`     | The response body type                                                |
//!
//! # Request flow (non-reserved paths)
//!
//! 1. Peer address from the TCP connection; client IP and IP block
//!    ([`crate::clientip`]). A path longer than [`crate::policy::MAX_PATH_LEN`]
//!    gets `414` before anything else.
//! 2. [`crate::policy::match_route`] on the raw path, then
//!    `Adaptive::record_request(mode, route, group)`, which records the request for its
//!    client group and returns what it has to prove, and whether that is enforced (not in
//!    mode `observe`). Nothing is recorded for allowlisted clients on a challenge route,
//!    here or later. A client on a list of suspects has to prove something at any level, so
//!    its token (step 3) comes first: without one that is good enough for the list,
//!    `Adaptive::demand` says what the levels ask for, and nothing is recorded either.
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
//! With `forward_auth`, powgate does not forward anything. A front proxy describes every
//! request in a check, which goes through steps 1 to 4 on a listener of its own
//! (`gate::decide` is the same function), and the answer says whether the proxy may pass the
//! request on. `listen` then only has the reserved paths, and for Nginx the pages of refused
//! requests.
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
//!   wait in the kernel's accept queue. The check listener has as many places of its own. The
//!   metrics listener has 32, serves one request per connection and at most 320 connections
//!   per second; the admin listener is not capped.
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
//! * `RateLimits::cleanup` every 10 seconds, on the blocking thread pool. Shutdown does not
//!   wait for it;
//! * a look at the file of every list of suspects every two seconds, each on a thread of its
//!   own (`powgate-list`): a file system may never answer. Shutdown does not wait for them, and
//!   the start only for a few seconds (see `suspects`);
//! * the check listener and the metrics listener, if there are any, with an accept loop each.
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
mod check;
mod conn;
mod exposition;
mod forward;
mod gate;
mod headers;
mod metrics;
mod netset;
mod respond;
mod state;
mod suspects;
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
use self::capacity::{ConnectionPlace, Connections, Throttle};
use self::conn::{ConnTimer, TimedStream};
use self::metrics::{Metrics, RequestTally, VerificationTally};
use self::state::State;
use self::suspects::Watches;
use crate::adaptive::{EngineSnapshot, LevelChange, Mode, NewlyGated, Tick};
use crate::config::{Config, FrontProxy, RouteAction, Secret, SecretSource};
use crate::policy;

/// How long shutdown waits for open requests before it closes their connections.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Interval of `Adaptive::tick`: the engines count in seconds.
const TICK_PERIOD: Duration = Duration::from_secs(1);

/// Interval of `RateLimits::cleanup`.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(10);

/// Pause after a failed `accept` (for example when the process is out of file
/// descriptors), so that the accept loop does not spin.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// Shortest time between two warnings about failed `accept`s of the same loop.
const ACCEPT_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// Most connections of the metrics listener at once. It may be reachable by other
/// machines, so it needs a cap; and one of its own, so that whoever fills it takes no
/// place away from visitors. A few scrapers and probes need no more.
const MAX_METRICS_CONNECTIONS: usize = 32;

/// How long a connection of the metrics listener keeps its place at least, however soon it
/// is closed. The cap alone does not bound what somebody can make powgate do who opens a
/// new connection after every answer; with this it is 320 answers per second at most.
const METRICS_PLACE_TIME: Duration = Duration::from_millis(100);

/// Runs powgate until the process receives SIGINT or SIGTERM: resolves the secret,
/// binds `listen` (and `forward_auth.listen`, `admin_listen` and `metrics_listen` if set),
/// serves requests, and shuts down gracefully (see the module docs).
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
    check: Option<(TcpListener, SocketAddr)>,
    admin: Option<(TcpListener, SocketAddr)>,
    metrics: Option<(TcpListener, SocketAddr)>,
    /// Makes the engines' thread tick; the thread ends when this is dropped.
    ticker: SyncSender<()>,
    /// The threads that keep the lists of suspects up to date, until this is dropped.
    lists: Watches,
}

impl Server {
    /// Builds the shared state from `config` and `secret` (engines, limiters,
    /// upstream client, embedded assets), binds `listen` and, if set, `forward_auth.listen`,
    /// `admin_listen` and `metrics_listen`, and starts the thread that ticks the engines and
    /// those that read the lists of suspects, for which it waits a few seconds at most.
    /// Port 0 binds an ephemeral port; see [`Server::local_addr`].
    pub async fn bind(config: Config, secret: Secret) -> anyhow::Result<Server> {
        let state = State::new(config, secret)?;
        let listen = state.config.listen;
        let listener = TcpListener::bind(listen)
            .await
            .with_context(|| format!("cannot listen on {listen}"))?;
        let local_addr = listener.local_addr()?;
        let check = state.config.forward_auth.map(|config| config.listen);
        let check = bind_optional(check, "forward_auth").await?;
        let admin = bind_optional(state.config.admin_listen, "admin API").await?;
        let metrics = bind_optional(state.config.metrics_listen, "metrics").await?;
        let state = Arc::new(state);
        let ticking = Arc::clone(&state);
        let ticker = start_ticker(move || tick(&ticking))
            .context("cannot start the thread that ticks the adaptive engines")?;
        let mut lists = Watches::start(state.suspects.as_ref(), suspects::LOOK_PERIOD)
            .context("cannot start the threads that read the lists of suspects")?;
        lists.first_looks(suspects::FIRST_LOOK_TIME).await;
        Ok(Server {
            state,
            listener,
            local_addr,
            check,
            admin,
            metrics,
            ticker,
            lists,
        })
    }

    /// The address of the proxy listener.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The address of the check listener, if `forward_auth` is set.
    pub fn check_addr(&self) -> Option<SocketAddr> {
        self.check.as_ref().map(|(_, addr)| *addr)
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
        let version = env!("CARGO_PKG_VERSION");
        if let Some(upstream) = &self.state.upstream {
            tracing::info!(
                "powgate {version} listening on {}, forwarding to http://{}",
                self.local_addr,
                upstream.authority,
            );
        }
        if let (Some(config), Some(addr)) = (config.forward_auth, self.check_addr()) {
            let pages = match config.proxy {
                FrontProxy::Nginx => " and the pages of refused requests",
                FrontProxy::Traefik | FrontProxy::Caddy => "",
            };
            tracing::info!(
                "powgate {version} listening on {}, only for /.powgate/{pages}",
                self.local_addr,
            );
            tracing::info!(
                "checks for {} on {addr}, only for peers in trusted_proxies",
                config.proxy,
            );
        }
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
            check,
            admin,
            metrics,
            ticker,
            lists,
            ..
        } = self;
        let (stage, stop) = watch::channel(Stage::Running);
        let mut background = JoinSet::new();
        background.spawn(tick_loop(state.started, TICK_PERIOD, ticker, stop.clone()));
        let cleaned = Arc::clone(&state);
        let cleanup = move || cleaned.limits.cleanup();
        background.spawn(cleanup_loop(cleanup, CLEANUP_INTERVAL, stop.clone()));
        if let Some((listener, _)) = metrics {
            background.spawn(metrics_loop(Arc::clone(&state), listener, stop.clone()));
        }
        // What the proxy listener is for.
        let mut proxy_role = Role::Proxy;
        if let (Some(config), Some((listener, _))) = (state.config.forward_auth, check) {
            proxy_role = Role::Beside(config.proxy);
            let checks = check_loop(Arc::clone(&state), listener, config.proxy, stop.clone());
            background.spawn(checks);
        }

        let mut connections = JoinSet::new();
        let admin_listener = admin.map(|(listener, _)| listener);
        let mut shutdown = pin!(shutdown);
        // A place under `limits.max_connections`, taken before the proxy listener
        // accepts: at the limit, new connections wait in the kernel's accept queue
        // (backpressure) until a connection closes. The admin listener is not
        // counted, so that the operator can always reach it.
        let mut place: Option<OwnedSemaphorePermit> = None;
        let mut accept_errors = AcceptErrors::new("a connection", ACCEPT_WARNING_INTERVAL);
        loop {
            if place.is_none() {
                warn_if_full(&state.capacity.connections, "connection limit");
            }
            let (accepted, role) = tokio::select! {
                () = shutdown.as_mut() => break,
                acquired = Arc::clone(&state.capacity.connections.places).acquire_owned(),
                    if place.is_none() =>
                {
                    // The semaphore is never closed; if it were, nothing could be
                    // accepted any more, which is a shutdown.
                    let Ok(acquired) = acquired else { break };
                    place = Some(acquired);
                    continue;
                }
                accepted = listener.accept(), if place.is_some() => (accepted, proxy_role),
                accepted = accept(admin_listener.as_ref()) => (accepted, Role::Admin),
                // Reap finished connections so that the set does not grow.
                Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            };
            match accepted {
                Ok((stream, peer)) => {
                    let place = match role {
                        Role::Proxy | Role::Beside(_) => place
                            .take()
                            .map(|permit| Arc::new(state.capacity.connections.occupy(permit))),
                        Role::Admin | Role::Check(_) | Role::Metrics => None,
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
                    accept_errors.log(&error);
                    tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                }
            }
        }
        drop(place);

        drop(listener);
        drop(admin_listener);
        drop(lists);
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

/// Which listener a connection came from, and what that is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// `listen`, in front of an application.
    Proxy,
    /// `listen`, beside a front proxy.
    Beside(FrontProxy),
    /// `forward_auth.listen`.
    Check(FrontProxy),
    Admin,
    Metrics,
}

/// What the request handlers know about their connection.
pub(crate) struct ConnInfo {
    pub(crate) peer: SocketAddr,
    pub(crate) stop: watch::Receiver<Stage>,
    /// The connection's place under `limits.max_connections` (`None` on the admin and the
    /// metrics listener). An upgraded connection's tunnel keeps a share of it.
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

/// Logs that `connections` has no place left, at most once a minute; `limit` says of what.
fn warn_if_full(connections: &Connections, limit: &str) {
    if connections.places.available_permits() == 0 && connections.full_warning.ready() {
        tracing::warn!(
            "{limit} reached (limits.max_connections = {}): new connections wait until one closes",
            connections.max()
        );
    }
}

/// `listener.accept()`, or never for an absent listener.
async fn accept(listener: Option<&TcpListener>) -> std::io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

/// The failed `accept`s of one loop, for the log.
///
/// While the process is out of file descriptors, there are ten of them per second
/// ([`ACCEPT_ERROR_PAUSE`]), for as long as that lasts. The log gets the first one at once,
/// and then a line with their number from time to time.
struct AcceptErrors {
    /// What could not be accepted.
    what: &'static str,
    warning: Throttle,
    /// Those since the last line.
    unmentioned: u64,
}

impl AcceptErrors {
    fn new(what: &'static str, interval: Duration) -> AcceptErrors {
        AcceptErrors {
            what,
            warning: Throttle::new(interval),
            unmentioned: 0,
        }
    }

    fn log(&mut self, error: &std::io::Error) {
        if let Some(text) = self.text(error) {
            tracing::warn!("{text}");
        }
    }

    /// The log text about `error`, if it is time for one; otherwise the error is only counted.
    fn text(&mut self, error: &std::io::Error) -> Option<String> {
        if !self.warning.ready() {
            self.unmentioned = self.unmentioned.saturating_add(1);
            return None;
        }
        let text = format!("cannot accept {}: {error}", self.what);
        Some(match std::mem::take(&mut self.unmentioned) {
            0 => text,
            more => format!("{text} ({more} more failures since the last line about it)"),
        })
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
    /// The same beside a front proxy: nothing, or the page of a refusal for Nginx.
    Page(FrontProxy),
    /// A check, whatever its path. The tally is running.
    Check(FrontProxy, RequestTally),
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
        let reserved = policy::is_reserved(path.as_bytes());
        match role {
            Role::Proxy if !reserved => Handler::Gate(RequestTally::new(metrics)),
            Role::Beside(proxy) if !reserved => Handler::Page(proxy),
            // Reserved paths: never forwarded, never counted by the engines.
            Role::Proxy | Role::Beside(_) if path == verify::PATH => {
                Handler::Verify(VerificationTally::new(metrics))
            }
            Role::Proxy | Role::Beside(_) => Handler::Asset,
            Role::Check(proxy) => Handler::Check(proxy, RequestTally::new(metrics)),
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
            Handler::Page(proxy) => check::page(state, proxy, conn.peer, &parts),
            Handler::Check(proxy, tally) => check::handle(state, proxy, conn.peer, &parts, tally),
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
                outlive(&mut tick, |panic| {
                    format!(
                        "adaptive engine tick failed (panic: {panic}); the next one is due in a \
                         second"
                    )
                });
            }
        })?;
    Ok(due)
}

/// Does `job` on a thread that has to go on afterwards. If the job panics, the log gets the text
/// that `failed` makes of the cause.
fn outlive(job: impl FnOnce(), failed: impl FnOnce(&str) -> String) {
    let Err(panic) = catch_unwind(AssertUnwindSafe(job)) else {
        return;
    };
    let cause = panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown cause");
    // A panic here must not end the thread either, and is not unlikely: what failed can have
    // been the log.
    let _ = catch_unwind(AssertUnwindSafe(|| tracing::error!("{}", failed(cause))));
}

/// Has the engines' thread tick once per `period`, until shutdown begins.
///
/// Ticks land just after each whole period of the engines' clock, which began at `started`,
/// and `Skip` takes them back there after a late one. `Delay` would leave every later tick as
/// late as that, and so let them drift towards the end of a period. There, a moment more or
/// less decides whether the engines, which count whole seconds, see none pass between two
/// ticks, one or two, and their rates come out too high by up to two seconds' events: enough
/// to raise a level that the traffic does not reach.
async fn tick_loop(
    started: Instant,
    period: Duration,
    ticker: SyncSender<()>,
    mut stop: watch::Receiver<Stage>,
) {
    let start = tokio::time::Instant::from_std(started) + period;
    let mut interval = tokio::time::interval_at(start, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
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
    let mode = state.adaptive.mode();
    // The time is read on the thread that ticks, so that it is never an old one.
    for (route, tick) in state.adaptive.tick(state.monotonic_secs()) {
        log_tick(state, route, &tick, mode);
    }
}

/// What starts every line about protection levels in the modes that challenge nobody. The
/// engines go on in these modes, but the lines then say what "would" happen instead of
/// `raised`, `lowered` and `got`: nobody must take them for a gate that is really closed, and
/// neither must an alert that looks for these words.
fn nothing_is_challenged(mode: Mode) -> Option<&'static str> {
    match mode {
        Mode::Off => Some("mode off, nothing is challenged: "),
        Mode::Observe => Some("mode observe, nothing is challenged: "),
        Mode::Auto | Mode::Always => None,
    }
}

/// Logs what a tick changed in the global engine (`None`) or that of a route: at most
/// one line for the level and one for the client groups.
fn log_tick(state: &State, route: Option<usize>, tick: &Tick, mode: Mode) {
    let name = state.config.engine_name(route);
    let engine = match route {
        None => Some(state.adaptive.global()),
        Some(index) => state.adaptive.route_engine(index),
    };
    let nothing = nothing_is_challenged(mode);
    let (prefix, would) = (nothing.unwrap_or(""), nothing.is_some());
    if let (Some(change), Some(engine)) = (tick.change, engine) {
        let bits = engine.bits_at(change.to);
        let change = level_change(change, bits, &engine.snapshot(), would);
        tracing::warn!("{prefix}{name} protection level {change}");
    }
    if tick.newly_gated.count > 0 {
        let groups = gated_groups(&state.config, &tick.newly_gated, would);
        tracing::warn!("{prefix}{name}: {groups}");
    }
}

/// The log text about a change of a shared level, to one of `bits`, with the rates in
/// `snapshot`; about one that `would` happen if the mode challenged anybody.
fn level_change(change: LevelChange, bits: u8, snapshot: &EngineSnapshot, would: bool) -> String {
    let changed = match (would, change.to > change.from) {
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

/// The log text about client groups that got a protection level of their own, or `would` get
/// one: how many, and the busiest of them as networks with their rates.
fn gated_groups(config: &Config, gated: &NewlyGated, would: bool) -> String {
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
    let got = match (would, gated.count) {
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

/// Accepts connections until shutdown begins, each one as soon as there is a place for it
/// among `places`, and has `serve` serve them; then lets the open requests finish. `what` is
/// accepted, for the log.
///
/// The listeners that visitors do not connect to have a loop of their own each, so that
/// whoever keeps connecting to one of them does not hold up the others.
async fn accept_loop<F>(
    listener: TcpListener,
    what: &'static str,
    places: Arc<Semaphore>,
    before_waiting: impl Fn(),
    mut stop: watch::Receiver<Stage>,
    serve: impl Fn(TcpStream, SocketAddr, Option<OwnedSemaphorePermit>) -> F,
) where
    F: Future<Output = ()> + Send + 'static,
{
    let mut connections = JoinSet::new();
    let mut accept_errors = AcceptErrors::new(what, ACCEPT_WARNING_INTERVAL);
    loop {
        before_waiting();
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
                connections.spawn(serve(stream, peer, place));
                while connections.try_join_next().is_some() {}
            }
            Err(error) => {
                accept_errors.log(&error);
                tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
            }
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
}

/// Serves the metrics listener, see [`accept_loop`].
async fn metrics_loop(state: Arc<State>, listener: TcpListener, stop: watch::Receiver<Stage>) {
    let places = Arc::new(Semaphore::new(MAX_METRICS_CONNECTIONS));
    let what = "a connection to the metrics listener";
    let serve = |stream, peer, place| {
        let conn = ConnInfo {
            peer,
            stop: stop.clone(),
            place: None,
        };
        let serving = serve_connection(Arc::clone(&state), stream, conn, Role::Metrics);
        async move {
            tokio::join!(serving, tokio::time::sleep(METRICS_PLACE_TIME));
            drop(place);
        }
    };
    accept_loop(listener, what, places, || {}, stop.clone(), serve).await;
}

/// Serves the check listener, see [`accept_loop`].
async fn check_loop(
    state: Arc<State>,
    listener: TcpListener,
    proxy: FrontProxy,
    stop: watch::Receiver<Stage>,
) {
    let checks = &state.capacity.checks;
    let what = "a connection to the check listener";
    let warn = || warn_if_full(checks, "connection limit of forward_auth.listen");
    let serve = |stream, peer, place: Option<OwnedSemaphorePermit>| {
        let conn = ConnInfo {
            peer,
            stop: stop.clone(),
            place: place.map(|permit| Arc::new(checks.occupy(permit))),
        };
        serve_connection(Arc::clone(&state), stream, conn, Role::Check(proxy))
    };
    let places = Arc::clone(&checks.places);
    accept_loop(listener, what, places, warn, stop.clone(), serve).await;
}

/// Runs `cleanup`, which drops idle rate-limiter keys, every `interval` until shutdown begins.
///
/// It does not wait for one that is still running then, or for a free blocking thread: lookups
/// of the upstream's name that hang can keep all of them busy, and shutdown waiting.
async fn cleanup_loop(
    cleanup: impl Fn() + Clone + Send + 'static,
    interval: Duration,
    mut stop: watch::Receiver<Stage>,
) {
    let mut interval = tokio::time::interval(interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick of `interval` completes immediately.
    interval.tick().await;
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            () = stopping(&mut stop) => return,
        }
        let cleaned = tokio::select! {
            cleaned = tokio::task::spawn_blocking(cleanup.clone()) => cleaned,
            () = stopping(&mut stop) => return,
        };
        if let Err(error) = cleaned {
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
    use std::sync::atomic::{AtomicUsize, Ordering};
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

    /// A log that panics about every line, as that of `tracing-subscriber` does if stderr
    /// cannot be written to.
    struct BrokenLog;

    impl tracing::Subscriber for BrokenLog {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, _: &tracing::Event<'_>) {
            panic!("this line cannot be written");
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn the_tick_thread_survives_a_log_that_panics() {
        let (called, calls) = channel();
        let mut count = 0;
        let ticker = start_ticker(move || {
            count += 1;
            called.send(count).unwrap();
            if count == 1 {
                // The log of this thread only, for as long as it runs.
                std::mem::forget(tracing::subscriber::set_default(BrokenLog));
            }
            tracing::warn!("a level has changed");
        })
        .unwrap();
        for count in 1..=3 {
            ticker.send(()).unwrap();
            assert_eq!(calls.recv_timeout(Duration::from_secs(10)), Ok(count));
        }
    }

    #[test]
    fn ticks_come_back_to_the_whole_period_after_a_late_one() {
        const PERIOD: Duration = Duration::from_millis(200);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let started = Instant::now();
        let (due, ticks) = sync_channel(1);
        // How long after a whole period each tick comes.
        let lateness = std::thread::spawn(move || {
            let since_period = |()| started.elapsed().as_millis() % PERIOD.as_millis();
            ticks.into_iter().map(since_period).collect::<Vec<_>>()
        });
        let (_stage, stop) = watch::channel(Stage::Running);
        runtime.spawn(tick_loop(started, PERIOD, due, stop));
        runtime.block_on(async {
            // The only thread is busy when the second tick is due, and gets to it half a
            // period late.
            tokio::time::sleep(PERIOD * 3 / 2).await;
            std::thread::sleep(PERIOD);
            tokio::time::sleep(PERIOD * 6).await;
        });
        drop(runtime);
        let lateness = lateness.join().unwrap();
        // On a busy machine any of the later ticks can be late, but hardly every one.
        let later = lateness.get(2..).unwrap_or_default();
        assert!(later.len() >= 3, "{lateness:?} ms");
        assert!(
            later.iter().any(|&late| late < PERIOD.as_millis() / 4),
            "{lateness:?} ms"
        );
    }

    #[test]
    fn shutdown_does_not_wait_for_a_blocking_thread() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let cleanups = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&cleanups);
        let cleanup = move || {
            count.fetch_add(1, Ordering::Relaxed);
        };
        // What takes the only thread away: a lookup that hangs until the test is over, or
        // for 20 s if the test has to wait for it.
        let (release, released) = channel::<()>();
        let ended = runtime.block_on(async {
            let (stage, stop) = watch::channel(Stage::Running);
            let cleaning = tokio::spawn(cleanup_loop(cleanup, Duration::from_millis(1), stop));
            while cleanups.load(Ordering::Relaxed) < 3 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let (running, runs) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _ = running.send(());
                let _ = released.recv_timeout(Duration::from_secs(20));
            });
            runs.await.unwrap();
            // Long enough for the next cleanup to be waiting for the thread.
            tokio::time::sleep(Duration::from_millis(50)).await;
            stage.send_replace(Stage::Draining);
            tokio::time::timeout(Duration::from_secs(10), cleaning).await
        });
        drop(release);
        ended.expect("shutdown waits for the lookup").unwrap();
    }

    #[test]
    fn failed_accepts_are_logged_from_time_to_time_with_their_number() {
        let error = std::io::Error::other("no file descriptor left");
        let line = "cannot accept a connection: no file descriptor left";
        let mut errors = AcceptErrors::new("a connection", Duration::from_secs(3600));
        assert_eq!(errors.text(&error).as_deref(), Some(line));
        for _ in 0..600 {
            assert_eq!(errors.text(&error), None);
        }
        // Once it is time again, for this one and for the next.
        errors.warning = Throttle::new(Duration::ZERO);
        assert_eq!(
            errors.text(&error),
            Some(format!(
                "{line} (600 more failures since the last line about it)"
            ))
        );
        assert_eq!(errors.text(&error).as_deref(), Some(line));
    }

    #[test]
    fn modes_that_challenge_nobody_say_so_before_every_line() {
        for mode in Mode::ALL {
            // The same modes as those in which nothing is ever required.
            let expected = matches!(mode, Mode::Off | Mode::Observe)
                .then(|| format!("mode {mode}, nothing is challenged: "));
            assert_eq!(nothing_is_challenged(mode), expected.as_deref());
        }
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
