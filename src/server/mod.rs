//! HTTP server: reverse proxy, powgate endpoints and admin endpoint.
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
//! | `netset`   | Constant-time allowlist lookups                                       |
//! | `body`     | The response body type                                                |
//!
//! # Request flow (non-reserved paths)
//!
//! 1. Peer address from the TCP connection; client IP and IP block
//!    ([`crate::clientip`]). A path longer than [`crate::policy::MAX_PATH_LEN`]
//!    gets `414` before anything else.
//! 2. [`crate::policy::match_route`] on the raw path, then
//!    `Adaptive::record(route, Event::Request)` and `Adaptive::requirement(route)`.
//! 3. On a challenge route with the gate closed and a client that is not
//!    allowlisted: the client context and [`crate::token::evaluate`] (`400` if no
//!    context can be formed), and navigation detection.
//! 4. [`crate::policy::decide`], then: forward; consult the named limiter
//!    (`RateLimits::check_route` or `RateLimits::check_verified`); serve the
//!    challenge page; or answer `429 challenge_required`. Both refusals of the gate
//!    record `Event::Challenged`, forwarded requests `Event::UpstreamStatus`.
//! 5. A request to be forwarded first takes one of its group's
//!    `limits.per_block_in_flight` places (`429 rate_limited` if there is none), held
//!    until the response is complete; an upgrade request also takes a tunnel place
//!    (`503 too_many_tunnels` if there is none). The group is the client's IPv4
//!    block, or its IPv6 network of `limits.ipv6_concurrency_prefix` bits.
//!
//! Paths under `/.powgate/` are handled here (assets, verify) and never forwarded or
//! counted. On the admin listener, every request whose `Host` fails
//! [`crate::policy::is_loopback_host`] gets `403`.
//!
//! # Resource bounds
//!
//! * The proxy listener accepts only while fewer than `limits.max_connections`
//!   connections are open (upgraded ones included); beyond that, new connections
//!   wait in the kernel's accept queue.
//! * A write to a client that stays blocked for `timeouts.write_stall` closes the
//!   connection; quiet connections (server-sent events between events) are fine.
//! * A forwarded request body that arrives slower than `timeouts.upload_min_rate`
//!   on average (after a grace period), or not within `timeouts.upload`, ends the
//!   request with `408` (see `upload`).
//! * Tunnels are capped by `limits.max_tunnels` and `limits.per_block_tunnels` and
//!   closed after `timeouts.tunnel_idle` without traffic.
//!
//! # Background tasks
//!
//! * `Adaptive::tick` once per second (level changes are logged at `warn`);
//! * `RateLimits::cleanup` every 10 seconds, on the blocking thread pool.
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
mod forward;
mod gate;
mod headers;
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
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use http::{Request, Response};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, watch};
use tokio::task::JoinSet;

use self::body::ResBody;
use self::capacity::ConnectionPlace;
use self::conn::{ConnTimer, TimedStream};
use self::state::State;
use crate::config::{Config, RouteAction, Secret, SecretSource};
use crate::policy;

/// How long shutdown waits for open requests before it closes their connections.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Interval of `RateLimits::cleanup`.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(10);

/// Pause after a failed `accept` (for example when the process is out of file
/// descriptors), so that the accept loop does not spin.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// Runs powgate until the process receives SIGINT or SIGTERM: resolves the secret,
/// binds `listen` (and `admin_listen` if set), serves requests, and shuts down
/// gracefully (see the module docs).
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
}

impl Server {
    /// Builds the shared state from `config` and `secret` (engines, limiters,
    /// upstream client, embedded assets) and binds `listen` and, if set,
    /// `admin_listen`. Port 0 binds an ephemeral port; see [`Server::local_addr`].
    pub async fn bind(config: Config, secret: Secret) -> anyhow::Result<Server> {
        let state = State::new(config, secret)?;
        let listen = state.config.listen;
        let listener = TcpListener::bind(listen)
            .await
            .with_context(|| format!("cannot listen on {listen}"))?;
        let local_addr = listener.local_addr()?;
        let admin = match state.config.admin_listen {
            Some(admin_listen) => {
                let admin = TcpListener::bind(admin_listen)
                    .await
                    .with_context(|| format!("cannot listen on {admin_listen} (admin API)"))?;
                let addr = admin.local_addr()?;
                Some((admin, addr))
            }
            None => None,
        };
        Ok(Server {
            state: Arc::new(state),
            listener,
            local_addr,
            admin,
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
    }

    /// Serves until `shutdown` resolves, then shuts down gracefully: closes the
    /// listeners, lets open requests finish for at most [`SHUTDOWN_GRACE`], and
    /// closes the remaining connections.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> anyhow::Result<()> {
        let Server {
            state,
            listener,
            admin,
            ..
        } = self;
        let (stage, stop) = watch::channel(Stage::Running);
        let mut background = JoinSet::new();
        background.spawn(tick_loop(Arc::clone(&state), stop.clone()));
        background.spawn(cleanup_loop(Arc::clone(&state), stop.clone()));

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
                        Role::Admin => None,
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
}

/// What the request handlers know about their connection.
pub(crate) struct ConnInfo {
    pub(crate) peer: SocketAddr,
    pub(crate) stop: watch::Receiver<Stage>,
    /// The connection's place under `limits.max_connections` (`None` on the admin
    /// listener). An upgraded connection's tunnel keeps a share of it.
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
        service_fn(move |request| {
            let state = Arc::clone(&state);
            let timer = Arc::clone(&timer);
            let conn = Arc::clone(&conn);
            async move {
                let in_flight = timer.begin();
                let mut response = match role {
                    Role::Proxy => handle_proxy(&state, &conn, request).await,
                    Role::Admin => handle_admin(&state, request).await,
                };
                response.body_mut().attach(in_flight);
                Ok::<_, Infallible>(response)
            }
        })
    };
    let connection = state.http.serve_connection(io, service).with_upgrades();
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

/// A request on the proxy listener.
async fn handle_proxy(
    state: &State,
    conn: &ConnInfo,
    request: Request<Incoming>,
) -> Response<ResBody> {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    if !policy::is_reserved(path.as_bytes()) {
        return gate::handle(state, conn, parts, body).await;
    }
    // Reserved paths: never forwarded, never counted by the engines.
    if path == verify::PATH {
        return verify::handle(state, conn.peer, parts, body).await;
    }
    match state.assets.get(path) {
        Some(asset) => assets::serve(asset, &parts.method, &parts.headers),
        None => respond::not_found(),
    }
}

/// A request on the admin listener.
async fn handle_admin(state: &State, request: Request<Incoming>) -> Response<ResBody> {
    let (parts, body) = request.into_parts();
    admin::handle(state, parts, body).await
}

/// Ticks the adaptive engines once per second and logs level changes.
async fn tick_loop(state: Arc<State>, mut stop: watch::Receiver<Stage>) {
    let start = tokio::time::Instant::from_std(state.started);
    let period = Duration::from_secs(1);
    // Ticks land just after each whole second of the engines' clock.
    let mut interval = tokio::time::interval_at(start + period, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            () = stopping(&mut stop) => return,
        }
        let now = state.monotonic_secs();
        for (route, change) in state.adaptive.tick(now) {
            let (engine, name) = match route {
                None => (Some(state.adaptive.global()), "global".to_owned()),
                Some(index) => (
                    state.adaptive.route_engine(index),
                    match state.config.routes.get(index) {
                        Some(route) => format!("route {index} ({})", route.prefix),
                        None => format!("route {index}"),
                    },
                ),
            };
            let Some(engine) = engine else { continue };
            let snapshot = engine.snapshot();
            tracing::warn!(
                "{name} protection level {} from {} to {} ({} bits): {:.1} requests/s, \
                 {:.1} upstream 404s/s, {:.1} gated/s",
                if change.to > change.from {
                    "raised"
                } else {
                    "lowered"
                },
                change.from,
                change.to,
                engine.bits_at(change.to),
                snapshot.rps,
                snapshot.not_found_per_sec,
                snapshot.gated_per_sec,
            );
        }
    }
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
