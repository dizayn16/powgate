//! Typed, validated configuration (the YAML schema is documented in `docs/CONFIG.md`).
//!
//! Loading has two separate steps so that each can be tested on its own:
//!
//! 1. [`Config::from_yaml_str`] / [`Config::load`] parse and validate the YAML
//!    document. They never read the process environment or the secret file.
//! 2. [`Config::load_secret`] resolves the HMAC secret: the `POWGATE_SECRET`
//!    environment variable, else `secret_file`, else 32 freshly generated random
//!    bytes. Its testable core is [`resolve_secret`], which receives the environment
//!    value as a parameter. (Edition 2024 makes `std::env::set_var` `unsafe`, and the
//!    crate forbids `unsafe`, so tests must not mutate the environment.)
//!
//! YAML is parsed with `serde-saphyr` **3.x** (its API differs from the 1.x docs).
//! Unknown keys and duplicate keys are errors everywhere.
//!
//! # Implementation notes (Phase 2)
//!
//! * Deserialize into private "raw" structs (`#[serde(deny_unknown_fields)]`, every
//!   field optional), then validate into the public types of this module.
//!   Report the offending key path (for example `adaptive.levels[1].bits` or
//!   `routes[2].prefix`) in [`ConfigError::Invalid`].
//! * Defaults come from the `Default` impls in this module (already implemented);
//!   `docs/CONFIG.md` documents the same values. Keep them in sync.
//! * Durations use the small grammar of [`parse_duration`]; IP lists use
//!   [`parse_net`]. Both are public so that their rules can be tested directly.

use std::ffi::OsStr;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, KeyInit};
use ipnet::IpNet;
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::adaptive::{MAX_SOURCE_SHARE, Mode};
use crate::policy;
use crate::pow::{MAX_BITS, MIN_BITS};
use crate::token::parse_canonical_decimal;

/// Name of the environment variable that carries the HMAC secret.
///
/// It takes precedence over `secret_file`. A value that is empty after trimming
/// ASCII whitespace counts as unset.
pub const SECRET_ENV_VAR: &str = "POWGATE_SECRET";

/// A fully validated powgate configuration.
///
/// Every field mirrors the YAML key of the same name (see `docs/CONFIG.md`).
/// Values are already range-checked; consumers may rely on the invariants stated
/// on each field.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// Address of the public (proxy) listener. Default `127.0.0.1:8080`.
    /// Port 0 asks the OS for an ephemeral port (useful in tests).
    pub listen: SocketAddr,
    /// The single upstream origin (plain HTTP), if powgate stands in front of an
    /// application. Exactly one of this and `forward_auth` is set.
    pub upstream: Option<Upstream>,
    /// How a front proxy asks about every request, if powgate stands beside one.
    pub forward_auth: Option<ForwardAuthConfig>,
    /// Address of the admin listener (`/healthz`, `/status`, `/metrics`, `PUT /mode`), or
    /// `None` to disable it (the default). Always a loopback address.
    pub admin_listen: Option<SocketAddr>,
    /// Address of the listener that serves only `/metrics` and `/healthz`, to whoever can
    /// connect, or `None` for no such listener (the default). Any address: a Prometheus
    /// or a probe in another container cannot reach the loopback address of
    /// `admin_listen`.
    pub metrics_listen: Option<SocketAddr>,
    /// Peers whose `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto`
    /// headers are believed, and with `forward_auth` the only ones whose checks are
    /// answered, so it is not empty then. Default `127.0.0.1/32` and `::1/128`. Networks
    /// are canonical (host bits zero) and never IPv4-mapped IPv6.
    pub trusted_proxies: Vec<IpNet>,
    /// File holding the HMAC secret; only consulted when `POWGATE_SECRET` is unset.
    pub secret_file: Option<PathBuf>,
    /// Initial protection mode; can be changed at runtime through the admin API.
    pub mode: Mode,
    /// Cookie settings.
    pub cookie: CookieConfig,
    /// Challenge settings.
    pub challenge: ChallengeConfig,
    /// Rate limits for verified traffic and for the verify endpoint.
    pub limits: LimitsConfig,
    /// The global adaptive engine.
    pub adaptive: AdaptiveConfig,
    /// How upstreams rewrite paths; applied to the `ratelimit` and `challenge`
    /// routes of `routes`.
    pub path_normalization: PathNormalizationConfig,
    /// Route table; the first matching prefix wins, unmatched requests use the
    /// `challenge` action. The index of a route in this vector is its route id
    /// everywhere else (`policy`, `adaptive`, `ratelimit`).
    pub routes: Vec<Route>,
    /// Client networks that are never challenged; `ratelimit` routes still apply
    /// their per-IP limits to them. Same invariants as `trusted_proxies`.
    pub allowlist: Vec<IpNet>,
    /// Lists of networks whose clients are challenged at any time, if there are any.
    pub suspects: Option<SuspectsConfig>,
    /// Network timeouts.
    pub timeouts: TimeoutsConfig,
}

/// What the thresholds mean for a single client group, in words
/// ([`Config::client_group_notes`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientGroupNotes {
    /// One line for every adaptive engine that has a `source_share`.
    pub info: Vec<String>,
    /// Thresholds that ordinary visitors reach or that nothing can reach, and what to change
    /// about them.
    pub warnings: Vec<String>,
}

/// A browser can need this many requests for a single page.
const REQUESTS_OF_A_PAGE: f64 = 100.0;

impl Config {
    /// The name of an adaptive engine in log lines: that of the global one (`None`) or
    /// of a route's.
    pub(crate) fn engine_name(&self, route: Option<usize>) -> String {
        match route.map(|index| (index, self.routes.get(index))) {
            None => "global".to_owned(),
            Some((index, Some(route))) => format!("route {index} ({})", route.prefix),
            Some((index, None)) => format!("route {index}"),
        }
    }

    /// Whether powgate can ask for a challenge of `bits`: whether that is the difficulty of
    /// a level, of the global engine or of a route's, or the one for suspects.
    pub fn asks_for(&self, bits: u8) -> bool {
        let routes = self.routes.iter().filter_map(|route| match &route.action {
            RouteAction::Challenge { adaptive } => adaptive.as_ref(),
            RouteAction::Pass | RouteAction::RateLimit { .. } => None,
        });
        std::iter::once(&self.adaptive)
            .chain(routes)
            .flat_map(|engine| &engine.levels)
            .map(|level| level.bits)
            .chain(self.suspects.iter().map(|suspects| suspects.bits))
            .any(|asked| asked == bits)
    }

    /// From which rates on a client group gets a protection level of its own, and
    /// warnings if ordinary visitors get there, or if a threshold has no effect beside a
    /// front proxy: for the log at startup and for `--check-config`.
    ///
    /// The number of events "at once" is `source_share × threshold × window`: a group
    /// that was silent before is gated by the event that reaches it.
    pub fn client_group_notes(&self) -> ClientGroupNotes {
        let mut engines = vec![(None, &self.adaptive)];
        for (index, route) in self.routes.iter().enumerate() {
            if let RouteAction::Challenge {
                adaptive: Some(engine),
            } = &route.action
            {
                engines.push((Some(index), engine));
            }
        }
        // For people: no digits that only come from floating-point arithmetic.
        let rounded = |number: f64| (number * 1000.0).round() / 1000.0;
        let mut notes = ClientGroupNotes::default();
        // Beside a front proxy, powgate only sees requests.
        let sees_answers = self.forward_auth.is_none();
        for (route, engine) in engines {
            let name = self.engine_name(route);
            let counts_404s = |level: &Level| level.not_found_per_sec.is_some();
            if !sees_answers && engine.levels.iter().any(counts_404s) {
                notes.warnings.push(format!(
                    "{name}: not_found_per_sec has no effect with forward_auth, because powgate \
                     does not see the answers of the application; remove it"
                ));
            }
            let Some(share) = engine.source_share else {
                continue;
            };
            // Whether the engine measures all that a browser requests for a page. That is
            // certain for the global one and for a route that takes every path. Of any other
            // prefix nobody can tell from here: `/search` is one request of a page, `/shop/`
            // may be pages with all of their files.
            let whole_pages = route
                .and_then(|index| self.routes.get(index))
                .is_none_or(Route::matches_every_path);
            let window = engine.window.as_secs();
            // The lowest threshold need not be that of level 1.
            let lowest = |threshold: fn(&Level) -> Option<f64>| {
                engine.levels.iter().filter_map(threshold).reduce(f64::min)
            };
            let rps = lowest(|level| level.rps);
            let not_found = lowest(|level| level.not_found_per_sec).filter(|_| sees_answers);
            let mut rates = Vec::new();
            for (key, events, threshold) in [
                ("rps", "requests", rps),
                ("not_found_per_sec", "upstream 404s", not_found),
            ] {
                let Some(threshold) = threshold else {
                    continue;
                };
                let per_sec = rounded(share * threshold);
                let at_once = rounded(share * threshold * window as f64);
                rates.push(format!("{per_sec} {events}/s ({at_once} at once)"));

                let numbers =
                    format!("source_share {share} x {key} {threshold} x window {window} s");
                let problem = if at_once <= 1.0 {
                    let first = match key {
                        "rps" => "from its first request on",
                        _ => "after its first upstream 404",
                    };
                    format!(
                        "every client group is challenged {first} ({numbers} = {at_once} at once)"
                    )
                } else if at_once < REQUESTS_OF_A_PAGE && key == "rps" && whole_pages {
                    format!(
                        "a client group is challenged by itself from {at_once} requests at once on \
                         ({numbers}), but a browser can need {REQUESTS_OF_A_PAGE} for a single page: \
                         ordinary visitors would be challenged in the middle of one"
                    )
                } else {
                    continue;
                };
                notes.warnings.push(format!(
                    "{name}: {problem}. Raise {key}, window or source_share, or set \
                     source_share: null"
                ));
            }
            notes.info.push(format!(
                "{name}: a client group gets a protection level of its own from {} on",
                rates.join(" or ")
            ));
        }
        notes
    }
}

/// The upstream origin (`upstream:` key). Only `http://` is supported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    /// Host as written in the URL, lowercased, without brackets for IPv6
    /// (for example `127.0.0.1`, `app.internal`, `::1`).
    pub host: String,
    /// TCP port; 80 when the URL has none.
    pub port: u16,
}

impl Upstream {
    /// The `host:port` authority, with brackets around IPv6 literals
    /// (for example `[::1]:3000`). Used to build upstream request URIs.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// `forward_auth:` block: powgate stands beside a front proxy, which asks it about every
/// request before the request goes to the application (PROTOCOL.md §7.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardAuthConfig {
    /// Address of the listener where the front proxy asks. Different from that of every
    /// other listener, unless its port is 0.
    pub listen: SocketAddr,
    /// Which front proxy asks. Required, because a header that it does not set itself may
    /// come from a visitor.
    pub proxy: FrontProxy,
}

/// The front proxy of `forward_auth.proxy`: it decides which headers describe the request
/// that powgate is asked about, and which form the answer has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrontProxy {
    /// Traefik's `forwardAuth`, and other proxies that work like it: they describe the
    /// request in `X-Forwarded-Uri` and `X-Forwarded-Method`, and pass every answer but a
    /// 2xx on to the client.
    Traefik,
    /// Caddy's `forward_auth`, which works in the same way.
    Caddy,
    /// Nginx's `auth_request`: `X-Original-URI` and `X-Original-Method`. It only knows 2xx,
    /// 401 and 403, and asks for the page of a refusal with a second request.
    Nginx,
}

impl FrontProxy {
    /// `"traefik"`, `"caddy"` or `"nginx"`.
    pub fn as_str(self) -> &'static str {
        match self {
            FrontProxy::Traefik => "traefik",
            FrontProxy::Caddy => "caddy",
            FrontProxy::Nginx => "nginx",
        }
    }
}

impl fmt::Display for FrontProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `cookie:` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CookieConfig {
    /// Cookie name. Default `powgate`. 1 to 64 RFC 6265 token characters.
    pub name: String,
    /// Token lifetime, counted from the challenge timestamp. Default 30 minutes.
    /// Whole seconds; strictly greater than `challenge.ttl`.
    pub ttl: Duration,
    /// IPv4 prefix length of the IP block a token is bound to. Default 24, range 8..=32.
    pub ipv4_prefix: u8,
    /// IPv6 prefix length of the IP block a token is bound to. Default 64, range 16..=128.
    pub ipv6_prefix: u8,
}

impl Default for CookieConfig {
    fn default() -> Self {
        CookieConfig {
            name: "powgate".to_owned(),
            ttl: Duration::from_secs(30 * 60),
            ipv4_prefix: 24,
            ipv6_prefix: 64,
        }
    }
}

/// `challenge:` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeConfig {
    /// How long an issued challenge may be submitted. Default 5 minutes.
    /// Whole seconds, range 30s..=1h.
    pub ttl: Duration,
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        ChallengeConfig {
            ttl: Duration::from_secs(5 * 60),
        }
    }
}

/// `limits:` block. Every limiter is keyed by an integer and holds at most
/// `max_keys` keys (see [`crate::ratelimit`]), and so does the table of client groups
/// of every adaptive engine (see [`crate::adaptive`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitsConfig {
    /// Sustained requests per second allowed per verified token. Default 50.
    pub per_token_rps: NonZeroU32,
    /// Burst size per verified token. Default 200.
    pub per_token_burst: NonZeroU32,
    /// Aggregate cap for verified traffic per IP block (YAML keys `per_block_rps`
    /// and `per_block_burst`); `None` when `per_block_rps` is `null`. Consulted only
    /// for requests that a valid token lets through on `challenge` routes while the
    /// level is at least 1 (as it always is for suspects), after the per-token limiter.
    /// Default 300 / 600.
    pub per_block: Option<BlockLimit>,
    /// `POST /.powgate/verify` attempts per IP block per minute (also the burst).
    /// Default 300.
    pub verify_per_ip_per_min: NonZeroU32,
    /// Most keys one limiter holds before new keys share its overflow bucket, and
    /// most client groups one adaptive engine measures separately. Default 100 000,
    /// range 1..=10 000 000.
    pub max_keys: NonZeroUsize,
    /// Most connections the proxy listener serves at once (upgraded connections
    /// included; the other listeners are not counted), and the check listener of
    /// `forward_auth` as many of its own. At the limit powgate stops accepting there until
    /// a connection closes. Default 4096, range 1..=1 000 000.
    pub max_connections: NonZeroUsize,
    /// Most requests of one IP block in flight at once: those that are forwarded (none
    /// with `forward_auth`) and submissions to the verify endpoint, each until its response
    /// is complete. Default 256, range 1..=1 000 000.
    pub per_block_in_flight: NonZeroUsize,
    /// Most upgraded (WebSocket) connections at once. Default 1024, range
    /// 1..=1 000 000.
    pub max_tunnels: NonZeroUsize,
    /// Most upgraded connections of one IP block at once. Default 256, range
    /// 1..=1 000 000.
    pub per_block_tunnels: NonZeroUsize,
    /// IPv6 prefix length at which clients are grouped for `per_block_in_flight`,
    /// `per_block_tunnels` and `adaptive.source_share` (IPv4 clients are grouped by
    /// `cookie.ipv4_prefix`).
    /// Independent of `cookie.ipv6_prefix`: one site's /48 holds 65 536 /64s, so
    /// counting per /64 would let a single allocation take every place. Default 48,
    /// range 32..=64.
    pub ipv6_concurrency_prefix: u8,
}

/// The per-IP-block cap for verified traffic (`limits.per_block_rps` /
/// `limits.per_block_burst`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockLimit {
    /// Sustained requests per second per IP block.
    pub rps: NonZeroU32,
    /// Burst per IP block.
    pub burst: NonZeroU32,
}

/// Default of `limits.per_block_rps` / `limits.per_block_burst`.
const DEFAULT_PER_BLOCK: BlockLimit = BlockLimit {
    rps: const { nonzero(300) },
    burst: const { nonzero(600) },
};

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            per_token_rps: const { nonzero(50) },
            per_token_burst: const { nonzero(200) },
            per_block: Some(DEFAULT_PER_BLOCK),
            verify_per_ip_per_min: const { nonzero(300) },
            max_keys: const { nonzero_usize(100_000) },
            max_connections: const { nonzero_usize(4096) },
            per_block_in_flight: const { nonzero_usize(256) },
            max_tunnels: const { nonzero_usize(1024) },
            per_block_tunnels: const { nonzero_usize(256) },
            ipv6_concurrency_prefix: 48,
        }
    }
}

/// `NonZeroU32` from a literal; used in `const` blocks, so a zero fails to compile.
const fn nonzero(n: u32) -> NonZeroU32 {
    match NonZeroU32::new(n) {
        Some(v) => v,
        None => panic!("value must not be zero"),
    }
}

/// `NonZeroUsize` from a literal; used in `const` blocks, so a zero fails to compile.
const fn nonzero_usize(n: usize) -> NonZeroUsize {
    match NonZeroUsize::new(n) {
        Some(v) => v,
        None => panic!("value must not be zero"),
    }
}

/// An adaptive engine configuration: the global `adaptive:` block, or a route's
/// `adaptive:` block after inheritance has been applied.
#[derive(Clone, Debug, PartialEq)]
pub struct AdaptiveConfig {
    /// Length of the sliding window of 1-second buckets. Default 10 s.
    /// Whole seconds, range 1s..=300s.
    pub window: Duration,
    /// How long a level must stay calm before it drops by one. Default 5 minutes.
    /// Whole seconds, range 1s..=24h.
    pub cooldown: Duration,
    /// Factor of the calm rule (see [`crate::adaptive`]): a rate counts as calm
    /// below `hysteresis ×` its threshold. Default 0.7, range `0 < hysteresis <= 1`.
    pub hysteresis: f64,
    /// The share of every threshold at which one client group gets a level of its
    /// own, instead of raising the level for everyone (see [`crate::adaptive`]);
    /// `None` (YAML `null`) measures all traffic together only. Default 0.25, range
    /// `0 < source_share <= 0.5` ([`MAX_SOURCE_SHARE`]).
    pub source_share: Option<f64>,
    /// Upper bound for every `bits` value (global and route levels). Default 22,
    /// range [`crate::pow::MIN_BITS`]..=[`crate::pow::MAX_BITS`]. Routes inherit the
    /// global value; it cannot be set per route.
    pub max_bits: u8,
    /// Levels 1..=n (index 0 of this vector is level 1). 1 to 8 entries, `bits`
    /// strictly increasing.
    pub levels: Vec<Level>,
}

impl Default for AdaptiveConfig {
    fn default() -> Self {
        AdaptiveConfig {
            window: Duration::from_secs(10),
            cooldown: Duration::from_secs(5 * 60),
            hysteresis: 0.7,
            source_share: Some(0.25),
            max_bits: 22,
            levels: vec![
                Level {
                    bits: 16,
                    rps: Some(200.0),
                    not_found_per_sec: Some(30.0),
                },
                Level {
                    bits: 20,
                    rps: Some(800.0),
                    not_found_per_sec: None,
                },
            ],
        }
    }
}

/// One protection level. A level is *triggered* when any of its configured
/// thresholds is reached (see [`crate::adaptive`]). At least one threshold is set.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Level {
    /// Total proof-of-work difficulty demanded at this level
    /// (range `pow::MIN_BITS..=max_bits`).
    pub bits: u8,
    /// Requests per second (window average) that trigger this level. Finite, > 0.
    pub rps: Option<f64>,
    /// Upstream `404` responses per second (window average) that trigger this
    /// level. Finite, > 0.
    pub not_found_per_sec: Option<f64>,
}

/// One entry of the route table. [`Route::new`] builds one and computes the normal
/// forms of its prefix that [`crate::policy::match_route`] compares request paths
/// with, so that matching never normalizes a prefix.
#[derive(Clone, Debug, PartialEq)]
pub struct Route {
    /// Path prefix as configured. How it is matched depends on the action
    /// (PROTOCOL.md §7.6, [`crate::policy::match_route`]): a `pass` route matches
    /// it as a byte-wise, case-sensitive prefix of the raw request path that ends at
    /// a segment boundary ([`crate::policy::is_segment_prefix`]), and only when the
    /// path is not suspicious; a `ratelimit` or `challenge` route matches
    /// every spelling of a path whose normal forms lie under the normal forms of
    /// the prefix ([`Route::normalized_prefix`], [`Route::decoded_prefix`]).
    ///
    /// In a loaded configuration: starts with `/`, visible ASCII except `?` and
    /// `#`, 1..=1024 bytes, every `%` followed by two hex digits, neither
    /// `/.powgate` nor starting with `/.powgate/`, not starting with the prefix of
    /// an earlier route (at a segment boundary if that route is a `pass` route),
    /// not under the normalized prefix of an earlier `ratelimit` or `challenge`
    /// route, and, if the action is `pass`, not suspicious and not under the
    /// decoded prefix of such a route either; and a `ratelimit` or `challenge`
    /// prefix neither starts with a strip prefix nor lies under an earlier `pass`
    /// prefix in some normal form. The normal forms are computed by [`Route::new`];
    /// assigning a new `prefix` later does not update them.
    pub prefix: String,
    /// What to do with matching requests.
    pub action: RouteAction,
    /// `N1(prefix)`, see [`Route::normalized_prefix`].
    normalized_prefix: Box<[u8]>,
    /// `N∞(prefix)`, see [`Route::decoded_prefix`].
    decoded_prefix: Box<[u8]>,
    /// See [`Route::strip_prefixes`]. The same list for every route of a loaded
    /// configuration: it is a property of the upstream, kept here so that
    /// [`crate::policy::match_route`] needs nothing but the routes.
    strip_prefixes: Arc<[Box<[u8]>]>,
}

impl Route {
    /// A route with `prefix` and `action`, the normal forms of `prefix`, and the
    /// default strip prefixes ([`DEFAULT_STRIP_PREFIXES`]). Does not validate
    /// `prefix`; [`Config`] loading does.
    pub fn new(prefix: impl Into<String>, action: RouteAction) -> Route {
        let prefix = prefix.into();
        let normalized_prefix = policy::normalize_path(prefix.as_bytes()).into();
        let decoded_prefix = policy::normalize_path_decoded(prefix.as_bytes()).into();
        Route {
            prefix,
            action,
            normalized_prefix,
            decoded_prefix,
            strip_prefixes: normalized_strip_prefixes(DEFAULT_STRIP_PREFIXES),
        }
    }

    /// This route with other strip prefixes (`path_normalization.strip_prefixes`,
    /// see [`Route::strip_prefixes`]); an empty list turns stripping off. Each entry
    /// is stored in normal form (`N1`, without a trailing `/`); an entry that is
    /// then empty, such as `/`, is left out. Does not validate the entries;
    /// [`Config`] loading does.
    pub fn with_strip_prefixes<S: AsRef<str>>(mut self, prefixes: &[S]) -> Route {
        self.strip_prefixes = normalized_strip_prefixes(prefixes);
        self
    }

    /// The strip prefixes (normal forms of `path_normalization.strip_prefixes`,
    /// default `/index.php`): a `ratelimit` or `challenge` route also matches the
    /// normal forms of a path that start with one of them at a segment boundary
    /// with that prefix removed, as PHP front controllers route `/index.php/admin`
    /// as `/admin`. `pass` routes ignore them.
    pub fn strip_prefixes(&self) -> &[Box<[u8]>] {
        &self.strip_prefixes
    }

    /// The normal form `N1(prefix)` of the prefix ([`crate::policy::normalize_path`]).
    /// A `ratelimit` or `challenge` route matches a path when this is a byte-wise
    /// prefix of the path's normal form `N1`, `N∞` or `Nw`.
    pub fn normalized_prefix(&self) -> &[u8] {
        &self.normalized_prefix
    }

    /// The fully decoded normal form `N∞(prefix)` of the prefix
    /// ([`crate::policy::normalize_path_decoded`]). A `ratelimit` or `challenge`
    /// route also matches a path when this is a byte-wise prefix of the path's
    /// `N∞`, so that a prefix with escapes that `N1` keeps (`%C3%BC`, `%3A`) also
    /// matches the spellings that decode to the same bytes (`ü`, `:`, `%25C3%25BC`).
    /// Equal to [`Route::normalized_prefix`] for a prefix without such escapes.
    pub fn decoded_prefix(&self) -> &[u8] {
        &self.decoded_prefix
    }

    /// Whether a `ratelimit` or `challenge` route with this prefix matches every path (that
    /// no earlier route has taken): if the prefix is `/`, in whatever spelling.
    fn matches_every_path(&self) -> bool {
        // Every normal form of a path starts with `/`.
        [self.normalized_prefix(), self.decoded_prefix()].contains(&&b"/"[..])
    }
}

/// The normal forms of strip prefixes for [`Route::strip_prefixes`]: `N1`, without
/// a trailing `/`, and without the entries that this leaves empty.
fn normalized_strip_prefixes<S: AsRef<str>>(prefixes: &[S]) -> Arc<[Box<[u8]>]> {
    prefixes
        .iter()
        .filter_map(|prefix| {
            let normal = policy::normalize_path(prefix.as_ref().as_bytes());
            let normal = normal.strip_suffix(b"/").unwrap_or(&normal);
            (!normal.is_empty()).then(|| normal.into())
        })
        .collect()
}

/// The default of `path_normalization.strip_prefixes`: the PHP front controller.
pub const DEFAULT_STRIP_PREFIXES: &[&str] = &["/index.php"];

/// `path_normalization:` block: how upstreams rewrite paths before they route
/// them, beyond the normal forms of PROTOCOL.md §7.6.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathNormalizationConfig {
    /// Path prefixes, of one or more whole segments, that the upstream removes
    /// before routing, as nginx `try_files ... /index.php` in front of Symfony or
    /// Laravel routes `/index.php/admin` as `/admin`. `ratelimit` and `challenge`
    /// routes also match a path that starts with one of them at a segment
    /// boundary with that prefix removed ([`Route::strip_prefixes`]). Default
    /// [`DEFAULT_STRIP_PREFIXES`]; at most 16 entries, each starting with `/`, at
    /// most 256 bytes of visible ASCII without `%`, `\`, `;`, `?` and `#`, with no
    /// empty, `.` or `..` segment and no trailing `/`. Compared ASCII
    /// case-insensitively, like all normal forms.
    pub strip_prefixes: Vec<String>,
}

impl Default for PathNormalizationConfig {
    fn default() -> Self {
        PathNormalizationConfig {
            strip_prefixes: DEFAULT_STRIP_PREFIXES
                .iter()
                .map(|&prefix| prefix.to_owned())
                .collect(),
        }
    }
}

/// The action of a route, with the settings that only make sense for that action.
#[derive(Clone, Debug, PartialEq)]
pub enum RouteAction {
    /// Forward without any check.
    Pass,
    /// Forward if the per-IP-block limiter of this route admits the request.
    RateLimit {
        /// Sustained requests per second per IP block.
        per_ip_rps: NonZeroU32,
        /// Burst per IP block (YAML default: `2 × per_ip_rps`).
        burst: NonZeroU32,
    },
    /// Protect with the proof-of-work gate.
    Challenge {
        /// The route's own adaptive engine, if the route has an `adaptive:` block.
        /// `window`, `cooldown`, `hysteresis` and `source_share` are inherited from the
        /// global block when absent; `max_bits` is always the global value.
        adaptive: Option<AdaptiveConfig>,
    },
}

/// The kind of a [`RouteAction`], without its settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ActionKind {
    /// See [`RouteAction::Pass`].
    Pass,
    /// See [`RouteAction::RateLimit`].
    RateLimit,
    /// See [`RouteAction::Challenge`]. Also the action of unmatched requests.
    Challenge,
}

impl RouteAction {
    /// The kind of this action.
    pub fn kind(&self) -> ActionKind {
        match self {
            RouteAction::Pass => ActionKind::Pass,
            RouteAction::RateLimit { .. } => ActionKind::RateLimit,
            RouteAction::Challenge { .. } => ActionKind::Challenge,
        }
    }
}

/// `suspects:` block: lists of networks that are known for bots. Their clients are challenged
/// at any time, also while the gate is open for everybody else (PROTOCOL.md §7.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuspectsConfig {
    /// The least difficulty for a client on one of the lists. Default: that of the first
    /// global level. Range [`crate::pow::MIN_BITS`]..=`adaptive.max_bits`.
    pub bits: u8,
    /// 1 to 8 lists, each with a name of its own.
    pub lists: Vec<SuspectListConfig>,
}

/// One entry of `suspects.lists`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuspectListConfig {
    /// What the list is called in the log, in `/status` and in `/metrics`: 1 to 32
    /// characters from `a-z`, `0-9`, `_` and `-`.
    pub name: String,
    /// The file with the networks (see [`crate::network_list`]), which somebody else renews.
    /// It is not looked at here, and need not exist yet.
    pub file: PathBuf,
}

/// `timeouts:` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeoutsConfig {
    /// Maximum time to receive a complete request head once a request has started
    /// (slow-header protection). Default 10 s, range 1s..=5m.
    pub header_read: Duration,
    /// How long powgate waits for the upstream without progress: from sending a
    /// request (connecting included), from each piece of the request body passed on,
    /// and from the end of the request body, until the response head arrives. So a
    /// slow upload that keeps moving is not cut. Response bodies are streamed and
    /// not limited. Default 60 s, range 1s..=1h.
    pub upstream: Duration,
    /// Maximum idle time of a client connection between requests. Default 5
    /// minutes (longer than the upstream keep-alive of Nginx and Caddy, so that
    /// powgate is not the side that closes a connection being reused). Range 1s..=1h.
    pub idle: Duration,
    /// How long a write to a client may stay blocked (the client does not read)
    /// before the connection is closed. Quiet connections are not affected.
    /// Default 30 s, range 1s..=1h.
    pub write_stall: Duration,
    /// How long an upgraded (WebSocket) connection may carry no bytes in either
    /// direction before it is closed. Default 10 minutes, range 1s..=24h.
    pub tunnel_idle: Duration,
    /// Slowest average rate, in bytes per second, at which a client may deliver a
    /// request body that powgate forwards, measured over the time powgate waits for
    /// it once that time exceeds a 10-second grace period. `None` (YAML `null`)
    /// disables the check. Default 1024, range 1..=1 000 000 000.
    pub upload_min_rate: Option<NonZeroU64>,
    /// Longest time a forwarded request body may take to arrive in full, counted
    /// from forwarding; `None` (the default, YAML `null`) for no limit. Range
    /// 1s..=24h.
    pub upload: Option<Duration>,
}

impl Default for TimeoutsConfig {
    fn default() -> Self {
        TimeoutsConfig {
            header_read: Duration::from_secs(10),
            upstream: Duration::from_secs(60),
            idle: Duration::from_secs(5 * 60),
            write_stall: Duration::from_secs(30),
            tunnel_idle: Duration::from_secs(10 * 60),
            upload_min_rate: NonZeroU64::new(1024),
            upload: None,
        }
    }
}

/// Default value of `listen`.
pub const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);

/// Default value of `trusted_proxies`: `127.0.0.1/32` and `::1/128`.
pub fn default_trusted_proxies() -> Vec<IpNet> {
    vec![
        IpNet::from(IpAddr::from(Ipv4Addr::LOCALHOST)),
        IpNet::from(IpAddr::from(std::net::Ipv6Addr::LOCALHOST)),
    ]
}

impl Config {
    /// Parses and validates a YAML configuration document.
    ///
    /// No I/O: does not read the environment, the secret file or anything else.
    /// Applies the defaults documented in `docs/CONFIG.md`, then checks every rule
    /// listed there. Errors carry the key path of the first offending value.
    pub fn from_yaml_str(yaml: &str) -> Result<Config, ConfigError> {
        let raw: RawConfig = serde_saphyr::from_str_with_options(yaml, yaml_options())
            .map_err(|e| ConfigError::Yaml(e.to_string()))?;
        raw.validate()
    }

    /// Reads the file at `path` (UTF-8) and calls [`Config::from_yaml_str`].
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let yaml = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        Config::from_yaml_str(&yaml)
    }

    /// Resolves the HMAC secret for this configuration: reads `POWGATE_SECRET`
    /// from the process environment and delegates to [`resolve_secret`].
    pub fn load_secret(&self) -> Result<LoadedSecret, ConfigError> {
        let env_value = std::env::var_os(SECRET_ENV_VAR);
        resolve_secret(env_value.as_deref(), self.secret_file.as_deref())
    }
}

/// Resolves the HMAC secret from an environment value and an optional file.
///
/// Rules (in this order):
///
/// 1. `env_value` is the raw value of `POWGATE_SECRET` (`None` if unset). Its bytes
///    are taken with `OsStr::as_encoded_bytes` and trimmed of ASCII whitespace at
///    both ends. If the result is non-empty it is the secret
///    ([`SecretSource::Env`]) and must be at least [`Secret::MIN_LEN`] bytes long,
///    otherwise this is an error. An empty or all-whitespace value counts as unset.
/// 2. Otherwise, if `secret_file` is `Some`, the file's bytes, trimmed of ASCII
///    whitespace, are the secret ([`SecretSource::File`]). A missing or unreadable
///    file, or a trimmed length below [`Secret::MIN_LEN`], is an error; there is
///    no fallback to a generated secret.
/// 3. Otherwise 32 random bytes from the OS CSPRNG are used
///    ([`SecretSource::Generated`]); the caller should log a warning, because
///    tokens then stop working on restart and differ between instances.
///
/// The secret is used as raw bytes (it is not hex- or base64-decoded).
pub fn resolve_secret(
    env_value: Option<&OsStr>,
    secret_file: Option<&Path>,
) -> Result<LoadedSecret, ConfigError> {
    if let Some(value) = env_value {
        let key = value.as_encoded_bytes().trim_ascii();
        if !key.is_empty() {
            if key.len() < Secret::MIN_LEN {
                return Err(secret_too_short(SECRET_ENV_VAR, key.len()));
            }
            return Ok(LoadedSecret {
                secret: Secret::from_bytes(key.to_vec())?,
                source: SecretSource::Env,
            });
        }
    }
    if let Some(path) = secret_file {
        let bytes = std::fs::read(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        let key = bytes.trim_ascii();
        if key.len() < Secret::MIN_LEN {
            let origin = format!("secret file {}", path.display());
            return Err(secret_too_short(&origin, key.len()));
        }
        return Ok(LoadedSecret {
            secret: Secret::from_bytes(key.to_vec())?,
            source: SecretSource::File(path.to_owned()),
        });
    }
    Ok(LoadedSecret {
        secret: Secret::generate()?,
        source: SecretSource::Generated,
    })
}

/// The error for a key that is too short. Names its origin and length, never the
/// key itself.
fn secret_too_short(origin: &str, len: usize) -> ConfigError {
    ConfigError::Secret(format!(
        "{origin} holds {len} bytes after trimming whitespace, at least {} are required",
        Secret::MIN_LEN
    ))
}

/// Parses a duration string: `^[0-9]{1,9}(ms|s|m|h|d)$`.
///
/// Units: `ms` milliseconds, `s` seconds, `m` minutes, `h` hours, `d` days. No
/// whitespace, sign, fraction or compound forms (`1h30m` is rejected; write `90m`).
/// Per-key ranges and the whole-seconds rule are checked by the caller.
/// The error is a human-readable message.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let error = || {
        format!(
            "invalid duration {s:?}: expected 1 to 9 digits and one unit (ms, s, m, h or d), \
             such as 90s or 30m"
        )
    };
    let digits_len = s.bytes().take_while(u8::is_ascii_digit).count();
    let (digits, unit) = s.split_at_checked(digits_len).ok_or_else(error)?;
    if !(1..=9).contains(&digits.len()) {
        return Err(error());
    }
    // At most 9 ASCII digits: always fits a u64, and no sign can slip through.
    let n: u64 = digits.parse().map_err(|_| error())?;
    let seconds_per_unit = match unit {
        "ms" => return Ok(Duration::from_millis(n)),
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => return Err(error()),
    };
    n.checked_mul(seconds_per_unit)
        .map(Duration::from_secs)
        .ok_or_else(error)
}

/// Parses one entry of `trusted_proxies` or `allowlist`.
///
/// Accepts an IPv4 or IPv6 address (meaning a /32 or /128 network) or a CIDR
/// `address/prefix`. Rejects: surrounding whitespace, prefix lengths out of range,
/// networks with host bits set (`10.0.0.1/8`), and IPv4-mapped IPv6 networks
/// (`::ffff:0:0/96` and its subnets; write the IPv4 form instead).
/// The error is a human-readable message.
pub fn parse_net(s: &str) -> Result<IpNet, String> {
    let (addr_text, prefix_text) = match s.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (s, None),
    };
    // std's parser rejects whitespace, zone ids, brackets and IPv4 octets with
    // leading zeros.
    let addr: IpAddr = addr_text
        .parse()
        .map_err(|_| format!("{s:?} is not an IP address or a network in CIDR notation"))?;
    let max_prefix: u8 = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix_text {
        None => max_prefix,
        Some(text) => parse_canonical_decimal(text.as_bytes())
            .and_then(|n| u8::try_from(n).ok())
            .filter(|&n| n <= max_prefix)
            .ok_or_else(|| {
                format!("{s:?}: the prefix length must be a number from 0 to {max_prefix}")
            })?,
    };
    let net = IpNet::new(addr, prefix)
        .map_err(|_| format!("{s:?}: the prefix length must be a number from 0 to {max_prefix}"))?;
    if net.trunc() != net {
        return Err(format!(
            "{s:?} has host bits set; write the network address, {}",
            net.trunc()
        ));
    }
    if let IpNet::V6(v6) = net
        && v6.network().to_ipv4_mapped().is_some()
    {
        return Err(format!(
            "{s:?} is an IPv4-mapped IPv6 network; write the IPv4 form instead"
        ));
    }
    Ok(net)
}

/// The HMAC key shared by challenge seeds and tokens.
///
/// Its `Debug` output never contains the key bytes.
#[derive(Clone)]
pub struct Secret {
    /// The raw key bytes, at least [`Secret::MIN_LEN`] long.
    bytes: Vec<u8>,
    /// HMAC-SHA256 keyed with `bytes` and not fed yet. Cloning it is cheaper than
    /// keying a new instance (the inner and outer key blocks are already hashed).
    hmac: Hmac<Sha256>,
}

impl Secret {
    /// Minimum accepted secret length in bytes.
    pub const MIN_LEN: usize = 32;
    /// Length of a generated secret in bytes.
    pub const GENERATED_LEN: usize = 32;

    /// Wraps raw key bytes (no trimming). Fails if shorter than [`Secret::MIN_LEN`].
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Secret, ConfigError> {
        if bytes.len() < Self::MIN_LEN {
            return Err(ConfigError::Secret(format!(
                "secret is {} bytes long, at least {} are required",
                bytes.len(),
                Self::MIN_LEN
            )));
        }
        // HMAC accepts keys of every length, so this never fails; the error is
        // mapped rather than unwrapped to keep the code free of panic paths.
        let hmac = <Hmac<Sha256> as KeyInit>::new_from_slice(&bytes)
            .map_err(|_| ConfigError::Secret("HMAC-SHA256 rejected the key".to_owned()))?;
        Ok(Secret { bytes, hmac })
    }

    /// Generates [`Secret::GENERATED_LEN`] random bytes from the OS CSPRNG.
    pub fn generate() -> Result<Secret, ConfigError> {
        let mut bytes = vec![0u8; Self::GENERATED_LEN];
        getrandom::fill(&mut bytes)
            .map_err(|e| ConfigError::Secret(format!("cannot generate a random secret: {e}")))?;
        Secret::from_bytes(bytes)
    }

    /// The raw key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// A fresh HMAC-SHA256 instance keyed with this secret (PROTOCOL.md §2.2).
    pub(crate) fn hmac(&self) -> Hmac<Sha256> {
        self.hmac.clone()
    }
}

impl PartialEq for Secret {
    /// Compares the key bytes (in constant time for equal lengths).
    fn eq(&self, other: &Secret) -> bool {
        self.bytes.as_slice().ct_eq(other.bytes.as_slice()).into()
    }
}

impl Eq for Secret {}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret(<redacted, {} bytes>)", self.bytes.len())
    }
}

/// Where the secret came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretSource {
    /// The `POWGATE_SECRET` environment variable.
    Env,
    /// The configured `secret_file`.
    File(PathBuf),
    /// Generated at startup; the caller should log a warning.
    Generated,
}

/// A resolved secret and its source.
#[derive(Clone, Debug)]
pub struct LoadedSecret {
    /// The key.
    pub secret: Secret,
    /// Where it came from.
    pub source: SecretSource,
}

// ---------------------------------------------------------------------------
// Parsing: YAML -> raw structs -> validated `Config`
// ---------------------------------------------------------------------------

/// serde-saphyr settings: unknown keys are rejected by the raw structs; this adds
/// duplicate keys (YAML 1.2 requires unique keys), YAML 1.1 merge keys (`<<`,
/// which would let one entry silently override another) and application tags.
fn yaml_options() -> serde_saphyr::Options {
    let mut options = serde_saphyr::Options::default();
    options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
    options.merge_keys = serde_saphyr::MergeKeyPolicy::Error;
    options.reject_unsupported_tags = true;
    // One-line messages ("... at line 3, column 5"), without a source snippet.
    options.with_snippet = false;
    options
}

/// A YAML key that is absent, explicitly null (`~`, `null` or no value), or set.
///
/// Every raw field uses this type, so that the validation decides what null
/// means: only `admin_listen`, `metrics_listen`, `secret_file`, `limits.per_block_rps`,
/// `limits.per_block_burst`, `adaptive.source_share` (global and per route),
/// `timeouts.upload_min_rate` and `timeouts.upload` accept it (their documented type
/// includes null).
#[derive(Default)]
enum Slot<T> {
    #[default]
    Absent,
    Null,
    Value(T),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Slot<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match Option::<T>::deserialize(deserializer)? {
            None => Slot::Null,
            Some(value) => Slot::Value(value),
        })
    }
}

impl<T> Slot<T> {
    /// For keys whose type does not include null: null is an error.
    fn value(self, key: &str) -> Result<Option<T>, ConfigError> {
        match self {
            Slot::Absent => Ok(None),
            Slot::Null => Err(invalid(
                key,
                "must not be null (remove the key to use its default)",
            )),
            Slot::Value(value) => Ok(Some(value)),
        }
    }

    /// For keys whose type includes null and whose default is null.
    fn nullable(self) -> Option<T> {
        match self {
            Slot::Value(value) => Some(value),
            Slot::Absent | Slot::Null => None,
        }
    }

    fn is_absent(&self) -> bool {
        matches!(self, Slot::Absent)
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawConfig {
    listen: Slot<String>,
    upstream: Slot<String>,
    forward_auth: Slot<RawForwardAuth>,
    admin_listen: Slot<String>,
    metrics_listen: Slot<String>,
    trusted_proxies: Slot<Vec<String>>,
    secret_file: Slot<String>,
    mode: Slot<String>,
    cookie: Slot<RawCookie>,
    challenge: Slot<RawChallenge>,
    limits: Slot<RawLimits>,
    adaptive: Slot<RawAdaptive>,
    path_normalization: Slot<RawPathNormalization>,
    routes: Slot<Vec<RawRoute>>,
    allowlist: Slot<Vec<String>>,
    suspects: Slot<RawSuspects>,
    timeouts: Slot<RawTimeouts>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawForwardAuth {
    listen: Slot<String>,
    proxy: Slot<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawPathNormalization {
    strip_prefixes: Slot<Vec<String>>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawCookie {
    name: Slot<String>,
    ttl: Slot<String>,
    ipv4_prefix: Slot<i64>,
    ipv6_prefix: Slot<i64>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawChallenge {
    ttl: Slot<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawLimits {
    per_token_rps: Slot<i64>,
    per_token_burst: Slot<i64>,
    per_block_rps: Slot<i64>,
    per_block_burst: Slot<i64>,
    verify_per_ip_per_min: Slot<i64>,
    max_keys: Slot<i64>,
    max_connections: Slot<i64>,
    per_block_in_flight: Slot<i64>,
    max_tunnels: Slot<i64>,
    per_block_tunnels: Slot<i64>,
    ipv6_concurrency_prefix: Slot<i64>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawAdaptive {
    window: Slot<String>,
    cooldown: Slot<String>,
    hysteresis: Slot<f64>,
    source_share: Slot<f64>,
    max_bits: Slot<i64>,
    levels: Slot<Vec<RawLevel>>,
}

/// A route's `adaptive:` block. `max_bits` is only read to reject it with a
/// clear message.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawRouteAdaptive {
    window: Slot<String>,
    cooldown: Slot<String>,
    hysteresis: Slot<f64>,
    source_share: Slot<f64>,
    max_bits: Slot<IgnoredAny>,
    levels: Slot<Vec<RawLevel>>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawLevel {
    bits: Slot<i64>,
    rps: Slot<f64>,
    not_found_per_sec: Slot<f64>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawRoute {
    prefix: Slot<String>,
    action: Slot<String>,
    per_ip_rps: Slot<i64>,
    burst: Slot<i64>,
    adaptive: Slot<RawRouteAdaptive>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawSuspects {
    bits: Slot<i64>,
    lists: Slot<Vec<RawSuspectList>>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawSuspectList {
    name: Slot<String>,
    file: Slot<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawTimeouts {
    header_read: Slot<String>,
    upstream: Slot<String>,
    idle: Slot<String>,
    write_stall: Slot<String>,
    tunnel_idle: Slot<String>,
    upload_min_rate: Slot<i64>,
    upload: Slot<String>,
}

/// Upper bound of every rate and burst setting.
const MAX_RATE: u32 = 1_000_000;
/// Upper bound of `limits.max_keys`.
const MAX_LIMITER_KEYS: usize = 10_000_000;
/// Upper bound of the concurrency limits (`limits.max_connections`, ...).
const MAX_CONCURRENCY: usize = 1_000_000;
/// Most entries of `trusted_proxies`.
const MAX_TRUSTED_PROXIES: usize = 1024;
/// Most entries of `allowlist`.
const MAX_ALLOWLIST: usize = 10_000;
/// Most entries of `routes`.
const MAX_ROUTES: usize = 256;
/// Most entries of a `levels` list.
const MAX_LEVELS: usize = 8;
/// Most entries of `suspects.lists`.
pub(crate) const MAX_SUSPECT_LISTS: usize = 8;
/// Longest name of a list of suspects in characters.
const MAX_SUSPECT_LIST_NAME_LEN: usize = 32;
/// Longest route prefix in bytes.
const MAX_ROUTE_PREFIX_LEN: usize = 1024;
/// Most entries of `path_normalization.strip_prefixes`.
const MAX_STRIP_PREFIXES: usize = 16;
/// Longest `path_normalization.strip_prefixes` entry in bytes.
const MAX_STRIP_PREFIX_LEN: usize = 256;
/// Longest upstream host name in characters.
const MAX_UPSTREAM_HOST_LEN: usize = 253;

/// Inclusive range of a duration key.
type DurationRange = (Duration, Duration);

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// `cookie.ttl`: 1m to 7d.
const COOKIE_TTL_RANGE: DurationRange = (secs(60), secs(7 * 86_400));
/// `challenge.ttl`: 30s to 1h.
const CHALLENGE_TTL_RANGE: DurationRange = (secs(30), secs(3_600));
/// `adaptive.window`: 1s to 300s.
const WINDOW_RANGE: DurationRange = (secs(1), secs(300));
/// `adaptive.cooldown`: 1s to 24h.
const COOLDOWN_RANGE: DurationRange = (secs(1), secs(86_400));
/// `timeouts.header_read`: 1s to 5m.
const HEADER_READ_RANGE: DurationRange = (secs(1), secs(300));
/// `timeouts.upstream`, `timeouts.idle` and `timeouts.write_stall`: 1s to 1h.
const TIMEOUT_RANGE: DurationRange = (secs(1), secs(3_600));
/// `timeouts.tunnel_idle` and `timeouts.upload`: 1s to 24h.
const TUNNEL_IDLE_RANGE: DurationRange = (secs(1), secs(86_400));
/// Upper bound of `timeouts.upload_min_rate` (bytes per second).
const MAX_UPLOAD_MIN_RATE: i64 = 1_000_000_000;

fn invalid(key: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        key: key.into(),
        message: message.into(),
    }
}

fn required(key: &str) -> ConfigError {
    invalid(key, "is required")
}

/// `<parent>.<name>`.
fn child(parent: &str, name: &str) -> String {
    format!("{parent}.{name}")
}

/// `<parent>[<index>]`.
fn item(parent: &str, index: usize) -> String {
    format!("{parent}[{index}]")
}

/// An integer in `min..=max`, converted to the target type.
fn int_in<T: TryFrom<i64>>(key: &str, value: i64, min: i64, max: i64) -> Result<T, ConfigError> {
    if !(min..=max).contains(&value) {
        return Err(invalid(
            key,
            format!("{value} is out of range: expected {min} to {max}"),
        ));
    }
    T::try_from(value).map_err(|_| invalid(key, format!("{value} is out of range")))
}

/// A difficulty: `MIN_BITS..=max_bits`, where `max_bits` is `adaptive.max_bits`.
fn difficulty(key: &str, value: i64, max_bits: u8) -> Result<u8, ConfigError> {
    u8::try_from(value)
        .ok()
        .filter(|bits| (MIN_BITS..=max_bits).contains(bits))
        .ok_or_else(|| {
            invalid(
                key,
                format!(
                    "{value} is out of range: expected {MIN_BITS} to adaptive.max_bits \
                     ({max_bits})"
                ),
            )
        })
}

/// A rate or burst setting: `1..=MAX_RATE`.
fn rate(key: &str, value: i64) -> Result<NonZeroU32, ConfigError> {
    let value: u32 = int_in(key, value, 1, MAX_RATE.into())?;
    NonZeroU32::new(value).ok_or_else(|| invalid(key, "must not be 0"))
}

/// A concurrency limit: `1..=MAX_CONCURRENCY`.
fn concurrency(key: &str, value: i64) -> Result<NonZeroUsize, ConfigError> {
    let max = i64::try_from(MAX_CONCURRENCY).unwrap_or(i64::MAX);
    let value: usize = int_in(key, value, 1, max)?;
    NonZeroUsize::new(value).ok_or_else(|| invalid(key, "must not be 0"))
}

/// A duration string in `min..=max`; with `whole_seconds`, sub-second parts are
/// rejected.
fn duration_in(
    key: &str,
    text: &str,
    (min, max): DurationRange,
    whole_seconds: bool,
) -> Result<Duration, ConfigError> {
    let value = parse_duration(text).map_err(|message| invalid(key, message))?;
    if whole_seconds && value.subsec_nanos() != 0 {
        return Err(invalid(
            key,
            format!("{text} is not a whole number of seconds"),
        ));
    }
    if value < min || value > max {
        return Err(invalid(
            key,
            format!(
                "{text} is out of range: expected {} to {}",
                human(min),
                human(max)
            ),
        ));
    }
    Ok(value)
}

/// An optional duration key; absent gives `default`.
fn duration_or(
    slot: Slot<String>,
    key: &str,
    range: DurationRange,
    whole_seconds: bool,
    default: Duration,
) -> Result<Duration, ConfigError> {
    match slot.value(key)? {
        Some(text) => duration_in(key, &text, range, whole_seconds),
        None => Ok(default),
    }
}

/// Short form of the range bounds used in error messages (`30s`, `5m`, `1h`, `7d`).
fn human(d: Duration) -> String {
    let secs = d.as_secs();
    for (unit, size) in [("d", 86_400u64), ("h", 3_600), ("m", 60)] {
        if secs >= size && secs.is_multiple_of(size) {
            return format!("{}{unit}", secs / size);
        }
    }
    format!("{secs}s")
}

/// A threshold: finite and greater than zero.
fn threshold(key: &str, value: f64) -> Result<f64, ConfigError> {
    if value.is_finite() && value > 0.0 {
        Ok(value)
    } else {
        Err(invalid(
            key,
            format!("{value} must be a finite number above 0"),
        ))
    }
}

/// `0 < hysteresis <= 1` (NaN fails both comparisons).
fn hysteresis(key: &str, value: f64) -> Result<f64, ConfigError> {
    if value > 0.0 && value <= 1.0 {
        Ok(value)
    } else {
        Err(invalid(
            key,
            format!("{value} must be above 0 and at most 1"),
        ))
    }
}

/// `0 < source_share <= 0.5` (NaN fails both comparisons). `null` turns it off,
/// whereas an absent key gives `default`.
fn source_share(
    slot: Slot<f64>,
    key: &str,
    default: Option<f64>,
) -> Result<Option<f64>, ConfigError> {
    match slot {
        Slot::Absent => Ok(default),
        Slot::Null => Ok(None),
        Slot::Value(share) if share > 0.0 && share <= MAX_SOURCE_SHARE => Ok(Some(share)),
        Slot::Value(share) => Err(invalid(
            key,
            format!("{share} must be above 0 and at most {MAX_SOURCE_SHARE}, or null"),
        )),
    }
}

/// `IP:port`, IPv6 in brackets; no host names.
fn socket_addr(key: &str, text: &str) -> Result<SocketAddr, ConfigError> {
    text.parse().map_err(|_| {
        invalid(
            key,
            format!("{text:?} is not IP:port (host names are not accepted; IPv6 goes in brackets)"),
        )
    })
}

/// A list of networks with at most `max` entries.
fn networks(key: &str, list: Vec<String>, max: usize) -> Result<Vec<IpNet>, ConfigError> {
    if list.len() > max {
        return Err(invalid(
            key,
            format!("has {} entries, at most {max} are allowed", list.len()),
        ));
    }
    list.iter()
        .enumerate()
        .map(|(i, text)| parse_net(text).map_err(|message| invalid(item(key, i), message)))
        .collect()
}

/// Validates the `upstream` URL (see `docs/CONFIG.md`).
fn upstream(url: &str) -> Result<Upstream, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or("must be an http:// URL such as http://127.0.0.1:3000")?;
    if scheme.eq_ignore_ascii_case("https") {
        return Err("https:// upstreams are not supported yet; use http://".to_owned());
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return Err("must be an http:// URL such as http://127.0.0.1:3000".to_owned());
    }
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains('@') {
        return Err("must not contain user information".to_owned());
    }
    if authority.contains(['/', '?', '#']) {
        return Err("must not have a path (other than /), a query or a fragment".to_owned());
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (literal, after) = bracketed
            .split_once(']')
            .ok_or("has an unterminated IPv6 literal")?;
        literal
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("[{literal}] is not an IPv6 address"))?;
        (literal, after)
    } else {
        let host_len = authority.find(':').unwrap_or(authority.len());
        let (host, after) = authority
            .split_at_checked(host_len)
            .ok_or("has an invalid host")?;
        let valid = (1..=MAX_UPSTREAM_HOST_LEN).contains(&host.len())
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !valid {
            return Err(format!(
                "host {host:?} must be a DNS name or IPv4 address (1 to 253 characters of \
                 A-Z, a-z, 0-9, '.' and '-') or a bracketed IPv6 address"
            ));
        }
        (host, after)
    };
    let port = match port {
        "" => 80,
        _ => port
            .strip_prefix(':')
            .and_then(|digits| parse_canonical_decimal(digits.as_bytes()))
            .and_then(|n| u16::try_from(n).ok())
            .filter(|&n| n != 0)
            .ok_or_else(|| format!("port {port:?} must be :1 to :65535"))?,
    };
    Ok(Upstream {
        host: host.to_ascii_lowercase(),
        port,
    })
}

/// An RFC 6265 cookie name: 1 to 64 `tchar`s.
fn is_cookie_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// The route prefix rules that do not depend on the action or on other routes.
fn route_prefix_error(prefix: &str) -> Option<&'static str> {
    if !prefix.starts_with('/') {
        Some("must start with /")
    } else if prefix.len() > MAX_ROUTE_PREFIX_LEN {
        Some("must be at most 1024 bytes long")
    } else if !prefix
        .bytes()
        .all(|b| (0x21..=0x7E).contains(&b) && b != b'?' && b != b'#')
    {
        Some("may only contain visible ASCII characters other than ? and #")
    } else if !has_only_complete_escapes(prefix.as_bytes()) {
        Some("has a % that is not followed by two hex digits; write a literal % as %25")
    } else if prefix == "/.powgate" || prefix.starts_with("/.powgate/") {
        Some("is reserved for powgate's own endpoints")
    } else {
        None
    }
}

/// Whether every `%` in `prefix` is followed by two hex digits.
fn has_only_complete_escapes(prefix: &[u8]) -> bool {
    // Every piece after a `%` starts with what that `%` escapes.
    prefix.split(|&b| b == b'%').skip(1).all(|escaped| {
        matches!(escaped, [hi, lo, ..] if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit())
    })
}

/// Whether `earlier`, which is tried first, takes every path spelled with `prefix`
/// under it: a `pass` route when `prefix` starts with its prefix at a segment
/// boundary ([`policy::is_segment_prefix`]: after the `pass` prefix `/a`, the
/// prefix `/a/b` is taken but `/ab` is not), any other route when `prefix` starts
/// with its prefix.
fn takes_spelling(earlier: &Route, prefix: &str) -> bool {
    match earlier.action.kind() {
        ActionKind::Pass => policy::is_segment_prefix(earlier.prefix.as_bytes(), prefix.as_bytes()),
        ActionKind::RateLimit | ActionKind::Challenge => prefix.starts_with(&earlier.prefix),
    }
}

/// The first earlier `ratelimit` or `challenge` route that takes the paths of
/// `route`, with its index (PROTOCOL.md §7.6):
///
/// * for a `ratelimit` or `challenge` `route`, one whose `N1(prefix)` starts
///   `N1(route.prefix)`: every path that `route` matches through
///   `N1(route.prefix)` goes to it; `route` could then still match through
///   `N∞(route.prefix)` only where the two prefixes differ in an escape that `N1`
///   keeps, such as `%25`;
/// * for a `pass` `route`, one that matches the prefix of `route` itself, read as
///   a path ([`policy::lies_under`]). A `pass` route only matches paths that
///   continue its prefix at a segment boundary and are not suspicious, and as the
///   prefix has only complete escapes and is not suspicious either, each normal
///   form of such a path continues the same form of the prefix at a segment
///   boundary (also with a strip prefix removed). Whatever covers a form of the
///   prefix, as a byte-wise prefix or as a bare directory, covers these too.
fn shadowing_route<'a>(route: &Route, earlier: &'a [Route]) -> Option<(usize, &'a Route)> {
    earlier.iter().enumerate().find(|(_, e)| {
        e.action.kind() != ActionKind::Pass
            && match route.action.kind() {
                ActionKind::Pass => policy::lies_under(route.prefix.as_bytes(), e),
                ActionKind::RateLimit | ActionKind::Challenge => {
                    route.normalized_prefix().starts_with(e.normalized_prefix())
                }
            }
    })
}

/// The strip prefix that the normalized or decoded prefix of `route` starts with at
/// a segment boundary, if any, and what follows it (`/` if nothing does).
fn leading_strip_prefix(route: &Route) -> Option<(&[u8], &[u8])> {
    route.strip_prefixes().iter().find_map(|entry| {
        [route.normalized_prefix(), route.decoded_prefix()]
            .into_iter()
            .find(|form| policy::is_segment_prefix(entry, form))
            .map(|form| match &form[entry.len()..] {
                [] => (&entry[..], &b"/"[..]),
                rest => (&entry[..], rest),
            })
    })
}

/// The first earlier `pass` route that some spellings of the paths of `route`, a
/// `ratelimit` or `challenge` route, reach first, with its index and such a
/// spelling. That is a `pass` route with a normal form of its prefix (`N1`, `N∞` or
/// `Nw`) that is a segment prefix of the normalized or decoded prefix of `route`,
/// as it is or behind a strip prefix. The `pass` prefix followed by the rest of
/// that protected form (after a `/` if neither has one at the join) is then a
/// spelling that an upstream may serve as a path of `route`; it counts if the
/// `pass` route matches it (at a segment boundary, and not suspicious) and `route`
/// matches it too.
fn capturing_pass_route<'a>(
    route: &Route,
    earlier: &'a [Route],
) -> Option<(usize, &'a Route, Vec<u8>)> {
    let protected: Vec<Vec<u8>> = [route.normalized_prefix(), route.decoded_prefix()]
        .into_iter()
        .flat_map(|form| {
            std::iter::once(form.to_vec()).chain(
                route
                    .strip_prefixes()
                    .iter()
                    .map(move |entry| [&entry[..], form].concat()),
            )
        })
        .collect();
    earlier
        .iter()
        .enumerate()
        .filter(|(_, e)| e.action.kind() == ActionKind::Pass)
        .find_map(|(j, e)| {
            let raw = e.prefix.as_bytes();
            [
                policy::normalize_path(raw),
                policy::normalize_path_decoded(raw),
                policy::normalize_path_windows(raw),
            ]
            .iter()
            .find_map(|form| {
                protected
                    .iter()
                    .filter(|protected| policy::is_segment_prefix(form, protected))
                    .map(|protected| {
                        let rest = &protected[form.len()..];
                        let join = !raw.ends_with(b"/") && !matches!(rest, [] | [b'/', ..]);
                        [raw, if join { &b"/"[..] } else { b"" }, rest].concat()
                    })
                    .find(|spelling| {
                        policy::is_segment_prefix(raw, spelling)
                            && !policy::is_suspicious_path(spelling)
                            && policy::lies_under(spelling, route)
                    })
            })
            .map(|spelling| (j, e, spelling))
        })
}

/// A normal form for an error message (always ASCII for a valid prefix).
fn shown(normal: &[u8]) -> String {
    format!("{:?}", String::from_utf8_lossy(normal))
}

impl RawConfig {
    fn validate(self) -> Result<Config, ConfigError> {
        let listen = match self.listen.value("listen")? {
            Some(text) => socket_addr("listen", &text)?,
            None => DEFAULT_LISTEN,
        };
        let (upstream, forward_auth) = match (
            self.upstream.value("upstream")?,
            self.forward_auth.value("forward_auth")?,
        ) {
            (Some(url), None) => {
                let upstream = upstream(&url).map_err(|message| invalid("upstream", message))?;
                (Some(upstream), None)
            }
            (None, Some(raw)) => (None, Some(forward_auth(raw)?)),
            (None, None) => {
                return Err(invalid(
                    "upstream",
                    "is required, or forward_auth instead if powgate stands beside a front \
                     proxy that asks it about every request",
                ));
            }
            (Some(_), Some(_)) => {
                return Err(invalid(
                    "forward_auth",
                    "cannot be set together with upstream: powgate either forwards requests to \
                     an application (upstream) or answers the questions of a front proxy \
                     (forward_auth)",
                ));
            }
        };
        let admin_listen = match self.admin_listen.nullable() {
            Some(text) => {
                let addr = socket_addr("admin_listen", &text)?;
                if !addr.ip().is_loopback() {
                    return Err(invalid(
                        "admin_listen",
                        "must be a loopback address (127.0.0.0/8 or ::1): the admin API has \
                         no authentication",
                    ));
                }
                if addr == listen && addr.port() != 0 {
                    return Err(invalid("admin_listen", "must differ from listen"));
                }
                Some(addr)
            }
            None => None,
        };
        let metrics_listen = match self.metrics_listen.nullable() {
            Some(text) => {
                let addr = socket_addr("metrics_listen", &text)?;
                for (key, other) in [("listen", Some(listen)), ("admin_listen", admin_listen)] {
                    if other == Some(addr) && addr.port() != 0 {
                        let message = format!("must differ from {key}");
                        return Err(invalid("metrics_listen", message));
                    }
                }
                Some(addr)
            }
            None => None,
        };
        if let Some(ForwardAuthConfig { listen: addr, .. }) = forward_auth {
            for (key, other) in [
                ("listen", Some(listen)),
                ("admin_listen", admin_listen),
                ("metrics_listen", metrics_listen),
            ] {
                if other == Some(addr) && addr.port() != 0 {
                    let message = format!("must differ from {key}");
                    return Err(invalid("forward_auth.listen", message));
                }
            }
        }
        let trusted_proxies = match self.trusted_proxies.value("trusted_proxies")? {
            Some(list) => networks("trusted_proxies", list, MAX_TRUSTED_PROXIES)?,
            None => default_trusted_proxies(),
        };
        if forward_auth.is_some() && trusted_proxies.is_empty() {
            return Err(invalid(
                "trusted_proxies",
                "must not be empty with forward_auth: powgate only answers the checks of peers \
                 in this list, so nothing could reach the application",
            ));
        }
        let secret_file = self.secret_file.nullable().map(PathBuf::from);
        let mode = match self.mode.value("mode")? {
            Some(text) => text
                .parse::<Mode>()
                .map_err(|e| invalid("mode", e.to_string()))?,
            None => Mode::default(),
        };
        let cookie = cookie(self.cookie)?;
        let challenge = challenge(self.challenge)?;
        if cookie.ttl <= challenge.ttl {
            return Err(invalid(
                "cookie.ttl",
                format!(
                    "must be longer than challenge.ttl ({})",
                    human(challenge.ttl)
                ),
            ));
        }
        let limits = limits(self.limits)?;
        // Beside a front proxy, powgate only sees requests.
        let sees_answers = forward_auth.is_none();
        let adaptive = global_adaptive(self.adaptive, sees_answers)?;
        let path_normalization = path_normalization(self.path_normalization)?;
        let routes = routes(self.routes, &adaptive, &path_normalization, sees_answers)?;
        let allowlist = match self.allowlist.value("allowlist")? {
            Some(list) => networks("allowlist", list, MAX_ALLOWLIST)?,
            None => Vec::new(),
        };
        let suspects = self
            .suspects
            .value("suspects")?
            .map(|raw| suspects(raw, &adaptive))
            .transpose()?;
        let timeouts = timeouts(self.timeouts)?;
        Ok(Config {
            listen,
            upstream,
            forward_auth,
            admin_listen,
            metrics_listen,
            trusted_proxies,
            secret_file,
            mode,
            cookie,
            challenge,
            limits,
            adaptive,
            path_normalization,
            routes,
            allowlist,
            suspects,
            timeouts,
        })
    }
}

fn forward_auth(raw: RawForwardAuth) -> Result<ForwardAuthConfig, ConfigError> {
    let key = "forward_auth.listen";
    let listen = raw.listen.value(key)?.ok_or_else(|| required(key))?;
    let listen = socket_addr(key, &listen)?;
    let key = "forward_auth.proxy";
    let proxy = raw.proxy.value(key)?.ok_or_else(|| required(key))?;
    let proxy = [FrontProxy::Traefik, FrontProxy::Caddy, FrontProxy::Nginx]
        .into_iter()
        .find(|known| known.as_str() == proxy)
        .ok_or_else(|| invalid(key, format!("{proxy:?} must be traefik, caddy or nginx")))?;
    Ok(ForwardAuthConfig { listen, proxy })
}

fn cookie(slot: Slot<RawCookie>) -> Result<CookieConfig, ConfigError> {
    let mut cookie = CookieConfig::default();
    let Some(raw) = slot.value("cookie")? else {
        return Ok(cookie);
    };
    if let Some(name) = raw.name.value("cookie.name")? {
        if !is_cookie_name(&name) {
            return Err(invalid(
                "cookie.name",
                format!(
                    "{name:?} must be 1 to 64 characters, each a letter, a digit or one of \
                     !#$%&'*+-.^_`|~"
                ),
            ));
        }
        cookie.name = name;
    }
    cookie.ttl = duration_or(raw.ttl, "cookie.ttl", COOKIE_TTL_RANGE, true, cookie.ttl)?;
    if let Some(prefix) = raw.ipv4_prefix.value("cookie.ipv4_prefix")? {
        cookie.ipv4_prefix = int_in("cookie.ipv4_prefix", prefix, 8, 32)?;
    }
    if let Some(prefix) = raw.ipv6_prefix.value("cookie.ipv6_prefix")? {
        cookie.ipv6_prefix = int_in("cookie.ipv6_prefix", prefix, 16, 128)?;
    }
    Ok(cookie)
}

fn challenge(slot: Slot<RawChallenge>) -> Result<ChallengeConfig, ConfigError> {
    let mut challenge = ChallengeConfig::default();
    if let Some(raw) = slot.value("challenge")? {
        challenge.ttl = duration_or(
            raw.ttl,
            "challenge.ttl",
            CHALLENGE_TTL_RANGE,
            true,
            challenge.ttl,
        )?;
    }
    Ok(challenge)
}

fn limits(slot: Slot<RawLimits>) -> Result<LimitsConfig, ConfigError> {
    let mut limits = LimitsConfig::default();
    let Some(raw) = slot.value("limits")? else {
        return Ok(limits);
    };
    if let Some(v) = raw.per_token_rps.value("limits.per_token_rps")? {
        limits.per_token_rps = rate("limits.per_token_rps", v)?;
    }
    if let Some(v) = raw.per_token_burst.value("limits.per_token_burst")? {
        limits.per_token_burst = rate("limits.per_token_burst", v)?;
    }
    // `per_block_rps: null` disables the cap; `per_block_burst` must then be absent
    // or null, and must not be null otherwise.
    let block_rps = match raw.per_block_rps {
        Slot::Null => None,
        Slot::Absent => Some(DEFAULT_PER_BLOCK.rps),
        Slot::Value(v) => Some(rate("limits.per_block_rps", v)?),
    };
    limits.per_block = match (block_rps, raw.per_block_burst) {
        (None, Slot::Absent | Slot::Null) => None,
        (None, Slot::Value(_)) => {
            return Err(invalid(
                "limits.per_block_burst",
                "must be absent or null when limits.per_block_rps is null",
            ));
        }
        (Some(_), Slot::Null) => {
            return Err(invalid(
                "limits.per_block_burst",
                "must not be null unless limits.per_block_rps is null",
            ));
        }
        (Some(rps), Slot::Absent) => Some(BlockLimit {
            rps,
            burst: DEFAULT_PER_BLOCK.burst,
        }),
        (Some(rps), Slot::Value(v)) => Some(BlockLimit {
            rps,
            burst: rate("limits.per_block_burst", v)?,
        }),
    };
    if let Some(v) = raw
        .verify_per_ip_per_min
        .value("limits.verify_per_ip_per_min")?
    {
        limits.verify_per_ip_per_min = rate("limits.verify_per_ip_per_min", v)?;
    }
    if let Some(v) = raw.max_keys.value("limits.max_keys")? {
        let max = i64::try_from(MAX_LIMITER_KEYS).unwrap_or(i64::MAX);
        let keys: usize = int_in("limits.max_keys", v, 1, max)?;
        limits.max_keys =
            NonZeroUsize::new(keys).ok_or_else(|| invalid("limits.max_keys", "must not be 0"))?;
    }
    for (slot, key, target) in [
        (
            raw.max_connections,
            "limits.max_connections",
            &mut limits.max_connections,
        ),
        (
            raw.per_block_in_flight,
            "limits.per_block_in_flight",
            &mut limits.per_block_in_flight,
        ),
        (
            raw.max_tunnels,
            "limits.max_tunnels",
            &mut limits.max_tunnels,
        ),
        (
            raw.per_block_tunnels,
            "limits.per_block_tunnels",
            &mut limits.per_block_tunnels,
        ),
    ] {
        if let Some(v) = slot.value(key)? {
            *target = concurrency(key, v)?;
        }
    }
    if let Some(v) = raw
        .ipv6_concurrency_prefix
        .value("limits.ipv6_concurrency_prefix")?
    {
        limits.ipv6_concurrency_prefix = int_in("limits.ipv6_concurrency_prefix", v, 32, 64)?;
    }
    Ok(limits)
}

/// The global `adaptive:` block. Where powgate does not see the answers of the application,
/// the default levels have no `not_found_per_sec`, which would have no effect.
fn global_adaptive(
    slot: Slot<RawAdaptive>,
    sees_answers: bool,
) -> Result<AdaptiveConfig, ConfigError> {
    let mut defaults = AdaptiveConfig::default();
    if !sees_answers {
        for level in &mut defaults.levels {
            level.not_found_per_sec = None;
        }
    }
    let Some(raw) = slot.value("adaptive")? else {
        return Ok(defaults);
    };
    let window = duration_or(
        raw.window,
        "adaptive.window",
        WINDOW_RANGE,
        true,
        defaults.window,
    )?;
    let cooldown = duration_or(
        raw.cooldown,
        "adaptive.cooldown",
        COOLDOWN_RANGE,
        true,
        defaults.cooldown,
    )?;
    let hysteresis = match raw.hysteresis.value("adaptive.hysteresis")? {
        Some(v) => hysteresis("adaptive.hysteresis", v)?,
        None => defaults.hysteresis,
    };
    let source_share = source_share(
        raw.source_share,
        "adaptive.source_share",
        defaults.source_share,
    )?;
    let max_bits = match raw.max_bits.value("adaptive.max_bits")? {
        Some(v) => int_in("adaptive.max_bits", v, MIN_BITS.into(), MAX_BITS.into())?,
        None => defaults.max_bits,
    };
    let levels = match raw.levels.value("adaptive.levels")? {
        Some(raw_levels) => levels("adaptive.levels", raw_levels, max_bits, sees_answers)?,
        None => {
            let highest = defaults.levels.iter().map(|l| l.bits).max().unwrap_or(0);
            if highest > max_bits {
                return Err(invalid(
                    "adaptive.max_bits",
                    format!(
                        "{max_bits} is below the bits of the default levels ({highest}); \
                         set adaptive.levels as well"
                    ),
                ));
            }
            defaults.levels
        }
    };
    Ok(AdaptiveConfig {
        window,
        cooldown,
        hysteresis,
        source_share,
        max_bits,
        levels,
    })
}

/// A route's `adaptive:` block; absent keys inherit the global block.
fn route_adaptive(
    key: &str,
    raw: RawRouteAdaptive,
    global: &AdaptiveConfig,
    sees_answers: bool,
) -> Result<AdaptiveConfig, ConfigError> {
    if !raw.max_bits.is_absent() {
        return Err(invalid(
            child(key, "max_bits"),
            "cannot be set per route; the global adaptive.max_bits applies",
        ));
    }
    let window = duration_or(
        raw.window,
        &child(key, "window"),
        WINDOW_RANGE,
        true,
        global.window,
    )?;
    let cooldown = duration_or(
        raw.cooldown,
        &child(key, "cooldown"),
        COOLDOWN_RANGE,
        true,
        global.cooldown,
    )?;
    let hysteresis = match raw.hysteresis.value(&child(key, "hysteresis"))? {
        Some(v) => hysteresis(&child(key, "hysteresis"), v)?,
        None => global.hysteresis,
    };
    let source_share = source_share(
        raw.source_share,
        &child(key, "source_share"),
        global.source_share,
    )?;
    let levels_key = child(key, "levels");
    let levels = match raw.levels.value(&levels_key)? {
        Some(raw_levels) => levels(&levels_key, raw_levels, global.max_bits, sees_answers)?,
        None => return Err(required(&levels_key)),
    };
    Ok(AdaptiveConfig {
        window,
        cooldown,
        hysteresis,
        source_share,
        max_bits: global.max_bits,
        levels,
    })
}

/// A `levels` list: 1 to 8 entries, `bits` strictly increasing and at most
/// `max_bits`, each with at least one threshold; with an `rps` if powgate does not see the
/// answers of the application, as it never hears of a `404` then.
fn levels(
    key: &str,
    raw: Vec<RawLevel>,
    max_bits: u8,
    sees_answers: bool,
) -> Result<Vec<Level>, ConfigError> {
    if !(1..=MAX_LEVELS).contains(&raw.len()) {
        return Err(invalid(
            key,
            format!("has {} entries, 1 to {MAX_LEVELS} are allowed", raw.len()),
        ));
    }
    let mut levels: Vec<Level> = Vec::with_capacity(raw.len());
    for (i, raw_level) in raw.into_iter().enumerate() {
        let level_key = item(key, i);
        let bits_key = child(&level_key, "bits");
        let bits = raw_level
            .bits
            .value(&bits_key)?
            .ok_or_else(|| required(&bits_key))?;
        let bits = difficulty(&bits_key, bits, max_bits)?;
        if let Some(previous) = levels.last()
            && bits <= previous.bits
        {
            return Err(invalid(
                &bits_key,
                format!(
                    "{bits} must be greater than the bits of the previous level ({})",
                    previous.bits
                ),
            ));
        }
        let rps_key = child(&level_key, "rps");
        let rps = raw_level
            .rps
            .value(&rps_key)?
            .map(|v| threshold(&rps_key, v))
            .transpose()?;
        let nf_key = child(&level_key, "not_found_per_sec");
        let not_found_per_sec = raw_level
            .not_found_per_sec
            .value(&nf_key)?
            .map(|v| threshold(&nf_key, v))
            .transpose()?;
        if rps.is_none() && !sees_answers {
            return Err(invalid(
                &level_key,
                "needs rps: with forward_auth, powgate does not see the answers of the \
                 application, so a level that has only not_found_per_sec could never rise",
            ));
        }
        if rps.is_none() && not_found_per_sec.is_none() {
            return Err(invalid(
                &level_key,
                "needs at least one of rps and not_found_per_sec",
            ));
        }
        levels.push(Level {
            bits,
            rps,
            not_found_per_sec,
        });
    }
    Ok(levels)
}

fn path_normalization(
    slot: Slot<RawPathNormalization>,
) -> Result<PathNormalizationConfig, ConfigError> {
    let mut config = PathNormalizationConfig::default();
    let Some(raw) = slot.value("path_normalization")? else {
        return Ok(config);
    };
    let key = "path_normalization.strip_prefixes";
    if let Some(list) = raw.strip_prefixes.value(key)? {
        if list.len() > MAX_STRIP_PREFIXES {
            return Err(invalid(
                key,
                format!(
                    "has {} entries, at most {MAX_STRIP_PREFIXES} are allowed",
                    list.len()
                ),
            ));
        }
        for (i, entry) in list.iter().enumerate() {
            if let Some(message) = strip_prefix_error(entry) {
                return Err(invalid(item(key, i), format!("{entry:?} {message}")));
            }
        }
        config.strip_prefixes = list;
    }
    Ok(config)
}

/// The rules for an entry of `path_normalization.strip_prefixes`: whole path
/// segments, spelled so that the entry is its own normal form up to letter case.
fn strip_prefix_error(entry: &str) -> Option<&'static str> {
    if !entry.starts_with('/') {
        Some("must start with /")
    } else if entry.len() > MAX_STRIP_PREFIX_LEN {
        Some("must be at most 256 bytes long")
    } else if !entry
        .bytes()
        .all(|b| (0x21..=0x7E).contains(&b) && !b"%\\;?#".contains(&b))
    {
        Some("may only contain visible ASCII characters other than % \\ ; ? and #")
    } else if entry[1..]
        .split('/')
        .any(|segment| matches!(segment, "" | "." | ".."))
    {
        Some(
            "must be one or more path segments, without an empty, . or .. segment and \
             without a trailing /",
        )
    } else {
        None
    }
}

fn routes(
    slot: Slot<Vec<RawRoute>>,
    global: &AdaptiveConfig,
    normalization: &PathNormalizationConfig,
    sees_answers: bool,
) -> Result<Vec<Route>, ConfigError> {
    let Some(raw_routes) = slot.value("routes")? else {
        return Ok(Vec::new());
    };
    if raw_routes.len() > MAX_ROUTES {
        return Err(invalid(
            "routes",
            format!(
                "has {} entries, at most {MAX_ROUTES} are allowed",
                raw_routes.len()
            ),
        ));
    }
    let mut routes: Vec<Route> = Vec::with_capacity(raw_routes.len());
    for (i, raw) in raw_routes.into_iter().enumerate() {
        let key = item("routes", i);
        let prefix_key = child(&key, "prefix");
        let prefix = raw
            .prefix
            .value(&prefix_key)?
            .ok_or_else(|| required(&prefix_key))?;
        if let Some(message) = route_prefix_error(&prefix) {
            return Err(invalid(&prefix_key, format!("{prefix:?} {message}")));
        }
        if let Some((j, earlier)) = routes
            .iter()
            .enumerate()
            .find(|(_, earlier)| takes_spelling(earlier, &prefix))
        {
            return Err(invalid(
                &prefix_key,
                format!(
                    "{prefix:?} starts with the prefix {:?} of routes[{j}], which is tried \
                     first and takes the paths under it; list the more specific route first",
                    earlier.prefix
                ),
            ));
        }
        let action_key = child(&key, "action");
        let action = raw
            .action
            .value(&action_key)?
            .ok_or_else(|| required(&action_key))?;
        let rps_key = child(&key, "per_ip_rps");
        let burst_key = child(&key, "burst");
        let adaptive_key = child(&key, "adaptive");
        let per_ip_rps = raw.per_ip_rps.value(&rps_key)?;
        let burst = raw.burst.value(&burst_key)?;
        let adaptive = raw.adaptive.value(&adaptive_key)?;
        let only_with = |present: bool, key: &str, action: &str| {
            if present {
                Err(invalid(
                    key,
                    format!("is only allowed with action {action}"),
                ))
            } else {
                Ok(())
            }
        };
        let action = match action.as_str() {
            "pass" => {
                only_with(per_ip_rps.is_some(), &rps_key, "ratelimit")?;
                only_with(burst.is_some(), &burst_key, "ratelimit")?;
                only_with(adaptive.is_some(), &adaptive_key, "challenge")?;
                RouteAction::Pass
            }
            "ratelimit" => {
                let per_ip_rps = rate(
                    &rps_key,
                    per_ip_rps
                        .ok_or_else(|| invalid(&rps_key, "is required with action ratelimit"))?,
                )?;
                let burst = match burst {
                    Some(v) => rate(&burst_key, v)?,
                    // 2 x per_ip_rps, kept within the documented range of `burst`.
                    None => per_ip_rps
                        .saturating_mul(const { nonzero(2) })
                        .min(const { nonzero(MAX_RATE) }),
                };
                only_with(adaptive.is_some(), &adaptive_key, "challenge")?;
                RouteAction::RateLimit { per_ip_rps, burst }
            }
            "challenge" => {
                only_with(per_ip_rps.is_some(), &rps_key, "ratelimit")?;
                only_with(burst.is_some(), &burst_key, "ratelimit")?;
                let adaptive = adaptive
                    .map(|raw| route_adaptive(&adaptive_key, raw, global, sees_answers))
                    .transpose()?;
                RouteAction::Challenge { adaptive }
            }
            other => {
                return Err(invalid(
                    &action_key,
                    format!("{other:?} must be pass, ratelimit or challenge"),
                ));
            }
        };
        let route = Route::new(prefix, action).with_strip_prefixes(&normalization.strip_prefixes);
        let prefix = &route.prefix;
        let protects = route.action.kind() != ActionKind::Pass;
        if !protects && policy::is_suspicious_path(prefix.as_bytes()) {
            return Err(invalid(
                &prefix_key,
                format!(
                    "{prefix:?} is a suspicious path (a dot-segment, a backslash, or an escape \
                     such as %2f, %25 or %c0 that an upstream may resolve elsewhere; \
                     PROTOCOL.md §7.6), and a pass prefix must be a plain spelling"
                ),
            ));
        }
        if protects && let Some((entry, stripped)) = leading_strip_prefix(&route) {
            return Err(invalid(
                &prefix_key,
                format!(
                    "{prefix:?} starts with {}, an entry of path_normalization.strip_prefixes, \
                     which ratelimit and challenge routes already look behind; write the prefix \
                     without it, as {}",
                    shown(entry),
                    shown(stripped),
                ),
            ));
        }
        if let Some((j, earlier)) = shadowing_route(&route, &routes) {
            let kind = match earlier.action.kind() {
                ActionKind::RateLimit => "ratelimit",
                _ => "challenge",
            };
            let message = if protects {
                format!(
                    "{prefix:?} normalizes to {}, which starts with {}, the normal form of the \
                     prefix {:?} of routes[{j}]: that {kind} route is tried first and takes \
                     every path whose normal form starts with {}; list the more specific route \
                     first",
                    shown(route.normalized_prefix()),
                    shown(earlier.normalized_prefix()),
                    earlier.prefix,
                    shown(earlier.normalized_prefix()),
                )
            } else {
                format!(
                    "{prefix:?} lies under the prefix {:?} of routes[{j}]: that {kind} route is \
                     tried first and matches this prefix and every path under it, in one of \
                     their normal forms (PROTOCOL.md §7.6), so this pass route could never \
                     match; list the more specific route first",
                    earlier.prefix,
                )
            };
            return Err(invalid(&prefix_key, message));
        }
        if protects && let Some((j, earlier, spelling)) = capturing_pass_route(&route, &routes) {
            return Err(invalid(
                &prefix_key,
                format!(
                    "{prefix:?} lies under the prefix {:?} of the pass route routes[{j}] in \
                     another spelling: {} matches routes[{j}], which is tried first and forwards \
                     it unchecked, although it is a path of routes[{i}]; list routes[{i}] before \
                     routes[{j}]",
                    earlier.prefix,
                    shown(&spelling),
                ),
            ));
        }
        routes.push(route);
    }
    Ok(routes)
}

/// The `suspects:` block. `adaptive` is the global engine, which has the default and the upper
/// bound of `bits`.
fn suspects(raw: RawSuspects, adaptive: &AdaptiveConfig) -> Result<SuspectsConfig, ConfigError> {
    let key = "suspects.bits";
    let bits = match raw.bits.value(key)? {
        Some(bits) => difficulty(key, bits, adaptive.max_bits)?,
        // There is always a first level.
        None => adaptive.levels.first().map_or(MIN_BITS, |level| level.bits),
    };
    let key = "suspects.lists";
    let raw_lists = raw.lists.value(key)?.ok_or_else(|| required(key))?;
    if !(1..=MAX_SUSPECT_LISTS).contains(&raw_lists.len()) {
        return Err(invalid(
            key,
            format!(
                "has {} entries, 1 to {MAX_SUSPECT_LISTS} are allowed",
                raw_lists.len()
            ),
        ));
    }
    let mut lists: Vec<SuspectListConfig> = Vec::with_capacity(raw_lists.len());
    for (i, raw_list) in raw_lists.into_iter().enumerate() {
        let list_key = item(key, i);
        let name_key = child(&list_key, "name");
        let name = raw_list
            .name
            .value(&name_key)?
            .ok_or_else(|| required(&name_key))?;
        if !is_suspect_list_name(&name) {
            return Err(invalid(
                &name_key,
                format!(
                    "{name:?} must be 1 to {MAX_SUSPECT_LIST_NAME_LEN} characters, each one of \
                     a-z, 0-9, _ and -"
                ),
            ));
        }
        if let Some(j) = lists.iter().position(|earlier| earlier.name == name) {
            return Err(invalid(
                &name_key,
                format!("{name:?} is already the name of {}", item(key, j)),
            ));
        }
        let file_key = child(&list_key, "file");
        let file = raw_list
            .file
            .value(&file_key)?
            .ok_or_else(|| required(&file_key))?;
        if file.is_empty() {
            return Err(invalid(&file_key, "must not be empty"));
        }
        let file = PathBuf::from(file);
        lists.push(SuspectListConfig { name, file });
    }
    Ok(SuspectsConfig { bits, lists })
}

/// The name goes into the log and into a label of `/metrics`, so it is a plain word.
fn is_suspect_list_name(name: &str) -> bool {
    (1..=MAX_SUSPECT_LIST_NAME_LEN).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn timeouts(slot: Slot<RawTimeouts>) -> Result<TimeoutsConfig, ConfigError> {
    let mut timeouts = TimeoutsConfig::default();
    if let Some(raw) = slot.value("timeouts")? {
        timeouts.header_read = duration_or(
            raw.header_read,
            "timeouts.header_read",
            HEADER_READ_RANGE,
            false,
            timeouts.header_read,
        )?;
        timeouts.upstream = duration_or(
            raw.upstream,
            "timeouts.upstream",
            TIMEOUT_RANGE,
            false,
            timeouts.upstream,
        )?;
        timeouts.idle = duration_or(
            raw.idle,
            "timeouts.idle",
            TIMEOUT_RANGE,
            false,
            timeouts.idle,
        )?;
        timeouts.write_stall = duration_or(
            raw.write_stall,
            "timeouts.write_stall",
            TIMEOUT_RANGE,
            false,
            timeouts.write_stall,
        )?;
        timeouts.tunnel_idle = duration_or(
            raw.tunnel_idle,
            "timeouts.tunnel_idle",
            TUNNEL_IDLE_RANGE,
            false,
            timeouts.tunnel_idle,
        )?;
        // `null` disables the minimum rate; absent keeps the default.
        timeouts.upload_min_rate = match raw.upload_min_rate {
            Slot::Absent => timeouts.upload_min_rate,
            Slot::Null => None,
            Slot::Value(v) => {
                let key = "timeouts.upload_min_rate";
                let rate: u64 = int_in(key, v, 1, MAX_UPLOAD_MIN_RATE)?;
                Some(NonZeroU64::new(rate).ok_or_else(|| invalid(key, "must not be 0"))?)
            }
        };
        // Absent or `null`: no total deadline.
        timeouts.upload = match raw.upload {
            Slot::Absent | Slot::Null => None,
            Slot::Value(text) => Some(duration_in(
                "timeouts.upload",
                &text,
                TUNNEL_IDLE_RANGE,
                false,
            )?),
        };
    }
    Ok(timeouts)
}

/// Errors from loading or validating the configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A file could not be read.
    #[error("cannot read {}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The document is not valid YAML or does not match the schema (unknown or
    /// duplicate key, wrong type). The message includes the location.
    #[error("invalid YAML: {0}")]
    Yaml(String),
    /// A value breaks a validation rule.
    #[error("{key}: {message}")]
    Invalid {
        /// Key path, for example `adaptive.levels[1].bits`.
        key: String,
        /// What is wrong.
        message: String,
    },
    /// The secret is unusable (too short, unreadable environment value, RNG failure).
    #[error("secret: {0}")]
    Secret(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_config_md() {
        let c = CookieConfig::default();
        assert_eq!(c.name, "powgate");
        assert_eq!(c.ttl, Duration::from_secs(1800));
        assert_eq!((c.ipv4_prefix, c.ipv6_prefix), (24, 64));
        assert_eq!(ChallengeConfig::default().ttl, Duration::from_secs(300));
        let l = LimitsConfig::default();
        assert_eq!(
            (
                l.per_token_rps.get(),
                l.per_token_burst.get(),
                l.verify_per_ip_per_min.get(),
                l.max_keys.get()
            ),
            (50, 200, 300, 100_000)
        );
        let block = l.per_block.unwrap();
        assert_eq!((block.rps.get(), block.burst.get()), (300, 600));
        let a = AdaptiveConfig::default();
        assert_eq!(a.window, Duration::from_secs(10));
        assert_eq!(a.cooldown, Duration::from_secs(300));
        assert_eq!(a.hysteresis, 0.7);
        assert_eq!(a.source_share, Some(0.25));
        assert_eq!(a.max_bits, 22);
        assert_eq!(
            a.levels.iter().map(|l| l.bits).collect::<Vec<_>>(),
            vec![16, 20]
        );
        let t = TimeoutsConfig::default();
        assert_eq!(
            (t.header_read, t.upstream, t.idle),
            (
                Duration::from_secs(10),
                Duration::from_secs(60),
                Duration::from_secs(300)
            )
        );
        assert_eq!(
            (t.write_stall, t.tunnel_idle),
            (Duration::from_secs(30), Duration::from_secs(600))
        );
        assert_eq!(
            (
                l.max_connections.get(),
                l.per_block_in_flight.get(),
                l.max_tunnels.get(),
                l.per_block_tunnels.get()
            ),
            (4096, 256, 1024, 256)
        );
        assert_eq!(l.ipv6_concurrency_prefix, 48);
        assert_eq!(t.upload_min_rate.map(NonZeroU64::get), Some(1024));
        assert_eq!(t.upload, None);
        assert_eq!(DEFAULT_LISTEN.to_string(), "127.0.0.1:8080");
        assert_eq!(
            default_trusted_proxies()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["127.0.0.1/32", "::1/128"]
        );
        assert_eq!(Mode::default(), Mode::Auto);
    }

    #[test]
    fn secret_debug_is_redacted_and_length_checked() {
        let s = Secret::from_bytes(b"0123456789abcdef0123456789abcdef".to_vec()).unwrap();
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("0123"), "{dbg}");
        assert!(dbg.contains("32 bytes"), "{dbg}");
        assert!(Secret::from_bytes(vec![b'x'; 31]).is_err());
    }

    #[test]
    fn upstream_authority_brackets_ipv6() {
        let v4 = Upstream {
            host: "127.0.0.1".into(),
            port: 3000,
        };
        let v6 = Upstream {
            host: "::1".into(),
            port: 80,
        };
        assert_eq!(v4.authority(), "127.0.0.1:3000");
        assert_eq!(v6.authority(), "[::1]:80");
    }

    #[test]
    fn action_kind() {
        assert_eq!(RouteAction::Pass.kind(), ActionKind::Pass);
        assert_eq!(
            RouteAction::Challenge { adaptive: None }.kind(),
            ActionKind::Challenge
        );
    }

    #[test]
    fn shared_types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Config>();
        assert_send_sync::<Secret>();
        assert_send_sync::<LoadedSecret>();
    }

    // -----------------------------------------------------------------------
    // Parsing and validation
    // -----------------------------------------------------------------------

    use crate::adaptive::Engine;
    use proptest::prelude::*;

    const UPSTREAM: &str = "upstream: http://127.0.0.1:3000\n";

    /// A minimal valid document followed by `extra`.
    fn with(extra: &str) -> String {
        format!("{UPSTREAM}{extra}")
    }

    #[track_caller]
    fn parse(yaml: &str) -> Config {
        Config::from_yaml_str(yaml).unwrap_or_else(|e| panic!("{yaml:?}: {e}"))
    }

    /// Asserts that `yaml` fails validation with an error at `key`.
    #[track_caller]
    fn rejects(yaml: &str, key: &str) {
        match Config::from_yaml_str(yaml) {
            Err(ConfigError::Invalid { key: got, message }) => {
                assert_eq!(got, key, "{yaml:?}: {message}");
                assert!(!message.is_empty());
            }
            other => panic!("{yaml:?}: expected an error at {key}, got {other:?}"),
        }
    }

    /// Asserts that the YAML / schema layer rejects `yaml` with a message
    /// containing `needle`.
    #[track_caller]
    fn rejects_yaml(yaml: &str, needle: &str) {
        match Config::from_yaml_str(yaml) {
            Err(ConfigError::Yaml(message)) => {
                assert!(message.contains(needle), "{yaml:?}: {message}");
                assert!(message.contains("line"), "location missing: {message}");
            }
            other => panic!("{yaml:?}: expected a YAML error, got {other:?}"),
        }
    }

    fn nz(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).unwrap()
    }

    #[test]
    fn example_file_parses() {
        let config = parse(include_str!("../config.example.yaml"));
        assert_eq!(config.listen, DEFAULT_LISTEN);
        assert_eq!(
            config.upstream,
            Some(Upstream {
                host: "127.0.0.1".into(),
                port: 3000
            })
        );
        assert_eq!(config.forward_auth, None);
        assert_eq!(config.admin_listen, Some("127.0.0.1:9090".parse().unwrap()));
        assert_eq!(config.metrics_listen, None);
        assert_eq!(config.trusted_proxies, default_trusted_proxies());
        assert_eq!(
            config.secret_file,
            Some(PathBuf::from("/etc/powgate/secret"))
        );
        assert_eq!(config.mode, Mode::Auto);
        // The example shows every default.
        assert_eq!(config.cookie, CookieConfig::default());
        assert_eq!(config.challenge, ChallengeConfig::default());
        assert_eq!(config.limits, LimitsConfig::default());
        assert_eq!(config.adaptive, AdaptiveConfig::default());
        assert_eq!(config.timeouts, TimeoutsConfig::default());
        assert_eq!(
            config.path_normalization,
            PathNormalizationConfig::default()
        );
        assert!(config.allowlist.is_empty());
        assert_eq!(config.suspects, None);
        let search_engine = AdaptiveConfig {
            levels: vec![Level {
                bits: 16,
                rps: Some(30.0),
                not_found_per_sec: None,
            }],
            ..AdaptiveConfig::default()
        };
        assert_eq!(
            config.routes,
            vec![
                Route::new(
                    "/api/",
                    RouteAction::RateLimit {
                        per_ip_rps: nz(20),
                        burst: nz(40)
                    }
                ),
                Route::new("/webhooks/", RouteAction::Pass),
                Route::new(
                    "/search",
                    RouteAction::Challenge {
                        adaptive: Some(search_engine)
                    }
                ),
            ]
        );
    }

    #[test]
    fn minimal_document_uses_defaults() {
        let config = parse(UPSTREAM);
        assert_eq!(config.listen, DEFAULT_LISTEN);
        assert_eq!(config.admin_listen, None);
        assert_eq!(config.metrics_listen, None);
        assert_eq!(config.trusted_proxies, default_trusted_proxies());
        assert_eq!(config.secret_file, None);
        assert_eq!(config.mode, Mode::Auto);
        assert_eq!(config.cookie, CookieConfig::default());
        assert_eq!(config.challenge, ChallengeConfig::default());
        assert_eq!(config.limits, LimitsConfig::default());
        assert_eq!(config.adaptive, AdaptiveConfig::default());
        assert_eq!(
            config.path_normalization,
            PathNormalizationConfig::default()
        );
        assert!(config.routes.is_empty());
        assert!(config.allowlist.is_empty());
        assert_eq!(config.suspects, None);
        assert_eq!(config.timeouts, TimeoutsConfig::default());
        // Empty blocks are the same as absent ones.
        let empty_blocks =
            with("cookie: {}\nchallenge: {}\nlimits: {}\nadaptive: {}\ntimeouts: {}\n");
        assert_eq!(parse(&empty_blocks), config);
    }

    #[test]
    fn upstream_is_required_and_the_top_level_is_a_mapping() {
        rejects("", "upstream");
        rejects("# only a comment\n", "upstream");
        rejects("listen: 127.0.0.1:8080\n", "upstream");
        rejects("upstream: ~\n", "upstream");
        rejects_yaml("- upstream\n", "mapping");
        rejects_yaml("just a string\n", "mapping");
        rejects_yaml(&format!("{UPSTREAM}---\n{UPSTREAM}"), "multiple");
    }

    #[test]
    fn unknown_keys_are_rejected_at_every_level() {
        let route_engine = "{levels: [{bits: 16, rps: 1}]";
        for extra in [
            "nope: 1".to_owned(),
            "cookie: {nmae: x}".to_owned(),
            "challenge: {tll: 5m}".to_owned(),
            "limits: {per_token: 5}".to_owned(),
            "adaptive: {windw: 10s}".to_owned(),
            "adaptive: {levels: [{bits: 16, rsp: 5}]}".to_owned(),
            "routes: [{prefix: /a, action: pass, extra: 1}]".to_owned(),
            format!(
                "routes: [{{prefix: /a, action: challenge, adaptive: {route_engine}, x: 1}}}}]"
            ),
            "routes: [{prefix: /a, action: challenge, adaptive: {levels: [{bits: 16, x: 1}]}}]"
                .to_owned(),
            "suspects: {list: []}".to_owned(),
            "suspects: {lists: [{name: a, file: b, url: c}]}".to_owned(),
            "timeouts: {idl: 5m}".to_owned(),
        ] {
            rejects_yaml(&with(&extra), "unknown field");
        }
    }

    #[test]
    fn duplicate_keys_are_rejected() {
        rejects_yaml(&format!("{UPSTREAM}{UPSTREAM}"), "duplicate");
        rejects_yaml(&with("cookie:\n  ttl: 30m\n  ttl: 40m\n"), "duplicate");
        rejects_yaml(
            &with("routes: [{prefix: /a, prefix: /b, action: pass}]"),
            "duplicate",
        );
        rejects_yaml(
            &with("adaptive: {levels: [{bits: 16, rps: 1, rps: 2}]}"),
            "duplicate",
        );
    }

    #[test]
    fn merge_keys_and_application_tags_are_rejected() {
        rejects_yaml(&with("cookie:\n  <<: {ttl: 30m}\n"), "merge");
        rejects_yaml(&with("mode: !secret auto\n"), "tag");
        // Standard tags, anchors and aliases are plain YAML 1.2.
        assert_eq!(parse(&with("mode: !!str always\n")).mode, Mode::Always);
        let timeouts = parse(&with("timeouts: {upstream: &t 30s, idle: *t}\n")).timeouts;
        assert_eq!(timeouts.idle, Duration::from_secs(30));
    }

    #[test]
    fn null_is_only_accepted_where_documented() {
        for extra in ["admin_listen: ~", "admin_listen: null", "admin_listen:"] {
            assert_eq!(parse(&with(extra)).admin_listen, None, "{extra}");
            let extra = extra.replace("admin", "metrics");
            assert_eq!(parse(&with(&extra)).metrics_listen, None, "{extra}");
        }
        assert_eq!(parse(&with("secret_file: ~")).secret_file, None);
        assert_eq!(
            parse(&with("limits: {per_block_rps: ~}")).limits.per_block,
            None
        );
        for null in ["~", "null", ""] {
            let config = parse(&with(&format!("adaptive:\n  source_share: {null}\n")));
            assert_eq!(config.adaptive.source_share, None, "{null:?}");
        }
        for (extra, key) in [
            ("listen: ~", "listen"),
            ("trusted_proxies: ~", "trusted_proxies"),
            ("mode:", "mode"),
            ("cookie:", "cookie"),
            ("challenge: ~", "challenge"),
            ("limits: ~", "limits"),
            ("adaptive: ~", "adaptive"),
            ("routes:", "routes"),
            ("allowlist: ~", "allowlist"),
            ("suspects:", "suspects"),
            ("suspects: {lists: ~}", "suspects.lists"),
            (
                "suspects: {bits: ~, lists: [{name: a, file: b}]}",
                "suspects.bits",
            ),
            (
                "suspects: {lists: [{name: ~, file: b}]}",
                "suspects.lists[0].name",
            ),
            (
                "suspects: {lists: [{name: a, file: ~}]}",
                "suspects.lists[0].file",
            ),
            ("timeouts: ~", "timeouts"),
            ("cookie: {name: ~}", "cookie.name"),
            ("cookie: {ttl: ~}", "cookie.ttl"),
            ("cookie: {ipv4_prefix: ~}", "cookie.ipv4_prefix"),
            ("challenge: {ttl: ~}", "challenge.ttl"),
            ("limits: {per_token_rps: ~}", "limits.per_token_rps"),
            ("limits: {max_keys: ~}", "limits.max_keys"),
            ("limits: {max_connections: ~}", "limits.max_connections"),
            (
                "limits: {per_block_in_flight: ~}",
                "limits.per_block_in_flight",
            ),
            ("limits: {max_tunnels: ~}", "limits.max_tunnels"),
            ("limits: {per_block_tunnels: ~}", "limits.per_block_tunnels"),
            (
                "limits: {ipv6_concurrency_prefix: ~}",
                "limits.ipv6_concurrency_prefix",
            ),
            ("adaptive: {hysteresis: ~}", "adaptive.hysteresis"),
            ("adaptive: {levels: ~}", "adaptive.levels"),
            (
                "adaptive: {levels: [{bits: 16, rps: ~}]}",
                "adaptive.levels[0].rps",
            ),
            (
                "adaptive: {levels: [{bits: 16, rps: 1, not_found_per_sec: ~}]}",
                "adaptive.levels[0].not_found_per_sec",
            ),
            (
                "routes: [{prefix: /a, action: pass, per_ip_rps: ~}]",
                "routes[0].per_ip_rps",
            ),
            (
                "routes: [{prefix: /a, action: challenge, adaptive: ~}]",
                "routes[0].adaptive",
            ),
            ("routes: [{prefix: ~, action: pass}]", "routes[0].prefix"),
            ("timeouts: {idle: ~}", "timeouts.idle"),
            ("timeouts: {write_stall: ~}", "timeouts.write_stall"),
            ("timeouts: {tunnel_idle: ~}", "timeouts.tunnel_idle"),
        ] {
            rejects(&with(extra), key);
        }
    }

    #[test]
    fn duration_grammar() {
        for (text, expected) in [
            ("1ms", Duration::from_millis(1)),
            ("1500ms", Duration::from_millis(1500)),
            ("90s", Duration::from_secs(90)),
            ("30m", Duration::from_secs(1800)),
            ("1h", Duration::from_secs(3600)),
            ("7d", Duration::from_secs(7 * 86_400)),
            ("0s", Duration::ZERO),
            ("007s", Duration::from_secs(7)),
            ("999999999d", Duration::from_secs(999_999_999 * 86_400)),
        ] {
            assert_eq!(parse_duration(text), Ok(expected), "{text}");
        }
        for text in [
            "",
            "s",
            "5",
            "1h30m",
            "1.5s",
            "-1s",
            "+1s",
            " 5s",
            "5s ",
            "5 s",
            "5S",
            "5sec",
            "5mss",
            "1234567890s",
            "\u{663}s",
            "5\u{2009}s",
            "0x10s",
            "1e3s",
        ] {
            assert!(parse_duration(text).is_err(), "{text:?}");
        }
        // A bare YAML number is rejected: a unit is always required.
        rejects(&with("cookie: {ttl: 1800}"), "cookie.ttl");
        rejects(&with("timeouts: {idle: 300}"), "timeouts.idle");
    }

    #[test]
    fn whole_second_keys_reject_fractions() {
        rejects(&with("cookie: {ttl: 1800500ms}"), "cookie.ttl");
        rejects(&with("challenge: {ttl: 30001ms}"), "challenge.ttl");
        rejects(&with("adaptive: {window: 1500ms}"), "adaptive.window");
        rejects(&with("adaptive: {cooldown: 2500ms}"), "adaptive.cooldown");
        let routed = "routes: [{prefix: /a, action: challenge, adaptive: \
                      {window: 1500ms, levels: [{bits: 16, rps: 1}]}}]";
        rejects(&with(routed), "routes[0].adaptive.window");
        // A whole number of seconds written in milliseconds is fine.
        assert_eq!(
            parse(&with("cookie: {ttl: 1800000ms}")).cookie.ttl,
            Duration::from_secs(1800)
        );
        // Timeouts are not whole-second keys.
        assert_eq!(
            parse(&with("timeouts: {header_read: 1500ms}"))
                .timeouts
                .header_read,
            Duration::from_millis(1500)
        );
    }

    #[test]
    fn ranges_reject_values_just_outside() {
        for (extra, key) in [
            ("cookie: {ttl: 59s}\nchallenge: {ttl: 30s}", "cookie.ttl"),
            ("cookie: {ttl: 604801s}", "cookie.ttl"),
            ("challenge: {ttl: 29s}", "challenge.ttl"),
            (
                "challenge: {ttl: 3601s}\ncookie: {ttl: 2h}",
                "challenge.ttl",
            ),
            ("cookie: {ipv4_prefix: 7}", "cookie.ipv4_prefix"),
            ("cookie: {ipv4_prefix: 33}", "cookie.ipv4_prefix"),
            ("cookie: {ipv4_prefix: -24}", "cookie.ipv4_prefix"),
            ("cookie: {ipv6_prefix: 15}", "cookie.ipv6_prefix"),
            ("cookie: {ipv6_prefix: 129}", "cookie.ipv6_prefix"),
            ("limits: {per_token_rps: 0}", "limits.per_token_rps"),
            ("limits: {per_token_rps: 1000001}", "limits.per_token_rps"),
            ("limits: {per_token_burst: 0}", "limits.per_token_burst"),
            (
                "limits: {per_token_burst: 1000001}",
                "limits.per_token_burst",
            ),
            ("limits: {per_block_rps: 0}", "limits.per_block_rps"),
            ("limits: {per_block_rps: 1000001}", "limits.per_block_rps"),
            ("limits: {per_block_burst: 0}", "limits.per_block_burst"),
            (
                "limits: {per_block_burst: 1000001}",
                "limits.per_block_burst",
            ),
            (
                "limits: {verify_per_ip_per_min: 0}",
                "limits.verify_per_ip_per_min",
            ),
            (
                "limits: {verify_per_ip_per_min: 1000001}",
                "limits.verify_per_ip_per_min",
            ),
            ("limits: {max_keys: 0}", "limits.max_keys"),
            ("limits: {max_keys: 10000001}", "limits.max_keys"),
            ("limits: {max_keys: -1}", "limits.max_keys"),
            ("limits: {max_connections: 0}", "limits.max_connections"),
            (
                "limits: {max_connections: 1000001}",
                "limits.max_connections",
            ),
            (
                "limits: {per_block_in_flight: 0}",
                "limits.per_block_in_flight",
            ),
            (
                "limits: {per_block_in_flight: 1000001}",
                "limits.per_block_in_flight",
            ),
            ("limits: {max_tunnels: 0}", "limits.max_tunnels"),
            ("limits: {max_tunnels: 1000001}", "limits.max_tunnels"),
            (
                "limits: {per_block_tunnels: -1}",
                "limits.per_block_tunnels",
            ),
            (
                "limits: {per_block_tunnels: 1000001}",
                "limits.per_block_tunnels",
            ),
            ("adaptive: {window: 0s}", "adaptive.window"),
            ("adaptive: {window: 301s}", "adaptive.window"),
            ("adaptive: {cooldown: 0s}", "adaptive.cooldown"),
            ("adaptive: {cooldown: 86401s}", "adaptive.cooldown"),
            ("adaptive: {hysteresis: 0}", "adaptive.hysteresis"),
            ("adaptive: {hysteresis: -0.5}", "adaptive.hysteresis"),
            ("adaptive: {hysteresis: 1.01}", "adaptive.hysteresis"),
            ("adaptive: {hysteresis: .nan}", "adaptive.hysteresis"),
            ("adaptive: {hysteresis: .inf}", "adaptive.hysteresis"),
            ("adaptive: {source_share: 0}", "adaptive.source_share"),
            ("adaptive: {source_share: -0.25}", "adaptive.source_share"),
            ("adaptive: {source_share: 0.501}", "adaptive.source_share"),
            ("adaptive: {source_share: 25}", "adaptive.source_share"),
            ("adaptive: {source_share: .nan}", "adaptive.source_share"),
            ("adaptive: {source_share: .inf}", "adaptive.source_share"),
            ("adaptive: {max_bits: 7}", "adaptive.max_bits"),
            ("adaptive: {max_bits: 33}", "adaptive.max_bits"),
            (
                "suspects: {bits: 7, lists: [{name: a, file: b}]}",
                "suspects.bits",
            ),
            (
                "suspects: {bits: 23, lists: [{name: a, file: b}]}",
                "suspects.bits",
            ),
            (
                "suspects: {bits: 272, lists: [{name: a, file: b}]}",
                "suspects.bits",
            ),
            ("timeouts: {header_read: 999ms}", "timeouts.header_read"),
            ("timeouts: {header_read: 301s}", "timeouts.header_read"),
            ("timeouts: {upstream: 0s}", "timeouts.upstream"),
            ("timeouts: {upstream: 3601s}", "timeouts.upstream"),
            ("timeouts: {idle: 999ms}", "timeouts.idle"),
            ("timeouts: {idle: 61m}", "timeouts.idle"),
            ("timeouts: {write_stall: 999ms}", "timeouts.write_stall"),
            ("timeouts: {write_stall: 3601s}", "timeouts.write_stall"),
            ("timeouts: {tunnel_idle: 999ms}", "timeouts.tunnel_idle"),
            ("timeouts: {tunnel_idle: 86401s}", "timeouts.tunnel_idle"),
            ("timeouts: {tunnel_idle: 600}", "timeouts.tunnel_idle"),
            (
                "limits: {ipv6_concurrency_prefix: 31}",
                "limits.ipv6_concurrency_prefix",
            ),
            (
                "limits: {ipv6_concurrency_prefix: 65}",
                "limits.ipv6_concurrency_prefix",
            ),
            ("timeouts: {upload_min_rate: 0}", "timeouts.upload_min_rate"),
            (
                "timeouts: {upload_min_rate: 1000000001}",
                "timeouts.upload_min_rate",
            ),
            ("timeouts: {upload: 999ms}", "timeouts.upload"),
            ("timeouts: {upload: 86401s}", "timeouts.upload"),
        ] {
            rejects(&with(extra), key);
        }
    }

    #[test]
    fn ranges_accept_their_bounds() {
        let c = parse(&with(
            "cookie: {ttl: 1m, ipv4_prefix: 8, ipv6_prefix: 16}\nchallenge: {ttl: 30s}",
        ));
        assert_eq!(
            (c.cookie.ttl, c.challenge.ttl),
            (Duration::from_secs(60), Duration::from_secs(30))
        );
        assert_eq!((c.cookie.ipv4_prefix, c.cookie.ipv6_prefix), (8, 16));
        let c = parse(&with(
            "cookie: {ttl: 7d, ipv4_prefix: 32, ipv6_prefix: 128}\nchallenge: {ttl: 1h}",
        ));
        assert_eq!(c.cookie.ttl, Duration::from_secs(7 * 86_400));
        assert_eq!(c.challenge.ttl, Duration::from_secs(3600));
        assert_eq!((c.cookie.ipv4_prefix, c.cookie.ipv6_prefix), (32, 128));

        let l = parse(&with(
            "limits: {per_token_rps: 1, per_token_burst: 1000000, per_block_rps: 1, \
             per_block_burst: 1000000, verify_per_ip_per_min: 1000000, max_keys: 10000000}",
        ))
        .limits;
        assert_eq!(
            (l.per_token_rps.get(), l.per_token_burst.get()),
            (1, 1_000_000)
        );
        assert_eq!(
            l.per_block,
            Some(BlockLimit {
                rps: nz(1),
                burst: nz(1_000_000)
            })
        );
        assert_eq!(l.verify_per_ip_per_min.get(), 1_000_000);
        assert_eq!(l.max_keys.get(), 10_000_000);
        assert_eq!(
            parse(&with("limits: {max_keys: 1}")).limits.max_keys.get(),
            1
        );

        let a = parse(&with(
            "adaptive: {window: 1s, cooldown: 24h, hysteresis: 1, max_bits: 32}",
        ))
        .adaptive;
        assert_eq!(
            (a.window, a.cooldown),
            (Duration::from_secs(1), Duration::from_secs(86_400))
        );
        assert_eq!((a.hysteresis, a.max_bits), (1.0, 32));
        let a = parse(&with(
            "adaptive: {window: 300s, cooldown: 1s, hysteresis: 0.0001, max_bits: 8, \
             levels: [{bits: 8, rps: 1}]}",
        ))
        .adaptive;
        assert_eq!(
            (a.window, a.cooldown),
            (Duration::from_secs(300), Duration::from_secs(1))
        );
        assert_eq!((a.hysteresis, a.max_bits), (0.0001, 8));
        for share in [0.0001, 0.25, 0.5] {
            let config = parse(&with(&format!("adaptive: {{source_share: {share}}}")));
            assert_eq!(config.adaptive.source_share, Some(share));
        }

        let l = parse(&with(
            "limits: {max_connections: 1, per_block_in_flight: 1, max_tunnels: 1, \
             per_block_tunnels: 1}",
        ))
        .limits;
        assert_eq!(
            (
                l.max_connections.get(),
                l.per_block_in_flight.get(),
                l.max_tunnels.get(),
                l.per_block_tunnels.get()
            ),
            (1, 1, 1, 1)
        );
        let l = parse(&with(
            "limits: {max_connections: 1000000, per_block_in_flight: 1000000, \
             max_tunnels: 1000000, per_block_tunnels: 1000000}",
        ))
        .limits;
        assert_eq!(
            (
                l.max_connections.get(),
                l.per_block_in_flight.get(),
                l.max_tunnels.get(),
                l.per_block_tunnels.get()
            ),
            (1_000_000, 1_000_000, 1_000_000, 1_000_000)
        );
        let l = parse(&with("limits: {ipv6_concurrency_prefix: 32}")).limits;
        assert_eq!(l.ipv6_concurrency_prefix, 32);
        let l = parse(&with("limits: {ipv6_concurrency_prefix: 64}")).limits;
        assert_eq!(l.ipv6_concurrency_prefix, 64);
        let t = parse(&with("timeouts: {upload_min_rate: 1, upload: 1s}")).timeouts;
        assert_eq!(t.upload_min_rate.map(NonZeroU64::get), Some(1));
        assert_eq!(t.upload, Some(Duration::from_secs(1)));
        let t = parse(&with(
            "timeouts: {upload_min_rate: 1000000000, upload: 24h}",
        ))
        .timeouts;
        assert_eq!(t.upload_min_rate.map(NonZeroU64::get), Some(1_000_000_000));
        assert_eq!(t.upload, Some(Duration::from_secs(86_400)));
        // `null` turns both off.
        let t = parse(&with("timeouts: {upload_min_rate: ~, upload: ~}")).timeouts;
        assert_eq!((t.upload_min_rate, t.upload), (None, None));

        let t = parse(&with("timeouts: {write_stall: 1s, tunnel_idle: 24h}")).timeouts;
        assert_eq!(
            (t.write_stall, t.tunnel_idle),
            (Duration::from_secs(1), Duration::from_secs(86_400))
        );
        let t = parse(&with("timeouts: {write_stall: 1h, tunnel_idle: 1s}")).timeouts;
        assert_eq!(
            (t.write_stall, t.tunnel_idle),
            (Duration::from_secs(3600), Duration::from_secs(1))
        );

        let t = parse(&with("timeouts: {header_read: 1s, upstream: 1h, idle: 1h}")).timeouts;
        assert_eq!(
            (t.header_read, t.upstream, t.idle),
            (
                Duration::from_secs(1),
                Duration::from_secs(3600),
                Duration::from_secs(3600)
            )
        );
        let t = parse(&with("timeouts: {header_read: 5m, upstream: 1s, idle: 1s}")).timeouts;
        assert_eq!(
            (t.header_read, t.upstream, t.idle),
            (
                Duration::from_secs(300),
                Duration::from_secs(1),
                Duration::from_secs(1)
            )
        );
    }

    #[test]
    fn integers_and_numbers_follow_their_yaml_types() {
        rejects_yaml(&with("limits: {per_token_rps: 5.5}"), "invalid");
        rejects_yaml(&with("limits: {per_token_rps: \"50\"}"), "invalid");
        rejects_yaml(&with("cookie: {ipv4_prefix: true}"), "invalid");
        rejects_yaml(&with("limits: {max_keys: 99999999999999999999}"), "invalid");
        rejects_yaml(&with("adaptive: {hysteresis: \"0.5\"}"), "invalid");
        // A number may be written as an integer.
        assert_eq!(
            parse(&with("adaptive: {hysteresis: 1}"))
                .adaptive
                .hysteresis,
            1.0
        );
        // serde-saphyr also reads YAML 1.1 digit separators and hex integers.
        let l = parse(&with(
            "limits: {per_token_rps: 1_000, per_token_burst: 0x10}",
        ))
        .limits;
        assert_eq!((l.per_token_rps.get(), l.per_token_burst.get()), (1000, 16));
    }

    #[test]
    fn socket_addresses() {
        assert_eq!(
            parse(&with("listen: \"[::1]:8080\"")).listen,
            "[::1]:8080".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(parse(&with("listen: 0.0.0.0:0")).listen.port(), 0);
        for listen in [
            "localhost:8080",
            "127.0.0.1",
            "\"::1:8080\"",
            "8080",
            "127.0.0.1:65536",
            "\" 127.0.0.1:8080\"",
            "127.0.0.1:8080/",
            "http://127.0.0.1:8080",
        ] {
            rejects(&with(&format!("listen: {listen}")), "listen");
        }
    }

    #[test]
    fn upstream_urls() {
        let host_253 = "a".repeat(253);
        let url_253 = format!("http://{host_253}");
        for (url, host, port) in [
            ("http://127.0.0.1:3000", "127.0.0.1", 3000),
            ("http://127.0.0.1:3000/", "127.0.0.1", 3000),
            ("HTTP://App.Internal", "app.internal", 80),
            ("Http://app-1.internal./", "app-1.internal.", 80),
            ("http://[::1]:3000", "::1", 3000),
            ("http://[2001:DB8::1]/", "2001:db8::1", 80),
            ("http://localhost:65535", "localhost", 65535),
            ("http://a:1", "a", 1),
            (url_253.as_str(), host_253.as_str(), 80),
        ] {
            let upstream = upstream(url).unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(
                (upstream.host.as_str(), upstream.port),
                (host, port),
                "{url}"
            );
        }
        let host_254 = format!("http://{}", "a".repeat(254));
        for url in [
            "https://127.0.0.1",
            "HTTPS://127.0.0.1:443/",
            "ftp://127.0.0.1",
            "127.0.0.1:3000",
            "//127.0.0.1",
            "http:/127.0.0.1",
            "http://",
            "http:///",
            "http://user@host",
            "http://user:pass@host:80",
            "http://host/path",
            "http://host//",
            "http://host?x=1",
            "http://host/?x=1",
            "http://host#frag",
            "http://host:0",
            "http://host:65536",
            "http://host:",
            "http://host:+80",
            "http://host:080",
            "http://host:8a",
            "http://host:80:80",
            "http://[::1",
            "http://[fe80::1%25eth0]",
            "http://[::1]x",
            "http://[::1]:",
            "http://[1.2.3.4]",
            "http://exa_mple.com",
            "http://ho st",
            "http://h\u{e4}st",
            "http://::1:80",
            " http://host",
            host_254.as_str(),
        ] {
            assert!(upstream(url).is_err(), "{url:?}");
        }
        rejects("upstream: https://127.0.0.1\n", "upstream");
        rejects("upstream: http://host/path\n", "upstream");
    }

    #[test]
    fn admin_listen_must_be_loopback_and_differ_from_listen() {
        assert_eq!(
            parse(&with("admin_listen: 127.0.0.2:9090")).admin_listen,
            Some("127.0.0.2:9090".parse().unwrap())
        );
        assert!(
            parse(&with("admin_listen: \"[::1]:9090\""))
                .admin_listen
                .is_some()
        );
        for admin in [
            "0.0.0.0:9090",
            "10.0.0.1:9090",
            "\"[::]:9090\"",
            "\"[::ffff:127.0.0.1]:9090\"",
            "localhost:9090",
        ] {
            rejects(&with(&format!("admin_listen: {admin}")), "admin_listen");
        }
        rejects(
            &with("listen: 127.0.0.1:8080\nadmin_listen: 127.0.0.1:8080"),
            "admin_listen",
        );
        // Both on ephemeral ports (tests) is allowed; different ports are fine.
        parse(&with("listen: 127.0.0.1:0\nadmin_listen: 127.0.0.1:0"));
        parse(&with(
            "listen: 127.0.0.1:8080\nadmin_listen: 127.0.0.1:8081",
        ));
    }

    #[test]
    fn metrics_listen_may_be_any_address_of_its_own() {
        for address in [
            "0.0.0.0:9091",
            "\"[::]:9091\"",
            "10.0.0.5:9091",
            "127.0.0.1:9091",
        ] {
            let config = parse(&with(&format!("metrics_listen: {address}")));
            let expected = address.trim_matches('"').parse().unwrap();
            assert_eq!(config.metrics_listen, Some(expected));
            // It does not turn the admin API on.
            assert_eq!(config.admin_listen, None);
        }
        for address in ["localhost:9091", "9091", "0.0.0.0", "\"\""] {
            rejects(
                &with(&format!("metrics_listen: {address}")),
                "metrics_listen",
            );
        }
        // Not the address of another listener, default or not; the port alone may be.
        for (listeners, other) in [
            ("metrics_listen: 127.0.0.1:8080", "listen"),
            ("listen: 0.0.0.0:80\nmetrics_listen: 0.0.0.0:80", "listen"),
            (
                "admin_listen: 127.0.0.1:9090\nmetrics_listen: 127.0.0.1:9090",
                "admin_listen",
            ),
        ] {
            let yaml = with(listeners);
            rejects(&yaml, "metrics_listen");
            let error = Config::from_yaml_str(&yaml).unwrap_err().to_string();
            assert_eq!(error, format!("metrics_listen: must differ from {other}"));
        }
        for listeners in [
            "listen: 127.0.0.1:0\nadmin_listen: 127.0.0.1:0\nmetrics_listen: 127.0.0.1:0",
            "listen: 10.0.0.5:8080\nmetrics_listen: 127.0.0.1:8080",
        ] {
            parse(&with(listeners));
        }
    }

    /// A minimal valid document for a powgate beside a front proxy, followed by `extra`.
    fn beside(extra: &str) -> String {
        format!("forward_auth: {{listen: 127.0.0.1:8081, proxy: traefik}}\n{extra}")
    }

    /// The text of the error for `yaml`.
    #[track_caller]
    fn error(yaml: &str) -> String {
        match Config::from_yaml_str(yaml) {
            Err(error) => error.to_string(),
            Ok(_) => panic!("{yaml:?} was accepted"),
        }
    }

    #[test]
    fn powgate_stands_in_front_of_an_application_or_beside_a_front_proxy() {
        let config = parse(UPSTREAM);
        assert!(config.upstream.is_some() && config.forward_auth.is_none());
        let config = parse(&beside(""));
        assert!(config.upstream.is_none() && config.forward_auth.is_some());

        // Both errors name both keys.
        assert_eq!(
            error("mode: auto\n"),
            "upstream: is required, or forward_auth instead if powgate stands beside a front proxy \
             that asks it about every request"
        );
        for yaml in [with(&beside("")), beside(UPSTREAM)] {
            assert_eq!(
                error(&yaml),
                "forward_auth: cannot be set together with upstream: powgate either forwards \
                 requests to an application (upstream) or answers the questions of a front proxy \
                 (forward_auth)"
            );
        }
        // A key without a value is a mistake, not a decision for the other one.
        rejects("forward_auth: ~\n", "forward_auth");
        rejects(&with("forward_auth:\n"), "forward_auth");
        rejects(&beside("upstream: ~\n"), "upstream");
        rejects_yaml("forward_auth: traefik\n", "");
    }

    #[test]
    fn forward_auth_block() {
        for (name, proxy) in [
            ("traefik", FrontProxy::Traefik),
            ("caddy", FrontProxy::Caddy),
            ("nginx", FrontProxy::Nginx),
        ] {
            let yaml = format!("forward_auth: {{listen: \"[::1]:81\", proxy: {name}}}\n");
            let expected = ForwardAuthConfig {
                listen: "[::1]:81".parse().unwrap(),
                proxy,
            };
            assert_eq!(parse(&yaml).forward_auth, Some(expected));
            assert_eq!(proxy.to_string(), name);
        }
        // Neither key has a default.
        for (block, expected) in [
            ("{}", "forward_auth.listen: is required"),
            ("{proxy: nginx}", "forward_auth.listen: is required"),
            ("{listen: 127.0.0.1:81}", "forward_auth.proxy: is required"),
            (
                "{listen: powgate:81, proxy: nginx}",
                "forward_auth.listen: \"powgate:81\" is not IP:port (host names are not accepted; \
                 IPv6 goes in brackets)",
            ),
            (
                "{listen: 127.0.0.1:81, proxy: apache}",
                "forward_auth.proxy: \"apache\" must be traefik, caddy or nginx",
            ),
            (
                "{listen: 127.0.0.1:81, proxy: Nginx}",
                "forward_auth.proxy: \"Nginx\" must be traefik, caddy or nginx",
            ),
        ] {
            assert_eq!(error(&format!("forward_auth: {block}\n")), expected);
        }
        rejects(
            "forward_auth: {listen: ~, proxy: nginx}",
            "forward_auth.listen",
        );
        rejects(
            "forward_auth: {listen: 127.0.0.1:81, proxy: ~}",
            "forward_auth.proxy",
        );
        rejects_yaml(
            "forward_auth: {listen: 127.0.0.1:81, proxy: nginx, headers: original}",
            "unknown field",
        );
    }

    #[test]
    fn the_check_listener_has_an_address_of_its_own() {
        for (listeners, other) in [
            ("listen: 127.0.0.1:8081", "listen"),
            ("admin_listen: 127.0.0.1:8081", "admin_listen"),
            ("metrics_listen: 127.0.0.1:8081", "metrics_listen"),
        ] {
            let expected = format!("forward_auth.listen: must differ from {other}");
            assert_eq!(error(&beside(listeners)), expected);
        }
        // The default of `listen` is an address like any other.
        assert_eq!(
            error("forward_auth: {listen: 127.0.0.1:8080, proxy: caddy}"),
            "forward_auth.listen: must differ from listen"
        );
        for fine in [
            beside("listen: 127.0.0.2:8081\nadmin_listen: 127.0.0.1:9090"),
            "listen: 127.0.0.1:0\nadmin_listen: 127.0.0.1:0\nmetrics_listen: 127.0.0.1:0\n\
             forward_auth: {listen: 127.0.0.1:0, proxy: nginx}"
                .to_owned(),
        ] {
            parse(&fine);
        }
    }

    #[test]
    fn beside_a_front_proxy_somebody_has_to_be_trusted() {
        assert_eq!(
            error(&beside("trusted_proxies: []")),
            "trusted_proxies: must not be empty with forward_auth: powgate only answers the checks \
             of peers in this list, so nothing could reach the application"
        );
        assert_eq!(
            parse(&beside("")).trusted_proxies,
            default_trusted_proxies()
        );
        // In front of an application, an empty list is a decision like any other.
        assert!(
            parse(&with("trusted_proxies: []"))
                .trusted_proxies
                .is_empty()
        );
    }

    #[test]
    fn beside_a_front_proxy_every_level_needs_an_rps() {
        const REASON: &str = "needs rps: with forward_auth, powgate does not see the answers of the \
                              application, so a level that has only not_found_per_sec could never \
                              rise";
        let only_404s = "[{bits: 16, rps: 9}, {bits: 18, not_found_per_sec: 1}]";
        let global = format!("adaptive: {{levels: {only_404s}}}");
        let route = format!(
            "routes: [{{prefix: /a, action: challenge, adaptive: {{levels: {only_404s}}}}}]"
        );
        for (yaml, key) in [
            (&global, "adaptive.levels[1]"),
            (&route, "routes[0].adaptive.levels[1]"),
        ] {
            assert_eq!(error(&beside(yaml)), format!("{key}: {REASON}"));
            // In front of the application such a level is fine.
            parse(&with(yaml));
        }
        // Without any threshold it is wrong everywhere, and here it would not help to add a
        // `not_found_per_sec`.
        let nothing = "adaptive: {levels: [{bits: 16}]}";
        assert_eq!(
            error(&beside(nothing)),
            format!("adaptive.levels[0]: {REASON}")
        );
        assert_eq!(
            error(&with(nothing)),
            "adaptive.levels[0]: needs at least one of rps and not_found_per_sec"
        );
    }

    #[test]
    fn beside_a_front_proxy_nothing_is_said_or_done_about_404s() {
        // The default levels do without them ...
        for yaml in [
            beside(""),
            beside("adaptive: {}"),
            beside("adaptive: {window: 10s}"),
        ] {
            let config = parse(&yaml);
            let without_404s: Vec<Level> = AdaptiveConfig::default()
                .levels
                .into_iter()
                .map(|level| Level {
                    not_found_per_sec: None,
                    ..level
                })
                .collect();
            assert_eq!(config.adaptive.levels, without_404s);
            let notes = config.client_group_notes();
            assert_eq!(
                notes.info,
                [
                    "global: a client group gets a protection level of its own from 50 requests/s \
                  (500 at once) on"
                ]
            );
            assert_eq!(notes.warnings, [""; 0]);
        }
        // ... and whoever sets such a threshold hears that it has no effect, whether client
        // groups are measured or not.
        const NO_EFFECT: &str = "not_found_per_sec has no effect with forward_auth, because powgate \
                                 does not see the answers of the application; remove it";
        let levels = "levels: [{bits: 16, rps: 200, not_found_per_sec: 0.1}]";
        for share in ["", "source_share: ~, "] {
            let engine = format!("{{{share}{levels}}}");
            let yaml = format!(
                "adaptive: {engine}\n\
                 routes: [{{prefix: /a, action: challenge, adaptive: {engine}}}]\n"
            );
            let notes = parse(&beside(&yaml)).client_group_notes();
            assert_eq!(
                notes.warnings,
                [
                    format!("global: {NO_EFFECT}"),
                    format!("route 0 (/a): {NO_EFFECT}"),
                ]
            );
            assert!(
                !notes.info.iter().any(|line| line.contains("404")),
                "{notes:?}"
            );
            // In front of the application the very same threshold has too much of an effect.
            let notes = parse(&with(&yaml)).client_group_notes();
            assert_eq!(notes.warnings.len(), if share.is_empty() { 2 } else { 0 });
            assert!(!notes.warnings.iter().any(|line| line.contains("no effect")));
        }
    }

    #[test]
    fn asks_for_the_bits_of_every_level_and_no_others() {
        let config = parse(&with(
            "adaptive: {levels: [{bits: 12, rps: 1}, {bits: 14, rps: 2}]}\n\
             routes:\n\
             - {prefix: /hooks/, action: pass}\n\
             - {prefix: /api/, action: ratelimit, per_ip_rps: 16}\n\
             - {prefix: /blog, action: challenge}\n\
             - {prefix: /a, action: challenge, adaptive: {levels: [{bits: 9, rps: 1}]}}\n\
             - {prefix: /b, action: challenge, adaptive: {levels: [{bits: 21, rps: 1}]}}\n",
        ));
        let asked = |config: &Config| -> Vec<u8> {
            (0..=u8::MAX)
                .filter(|&bits| config.asks_for(bits))
                .collect()
        };
        assert_eq!(asked(&config), [9, 12, 14, 21]);
        // Clients on a list are asked for bits that no level needs to have.
        let config = parse(&with(
            "adaptive: {levels: [{bits: 12, rps: 1}, {bits: 14, rps: 2}]}\n\
             suspects: {bits: 13, lists: [{name: a, file: b}]}\n",
        ));
        assert_eq!(asked(&config), [12, 13, 14]);
    }

    #[test]
    fn suspects_block() {
        let suspects = |extra: &str| parse(&with(extra)).suspects.unwrap();
        let list = |name: &str, file: &str| SuspectListConfig {
            name: name.to_owned(),
            file: PathBuf::from(file),
        };
        let two =
            "lists: [{name: scanners, file: /etc/powgate/lists/a.txt}, {name: b_2-x, file: b}]";
        assert_eq!(
            suspects(&format!("suspects: {{{two}}}")),
            SuspectsConfig {
                bits: 16,
                lists: vec![
                    list("scanners", "/etc/powgate/lists/a.txt"),
                    list("b_2-x", "b"),
                ],
            }
        );
        // The default is the first global level's, wherever that comes from, and may be set
        // up to `max_bits`, which need not be the bits of any level.
        for (extra, bits) in [
            ("", 16),
            (
                "adaptive: {levels: [{bits: 9, rps: 1}, {bits: 18, rps: 2}]}",
                9,
            ),
            (
                "routes: [{prefix: /a, action: challenge, adaptive: {levels: [{bits: 8, rps: 1}]}}]",
                16,
            ),
        ] {
            let yaml = format!("{extra}\nsuspects: {{{two}}}");
            assert_eq!(suspects(&yaml).bits, bits, "{extra}");
        }
        for (max_bits, bits) in [(22, 8), (22, 22), (32, 32)] {
            let yaml =
                format!("adaptive: {{max_bits: {max_bits}}}\nsuspects: {{bits: {bits}, {two}}}");
            assert_eq!(suspects(&yaml).bits, bits);
        }
        assert_eq!(
            error(&with(&format!("suspects: {{bits: 23, {two}}}"))),
            "suspects.bits: 23 is out of range: expected 8 to adaptive.max_bits (22)"
        );

        // 1 to 8 lists, whose names are words of their own.
        assert_eq!(error(&with("suspects: {}")), "suspects.lists: is required");
        let lists = |count: usize| {
            let lists: Vec<String> = (0..count)
                .map(|i| format!("{{name: list-{i}, file: same.txt}}"))
                .collect();
            with(&format!("suspects: {{lists: [{}]}}", lists.join(", ")))
        };
        assert_eq!(parse(&lists(1)).suspects.unwrap().lists.len(), 1);
        assert_eq!(parse(&lists(8)).suspects.unwrap().lists.len(), 8);
        for count in [0, 9] {
            assert_eq!(
                error(&lists(count)),
                format!("suspects.lists: has {count} entries, 1 to 8 are allowed")
            );
        }
        let named = |name: &str| {
            with(&format!(
                "suspects: {{lists: [{{name: a, file: x}}, {{name: \"{name}\", file: y}}]}}"
            ))
        };
        let longest = "abcdefghijklmnopqrstuvwxyz01234_";
        for name in ["b", "-", "_", "0", longest] {
            assert_eq!(parse(&named(name)).suspects.unwrap().lists[1].name, name);
        }
        let too_long = format!("{longest}5");
        for name in [
            "", &too_long, "A", "a b", "a.b", "a/b", "\u{e4}", "a\\n", "a\\\"b",
        ] {
            rejects(&named(name), "suspects.lists[1].name");
        }
        assert_eq!(
            error(&named("a")),
            "suspects.lists[1].name: \"a\" is already the name of suspects.lists[0]"
        );
        for (lists, key) in [
            ("[{file: x}]", "suspects.lists[0].name"),
            ("[{name: a}]", "suspects.lists[0].file"),
            ("[{name: a, file: \"\"}]", "suspects.lists[0].file"),
        ] {
            rejects(&with(&format!("suspects: {{lists: {lists}}}")), key);
        }
    }

    /// The part of the example that is commented out is right as well.
    #[test]
    fn the_suspects_of_the_example_file_parse() {
        let example = include_str!("../config.example.yaml");
        let start = example.find("# suspects:").unwrap();
        let block: String = example[start..]
            .lines()
            .map_while(|line| line.strip_prefix("# "))
            .map(|line| format!("{line}\n"))
            .collect();
        let suspects = parse(&with(&block)).suspects.unwrap();
        // It shows the default.
        assert_eq!(suspects.bits, AdaptiveConfig::default().levels[0].bits);
        assert!(!suspects.lists.is_empty());
    }

    #[test]
    fn network_entries() {
        for (text, expected) in [
            ("10.0.0.0/8", "10.0.0.0/8"),
            ("10.1.2.3", "10.1.2.3/32"),
            ("0.0.0.0/0", "0.0.0.0/0"),
            ("::1", "::1/128"),
            ("2001:db8::/32", "2001:db8::/32"),
            ("::/0", "::/0"),
            ("::/80", "::/80"),
            ("::198.51.100.0/120", "::c633:6400/120"),
        ] {
            assert_eq!(
                parse_net(text).map(|n| n.to_string()),
                Ok(expected.to_owned()),
                "{text}"
            );
        }
        for text in [
            "",
            "10.0.0.1/8",
            "2001:db8::1/32",
            " 10.0.0.0/8",
            "10.0.0.0/8 ",
            "10.0.0.0 /8",
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/",
            "/8",
            "10.0.0.0/08",
            "10.0.0.0/+8",
            "10.0.0.0/-1",
            "10.0.0.0/8/8",
            "010.0.0.0/8",
            "10.0.0",
            "::ffff:10.0.0.0/104",
            "::ffff:0:0/96",
            "::ffff:1.2.3.4",
            "fe80::1%eth0",
            "[::1]",
            "[::1]/128",
            "example.com",
        ] {
            assert!(parse_net(text).is_err(), "{text:?}");
        }
        rejects(&with("trusted_proxies: [10.0.0.1/8]"), "trusted_proxies[0]");
        rejects(&with("allowlist: [10.0.0.0/8, nope]"), "allowlist[1]");
        assert!(
            parse(&with("trusted_proxies: []"))
                .trusted_proxies
                .is_empty()
        );
        let allowlist = parse(&with("allowlist: [192.0.2.0/24, \"2001:db8::/48\"]")).allowlist;
        assert_eq!(allowlist.len(), 2);
    }

    /// `count` distinct IPv4 /32 entries as a YAML flow list.
    fn ip_list(count: usize) -> String {
        let entries: Vec<String> = (0..count)
            .map(|i| format!("10.{}.{}.1", i / 256, i % 256))
            .collect();
        format!("[{}]", entries.join(", "))
    }

    #[test]
    fn list_lengths_are_limited() {
        assert_eq!(
            parse(&with(&format!("trusted_proxies: {}", ip_list(1024))))
                .trusted_proxies
                .len(),
            1024
        );
        rejects(
            &with(&format!("trusted_proxies: {}", ip_list(1025))),
            "trusted_proxies",
        );
        assert_eq!(
            parse(&with(&format!("allowlist: {}", ip_list(10_000))))
                .allowlist
                .len(),
            10_000
        );
        rejects(
            &with(&format!("allowlist: {}", ip_list(10_001))),
            "allowlist",
        );
        let routes = |n: usize| {
            let entries: Vec<String> = (0..n)
                .map(|i| format!("{{prefix: /r{i:03}/, action: pass}}"))
                .collect();
            format!("routes: [{}]", entries.join(", "))
        };
        assert_eq!(parse(&with(&routes(256))).routes.len(), 256);
        rejects(&with(&routes(257)), "routes");
    }

    #[test]
    fn mode_values() {
        for (text, mode) in [
            ("off", Mode::Off),
            ("observe", Mode::Observe),
            ("auto", Mode::Auto),
            ("always", Mode::Always),
        ] {
            assert_eq!(parse(&with(&format!("mode: {text}"))).mode, mode);
        }
        for text in [
            "Off",
            "AUTO",
            "Observe",
            "on",
            "false",
            "\"auto \"",
            "\"\"",
            "1",
        ] {
            rejects(&with(&format!("mode: {text}")), "mode");
        }
    }

    #[test]
    fn cookie_names() {
        let name_64 = "n".repeat(64);
        for name in ["__Host-powgate", "a", "x!#$%&*+-.^_`|~9", name_64.as_str()] {
            assert_eq!(
                parse(&with(&format!("cookie: {{name: \"{name}\"}}")))
                    .cookie
                    .name,
                name
            );
        }
        assert_eq!(parse(&with("cookie: {name: 'it''s'}")).cookie.name, "it's");
        let name_65 = "n".repeat(65);
        for name in [
            "",
            name_65.as_str(),
            "a b",
            "a=b",
            "a;b",
            "a,b",
            "a/b",
            "a\\\"b",
            "\u{e4}",
            "a\\tb",
        ] {
            rejects(
                &with(&format!("cookie: {{name: \"{name}\"}}")),
                "cookie.name",
            );
        }
    }

    #[test]
    fn cookie_ttl_must_exceed_challenge_ttl() {
        rejects(&with("cookie: {ttl: 5m}"), "cookie.ttl");
        rejects(&with("challenge: {ttl: 40m}"), "cookie.ttl");
        parse(&with("cookie: {ttl: 301s}"));
        parse(&with("cookie: {ttl: 2h}\nchallenge: {ttl: 1h}"));
    }

    #[test]
    fn per_block_cap_null_rules() {
        let block = |extra: &str| parse(&with(extra)).limits.per_block;
        assert_eq!(block("limits: {per_block_rps: ~}"), None);
        assert_eq!(
            block("limits: {per_block_rps: null, per_block_burst: ~}"),
            None
        );
        assert_eq!(
            block("limits: {per_block_rps: 10}"),
            Some(BlockLimit {
                rps: nz(10),
                burst: nz(600)
            })
        );
        assert_eq!(
            block("limits: {per_block_burst: 7}"),
            Some(BlockLimit {
                rps: nz(300),
                burst: nz(7)
            })
        );
        rejects(
            &with("limits: {per_block_rps: ~, per_block_burst: 5}"),
            "limits.per_block_burst",
        );
        rejects(
            &with("limits: {per_block_burst: ~}"),
            "limits.per_block_burst",
        );
        rejects(
            &with("limits: {per_block_rps: 10, per_block_burst: ~}"),
            "limits.per_block_burst",
        );
    }

    #[test]
    fn adaptive_levels() {
        let levels = |list: &str| format!("adaptive: {{levels: {list}}}");
        rejects(&with(&levels("[]")), "adaptive.levels");
        let nine: Vec<String> = (8..17).map(|b| format!("{{bits: {b}, rps: 1}}")).collect();
        rejects(
            &with(&levels(&format!("[{}]", nine.join(", ")))),
            "adaptive.levels",
        );
        let eight = &nine[..8];
        assert_eq!(
            parse(&with(&levels(&format!("[{}]", eight.join(", ")))))
                .adaptive
                .levels
                .len(),
            8
        );
        for (list, key) in [
            (
                "[{bits: 16, rps: 1}, {bits: 16, rps: 2}]",
                "adaptive.levels[1].bits",
            ),
            (
                "[{bits: 16, rps: 1}, {bits: 12, rps: 2}]",
                "adaptive.levels[1].bits",
            ),
            ("[{rps: 1}]", "adaptive.levels[0].bits"),
            ("[{bits: 7, rps: 1}]", "adaptive.levels[0].bits"),
            ("[{bits: 23, rps: 1}]", "adaptive.levels[0].bits"),
            ("[{bits: 300, rps: 1}]", "adaptive.levels[0].bits"),
            ("[{bits: 16}]", "adaptive.levels[0]"),
            ("[{bits: 16, rps: 0}]", "adaptive.levels[0].rps"),
            ("[{bits: 16, rps: -1}]", "adaptive.levels[0].rps"),
            ("[{bits: 16, rps: .inf}]", "adaptive.levels[0].rps"),
            ("[{bits: 16, rps: .nan}]", "adaptive.levels[0].rps"),
            (
                "[{bits: 16, not_found_per_sec: 0}]",
                "adaptive.levels[0].not_found_per_sec",
            ),
            (
                "[{bits: 16, not_found_per_sec: -.inf}]",
                "adaptive.levels[0].not_found_per_sec",
            ),
        ] {
            rejects(&with(&levels(list)), key);
        }
        let only_404s = parse(&with(&levels("[{bits: 16, not_found_per_sec: 0.5}]")));
        assert_eq!(
            only_404s.adaptive.levels,
            vec![Level {
                bits: 16,
                rps: None,
                not_found_per_sec: Some(0.5)
            }]
        );
        // Level bits are bounded by the configured max_bits, including the
        // default levels when only max_bits is set.
        rejects(
            &with("adaptive: {max_bits: 18, levels: [{bits: 16, rps: 1}, {bits: 19, rps: 2}]}"),
            "adaptive.levels[1].bits",
        );
        rejects(&with("adaptive: {max_bits: 19}"), "adaptive.max_bits");
        assert_eq!(
            parse(&with("adaptive: {max_bits: 20}")).adaptive.max_bits,
            20
        );
    }

    #[test]
    fn route_prefixes() {
        let route = |prefix: &str| format!("routes: [{{prefix: \"{prefix}\", action: pass}}]");
        let long_1024 = format!("/{}", "a".repeat(1023));
        let long_1025 = format!("/{}", "a".repeat(1024));
        for prefix in [
            "/",
            "/api/",
            "/.powgatex",
            "/.powgat",
            "/a;b",
            "/%2e%2e%2e",
            "/a%20b/%7E",
            long_1024.as_str(),
        ] {
            assert_eq!(parse(&with(&route(prefix))).routes[0].prefix, prefix);
        }
        for prefix in [
            "",
            "api",
            "/a b",
            "/a?b",
            "/a#b",
            "/\u{e4}",
            "/a\\tb",
            "/.powgate",
            "/.powgate/",
            "/.powgate/verify",
            long_1025.as_str(),
        ] {
            rejects(&with(&route(prefix)), "routes[0].prefix");
        }
        rejects(&with("routes: [{action: pass}]"), "routes[0].prefix");
        // A route that starts with the prefix of an earlier route, which is tried
        // first and takes the paths under it: at a segment boundary after a `pass`
        // route, anywhere after a `ratelimit` or `challenge` route.
        for list in [
            "[{prefix: /api, action: pass}, {prefix: /api/v1, action: pass}]",
            "[{prefix: /api, action: pass}, {prefix: /api, action: challenge}]",
            "[{prefix: /api/, action: pass}, {prefix: /api/v1-x, action: pass}]",
            "[{prefix: /, action: pass}, {prefix: /x, action: pass}]",
            "[{prefix: /api, action: challenge}, {prefix: /apix, action: pass}]",
            "[{prefix: /api, action: ratelimit, per_ip_rps: 1}, {prefix: /api-v2, action: challenge}]",
        ] {
            rejects(&with(&format!("routes: {list}")), "routes[1].prefix");
        }
        let specific_first = parse(&with(
            "routes: [{prefix: /api/v1, action: pass}, {prefix: /api, action: pass}]",
        ));
        assert_eq!(specific_first.routes.len(), 2);
        // A `pass` route does not take a longer name, so a route for it may follow.
        for list in [
            "[{prefix: /oauth/callback, action: pass}, {prefix: /oauth/callback-admin, action: challenge}]",
            "[{prefix: /oauth/callback, action: pass}, {prefix: /oauth/callbacks/, action: pass}]",
            "[{prefix: /api, action: pass}, {prefix: /apix, action: ratelimit, per_ip_rps: 1}]",
        ] {
            assert_eq!(
                parse(&with(&format!("routes: {list}"))).routes.len(),
                2,
                "{list}"
            );
        }
    }

    /// `rejects` for a route table, with a check of the message.
    #[track_caller]
    fn rejects_routes(routes: &str, key: &str, needle: &str) {
        let yaml = with(&format!("routes: {routes}"));
        match Config::from_yaml_str(&yaml) {
            Err(ConfigError::Invalid { key: got, message }) => {
                assert_eq!(got, key, "{yaml:?}: {message}");
                assert!(message.contains(needle), "{yaml:?}: {message}");
            }
            other => panic!("{yaml:?}: expected an error at {key}, got {other:?}"),
        }
    }

    #[test]
    fn route_prefixes_need_complete_escapes() {
        for prefix in [
            "/a%",
            "/a%2",
            "/a%2/b",
            "/a%zz",
            "/a%%41",
            "/%u0061pi",
            "/a%4G",
        ] {
            for action in ["pass", "challenge", "ratelimit, per_ip_rps: 1"] {
                rejects_routes(
                    &format!("[{{prefix: \"{prefix}\", action: {action}}}]"),
                    "routes[0].prefix",
                    "% that is not followed by two hex digits",
                );
            }
        }
        // A literal `%` is written `%25` (which a pass prefix cannot contain).
        let config = parse(&with("routes: [{prefix: \"/100%25\", action: challenge}]"));
        assert_eq!(config.routes[0].normalized_prefix(), b"/100%25");
        assert_eq!(config.routes[0].decoded_prefix(), b"/100%");
    }

    #[test]
    fn pass_prefixes_must_not_be_suspicious() {
        for prefix in [
            "/a/../b",
            "/a/./b",
            "/a/.",
            "/..",
            "/%2e",
            "/a/%2E%2e/b",
            "/a/..;x/b",
            "/a%2fb",
            "/a%5Cb",
            "/a%00",
            "/a%25",
            "/a%3bb",
            "/caf%C3%A9/",
            "/%c0%ae",
            "/a\\\\b",
        ] {
            rejects_routes(
                &format!("[{{prefix: \"{prefix}\", action: pass}}]"),
                "routes[0].prefix",
                "suspicious path",
            );
            // The same prefixes are fine for routes that add protection.
            let routes = format!("routes: [{{prefix: \"{prefix}\", action: challenge}}]");
            assert_eq!(
                parse(&with(&routes)).routes[0].prefix,
                prefix.replace("\\\\", "\\")
            );
        }
        // A plain spelling with escapes that are not suspicious is fine.
        let config = parse(&with("routes: [{prefix: \"/%41pi/v%2E1\", action: pass}]"));
        assert_eq!(config.routes[0].normalized_prefix(), b"/api/v.1");
    }

    /// The text of the error of loading `routes:` followed by `routes`.
    #[track_caller]
    fn route_error(routes: &str) -> String {
        match Config::from_yaml_str(&with(&format!("routes: {routes}"))) {
            Err(error) => error.to_string(),
            Ok(_) => panic!("accepted: {routes}"),
        }
    }

    #[test]
    fn routes_under_an_earlier_protecting_route_are_rejected() {
        // A later ratelimit or challenge route whose normalized prefix starts with
        // the normalized prefix of an earlier one: that route takes its paths.
        for (routes, earlier) in [
            (
                "[{prefix: /api, action: challenge}, {prefix: \"/%61pi/x\", action: ratelimit, per_ip_rps: 1}]",
                "routes[0]",
            ),
            (
                "[{prefix: /Login, action: ratelimit, per_ip_rps: 1}, {prefix: /login/x, action: challenge}]",
                "routes[0]",
            ),
            (
                "[{prefix: \"/%C3%BC\", action: challenge}, {prefix: \"/%c3%bcr\", action: challenge}]",
                "routes[0]",
            ),
            // Rejected by N1 alone, although this one still matches `/aa/x`
            // through its N∞ `/aa`, which the N∞ `/a%` of `/A%25` does not cover.
            (
                "[{prefix: \"/A%25\", action: challenge}, {prefix: \"/a%2541\", action: challenge}]",
                "routes[0]",
            ),
        ] {
            let last = routes.matches("prefix").count() - 1;
            let key = format!("routes[{last}].prefix");
            rejects_routes(routes, &key, "normalizes to \"/");
            rejects_routes(routes, &key, &format!("of {earlier}: that"));
        }
        assert_eq!(
            route_error(
                "[{prefix: /Login, action: ratelimit, per_ip_rps: 1}, \
                 {prefix: /login/x, action: challenge}]"
            ),
            "routes[1].prefix: \"/login/x\" normalizes to \"/login/x\", which starts with \
             \"/login\", the normal form of the prefix \"/Login\" of routes[0]: that ratelimit \
             route is tried first and takes every path whose normal form starts with \
             \"/login\"; list the more specific route first"
        );
        // A later pass route that such a route matches, read as a path: every path
        // under it goes to that route, through any normal form, strip prefix or
        // bare directory.
        for (routes, earlier) in [
            (
                "[{prefix: /api/, action: ratelimit, per_ip_rps: 1}, {prefix: /API/v1, action: pass}]",
                "routes[0]",
            ),
            (
                "[{prefix: /a/../b, action: challenge}, {prefix: /b/c, action: pass}]",
                "routes[0]",
            ),
            (
                "[{prefix: /x, action: pass}, {prefix: \"/y;z\", action: challenge}, {prefix: /Y/z, action: pass}]",
                "routes[1]",
            ),
            (
                "[{prefix: \"/a%3Ab/\", action: challenge}, {prefix: /a:b/, action: pass}]",
                "routes[0]",
            ),
            (
                "[{prefix: /admin/, action: challenge}, {prefix: /admin, action: pass}]",
                "routes[0]",
            ),
            (
                "[{prefix: /admin/, action: challenge}, {prefix: /admin., action: pass}]",
                "routes[0]",
            ),
            (
                "[{prefix: /admin/, action: challenge}, {prefix: /index.php/admin/hooks, action: pass}]",
                "routes[0]",
            ),
        ] {
            let last = routes.matches("prefix").count() - 1;
            rejects_routes(
                routes,
                &format!("routes[{last}].prefix"),
                &format!("of {earlier}: that"),
            );
        }
        assert_eq!(
            route_error(
                "[{prefix: /api/, action: ratelimit, per_ip_rps: 1}, \
                 {prefix: /API/v1, action: pass}]"
            ),
            "routes[1].prefix: \"/API/v1\" lies under the prefix \"/api/\" of routes[0]: that \
             ratelimit route is tried first and matches this prefix and every path under it, \
             in one of their normal forms (PROTOCOL.md §7.6), so this pass route could never \
             match; list the more specific route first"
        );
        // Later routes that some paths still reach.
        for routes in [
            "[{prefix: \"/a%3Ab/\", action: challenge}, {prefix: /a:b/, action: ratelimit, per_ip_rps: 1}]",
            "[{prefix: /api/v1, action: ratelimit, per_ip_rps: 1}, {prefix: /api/, action: challenge}]",
            "[{prefix: /api/, action: ratelimit, per_ip_rps: 1}, {prefix: /apix, action: pass}]",
            "[{prefix: /api/, action: ratelimit, per_ip_rps: 1}, {prefix: /, action: pass}]",
            "[{prefix: /admin/, action: challenge}, {prefix: /adminx, action: pass}]",
            "[{prefix: /admin/, action: challenge}, {prefix: /index.php/adminx, action: pass}]",
            "[{prefix: /admin/, action: challenge}, {prefix: /admin, action: ratelimit, per_ip_rps: 1}]",
        ] {
            assert_eq!(
                parse(&with(&format!("routes: {routes}"))).routes.len(),
                2,
                "{routes}"
            );
        }
    }

    #[test]
    fn protected_routes_under_an_earlier_pass_route_are_rejected() {
        // The pass route is tried first and forwards some spelling of a path that
        // the later route protects: the message names both and that spelling.
        assert_eq!(
            route_error(
                "[{prefix: /Webhooks/, action: pass}, {prefix: /webhooks/admin, action: challenge}]"
            ),
            "routes[1].prefix: \"/webhooks/admin\" lies under the prefix \"/Webhooks/\" of the \
             pass route routes[0] in another spelling: \"/Webhooks/admin\" matches routes[0], \
             which is tried first and forwards it unchecked, although it is a path of \
             routes[1]; list routes[1] before routes[0]"
        );
        for (routes, spelling) in [
            (
                "[{prefix: /api/, action: pass}, {prefix: /API/v1, action: ratelimit, per_ip_rps: 1}]",
                "/api/v1",
            ),
            (
                "[{prefix: /api, action: pass}, {prefix: \"/api;v=2\", action: ratelimit, per_ip_rps: 1}]",
                "/api",
            ),
            (
                "[{prefix: /Hooks/, action: pass}, {prefix: /hooks/, action: challenge}]",
                "/Hooks/",
            ),
            // Behind a strip prefix, in the decoded form of the protected prefix,
            // and in the Windows form of the pass prefix.
            (
                "[{prefix: /index.php, action: pass}, {prefix: /admin/, action: challenge}]",
                "/index.php/admin/",
            ),
            (
                "[{prefix: /a:b/, action: pass}, {prefix: \"/a%3Ab/x\", action: challenge}]",
                "/a:b/x",
            ),
            (
                "[{prefix: /webhooks./, action: pass}, {prefix: /webhooks/admin, action: ratelimit, per_ip_rps: 1}]",
                "/webhooks./admin",
            ),
            // The last segment of these pass prefixes vanishes in a normal form, so
            // the spelling continues them after a `/`.
            (
                "[{prefix: \"/a/;x\", action: pass}, {prefix: /a/admin, action: challenge}]",
                "/a/;x/admin",
            ),
            (
                "[{prefix: /a/..., action: pass}, {prefix: /a/admin, action: challenge}]",
                "/a/.../admin",
            ),
        ] {
            let message = route_error(routes);
            assert!(
                message.starts_with("routes[1].prefix: ")
                    && message.contains(&format!("{spelling:?} matches routes[0]"))
                    && message.contains("list routes[1] before routes[0]"),
                "{routes}: {message}"
            );
        }
        // Accepted: the protecting route first, a more specific pass route (a
        // carve-out), a longer name, and a protected path that no spelling the pass
        // route accepts can reach (non-ASCII paths are suspicious).
        for routes in [
            "[{prefix: /webhooks/admin, action: challenge}, {prefix: /Webhooks/, action: pass}]",
            "[{prefix: /webhooks/github, action: pass}, {prefix: /webhooks/, action: challenge}]",
            "[{prefix: /Webhooks/github, action: pass}, {prefix: /webhooks/, action: challenge}]",
            "[{prefix: /oauth/callback, action: pass}, {prefix: /oauth/callback-admin, action: challenge}]",
            "[{prefix: /Hooks/, action: pass}, {prefix: \"/hooks/%C3%BC/\", action: challenge}]",
        ] {
            assert_eq!(
                parse(&with(&format!("routes: {routes}"))).routes.len(),
                2,
                "{routes}"
            );
        }
        // Without strip prefixes, the front controller is just another path.
        let config = parse(&with(
            "path_normalization: {strip_prefixes: []}\nroutes: \
             [{prefix: /index.php, action: pass}, {prefix: /admin/, action: challenge}]",
        ));
        assert_eq!(config.routes.len(), 2);
    }

    #[test]
    fn path_normalization_strip_prefixes() {
        let default = parse(&with("routes: [{prefix: /admin/, action: challenge}]"));
        assert_eq!(
            default.path_normalization.strip_prefixes,
            DEFAULT_STRIP_PREFIXES
        );
        assert_eq!(
            default.routes[0].strip_prefixes(),
            [Box::from(&b"/index.php"[..])]
        );
        let custom = parse(&with(
            "path_normalization:\n  strip_prefixes: [/app.php, /Index.php, /cgi-bin/run]\n\
             routes: [{prefix: /admin/, action: challenge}, {prefix: /hooks/, action: pass}]",
        ));
        assert_eq!(
            custom.path_normalization.strip_prefixes,
            ["/app.php", "/Index.php", "/cgi-bin/run"]
        );
        for route in &custom.routes {
            assert_eq!(
                route.strip_prefixes(),
                [&b"/app.php"[..], b"/index.php", b"/cgi-bin/run"].map(Box::from)
            );
        }
        let none = parse(&with(
            "path_normalization: {strip_prefixes: []}\nroutes: [{prefix: /admin/, action: challenge}]",
        ));
        assert!(none.routes[0].strip_prefixes().is_empty());
        assert_eq!(
            parse(&with("path_normalization: {}")).path_normalization,
            PathNormalizationConfig::default()
        );
        let long_256 = format!("/{}", "a".repeat(255));
        let long_257 = format!("/{}", "a".repeat(256));
        assert_eq!(
            parse(&with(&format!(
                "path_normalization: {{strip_prefixes: [\"{long_256}\"]}}"
            )))
            .path_normalization
            .strip_prefixes,
            std::slice::from_ref(&long_256)
        );
        for entry in [
            "index.php",
            "/",
            "/a/",
            "/a//b",
            "/a/./b",
            "/a/..",
            "/%61",
            "/a;b",
            "/a\\\\b",
            "/a?b",
            "/a#b",
            "/a b",
            "/\u{e9}",
            "",
            long_257.as_str(),
        ] {
            rejects(
                &with(&format!(
                    "path_normalization: {{strip_prefixes: [/x, \"{entry}\"]}}"
                )),
                "path_normalization.strip_prefixes[1]",
            );
        }
        let seventeen: Vec<String> = (0..17).map(|i| format!("/p{i}")).collect();
        rejects(
            &with(&format!(
                "path_normalization: {{strip_prefixes: [{}]}}",
                seventeen.join(", ")
            )),
            "path_normalization.strip_prefixes",
        );
        rejects(&with("path_normalization: ~"), "path_normalization");
        rejects(
            &with("path_normalization: {strip_prefixes: ~}"),
            "path_normalization.strip_prefixes",
        );
        rejects_yaml(&with("path_normalization: {strip: [/x]}"), "unknown field");
    }

    #[test]
    fn protected_prefixes_must_not_start_with_a_strip_prefix() {
        for (prefix, stripped) in [
            ("/index.php/admin/", "/admin/"),
            ("/Index.php", "/"),
            ("/index.php;x/a", "/a"),
            ("/index.php/", "/"),
        ] {
            for action in ["challenge", "ratelimit, per_ip_rps: 1"] {
                rejects_routes(
                    &format!("[{{prefix: \"{prefix}\", action: {action}}}]"),
                    "routes[0].prefix",
                    &format!("write the prefix without it, as {stripped:?}"),
                );
            }
        }
        // A longer name, a pass route, or another list of strip prefixes is fine.
        for routes in [
            "routes: [{prefix: /index.phpx/, action: challenge}]",
            "routes: [{prefix: /index.php/hooks/, action: pass}]",
            "path_normalization: {strip_prefixes: [/app.php]}\n\
             routes: [{prefix: /index.php/admin/, action: challenge}]",
        ] {
            assert_eq!(parse(&with(routes)).routes.len(), 1, "{routes}");
        }
    }

    #[test]
    fn routes_store_the_normal_forms_of_their_prefix() {
        let config = parse(&with(
            "routes: [{prefix: \"/API/%7Ev1;x/../b\", action: challenge}, \
             {prefix: \"/Caf%C3%A9\", action: ratelimit, per_ip_rps: 1}]",
        ));
        assert_eq!(config.routes[0].prefix, "/API/%7Ev1;x/../b");
        assert_eq!(config.routes[0].normalized_prefix(), b"/api/b");
        assert_eq!(config.routes[0].decoded_prefix(), b"/api/b");
        assert_eq!(config.routes[1].normalized_prefix(), b"/caf%c3%a9");
        assert_eq!(config.routes[1].decoded_prefix(), "/caf\u{e9}".as_bytes());
        // `Route::new` computes the same forms.
        assert_eq!(
            config.routes[1],
            Route::new(
                "/Caf%C3%A9",
                RouteAction::RateLimit {
                    per_ip_rps: nz(1),
                    burst: nz(2)
                }
            )
        );
    }

    #[test]
    fn route_actions_and_their_settings() {
        let route = |body: &str| with(&format!("routes: [{{prefix: /a, {body}}}]"));
        rejects(&with("routes: [{prefix: /a}]"), "routes[0].action");
        for action in ["Pass", "block", "\"\"", "\"challenge \""] {
            rejects(&route(&format!("action: {action}")), "routes[0].action");
        }
        // ratelimit: per_ip_rps required, burst defaults to twice the rate.
        rejects(&route("action: ratelimit"), "routes[0].per_ip_rps");
        rejects(
            &route("action: ratelimit, per_ip_rps: 0"),
            "routes[0].per_ip_rps",
        );
        rejects(
            &route("action: ratelimit, per_ip_rps: 1000001"),
            "routes[0].per_ip_rps",
        );
        rejects(
            &route("action: ratelimit, per_ip_rps: 5, burst: 0"),
            "routes[0].burst",
        );
        rejects(
            &route("action: ratelimit, per_ip_rps: 5, burst: 1000001"),
            "routes[0].burst",
        );
        let action = |body: &str| parse(&route(body)).routes[0].action.clone();
        assert_eq!(
            action("action: ratelimit, per_ip_rps: 20"),
            RouteAction::RateLimit {
                per_ip_rps: nz(20),
                burst: nz(40)
            }
        );
        assert_eq!(
            action("action: ratelimit, per_ip_rps: 5, burst: 1"),
            RouteAction::RateLimit {
                per_ip_rps: nz(5),
                burst: nz(1)
            }
        );
        // The default burst stays within the documented range of `burst`.
        assert_eq!(
            action("action: ratelimit, per_ip_rps: 600000"),
            RouteAction::RateLimit {
                per_ip_rps: nz(600_000),
                burst: nz(1_000_000)
            }
        );
        assert_eq!(action("action: pass"), RouteAction::Pass);
        assert_eq!(
            action("action: challenge"),
            RouteAction::Challenge { adaptive: None }
        );
        // Settings that belong to another action.
        let engine = "adaptive: {levels: [{bits: 16, rps: 1}]}";
        for (body, key) in [
            (
                "action: pass, per_ip_rps: 5".to_owned(),
                "routes[0].per_ip_rps",
            ),
            ("action: pass, burst: 5".to_owned(), "routes[0].burst"),
            (format!("action: pass, {engine}"), "routes[0].adaptive"),
            (
                "action: challenge, per_ip_rps: 5".to_owned(),
                "routes[0].per_ip_rps",
            ),
            ("action: challenge, burst: 5".to_owned(), "routes[0].burst"),
            (
                format!("action: ratelimit, per_ip_rps: 5, {engine}"),
                "routes[0].adaptive",
            ),
        ] {
            rejects(&route(&body), key);
        }
    }

    #[test]
    fn route_engines_inherit_the_global_block() {
        let yaml = with(
            "adaptive: {window: 20s, cooldown: 10m, hysteresis: 0.5, source_share: 0.125, \
                max_bits: 24}\n\
             routes:\n\
             - {prefix: /a, action: challenge, adaptive: {levels: [{bits: 24, rps: 5}]}}\n\
             - {prefix: /b, action: challenge, adaptive: \
                {window: 5s, cooldown: 1m, hysteresis: 0.9, source_share: 0.5, \
                 levels: [{bits: 8, rps: 1}]}}\n\
             - {prefix: /c, action: challenge, adaptive: \
                {source_share: ~, levels: [{bits: 8, rps: 1}]}}\n",
        );
        let config = parse(&yaml);
        let engine = |i: usize| match &config.routes[i].action {
            RouteAction::Challenge {
                adaptive: Some(engine),
            } => engine.clone(),
            other => panic!("{other:?}"),
        };
        let a = engine(0);
        assert_eq!(
            (a.window, a.cooldown),
            (Duration::from_secs(20), Duration::from_secs(600))
        );
        assert_eq!((a.hysteresis, a.max_bits), (0.5, 24));
        assert_eq!(a.source_share, Some(0.125));
        let b = engine(1);
        assert_eq!(
            (b.window, b.cooldown),
            (Duration::from_secs(5), Duration::from_secs(60))
        );
        assert_eq!((b.hysteresis, b.max_bits), (0.9, 24));
        assert_eq!(b.source_share, Some(0.5));
        // `null` turns it off for one route; `null` in the global block is inherited.
        assert_eq!(engine(2).source_share, None);
        assert_eq!(config.adaptive.source_share, Some(0.125));
        let inherited = parse(&with(
            "adaptive: {source_share: ~}\nroutes:\n\
             - {prefix: /a, action: challenge, adaptive: {levels: [{bits: 8, rps: 1}]}}\n",
        ));
        assert!(matches!(
            &inherited.routes[0].action,
            RouteAction::Challenge { adaptive: Some(engine) } if engine.source_share.is_none()
        ));

        let routed = |engine: &str| {
            with(&format!(
                "routes: [{{prefix: /a, action: challenge, adaptive: {engine}}}]"
            ))
        };
        rejects(&routed("{}"), "routes[0].adaptive.levels");
        rejects(
            &routed("{max_bits: 22, levels: [{bits: 16, rps: 1}]}"),
            "routes[0].adaptive.max_bits",
        );
        rejects(
            &routed("{levels: [{bits: 23, rps: 1}]}"),
            "routes[0].adaptive.levels[0].bits",
        );
        rejects(
            &routed("{levels: [{bits: 16}]}"),
            "routes[0].adaptive.levels[0]",
        );
        rejects(
            &routed("{hysteresis: 0, levels: [{bits: 16, rps: 1}]}"),
            "routes[0].adaptive.hysteresis",
        );
        rejects(
            &routed("{cooldown: 2d, levels: [{bits: 16, rps: 1}]}"),
            "routes[0].adaptive.cooldown",
        );
        rejects(
            &routed("{source_share: 0.6, levels: [{bits: 16, rps: 1}]}"),
            "routes[0].adaptive.source_share",
        );
    }

    /// The notes about client groups for a configuration with `extra`.
    fn notes(extra: &str) -> ClientGroupNotes {
        parse(&with(extra)).client_group_notes()
    }

    #[test]
    fn client_group_notes() {
        let info = |rates: &str| {
            vec![format!(
                "global: a client group gets a protection level of its own from {rates} on"
            )]
        };
        // The defaults: no reason to warn.
        let defaults = notes("");
        assert_eq!(
            defaults.info,
            info("50 requests/s (500 at once) or 7.5 upstream 404s/s (75 at once)")
        );
        assert_eq!(defaults.warnings, [""; 0]);
        // One page with many files is enough.
        let low = notes("adaptive: {levels: [{bits: 16, rps: 20}]}");
        assert_eq!(low.info, info("5 requests/s (50 at once)"));
        assert_eq!(
            low.warnings,
            [
                "global: a client group is challenged by itself from 50 requests at once on \
              (source_share 0.25 x rps 20 x window 10 s), but a browser can need 100 for a \
              single page: ordinary visitors would be challenged in the middle of one. Raise \
              rps, window or source_share, or set source_share: null"
            ]
        );
        // Exactly 100 at once are enough for a page, however the number comes about.
        for enough in [
            "{levels: [{bits: 16, rps: 40}]}",
            "{source_share: 0.5, levels: [{bits: 16, rps: 20}]}",
            "{window: 20s, levels: [{bits: 16, rps: 20}]}",
            "{source_share: 0.1, levels: [{bits: 16, rps: 100}]}",
        ] {
            let notes = notes(&format!("adaptive: {enough}"));
            assert!(notes.info[0].contains("(100 at once)"), "{notes:?}");
            assert_eq!(notes.warnings, [""; 0], "{enough}");
        }
        // The lowest threshold counts, whichever level has it.
        let lower = notes("adaptive: {levels: [{bits: 16, rps: 200}, {bits: 18, rps: 30}]}");
        assert!(lower.warnings[0].contains("x rps 30 x"), "{lower:?}");
        // Without a `source_share` no group has a level of its own.
        assert_eq!(
            notes("adaptive: {source_share: ~, levels: [{bits: 16, rps: 0.1}]}"),
            ClientGroupNotes::default()
        );
    }

    #[test]
    fn client_group_notes_about_route_engines_and_first_events() {
        // A route is seldom about whole pages: 12.5 requests at once are fine there.
        let route = notes(
            "routes: [{prefix: /pass, action: pass}, {prefix: /search, action: challenge, \
             adaptive: {levels: [{bits: 16, rps: 5}]}}]",
        );
        assert_eq!(route.info.len(), 2);
        assert_eq!(
            route.info[1],
            "route 1 (/search): a client group gets a protection level of its own from 1.25 \
             requests/s (12.5 at once) on"
        );
        assert_eq!(route.warnings, [""; 0]);
        // One that takes every path is, however it is written.
        for prefix in ["/", "//", "/./", "/%2F", "/%252f", "/a/..", "/%5C"] {
            let config = |rps: u32| {
                format!(
                    "routes: [{{prefix: /search, action: challenge}}, {{prefix: \"{prefix}\", \
                     action: challenge, adaptive: {{levels: [{{bits: 16, rps: {rps}}}]}}}}]"
                )
            };
            let page = notes(&config(39)).warnings;
            assert_eq!(page.len(), 1, "{prefix}: {page:?}");
            let start = format!(
                "route 1 ({prefix}): a client group is challenged by itself from 97.5 requests \
                 at once on (source_share 0.25 x rps 39 x window 10 s), but a browser can need \
                 100 for a single page: "
            );
            assert!(page[0].starts_with(&start), "{page:?}");
            assert_eq!(notes(&config(40)).warnings, [""; 0], "{prefix}");
            // The rule is about the paths that the route really takes.
            let route = &parse(&with(&config(40))).routes[1];
            for path in ["/", "/index.html", "/a/b?c", "/%2e%2e/x", "/\u{fc}", ""] {
                assert!(
                    policy::lies_under(path.as_bytes(), route),
                    "{prefix}: {path}"
                );
            }
        }
        for prefix in ["/a", "/shop/", "/index", "/%20", "/*"] {
            let some = notes(&format!(
                "routes: [{{prefix: \"{prefix}\", action: challenge, \
                 adaptive: {{levels: [{{bits: 16, rps: 5}}]}}}}]"
            ));
            assert_eq!(some.warnings, [""; 0], "{prefix}");
        }
        // `null` for one route: nothing to say about it.
        let off = notes(
            "routes: [{prefix: /search, action: challenge, \
             adaptive: {source_share: ~, levels: [{bits: 16, rps: 0.1}]}}]",
        );
        assert_eq!((off.info.len(), off.warnings.len()), (1, 0));

        // One event is enough: that is never fine, not on a route either.
        let not_found = notes("adaptive: {levels: [{bits: 16, rps: 200, not_found_per_sec: 0.4}]}");
        assert_eq!(
            not_found.warnings,
            [
                "global: every client group is challenged after its first upstream 404 \
              (source_share 0.25 x not_found_per_sec 0.4 x window 10 s = 1 at once). Raise \
              not_found_per_sec, window or source_share, or set source_share: null"
            ]
        );
        let login = notes(
            "routes: [{prefix: /login, action: challenge, \
             adaptive: {window: 1s, levels: [{bits: 16, rps: 2}]}}]",
        );
        assert_eq!(
            login.warnings,
            [
                "route 0 (/login): every client group is challenged from its first request on \
              (source_share 0.25 x rps 2 x window 1 s = 0.5 at once). Raise rps, window or \
              source_share, or set source_share: null"
            ]
        );
    }

    #[test]
    fn client_group_notes_say_what_the_engine_does() {
        for (rps, at_once) in [
            (200.0, 500.0),
            (40.0, 100.0),
            (20.0, 50.0),
            (5.0, 12.5),
            (0.44, 1.1),
            (0.4, 1.0),
            (0.1, 0.25),
        ] {
            let config = parse(&with(&format!(
                "adaptive: {{levels: [{{bits: 16, rps: {rps}}}]}}"
            )));
            // The first request of a silent group that finds the gate closed.
            let engine = Engine::new(&config.adaptive, config.limits.max_keys, 0);
            let gated = (1..).find(|_| engine.record_request(7) > 0).unwrap();
            assert_eq!(f64::from(gated), f64::ceil(at_once), "rps {rps}");
            let notes = config.client_group_notes();
            assert!(
                notes.info[0].contains(&format!("({at_once} at once)")),
                "{notes:?}"
            );
            let from_the_first_on = notes.warnings.iter().any(|w| w.contains("first request"));
            assert_eq!(from_the_first_on, gated == 1, "{notes:?}");
        }
    }

    #[test]
    fn errors_name_the_key() {
        let err = Config::from_yaml_str(&with(
            "adaptive: {levels: [{bits: 16, rps: 1}, {bits: 9, rps: 2}]}",
        ))
        .unwrap_err();
        let text = err.to_string();
        assert!(text.starts_with("adaptive.levels[1].bits: "), "{text}");
        let err = Config::from_yaml_str(&with("cookie: {tll: 5m}")).unwrap_err();
        assert!(err.to_string().starts_with("invalid YAML: "), "{err}");
    }

    #[test]
    fn load_reads_utf8_files() {
        let dir = TempDir::new("load");
        let path = dir.file("powgate.yaml", UPSTREAM.as_bytes());
        assert_eq!(Config::load(&path).unwrap(), parse(UPSTREAM));
        let missing = dir.path.join("missing.yaml");
        assert!(
            matches!(Config::load(&missing), Err(ConfigError::Io { path, .. }) if path == missing)
        );
        let latin1 = dir.file("latin1.yaml", b"upstream: http://h\xe4st\n");
        assert!(matches!(Config::load(&latin1), Err(ConfigError::Io { .. })));
    }

    // -----------------------------------------------------------------------
    // Secret
    // -----------------------------------------------------------------------

    /// A scratch directory under the system temp dir, removed on drop.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(name: &str) -> TempDir {
            let path = std::env::temp_dir()
                .join(format!("powgate-config-test-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            TempDir { path }
        }

        fn file(&self, name: &str, contents: &[u8]) -> PathBuf {
            let path = self.path.join(name);
            std::fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    const KEY_32: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn secret_from_the_environment_wins_and_is_trimmed() {
        let env = format!(" \t{KEY_32}xyz\r\n");
        let loaded =
            resolve_secret(Some(OsStr::new(&env)), Some(Path::new("/nonexistent"))).unwrap();
        assert_eq!(loaded.source, SecretSource::Env);
        assert_eq!(loaded.secret.as_bytes(), format!("{KEY_32}xyz").as_bytes());
    }

    #[test]
    fn short_secrets_are_errors_that_do_not_reveal_the_key() {
        let short = "s3cr3t-value-short";
        let err = resolve_secret(Some(OsStr::new(short)), None).unwrap_err();
        let text = err.to_string();
        assert!(matches!(err, ConfigError::Secret(_)), "{text}");
        assert!(
            text.contains("POWGATE_SECRET") && text.contains("18 bytes"),
            "{text}"
        );
        assert!(!text.contains(short), "{text}");

        let dir = TempDir::new("short");
        let path = dir.file("secret", format!("  {short}\n").as_bytes());
        let err = resolve_secret(None, Some(&path)).unwrap_err();
        let text = err.to_string();
        assert!(matches!(err, ConfigError::Secret(_)), "{text}");
        assert!(text.contains("18 bytes") && !text.contains(short), "{text}");
        // An empty file is too short as well; there is no fallback.
        let empty = dir.file("empty", b"\n");
        assert!(matches!(
            resolve_secret(None, Some(&empty)),
            Err(ConfigError::Secret(_))
        ));
    }

    #[test]
    fn blank_environment_value_counts_as_unset() {
        let dir = TempDir::new("blank-env");
        let path = dir.file("secret", format!("\n{KEY_32}\n\n").as_bytes());
        for env in ["", " ", "\t\r\n"] {
            let loaded = resolve_secret(Some(OsStr::new(env)), Some(&path)).unwrap();
            assert_eq!(loaded.source, SecretSource::File(path.clone()));
            assert_eq!(loaded.secret.as_bytes(), KEY_32.as_bytes());
        }
        let generated = resolve_secret(Some(OsStr::new(" ")), None).unwrap();
        assert_eq!(generated.source, SecretSource::Generated);
    }

    #[test]
    fn missing_secret_file_is_an_error() {
        let path = Path::new("/nonexistent/powgate/secret");
        match resolve_secret(None, Some(path)) {
            Err(ConfigError::Io { path: got, .. }) => assert_eq!(got, path),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn generated_secrets_are_random() {
        let a = resolve_secret(None, None).unwrap();
        let b = resolve_secret(None, None).unwrap();
        assert_eq!(a.source, SecretSource::Generated);
        assert_eq!(a.secret.as_bytes().len(), Secret::GENERATED_LEN);
        assert_ne!(a.secret, b.secret);
        assert!(!format!("{a:?}").contains(&format!("{:?}", a.secret.as_bytes())));
    }

    #[cfg(unix)]
    #[test]
    fn secret_bytes_are_used_raw() {
        use std::os::unix::ffi::OsStrExt;
        let raw = [0xFFu8; 40];
        let loaded = resolve_secret(Some(OsStr::from_bytes(&raw)), None).unwrap();
        assert_eq!(loaded.secret.as_bytes(), raw);
    }

    #[test]
    fn keyed_hmac_matches_the_hmac_crate() {
        for len in [32usize, 63, 64, 65, 100, 200] {
            let key: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
            let secret = Secret::from_bytes(key.clone()).unwrap();
            let mut ours = secret.hmac();
            hmac::Mac::update(&mut ours, b"message");
            let mut reference = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
            hmac::Mac::update(&mut reference, b"message");
            assert_eq!(
                hmac::Mac::finalize(ours).into_bytes(),
                hmac::Mac::finalize(reference).into_bytes(),
                "key length {len}"
            );
        }
        let a = Secret::from_bytes(KEY_32.as_bytes().to_vec()).unwrap();
        let b = Secret::from_bytes(KEY_32.as_bytes().to_vec()).unwrap();
        let c = Secret::from_bytes(format!("{KEY_32}!").into_bytes()).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    proptest! {
        #[test]
        fn parsers_never_panic(text in "\\PC{0,64}") {
            let _ = parse_duration(&text);
            let _ = parse_net(&text);
            let _ = upstream(&text);
            let _ = Config::from_yaml_str(&text);
        }

        #[test]
        fn yaml_with_arbitrary_values_never_panics(
            key in prop::sample::select(vec![
                "listen", "upstream", "admin_listen", "metrics_listen", "mode", "cookie",
                "routes", "trusted_proxies", "limits", "adaptive", "suspects", "timeouts",
            ]),
            value in "[ -~]{0,40}",
        ) {
            let _ = Config::from_yaml_str(&format!("{UPSTREAM}{key}: {value}\n"));
        }

        #[test]
        fn durations_round_trip(n in 0u64..1_000_000_000, unit in 0usize..5) {
            let (suffix, unit_ms) = [("ms", 1u64), ("s", 1000), ("m", 60_000), ("h", 3_600_000), ("d", 86_400_000)][unit];
            let parsed = parse_duration(&format!("{n}{suffix}")).unwrap();
            prop_assert_eq!(parsed.as_millis(), u128::from(n) * u128::from(unit_ms));
        }
    }
}
