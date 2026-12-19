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
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;

use crate::adaptive::Mode;

// Crates the Phase 2 implementation of this module needs; delete these lines once
// they are used for real (they only silence cargo's `unused_dependencies` lint).
use serde as _;
use serde_saphyr as _;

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
    /// The single upstream origin (plain HTTP in v0.1). Required.
    pub upstream: Upstream,
    /// Address of the admin listener (`/healthz`, `/status`, `PUT /mode`), or
    /// `None` to disable it (the default). Always a loopback address.
    pub admin_listen: Option<SocketAddr>,
    /// Peers whose `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto`
    /// headers are believed. Default `127.0.0.1/32` and `::1/128`. Networks are
    /// canonical (host bits zero) and never IPv4-mapped IPv6.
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
    /// Route table; the first matching prefix wins, unmatched requests use the
    /// `challenge` action. The index of a route in this vector is its route id
    /// everywhere else (`policy`, `adaptive`, `ratelimit`).
    pub routes: Vec<Route>,
    /// Client networks that are never challenged; `ratelimit` routes still apply
    /// their per-IP limits to them. Same invariants as `trusted_proxies`.
    pub allowlist: Vec<IpNet>,
    /// Network timeouts.
    pub timeouts: TimeoutsConfig,
}

/// The upstream origin (`upstream:` key). v0.1 supports `http://` only.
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
/// `max_keys` keys (see [`crate::ratelimit`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitsConfig {
    /// Sustained requests per second allowed per verified token. Default 50.
    pub per_token_rps: NonZeroU32,
    /// Burst size per verified token. Default 200.
    pub per_token_burst: NonZeroU32,
    /// Aggregate cap for verified traffic per IP block (YAML keys `per_block_rps`
    /// and `per_block_burst`); `None` when `per_block_rps` is `null`. Consulted only
    /// for requests that a valid token lets through on `challenge` routes while the
    /// level is at least 1, after the per-token limiter. Default 300 / 600.
    pub per_block: Option<BlockLimit>,
    /// `POST /.powgate/verify` attempts per IP block per minute (also the burst).
    /// Default 300.
    pub verify_per_ip_per_min: NonZeroU32,
    /// Most keys one limiter holds before new keys share its overflow bucket.
    /// Default 100 000, range 1..=10 000 000.
    pub max_keys: NonZeroUsize,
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

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            per_token_rps: const { nonzero(50) },
            per_token_burst: const { nonzero(200) },
            per_block: Some(BlockLimit {
                rps: const { nonzero(300) },
                burst: const { nonzero(600) },
            }),
            verify_per_ip_per_min: const { nonzero(300) },
            max_keys: const { nonzero_usize(100_000) },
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

/// One entry of the route table.
#[derive(Clone, Debug, PartialEq)]
pub struct Route {
    /// Path prefix, matched byte-wise against the request path (see `policy`).
    /// Starts with `/`, visible ASCII except `?` and `#`, 1..=1024 bytes, neither
    /// `/.powgate` nor starting with `/.powgate/`, and not starting with the prefix
    /// of an earlier route.
    pub prefix: String,
    /// What to do with matching requests.
    pub action: RouteAction,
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
        /// `window`, `cooldown` and `hysteresis` are inherited from the global block
        /// when absent; `max_bits` is always the global value.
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

/// `timeouts:` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeoutsConfig {
    /// Maximum time to receive a complete request head once a request has started
    /// (slow-header protection). Default 10 s, range 1s..=5m.
    pub header_read: Duration,
    /// Maximum time from sending a request upstream until the upstream response
    /// head arrives (connect included). Response bodies are streamed and not
    /// limited. Default 60 s, range 1s..=1h.
    pub upstream: Duration,
    /// Maximum idle time of a client connection between requests. Default 5
    /// minutes (longer than the upstream keep-alive of Nginx and Caddy, so that
    /// powgate is not the side that closes a connection being reused). Range 1s..=1h.
    pub idle: Duration,
}

impl Default for TimeoutsConfig {
    fn default() -> Self {
        TimeoutsConfig {
            header_read: Duration::from_secs(10),
            upstream: Duration::from_secs(60),
            idle: Duration::from_secs(5 * 60),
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
        let _ = yaml;
        todo!("Phase 2: parse with serde-saphyr into raw structs, then validate")
    }

    /// Reads the file at `path` (UTF-8) and calls [`Config::from_yaml_str`].
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let _ = path;
        todo!("Phase 2: read the file, map I/O errors to ConfigError::Io")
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
    let _ = (env_value, secret_file);
    todo!("Phase 2: implement the three rules above")
}

/// Parses a duration string: `^[0-9]{1,9}(ms|s|m|h|d)$`.
///
/// Units: `ms` milliseconds, `s` seconds, `m` minutes, `h` hours, `d` days. No
/// whitespace, sign, fraction or compound forms (`1h30m` is rejected; write `90m`).
/// Per-key ranges and the whole-seconds rule are checked by the caller.
/// The error is a human-readable message.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let _ = s;
    todo!("Phase 2")
}

/// Parses one entry of `trusted_proxies` or `allowlist`.
///
/// Accepts an IPv4 or IPv6 address (meaning a /32 or /128 network) or a CIDR
/// `address/prefix`. Rejects: surrounding whitespace, prefix lengths out of range,
/// networks with host bits set (`10.0.0.1/8`), and IPv4-mapped IPv6 networks
/// (`::ffff:0:0/96` and its subnets; write the IPv4 form instead).
/// The error is a human-readable message.
pub fn parse_net(s: &str) -> Result<IpNet, String> {
    let _ = s;
    todo!("Phase 2")
}

/// The HMAC key shared by challenge seeds and tokens.
///
/// Its `Debug` output never contains the key bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Vec<u8>);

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
        Ok(Secret(bytes))
    }

    /// Generates [`Secret::GENERATED_LEN`] random bytes from the OS CSPRNG.
    pub fn generate() -> Result<Secret, ConfigError> {
        todo!("Phase 2: getrandom::fill")
    }

    /// The raw key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret(<redacted, {} bytes>)", self.0.len())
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
}
