//! Target `config`: parsing and validation of the configuration (docs/CONFIG.md).
//!
//! An input is the YAML document itself.
//!
//! Properties:
//!
//! * every value of an accepted configuration is in its documented range, and the
//!   cross-key rules hold, the reachability of the routes included;
//! * it says either which application powgate forwards to or which front proxy asks, and
//!   beside a front proxy it has nothing that could never work there;
//! * an accepted document is rejected once it gets an unknown key, a repeated key or
//!   a second document;
//! * a rejected value is reported with the path of a documented key;
//! * the words of the input, read as durations and networks, follow the grammar of
//!   "Value types".

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use powgate::config::{
    AdaptiveConfig, Config, ConfigError, RouteAction, parse_duration, parse_net,
};

use crate::Reached;
use crate::input;
use crate::{path, token};

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
/// The largest rate, burst and concurrency limit.
const MILLION: u32 = 1_000_000;

/// The keys of the top level.
const KEYS: [&str; 17] = [
    "listen",
    "upstream",
    "forward_auth",
    "admin_listen",
    "metrics_listen",
    "trusted_proxies",
    "secret_file",
    "mode",
    "cookie",
    "challenge",
    "limits",
    "adaptive",
    "path_normalization",
    "routes",
    "allowlist",
    "suspects",
    "timeouts",
];

/// Runs one input.
pub fn check(data: &[u8], reached: Reached) {
    // `Config::load` reads UTF-8 files.
    let Some(yaml) = input::text(data) else {
        return;
    };
    for word in yaml.split(|c: char| c.is_whitespace() || "\"',[]{}".contains(c)) {
        durations(word, reached);
        networks(word, reached);
    }
    match Config::from_yaml_str(yaml) {
        Ok(config) => {
            reached("document: accepted");
            if config.forward_auth.is_some() {
                reached("document: beside a front proxy");
            }
            if config.suspects.is_some() {
                reached("document: lists of suspects");
            }
            ranges(&config);
            // Two seeds have every value at its limit, and are known by their cookie
            // name. If a limit gets stricter than documented, they are rejected and no
            // seed gets here.
            match config.cookie.name.len() {
                1 => reached("document: every value at its lowest"),
                64 => reached("document: every value at its highest"),
                _ => {}
            }
            routes(&config, reached);
            assert_eq!(Config::from_yaml_str(yaml).ok(), Some(config));
            // Each of the last two is either there already or excluded by the other.
            for more in [
                "unknown_key: 1",
                "forward_auth: { listen: \"127.0.0.1:1\", proxy: caddy }",
                "upstream: \"http://127.0.0.1:3000\"",
                "---\nupstream: \"http://127.0.0.1:3000\"",
            ] {
                let more = format!("{yaml}\n{more}\n");
                assert!(Config::from_yaml_str(&more).is_err(), "accepted:\n{more}");
            }
        }
        Err(ConfigError::Yaml(message)) => {
            assert!(!message.is_empty());
            reached("document: not YAML or not the schema");
        }
        Err(ConfigError::Invalid { key, message }) => {
            assert!(is_key_path(&key), "{key:?}: {message}");
            assert!(!message.is_empty());
            reached("document: an invalid value");
        }
        Err(error) => panic!("reading a string needs no file and no secret: {error}"),
    }
}

/// `name` or `[index]`, joined with dots, starting with a key of the top level.
fn is_key_path(key: &str) -> bool {
    let name = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let part = |text: &str| match text.split_once('[') {
        None => name(text),
        Some((text, index)) => {
            name(text)
                && index
                    .strip_suffix(']')
                    .is_some_and(|index| index.parse::<usize>().is_ok())
        }
    };
    let top = key.split(['.', '[']).next().unwrap_or_default();
    KEYS.contains(&top) && key.split('.').all(part)
}

// ---------------------------------------------------------------------------
// Value types
// ---------------------------------------------------------------------------

/// `^[0-9]{1,9}(ms|s|m|h|d)$`
fn durations(word: &str, reached: Reached) {
    // `ms` first: what is left of `5ms` without the `s` is no number.
    let units = [
        ("ms", 1),
        ("s", 1000),
        ("m", MINUTE * 1000),
        ("h", HOUR * 1000),
        ("d", DAY * 1000),
    ];
    let expected = units
        .iter()
        .find_map(|(unit, millis)| Some((word.strip_suffix(unit)?, millis)))
        .filter(|(digits, _)| {
            (1..=9).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
        })
        .and_then(|(digits, millis)| {
            Some(Duration::from_millis(digits.parse::<u64>().ok()? * millis))
        });
    assert_eq!(parse_duration(word).ok(), expected, "{word:?}");
    if expected.is_some() {
        reached("word: a duration");
    }
}

/// An address, or `address/prefix` without host bits; no IPv4-mapped IPv6 form.
fn networks(word: &str, reached: Reached) {
    let Ok(net) = parse_net(word) else { return };
    reached("word: a network");
    let (address, prefix) = match word.split_once('/') {
        Some((address, prefix)) => (address, prefix.parse().ok()),
        None => (word, Some(net.max_prefix_len())),
    };
    assert_eq!(address.parse::<IpAddr>().ok(), Some(net.addr()), "{word:?}");
    assert_eq!(prefix, Some(net.prefix_len()), "{word:?}");
    assert_canonical(net.addr(), net.network(), word);
    assert_eq!(parse_net(&net.to_string()), Ok(net), "{word:?}");
}

/// No host bits, and not an IPv4-mapped IPv6 address.
fn assert_canonical(address: IpAddr, network: IpAddr, shown: &str) {
    assert_eq!(address, network, "{shown}");
    if let IpAddr::V6(v6) = address {
        assert_eq!(v6.to_ipv4_mapped(), None, "{shown}");
    }
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// A duration in `min..=max` seconds.
fn assert_seconds(key: &str, value: Duration, min: u64, max: u64) {
    let range = Duration::from_secs(min)..=Duration::from_secs(max);
    assert!(range.contains(&value), "{key} is {value:?}");
}

/// The same for a key marked **whole seconds**.
fn assert_whole_seconds(key: &str, value: Duration, min: u64, max: u64) {
    assert_seconds(key, value, min, max);
    assert_eq!(value.subsec_nanos(), 0, "{key} is {value:?}");
}

/// The validation column of CONFIG.md, and the cross-key rules without the routes.
fn ranges(config: &Config) {
    assert_ne!(config.upstream.is_some(), config.forward_auth.is_some());
    if let Some(upstream) = &config.upstream {
        let host = &upstream.host;
        if host.contains(':') {
            assert!(host.parse::<Ipv6Addr>().is_ok(), "upstream host {host:?}");
        } else {
            let characters = host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
            assert!(
                characters && (1..=253).contains(&host.len()),
                "upstream host {host:?}"
            );
        }
        assert_ne!(upstream.port, 0);
    }
    if let Some(forward_auth) = config.forward_auth {
        let check = Some(forward_auth.listen);
        let taken = [
            Some(config.listen),
            config.admin_listen,
            config.metrics_listen,
        ];
        let zero = forward_auth.listen.port() == 0;
        assert!(zero || !taken.contains(&check), "{forward_auth:?}");
        assert!(!config.trusted_proxies.is_empty(), "nobody may ask");
        let engines = config
            .routes
            .iter()
            .filter_map(|route| match &route.action {
                RouteAction::Challenge { adaptive } => adaptive.as_ref(),
                _ => None,
            });
        for engine in engines.chain([&config.adaptive]) {
            let reachable = engine.levels.iter().all(|level| level.rps.is_some());
            assert!(reachable, "a level that waits for 404s: {engine:?}");
        }
    }
    if let Some(admin) = config.admin_listen {
        assert!(admin.ip().is_loopback(), "admin_listen {admin}");
        assert!(admin != config.listen || admin.port() == 0);
    }
    if let Some(metrics) = config.metrics_listen {
        // Any address, but not that of another listener. With port 0, the system chooses
        // a different port for each.
        let taken = metrics == config.listen || config.admin_listen == Some(metrics);
        assert!(!taken || metrics.port() == 0, "metrics_listen {metrics}");
    }
    for (key, list, max) in [
        ("trusted_proxies", &config.trusted_proxies, 1024),
        ("allowlist", &config.allowlist, 10_000),
    ] {
        assert!(list.len() <= max, "{key} has {} entries", list.len());
        for net in list {
            assert_canonical(net.addr(), net.network(), key);
        }
    }

    let cookie = &config.cookie;
    assert!(token::is_cookie_name(&cookie.name), "{:?}", cookie.name);
    assert_whole_seconds("cookie.ttl", cookie.ttl, MINUTE, 7 * DAY);
    assert_whole_seconds("challenge.ttl", config.challenge.ttl, 30, HOUR);
    assert!(cookie.ttl > config.challenge.ttl);
    assert!((8..=32).contains(&cookie.ipv4_prefix));
    assert!((16..=128).contains(&cookie.ipv6_prefix));

    let limits = &config.limits;
    let block = limits.per_block.map(|block| [block.rps, block.burst]);
    let rates = [
        limits.per_token_rps,
        limits.per_token_burst,
        limits.verify_per_ip_per_min,
    ];
    for rate in rates.into_iter().chain(block.into_iter().flatten()) {
        assert!(rate.get() <= MILLION, "limits: {limits:?}");
    }
    for places in [
        limits.max_connections,
        limits.per_block_in_flight,
        limits.max_tunnels,
        limits.per_block_tunnels,
    ] {
        assert!(places.get() <= MILLION as usize, "limits: {limits:?}");
    }
    assert!(limits.max_keys.get() <= 10_000_000);
    assert!((32..=64).contains(&limits.ipv6_concurrency_prefix));

    adaptive("adaptive", &config.adaptive, config.adaptive.max_bits);

    if let Some(suspects) = &config.suspects {
        let bits = suspects.bits;
        assert!(
            (8..=config.adaptive.max_bits).contains(&bits),
            "{bits} bits"
        );
        // What powgate asks for beside Nginx, it also shows the page for.
        assert!(config.asks_for(bits));
        assert!((1..=8).contains(&suspects.lists.len()));
        let mut names = BTreeSet::new();
        for list in &suspects.lists {
            let characters = list
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b));
            let length = (1..=32).contains(&list.name.len());
            assert!(characters && length, "{:?}", list.name);
            assert!(names.insert(&list.name), "{:?} twice", list.name);
            assert!(!list.file.as_os_str().is_empty());
        }
    }

    let timeouts = &config.timeouts;
    for (key, value, max) in [
        ("header_read", timeouts.header_read, 5 * MINUTE),
        ("upstream", timeouts.upstream, HOUR),
        ("idle", timeouts.idle, HOUR),
        ("write_stall", timeouts.write_stall, HOUR),
        ("tunnel_idle", timeouts.tunnel_idle, DAY),
        (
            "upload",
            timeouts.upload.unwrap_or(Duration::from_secs(1)),
            DAY,
        ),
    ] {
        assert_seconds(key, value, 1, max);
    }
    let rate = timeouts.upload_min_rate.map_or(1, |rate| rate.get());
    assert!(rate <= 1_000_000_000);
}

/// The global `adaptive` block or the one of a route.
fn adaptive(key: &str, config: &AdaptiveConfig, max_bits: u8) {
    assert_whole_seconds(key, config.window, 1, 5 * MINUTE);
    assert_whole_seconds(key, config.cooldown, 1, DAY);
    assert!(config.hysteresis > 0.0 && config.hysteresis <= 1.0, "{key}");
    let share = config.source_share.unwrap_or(0.5);
    assert!(share > 0.0 && share <= 0.5, "{key}: {share}");
    assert!((8..=32).contains(&config.max_bits), "{key}");
    assert_eq!(config.max_bits, max_bits, "{key}");
    let levels = &config.levels;
    assert!((1..=8).contains(&levels.len()), "{key}");
    assert!(
        levels
            .iter()
            .all(|level| (8..=max_bits).contains(&level.bits))
    );
    assert!(levels.windows(2).all(|pair| pair[0].bits < pair[1].bits));
    for level in levels {
        let thresholds = [level.rps, level.not_found_per_sec];
        assert!(thresholds.iter().any(Option::is_some), "{key}: {level:?}");
        for threshold in thresholds.into_iter().flatten() {
            assert!(threshold.is_finite() && threshold > 0.0, "{key}: {level:?}");
        }
    }
}

/// `routes` and `path_normalization`, with the cross-key rules for routes.
fn routes(config: &Config, reached: Reached) {
    let strip = &config.path_normalization.strip_prefixes;
    assert!(strip.len() <= 16);
    for entry in strip {
        let segments = entry.strip_prefix('/').map(|rest| rest.split('/'));
        let whole =
            segments.is_some_and(|mut segments| segments.all(|s| !matches!(s, "" | "." | "..")));
        let characters = entry
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"%\\;?#".contains(&b));
        assert!(whole && characters && entry.len() <= 256, "{entry:?}");
    }

    assert!(config.routes.len() <= 256);
    for route in &config.routes {
        let prefix = &route.prefix;
        assert!(
            prefix.starts_with('/') && prefix.len() <= 1024,
            "{prefix:?}"
        );
        assert!(
            prefix
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'?' && b != b'#'),
            "{prefix:?}"
        );
        let escapes = prefix.split('%').skip(1).all(|after| {
            let digits = after.as_bytes().get(..2);
            digits.is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        });
        assert!(escapes, "{prefix:?}");
        assert!(prefix != "/.powgate" && !prefix.starts_with("/.powgate/"));
        match &route.action {
            RouteAction::Pass => reached("document: a pass route"),
            RouteAction::RateLimit { per_ip_rps, burst } => {
                assert!(per_ip_rps.get() <= MILLION && burst.get() <= MILLION);
                reached("document: a ratelimit route");
            }
            RouteAction::Challenge { adaptive: own } => {
                if let Some(own) = own {
                    adaptive(prefix, own, config.adaptive.max_bits);
                    reached("document: a route with its own engine");
                }
            }
        }
    }
    path::own_prefixes(&config.routes);
}
