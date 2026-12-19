//! Request classification and the pure gate decision (PROTOCOL.md §7).
//!
//! Nothing here performs I/O or touches shared state. The server computes the
//! [`Facts`] of a request, calls [`decide`], and executes the [`Decision`]
//! (including the limiter check the decision names, because checking a limiter
//! consumes quota and must only happen when the decision needs it).
//!
//! The rules are pinned by the `suspicious_path_cases`, `route_match_cases`,
//! `navigation_cases`, `admin_host_cases` and `decision_cases` entries of
//! `docs/vectors/vectors.json`.

use std::net::IpAddr;

use crate::adaptive::Requirement;
use crate::clientip::IpSet;
use crate::config::{ActionKind, Route};
use crate::token::TokenStatus;

/// Paths under this prefix (and the path `/.powgate` itself) belong to powgate and
/// are never forwarded upstream.
pub const RESERVED_PREFIX: &str = "/.powgate/";

/// Whether `path` is reserved: it equals `/.powgate` or starts with `/.powgate/`.
pub fn is_reserved(path: &[u8]) -> bool {
    path == b"/.powgate" || path.starts_with(RESERVED_PREFIX.as_bytes())
}

/// Whether a request path could be interpreted by the upstream as a path outside
/// the prefix it appears to be under (PROTOCOL.md §7.6). `path` is the raw path
/// component (no query), exactly as received. Suspicious iff any of:
///
/// 1. it contains a backslash (`\`);
/// 2. it contains `%2f`, `%5c` (any letter case) or `%00`;
/// 3. one of its segments (the pieces between `/` characters), after cutting it at
///    its first `;` and replacing every `%2e` / `%2E` with `.`, is `.` or `..`.
pub fn is_suspicious_path(path: &[u8]) -> bool {
    path.contains(&b'\\')
        || has_forbidden_escape(path)
        || path.split(|&b| b == b'/').any(is_dot_segment)
}

/// Rule 2 of [`is_suspicious_path`]: `%2f`, `%5c` (either letter case) or `%00`.
fn has_forbidden_escape(path: &[u8]) -> bool {
    path.windows(3).any(|w| match w {
        [b'%', b'2', c] => c.eq_ignore_ascii_case(&b'f'),
        [b'%', b'5', c] => c.eq_ignore_ascii_case(&b'c'),
        [b'%', b'0', b'0'] => true,
        _ => false,
    })
}

/// Rule 3 of [`is_suspicious_path`] for one segment.
///
/// Cut at the first `;`, the segment becomes `.` or `..` after replacing `%2e` /
/// `%2E` with `.` exactly when it consists of one or two "dot tokens" (`.`, `%2e`,
/// `%2E`) and nothing else: a replacement only ever turns a whole token into one
/// `.`, and any other byte survives it.
fn is_dot_segment(segment: &[u8]) -> bool {
    let segment = segment.split(|&b| b == b';').next().unwrap_or_default();
    match strip_dot_token(segment) {
        None => false,
        Some(rest) => rest.is_empty() || strip_dot_token(rest).is_some_and(<[u8]>::is_empty),
    }
}

/// Removes one leading dot token (`.`, `%2e` or `%2E`), if there is one.
fn strip_dot_token(s: &[u8]) -> Option<&[u8]> {
    s.strip_prefix(b".")
        .or_else(|| s.strip_prefix(b"%2e"))
        .or_else(|| s.strip_prefix(b"%2E"))
}

/// Which route a request matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RouteMatch {
    /// No route matched, or the path is suspicious: action `challenge`, no route
    /// engine, no route limiter.
    Default,
    /// Route `index` (into `Config::routes`) matched.
    Route {
        /// Route id.
        index: usize,
        /// The route's action.
        action: ActionKind,
    },
}

impl RouteMatch {
    /// The action to apply ([`ActionKind::Challenge`] for [`RouteMatch::Default`]).
    pub fn action(self) -> ActionKind {
        match self {
            RouteMatch::Default => ActionKind::Challenge,
            RouteMatch::Route { action, .. } => action,
        }
    }

    /// The route id, if a route matched.
    pub fn index(self) -> Option<usize> {
        match self {
            RouteMatch::Default => None,
            RouteMatch::Route { index, .. } => Some(index),
        }
    }
}

/// Route matching: [`RouteMatch::Default`] if [`is_suspicious_path`]; otherwise the
/// first route whose `prefix` is a byte-wise prefix of `path` (case-sensitive, no
/// decoding or normalization); otherwise [`RouteMatch::Default`].
pub fn match_route(path: &[u8], routes: &[Route]) -> RouteMatch {
    if is_suspicious_path(path) {
        return RouteMatch::Default;
    }
    routes
        .iter()
        .enumerate()
        .find(|(_, route)| path.starts_with(route.prefix.as_bytes()))
        .map_or(RouteMatch::Default, |(index, route)| RouteMatch::Route {
            index,
            action: route.action.kind(),
        })
}

/// Whether the client is allowlisted: `allowlist.contains(client_ip)` (which
/// normalizes IPv4-mapped addresses).
pub fn is_allowlisted(allowlist: &IpSet, client_ip: IpAddr) -> bool {
    allowlist.contains(client_ip)
}

/// Whether a request is navigation-like, whatever its method (PROTOCOL.md §7.5):
///
/// * if `sec_fetch_mode` (first `Sec-Fetch-Mode` line) is present: its value,
///   trimmed of SP/HTAB, equals `navigate` ASCII-case-insensitively;
/// * if it is absent: some `Accept` line contains `text/html`
///   ASCII-case-insensitively.
///
/// Selects an HTML body (`assets/blocked.html`) instead of JSON for `429`
/// responses outside the verify endpoint, so that form submissions (`POST`) see a
/// page.
pub fn wants_html(sec_fetch_mode: Option<&[u8]>, accept: &[&[u8]]) -> bool {
    match sec_fetch_mode {
        Some(mode) => trim_sp_htab(mode).eq_ignore_ascii_case(b"navigate"),
        None => accept.iter().any(|line| {
            line.windows(b"text/html".len())
                .any(|w| w.eq_ignore_ascii_case(b"text/html"))
        }),
    }
}

/// Removes SP and HTAB (and only those, PROTOCOL.md §2.1) from both ends.
fn trim_sp_htab(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// Whether a request is a page navigation (PROTOCOL.md §7.5): `method` is exactly
/// `GET` or `HEAD` (case-sensitive) and [`wants_html`] holds.
///
/// This only selects the *kind* of refusal (challenge page vs `429`); no header
/// ever grants access.
pub fn is_navigation(method: &[u8], sec_fetch_mode: Option<&[u8]>, accept: &[&[u8]]) -> bool {
    matches!(method, b"GET" | b"HEAD") && wants_html(sec_fetch_mode, accept)
}

/// Admin API guard against DNS rebinding (PROTOCOL.md §7.9): whether `host` (the
/// first `Host` field line, `None` if absent) is, ASCII-case-insensitively,
/// `localhost`, `127.0.0.1` or `[::1]`, optionally followed by `:` and 1 to 5 ASCII
/// digits. No trimming; anything else (including other loopback addresses and a
/// trailing dot) is rejected.
pub fn is_loopback_host(host: Option<&[u8]>) -> bool {
    let Some(host) = host else {
        return false;
    };
    [&b"localhost"[..], b"127.0.0.1", b"[::1]"]
        .into_iter()
        .any(|name| match host.split_at_checked(name.len()) {
            Some((head, tail)) if head.eq_ignore_ascii_case(name) => match tail {
                [] => true,
                [b':', port @ ..] => {
                    (1..=5).contains(&port.len()) && port.iter().all(u8::is_ascii_digit)
                }
                _ => false,
            },
            _ => false,
        })
}

/// Everything [`decide`] needs, computed by the server beforehand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Facts {
    /// [`is_allowlisted`] for the resolved client IP.
    pub allowlisted: bool,
    /// [`match_route`] for the request path.
    pub route: RouteMatch,
    /// `Adaptive::requirement(route)`.
    pub requirement: Requirement,
    /// `token::evaluate` for the request. The server may pass
    /// [`TokenStatus::Missing`] without evaluating when it is irrelevant (allowlisted,
    /// `pass`/`ratelimit` route, or `requirement.level == 0`).
    pub token: TokenStatus,
    /// [`is_navigation`] for the request.
    pub navigation: bool,
}

/// What the server must do with a (non-reserved) request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Decision {
    /// Forward upstream.
    Pass,
    /// Forward iff `RateLimits::check_route(route, block.key())` admits the
    /// request; otherwise `429 rate_limited`.
    RateLimitIp {
        /// Route id.
        route: usize,
    },
    /// Forward iff `RateLimits::check_verified(token_id, block.key())` admits the
    /// request (the per-token limiter, then the per-IP-block cap); otherwise
    /// `429 rate_limited`.
    RateLimitToken {
        /// [`crate::token::VerifiedToken::id`].
        token_id: u64,
    },
    /// Serve the `503` challenge page asking for `bits` total difficulty.
    Challenge {
        /// Total difficulty (`Requirement::bits`).
        bits: u8,
    },
    /// Refuse with `429 challenge_required` (a non-navigation request without a
    /// satisfying token on a protected route). The body is HTML or JSON according
    /// to [`wants_html`].
    TooManyRequests,
}

/// The gate decision (PROTOCOL.md §7.4), evaluated top to bottom:
///
/// 1. action `pass`: [`Decision::Pass`];
/// 2. action `ratelimit`: [`Decision::RateLimitIp`] (allowlisted clients too);
/// 3. action `challenge` and allowlisted: [`Decision::Pass`];
/// 4. action `challenge` and `requirement.level == 0`: [`Decision::Pass`];
/// 5. `token` is `Valid` with `bits >= requirement.bits`:
///    [`Decision::RateLimitToken`] (per-token limiter, then per-IP-block cap);
/// 6. `navigation`: [`Decision::Challenge`] with `requirement.bits`;
/// 7. otherwise: [`Decision::TooManyRequests`].
pub fn decide(facts: &Facts) -> Decision {
    match facts.route {
        // Row 1.
        RouteMatch::Route {
            action: ActionKind::Pass,
            ..
        } => Decision::Pass,
        // Row 2.
        RouteMatch::Route {
            index,
            action: ActionKind::RateLimit,
        } => Decision::RateLimitIp { route: index },
        RouteMatch::Default
        | RouteMatch::Route {
            action: ActionKind::Challenge,
            ..
        } => {
            let required = facts.requirement;
            if facts.allowlisted || required.level == 0 {
                // Rows 3 and 4.
                Decision::Pass
            } else if let TokenStatus::Valid(token) = facts.token
                && token.bits >= required.bits
            {
                // Row 5.
                Decision::RateLimitToken { token_id: token.id }
            } else if facts.navigation {
                // Row 6.
                Decision::Challenge {
                    bits: required.bits,
                }
            } else {
                // Row 7.
                Decision::TooManyRequests
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RouteAction;
    use crate::token::VerifiedToken;
    use ipnet::IpNet;
    use proptest::prelude::*;
    use std::num::NonZeroU32;

    #[test]
    fn route_match_accessors() {
        assert_eq!(RouteMatch::Default.action(), ActionKind::Challenge);
        assert_eq!(RouteMatch::Default.index(), None);
        let m = RouteMatch::Route {
            index: 3,
            action: ActionKind::Pass,
        };
        assert_eq!(m.action(), ActionKind::Pass);
        assert_eq!(m.index(), Some(3));
    }

    #[test]
    fn reserved_paths() {
        for path in [
            "/.powgate",
            "/.powgate/",
            "/.powgate/verify",
            "/.powgate/a/b?",
        ] {
            assert!(is_reserved(path.as_bytes()), "{path}");
        }
        for path in [
            "",
            "/",
            "/.powgatex",
            "/.powgate.",
            "/.powgate%2fverify",
            "/.POWGATE/verify",
            "//.powgate/verify",
            "/x/.powgate/verify",
            ".powgate/verify",
        ] {
            assert!(!is_reserved(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn suspicious_path_edge_cases() {
        for path in [
            ".",
            "..",
            "/a/.;x/b",
            "/a/..;",
            "/a/%2e%2E",
            "/a/%2E.",
            "/%2F",
            "/%5C",
            "/%5c",
            "/%00",
            "/a\\b",
            "\\",
        ] {
            assert!(is_suspicious_path(path.as_bytes()), "{path}");
        }
        for path in [
            "",
            "/",
            "//",
            "/a/;/b",
            "/a/;../b",
            "/a/.%2",
            "/a/%2E%2E%2E",
            "/a/%2e%2",
            "/%2",
            "/%0",
            "/%01",
            "/%5",
            "/%2g",
            "/a/.x",
            "/a/x.",
            "/a/%252e%252e/b",
        ] {
            assert!(!is_suspicious_path(path.as_bytes()), "{path}");
        }
        // Arbitrary non-UTF-8 bytes are not suspicious by themselves.
        assert!(!is_suspicious_path(b"/\xff\xfe/\x80"));
    }

    fn route(prefix: &str, action: RouteAction) -> Route {
        Route {
            prefix: prefix.to_owned(),
            action,
        }
    }

    fn ratelimit() -> RouteAction {
        RouteAction::RateLimit {
            per_ip_rps: NonZeroU32::MIN,
            burst: NonZeroU32::MIN,
        }
    }

    #[test]
    fn route_matching() {
        let routes = [
            route("/api/", ratelimit()),
            route("/api/public", RouteAction::Pass),
            route("/search", RouteAction::Challenge { adaptive: None }),
        ];
        let at = |index, action| RouteMatch::Route { index, action };
        assert_eq!(
            match_route(b"/api/x", &routes),
            at(0, ActionKind::RateLimit)
        );
        // The first match wins, even if a later prefix is longer.
        assert_eq!(
            match_route(b"/api/public/x", &routes),
            at(0, ActionKind::RateLimit)
        );
        assert_eq!(
            match_route(b"/search?q=1", &routes),
            at(2, ActionKind::Challenge)
        );
        assert_eq!(match_route(b"/Search", &routes), RouteMatch::Default);
        assert_eq!(match_route(b"/ap", &routes), RouteMatch::Default);
        assert_eq!(match_route(b"", &routes), RouteMatch::Default);
        // Suspicious paths match no route, whatever their prefix.
        assert_eq!(match_route(b"/api/../admin", &routes), RouteMatch::Default);
        assert_eq!(match_route(b"/api/a%2Fb", &routes), RouteMatch::Default);
        assert_eq!(match_route(b"/api/x", &[]), RouteMatch::Default);
    }

    #[test]
    fn allowlist_uses_normalized_addresses() {
        let net: IpNet = "10.0.0.0/8".parse().unwrap();
        let set = IpSet::new([net]);
        assert!(is_allowlisted(&set, "10.1.2.3".parse().unwrap()));
        assert!(is_allowlisted(&set, "::ffff:10.1.2.3".parse().unwrap()));
        assert!(!is_allowlisted(&set, "11.0.0.1".parse().unwrap()));
        assert!(!is_allowlisted(&set, "::a01:203".parse().unwrap()));
        assert!(!is_allowlisted(
            &IpSet::default(),
            "10.1.2.3".parse().unwrap()
        ));
    }

    #[test]
    fn navigation_trims_only_sp_and_htab() {
        let html: &[&[u8]] = &[b"text/html"];
        assert!(wants_html(Some(b"\t navigate \t"), &[]));
        assert!(wants_html(Some(b"NAVIGATE"), &[]));
        for mode in [
            &b"\rnavigate"[..],
            b"navigate\n",
            b"navigate\x0c",
            b"",
            b" ",
        ] {
            assert!(!wants_html(Some(mode), html), "{mode:?}");
        }
        // A present Sec-Fetch-Mode wins over Accept, even when empty.
        assert!(!wants_html(Some(b""), html));
        // Each Accept line is searched on its own.
        assert!(!wants_html(None, &[b"text/", b"html"]));
        assert!(wants_html(None, &[b"application/json;q=1, Text/HTML"]));
        assert!(is_navigation(b"HEAD", None, html));
        for method in [&b"POST"[..], b"get", b"GET ", b" GET", b"", b"HEADER"] {
            assert!(!is_navigation(method, None, html), "{method:?}");
            assert!(!is_navigation(method, Some(b"navigate"), &[]), "{method:?}");
        }
    }

    #[test]
    fn loopback_host_edge_cases() {
        for host in [
            "LOCALHOST",
            "LocalHost:1",
            "[::1]:65535",
            "[::1]:0",
            "127.0.0.1:00000",
            "127.0.0.1:99999",
        ] {
            assert!(is_loopback_host(Some(host.as_bytes())), "{host}");
        }
        for host in [
            "localhost:",
            "localhost:+80",
            "localhost:-1",
            "localhost:8080 ",
            "localhost: 8080",
            "127.0.0.1:000000",
            "127.0.0.1\t",
            "[::1]:",
            "[0:0:0:0:0:0:0:1]",
            "127.1",
            "localhost:80:80",
            "localhostlocalhost",
        ] {
            assert!(!is_loopback_host(Some(host.as_bytes())), "{host}");
        }
        assert!(!is_loopback_host(Some("localhost:\u{663}".as_bytes())));
        assert!(!is_loopback_host(Some(b"localhost\x00")));
    }

    fn facts(route: RouteMatch, level: u8, bits: u8, token: TokenStatus, nav: bool) -> Facts {
        Facts {
            allowlisted: false,
            route,
            requirement: Requirement { level, bits },
            token,
            navigation: nav,
        }
    }

    fn valid(bits: u8) -> TokenStatus {
        TokenStatus::Valid(VerifiedToken {
            exp: 1_767_227_400,
            bits,
            id: 0x0123_4567_89ab_cdef,
        })
    }

    #[test]
    fn decision_rows() {
        let challenge = RouteMatch::Route {
            index: 4,
            action: ActionKind::Challenge,
        };
        let pass = RouteMatch::Route {
            index: 1,
            action: ActionKind::Pass,
        };
        let limited = RouteMatch::Route {
            index: 2,
            action: ActionKind::RateLimit,
        };
        // Rows 1 and 2 ignore everything else, including the allowlist.
        let mut f = facts(pass, 2, 20, TokenStatus::Missing, true);
        assert_eq!(decide(&f), Decision::Pass);
        f.route = limited;
        assert_eq!(decide(&f), Decision::RateLimitIp { route: 2 });
        f.allowlisted = true;
        assert_eq!(decide(&f), Decision::RateLimitIp { route: 2 });
        // Row 3.
        f.route = challenge;
        assert_eq!(decide(&f), Decision::Pass);
        // Row 4: level 0 passes even with stray bits.
        let f = facts(RouteMatch::Default, 0, 16, TokenStatus::Invalid, true);
        assert_eq!(decide(&f), Decision::Pass);
        // Row 5: bits >= B, whether or not the request is a navigation.
        for nav in [false, true] {
            for bits in [16, 17, 255] {
                let f = facts(challenge, 1, 16, valid(bits), nav);
                assert_eq!(
                    decide(&f),
                    Decision::RateLimitToken {
                        token_id: 0x0123_4567_89ab_cdef
                    }
                );
            }
        }
        // Rows 6 and 7: a valid token with too few bits counts as none.
        for token in [
            TokenStatus::Missing,
            TokenStatus::Invalid,
            TokenStatus::Expired,
            valid(15),
            valid(0),
        ] {
            let f = facts(RouteMatch::Default, 2, 16, token, true);
            assert_eq!(decide(&f), Decision::Challenge { bits: 16 });
            let f = facts(RouteMatch::Default, 2, 16, token, false);
            assert_eq!(decide(&f), Decision::TooManyRequests);
        }
    }

    // --- Literal ports of the reference implementation (gen_vectors.py) ---

    fn reference_is_suspicious(path: &[u8]) -> bool {
        if path.contains(&b'\\') {
            return true;
        }
        let low = path.to_ascii_lowercase();
        let contains = |needle: &[u8]| low.windows(needle.len()).any(|w| w == needle);
        if contains(b"%2f") || contains(b"%5c") || contains(b"%00") {
            return true;
        }
        path.split(|&b| b == b'/').any(|segment| {
            let segment = segment.split(|&b| b == b';').next().unwrap();
            let replaced = replace(&replace(segment, b"%2e", b"."), b"%2E", b".");
            replaced == b"." || replaced == b".."
        })
    }

    /// Python's `bytes.replace`: non-overlapping occurrences, left to right.
    fn replace(haystack: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < haystack.len() {
            if haystack[i..].starts_with(from) {
                out.extend_from_slice(to);
                i += from.len();
            } else {
                out.push(haystack[i]);
                i += 1;
            }
        }
        out
    }

    fn reference_is_loopback(host: Option<&[u8]>) -> bool {
        let Some(host) = host else { return false };
        let h = host.to_ascii_lowercase();
        for name in [&b"localhost"[..], b"127.0.0.1", b"[::1]"] {
            if h == name {
                return true;
            }
            let mut with_colon = name.to_vec();
            with_colon.push(b':');
            if h.starts_with(&with_colon) {
                let port = &h[with_colon.len()..];
                return (1..=5).contains(&port.len()) && port.iter().all(u8::is_ascii_digit);
            }
        }
        false
    }

    fn reference_wants_html(mode: Option<&[u8]>, accept: &[Vec<u8>]) -> bool {
        match mode {
            Some(mode) => {
                let start = mode.iter().position(|&b| b != b' ' && b != b'\t');
                let end = mode.iter().rposition(|&b| b != b' ' && b != b'\t');
                let trimmed = match (start, end) {
                    (Some(s), Some(e)) => &mode[s..=e],
                    _ => &[][..],
                };
                // Python: `mode.strip(b" \t").lower() == b"navigate"`.
                let lowered = trimmed.to_ascii_lowercase();
                lowered == b"navigate"
            }
            None => accept
                .iter()
                .any(|a| a.to_ascii_lowercase().windows(9).any(|w| w == b"text/html")),
        }
    }

    /// PROTOCOL.md §7.4 as a list of rows, the first matching one deciding.
    fn reference_decide(f: &Facts) -> Decision {
        let action = f.route.action();
        let token_ok = matches!(f.token, TokenStatus::Valid(t) if t.bits >= f.requirement.bits);
        let level = f.requirement.level;
        let rows: [(bool, Decision); 7] = [
            (action == ActionKind::Pass, Decision::Pass),
            (
                action == ActionKind::RateLimit,
                Decision::RateLimitIp {
                    route: f.route.index().unwrap_or(usize::MAX),
                },
            ),
            (f.allowlisted, Decision::Pass),
            (level == 0, Decision::Pass),
            (
                token_ok,
                Decision::RateLimitToken {
                    token_id: match f.token {
                        TokenStatus::Valid(t) => t.id,
                        _ => 0,
                    },
                },
            ),
            (
                f.navigation,
                Decision::Challenge {
                    bits: f.requirement.bits,
                },
            ),
            (true, Decision::TooManyRequests),
        ];
        rows.into_iter().find(|(applies, _)| *applies).unwrap().1
    }

    /// Bytes drawn mostly from the characters the path rules look at.
    fn path_bytes() -> impl Strategy<Value = Vec<u8>> {
        let alphabet = b"/.%25eEfFcC0;\\a".to_vec();
        prop::collection::vec(
            prop_oneof![4 => prop::sample::select(alphabet), 1 => any::<u8>()],
            0..24,
        )
    }

    fn host_bytes() -> impl Strategy<Value = Vec<u8>> {
        let alphabet = b"localhostLOCALHOST127.0[]::19 \t".to_vec();
        prop::collection::vec(
            prop_oneof![8 => prop::sample::select(alphabet), 1 => any::<u8>()],
            0..20,
        )
    }

    fn token_status() -> impl Strategy<Value = TokenStatus> {
        prop_oneof![
            Just(TokenStatus::Missing),
            Just(TokenStatus::Invalid),
            Just(TokenStatus::Expired),
            (any::<u64>(), any::<u8>(), any::<u64>())
                .prop_map(|(exp, bits, id)| TokenStatus::Valid(VerifiedToken { exp, bits, id })),
        ]
    }

    fn route_match() -> impl Strategy<Value = RouteMatch> {
        prop_oneof![
            Just(RouteMatch::Default),
            (
                any::<usize>(),
                prop::sample::select(vec![
                    ActionKind::Pass,
                    ActionKind::RateLimit,
                    ActionKind::Challenge
                ])
            )
                .prop_map(|(index, action)| RouteMatch::Route { index, action }),
        ]
    }

    proptest! {
        #[test]
        fn classifiers_never_panic(
            a in prop::collection::vec(any::<u8>(), 0..300),
            b in prop::collection::vec(any::<u8>(), 0..300),
            lines in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..40), 0..4),
        ) {
            let lines: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
            let routes = [
                route("/", RouteAction::Pass),
                route("/x", ratelimit()),
            ];
            let _ = is_reserved(&a);
            let _ = is_suspicious_path(&a);
            let _ = match_route(&a, &routes);
            let _ = is_loopback_host(Some(&a));
            let _ = wants_html(Some(&a), &lines);
            let _ = wants_html(None, &lines);
            let _ = is_navigation(&a, Some(&b), &lines);
            let _ = is_navigation(&a, None, &lines);
        }

        #[test]
        fn suspicious_path_matches_reference(path in path_bytes()) {
            prop_assert_eq!(is_suspicious_path(&path), reference_is_suspicious(&path));
        }

        #[test]
        fn suspicious_paths_match_no_route(path in path_bytes()) {
            let routes = [route("", RouteAction::Pass)];
            let m = match_route(&path, &routes);
            prop_assert_eq!(m == RouteMatch::Default, is_suspicious_path(&path));
        }

        #[test]
        fn loopback_host_matches_reference(host in host_bytes()) {
            prop_assert_eq!(is_loopback_host(Some(&host)), reference_is_loopback(Some(&host)));
        }

        #[test]
        fn wants_html_matches_reference(
            mode in prop::option::of(host_bytes()),
            accept in prop::collection::vec(
                prop::sample::select(vec![
                    b"text/html".to_vec(),
                    b"TEXT/HTML;q=0.1".to_vec(),
                    b"text/htm".to_vec(),
                    b"*/*".to_vec(),
                    b"application/json".to_vec(),
                ]),
                0..3,
            ),
        ) {
            let lines: Vec<&[u8]> = accept.iter().map(Vec::as_slice).collect();
            prop_assert_eq!(
                wants_html(mode.as_deref(), &lines),
                reference_wants_html(mode.as_deref(), &accept)
            );
        }

        #[test]
        fn decide_is_total(
            allowlisted in any::<bool>(),
            route in route_match(),
            level in any::<u8>(),
            bits in any::<u8>(),
            token in token_status(),
            navigation in any::<bool>(),
        ) {
            let f = Facts {
                allowlisted,
                route,
                requirement: Requirement { level, bits },
                token,
                navigation,
            };
            prop_assert_eq!(decide(&f), reference_decide(&f));
        }
    }
}
