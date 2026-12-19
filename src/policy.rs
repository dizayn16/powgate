//! Request classification and the pure gate decision (PROTOCOL.md §7).
//!
//! Nothing here performs I/O or touches shared state. The server computes the
//! [`Facts`] of a request, calls [`decide`], and executes the [`Decision`]
//! (including the limiter check the decision names, because checking a limiter
//! consumes quota and must only happen when the decision needs it).
//!
//! The rules are pinned by the `normalized_path_cases`, `suspicious_path_cases`,
//! `route_match_cases`, `navigation_cases`, `admin_host_cases` and
//! `decision_cases` entries of `docs/vectors/vectors.json`.

use std::borrow::Cow;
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
/// 2. it contains one of the escapes `%2f`, `%5c`, `%00`, `%25`, `%3b`, `%c0`,
///    `%c1` or `%u`, in any letter case;
/// 3. one of its segments (the pieces between `/` characters), after cutting it at
///    its first `;` and replacing every `%2e` / `%2E` with `.`, is `.` or `..`.
///
/// Only `pass` routes use this rule: a suspicious path never matches one
/// ([`match_route`]).
pub fn is_suspicious_path(path: &[u8]) -> bool {
    path.contains(&b'\\')
        || has_forbidden_escape(path)
        || path.split(|&b| b == b'/').any(is_dot_segment)
}

/// Rule 2 of [`is_suspicious_path`], in any letter case: an encoded separator
/// (`%2f`, `%5c`), NUL (`%00`), double encoding (`%25`), an encoded path-parameter
/// delimiter (`%3b`), an overlong UTF-8 lead byte (`%c0`, `%c1`) or an IIS-style
/// escape (`%u`).
fn has_forbidden_escape(path: &[u8]) -> bool {
    // Every piece after a `%` starts with what that `%` escapes.
    path.split(|&b| b == b'%')
        .skip(1)
        .any(|escaped| match escaped {
            [u, ..] if u.eq_ignore_ascii_case(&b'u') => true,
            [hi, lo, ..] => matches!(
                [hi.to_ascii_lowercase(), lo.to_ascii_lowercase()],
                [b'2', b'f' | b'5']
                    | [b'5', b'c']
                    | [b'0', b'0']
                    | [b'3', b'b']
                    | [b'c', b'0' | b'1']
            ),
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

/// The normal form `N(path)` of a request path (PROTOCOL.md §7.6), which
/// `ratelimit` and `challenge` routes match against:
///
/// 1. decode, in one pass, every escape `%XX` (two hex digits, any case) of an
///    unreserved byte (`A-Z a-z 0-9 - . _ ~`), `/`, `\` or `;`; every other escape
///    (`%25` included) and every `%` that does not start an escape stays as it is,
///    and so does an escape of a hex digit that would complete an escape with the
///    output so far (in `%%34%31`, the `%34`);
/// 2. replace every `\` with `/`;
/// 3. cut every segment (the pieces between `/`) at its first `;`, which drops
///    path parameters;
/// 4. merge every run of `/` into one, and prepend `/` if the path does not start
///    with one;
/// 5. remove dot-segments (RFC 3986 §5.2.4);
/// 6. lowercase ASCII letters.
///
/// The result starts with `/` and contains no `//`, no `.` or `..` segment, no
/// `;`, no `\` and no ASCII uppercase letter; normalizing it again changes nothing.
/// `path` may be any bytes. The work is linear in `path.len()`, and a path that is
/// plainly in normal form already (it starts with `/` and has no `%`, `\`, `;`,
/// ASCII uppercase letter, `//` or `/.`) is returned without allocating.
pub fn normalize_path(path: &[u8]) -> Cow<'_, [u8]> {
    if is_plainly_normal(path) {
        return Cow::Borrowed(path);
    }
    let mut normal = decode_selected(path);
    normalize_segments(&mut normal);
    Cow::Owned(normal)
}

/// A conservative test for `normalize_path(path) == path`: `path` starts with `/`
/// and has no `%`, `\`, `;`, ASCII uppercase letter, `//` or `/.`, so no step of
/// [`normalize_path`] changes it.
fn is_plainly_normal(path: &[u8]) -> bool {
    path.first() == Some(&b'/')
        && !path
            .iter()
            .any(|&b| matches!(b, b'%' | b'\\' | b';') || b.is_ascii_uppercase())
        && !path.windows(2).any(|pair| pair == b"//" || pair == b"/.")
}

/// Step 1 of [`normalize_path`]: one left-to-right pass that decodes the escapes
/// [`decoded_byte`] accepts.
///
/// A decoded hex digit right after `%` or `%` and a hex digit in the output would
/// form an escape that was not in the path (`%%34%31` would become `%41`). Such an
/// escape stays encoded instead, so running this step on its own output changes
/// nothing, and normalizing is idempotent. Decoding again until nothing changes
/// would be idempotent too, but it would turn `/api/%%32e%%32e/x` into `/x`, while
/// an upstream that decodes once sees a path under `/api/`.
fn decode_selected(path: &[u8]) -> Vec<u8> {
    // One spare byte for the `/` that step 4 may prepend.
    let mut out = Vec::with_capacity(path.len().saturating_add(1));
    let mut rest = path;
    while let [first, tail @ ..] = rest {
        if let [b'%', hi, lo, after @ ..] = rest
            && let Some(byte) = decoded_byte(*hi, *lo)
            && !(byte.is_ascii_hexdigit() && ends_with_partial_escape(&out))
        {
            out.push(byte);
            rest = after;
        } else {
            out.push(*first);
            rest = tail;
        }
    }
    out
}

/// Whether `out` ends with `%`, or with `%` and one hex digit: the start of an
/// escape that a hex digit written next would continue.
fn ends_with_partial_escape(out: &[u8]) -> bool {
    match out {
        [.., b'%'] => true,
        [.., b'%', digit] => digit.is_ascii_hexdigit(),
        _ => false,
    }
}

/// The byte that the escape `%{hi}{lo}` stands for, if step 1 of
/// [`normalize_path`] decodes it: an unreserved byte (`A-Z a-z 0-9 - . _ ~`), `/`,
/// `\` or `;`.
fn decoded_byte(hi: u8, lo: u8) -> Option<u8> {
    let byte = (hex_value(hi)? << 4) | hex_value(lo)?;
    let decoded = byte.is_ascii_alphanumeric()
        || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/' | b'\\' | b';');
    decoded.then_some(byte)
}

/// The value of an ASCII hex digit (either case).
fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// Steps 2 to 6 of [`normalize_path`], in place on the result of step 1.
///
/// The path is read as if it started with `/`. Every byte is copied to a position
/// no later than the one it is read from, so the output never overwrites unread
/// input: `/` and `\` end the current segment, `;` drops the rest of it, and other
/// bytes are copied lowercased. An ended segment is kept followed by `/`, unless it
/// is empty (a run of slashes), `.` or `..` ([`end_segment`]).
fn normalize_segments(buf: &mut Vec<u8>) {
    match buf.first_mut() {
        Some(first @ (b'/' | b'\\')) => *first = b'/',
        _ => buf.insert(0, b'/'),
    }
    // `buf[..len]` is the output so far: `/`, every kept segment followed by `/`,
    // then the current segment, which starts at `segment` (so `buf[segment - 1]` is
    // always `/`).
    let mut len = 1;
    let mut segment = 1;
    // Whether the rest of the current segment is a path parameter.
    let mut cut = false;
    let mut read = 1;
    while let Some(&byte) = buf.get(read) {
        read += 1;
        match byte {
            b'/' | b'\\' => {
                len = end_segment(buf, segment, len);
                if len > segment {
                    buf[len] = b'/';
                    len += 1;
                }
                segment = len;
                cut = false;
            }
            _ if cut => {}
            b';' => cut = true,
            _ => {
                buf[len] = byte.to_ascii_lowercase();
                len += 1;
            }
        }
    }
    len = end_segment(buf, segment, len);
    buf.truncate(len);
}

/// Ends the segment `buf[segment..len]` of [`normalize_segments`] and returns the
/// new output length: a `.` segment is dropped, a `..` segment is dropped together
/// with the segment before it (if any), any other segment is kept.
fn end_segment(buf: &[u8], segment: usize, len: usize) -> usize {
    match &buf[segment..len] {
        b"." => segment,
        b".." => buf[..segment - 1]
            .iter()
            .rposition(|&b| b == b'/')
            .map_or(segment, |slash| slash + 1),
        _ => len,
    }
}

/// Which route a request matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RouteMatch {
    /// No route matched: action `challenge`, no route engine, no route limiter.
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

/// Route matching (PROTOCOL.md §7.6): the first route, in configuration order, that
/// matches `path` (the raw path, as for [`is_suspicious_path`]) under its own rule,
/// or [`RouteMatch::Default`] if none does.
///
/// * A `pass` route matches iff its `prefix` is a byte-wise prefix of `path`
///   (case-sensitive, no decoding) and `path` is not [suspicious](is_suspicious_path).
/// * A `ratelimit` or `challenge` route matches iff the [normal form](normalize_path)
///   of its `prefix` is a byte-wise prefix of the normal form of `path`.
///
/// Other spellings of a path (`/%61pi/x`, `//api/x`, `/API/x`, `/x/../api/x`) thus
/// reach the `ratelimit` and `challenge` routes that the upstream may resolve them
/// to, but never a `pass` route. The suspicious check and the normal form of `path`
/// are each computed at most once, and only when a route needs them.
pub fn match_route(path: &[u8], routes: &[Route]) -> RouteMatch {
    let mut suspicious = None;
    let mut normalized = None;
    for (index, route) in routes.iter().enumerate() {
        let prefix = route.prefix.as_bytes();
        let action = route.action.kind();
        let matched = match action {
            ActionKind::Pass => {
                path.starts_with(prefix)
                    && !*suspicious.get_or_insert_with(|| is_suspicious_path(path))
            }
            ActionKind::RateLimit | ActionKind::Challenge => normalized
                .get_or_insert_with(|| normalize_path(path))
                .starts_with(&normalize_path(prefix)),
        };
        if matched {
            return RouteMatch::Route { index, action };
        }
    }
    RouteMatch::Default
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
            // Double encoding, an encoded `;`, IIS escapes and overlong UTF-8.
            "/a/%252e%252e/b",
            "/%25",
            "%25",
            "/a/..%3b/b",
            "/%3B",
            "/%u002e",
            "/%U",
            "%u",
            "/%%u",
            "/%c0%ae",
            "/%C0",
            "/%c1",
            "/%C1%9C",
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
            "/%2%5",
            "/%3",
            "/%3%b",
            "/%3a",
            "/%c",
            "/%c2%a0",
            "/%5u",
            "/u",
            "/%",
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

    fn challenge() -> RouteAction {
        RouteAction::Challenge { adaptive: None }
    }

    #[test]
    fn route_matching() {
        let routes = [
            route("/api/", ratelimit()),
            route("/api/public", RouteAction::Pass),
            route("/search", challenge()),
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
        assert_eq!(match_route(b"/ap", &routes), RouteMatch::Default);
        assert_eq!(match_route(b"", &routes), RouteMatch::Default);
        assert_eq!(match_route(b"/api/x", &[]), RouteMatch::Default);
        // `ratelimit` and `challenge` routes match the normal form ...
        for path in [
            &b"/API/x"[..],
            b"/%61pi/x",
            b"//api/x",
            b"/x/../api/y",
            b"/api/a%2Fb",
            b"/api;v=1/x",
            b"/api\\x",
        ] {
            assert_eq!(
                match_route(path, &routes),
                at(0, ActionKind::RateLimit),
                "{path:?}"
            );
        }
        assert_eq!(
            match_route(b"/%73earch", &routes),
            at(2, ActionKind::Challenge)
        );
        assert_eq!(
            match_route(b"/Search", &routes),
            at(2, ActionKind::Challenge)
        );
        // ... so a dot-segment can also lead out of them.
        assert_eq!(match_route(b"/api/../admin", &routes), RouteMatch::Default);
        assert_eq!(
            match_route(b"/api/../search", &routes),
            at(2, ActionKind::Challenge)
        );
    }

    #[test]
    fn pass_routes_need_the_exact_spelling() {
        let routes = [
            route("/webhooks/", RouteAction::Pass),
            route("/login", ratelimit()),
        ];
        let pass = RouteMatch::Route {
            index: 0,
            action: ActionKind::Pass,
        };
        assert_eq!(match_route(b"/webhooks/github", &routes), pass);
        assert_eq!(match_route(b"/webhooks//github", &routes), pass);
        // Spellings that an upstream may resolve to a `pass` path, or from one to
        // somewhere else, fall through to the later routes or to `Default`.
        for path in [
            &b"/WEBHOOKS/github"[..],
            b"/%77ebhooks/github",
            b"//webhooks/github",
            b"/x/../webhooks/github",
            b"/webhooks/../admin",
            b"/webhooks/%2e%2e/admin",
            b"/webhooks/%252e%252e/admin",
            b"/webhooks/..%3b/admin",
            b"/webhooks/%u002e%u002e/admin",
            b"/webhooks/%c0%ae%c0%ae/admin",
            b"/webhooks\\..\\admin",
        ] {
            assert_eq!(match_route(path, &routes), RouteMatch::Default, "{path:?}");
        }
        assert_eq!(
            match_route(b"/webhooks/../login", &routes),
            RouteMatch::Route {
                index: 1,
                action: ActionKind::RateLimit
            }
        );
    }

    #[test]
    fn routes_are_tried_in_order_each_under_its_own_rule() {
        let at = |index, action| RouteMatch::Route { index, action };
        // An earlier `ratelimit` route wins over a later `pass` route that the raw
        // path matches.
        let routes = [
            route("/API/", ratelimit()),
            route("/api/public", RouteAction::Pass),
        ];
        assert_eq!(
            match_route(b"/api/public/x", &routes),
            at(0, ActionKind::RateLimit)
        );
        // An earlier `pass` route wins over a later `challenge` route ...
        let routes = [
            route("/api/public/", RouteAction::Pass),
            route("/", challenge()),
        ];
        assert_eq!(
            match_route(b"/api/public/x", &routes),
            at(0, ActionKind::Pass)
        );
        // ... but only for the exact spelling.
        assert_eq!(
            match_route(b"/api/Public/x", &routes),
            at(1, ActionKind::Challenge)
        );
        // Prefixes are normalized too.
        let routes = [route("/Login;x", ratelimit())];
        assert_eq!(
            match_route(b"/login/x", &routes),
            at(0, ActionKind::RateLimit)
        );
    }

    #[test]
    fn normalize_step_1_decodes_unreserved_bytes_and_separators() {
        for (path, expected) in [
            ("/%61pi/%41%5A", "/api/az"),
            ("/%30%39%2D%2e%5F%7E%7e", "/09-._~~"),
            ("/a%2Fb%2fc", "/a/b/c"),
            ("/a%5Cb%5cc", "/a/b/c"),
            ("/a%3Bx/b%3bx", "/a/b"),
            ("/a%2E%2e/%2e%2E", "/"),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_1_keeps_other_escapes_and_lone_percent_signs() {
        for (path, expected) in [
            ("/a%20b", "/a%20b"),
            ("/%3A%3f%23%40%2B%2C", "/%3a%3f%23%40%2b%2c"),
            ("/%00/%7F/%80/%C3%A9", "/%00/%7f/%80/%c3%a9"),
            ("/%2541", "/%2541"),
            ("/%u0041", "/%u0041"),
            ("/%", "/%"),
            ("/a%", "/a%"),
            ("/%4", "/%4"),
            ("/%4g", "/%4g"),
            ("/%g4", "/%g4"),
            ("/%%", "/%%"),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_1_never_forms_a_new_escape() {
        for (path, expected) in [
            // A hex digit that would complete `%` or `%` and a hex digit in the
            // output stays encoded ...
            ("/%%34%31", "/%%341"),
            ("/%4%31", "/%4%31"),
            ("/%%61", "/%%61"),
            ("/%a%61", "/%a%61"),
            ("/%%32e%%32e/x", "/%%32e%%32e/x"),
            ("/api/%%32e%%32e/x", "/api/%%32e%%32e/x"),
            ("/%3%3%3%31", "/%3%3%3%31"),
            ("/%%%32%35", "/%%%325"),
            ("/%2%30", "/%2%30"),
            // ... other decoded bytes cannot form one.
            ("/%%67", "/%g"),
            ("/%a%67", "/%ag"),
            ("/%%2F", "/%/"),
            ("/%4%2F", "/%4/"),
            ("/%%5C", "/%/"),
            ("/%%3B", "/%"),
            // `%25` is never decoded, so neither is what it encodes.
            ("/%25%34%31", "/%2541"),
            ("/%252F", "/%252f"),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_2_turns_backslashes_into_slashes() {
        for (path, expected) in [
            ("/a\\b", "/a/b"),
            ("\\a", "/a"),
            ("\\", "/"),
            ("/a\\\\b\\", "/a/b/"),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_3_cuts_path_parameters() {
        for (path, expected) in [
            ("/a;x/b", "/a/b"),
            ("/a;x;y/b;z", "/a/b"),
            ("/a;x/b%2Fc", "/a/b/c"),
            ("/a;x%2Fb", "/a/b"),
            ("/a;x\\b", "/a/b"),
            ("/;x/a", "/a"),
            (";x/a", "/a"),
            ("/a/;", "/a/"),
            ("/..;x/a", "/a"),
            ("/a/.;x", "/a/"),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_4_merges_slashes_and_makes_the_path_absolute() {
        for (path, expected) in [
            ("//a///b", "/a/b"),
            ("/a/", "/a/"),
            ("/a//", "/a/"),
            ("///", "/"),
            ("", "/"),
            ("a", "/a"),
            ("a/b", "/a/b"),
            ("*", "/*"),
            ("%2Fa", "/a"),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_5_removes_dot_segments() {
        for (path, expected) in [
            // RFC 3986 §5.2.4.
            ("/a/b/c/./../../g", "/a/g"),
            ("mid/content=5/../6", "/mid/6"),
            // RFC 3986 §5.4, with the base path `/b/c/d;p` already merged.
            ("/b/c/g", "/b/c/g"),
            ("/b/c/./g", "/b/c/g"),
            ("/b/c/g/", "/b/c/g/"),
            ("/b/c/.", "/b/c/"),
            ("/b/c/./", "/b/c/"),
            ("/b/c/..", "/b/"),
            ("/b/c/../", "/b/"),
            ("/b/c/../g", "/b/g"),
            ("/b/c/../..", "/"),
            ("/b/c/../../", "/"),
            ("/b/c/../../g", "/g"),
            ("/b/c/../../../g", "/g"),
            ("/b/c/../../../../g", "/g"),
            ("/./g", "/g"),
            ("/../g", "/g"),
            ("/b/c/g.", "/b/c/g."),
            ("/b/c/.g", "/b/c/.g"),
            ("/b/c/g..", "/b/c/g.."),
            ("/b/c/..g", "/b/c/..g"),
            ("/b/c/./../g", "/b/g"),
            ("/b/c/./g/.", "/b/c/g/"),
            ("/b/c/g/./h", "/b/c/g/h"),
            ("/b/c/g/../h", "/b/c/h"),
            // Merged slashes do not count as segments.
            ("/a//../b", "/b"),
            ("/.", "/"),
            ("/..", "/"),
            (".", "/"),
            ("..", "/"),
            ("/...", "/..."),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_6_lowercases_ascii_letters_only() {
        assert_eq!(normalize("/API/Search"), "/api/search");
        assert_eq!(normalize("/%C3%89"), "/%c3%89");
        assert_eq!(
            normalize_path("/\u{c9}T\u{130}".as_bytes()),
            "/\u{c9}t\u{130}".as_bytes()
        );
        assert_eq!(normalize_path(b"/\xff\xc0A"), &b"/\xff\xc0a"[..]);
    }

    #[test]
    fn normalize_borrows_paths_that_are_plainly_normal() {
        for path in ["/", "/api/v1", "/a-b_c~d.e/x.y/", "/a..b/c.."] {
            assert!(
                matches!(normalize_path(path.as_bytes()), Cow::Borrowed(_)),
                "{path}"
            );
        }
        // Paths that some step might change are normalized, even when the result
        // is the same.
        for path in ["", "a", "/A", "/%20", "/a;", "/a\\", "//", "/.a", "/a/."] {
            assert!(
                matches!(normalize_path(path.as_bytes()), Cow::Owned(_)),
                "{path}"
            );
        }
        assert_eq!(normalize("/.a"), "/.a");
        assert_eq!(normalize("/%20"), "/%20");
    }

    /// `normalize_path` as a string, for readable assertions.
    fn normalize(path: &str) -> String {
        String::from_utf8(normalize_path(path.as_bytes()).into_owned()).unwrap()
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
        let escapes: [&[u8]; 8] = [
            b"%2f", b"%5c", b"%00", b"%25", b"%3b", b"%c0", b"%c1", b"%u",
        ];
        if escapes.into_iter().any(contains) {
            return true;
        }
        path.split(|&b| b == b'/').any(|segment| {
            let segment = segment.split(|&b| b == b';').next().unwrap();
            let replaced = replace(&replace(segment, b"%2e", b"."), b"%2E", b".");
            replaced == b"." || replaced == b".."
        })
    }

    /// `decode_selected`: one left-to-right pass over `path`.
    fn reference_decode(path: &[u8]) -> Vec<u8> {
        let decoded = |b: u8| b.is_ascii_alphanumeric() || b"-._~/\\;".contains(&b);
        let mut out: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < path.len() {
            let escape = path
                .get(i..i + 3)
                .filter(|e| e[0] == b'%' && e[1].is_ascii_hexdigit() && e[2].is_ascii_hexdigit());
            if let Some(escape) = escape {
                let digits = std::str::from_utf8(&escape[1..]).unwrap();
                let byte = u8::from_str_radix(digits, 16).unwrap();
                let n = out.len();
                let partial = out.ends_with(b"%")
                    || (n >= 2 && out[n - 2] == b'%' && out[n - 1].is_ascii_hexdigit());
                if decoded(byte) && !(byte.is_ascii_hexdigit() && partial) {
                    out.push(byte);
                    i += 3;
                    continue;
                }
            }
            out.push(path[i]);
            i += 1;
        }
        out
    }

    /// `remove_dot_segments`: RFC 3986 §5.2.4, literally.
    fn reference_remove_dot_segments(path: &[u8]) -> Vec<u8> {
        let slash_then = |rest: &[u8]| [&b"/"[..], rest].concat();
        let mut input = path.to_vec();
        let mut out = Vec::new();
        while !input.is_empty() {
            if input.starts_with(b"../") {
                input = input[3..].to_vec();
            } else if input.starts_with(b"./") {
                input = input[2..].to_vec();
            } else if input.starts_with(b"/./") {
                input = slash_then(&input[3..]);
            } else if input == b"/." {
                input = b"/".to_vec();
            } else if input.starts_with(b"/../") || input == b"/.." {
                input = slash_then(input.get(4..).unwrap_or_default());
                let last = out.iter().rposition(|&b| b == b'/').unwrap_or(0);
                out.truncate(last);
            } else if input == b"." || input == b".." {
                input.clear();
            } else {
                let from = usize::from(input.starts_with(b"/"));
                let end = input[from..]
                    .iter()
                    .position(|&b| b == b'/')
                    .map_or(input.len(), |i| i + from);
                out.extend(input.drain(..end));
            }
        }
        out
    }

    /// `normalize_path`, one step at a time.
    fn reference_normalize(path: &[u8]) -> Vec<u8> {
        let path: Vec<u8> = reference_decode(path)
            .iter()
            .map(|&b| if b == b'\\' { b'/' } else { b })
            .collect();
        let segments: Vec<&[u8]> = path
            .split(|&b| b == b'/')
            .map(|s| s.split(|&b| b == b';').next().unwrap())
            .collect();
        let path = segments.join(&b'/');
        let mut merged = Vec::new();
        for b in path {
            if !(b == b'/' && merged.last() == Some(&b'/')) {
                merged.push(b);
            }
        }
        if !merged.starts_with(b"/") {
            merged.insert(0, b'/');
        }
        reference_remove_dot_segments(&merged).to_ascii_lowercase()
    }

    /// `match_route`.
    fn reference_match_route(path: &[u8], routes: &[Route]) -> RouteMatch {
        for (index, route) in routes.iter().enumerate() {
            let prefix = route.prefix.as_bytes();
            let action = route.action.kind();
            let matched = if action == ActionKind::Pass {
                path.starts_with(prefix) && !reference_is_suspicious(path)
            } else {
                reference_normalize(path).starts_with(&reference_normalize(prefix))
            };
            if matched {
                return RouteMatch::Route { index, action };
            }
        }
        RouteMatch::Default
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
        let alphabet = b"/.%25eEfFcC01;\\aA3bBuU46".to_vec();
        prop::collection::vec(
            prop_oneof![4 => prop::sample::select(alphabet), 1 => any::<u8>()],
            0..24,
        )
    }

    /// Up to five routes with short prefixes over the same kind of alphabet (not
    /// necessarily valid in a configuration) and any actions.
    fn route_table() -> impl Strategy<Value = Vec<Route>> {
        let prefix = prop::collection::vec(prop::sample::select(b"/.%2eE;\\aA4".to_vec()), 0..6)
            .prop_map(|tail| format!("/{}", String::from_utf8(tail).unwrap()));
        let action = prop::sample::select(vec![RouteAction::Pass, ratelimit(), challenge()]);
        prop::collection::vec(
            (prefix, action).prop_map(|(prefix, action)| Route { prefix, action }),
            0..5,
        )
    }

    /// Whether `normal` has the shape that `normalize_path` promises.
    fn is_normal_shape(normal: &[u8]) -> bool {
        normal.starts_with(b"/")
            && !normal.windows(2).any(|pair| pair == b"//")
            && !normal
                .split(|&b| b == b'/')
                .any(|s| s == b"." || s == b"..")
            && !normal
                .iter()
                .any(|&b| matches!(b, b';' | b'\\') || b.is_ascii_uppercase())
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
            let _ = normalize_path(&a);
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
        fn normalize_never_panics_and_is_idempotent(
            path in prop::collection::vec(any::<u8>(), 0..300),
        ) {
            let normal = normalize_path(&path);
            prop_assert!(is_normal_shape(&normal), "{:?} -> {:?}", path, normal);
            prop_assert_eq!(&*normalize_path(&normal), &*normal);
        }

        #[test]
        fn normalize_matches_reference(path in path_bytes()) {
            let normal = normalize_path(&path);
            prop_assert_eq!(&*normal, &reference_normalize(&path)[..]);
            // N(N(p)) = N(p); the result starts with `/` and has no `//` and no
            // `.` or `..` segment.
            prop_assert_eq!(&*normalize_path(&normal), &*normal);
            prop_assert!(is_normal_shape(&normal), "{:?} -> {:?}", path, normal);
            // A borrowed result is the path itself.
            if let Cow::Borrowed(normal) = normal {
                prop_assert_eq!(normal, &path[..]);
            }
        }

        #[test]
        fn match_route_never_panics(
            path in prop::collection::vec(any::<u8>(), 0..300),
            routes in route_table(),
        ) {
            let _ = match_route(&path, &routes);
        }

        #[test]
        fn match_route_matches_reference(path in path_bytes(), routes in route_table()) {
            prop_assert_eq!(match_route(&path, &routes), reference_match_route(&path, &routes));
        }

        /// The safety argument of PROTOCOL.md §7.6: whatever the route table, a
        /// path that matches a `pass` route is the exact raw spelling of its prefix
        /// and not suspicious, and a suspicious path never matches one.
        #[test]
        fn pass_matches_are_exact_and_never_suspicious(
            path in prop_oneof![path_bytes(), prop::collection::vec(any::<u8>(), 0..64)],
            routes in route_table(),
        ) {
            if let RouteMatch::Route { index, action: ActionKind::Pass } = match_route(&path, &routes) {
                prop_assert!(!is_suspicious_path(&path), "{:?}", path);
                prop_assert!(path.starts_with(routes[index].prefix.as_bytes()));
            }
            if is_suspicious_path(&path) {
                prop_assert!(match_route(&path, &routes).action() != ActionKind::Pass);
            }
        }

        /// Normalization only widens `ratelimit` and `challenge` routes: a path that
        /// the strict `pass` rule puts under a prefix in normal form (such as
        /// `/api/`) is under it after normalization too, so a `ratelimit` or
        /// `challenge` route with that prefix matches it.
        #[test]
        fn strict_matches_stay_under_the_prefix(
            prefix in "/([a-z0-9_~-][a-z0-9._~-]{0,2}/?){0,3}",
            tail in path_bytes(),
        ) {
            prop_assert!(is_plainly_normal(prefix.as_bytes()), "{:?}", prefix);
            let path = [prefix.as_bytes(), &tail].concat();
            if !is_suspicious_path(&path) {
                prop_assert!(
                    normalize_path(&path).starts_with(prefix.as_bytes()),
                    "{:?} -> {:?}",
                    path,
                    normalize_path(&path)
                );
                let routes = [route(&prefix, ratelimit())];
                prop_assert_eq!(
                    match_route(&path, &routes),
                    RouteMatch::Route { index: 0, action: ActionKind::RateLimit }
                );
            }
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
