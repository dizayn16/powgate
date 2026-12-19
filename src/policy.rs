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
    let _ = path;
    todo!("Phase 2")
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
    let _ = path;
    todo!("Phase 2")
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
    let _ = (path, routes);
    todo!("Phase 2")
}

/// Whether the client is allowlisted: `allowlist.contains(client_ip)` (which
/// normalizes IPv4-mapped addresses).
pub fn is_allowlisted(allowlist: &IpSet, client_ip: IpAddr) -> bool {
    let _ = (allowlist, client_ip);
    todo!("Phase 2")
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
    let _ = (sec_fetch_mode, accept);
    todo!("Phase 2")
}

/// Whether a request is a page navigation (PROTOCOL.md §7.5): `method` is exactly
/// `GET` or `HEAD` (case-sensitive) and [`wants_html`] holds.
///
/// This only selects the *kind* of refusal (challenge page vs `429`); no header
/// ever grants access.
pub fn is_navigation(method: &[u8], sec_fetch_mode: Option<&[u8]>, accept: &[&[u8]]) -> bool {
    let _ = (method, sec_fetch_mode, accept);
    todo!("Phase 2")
}

/// Admin API guard against DNS rebinding (PROTOCOL.md §7.9): whether `host` (the
/// first `Host` field line, `None` if absent) is, ASCII-case-insensitively,
/// `localhost`, `127.0.0.1` or `[::1]`, optionally followed by `:` and 1 to 5 ASCII
/// digits. No trimming; anything else (including other loopback addresses and a
/// trailing dot) is rejected.
pub fn is_loopback_host(host: Option<&[u8]>) -> bool {
    let _ = host;
    todo!("Phase 2")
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
    let _ = facts;
    todo!("Phase 2")
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
