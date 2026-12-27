//! Requests on non-reserved paths (PROTOCOL.md §7.4 to §7.7): classify, decide,
//! then forward, rate-limit, challenge or refuse.

use http::header::{ACCEPT, ACCEPT_LANGUAGE, COOKIE};
use http::request::Parts;
use http::{HeaderMap, Method, Response};
use hyper::body::Incoming;

use super::ConnInfo;
use super::body::ResBody;
use super::forward::{self, Forwarding};
use super::headers::{SEC_FETCH_MODE, first, lines};
use super::respond::{self, CHALLENGE_RETRY_AFTER_SECS, IN_FLIGHT_RETRY_AFTER_SECS, Reason};
use super::state::{State, unix_now};
use super::visitor::Visitor;
use crate::adaptive::{Event, Requirement};
use crate::clientip::ClientContext;
use crate::config::ActionKind;
use crate::policy::{self, Decision, Facts};
use crate::pow::{Challenge, Lang};
use crate::ratelimit::Admission;
use crate::token::{self, TokenStatus};

pub(crate) async fn handle(
    state: &State,
    conn: &ConnInfo,
    parts: Parts,
    body: Incoming,
) -> Response<ResBody> {
    // Only origin-form and absolute-form targets can be forwarded unchanged; the
    // asterisk form and CONNECT's authority form have no path to judge.
    let target = match forward::origin_target(&parts.uri) {
        Some(target) if parts.method != Method::CONNECT => target,
        _ => return respond::bad_request(),
    };
    // Bounds the work of route matching, which normalizes the path in several ways.
    if parts.uri.path().len() > policy::MAX_PATH_LEN {
        return respond::uri_too_long();
    }

    let visitor = Visitor::identify(state, conn.peer, &parts.headers);
    let route = policy::match_route(parts.uri.path().as_bytes(), &state.config.routes);
    // The allowlist only matters on a challenge route (row 3 of §7.4).
    let allowlisted =
        route.action() == ActionKind::Challenge && state.allowlist.contains(visitor.ip);
    // The gate cannot stop an allowlisted client, so the engines do not hear of it: it
    // must not raise the level for others.
    let requirement = if allowlisted {
        Requirement::NONE
    } else {
        state
            .adaptive
            .record_request(route, visitor.concurrency_key)
    };

    // The context and the token only matter while the gate is closed for this request
    // (rows 5 to 7); elsewhere `decide` ignores them, so they are not computed.
    let mut context: Option<ClientContext> = None;
    let mut token = TokenStatus::Missing;
    let mut navigation = false;
    if requirement.is_active() {
        let Ok(ctx) = visitor.context(&parts.headers, &parts.uri) else {
            return respond::bad_request();
        };
        token = token::evaluate(
            &state.key,
            &lines(&parts.headers, &COOKIE),
            &state.config.cookie.name,
            &ctx,
            unix_now(),
        );
        navigation = policy::is_navigation(
            parts.method.as_str().as_bytes(),
            first(&parts.headers, &SEC_FETCH_MODE),
            &lines(&parts.headers, &ACCEPT),
        );
        context = Some(ctx);
    }

    let facts = Facts {
        allowlisted,
        route,
        requirement,
        token,
        navigation,
    };
    let admission = match policy::decide(&facts) {
        Decision::Pass => Admission::Admitted,
        Decision::RateLimitIp { route } => state.limits.check_route(route, visitor.block.key()),
        Decision::RateLimitToken { token_id } => {
            state.limits.check_verified(token_id, visitor.block.key())
        }
        Decision::Challenge { bits } => {
            state
                .adaptive
                .record(route, Event::Challenged, visitor.concurrency_key);
            // `decide` only challenges on a gated route for a client that is not
            // allowlisted, which is exactly when the context was formed above.
            let Some(ctx) = context else {
                return respond::internal_error();
            };
            return challenge(state, &parts.headers, &ctx, bits);
        }
        Decision::TooManyRequests => {
            state
                .adaptive
                .record(route, Event::Challenged, visitor.concurrency_key);
            return too_many_requests(
                state,
                &parts.headers,
                Reason::ChallengeRequired,
                CHALLENGE_RETRY_AFTER_SECS,
            );
        }
    };
    match admission {
        Admission::Admitted => {
            // A place among the IP block's requests in flight, held until the
            // response is complete (by the response body).
            let Some(slot) = state.capacity.in_flight(visitor.concurrency_key) else {
                tracing::debug!("refused: the IP block has too many requests in flight");
                return too_many_requests(
                    state,
                    &parts.headers,
                    Reason::RateLimited,
                    IN_FLIGHT_RETRY_AFTER_SECS,
                );
            };
            let forwarding = Forwarding::new(visitor, route, !allowlisted, &parts);
            let mut response = forward::forward(state, conn, parts, body, target, forwarding).await;
            response.body_mut().hold(slot);
            response
        }
        Admission::Limited { retry_after_secs } => {
            too_many_requests(state, &parts.headers, Reason::RateLimited, retry_after_secs)
        }
    }
}

/// `503` with a fresh challenge of `bits` for `ctx` (PROTOCOL.md §7.3).
fn challenge(
    state: &State,
    headers: &HeaderMap,
    ctx: &ClientContext,
    bits: u8,
) -> Response<ResBody> {
    let lang = Lang::negotiate(first(headers, &ACCEPT_LANGUAGE));
    match Challenge::generate(&state.key.secret, ctx, bits, unix_now()) {
        Ok(challenge) => state.pages.challenge(lang, &challenge.to_json(lang)),
        Err(error) => {
            tracing::error!("cannot draw random bytes for a challenge: {error}");
            respond::internal_error()
        }
    }
}

/// A `429` outside the verify endpoint: the blocked page for navigation-like
/// requests, JSON otherwise (PROTOCOL.md §7.7).
fn too_many_requests(
    state: &State,
    headers: &HeaderMap,
    reason: Reason,
    retry_after: u64,
) -> Response<ResBody> {
    let html = policy::wants_html(first(headers, &SEC_FETCH_MODE), &lines(headers, &ACCEPT))
        .then(|| Lang::negotiate(first(headers, &ACCEPT_LANGUAGE)));
    state.pages.too_many_requests(reason, retry_after, html)
}
