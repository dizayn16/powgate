//! Requests on non-reserved paths (PROTOCOL.md §7.4 to §7.7): classify, decide,
//! then forward, rate-limit, challenge or refuse, and count what became of them.

use http::header::{ACCEPT, ACCEPT_LANGUAGE, COOKIE};
use http::request::Parts;
use http::{HeaderMap, Method, Response};
use hyper::body::Incoming;

use super::ConnInfo;
use super::body::ResBody;
use super::forward::{self, Forwarding};
use super::headers::{SEC_FETCH_MODE, first, lines};
use super::metrics::{Answer, Metrics, Outcome, RequestTally, WouldRefuse};
use super::respond::{self, CHALLENGE_RETRY_AFTER_SECS, IN_FLIGHT_RETRY_AFTER_SECS, Reason};
use super::state::{State, unix_now};
use super::visitor::{Visitor, missed_proxy_hint};
use crate::adaptive::{Demand, Event};
use crate::clientip::ClientContext;
use crate::config::ActionKind;
use crate::policy::{self, Decision, Facts};
use crate::pow::{Challenge, Lang};
use crate::ratelimit::Admission;
use crate::token::{self, TokenStatus};

/// Answers a request; `tally` counts it, also when this future is dropped halfway because
/// the client went away.
pub(crate) async fn handle(
    state: &State,
    conn: &ConnInfo,
    parts: Parts,
    body: Incoming,
    mut tally: RequestTally,
) -> Response<ResBody> {
    let answer = answer(state, conn, parts, body, &mut tally).await;
    tally.close(answer)
}

async fn answer(
    state: &State,
    conn: &ConnInfo,
    parts: Parts,
    body: Incoming,
    tally: &mut RequestTally,
) -> Answer<Outcome> {
    // Only origin-form and absolute-form targets can be forwarded unchanged; the
    // asterisk form and CONNECT's authority form have no path to judge.
    let target = match forward::origin_target(&parts.uri) {
        Some(target) if parts.method != Method::CONNECT => target,
        _ => return Answer::new(Outcome::BadRequest, respond::bad_request()),
    };
    // Bounds the work of route matching, which normalizes the path in several ways.
    if parts.uri.path().len() > policy::MAX_PATH_LEN {
        return Answer::new(Outcome::UriTooLong, respond::uri_too_long());
    }

    let visitor = Visitor::identify(state, conn.peer, &parts.headers);
    if visitor.may_be_missed_proxy(&parts.headers) && state.proxy_hint.ready() {
        tracing::warn!("{}", missed_proxy_hint(visitor.peer));
    }
    let route = policy::match_route(parts.uri.path().as_bytes(), &state.config.routes);
    tally.matched(route.action());
    // The allowlist only matters on a challenge route (row 3 of §7.4).
    let allowlisted =
        route.action() == ActionKind::Challenge && state.allowlist.contains(visitor.ip);
    // The gate cannot stop an allowlisted client, so the engines do not hear of it: it
    // must not raise the level for others.
    let demand = if allowlisted {
        Demand::NONE
    } else {
        // The only look at the mode, which can change at any moment.
        state
            .adaptive
            .record_request(route, visitor.concurrency_key)
    };

    // The context and the token only matter while the gate is closed for this request
    // (rows 5 to 7); elsewhere `decide` ignores them, so they are not computed.
    let mut context: Option<ClientContext> = None;
    let mut token = TokenStatus::Missing;
    let mut navigation = false;
    if demand.requirement.is_active() {
        match visitor.context(&parts.headers, &parts.uri) {
            Ok(ctx) => {
                token = token::evaluate(
                    &state.key,
                    &lines(&parts.headers, &COOKIE),
                    &state.config.cookie.name,
                    &ctx,
                    unix_now(),
                );
                context = Some(ctx);
            }
            Err(_) if demand.enforced => {
                return Answer::new(Outcome::BadRequest, respond::bad_request());
            }
            // Mode `observe` does not refuse this either. No token is valid without a
            // context, so it is one of the requests that mode `auto` would refuse.
            Err(_) => {}
        }
        navigation = policy::is_navigation(
            parts.method.as_str().as_bytes(),
            first(&parts.headers, &SEC_FETCH_MODE),
            &lines(&parts.headers, &ACCEPT),
        );
    }

    let facts = Facts {
        allowlisted,
        route,
        requirement: demand.requirement,
        token,
        navigation,
    };
    let mut decision = policy::decide(&facts);
    if !demand.enforced {
        decision = observe(&state.metrics, decision);
    }
    let admission = match decision {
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
                return Answer::new(Outcome::InternalError, respond::internal_error());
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
                Outcome::ChallengeRequired,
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
                    Outcome::InFlightLimited,
                    Reason::RateLimited,
                    IN_FLIGHT_RETRY_AFTER_SECS,
                );
            };
            let forwarding = Forwarding::new(visitor, route, !allowlisted, &parts);
            let mut answer = forward::forward(state, conn, parts, body, target, forwarding).await;
            answer.hold(slot);
            answer
        }
        Admission::Limited { retry_after_secs } => too_many_requests(
            state,
            &parts.headers,
            Outcome::RateLimited,
            Reason::RateLimited,
            retry_after_secs,
        ),
    }
}

/// What mode `observe` makes of a decision: where the gate would act (rows 5 to 7 of
/// §7.4), the request is forwarded as if the gate were open. A refusal is counted, but
/// not reported to the engines, because it did not happen; and the limiters for verified
/// traffic are part of the gate, so they are not asked.
fn observe(metrics: &Metrics, decision: Decision) -> Decision {
    match decision {
        Decision::Challenge { .. } => metrics.would_refuse.add(WouldRefuse::Navigation),
        Decision::TooManyRequests => metrics.would_refuse.add(WouldRefuse::Other),
        Decision::RateLimitToken { .. } => {}
        // Not decided by the gate: as in every mode.
        Decision::Pass | Decision::RateLimitIp { .. } => return decision,
    }
    Decision::Pass
}

/// `503` with a fresh challenge of `bits` for `ctx` (PROTOCOL.md §7.3).
fn challenge(state: &State, headers: &HeaderMap, ctx: &ClientContext, bits: u8) -> Answer<Outcome> {
    let lang = Lang::negotiate(first(headers, &ACCEPT_LANGUAGE));
    match Challenge::generate(&state.key.secret, ctx, bits, unix_now()) {
        Ok(challenge) => Answer::new(
            Outcome::Challenged,
            state.pages.challenge(lang, &challenge.to_json(lang)),
        ),
        Err(error) => {
            tracing::error!("cannot draw random bytes for a challenge: {error}");
            Answer::new(Outcome::InternalError, respond::internal_error())
        }
    }
}

/// A `429` outside the verify endpoint: the blocked page for navigation-like
/// requests, JSON otherwise (PROTOCOL.md §7.7).
fn too_many_requests(
    state: &State,
    headers: &HeaderMap,
    outcome: Outcome,
    reason: Reason,
    retry_after: u64,
) -> Answer<Outcome> {
    let html = policy::wants_html(first(headers, &SEC_FETCH_MODE), &lines(headers, &ACCEPT))
        .then(|| Lang::negotiate(first(headers, &ACCEPT_LANGUAGE)));
    let response = state.pages.too_many_requests(reason, retry_after, html);
    Answer::new(outcome, response)
}
