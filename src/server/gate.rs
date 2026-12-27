//! Requests on non-reserved paths (PROTOCOL.md §7.4 to §7.7). [`decide`] classifies a
//! request, asks the limiter it is subject to, and says what is to become of it; the caller
//! acts on that. In front of the application the caller is [`handle`], which forwards the
//! request or answers it with [`refuse`], and counts what became of it.

use http::header::{ACCEPT, ACCEPT_LANGUAGE, COOKIE};
use http::request::Parts;
use http::{HeaderMap, Method, Response, Uri};
use hyper::body::Incoming;

use super::ConnInfo;
use super::body::ResBody;
use super::forward::{self, Forwarding};
use super::headers::{SEC_FETCH_MODE, first, lines};
use super::metrics::{Answer, Metrics, Outcome, RequestTally, WouldRefuse};
use super::respond::{self, CHALLENGE_RETRY_AFTER_SECS, IN_FLIGHT_RETRY_AFTER_SECS};
use super::state::{State, unix_now};
use super::visitor::{Visitor, missed_proxy_hint};
use crate::adaptive::{Demand, Event, Mode, Requirement};
use crate::answer_header::Reason;
use crate::clientip::ClientContext;
use crate::config::ActionKind;
use crate::policy::{self, Decision, Facts, RouteMatch};
use crate::pow::{Challenge, Lang};
use crate::ratelimit::Admission;
use crate::token::{self, TokenStatus};

/// The request that is to be decided about.
pub(crate) struct Subject<'a> {
    pub(crate) method: &'a Method,
    /// Its target: the path is what is judged, and the host counts if there is no `Host`.
    pub(crate) uri: &'a Uri,
    pub(crate) headers: &'a HeaderMap,
}

/// What is to become of a request.
pub(crate) enum Verdict {
    /// It may go to the application.
    Pass(Passage),
    /// powgate answers it itself, see [`refuse`].
    Refuse(Refusal),
}

/// What the way to the application needs to know of the decision.
pub(crate) struct Passage {
    pub(crate) route: RouteMatch,
    /// Whether the adaptive engines hear of the request: not of an allowlisted client's, and
    /// not of a suspect's that only gets here because of mode `observe`.
    pub(crate) recorded: bool,
}

/// What a request brings along for the gate.
struct Proof {
    /// The context in which its token counts, and for which a challenge would be; `None` if
    /// none can be formed.
    context: Option<ClientContext>,
    /// Its best token. Without a context none is valid.
    token: TokenStatus,
}

impl Proof {
    fn of(state: &State, visitor: &Visitor, request: &Subject<'_>) -> Proof {
        let Ok(context) = visitor.context(request.headers, request.uri) else {
            return Proof {
                context: None,
                token: TokenStatus::Missing,
            };
        };
        Proof {
            token: token::evaluate(
                &state.key,
                &lines(request.headers, &COOKIE),
                &state.config.cookie.name,
                &context,
                unix_now(),
            ),
            context: Some(context),
        }
    }

    /// Whether the token is good enough for `requirement`.
    fn meets(&self, requirement: Requirement) -> bool {
        matches!(self.token, TokenStatus::Valid(token) if token.bits >= requirement.bits)
    }
}

/// Why powgate answers a request itself, with everything that the answer depends on besides
/// the headers of the request.
pub(crate) enum Refusal {
    /// `400`: no client context can be formed, or the target has no path.
    BadRequest,
    /// `414`: the path is longer than [`policy::MAX_PATH_LEN`].
    UriTooLong,
    /// `503` with a challenge of `bits` for `context` (row 6 of §7.4).
    Challenge { bits: u8, context: ClientContext },
    /// `429`: row 7 of §7.4, or a rate limiter has refused the request.
    TooManyRequests { reason: Reason, retry_after: u64 },
    /// `500`, which should never happen.
    InternalError,
}

impl Refusal {
    /// What a request that is refused like this counts as.
    pub(crate) fn outcome(&self) -> Outcome {
        match self {
            Refusal::BadRequest => Outcome::BadRequest,
            Refusal::UriTooLong => Outcome::UriTooLong,
            Refusal::Challenge { .. } => Outcome::Challenged,
            Refusal::TooManyRequests { reason, .. } => match reason {
                Reason::ChallengeRequired => Outcome::ChallengeRequired,
                Reason::RateLimited => Outcome::RateLimited,
            },
            Refusal::InternalError => Outcome::InternalError,
        }
    }
}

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
        _ => return refuse(state, &parts.headers, Refusal::BadRequest),
    };
    let visitor = Visitor::identify(state, conn.peer, &parts.headers);
    let subject = Subject {
        method: &parts.method,
        uri: &parts.uri,
        headers: &parts.headers,
    };
    let passage = match decide(state, &visitor, &subject, tally) {
        Verdict::Pass(passage) => passage,
        Verdict::Refuse(refusal) => return refuse(state, &parts.headers, refusal),
    };
    // A place among the IP block's requests in flight, held until the response is
    // complete (by the response body).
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
    let Some(upstream) = &state.upstream else {
        // Only beside a front proxy, where `listen` has no handler that gets here.
        return refuse(state, &parts.headers, Refusal::InternalError);
    };
    let forwarding = Forwarding::new(visitor, passage.route, passage.recorded, &parts);
    let forwarded = forward::forward(state, upstream, conn, parts, body, target, forwarding);
    let mut answer = forwarded.await;
    answer.hold(slot);
    answer
}

/// Decides about a request of `visitor` (the rows of §7.4), and tells `tally` its route.
///
/// This is all that happens to a request up to its answer or its way to the application: it
/// is recorded for the adaptive engines, a limiter that has a say spends its quota, a
/// refusal of the gate is recorded as well, and the lists of suspects count the requests of
/// their clients. So it must be called exactly once per request.
pub(crate) fn decide(
    state: &State,
    visitor: &Visitor,
    request: &Subject<'_>,
    tally: &mut RequestTally,
) -> Verdict {
    let headers = request.headers;
    let path = request.uri.path();
    // Bounds the work of route matching, which normalizes the path in several ways.
    if path.len() > policy::MAX_PATH_LEN {
        return Verdict::Refuse(Refusal::UriTooLong);
    }
    if visitor.may_be_missed_proxy(headers) && state.proxy_hint.ready() {
        tracing::warn!("{}", missed_proxy_hint(visitor.peer));
    }
    let route = policy::match_route(path.as_bytes(), &state.config.routes);
    tally.matched(route.action());
    // The only look at the mode, which can change at any moment.
    let mode = state.adaptive.mode();
    // The allowlist and the lists of suspects only matter on a challenge route (rows 3 to 7
    // of §7.4), and an allowlisted client is no suspect.
    let gated = route.action() == ActionKind::Challenge;
    let allowlisted = gated && state.allowlist.contains(visitor.ip);
    let suspicion = match &state.suspects {
        Some(suspects) if gated && !allowlisted && mode != Mode::Off => suspects.find(visitor.ip),
        _ => None,
    };

    // Whether the engines hear of the request. The gate cannot stop an allowlisted client, so
    // that one must not raise the level for others. A suspect without a token that is good
    // enough for every suspect is refused because of the list. That costs the application
    // nothing, so it must not count against its network, or against everybody. With such a
    // token its requests get to the application, and count like anybody's.
    let mut proof = None;
    let recorded = match &suspicion {
        Some(suspicion) => proof
            .insert(Proof::of(state, visitor, request))
            .meets(suspicion.requirement()),
        None => !allowlisted,
    };
    let group = visitor.concurrency_key;
    let mut demand = if recorded {
        state.adaptive.record_request(mode, route, group)
    } else if allowlisted {
        Demand::NONE
    } else {
        state.adaptive.demand(mode, route, group)
    };
    if let Some(suspicion) = &suspicion {
        demand.requirement = demand.requirement.and(suspicion.requirement());
    }

    // The context and the token only matter while the gate is closed for this request
    // (rows 5 to 7); elsewhere `policy::decide` ignores them, so they are not computed.
    let mut context: Option<ClientContext> = None;
    let mut token = TokenStatus::Missing;
    let mut navigation = false;
    if demand.requirement.is_active() {
        let proof = proof.unwrap_or_else(|| Proof::of(state, visitor, request));
        // Mode `observe` does not refuse a request without a context either. No token is
        // valid then, so it is one of those that mode `auto` would refuse.
        if proof.context.is_none() && demand.enforced {
            return Verdict::Refuse(Refusal::BadRequest);
        }
        (context, token) = (proof.context, proof.token);
        navigation = policy::is_navigation(
            request.method.as_str().as_bytes(),
            first(headers, &SEC_FETCH_MODE),
            &lines(headers, &ACCEPT),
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
    if let Some(suspicion) = &suspicion {
        suspicion.count(decision);
    }
    if !demand.enforced {
        decision = observe(&state.metrics, decision);
    }
    let refused_by_the_gate = || {
        if recorded {
            state.adaptive.record(route, Event::Challenged, group);
        }
    };
    let admission = match decision {
        Decision::Pass => Admission::Admitted,
        Decision::RateLimitIp { route } => state.limits.check_route(route, visitor.block.key()),
        Decision::RateLimitToken { token_id } => {
            state.limits.check_verified(token_id, visitor.block.key())
        }
        Decision::Challenge { bits } => {
            refused_by_the_gate();
            // `policy::decide` only challenges on a gated route for a client that is not
            // allowlisted, which is exactly when the context was formed above.
            return Verdict::Refuse(match context {
                Some(context) => Refusal::Challenge { bits, context },
                None => Refusal::InternalError,
            });
        }
        Decision::TooManyRequests => {
            refused_by_the_gate();
            return Verdict::Refuse(Refusal::TooManyRequests {
                reason: Reason::ChallengeRequired,
                retry_after: CHALLENGE_RETRY_AFTER_SECS,
            });
        }
    };
    match admission {
        Admission::Admitted => Verdict::Pass(Passage { route, recorded }),
        Admission::Limited { retry_after_secs } => Verdict::Refuse(Refusal::TooManyRequests {
            reason: Reason::RateLimited,
            retry_after: retry_after_secs,
        }),
    }
}

/// The answer to a request with these headers that is refused.
pub(crate) fn refuse(state: &State, headers: &HeaderMap, refusal: Refusal) -> Answer<Outcome> {
    let outcome = refusal.outcome();
    match refusal {
        Refusal::BadRequest => Answer::new(outcome, respond::bad_request()),
        Refusal::UriTooLong => Answer::new(outcome, respond::uri_too_long()),
        Refusal::Challenge { bits, context } => challenge(state, headers, &context, bits),
        Refusal::TooManyRequests {
            reason,
            retry_after,
        } => too_many_requests(state, headers, outcome, reason, retry_after),
        Refusal::InternalError => Answer::new(outcome, respond::internal_error()),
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
