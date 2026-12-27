//! What powgate counts about the requests it handles, for `/metrics` and `/status`
//! (PROTOCOL.md §7.9). [`exposition`](super::exposition) renders the numbers.
//!
//! Counting costs a request a few relaxed atomic additions: no lock and no allocation.
//!
//! # Every request counts exactly once
//!
//! `powgate_requests_total` has to add up: every request on a non-reserved path ends in
//! exactly one [`Outcome`], also one that never gets an answer. Counters next to every
//! `return` could not promise that, because hyper drops the future that handles a
//! request once the client is gone: at whatever `await` it is, or even before it was
//! polled for the first time, if the client sends its request and leaves. So the types see
//! to it:
//!
//! * a [`RequestTally`] is started when hyper hands over the request, outside of the
//!   future, and counts the request when it is dropped, however that comes about. Until it
//!   is told otherwise it counts it as `aborted`;
//! * the code that handles the request returns an [`Answer`], which cannot be made
//!   without naming an outcome, and [`RequestTally::close`] is the only way to get the
//!   response out of it.
//!
//! The attempts at the verify endpoint are counted by the same means. Beside a front proxy
//! (PROTOCOL.md §7.11) it is the checks that are counted, each as the request it is about, and
//! what comes to `listen` is not counted again.

use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use http::{Response, StatusCode};

use super::body::ResBody;
use super::capacity::BlockSlot;
use crate::config::ActionKind;
use crate::pow::VerifyError;

/// The values of a label: a fixed set, so that no request can add a time series.
pub(crate) trait Label: Copy + 'static {
    /// Every value; the position of each is its [`Label::index`].
    const ALL: &'static [Self];

    fn index(self) -> usize;

    /// The value as `/metrics` shows it.
    fn as_str(self) -> &'static str;
}

/// Declares an enum that is a [`Label`]. A macro, because a variant that is missing in
/// a hand-written [`Label::ALL`] would be counted nowhere, and nobody would notice.
macro_rules! labels {
    ($(
        $(#[$about:meta])*
        $name:ident { $($(#[$doc:meta])* $variant:ident = $text:literal,)+ }
    )+) => {$(
        $(#[$about])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum $name { $($(#[$doc])* $variant,)+ }

        impl Label for $name {
            const ALL: &'static [$name] = &[$($name::$variant,)+];

            fn index(self) -> usize {
                self as usize
            }

            fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text,)+ }
            }
        }
    )+};
}

labels! {
    /// `action` of `powgate_requests_total`.
    Action {
        /// The request ended before a route was looked up.
        None = "none",
        Pass = "pass",
        RateLimit = "ratelimit",
        /// Also the action of requests that match no route.
        Challenge = "challenge",
    }

    /// `outcome` of `powgate_requests_total`: how a request on a non-reserved path ended.
    Outcome {
        /// The upstream answered, with whatever status, and powgate passed that on.
        Forwarded = "forwarded",
        /// `200` to a check: the front proxy passes the request on.
        Allowed = "allowed",
        /// `503` with the challenge page.
        Challenged = "challenged",
        /// `429 challenge_required`.
        ChallengeRequired = "challenge_required",
        /// `429 rate_limited` from a rate limiter.
        RateLimited = "rate_limited",
        /// `429 rate_limited` because of `limits.per_block_in_flight`.
        InFlightLimited = "in_flight_limited",
        /// `503 too_many_tunnels`.
        TooManyTunnels = "too_many_tunnels",
        /// `400 bad_request`.
        BadRequest = "bad_request",
        /// `403 forbidden` to a check of a peer that is not trusted.
        Forbidden = "forbidden",
        /// `414 uri_too_long`.
        UriTooLong = "uri_too_long",
        /// `408 request_timeout`: the client delivered its request body too slowly.
        RequestTimeout = "request_timeout",
        /// `502 bad_gateway`.
        BadGateway = "bad_gateway",
        /// `504 gateway_timeout`.
        GatewayTimeout = "gateway_timeout",
        /// `500 internal_error`.
        InternalError = "internal_error",
        /// There was nobody left to answer: the client went away or broke off its request
        /// body, or shutdown closed the connection.
        Aborted = "aborted",
    }

    /// `kind` of `powgate_would_refuse_total`: what mode `auto` would have answered.
    WouldRefuse {
        /// The challenge page.
        Navigation = "navigation",
        /// `429 challenge_required`.
        Other = "other",
    }

    /// `kind` of `powgate_suspect_requests_total`: what the gate has made of a request of a
    /// client on a list of suspects, or would have made of it in mode `auto`.
    SuspectRequest {
        /// It came with a sufficient token.
        Verified = "verified",
        /// The challenge page.
        Navigation = "navigation",
        /// `429 challenge_required`.
        Other = "other",
    }

    /// `result` of `powgate_verifications_total`: `ok`, or the error code of the answer
    /// (PROTOCOL.md §5.4) where nothing else is said.
    Verification {
        Ok = "ok",
        BadRequest = "bad_request",
        Expired = "expired",
        ContextMismatch = "context_mismatch",
        InvalidSolution = "invalid_solution",
        /// `429 rate_limited` from the verify limiter.
        RateLimited = "rate_limited",
        /// `429 rate_limited` because of `limits.per_block_in_flight`.
        InFlightLimited = "in_flight_limited",
        MethodNotAllowed = "method_not_allowed",
        InternalError = "internal_error",
        /// The client went away before there was an answer.
        Aborted = "aborted",
    }

    /// `class` of `powgate_upstream_responses_total`.
    StatusClass {
        /// Only `101`: hyper takes care of the other interim responses.
        Informational = "1xx",
        Success = "2xx",
        Redirection = "3xx",
        ClientError = "4xx",
        ServerError = "5xx",
    }

    /// `reason` of `powgate_upstream_errors_total`.
    UpstreamError {
        /// There is no connection to the upstream (`502`).
        Connect = "connect",
        /// The connection broke before there was a complete response head, or what came
        /// back is no valid answer (`502`).
        InvalidResponse = "invalid_response",
        /// No response head in time (`504`).
        Timeout = "timeout",
    }
}

impl Outcome {
    /// Whether only a check can end like this. Without `forward_auth` there are none, and
    /// `/metrics` leaves these outcomes out.
    pub(crate) fn only_of_checks(self) -> bool {
        matches!(self, Outcome::Allowed | Outcome::Forbidden)
    }
}

impl From<ActionKind> for Action {
    fn from(action: ActionKind) -> Action {
        match action {
            ActionKind::Pass => Action::Pass,
            ActionKind::RateLimit => Action::RateLimit,
            ActionKind::Challenge => Action::Challenge,
        }
    }
}

impl From<VerifyError> for Verification {
    fn from(error: VerifyError) -> Verification {
        match error {
            VerifyError::BadRequest => Verification::BadRequest,
            VerifyError::Expired => Verification::Expired,
            VerifyError::ContextMismatch => Verification::ContextMismatch,
            VerifyError::InvalidSolution => Verification::InvalidSolution,
        }
    }
}

impl StatusClass {
    /// The class of `status`. One above `599`, which `StatusCode` allows, is invalid and
    /// counts as a server error, as RFC 9110 §15 has a client treat it.
    pub(crate) fn of(status: StatusCode) -> StatusClass {
        match status.as_u16() {
            ..=199 => StatusClass::Informational,
            200..=299 => StatusClass::Success,
            300..=399 => StatusClass::Redirection,
            400..=499 => StatusClass::ClientError,
            500.. => StatusClass::ServerError,
        }
    }
}

/// One counter for every value of the label `L`.
#[derive(Debug)]
pub(crate) struct Counters<L> {
    /// In the order of [`Label::ALL`].
    counts: Box<[AtomicU64]>,
    label: PhantomData<L>,
}

impl<L: Label> Counters<L> {
    pub(crate) fn new() -> Counters<L> {
        Counters {
            counts: L::ALL.iter().map(|_| AtomicU64::new(0)).collect(),
            label: PhantomData,
        }
    }

    /// Counts one event with this label.
    pub(crate) fn add(&self, label: L) {
        // There is a counter for every value.
        if let Some(count) = self.counts.get(label.index()) {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Every value with its count so far.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (L, u64)> + '_ {
        L::ALL
            .iter()
            .zip(&self.counts)
            .map(|(&label, count)| (label, count.load(Ordering::Relaxed)))
    }
}

/// Counts a request on a non-reserved path when it is dropped; see the module docs.
#[derive(Debug)]
pub(crate) struct RequestTally {
    metrics: Arc<Metrics>,
    action: Action,
    /// `None` if the request is not to be counted.
    outcome: Option<Outcome>,
}

impl RequestTally {
    /// The tally of a request whose route is not known yet.
    pub(crate) fn new(metrics: &Arc<Metrics>) -> RequestTally {
        RequestTally {
            metrics: Arc::clone(metrics),
            action: Action::None,
            outcome: Some(Outcome::Aborted),
        }
    }

    /// The request is one for a route with `action`.
    pub(crate) fn matched(&mut self, action: ActionKind) {
        self.action = action.into();
    }

    /// Counts the request as what `answer` says it is, and hands out the response.
    pub(crate) fn close(mut self, answer: Answer<Outcome>) -> Response<ResBody> {
        self.outcome = Some(answer.label);
        answer.response
    }

    /// Does not count the request, because it turned out to be one for a reserved path.
    pub(crate) fn dismiss(mut self) {
        self.outcome = None;
    }
}

impl Drop for RequestTally {
    fn drop(&mut self) {
        if let Some(outcome) = self.outcome {
            self.metrics.requests(self.action).add(outcome);
        }
    }
}

/// Counts a request to the verify endpoint when it is dropped, like a [`RequestTally`].
#[derive(Debug)]
pub(crate) struct VerificationTally {
    metrics: Arc<Metrics>,
    result: Verification,
}

impl VerificationTally {
    pub(crate) fn new(metrics: &Arc<Metrics>) -> VerificationTally {
        VerificationTally {
            metrics: Arc::clone(metrics),
            result: Verification::Aborted,
        }
    }

    /// Counts the request as what `answer` says it is, and hands out the response.
    pub(crate) fn close(mut self, answer: Answer<Verification>) -> Response<ResBody> {
        self.result = answer.label;
        answer.response
    }
}

impl Drop for VerificationTally {
    fn drop(&mut self) {
        self.metrics.verifications.add(self.result);
    }
}

/// A response that knows what it counts as; see the module docs.
#[derive(Debug)]
pub(crate) struct Answer<L> {
    label: L,
    response: Response<ResBody>,
}

impl<L: Label> Answer<L> {
    pub(crate) fn new(label: L, response: Response<ResBody>) -> Answer<L> {
        Answer { label, response }
    }

    /// Keeps the client group's place among the requests in flight until the response is
    /// complete.
    pub(crate) fn hold(&mut self, slot: BlockSlot) {
        self.response.body_mut().hold(slot);
    }

    /// The response, for a request that was counted when the front proxy asked about it.
    pub(crate) fn counted_before(self) -> Response<ResBody> {
        self.response
    }
}

/// Every counter that no other part of powgate keeps for itself. (The lists of suspects do:
/// there is a set of them for each list.)
#[derive(Debug)]
pub(crate) struct Metrics {
    /// `powgate_requests_total`: one set of outcomes for each [`Action`], in the order of
    /// [`Label::ALL`].
    requests: [Counters<Outcome>; 4],
    /// `powgate_would_refuse_total`.
    pub(crate) would_refuse: Counters<WouldRefuse>,
    /// `powgate_verifications_total`.
    pub(crate) verifications: Counters<Verification>,
    /// `powgate_upstream_responses_total`: the answers that were passed on.
    pub(crate) upstream_responses: Counters<StatusClass>,
    /// `powgate_upstream_errors_total`: the requests that got no such answer.
    pub(crate) upstream_errors: Counters<UpstreamError>,
}

impl Metrics {
    pub(crate) fn new() -> Metrics {
        Metrics {
            requests: std::array::from_fn(|_| Counters::new()),
            would_refuse: Counters::new(),
            verifications: Counters::new(),
            upstream_responses: Counters::new(),
            upstream_errors: Counters::new(),
        }
    }

    /// The outcomes of the requests with `action`.
    pub(crate) fn requests(&self, action: Action) -> &Counters<Outcome> {
        let [none, pass, ratelimit, challenge] = &self.requests;
        match action {
            Action::None => none,
            Action::Pass => pass,
            Action::RateLimit => ratelimit,
            Action::Challenge => challenge,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::fmt::Debug;

    use super::*;

    /// The counts that are not 0.
    fn counted<L: Label>(counters: &Counters<L>) -> Vec<(&'static str, u64)> {
        counters
            .iter()
            .filter(|(_, count)| *count > 0)
            .map(|(label, count)| (label.as_str(), count))
            .collect()
    }

    fn assert_label<L: Label + Debug>() {
        let texts: HashSet<&str> = L::ALL.iter().map(|label| label.as_str()).collect();
        assert_eq!(texts.len(), L::ALL.len(), "two values share a text");
        let counters = Counters::<L>::new();
        for (position, label) in L::ALL.iter().enumerate() {
            assert_eq!(label.index(), position, "{label:?}");
            for _ in 0..=position {
                counters.add(*label);
            }
        }
        // Each has a counter of its own.
        let counts: Vec<u64> = counters.iter().map(|(_, count)| count).collect();
        let expected: Vec<u64> = (1..).take(L::ALL.len()).collect();
        assert_eq!(counts, expected);
    }

    #[test]
    fn every_value_of_a_label_has_its_own_text_and_counter() {
        assert_label::<Action>();
        assert_label::<Outcome>();
        assert_label::<WouldRefuse>();
        assert_label::<SuspectRequest>();
        assert_label::<Verification>();
        assert_label::<StatusClass>();
        assert_label::<UpstreamError>();
    }

    #[test]
    fn a_request_is_counted_once_however_it_ends() {
        let metrics = Arc::new(Metrics::new());
        // Dropped before and after its route was known.
        drop(RequestTally::new(&metrics));
        let mut tally = RequestTally::new(&metrics);
        tally.matched(ActionKind::Pass);
        assert_eq!(counted(metrics.requests(Action::Pass)), []);
        drop(tally);
        // Answered.
        for (action, outcome) in [
            (ActionKind::Pass, Outcome::Forwarded),
            (ActionKind::RateLimit, Outcome::RateLimited),
            (ActionKind::Challenge, Outcome::Challenged),
            (ActionKind::Challenge, Outcome::Challenged),
        ] {
            let mut tally = RequestTally::new(&metrics);
            tally.matched(action);
            let mut response = Response::new(ResBody::full("x"));
            *response.status_mut() = StatusCode::IM_A_TEAPOT;
            let response = tally.close(Answer::new(outcome, response));
            assert_eq!(response.status(), StatusCode::IM_A_TEAPOT);
        }
        // One that is none, after all.
        RequestTally::new(&metrics).dismiss();
        // Lost to a panic.
        let tally = RequestTally::new(&metrics);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _tally = tally;
            panic!("on purpose");
        }));
        assert!(panic.is_err());

        let counts = Action::ALL
            .iter()
            .map(|&action| counted(metrics.requests(action)))
            .collect::<Vec<_>>();
        assert_eq!(
            counts,
            [
                vec![("aborted", 2)],
                vec![("forwarded", 1), ("aborted", 1)],
                vec![("rate_limited", 1)],
                vec![("challenged", 2)],
            ]
        );
    }

    #[test]
    fn verifications_are_counted_the_same_way() {
        let metrics = Arc::new(Metrics::new());
        drop(VerificationTally::new(&metrics));
        VerificationTally::new(&metrics).close(Answer::new(
            VerifyError::Expired.into(),
            Response::new(ResBody::empty()),
        ));
        assert_eq!(
            counted(&metrics.verifications),
            [("expired", 1), ("aborted", 1)]
        );
    }

    #[test]
    fn verify_errors_keep_their_codes() {
        for error in [
            VerifyError::BadRequest,
            VerifyError::Expired,
            VerifyError::ContextMismatch,
            VerifyError::InvalidSolution,
        ] {
            assert_eq!(Verification::from(error).as_str(), error.code());
        }
    }

    #[test]
    fn status_classes() {
        for (status, class) in [
            (100, "1xx"),
            (101, "1xx"),
            (199, "1xx"),
            (200, "2xx"),
            (299, "2xx"),
            (304, "3xx"),
            (404, "4xx"),
            (499, "4xx"),
            (500, "5xx"),
            (599, "5xx"),
            (600, "5xx"),
            (999, "5xx"),
        ] {
            let status = StatusCode::from_u16(status).unwrap();
            assert_eq!(StatusClass::of(status).as_str(), class, "{status}");
        }
    }
}
