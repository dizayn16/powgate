//! `POST /.powgate/verify` (PROTOCOL.md §5.3), steps in the order of the spec.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, SET_COOKIE};
use http::request::Parts;
use http::{HeaderValue, Method, Response, StatusCode};
use http_body_util::{BodyExt as _, Limited};
use hyper::body::{Body as _, Incoming};

use super::body::ResBody;
use super::headers::first;
use super::metrics::{Answer, Verification, VerificationTally};
use super::respond::{self, IN_FLIGHT_RETRY_AFTER_SECS};
use super::state::{State, unix_now};
use super::visitor::Visitor;
use crate::answer_header::Reason;
use crate::clientip::Scheme;
use crate::pow::{self, MAX_VERIFY_BODY_LEN, VerifyParams, VerifyRequest};
use crate::ratelimit::Admission;
use crate::token;

/// The path of the verify endpoint.
pub(crate) const PATH: &str = "/.powgate/verify";

/// Answers a request, which `tally` counts.
pub(crate) async fn handle(
    state: &State,
    peer: SocketAddr,
    parts: Parts,
    body: Incoming,
    tally: VerificationTally,
) -> Response<ResBody> {
    let answer = answer(state, peer, parts, body).await;
    tally.close(answer)
}

/// Steps 1 and 2: whether the submission is read at all.
async fn answer(
    state: &State,
    peer: SocketAddr,
    parts: Parts,
    body: Incoming,
) -> Answer<Verification> {
    // Step 1.
    if parts.method != Method::POST {
        return Answer::new(
            Verification::MethodNotAllowed,
            respond::method_not_allowed("POST"),
        );
    }
    // Step 2: the limiter only needs the IP block.
    let visitor = Visitor::identify(state, peer, &parts.headers);
    if let Admission::Limited { retry_after_secs } = state.limits.check_verify(visitor.block.key())
    {
        return Answer::new(
            Verification::RateLimited,
            state
                .pages
                .too_many_requests(Reason::RateLimited, retry_after_secs, None),
        );
    }
    // Still step 2: a place among the client group's requests in flight, as for a request
    // that is forwarded. From here on the client can keep powgate waiting for the body, and
    // the limiter alone does not bound how many connections it holds that way: it counts
    // per IP block, of which an IPv6 client group has thousands.
    let Some(slot) = state.capacity.in_flight(visitor.concurrency_key) else {
        tracing::debug!("submission refused: the client group has too many requests in flight");
        return Answer::new(
            Verification::InFlightLimited,
            state
                .pages
                .too_many_requests(Reason::RateLimited, IN_FLIGHT_RETRY_AFTER_SECS, None),
        );
    };
    let mut answer = judge(state, visitor, parts, body).await;
    answer.hold(slot);
    answer
}

/// Steps 3 to 11: reads the submission and judges it.
async fn judge(
    state: &State,
    visitor: Visitor,
    parts: Parts,
    body: Incoming,
) -> Answer<Verification> {
    let bad_request = || Answer::new(Verification::BadRequest, respond::bad_request());
    // Step 3.
    if !pow::is_json_content_type(first(&parts.headers, &CONTENT_TYPE)) {
        return bad_request();
    }
    // Step 4.
    let Some(body) = read_body(body, MAX_VERIFY_BODY_LEN, state.config.timeouts.header_read).await
    else {
        return bad_request();
    };
    // Step 5.
    let Ok(request) = VerifyRequest::parse(&body) else {
        return bad_request();
    };
    // Step 6.
    let Ok(ctx) = visitor.context(&parts.headers, &parts.uri) else {
        return bad_request();
    };
    // Steps 7 to 10.
    let now = unix_now();
    let params = VerifyParams {
        challenge_ttl: state.config.challenge.ttl.as_secs(),
        max_bits: state.config.adaptive.max_bits,
    };
    let solved = match pow::verify(&state.key.secret, &ctx, &request, now, &params) {
        Ok(solved) => solved,
        Err(error) => {
            tracing::debug!(error = error.code(), "challenge solution refused");
            let status =
                StatusCode::from_u16(error.http_status()).unwrap_or(StatusCode::BAD_REQUEST);
            return Answer::new(error.into(), respond::json_error(status, error.code()));
        }
    };
    // Step 11.
    let exp = token::expiry(solved.ts, state.config.cookie.ttl.as_secs());
    let token = token::issue(&state.key, exp, solved.bits, &ctx);
    let secure = visitor.scheme(&parts.headers) == Scheme::Https;
    let set_cookie = token::set_cookie_header(
        &state.config.cookie.name,
        &token,
        token::max_age(exp, now),
        secure,
    );
    // The cookie name is an RFC 6265 token and the token is ASCII, so this holds.
    let Ok(set_cookie) = HeaderValue::try_from(set_cookie) else {
        return Answer::new(Verification::InternalError, respond::internal_error());
    };
    let mut response = Response::new(ResBody::empty());
    *response.status_mut() = StatusCode::NO_CONTENT;
    let headers = response.headers_mut();
    headers.insert(SET_COOKIE, set_cookie);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Answer::new(Verification::Ok, response)
}

/// Reads a request body of at most `limit` bytes within `deadline`. `None` if the
/// body is larger (a larger `Content-Length` is refused before anything is read,
/// a streamed body as soon as it passes `limit`), fails, or arrives too slowly.
pub(crate) async fn read_body(body: Incoming, limit: usize, deadline: Duration) -> Option<Bytes> {
    // hyper's size hint of a body with `Content-Length` is exactly that length.
    if body.size_hint().lower() > u64::try_from(limit).unwrap_or(u64::MAX) {
        return None;
    }
    let collected = tokio::time::timeout(deadline, Limited::new(body, limit).collect())
        .await
        .ok()?
        .ok()?;
    Some(collected.to_bytes())
}
