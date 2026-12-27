//! Responses that powgate builds itself: JSON errors, the challenge page (§7.3) and
//! the `429` responses (§7.7).

use http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY, RETRY_AFTER,
    X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode};

use super::body::ResBody;
use crate::answer_header::Reason;
use crate::pow::Lang;

/// `Content-Security-Policy` of both HTML pages (challenge `503`, blocked `429`).
pub(crate) const CSP: &str = "default-src 'none'; script-src 'self'; worker-src 'self'; \
     child-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; \
     base-uri 'none'; form-action 'none'; frame-ancestors 'self'";

/// `Retry-After` of the challenge page and of `429 challenge_required`.
pub(crate) const CHALLENGE_RETRY_AFTER_SECS: u64 = 30;

/// `Retry-After` of the `429 rate_limited` sent when an IP block has
/// `limits.per_block_in_flight` requests in flight. Places free up as soon as
/// responses complete, so the shortest value is the honest one.
pub(crate) const IN_FLIGHT_RETRY_AFTER_SECS: u64 = 1;

/// `Retry-After` of `503 too_many_tunnels`.
pub(crate) const TUNNEL_RETRY_AFTER_SECS: u64 = 30;

const X_ROBOTS_TAG: HeaderName = HeaderName::from_static("x-robots-tag");

const CHALLENGE_TEMPLATE: &str = include_str!("../../assets/challenge.html");
const BLOCKED_TEMPLATE: &str = include_str!("../../assets/blocked.html");
const PLACEHOLDER_CHALLENGE: &str = "{{POWGATE_CHALLENGE}}";
const PLACEHOLDER_LANG: &str = "{{POWGATE_LANG}}";
const PLACEHOLDER_REASON: &str = "{{POWGATE_REASON}}";
const PLACEHOLDER_RETRY_AFTER: &str = "{{POWGATE_RETRY_AFTER}}";

/// A JSON error response: `{"error":"<code>"}` with `Content-Type:
/// application/json`, `Cache-Control: no-store` and `X-Content-Type-Options:
/// nosniff`.
pub(crate) fn json_error(status: StatusCode, code: &str) -> Response<ResBody> {
    let mut response = Response::new(ResBody::full(format!(r#"{{"error":"{code}"}}"#)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

/// `400 {"error":"bad_request"}`.
pub(crate) fn bad_request() -> Response<ResBody> {
    json_error(StatusCode::BAD_REQUEST, "bad_request")
}

/// `403 {"error":"forbidden"}`.
pub(crate) fn forbidden() -> Response<ResBody> {
    json_error(StatusCode::FORBIDDEN, "forbidden")
}

/// `404 {"error":"not_found"}`.
pub(crate) fn not_found() -> Response<ResBody> {
    json_error(StatusCode::NOT_FOUND, "not_found")
}

/// `405 {"error":"method_not_allowed"}` with `Allow: <allow>`.
pub(crate) fn method_not_allowed(allow: &'static str) -> Response<ResBody> {
    let mut response = json_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static(allow));
    response
}

/// `503 {"error":"too_many_tunnels"}` with `Retry-After`: an upgrade request while
/// `limits.max_tunnels` or the IP block's `limits.per_block_tunnels` is reached.
pub(crate) fn too_many_tunnels() -> Response<ResBody> {
    let mut response = json_error(StatusCode::SERVICE_UNAVAILABLE, "too_many_tunnels");
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(TUNNEL_RETRY_AFTER_SECS));
    response
}

/// `414 {"error":"uri_too_long"}`: a request path longer than
/// [`crate::policy::MAX_PATH_LEN`]. JSON only: there is no page for it, and
/// browsers do not produce such paths.
pub(crate) fn uri_too_long() -> Response<ResBody> {
    json_error(StatusCode::URI_TOO_LONG, "uri_too_long")
}

/// `408 {"error":"request_timeout"}`: the client delivered the request body too
/// slowly while it was being forwarded (see `upload`).
pub(crate) fn request_timeout() -> Response<ResBody> {
    json_error(StatusCode::REQUEST_TIMEOUT, "request_timeout")
}

/// `500 {"error":"internal_error"}`, for failures that should never happen (the
/// operating system's random number generator failing).
pub(crate) fn internal_error() -> Response<ResBody> {
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
}

/// The headers of both HTML pages (PROTOCOL.md §7.3).
fn page_headers(headers: &mut HeaderMap) {
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_ROBOTS_TAG, HeaderValue::from_static("noindex, nofollow"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
}

/// The page templates with the placeholders that do not change per request already
/// filled in.
#[derive(Debug)]
pub(crate) struct Pages {
    en: LangPages,
    tr: LangPages,
}

/// The pages of one language.
#[derive(Debug)]
struct LangPages {
    /// `challenge.html`, `{{POWGATE_CHALLENGE}}` left in place.
    challenge: String,
    /// `blocked.html` per reason, `{{POWGATE_RETRY_AFTER}}` left in place.
    challenge_required: String,
    rate_limited: String,
}

impl LangPages {
    fn new(lang: Lang) -> LangPages {
        let blocked = |reason: Reason| {
            BLOCKED_TEMPLATE
                .replace(PLACEHOLDER_LANG, lang.as_str())
                .replace(PLACEHOLDER_REASON, reason.code())
        };
        LangPages {
            challenge: CHALLENGE_TEMPLATE.replace(PLACEHOLDER_LANG, lang.as_str()),
            challenge_required: blocked(Reason::ChallengeRequired),
            rate_limited: blocked(Reason::RateLimited),
        }
    }
}

impl Pages {
    pub(crate) fn new() -> Pages {
        Pages {
            en: LangPages::new(Lang::En),
            tr: LangPages::new(Lang::Tr),
        }
    }

    fn lang(&self, lang: Lang) -> &LangPages {
        match lang {
            Lang::En => &self.en,
            Lang::Tr => &self.tr,
        }
    }

    /// The challenge page body for `challenge_json` (PROTOCOL.md §4.5).
    fn challenge_body(&self, lang: Lang, challenge_json: &str) -> String {
        self.lang(lang)
            .challenge
            .replace(PLACEHOLDER_CHALLENGE, challenge_json)
    }

    /// The blocked page body.
    fn blocked_body(&self, lang: Lang, reason: Reason, retry_after: u64) -> String {
        let pages = self.lang(lang);
        let template = match reason {
            Reason::ChallengeRequired => &pages.challenge_required,
            Reason::RateLimited => &pages.rate_limited,
        };
        template.replace(PLACEHOLDER_RETRY_AFTER, &retry_after.to_string())
    }

    /// `503` with the challenge page (PROTOCOL.md §7.3).
    pub(crate) fn challenge(&self, lang: Lang, challenge_json: &str) -> Response<ResBody> {
        let mut response = Response::new(ResBody::full(self.challenge_body(lang, challenge_json)));
        *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        let headers = response.headers_mut();
        headers.insert(RETRY_AFTER, HeaderValue::from(CHALLENGE_RETRY_AFTER_SECS));
        page_headers(headers);
        response
    }

    /// A `429` (PROTOCOL.md §7.7): the blocked page in `Some(lang)`, or JSON for
    /// `None`.
    pub(crate) fn too_many_requests(
        &self,
        reason: Reason,
        retry_after: u64,
        html: Option<Lang>,
    ) -> Response<ResBody> {
        let mut response = match html {
            Some(lang) => {
                let mut response =
                    Response::new(ResBody::full(self.blocked_body(lang, reason, retry_after)));
                *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                page_headers(response.headers_mut());
                response
            }
            None => json_error(StatusCode::TOO_MANY_REQUESTS, reason.code()),
        };
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(retry_after));
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_have_their_placeholders() {
        assert_eq!(CHALLENGE_TEMPLATE.matches(PLACEHOLDER_CHALLENGE).count(), 1);
        assert!(CHALLENGE_TEMPLATE.contains(PLACEHOLDER_LANG));
        for placeholder in [
            PLACEHOLDER_LANG,
            PLACEHOLDER_REASON,
            PLACEHOLDER_RETRY_AFTER,
        ] {
            assert!(BLOCKED_TEMPLATE.contains(placeholder), "{placeholder}");
        }
    }

    #[test]
    fn rendered_pages_have_no_placeholder_left() {
        let pages = Pages::new();
        for lang in [Lang::En, Lang::Tr] {
            let page = pages.challenge_body(lang, r#"{"v":1}"#);
            assert!(!page.contains("{{POWGATE_"), "{page}");
            assert!(page.contains(&format!(r#"<html lang="{}">"#, lang.as_str())));
            assert!(page.contains(
                r#"<script id="powgate-challenge" type="application/json">{"v":1}</script>"#
            ));
            for reason in [Reason::ChallengeRequired, Reason::RateLimited] {
                let page = pages.blocked_body(lang, reason, 17);
                assert!(!page.contains("{{POWGATE_"), "{page}");
                assert!(page.contains(&format!(r#"data-reason="{}""#, reason.code())));
                assert!(page.contains("<strong>17</strong>"));
            }
        }
    }

    /// docs/FORWARD-AUTH.md sets a limit of 64 KiB in Traefik, which makes a `401` of every
    /// larger answer.
    #[test]
    fn pages_are_much_smaller_than_what_a_front_proxy_accepts() {
        let pages = Pages::new();
        let challenge = "x".repeat(1000);
        for lang in [Lang::En, Lang::Tr] {
            assert!(pages.challenge_body(lang, &challenge).len() < 16 * 1024);
            for reason in [Reason::ChallengeRequired, Reason::RateLimited] {
                assert!(pages.blocked_body(lang, reason, u64::MAX).len() < 16 * 1024);
            }
        }
    }

    #[test]
    fn json_error_shape() {
        let response = method_not_allowed("POST");
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        let headers = response.headers();
        assert_eq!(headers[ALLOW], "POST");
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        assert_eq!(headers[CACHE_CONTROL], "no-store");
        assert_eq!(headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    #[test]
    fn csp_is_one_line_without_doubled_spaces() {
        assert!(!CSP.contains("  ") && !CSP.contains('\n'));
        assert_eq!(CSP.split("; ").count(), 10);
    }
}
