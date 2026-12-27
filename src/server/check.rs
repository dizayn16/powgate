//! Checks (PROTOCOL.md §7.11): powgate stands beside a front proxy, which asks about every
//! request before the request goes to the application.
//!
//! [`handle`] answers on `forward_auth.listen`. It finds out which request the check is
//! about, and [`gate::decide`] does the rest, as if that request had come to powgate. The
//! front proxy passes a refusal on to the visitor as it is. Only Nginx cannot: it gets a
//! description of the refusal ([`answer_header`]), which it takes to `listen` for the page
//! ([`page`]).
//!
//! A check is only headers, and visitors can send headers. So it is answered only if it comes
//! from a trusted proxy, and it describes its request in the two headers that this kind of
//! proxy sets itself: the ones of another kind may come from a visitor and are never looked
//! at.

use std::fmt;
use std::net::SocketAddr;

use http::header::CACHE_CONTROL;
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, Uri};

use super::body::ResBody;
use super::gate::{self, Refusal, Subject, Verdict};
use super::headers::X_POWGATE_ANSWER;
use super::metrics::{Answer, Outcome, RequestTally};
use super::respond;
use super::state::State;
use super::verify;
use super::visitor::{Visitor, missed_asker_hint};
use crate::answer_header::{self, AnswerHeader};
use crate::config::FrontProxy;
use crate::policy;

/// The names of the headers in which a front proxy describes a request, as its documentation
/// writes them.
struct Names {
    uri: &'static str,
    method: &'static str,
}

impl Names {
    fn of(proxy: FrontProxy) -> Names {
        match proxy {
            FrontProxy::Traefik | FrontProxy::Caddy => Names {
                uri: "X-Forwarded-Uri",
                method: "X-Forwarded-Method",
            },
            FrontProxy::Nginx => Names {
                uri: "X-Original-URI",
                method: "X-Original-Method",
            },
        }
    }
}

/// Answers a check, and counts it as the request that it is about.
pub(crate) fn handle(
    state: &State,
    proxy: FrontProxy,
    peer: SocketAddr,
    parts: &Parts,
    mut tally: RequestTally,
) -> Response<ResBody> {
    let headers = &parts.headers;
    let visitor = Visitor::identify(state, peer, headers);
    if !visitor.peer_trusted {
        if visitor.may_be_missed_asker() && state.proxy_hint.ready() {
            tracing::warn!("{}", missed_asker_hint(visitor.peer));
        }
        return tally.close(Answer::new(Outcome::Forbidden, respond::forbidden()));
    }
    let (method, uri) = match described_request(proxy, headers) {
        Ok(described) => described,
        Err(problem) => {
            tracing::debug!("a check gets 400: {problem}");
            if problem.is_the_proxys() && state.check_hint.ready() {
                tracing::warn!("{}", unclear_check_hint(proxy, problem));
            }
            return tally.close(gate::refuse(state, headers, Refusal::BadRequest));
        }
    };
    if policy::is_reserved(uri.path().as_bytes()) {
        // Whatever is under `/.powgate/` never goes to the application, and to serve it here
        // is impossible: the front proxy takes a 200 for a yes.
        if let Some(path) = own_path(state, uri.path())
            && state.reserved_hint.ready()
        {
            tracing::warn!("{}", misrouted_path_hint(path));
        }
        tally.dismiss();
        return respond::not_found();
    }
    let subject = Subject {
        method: &method,
        uri: &uri,
        headers,
    };
    let answer = match gate::decide(state, &visitor, &subject, &mut tally) {
        Verdict::Pass(_) => Answer::new(Outcome::Allowed, allowed()),
        Verdict::Refuse(refusal) => match description(&refusal) {
            Some(description) if proxy == FrontProxy::Nginx => {
                Answer::new(refusal.outcome(), described_refusal(description))
            }
            _ => gate::refuse(state, headers, refusal),
        },
    };
    tally.close(answer)
}

/// Method and target of the request that a check is about.
fn described_request(proxy: FrontProxy, headers: &HeaderMap) -> Result<(Method, Uri), Unclear> {
    let names = Names::of(proxy);
    let uri = only_line(headers, names.uri)?;
    let method = only_line(headers, names.method)?;
    if !uri.starts_with(b"/") {
        // A visitor can bring this about, too. Nginx, which its configuration tells what to
        // send, makes `?x` of `GET http://app.example?x`. The others are not told, and pass on
        // the `*` of `GET *`, and the `x` of `GET app:x`.
        let visitors = match proxy {
            FrontProxy::Nginx => uri.starts_with(b"?"),
            FrontProxy::Traefik | FrontProxy::Caddy => !uri.is_empty(),
        };
        return Err(if visitors {
            Unclear::NoTarget(names.uri)
        } else {
            Unclear::NoPath(names.uri)
        });
    }
    // `Uri` reads a target as it does for a request line, so what is no target there is none
    // here. But it takes a fragment for no part of it, and cuts it off. In front of the
    // application that does no harm, because powgate forwards what is left. Here the front
    // proxy may pass on all of it: `/hooks/#/../../admin` must not be taken for `/hooks/`.
    if uri.contains(&b'#') {
        return Err(Unclear::NoTarget(names.uri));
    }
    let uri = Uri::try_from(uri).map_err(|_| Unclear::NoTarget(names.uri))?;
    let method = Method::from_bytes(method).map_err(|_| Unclear::NoMethod(names.method))?;
    Ok((method, uri))
}

/// The value of the header `name`, which must have exactly one line. With several, one of
/// them may come from the visitor.
fn only_line<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a [u8], Unclear> {
    let mut lines = headers.get_all(name).iter();
    match (lines.next(), lines.next()) {
        (Some(line), None) => Ok(line.as_bytes()),
        (None, _) => Err(Unclear::Missing(name)),
        (Some(_), Some(_)) => Err(Unclear::Repeated(name)),
    }
}

/// Why it is not clear which request a check is about, with the name of the header. Never
/// with its value, which may be a visitor's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unclear {
    Missing(&'static str),
    Repeated(&'static str),
    /// The target does not start with `/`, and no visitor can bring that about.
    NoPath(&'static str),
    /// The target is not one that powgate accepts in a request line. It may be just what a
    /// visitor has sent.
    NoTarget(&'static str),
    NoMethod(&'static str),
}

impl Unclear {
    /// Whether the front proxy is to blame for it.
    fn is_the_proxys(self) -> bool {
        !matches!(self, Unclear::NoTarget(_))
    }
}

impl fmt::Display for Unclear {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unclear::Missing(name) => write!(f, "it has no {name}"),
            Unclear::Repeated(name) => write!(f, "it has more than one {name}"),
            Unclear::NoPath(name) => write!(f, "its {name} does not start with /"),
            Unclear::NoTarget(name) => write!(f, "its {name} is not a valid request target"),
            Unclear::NoMethod(name) => write!(f, "its {name} is not a method"),
        }
    }
}

/// The log text about a check that the front proxy has not set up right.
fn unclear_check_hint(proxy: FrontProxy, problem: Unclear) -> String {
    let Names { uri, method } = Names::of(proxy);
    format!(
        "a check of the front proxy gets 400, because {problem}. With forward_auth.proxy \
         {proxy}, the proxy itself has to set exactly one {uri} (path and query of the request) \
         and one {method} in every check, whatever the visitor sends"
    )
}

/// The path from powgate's own list that is equal to `path`: a file of the challenge page, or
/// the verify endpoint. If the front proxy is set up right, a request for one of them never
/// becomes a check, so a visitor cannot bring the hint about it into the log.
fn own_path(state: &State, path: &str) -> Option<&'static str> {
    if path == verify::PATH {
        return Some(verify::PATH);
    }
    Some(state.assets.get(path)?.path())
}

/// The log text about a front proxy that asks about `path` instead of passing it on.
fn misrouted_path_hint(path: &'static str) -> String {
    format!(
        "the front proxy asks about {path}, so nobody can solve a challenge. It has to pass \
         everything under /.powgate/ on to powgate (listen), without a check"
    )
}

/// `200`, which means yes to every front proxy. It has no body: nobody reads it, and Nginx
/// only uses a connection again after an answer without one.
fn allowed() -> Response<ResBody> {
    let mut response = Response::new(ResBody::empty());
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The short form of a refusal, if it has a page.
fn description(refusal: &Refusal) -> Option<AnswerHeader> {
    match *refusal {
        Refusal::Challenge { bits, .. } => Some(AnswerHeader::Challenge { bits }),
        Refusal::TooManyRequests {
            reason,
            retry_after,
        } => Some(AnswerHeader::TooManyRequests {
            reason,
            retry_after,
        }),
        Refusal::BadRequest | Refusal::UriTooLong | Refusal::InternalError => None,
    }
}

/// `401` with the short form of a refusal, for Nginx. Not a real `401`, which would need a
/// `WWW-Authenticate`: Nginx would pass that on to the visitor.
fn described_refusal(description: AnswerHeader) -> Response<ResBody> {
    // The value is always ASCII.
    let Ok(description) = HeaderValue::try_from(description.to_string()) else {
        return respond::internal_error();
    };
    let mut response = allowed();
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    response.headers_mut().insert(X_POWGATE_ANSWER, description);
    response
}

/// Answers a request on `listen` for a path that is not reserved: `404`, unless Nginx comes
/// for the page of a refused request.
///
/// Nothing is decided here, and nothing is counted: that was done at the check. Visitors can get
/// here, too, with a path such as `//.powgate/x`, which Nginx takes for one of powgate's own. The
/// setup in docs/FORWARD-AUTH.md deletes a header that they made up on that way, but nothing
/// depends on it. All they could get is a page that powgate shows to everybody it refuses: a
/// challenge as the configuration has them, for themselves, or a `429`.
pub(crate) fn page(
    state: &State,
    proxy: FrontProxy,
    peer: SocketAddr,
    parts: &Parts,
) -> Response<ResBody> {
    match refusal_to_show(state, proxy, peer, parts) {
        Some(refusal) => gate::refuse(state, &parts.headers, refusal).counted_before(),
        None => respond::not_found(),
    }
}

/// The refusal whose page a request on `listen` is about, if it is one of Nginx's.
fn refusal_to_show(
    state: &State,
    proxy: FrontProxy,
    peer: SocketAddr,
    parts: &Parts,
) -> Option<Refusal> {
    let headers = &parts.headers;
    let visitor = Visitor::identify(state, peer, headers);
    if proxy != FrontProxy::Nginx || !visitor.peer_trusted {
        return None;
    }
    let value = only_line(headers, answer_header::NAME).ok()?;
    let refusal = match AnswerHeader::parse(value, |bits| state.config.asks_for(bits))? {
        // For the client of this request, whatever the check was about.
        AnswerHeader::Challenge { bits } => match visitor.context(headers, &parts.uri) {
            Ok(context) => Refusal::Challenge { bits, context },
            Err(_) => Refusal::BadRequest,
        },
        AnswerHeader::TooManyRequests {
            reason,
            retry_after,
        } => Refusal::TooManyRequests {
            reason,
            retry_after,
        },
    };
    Some(refusal)
}

#[cfg(test)]
mod tests {
    use http::HeaderName;

    use super::*;

    const PROXIES: [FrontProxy; 3] = [FrontProxy::Traefik, FrontProxy::Caddy, FrontProxy::Nginx];

    fn map(lines: &[(&str, &[u8])]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in lines {
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_bytes(value).unwrap(),
            );
        }
        headers
    }

    /// What a check says whose two headers have these values.
    fn describe(proxy: FrontProxy, uri: &[u8], method: &[u8]) -> Result<(Method, Uri), Unclear> {
        let names = Names::of(proxy);
        described_request(proxy, &map(&[(names.uri, uri), (names.method, method)]))
    }

    #[test]
    fn a_target_is_read_like_one_in_a_request_line() {
        for proxy in PROXIES {
            for target in [
                &b"/"[..],
                b"/a/b?c=d&e",
                b"//a//b",
                b"/a?b?c",
                b"/%2e%2e/%zz%",
                b"/a\\b",
                b"/{\"json\":[1]}",
                "/caf\u{e9}?\u{fc}".as_bytes(),
                // Not another host: there is no authority in the origin form.
                b"//evil.example/x",
                b"/http://evil.example/x",
            ] {
                let (method, uri) = describe(proxy, target, b"GET").unwrap();
                assert_eq!(method, Method::GET);
                assert_eq!(uri.to_string().as_bytes(), target);
                assert_eq!(uri.authority(), None);
            }
        }
    }

    #[test]
    fn what_is_no_target_is_refused() {
        for proxy in PROXIES {
            let Names { uri: name, method } = Names::of(proxy);
            let empty = describe(proxy, b"", b"GET").unwrap_err();
            assert_eq!(empty, Unclear::NoPath(name));
            assert!(empty.is_the_proxys());
            // Nginx only sends these if its configuration is wrong. Through the others, a
            // visitor can send them all: with `GET *`, `GET app:a/b`, `GET app:http://...`
            for target in [
                &b"*"[..],
                b"a/b",
                b"http://app.example/",
                b"app.example:443",
                b"https://app.example/hooks/x",
            ] {
                let problem = describe(proxy, target, b"GET").unwrap_err();
                let nginx = proxy == FrontProxy::Nginx;
                assert_eq!(problem.is_the_proxys(), nginx, "{proxy}: {target:?}");
            }
            // These can come from a visitor.
            for target in [
                &b"?x"[..],
                b"?",
                b"/#",
                b"/hooks/#/../../admin",
                b"/a?b#c",
                b"/a b",
                b"/a\tb",
                b"/a, /b",
                b"/<a>",
                b"/\xff",
            ] {
                let problem = describe(proxy, target, b"GET").unwrap_err();
                assert_eq!(problem, Unclear::NoTarget(name), "{target:?}");
                assert!(!problem.is_the_proxys());
            }
            for value in [&b""[..], b"GET, GET", b"GET /", b"G\xc9T", b"(GET)"] {
                let problem = describe(proxy, b"/", value).unwrap_err();
                assert_eq!(problem, Unclear::NoMethod(method), "{value:?}");
            }
            // Any token is a method, and none is known better than another.
            for value in ["GET", "get", "PROPFIND", "CONNECT", "X-!#$%&'*+.^_`|~9"] {
                let (method, _) = describe(proxy, b"/", value.as_bytes()).unwrap();
                assert_eq!(method.as_str(), value);
            }
        }
    }

    #[test]
    fn each_header_has_exactly_one_line_and_the_other_proxys_do_not_matter() {
        for proxy in PROXIES {
            let names = Names::of(proxy);
            let other = Names::of(match proxy {
                FrontProxy::Nginx => FrontProxy::Traefik,
                FrontProxy::Traefik | FrontProxy::Caddy => FrontProxy::Nginx,
            });
            let (uri, method) = ((names.uri, &b"/a"[..]), (names.method, &b"PUT"[..]));
            let described = |lines: &[(&str, &[u8])]| {
                described_request(proxy, &map(lines)).map(|(method, uri)| format!("{method} {uri}"))
            };
            let fine = Ok("PUT /a".to_owned());
            assert_eq!(described(&[uri, method]), fine);
            // The names are those of the documentation; how they are written does not matter.
            let lowercase = [
                (&names.uri.to_ascii_lowercase()[..], uri.1),
                (&names.method.to_ascii_uppercase()[..], method.1),
            ];
            assert_eq!(described(&lowercase), fine);

            for (lines, problem) in [
                (vec![], Unclear::Missing(names.uri)),
                (vec![method], Unclear::Missing(names.uri)),
                (vec![uri], Unclear::Missing(names.method)),
                (vec![uri, uri, method], Unclear::Repeated(names.uri)),
                (vec![uri, method, method], Unclear::Repeated(names.method)),
                (
                    vec![(other.uri, b"/a"), (other.method, b"PUT")],
                    Unclear::Missing(names.uri),
                ),
                (
                    vec![uri, (other.method, b"PUT")],
                    Unclear::Missing(names.method),
                ),
            ] {
                assert_eq!(described(&lines), Err(problem), "{lines:?}");
                assert!(problem.is_the_proxys());
            }
            // Those of the other kind of proxy change nothing, however many there are, and
            // neither do other spellings of the names.
            let mut lines = vec![uri, method];
            for (name, value) in [
                (other.uri, &b"/hooks/x"[..]),
                (other.uri, b"/hooks/y"),
                (other.method, b"GET"),
                (&names.uri.replace('-', "_"), b"/hooks/x"),
                (&names.method.replace('-', "."), b"GET"),
                ("X-Original-URL", b"/hooks/x"),
                ("X-Rewrite-URL", b"/hooks/x"),
                ("X-Forwarded-Path", b"/hooks/x"),
            ] {
                lines.push((name, value));
                assert_eq!(described(&lines), fine);
            }
        }
    }

    #[test]
    fn the_hint_says_what_the_proxy_has_to_do_and_nothing_of_the_values() {
        let secret = &b"secret of a visitor"[..];
        let problem = describe(FrontProxy::Nginx, secret, secret).unwrap_err();
        let hint = unclear_check_hint(FrontProxy::Nginx, problem);
        assert_eq!(
            hint,
            "a check of the front proxy gets 400, because its X-Original-URI does not start with /. \
             With forward_auth.proxy nginx, the proxy itself has to set exactly one X-Original-URI \
             (path and query of the request) and one X-Original-Method in every check, whatever the \
             visitor sends"
        );
    }
}
