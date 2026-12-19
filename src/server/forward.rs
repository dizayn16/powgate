//! Forwarding to the upstream (PROTOCOL.md §7.8).

use std::net::IpAddr;

use http::header::{
    CONNECTION, COOKIE, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER,
    TRANSFER_ENCODING, UPGRADE,
};
use http::request::Parts;
use http::uri::{PathAndQuery, Scheme as UriScheme};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri, Version};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::sync::watch;

use super::body::ResBody;
use super::headers::{
    KEEP_ALIVE, PROXY_CONNECTION, X_FORWARDED_FOR, X_FORWARDED_HOST, X_FORWARDED_PROTO, X_REAL_IP,
    lines,
};
use super::respond;
use super::state::State;
use super::visitor::{Visitor, target_host};
use super::{Stage, stopping};
use crate::adaptive::Event;
use crate::clientip::{Scheme, trim_sp_htab};
use crate::policy::RouteMatch;
use crate::token;

/// The hop-by-hop headers that are always removed (besides those named in
/// `Connection`).
const HOP_BY_HOP: [HeaderName; 9] = [
    CONNECTION,
    KEEP_ALIVE,
    PROXY_CONNECTION,
    PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION,
    TE,
    TRAILER,
    TRANSFER_ENCODING,
    UPGRADE,
];

/// What the forwarding headers say about the client, computed before the request
/// headers are rewritten.
pub(crate) struct Forwarding {
    /// The route the request matched (upstream statuses are recorded for it).
    pub(crate) route: RouteMatch,
    pub(crate) visitor: Visitor,
    pub(crate) scheme: Scheme,
    /// The effective host as received; `None` when empty.
    pub(crate) host: Option<HeaderValue>,
}

impl Forwarding {
    pub(crate) fn new(visitor: Visitor, route: RouteMatch, parts: &Parts) -> Forwarding {
        let host = visitor.host(&parts.headers, &parts.uri);
        Forwarding {
            route,
            visitor,
            scheme: visitor.scheme(&parts.headers),
            // A received header value or URI authority is always a valid value.
            host: (!host.is_empty())
                .then(|| HeaderValue::from_bytes(host).ok())
                .flatten(),
        }
    }
}

/// The origin-form target to send upstream: the path and query of an origin-form
/// or absolute-form request target (`/` for an empty absolute-form path). `None`
/// for the asterisk form (`OPTIONS *`) and the authority form (`CONNECT`).
pub(crate) fn origin_target(uri: &Uri) -> Option<PathAndQuery> {
    // `Uri::path` is "/" for an absolute-form target without a path.
    if !uri.path().starts_with('/') {
        return None;
    }
    match uri.path_and_query() {
        Some(target) if target.as_str().starts_with('/') => Some(target.clone()),
        _ => {
            let target = match uri.query() {
                Some(query) => format!("/?{query}"),
                None => "/".to_owned(),
            };
            PathAndQuery::try_from(target).ok()
        }
    }
}

/// Forwards a request upstream and returns the upstream's response (streamed), or
/// `502`/`504` when no response head arrives.
pub(crate) async fn forward(
    state: &State,
    stop: &watch::Receiver<Stage>,
    mut parts: Parts,
    body: Incoming,
    target: PathAndQuery,
    forwarding: Forwarding,
) -> Response<ResBody> {
    let upgrade = upgrade_offer(&parts);
    let client_upgrade = match upgrade {
        Some(_) => parts.extensions.remove::<OnUpgrade>(),
        None => None,
    };
    rewrite_request_headers(&mut parts.headers, &forwarding, state, upgrade);
    // The target goes upstream in origin form, so the host of an absolute-form
    // target without `Host` moves into the header (RFC 9112 §3.2.2).
    if !parts.headers.contains_key(HOST)
        && let Some(host) = target_host(&parts.uri)
        && let Ok(host) = HeaderValue::from_str(host)
    {
        parts.headers.insert(HOST, host);
    }

    let mut uri = http::uri::Parts::default();
    uri.scheme = Some(UriScheme::HTTP);
    uri.authority = Some(state.upstream.clone());
    uri.path_and_query = Some(target);
    let Ok(uri) = Uri::from_parts(uri) else {
        return respond::bad_request();
    };
    parts.uri = uri;
    parts.version = Version::HTTP_11;
    parts.extensions.clear();
    let request = Request::from_parts(parts, body);

    let upstream = tokio::time::timeout(
        state.config.timeouts.upstream,
        state.client.request(request),
    );
    let mut response = match upstream.await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            tracing::debug!("upstream request failed: {error}");
            return respond::json_error(StatusCode::BAD_GATEWAY, "bad_gateway");
        }
        Err(_) => {
            tracing::debug!("upstream response head timed out");
            return respond::json_error(StatusCode::GATEWAY_TIMEOUT, "gateway_timeout");
        }
    };
    state.adaptive.record(
        forwarding.route,
        Event::UpstreamStatus(response.status().as_u16()),
    );

    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some(client_upgrade) = client_upgrade else {
            tracing::debug!("upstream switched protocols without an upgrade request");
            return respond::json_error(StatusCode::BAD_GATEWAY, "bad_gateway");
        };
        let upstream_upgrade = hyper::upgrade::on(&mut response);
        let (mut parts, _) = response.into_parts();
        let protocols = values(&parts.headers, &UPGRADE);
        strip_hop_by_hop(&mut parts.headers);
        restore_upgrade(&mut parts.headers, protocols);
        tokio::spawn(tunnel(client_upgrade, upstream_upgrade, stop.clone()));
        return Response::from_parts(parts, ResBody::empty());
    }

    let (mut parts, body) = response.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    // hyper adapts the version to the client's request; never echo an HTTP/1.0
    // upstream's version to an HTTP/1.1 client.
    parts.version = Version::HTTP_11;
    Response::from_parts(parts, ResBody::upstream(body))
}

/// The `Upgrade` lines of an upgrade request: HTTP/1.1, a `Connection` token
/// `upgrade` and at least one `Upgrade` line. Offers of `h2c` are not forwarded
/// (the request goes upstream as a plain request): an HTTP/2 connection tunnelled
/// through powgate would carry requests that the gate never sees.
fn upgrade_offer(parts: &Parts) -> Option<Vec<HeaderValue>> {
    if parts.version != Version::HTTP_11
        || !list_elements(&parts.headers, &CONNECTION).any(|t| t.eq_ignore_ascii_case(b"upgrade"))
    {
        return None;
    }
    let protocols = values(&parts.headers, &UPGRADE);
    let h2c = list_elements(&parts.headers, &UPGRADE).any(|p| p.eq_ignore_ascii_case(b"h2c"));
    (!protocols.is_empty() && !h2c).then_some(protocols)
}

/// The comma-separated elements of every `name` line, trimmed of SP/HTAB.
fn list_elements<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> impl Iterator<Item = &'a [u8]> + 'a {
    headers
        .get_all(name)
        .into_iter()
        .flat_map(|line| line.as_bytes().split(|&b| b == b','))
        .map(trim_sp_htab)
}

/// Every `name` line.
fn values(headers: &HeaderMap, name: &HeaderName) -> Vec<HeaderValue> {
    headers.get_all(name).iter().cloned().collect()
}

/// Removes the hop-by-hop headers: those named in `Connection` (except `Host`, which
/// is always forwarded as received), then the fixed list.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = list_elements(headers, &CONNECTION)
        .filter_map(|token| HeaderName::from_bytes(token).ok())
        .filter(|name| *name != HOST)
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
}

/// Puts `Connection: upgrade` and the given `Upgrade` lines back.
fn restore_upgrade(headers: &mut HeaderMap, protocols: Vec<HeaderValue>) {
    headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    for protocol in protocols {
        headers.append(UPGRADE, protocol);
    }
}

/// The request header changes of PROTOCOL.md §7.8.
fn rewrite_request_headers(
    headers: &mut HeaderMap,
    forwarding: &Forwarding,
    state: &State,
    upgrade: Option<Vec<HeaderValue>>,
) {
    // From the lines as received, before anything is removed.
    let forwarded_for = forwarded_for(headers, forwarding.visitor);

    strip_hop_by_hop(headers);
    if let Some(protocols) = upgrade {
        restore_upgrade(headers, protocols);
    }

    let cookie = token::strip_cookie(&lines(headers, &COOKIE), &state.config.cookie.name);
    headers.remove(COOKIE);
    // The pieces come from received `Cookie` lines, so the value stays valid.
    if let Some(cookie) = cookie.and_then(|cookie| HeaderValue::from_bytes(&cookie).ok()) {
        headers.insert(COOKIE, cookie);
    }

    headers.insert(X_FORWARDED_FOR, forwarded_for);
    headers.insert(X_REAL_IP, ip_value(forwarding.visitor.ip));
    headers.insert(
        X_FORWARDED_PROTO,
        HeaderValue::from_static(forwarding.scheme.as_str()),
    );
    match &forwarding.host {
        Some(host) => {
            headers.insert(X_FORWARDED_HOST, host.clone());
        }
        None => {
            headers.remove(X_FORWARDED_HOST);
        }
    }
}

/// `X-Forwarded-For`: the received lines joined with `, ` and `, <peer>` when the
/// peer is trusted and there are lines; otherwise just `<peer>`.
fn forwarded_for(headers: &HeaderMap, visitor: Visitor) -> HeaderValue {
    let received = lines(headers, &X_FORWARDED_FOR);
    if !visitor.peer_trusted || received.is_empty() {
        return ip_value(visitor.peer);
    }
    let mut value = received.join(&b", "[..]);
    value.extend_from_slice(b", ");
    value.extend_from_slice(visitor.peer.to_string().as_bytes());
    // Received lines joined with ", " are a valid value; fall back to the peer.
    HeaderValue::from_bytes(&value).unwrap_or_else(|_| ip_value(visitor.peer))
}

/// An IP address as a header value.
fn ip_value(ip: IpAddr) -> HeaderValue {
    // An address's text form is ASCII digits, hex letters, `.` and `:`.
    HeaderValue::try_from(ip.to_string()).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// Copies bytes between the upgraded client and upstream connections until one side
/// closes, or until shutdown starts.
async fn tunnel(client: OnUpgrade, upstream: OnUpgrade, mut stop: watch::Receiver<Stage>) {
    tokio::select! {
        () = relay(client, upstream) => {}
        () = stopping(&mut stop) => {}
    }
}

/// Waits for both sides to hand over their connection, then copies bytes in both
/// directions until either side closes.
async fn relay(client: OnUpgrade, upstream: OnUpgrade) {
    let (client, upstream) = match tokio::join!(client, upstream) {
        (Ok(client), Ok(upstream)) => (client, upstream),
        (Err(error), _) | (_, Err(error)) => {
            tracing::debug!("connection upgrade failed: {error}");
            return;
        }
    };
    let mut client = TokioIo::new(client);
    let mut upstream = TokioIo::new(upstream);
    if let Err(error) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        tracing::debug!("upgraded connection ended: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn hop_by_hop_headers_are_removed() {
        let mut headers = map(&[
            ("connection", "close, X-Hop"),
            ("connection", "x-other"),
            ("x-hop", "1"),
            ("x-other", "2"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "keep-alive"),
            ("proxy-authenticate", "Basic"),
            ("proxy-authorization", "Basic xyz"),
            ("te", "trailers"),
            ("trailer", "x-t"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "websocket"),
            ("x-end-to-end", "kept"),
            ("set-cookie", "a=1"),
            ("set-cookie", "b=2"),
        ]);
        strip_hop_by_hop(&mut headers);
        let names: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
        assert_eq!(names, ["x-end-to-end", "set-cookie"]);
        assert_eq!(headers.get_all("set-cookie").iter().count(), 2);

        // `Host` is never removed, even when `Connection` names it.
        let mut headers = map(&[("connection", "Host, x-hop"), ("host", "a"), ("x-hop", "1")]);
        strip_hop_by_hop(&mut headers);
        let names: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
        assert_eq!(names, ["host"]);
    }

    #[test]
    fn origin_targets() {
        let target = |uri: &str| origin_target(&uri.parse().unwrap()).map(|t| t.to_string());
        assert_eq!(target("/a/b?c=d").as_deref(), Some("/a/b?c=d"));
        assert_eq!(target("/").as_deref(), Some("/"));
        assert_eq!(target("http://example.com/x?y").as_deref(), Some("/x?y"));
        assert_eq!(target("http://example.com").as_deref(), Some("/"));
        assert_eq!(target("http://example.com?q=1").as_deref(), Some("/?q=1"));
        assert_eq!(target("*"), None);
        assert_eq!(target("example.com:443"), None);
    }

    fn parts(version: Version, pairs: &[(&str, &str)]) -> Parts {
        let mut request = Request::new(());
        *request.version_mut() = version;
        *request.headers_mut() = map(pairs);
        request.into_parts().0
    }

    #[test]
    fn upgrade_offers() {
        let ws = [
            ("connection", "keep-alive, Upgrade"),
            ("upgrade", "websocket"),
        ];
        assert_eq!(
            upgrade_offer(&parts(Version::HTTP_11, &ws)),
            Some(vec![HeaderValue::from_static("websocket")])
        );
        assert_eq!(upgrade_offer(&parts(Version::HTTP_10, &ws)), None);
        assert_eq!(
            upgrade_offer(&parts(Version::HTTP_11, &[("upgrade", "websocket")])),
            None
        );
        assert_eq!(
            upgrade_offer(&parts(Version::HTTP_11, &[("connection", "upgrade")])),
            None
        );
        let h2c = [
            ("connection", "Upgrade, HTTP2-Settings"),
            ("upgrade", "h2c"),
        ];
        assert_eq!(upgrade_offer(&parts(Version::HTTP_11, &h2c)), None);
        let mixed = [("connection", "upgrade"), ("upgrade", "websocket, H2C")];
        assert_eq!(upgrade_offer(&parts(Version::HTTP_11, &mixed)), None);
    }
}
