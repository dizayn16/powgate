//! Stand-ins for the front proxies that ask powgate about every request: what Traefik, Caddy
//! and Nginx make of the headers of a request before they ask, and of the answer.
//!
//! They are written from the source code of Traefik v3.8.3 (`middlewares/auth/forward.go`,
//! `middlewares/forwardedheaders`), Caddy v2.11.9 (`reverseproxy`, `forwardauth`) and Nginx
//! 1.30 (`ngx_http_auth_request_module`, `ngx_http_proxy_module`), each set up as in
//! docs/FORWARD-AUTH.md. Their own handling of URLs is only sketched: they route by a
//! decoded path without dot-segments, and Traefik passes that on. The real ones run in
//! `examples/forward-auth`, in CI.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING, UPGRADE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::support::{Connection, Gate, Reply};

/// The header with which a test tells a stand-in the address that its visitor connects from.
/// It is gone before anything else happens.
pub const PEER: &str = "x-test-peer";

/// The address of a visitor who does not say.
pub const VISITOR: &str = "203.0.113.7";

/// Which proxy to stand in for, and what a setup can do wrong.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Traefik(Traefik),
    Caddy,
    /// Whether `location /.powgate/` clears the header `X-Powgate-Answer` of the visitor, which
    /// must not matter.
    Nginx {
        clears_answer: bool,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct Traefik {
    /// The visitor is in `forwardedHeaders.trustedIPs` of the entry point, as a CDN is that
    /// passes on whatever its own visitors send.
    pub believes_visitors: bool,
    /// The `headers` middleware in front of `forwardAuth` that deletes `X-Forwarded-Uri` and
    /// `X-Forwarded-Method`.
    pub cleans: bool,
    /// `trustForwardHeader`.
    pub trusts: bool,
}

/// As in the guide.
pub const TRAEFIK: Kind = Kind::Traefik(Traefik {
    believes_visitors: false,
    cleans: true,
    trusts: true,
});
pub const TRAEFIK_BEHIND_CDN: Kind = Kind::Traefik(Traefik {
    believes_visitors: true,
    cleans: true,
    trusts: true,
});
pub const NGINX: Kind = Kind::Nginx {
    clears_answer: true,
};
/// Every setup in which powgate has to be safe.
pub const SAFE: [Kind; 6] = [
    TRAEFIK,
    TRAEFIK_BEHIND_CDN,
    // The deprecated setting, which deletes everything itself.
    Kind::Traefik(Traefik {
        believes_visitors: true,
        cleans: false,
        trusts: false,
    }),
    Kind::Caddy,
    NGINX,
    Kind::Nginx {
        clears_answer: false,
    },
];

impl Kind {
    /// `forward_auth.proxy`.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Traefik(_) => "traefik",
            Kind::Caddy => "caddy",
            Kind::Nginx { .. } => "nginx",
        }
    }
}

/// A running stand-in, for the powgate and the application of a [`Gate`].
pub struct Front {
    pub gate: Gate,
    /// The connection of the visitors. There is only one, because each new one would take a
    /// port away for a while, and some tests send thousands of requests.
    visitors: Mutex<Connection>,
}

/// What a stand-in connects to.
struct Behind {
    /// With a pool of connections, like every proxy.
    client: Client<HttpConnector, Full<Bytes>>,
    kind: Kind,
    listen: SocketAddr,
    check: SocketAddr,
    application: SocketAddr,
}

impl Front {
    /// A powgate with these further keys beside a stand-in of this kind.
    pub async fn start(kind: Kind, extra: &str) -> Front {
        let gate = Gate::start_beside(kind.name(), extra).await;
        let client = Client::builder(TokioExecutor::new())
            .set_host(false)
            .build_http();
        let behind = Arc::new(Behind {
            client,
            kind,
            listen: gate.addr,
            check: gate.check.unwrap(),
            application: gate.upstream.addr,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let behind = Arc::clone(&behind);
                let service = service_fn(move |request| {
                    let behind = Arc::clone(&behind);
                    async move { Ok::<_, Infallible>(behind.visit(request).await) }
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service),
                );
            }
        });
        Front {
            gate,
            visitors: Mutex::new(Connection::open(addr).await),
        }
    }

    /// Sends a visitor's request.
    pub async fn send(&self, request: Request<Full<Bytes>>) -> Reply {
        self.visitors.lock().await.send(request).await
    }
}

/// A visitor's request on its way through a proxy.
struct Visit {
    /// The address that it comes from.
    peer: String,
    method: Method,
    /// Path and query as the proxy describes them and passes them on.
    target: String,
    /// The path that the proxy chooses a route by.
    path: String,
    headers: HeaderMap,
    body: Bytes,
}

impl Behind {
    async fn visit(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let (parts, body) = request.into_parts();
        let mut headers = parts.headers;
        let peer = headers.remove(PEER);
        let target = parts.uri.path_and_query().unwrap().as_str().to_owned();
        let mut visit = Visit {
            peer: peer.map_or(VISITOR.to_owned(), |peer| peer.to_str().unwrap().to_owned()),
            method: parts.method,
            path: resolved(&decoded(parts.uri.path())),
            target,
            headers,
            body: body.collect().await.unwrap().to_bytes(),
        };
        let reply = match self.kind {
            Kind::Traefik(setup) => self.traefik(setup, &mut visit).await,
            Kind::Caddy => self.caddy(&visit).await,
            Kind::Nginx { clears_answer } => self.nginx(&visit, clears_answer).await,
        };
        let mut response = Response::new(Full::new(reply.body));
        *response.status_mut() = reply.status;
        *response.headers_mut() = reply.headers;
        remove_hop_by_hop(response.headers_mut());
        response.headers_mut().remove(CONTENT_LENGTH);
        response
    }

    async fn traefik(&self, setup: Traefik, visit: &mut Visit) -> Reply {
        // The entry point: `normalizePath` and `sanitizePath`, then `XForwarded`.
        if let Some((path, query)) = visit.target.split_once('?') {
            visit.target = format!("{}?{query}", resolved(&with_unreserved_decoded(path)));
        } else {
            visit.target = resolved(&with_unreserved_decoded(&visit.target));
        }
        let headers = &mut visit.headers;
        if !setup.believes_visitors {
            remove_if(headers, is_managed);
        }
        let host = headers.get(HOST).cloned();
        for (name, value) in [
            ("x-real-ip", Some(text(&visit.peer))),
            ("x-forwarded-proto", Some(text("http"))),
            ("x-forwarded-port", Some(text("80"))),
            ("x-forwarded-host", host),
        ] {
            let empty = headers.get(name).is_none_or(HeaderValue::is_empty);
            if let Some(value) = value.filter(|_| empty) {
                headers.insert(name, value);
            }
        }
        if let Some(joined) = joined(headers, "x-forwarded-for") {
            headers.insert("x-forwarded-for", joined);
        }
        headers.insert("x-forwarded-server", text("traefik"));
        for name in named_in_connection(headers) {
            if !is_managed(name.as_str()) {
                headers.remove(name);
            }
        }

        // The router for powgate's own paths, without a check.
        let forwarded_for = appended(joined(headers, "x-forwarded-for"), &visit.peer);
        let mut passed_on = visit.headers.clone();
        remove_hop_by_hop(&mut passed_on);
        passed_on.insert("x-forwarded-for", forwarded_for);
        if is_powgates(&visit.path) {
            return self.pass_on(self.listen, visit, passed_on).await;
        }

        if setup.cleans {
            for name in ["x-forwarded-uri", "x-forwarded-method"] {
                visit.headers.remove(name);
                passed_on.remove(name);
            }
        }
        // `writeHeader` of `forwardAuth`.
        let mut check = visit.headers.clone();
        for name in named_in_connection(&check) {
            check.remove(name);
        }
        remove_hop_by_hop(&mut check);
        if !setup.trusts {
            remove_if(&mut check, is_managed);
        }
        let forwarded_for = appended(joined(&check, "x-forwarded-for"), &visit.peer);
        check.insert("x-forwarded-for", forwarded_for);
        for (name, value) in [
            ("x-forwarded-method", visit.method.as_str()),
            ("x-forwarded-proto", "http"),
            ("x-forwarded-port", "80"),
            ("x-forwarded-uri", &visit.target),
        ] {
            if !check.contains_key(name) {
                check.insert(name, text(value));
            }
        }
        if !check.contains_key("x-forwarded-host") {
            let host = visit.headers.get(HOST).cloned();
            check.insert("x-forwarded-host", host.unwrap_or(text("")));
        }
        // The check goes to `address`, and says so.
        check.insert(HOST, text("powgate:8081"));
        let answer = self.ask(check).await;
        if answer.status.is_success() {
            return self.pass_on(self.application, visit, passed_on).await;
        }
        answer
    }

    async fn caddy(&self, visit: &Visit) -> Reply {
        // `prepareRequest`: what the `Connection` of the visitor names goes first.
        let mut headers = visit.headers.clone();
        let upgrade = is_upgrade(&headers).then(|| headers.get(UPGRADE).cloned());
        for name in named_in_connection(&headers) {
            headers.remove(name);
        }
        remove_hop_by_hop(&mut headers);
        if let Some(Some(upgrade)) = upgrade {
            headers.insert(CONNECTION, text("Upgrade"));
            headers.insert(UPGRADE, upgrade);
        }
        let host = headers.get(HOST).cloned().unwrap_or(text(""));
        headers.insert("x-forwarded-for", text(&visit.peer));
        headers.insert("x-forwarded-proto", text("http"));
        headers.insert("x-forwarded-host", host);
        headers.insert("via", text("1.1 Caddy"));
        // The matcher does not distinguish between upper and lower case.
        if is_powgates(&visit.path.to_ascii_lowercase()) {
            return self.pass_on(self.listen, visit, headers).await;
        }
        // The two `header_up` of `forward_auth`.
        let mut check = headers.clone();
        check.insert("x-forwarded-method", text(visit.method.as_str()));
        check.insert("x-forwarded-uri", text(&visit.target));
        let answer = self.ask(check).await;
        if answer.status.is_success() {
            return self.pass_on(self.application, visit, headers).await;
        }
        answer
    }

    async fn nginx(&self, visit: &Visit, clears_answer: bool) -> Reply {
        // `underscores_in_headers off`, the defaults of `proxy_set_header`, and the lines that
        // every location has. `$host` is in lowercase and without the port.
        let mut headers = visit.headers.clone();
        remove_if(&mut headers, |name| name.contains('_'));
        remove_hop_by_hop(&mut headers);
        headers.remove("expect");
        headers.remove(CONTENT_LENGTH);
        let host = headers.get(HOST).map_or("", |host| host.to_str().unwrap());
        let host = host.split(':').next().unwrap().to_ascii_lowercase();
        let forwarded_for = appended(joined(&headers, "x-forwarded-for"), &visit.peer);
        headers.insert(HOST, text(&host));
        headers.insert("x-forwarded-for", forwarded_for);
        headers.insert("x-forwarded-proto", text("http"));
        headers.insert("x-forwarded-host", text(&host));

        if is_powgates(&visit.path) {
            if clears_answer {
                headers.remove("x-powgate-answer");
            }
            return self.pass_on(self.listen, visit, headers).await;
        }
        let mut check = headers.clone();
        check.insert("x-original-uri", text(&visit.target));
        check.insert("x-original-method", text(visit.method.as_str()));
        let answer = self.ask(check).await;
        match answer.status.as_u16() {
            200..300 => self.pass_on(self.application, visit, headers).await,
            401 => {
                assert!(answer.body.is_empty(), "Nginx closes the connection");
                // `error_page 401 = @powgate`: the same request, without its body, and with
                // the header of the answer instead of that of the visitor.
                headers.remove("x-powgate-answer");
                if let Some(description) = answer.headers.get("x-powgate-answer") {
                    headers.insert("x-powgate-answer", description.clone());
                }
                let visit = Visit {
                    peer: visit.peer.clone(),
                    method: visit.method.clone(),
                    target: visit.target.clone(),
                    path: visit.path.clone(),
                    headers: HeaderMap::new(),
                    body: Bytes::new(),
                };
                self.pass_on(self.listen, &visit, headers).await
            }
            403 => own_page(StatusCode::FORBIDDEN),
            _ => own_page(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }

    /// Sends a check with these headers.
    async fn ask(&self, headers: HeaderMap) -> Reply {
        let request = Request::new(Full::new(Bytes::new()));
        self.exchange(self.check, "/check", headers, request).await
    }

    /// Passes a request on to `addr` with these headers.
    async fn pass_on(&self, addr: SocketAddr, visit: &Visit, headers: HeaderMap) -> Reply {
        let mut request = Request::new(Full::new(visit.body.clone()));
        *request.method_mut() = visit.method.clone();
        self.exchange(addr, &visit.target, headers, request).await
    }

    async fn exchange(
        &self,
        addr: SocketAddr,
        target: &str,
        mut headers: HeaderMap,
        mut request: Request<Full<Bytes>>,
    ) -> Reply {
        headers.remove(CONTENT_LENGTH);
        *request.headers_mut() = headers;
        *request.uri_mut() = format!("http://{addr}{target}").parse().unwrap();
        let (parts, body) = self.client.request(request).await.unwrap().into_parts();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: body.collect().await.unwrap().to_bytes(),
        }
    }
}

/// An error page of the proxy's own.
fn own_page(status: StatusCode) -> Reply {
    Reply {
        status,
        headers: HeaderMap::new(),
        body: Bytes::from("<h1>nginx</h1>"),
    }
}

fn is_powgates(path: &str) -> bool {
    path == "/.powgate" || path.starts_with("/.powgate/")
}

/// `XHeadersSet` of Traefik, also with underscores.
fn is_managed(name: &str) -> bool {
    [
        "x-forwarded-proto",
        "x-forwarded-scheme",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-port",
        "x-forwarded-server",
        "x-forwarded-uri",
        "x-forwarded-method",
        "x-forwarded-prefix",
        "x-forwarded-tls-client-cert",
        "x-forwarded-tls-client-cert-info",
        "x-scheme",
        "x-real-ip",
    ]
    .contains(&&name.replace('_', "-")[..])
}

fn text(value: &str) -> HeaderValue {
    HeaderValue::from_bytes(value.as_bytes()).unwrap()
}

fn remove_if(headers: &mut HeaderMap, condition: impl Fn(&str) -> bool) {
    let names: Vec<HeaderName> = headers.keys().cloned().collect();
    for name in names {
        if condition(name.as_str()) {
            headers.remove(name);
        }
    }
}

fn named_in_connection(headers: &HeaderMap) -> Vec<HeaderName> {
    let lines = headers.get_all(CONNECTION).iter();
    let tokens = lines.flat_map(|line| line.to_str().unwrap().split(','));
    let names = tokens.filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok());
    names.filter(|name| name != HOST).collect()
}

fn is_upgrade(headers: &HeaderMap) -> bool {
    named_in_connection(headers).contains(&UPGRADE)
}

fn remove_hop_by_hop(headers: &mut HeaderMap) {
    for name in [
        CONNECTION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("te"),
        HeaderName::from_static("trailer"),
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(name);
    }
}

/// Every line of `name` in one, `None` if there is none.
fn joined(headers: &HeaderMap, name: &str) -> Option<HeaderValue> {
    let lines: Vec<&[u8]> = headers.get_all(name).iter().map(|v| v.as_bytes()).collect();
    (!lines.is_empty()).then(|| HeaderValue::from_bytes(&lines.join(&b", "[..])).unwrap())
}

/// A list of addresses with one more.
fn appended(list: Option<HeaderValue>, peer: &str) -> HeaderValue {
    match list {
        Some(list) => HeaderValue::from_bytes(&[list.as_bytes(), b", ", peer.as_bytes()].concat()),
        None => HeaderValue::from_str(peer),
    }
    .unwrap()
}

/// `path` with every escape decoded once.
fn decoded(path: &str) -> String {
    decoded_if(path, |_| true)
}

fn with_unreserved_decoded(path: &str) -> String {
    decoded_if(path, |byte| {
        byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
    })
}

fn decoded_if(path: &str, condition: impl Fn(u8) -> bool) -> String {
    let mut out = Vec::new();
    let mut rest = path.as_bytes();
    while let [first, tail @ ..] = rest {
        let escape = (*first == b'%')
            .then(|| tail.get(..2))
            .flatten()
            .and_then(|digits| u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok())
            .filter(|&byte| condition(byte));
        match escape {
            Some(byte) => {
                out.push(byte);
                rest = &tail[2..];
            }
            None => {
                out.push(*first);
                rest = tail;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `path` without dot-segments and repeated slashes.
fn resolved(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => drop(segments.pop()),
            _ => segments.push(segment),
        }
    }
    let directory = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let slash = if directory && !segments.is_empty() {
        "/"
    } else {
        ""
    };
    format!("/{}{slash}", segments.join("/"))
}

#[test]
fn paths_are_resolved_like_the_proxies_do() {
    for (path, expected) in [
        ("/", "/"),
        ("/a/../b//c/.", "/b/c/"),
        ("//.powgate/x", "/.powgate/x"),
        ("/.powgate/../admin", "/admin"),
        ("/..", "/"),
        ("/a/", "/a/"),
    ] {
        assert_eq!(resolved(path), expected);
    }
    assert_eq!(decoded("/%2epowgate%2Fx%"), "/.powgate/x%");
    assert_eq!(with_unreserved_decoded("/%2epowgate%2Fx"), "/.powgate%2Fx");
}
