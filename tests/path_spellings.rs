//! Other spellings of a path reach the routes the upstream may resolve them to
//! (PROTOCOL.md §7.6): end to end, with an in-process powgate on an ephemeral port
//! in front of a tiny upstream that echoes the request target. `127.0.0.1` is the
//! trusted proxy, so the tests pick client addresses with `X-Forwarded-For`.
//!
//! The harness is a small copy of `tests/server/support.rs`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use powgate::config::{Config, Secret};
use powgate::server::Server;
use serde_json::Value;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// Spellings of `/api/x` (or of a path under `/api/`) that do not start with the
/// bytes `/api/`.
const API_SPELLINGS: &[&str] = &[
    "/%61pi/x",
    "//api/x",
    "/API/x",
    "/x/../api/y",
    "/Api/x?q=1",
    "/api;v=1/x",
    "/api%2Fx",
    "/api\\x",
    "/%2e/api/x",
    "/webhooks/../api/x",
    // Resolved by an upstream that decodes twice, IIS `%u` escapes or a lenient
    // UTF-8 decoder (N∞) ...
    "/%2561pi/x",
    "/%4%31pi/x",
    "/%u0061pi/x",
    "/%c1%a1pi/x",
    "/%e0%81%a1pi/x",
    "/x/%%32e%%32e/api/y",
    // ... or by Windows and IIS, which ignore trailing dots and spaces (Nw).
    "/api./x",
    "/api%20/x",
];

/// Spellings of `/search` that do not start with the bytes `/search`.
const SEARCH_SPELLINGS: &[&str] = &[
    "/%73earch",
    "/SEARCH",
    "/Search?q=1",
    "//search",
    "/x/../search",
    "/sea%72ch",
    "/%2e%2e/search",
    "/\\search",
    "/static/%2e%2e/search",
    "/sea%2572ch",
    "/%u0073earch",
    "/%c1%b3earch",
    "/x/%252e%252e/search",
];

/// Spellings that an upstream may resolve to a path outside `/webhooks/`, or that
/// are not the exact bytes of the `pass` prefix.
const NOT_WEBHOOKS: &[&str] = &[
    "/webhooks/../admin",
    "/webhooks/%2e%2e/admin",
    "/webhooks/%2E%2e/admin",
    "/webhooks/..;/admin",
    "/webhooks/..%3b/admin",
    "/webhooks/..%2fadmin",
    "/webhooks/%252e%252e/admin",
    "/webhooks/%u002e%u002e/admin",
    "/webhooks/%c0%ae%c0%ae/admin",
    "/webhooks\\..\\admin",
    "/WEBHOOKS/github",
    "/%77ebhooks/github",
    // `/webhooks/../admin` to an upstream that decodes twice, to a lenient UTF-8
    // decoder, or after Unicode normalization (fullwidth dots, escaped and raw).
    "/webhooks/%%32e%%32e/admin",
    "/webhooks/%2%65%2%65/admin",
    "/webhooks/%e0%80%ae%e0%80%ae/admin",
    "/webhooks/%ef%bc%8e%ef%bc%8e/admin",
    "/webhooks/\u{ff0e}\u{ff0e}/admin",
];

/// `routes:` with a `pass`, a `ratelimit` (burst 2) and a `challenge` route; the
/// latter has its own engine, which asks for 9 bits in mode `always`.
const ROUTES: &str = "routes:\n  \
    - { prefix: \"/webhooks/\", action: pass }\n  \
    - { prefix: \"/api/\", action: ratelimit, per_ip_rps: 1, burst: 2 }\n  \
    - prefix: \"/search\"\n    action: challenge\n    adaptive:\n      levels:\n        \
    - { bits: 9, rps: 1000000 }\n";

/// Mode `always` with a global engine that asks for 8 bits.
const ALWAYS: &str = "mode: always\nadaptive:\n  levels:\n    - { bits: 8, rps: 1000000 }\n";

/// The upstream: `200` with the request target as body, for every request.
struct Upstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}

impl Upstream {
    async fn start() -> Upstream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let task_hits = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let hits = Arc::clone(&task_hits);
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<Incoming>| {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let target = request.uri().to_string();
                        async move {
                            let response = Response::builder()
                                .header("x-upstream", "yes")
                                .body(Full::new(Bytes::from(target)))
                                .unwrap();
                            Ok::<_, Infallible>(response)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Upstream { addr, hits }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

/// An in-process powgate in front of a new upstream; it shuts down when dropped.
struct Gate {
    addr: SocketAddr,
    upstream: Upstream,
    _stop: oneshot::Sender<()>,
}

impl Gate {
    /// powgate with ephemeral listeners, `127.0.0.1` as the only trusted proxy, and
    /// the extra top-level YAML keys `extra`.
    async fn start(extra: &str) -> Gate {
        let upstream = Upstream::start().await;
        let yaml = format!(
            "listen: \"127.0.0.1:0\"\nupstream: \"http://{}\"\n\
             trusted_proxies: [\"127.0.0.1/32\"]\n{extra}",
            upstream.addr
        );
        let config = Config::from_yaml_str(&yaml).unwrap();
        let server = Server::bind(config, Secret::generate().unwrap())
            .await
            .unwrap();
        let addr = server.local_addr();
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Gate {
            addr,
            upstream,
            _stop: stop,
        }
    }

    /// `GET target` from the client address `client`, as an API call or, with
    /// `navigation`, as a page navigation.
    async fn get(&self, target: &str, client: &str, navigation: bool) -> Reply {
        let accept = if navigation {
            "text/html"
        } else {
            "application/json"
        };
        let request = Request::builder()
            .uri(target)
            .header("host", "app.example")
            .header("accept", accept)
            .header("x-forwarded-for", client)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let stream = TcpStream::connect(self.addr).await.unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection);
        let response = sender.send_request(request).await.unwrap();
        let (parts, body) = response.into_parts();
        Reply {
            status: parts.status,
            upstream: parts.headers.contains_key("x-upstream"),
            body: String::from_utf8(body.collect().await.unwrap().to_bytes().to_vec()).unwrap(),
        }
    }
}

/// A response with its complete body.
#[derive(Debug)]
struct Reply {
    status: StatusCode,
    /// Whether the upstream answered (the request was forwarded).
    upstream: bool,
    body: String,
}

impl Reply {
    /// Asserts that the request was forwarded with its target unchanged.
    fn assert_forwarded(&self, target: &str) {
        assert_eq!(self.status, StatusCode::OK, "{target}: {self:?}");
        assert!(self.upstream, "{target}: {self:?}");
        assert_eq!(self.body, target, "the target is forwarded unchanged");
    }

    /// Asserts powgate's JSON `429` with `reason`.
    fn assert_refused(&self, reason: &str, target: &str) {
        assert_eq!(
            self.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{target}: {self:?}"
        );
        assert_eq!(self.body, format!(r#"{{"error":"{reason}"}}"#), "{target}");
    }

    /// The `bits` of the challenge page (a `503` that embeds the challenge JSON).
    fn challenge_bits(&self, target: &str) -> u64 {
        assert_eq!(
            self.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{target}: {self:?}"
        );
        let open = r#"<script id="powgate-challenge" type="application/json">"#;
        let start = self.body.find(open).unwrap() + open.len();
        let end = start + self.body[start..].find("</script>").unwrap();
        let challenge: Value = serde_json::from_str(&self.body[start..end]).unwrap();
        challenge["bits"].as_u64().unwrap()
    }
}

/// A client address in an IP block (/24) of its own for each `i`.
fn client(i: usize) -> String {
    format!("10.{i}.0.1")
}

#[tokio::test]
async fn other_spellings_of_a_ratelimit_prefix_are_rate_limited() {
    // Mode `auto` at level 0: unmatched requests pass, `/api/` is rate-limited.
    let gate = Gate::start(ROUTES).await;
    let unmatched = client(0);
    for _ in 0..4 {
        gate.get("/elsewhere", &unmatched, false)
            .await
            .assert_forwarded("/elsewhere");
    }
    for (i, &target) in ["/api/x"].iter().chain(API_SPELLINGS).enumerate() {
        // Each spelling from its own IP block: the burst of 2 is forwarded with the
        // target unchanged, then the `/api/` limiter refuses.
        let client = client(i + 1);
        for _ in 0..2 {
            gate.get(target, &client, false)
                .await
                .assert_forwarded(target);
        }
        gate.get(target, &client, false)
            .await
            .assert_refused("rate_limited", target);
    }
}

#[tokio::test]
async fn spellings_share_the_limiter_of_their_ip_block() {
    let gate = Gate::start(ROUTES).await;
    let client = client(1);
    gate.get("/api/x", &client, false)
        .await
        .assert_forwarded("/api/x");
    gate.get("/%61pi/x", &client, false)
        .await
        .assert_forwarded("/%61pi/x");
    for &target in API_SPELLINGS {
        gate.get(target, &client, false)
            .await
            .assert_refused("rate_limited", target);
    }
}

#[tokio::test]
async fn other_spellings_of_a_challenge_prefix_use_its_engine() {
    let gate = Gate::start(&format!("{ALWAYS}{ROUTES}")).await;
    let client = client(1);
    // The global engine asks for 8 bits, the `/search` engine for 9.
    let reply = gate.get("/elsewhere", &client, true).await;
    assert_eq!(reply.challenge_bits("/elsewhere"), 8);
    for &target in ["/search"].iter().chain(SEARCH_SPELLINGS) {
        let reply = gate.get(target, &client, true).await;
        assert_eq!(reply.challenge_bits(target), 9, "{target}");
    }
    assert_eq!(gate.upstream.hits(), 0);
}

#[tokio::test]
async fn other_spellings_never_reach_a_pass_route() {
    let gate = Gate::start(&format!("{ALWAYS}{ROUTES}")).await;
    let client = client(1);
    gate.get("/webhooks/github", &client, false)
        .await
        .assert_forwarded("/webhooks/github");
    // Mode `always`: what matches no route is refused without a token.
    for &target in NOT_WEBHOOKS {
        gate.get(target, &client, false)
            .await
            .assert_refused("challenge_required", target);
    }
    assert_eq!(gate.upstream.hits(), 1);
    // A spelling that leaves `/webhooks/` for `/api/` gets the `/api/` limit.
    for (i, target) in ["/webhooks/%2e%2e/api/x", "/webhooks/%%32e%%32e/api/x"]
        .into_iter()
        .enumerate()
    {
        let client = self::client(i + 2);
        for _ in 0..2 {
            gate.get(target, &client, false)
                .await
                .assert_forwarded(target);
        }
        gate.get(target, &client, false)
            .await
            .assert_refused("rate_limited", target);
    }
}

#[tokio::test]
async fn spellings_of_an_escaped_prefix_are_rate_limited() {
    // `/ürün/` must be written with escapes in a prefix; its raw UTF-8 spelling,
    // which the HTTP parser accepts, and double encoding match it too.
    let gate = Gate::start(
        "routes:\n  - { prefix: \"/%C3%BCr%C3%BCn/\", action: ratelimit, per_ip_rps: 1, burst: 2 }\n",
    )
    .await;
    for (i, target) in [
        "/%C3%BCr%C3%BCn/x",
        "/%c3%bcr%c3%bcn/x",
        "/\u{fc}r\u{fc}n/x",
        "/%25C3%25BCr%25C3%25BCn/x",
        "/%u00fcr%u00fcn/x",
    ]
    .into_iter()
    .enumerate()
    {
        let client = client(i + 1);
        for _ in 0..2 {
            gate.get(target, &client, false)
                .await
                .assert_forwarded(target);
        }
        gate.get(target, &client, false)
            .await
            .assert_refused("rate_limited", target);
    }
    // Other paths are not limited (mode `auto` at level 0).
    for _ in 0..4 {
        gate.get("/urun/x", &client(9), false)
            .await
            .assert_forwarded("/urun/x");
    }
}

#[tokio::test]
async fn a_pass_prefix_matches_whole_path_segments() {
    // Mode `always`: a request that no `pass` route matches needs a token. The
    // prefix has no trailing slash, so the callback itself is forwarded, with its
    // query, and so is what lies below it, but not a longer name.
    let gate = Gate::start(&format!(
        "{ALWAYS}routes:\n  - {{ prefix: \"/oauth/callback\", action: pass }}\n"
    ))
    .await;
    let client = client(1);
    for target in [
        "/oauth/callback?code=1",
        "/oauth/callback",
        "/oauth/callback/x?state=2",
    ] {
        gate.get(target, &client, false)
            .await
            .assert_forwarded(target);
    }
    for target in [
        "/oauth/callback-x",
        "/oauth/callbackx?code=1",
        "/oauth/callback;x",
    ] {
        gate.get(target, &client, false)
            .await
            .assert_refused("challenge_required", target);
    }
    assert_eq!(gate.upstream.hits(), 3);
}

/// Mode `always`: `/admin/` has its own engine (9 bits), `/wp-json/` is
/// rate-limited, and everything else is forwarded by a catch-all `pass` route, so
/// a spelling that missed the protecting routes would reach the upstream.
const FRONT_CONTROLLER: &str = "routes:\n  \
    - prefix: \"/admin/\"\n    action: challenge\n    adaptive:\n      levels:\n        \
    - { bits: 9, rps: 1000000 }\n  \
    - { prefix: \"/wp-json/\", action: ratelimit, per_ip_rps: 1, burst: 2 }\n  \
    - { prefix: \"/\", action: pass }\n";

#[tokio::test]
async fn front_controller_bare_and_windows_spellings_are_protected() {
    let gate = Gate::start(&format!("{ALWAYS}{FRONT_CONTROLLER}")).await;
    let client = client(1);
    // PHP front controllers (`/index.php/<path>` is `<path>`), the bare directory,
    // and what Windows and IIS ignore in names: leading spaces, NTFS streams.
    for target in [
        "/admin/x",
        "/admin",
        "/index.php/admin/x",
        "/index.php/admin",
        "/INDEX.PHP/Admin/x",
        "/%20admin/x",
        "/admin./x",
        "/admin::$INDEX_ALLOCATION/x",
        "/admin:$i30:$INDEX_ALLOCATION/x",
        "/admin%3A%3A%24DATA/x",
    ] {
        let reply = gate.get(target, &client, true).await;
        assert_eq!(reply.challenge_bits(target), 9, "{target}");
    }
    assert_eq!(gate.upstream.hits(), 0);
    for (i, target) in [
        "/index.php/wp-json/wp/v2/users",
        "/wp-json",
        "/index.php/wp-json",
    ]
    .into_iter()
    .enumerate()
    {
        let client = self::client(i + 2);
        for _ in 0..2 {
            gate.get(target, &client, false)
                .await
                .assert_forwarded(target);
        }
        gate.get(target, &client, false)
            .await
            .assert_refused("rate_limited", target);
    }
    // Longer names, a front controller deeper in the path, ordinary colons and 8.3
    // short names (out of scope) are forwarded.
    for target in [
        "/adminx",
        "/index.phpx/admin/x",
        "/app/index.php/admin/x",
        "/a:b/x",
        "/ADMINI~1/x",
    ] {
        gate.get(target, &client, false)
            .await
            .assert_forwarded(target);
    }
}

#[tokio::test]
async fn a_pass_route_cannot_shadow_a_later_protecting_route() {
    // `/Webhooks/admin` would match the `pass` route first and reach the
    // application's `/webhooks/admin` unchecked: such a table is refused.
    let error = Config::from_yaml_str(
        "upstream: \"http://127.0.0.1:9\"\nroutes:\n  \
         - { prefix: \"/Webhooks/\", action: pass }\n  \
         - { prefix: \"/webhooks/admin\", action: challenge }\n",
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.starts_with("routes[1].prefix: ")
            && error.contains("\"/Webhooks/admin\" matches routes[0]")
            && error.contains("list routes[1] before routes[0]"),
        "{error}"
    );
    // In the other order every spelling of `/webhooks/admin` is protected, and
    // the rest of `/Webhooks/` is forwarded.
    let gate = Gate::start(&format!(
        "{ALWAYS}routes:\n  - {{ prefix: \"/webhooks/admin\", action: challenge }}\n  \
         - {{ prefix: \"/Webhooks/\", action: pass }}\n"
    ))
    .await;
    let client = client(1);
    for target in ["/Webhooks/admin", "/webhooks/admin", "/Webhooks/admin/x"] {
        gate.get(target, &client, false)
            .await
            .assert_refused("challenge_required", target);
    }
    gate.get("/Webhooks/github", &client, false)
        .await
        .assert_forwarded("/Webhooks/github");
    assert_eq!(gate.upstream.hits(), 1);
}
