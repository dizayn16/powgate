//! `/metrics` and the listener that serves only it and `/healthz` (PROTOCOL.md §7.9).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use http::StatusCode;
use powgate::pow::{self, VerifyRequest};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use crate::scrape::Scrape;
use crate::support::{
    ALWAYS, AT_ONCE, Connection, Gate, HOST, Limit, METRICS, Upstream, api, assert_nobody_listens,
    challenge_json, closed_port, connect_with_buffer, group, mint_token, navigation, now,
    open_tunnel, raw, read_head, request, send, solve, time_until_closed, verify_request, yaml,
};

const REQUESTS: &str = "powgate_requests_total";
const RESPONSES: &str = "powgate_upstream_responses_total";
const ERRORS: &str = "powgate_upstream_errors_total";
const VERIFICATIONS: &str = "powgate_verifications_total";

const CLIENT: [(&str, &str); 2] = [("x-forwarded-for", "203.0.113.7"), ("user-agent", "ua-1")];

/// The counts of `requests_total` that are not 0, as `(action, outcome, count)`.
fn outcomes(scrape: &Scrape) -> Vec<(&str, &str, u64)> {
    let mut outcomes = Vec::new();
    for labels in scrape.series(REQUESTS) {
        let (action, outcome) = (labels["action"].as_str(), labels["outcome"].as_str());
        let count = scrape.get(REQUESTS, &[("action", action), ("outcome", outcome)]);
        if count > 0.0 {
            outcomes.push((action, outcome, count as u64));
        }
    }
    outcomes
}

/// What holds at any moment without a request in flight: every request that powgate sent
/// upstream has got an answer or an error, unless its client was to blame.
#[track_caller]
fn assert_consistent(scrape: &Scrape) {
    let outcome = |outcome| scrape.sum(REQUESTS, &[("outcome", outcome)]);
    assert_eq!(scrape.sum(RESPONSES, &[]), outcome("forwarded"));
    assert_eq!(
        scrape.sum(ERRORS, &[]),
        outcome("bad_gateway") + outcome("gateway_timeout")
    );
    assert_eq!(
        scrape.sum(ERRORS, &[("reason", "timeout")]),
        outcome("gateway_timeout")
    );
}

#[tokio::test]
async fn both_listeners_serve_metrics_and_healthz() {
    let gate = Gate::start(METRICS).await;
    let metrics = gate.metrics.unwrap();
    for (addr, host) in [
        (gate.admin, "localhost:9090"),
        (metrics, "localhost:9091"),
        // A Prometheus asks for the name under which it knows powgate.
        (metrics, "powgate:9091"),
        (metrics, "monitoring.example"),
    ] {
        let host = [("host", host)];
        let reply = send(addr, request("GET", "/metrics?a=b", &host, "")).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(
            reply.header("content-type"),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        assert_eq!(reply.header("cache-control"), "no-store");
        Scrape::parse(&reply.text());
        let head = send(addr, request("HEAD", "/metrics", &host, "")).await;
        assert_eq!(head.status, StatusCode::OK);
        assert_eq!(head.header("content-type"), reply.header("content-type"));
        assert!(head.body.is_empty());
        assert!(head.header("content-length").parse::<usize>().unwrap() > 1000);

        let reply = send(addr, request("GET", "/healthz", &host, "")).await;
        assert_eq!(
            (reply.status, reply.text()),
            (StatusCode::OK, "ok\n".into())
        );
        let head = send(addr, request("HEAD", "/healthz", &host, "")).await;
        assert_eq!((head.status, head.body.len()), (StatusCode::OK, 0));
    }
    // HTTP/1.0 without a `Host`, as some probes ask.
    let response = raw(metrics, b"GET /healthz HTTP/1.0\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.0 200 "), "{response}");
    // On the admin listener the guard against DNS rebinding comes first.
    gate.admin(request("GET", "/metrics", &[("host", "powgate:9090")], ""))
        .await
        .assert_error(StatusCode::FORBIDDEN, "forbidden");
    // Without the key there is no such listener.
    assert_eq!(Gate::start("").await.metrics, None);
}

#[tokio::test]
async fn the_metrics_listener_serves_nothing_else() {
    let gate = Gate::start(METRICS).await;
    let metrics = gate.metrics.unwrap();
    for path in [
        "/status",
        "/mode",
        "/",
        "/metrics/",
        "/Metrics",
        "//metrics",
        "/%6detrics",
        "/healthz.html",
        "/.powgate/verify",
        "/.powgate/challenge.js",
        "/page",
    ] {
        // Not even a loopback `Host` opens the admin API here.
        for (method, host) in [("GET", HOST), ("PUT", "localhost"), ("POST", "127.0.0.1")] {
            send(metrics, request(method, path, &[("host", host)], "always"))
                .await
                .assert_error(StatusCode::NOT_FOUND, "not_found");
        }
    }
    for target in [
        &b"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n"[..],
        b"CONNECT app.example:443 HTTP/1.1\r\nHost: x\r\n\r\n",
    ] {
        let response = raw(metrics, target).await;
        assert!(response.starts_with("HTTP/1.1 404 "), "{response}");
    }
    for (addr, host) in [(gate.admin, "localhost"), (metrics, HOST)] {
        for method in ["POST", "PUT", "DELETE", "OPTIONS"] {
            let reply = send(addr, request(method, "/metrics", &[("host", host)], "x")).await;
            reply.assert_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
            assert_eq!(reply.header("allow"), "GET, HEAD");
        }
    }
    let reply = send(metrics, request("POST", "/healthz", &[], "")).await;
    reply.assert_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
    // `/metrics` on the proxy listener is a page of the application like any other.
    assert_eq!(
        gate.send(api("/metrics", &[])).await.echo().target(),
        "/metrics"
    );
    assert_eq!(gate.upstream.hits(), 1);
    assert_eq!(gate.status().await["mode"], "auto");
}

/// Two routes with engines, one with a prefix that has to be escaped, and three without.
const ROUTES: &str = r#"routes:
  - { prefix: "/hooks/", action: pass }
  - { prefix: "/api/", action: ratelimit, per_ip_rps: 1000 }
  - prefix: '/a"b\c,x="1"}'
    action: challenge
    adaptive: { levels: [{ bits: 9, rps: 1000 }] }
  - { prefix: "/blog", action: challenge }
  - prefix: "/search"
    action: challenge
    adaptive: { levels: [{ bits: 9, rps: 1000 }] }
"#;

#[tokio::test]
async fn every_series_exists_from_the_start() {
    let gate = Gate::start(ROUTES).await;
    let scrape = gate.scrape().await;
    assert_eq!(
        scrape.families(),
        [
            ("powgate_build_info", "gauge"),
            ("powgate_connections", "gauge"),
            ("powgate_connections_limit", "gauge"),
            ("powgate_engine_rate", "gauge"),
            ("powgate_limiter_keys", "gauge"),
            ("powgate_limiter_overflow_total", "counter"),
            ("powgate_mode", "gauge"),
            ("powgate_protection_level", "gauge"),
            ("powgate_requests_in_flight", "gauge"),
            ("powgate_requests_in_flight_per_group_limit", "gauge"),
            ("powgate_requests_total", "counter"),
            ("powgate_sources_gated", "gauge"),
            ("powgate_sources_tracked", "gauge"),
            ("powgate_start_time_seconds", "gauge"),
            ("powgate_tunnels", "gauge"),
            ("powgate_tunnels_limit", "gauge"),
            ("powgate_tunnels_per_group_limit", "gauge"),
            ("powgate_untracked_events_total", "counter"),
            ("powgate_upstream_errors_total", "counter"),
            ("powgate_upstream_responses_total", "counter"),
            ("powgate_verifications_total", "counter"),
            ("powgate_would_refuse_total", "counter"),
        ]
    );
    // The documented values of every label (PROTOCOL.md §7.9), each with a series.
    let actions = ["none", "pass", "ratelimit", "challenge"];
    let outcomes = [
        "forwarded",
        "challenged",
        "challenge_required",
        "rate_limited",
        "in_flight_limited",
        "too_many_tunnels",
        "bad_request",
        "uri_too_long",
        "request_timeout",
        "bad_gateway",
        "gateway_timeout",
        "internal_error",
        "aborted",
    ];
    for action in actions {
        for outcome in outcomes {
            let labels = [("action", action), ("outcome", outcome)];
            assert_eq!(scrape.get(REQUESTS, &labels), 0.0);
        }
    }
    assert_eq!(scrape.series(REQUESTS).len(), 4 * 13);
    for (name, label, values) in [
        (
            "powgate_mode",
            "mode",
            &["off", "observe", "auto", "always"][..],
        ),
        (
            "powgate_would_refuse_total",
            "kind",
            &["navigation", "other"],
        ),
        (
            VERIFICATIONS,
            "result",
            &[
                "ok",
                "bad_request",
                "expired",
                "context_mismatch",
                "invalid_solution",
                "rate_limited",
                "in_flight_limited",
                "method_not_allowed",
                "internal_error",
                "aborted",
            ],
        ),
        (RESPONSES, "class", &["1xx", "2xx", "3xx", "4xx", "5xx"]),
        (
            ERRORS,
            "reason",
            &["connect", "invalid_response", "timeout"],
        ),
        (
            "powgate_limiter_keys",
            "limiter",
            &["per_token", "per_block", "verify", "route"],
        ),
    ] {
        let expected: BTreeSet<&str> = values.iter().copied().collect();
        assert_eq!(scrape.values(name, label), expected, "{name}");
        assert_eq!(scrape.series(name).len(), values.len(), "{name}");
    }

    let version = [("version", env!("CARGO_PKG_VERSION"))];
    assert_eq!(scrape.get("powgate_build_info", &version), 1.0);
    let started = scrape.get("powgate_start_time_seconds", &[]);
    assert!((now() as f64 - started) < 60.0 && started <= now() as f64);

    // One set of series for every engine: the global one and those of routes 2 and 4.
    let engines: [&[(&str, &str)]; 3] = [
        &[("engine", "global")],
        &[
            ("engine", "route"),
            ("route", r#"/a"b\c,x="1"}"#),
            ("index", "2"),
        ],
        &[("engine", "route"), ("route", "/search"), ("index", "4")],
    ];
    for engine in engines {
        for name in [
            "powgate_protection_level",
            "powgate_sources_tracked",
            "powgate_sources_gated",
            "powgate_untracked_events_total",
        ] {
            assert_eq!(scrape.get(name, engine), 0.0);
            assert_eq!(scrape.series(name).len(), 3);
        }
        for kind in ["requests", "not_found", "gated"] {
            for scope in ["total", "counted"] {
                let labels = [engine, &[("kind", kind), ("scope", scope)]].concat();
                assert_eq!(scrape.get("powgate_engine_rate", &labels), 0.0);
            }
        }
    }
    assert_eq!(scrape.series("powgate_engine_rate").len(), 3 * 6);
}

#[tokio::test]
async fn the_mode_is_a_series_of_its_own() {
    let gate = Gate::start("mode: observe\n").await;
    for mode in ["observe", "off", "always", "auto"] {
        gate.set_mode(mode).await;
        let scrape = gate.scrape().await;
        assert_eq!(scrape.get("powgate_mode", &[("mode", mode)]), 1.0);
        assert_eq!(scrape.sum("powgate_mode", &[]), 1.0);
    }
}

/// Writes `request` on a new connection of its own, for [`CLIENT`]'s group.
async fn write_raw(addr: SocketAddr, request: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream
}

/// Every way in which a request on a non-reserved path can end, except those that need a
/// broken upstream (below), with exact counts for each.
#[tokio::test]
async fn every_request_has_exactly_one_outcome() {
    let gate = Gate::start(&format!(
        "{ALWAYS}allowlist: [\"192.0.2.0/24\"]\n\
         limits:\n  per_block_in_flight: 2\n  per_block_tunnels: 1\n  per_token_rps: 1\n  \
         per_token_burst: 2\n\
         timeouts:\n  upstream: 2s\n\
         routes:\n  - {{ prefix: \"/hooks/\", action: pass }}\n  \
         - {{ prefix: \"/slow\", action: pass }}\n  - {{ prefix: \"/ws\", action: pass }}\n  \
         - {{ prefix: \"/missing\", action: pass }}\n  - {{ prefix: \"/sse\", action: pass }}\n  \
         - {{ prefix: \"/api/\", action: ratelimit, per_ip_rps: 1, burst: 1 }}\n"
    ))
    .await;
    // One entry for everything that is sent, below it.
    let mut expected = Vec::new();

    // Refused before a route is looked up.
    for target in ["OPTIONS *", "CONNECT app.example:443"] {
        let request = format!("{target} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n");
        let response = raw(gate.addr, request.as_bytes()).await;
        assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
    }
    expected.push(("none", "bad_request", 2));
    // Under a `pass` prefix, but nobody has looked.
    let too_long = format!("/hooks/{}", "a".repeat(powgate::policy::MAX_PATH_LEN));
    assert_eq!(gate.send(api(&too_long, &CLIENT)).await.status, 414);
    expected.push(("none", "uri_too_long", 1));

    // Challenge routes: with and without a token, without a context, allowlisted.
    for request in [navigation("/", &CLIENT), navigation("/blog", &CLIENT)] {
        assert_eq!(gate.send(request).await.status, 503);
    }
    expected.push(("challenge", "challenged", 2));
    for request in [
        api("/", &CLIENT),
        request("POST", "/form", &CLIENT, "a=1"),
        // A suspicious path, which no `pass` route takes.
        api("/hooks/../x", &CLIENT),
    ] {
        assert_eq!(gate.send(request).await.status, 429);
    }
    expected.push(("challenge", "challenge_required", 3));
    let long_host = "h".repeat(1025);
    let no_context = [CLIENT[0], CLIENT[1], ("host", long_host.as_str())];
    assert_eq!(gate.send(api("/", &no_context)).await.status, 400);
    expected.push(("challenge", "bad_request", 1));
    let cookie = mint_token(&gate, "203.0.113.7", "ua-1", 8).await;
    let with_token = [CLIENT[0], CLIENT[1], ("cookie", cookie.as_str())];
    let mut token = Limit::with_burst(2);
    let ask = async || gate.send(api("/", &with_token)).await;
    assert_eq!(token.refusal(ask).await.status, 429);
    expected.push(("challenge", "rate_limited", 1));
    let allowlisted = [("x-forwarded-for", "192.0.2.7")];
    assert_eq!(gate.send(navigation("/", &allowlisted)).await.status, 200);
    expected.push(("challenge", "forwarded", token.passed + 1));

    // Routes that the gate has nothing to do with.
    let mut route = Limit::with_burst(1);
    for _ in 0..2 {
        let ask = async || gate.send(api("/api/x", &CLIENT)).await;
        assert_eq!(route.refusal(ask).await.status, 429);
    }
    expected.push(("ratelimit", "forwarded", route.passed));
    expected.push(("ratelimit", "rate_limited", 2));
    for (path, status) in [("/hooks/x", 200), ("/missing", 404)] {
        assert_eq!(gate.send(api(path, &CLIENT)).await.status, status);
    }
    let tunnel = open_tunnel(gate.addr, "203.0.113.7").await;
    let upgrade = [
        CLIENT[0],
        ("connection", "Upgrade"),
        ("upgrade", "websocket"),
    ];
    let refused = gate.send(request("GET", "/ws", &upgrade, "")).await;
    refused.assert_error(StatusCode::SERVICE_UNAVAILABLE, "too_many_tunnels");
    expected.push(("pass", "too_many_tunnels", 1));

    // Two requests at the same time, and a third one of their group.
    let in_flight = async |count: u64| {
        gate.status_when("the requests in flight", |status| {
            status["connections"]["requests_in_flight"] == count
        })
        .await
    };
    let held = [(); 2].map(|()| gate.hold(&CLIENT));
    in_flight(2).await;
    let third = gate.send(api("/hooks/x", &CLIENT)).await;
    third.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    expected.push(("pass", "in_flight_limited", 1));
    gate.complete(held).await;

    // One that takes too long.
    let slow = "/slow?ms=10000";
    assert_eq!(gate.send(api(slow, &CLIENT)).await.status, 504);
    expected.push(("pass", "gateway_timeout", 1));

    // An upload that stalls, and one that its client breaks off.
    let upload = format!(
        "POST /hooks/x HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: 203.0.113.7\r\n\
         Content-Length: 100\r\n\r\npart"
    );
    let mut stalled = write_raw(gate.addr, &upload).await;
    let head = read_head(&mut stalled).await;
    assert!(head.starts_with("HTTP/1.1 408 "), "{head}");
    expected.push(("pass", "request_timeout", 1));
    drop(stalled);
    in_flight(0).await;
    let broken = write_raw(gate.addr, &upload).await;
    in_flight(1).await;
    drop(broken);
    // A client that does not wait for the answer.
    let hits = gate.upstream.hits();
    let gone = write_raw(
        gate.addr,
        &format!("GET {slow} HTTP/1.1\r\nHost: {HOST}\r\n\r\n"),
    )
    .await;
    while gate.upstream.hits() == hits {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(gone);
    expected.push(("pass", "aborted", 2));
    // One that leaves in the middle of the answer: that is a forwarded request.
    let mut half = write_raw(
        gate.addr,
        &format!("GET /hooks/x HTTP/1.1\r\nHost: {HOST}\r\n\r\n"),
    )
    .await;
    read_head(&mut half).await;
    drop(half);
    expected.push(("pass", "forwarded", 6));

    // Reserved paths are not counted here.
    for path in ["/.powgate/challenge.js", "/.powgate/nope", "/.powgate"] {
        gate.send(api(path, &CLIENT)).await;
    }

    expected.sort_unstable();
    let sent: u64 = expected.iter().map(|(_, _, count)| count).sum();
    let scrape = gate
        .scrape_when("all requests have ended", |scrape| {
            scrape.sum(REQUESTS, &[]) >= sent as f64
        })
        .await;
    assert_eq!(outcomes(&scrape), expected);
    assert_eq!(scrape.sum(REQUESTS, &[]), sent as f64);
    assert_consistent(&scrape);
    let classes = scrape.counted(RESPONSES, "class");
    let expected = [
        ("1xx", 1),
        ("2xx", token.passed + route.passed + 5),
        ("4xx", 1),
    ];
    assert_eq!(classes.into_iter().collect::<Vec<_>>(), expected);
    assert_eq!(
        scrape.counted(VERIFICATIONS, "result"),
        [("ok", 1)].into(),
        "the token"
    );
    drop(tunnel);
}

/// Clients that go away at every possible moment, among others that stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sum_holds_when_clients_go_away_in_the_middle() {
    const CLIENTS: usize = 40;
    const EACH: usize = 12;
    let gate = Gate::start("mode: off\n").await;
    let mut clients = tokio::task::JoinSet::new();
    for client in 0..CLIENTS {
        let (addr, xff) = (gate.addr, group(client));
        clients.spawn(async move {
            for i in 0..EACH {
                // An answer takes 0 to 30 ms, and so does the patience of a client.
                let answer = (client * EACH + i) * 7 % 31;
                let patience = Duration::from_micros(((client * EACH + i) * 7919 % 30_000) as u64);
                let head = format!(
                    " HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: {xff}\r\nConnection: close\r\n"
                );
                let request = match i % 3 {
                    // Half of an upload.
                    0 => format!("POST /echo{head}Content-Length: 10\r\n\r\n01234"),
                    _ => format!("GET /slow?ms={answer}{head}\r\n"),
                };
                let mut stream = write_raw(addr, &request).await;
                if i % 3 == 2 {
                    let mut response = Vec::new();
                    stream.read_to_end(&mut response).await.unwrap();
                    assert!(response.starts_with(b"HTTP/1.1 200 "));
                } else {
                    tokio::time::sleep(patience).await;
                }
            }
        });
    }
    while let Some(client) = clients.join_next().await {
        client.unwrap();
    }
    let sent = (CLIENTS * EACH) as f64;
    let scrape = gate
        .scrape_when("all requests have ended", |scrape| {
            scrape.sum(REQUESTS, &[]) >= sent
        })
        .await;
    assert_eq!(scrape.sum(REQUESTS, &[]), sent);
    // Only these two can happen: broken uploads are never forwarded to the end, and the
    // clients that waited were all answered.
    let counted = scrape.counted(REQUESTS, "outcome");
    let third = u64::try_from(CLIENTS * EACH / 3).unwrap();
    assert_eq!(counted.len(), 2, "{counted:?}");
    assert!(counted["aborted"] > third, "{counted:?}");
    assert!(counted["forwarded"] > third, "{counted:?}");
    assert_consistent(&scrape);
    // Nothing is counted later.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let later = gate.scrape().await;
    assert_eq!(later.counted(REQUESTS, "outcome"), counted);
    assert_eq!(later.get("powgate_requests_in_flight", &[]), 0.0);
}

/// An upstream that answers every request with `answer` and closes the connection.
async fn answering(answer: &'static [u8]) -> SocketAddr {
    answering_after(b"\r\n\r\n", answer).await
}

/// The same for requests with a body: the upstream reads until `end`, the last bytes of
/// the request.
async fn answering_after(end: &'static [u8], answer: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            while !request.ends_with(end) {
                if !matches!(stream.read_buf(&mut request).await, Ok(1..)) {
                    break;
                }
            }
            let _ = stream.write_all(answer).await;
        }
    });
    addr
}

#[tokio::test]
async fn upstream_errors_and_status_classes() {
    let silent = answering(b"").await;
    let garbage = answering(b"SSH-2.0-OpenSSH_10.0\r\n").await;
    let truncated = answering(b"HTTP/1.1 200 OK\r\nContent-Le").await;
    let switching =
        answering(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n")
            .await;
    let hints = b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
    for (upstream, status, class, reason) in [
        (closed_port().await, 502, None, Some("connect")),
        (silent, 502, None, Some("invalid_response")),
        (garbage, 502, None, Some("invalid_response")),
        (truncated, 502, None, Some("invalid_response")),
        // Nobody has asked for an upgrade.
        (switching, 502, None, Some("invalid_response")),
        // An interim response is not the answer.
        (answering(hints).await, 204, Some("2xx"), None),
        (
            answering(b"HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 0\r\n\r\n").await,
            302,
            Some("3xx"),
            None,
        ),
        (
            answering(b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\n\r\n").await,
            410,
            Some("4xx"),
            None,
        ),
        // The upstream's own 502 is an answer, not an error of the upstream connection.
        (
            answering(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await,
            502,
            Some("5xx"),
            None,
        ),
        (
            answering(b"HTTP/1.1 999 Custom\r\nContent-Length: 0\r\n\r\n").await,
            999,
            Some("5xx"),
            None,
        ),
    ] {
        let gate = Gate::start_config(Upstream::start().await, &yaml(upstream, "")).await;
        assert_eq!(gate.send(api("/", &[])).await.status.as_u16(), status);
        let scrape = gate.scrape().await;
        let one = |label: Option<&'static str>| label.map(|label| (label, 1)).into_iter();
        let outcome = if reason.is_some() {
            "bad_gateway"
        } else {
            "forwarded"
        };
        assert_eq!(outcomes(&scrape), [("challenge", outcome, 1)], "{status}");
        assert_eq!(scrape.counted(RESPONSES, "class"), one(class).collect());
        assert_eq!(scrape.counted(ERRORS, "reason"), one(reason).collect());
        assert_consistent(&scrape);
    }
}

/// An upload that fails is the client's fault if the client broke it off, and the
/// upstream's if it was complete.
#[tokio::test]
async fn failed_uploads_are_blamed_on_the_right_side() {
    let post = format!("POST /form HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n");
    for (rest, end) in [
        ("Content-Length: 7\r\n\r\na=1&b=2", &b"a=1&b=2"[..]),
        (
            "Transfer-Encoding: chunked\r\n\r\n7\r\na=1&b=2\r\n0\r\n\r\n",
            b"\r\n0\r\n\r\n",
        ),
    ] {
        // It closes the connection without an answer, but not before it has everything.
        let upstream = answering_after(end, b"").await;
        let gate = Gate::start_config(Upstream::start().await, &yaml(upstream, "")).await;
        let response = raw(gate.addr, format!("{post}{rest}").as_bytes()).await;
        assert!(response.starts_with("HTTP/1.1 502 "), "{rest}: {response}");
        let scrape = gate.scrape().await;
        assert_eq!(
            outcomes(&scrape),
            [("challenge", "bad_gateway", 1)],
            "{rest}"
        );
        let errors = scrape.counted(ERRORS, "reason");
        assert_eq!(errors, [("invalid_response", 1)].into(), "{rest}");
        assert_consistent(&scrape);
    }
    // The end of a chunked body never comes. (`every_request_has_exactly_one_outcome` has
    // the same with a `Content-Length`.)
    let gate = Gate::start("").await;
    let rest = "Transfer-Encoding: chunked\r\n\r\n3\r\na=1\r\n";
    let broken = write_raw(gate.addr, &format!("{post}{rest}")).await;
    while gate.upstream.hits() == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(broken);
    let scrape = gate
        .scrape_when("the upload has ended", |scrape| {
            scrape.sum(REQUESTS, &[]) == 1.0
        })
        .await;
    assert_eq!(outcomes(&scrape), [("challenge", "aborted", 1)]);
    assert_consistent(&scrape);
}

#[tokio::test]
async fn verifications_are_counted_by_result() {
    let gate = Gate::start(&format!("{ALWAYS}limits:\n  verify_per_ip_per_min: 7\n")).await;
    let page = gate.send(navigation("/", &CLIENT)).await;
    let solution = solve(&challenge_json(&page.text()));
    let mut wrong = VerifyRequest::parse(solution.as_bytes()).unwrap();
    wrong.nonces[3] = (0..)
        .find(|&nonce| pow::leading_zero_bits(&pow::puzzle_hash(&wrong.seed, 3, nonce)) < 6)
        .unwrap();
    let mut old = VerifyRequest::parse(solution.as_bytes()).unwrap();
    old.ts = 1;
    let other_agent = [CLIENT[0], ("user-agent", "ua-2")];
    for (request, status) in [
        (request("GET", "/.powgate/verify", &CLIENT, ""), 405),
        (verify_request(&CLIENT, &solution), 204),
        // A replay is a success, too.
        (verify_request(&CLIENT, &solution), 204),
        (verify_request(&CLIENT, "{}"), 400),
        (request("POST", "/.powgate/verify", &CLIENT, &solution), 400),
        (verify_request(&CLIENT, &old.to_json()), 403),
        (verify_request(&other_agent, &solution), 403),
        (verify_request(&CLIENT, &wrong.to_json()), 403),
        // The eighth attempt.
        (verify_request(&CLIENT, &solution), 429),
    ] {
        assert_eq!(gate.send(request).await.status, status);
    }
    let scrape = gate.scrape().await;
    assert_eq!(
        scrape.counted(VERIFICATIONS, "result"),
        [
            ("ok", 2),
            ("method_not_allowed", 1),
            ("bad_request", 2),
            ("expired", 1),
            ("context_mismatch", 1),
            ("invalid_solution", 1),
            ("rate_limited", 1),
        ]
        .into()
    );
    // Only the page was a request on a non-reserved path.
    assert_eq!(outcomes(&scrape), [("challenge", "challenged", 1)]);
}

#[tokio::test]
async fn engines_show_what_status_shows() {
    // A window that holds everything the test sends.
    let gate = Gate::start(
        "adaptive:\n  window: 40s\n  cooldown: 1h\n  levels:\n    - { bits: 8, rps: 10 }\n\
         limits:\n  max_keys: 2\nroutes:\n  - prefix: \"/search\"\n    action: challenge\n    \
         adaptive:\n      levels:\n        - { bits: 9, rps: 1 }\n",
    )
    .await;
    // The 10th request at once gates a group on /search, the 100th everywhere.
    let mut flooder = Connection::open(gate.addr).await;
    for _ in 0..60 {
        flooder.send(api("/search", &CLIENT)).await;
    }
    for i in 0..3 {
        let client = group(i);
        let client = [("x-forwarded-for", client.as_str())];
        gate.send(api("/missing", &client)).await;
    }
    let status = gate
        .status_when("everything is ticked", |status| {
            status["global"]["rps"] == 63.0 / 40.0
        })
        .await;
    // No tick changes anything any more: the window is 40 s long.
    let scrape = gate.scrape().await;
    let route = [("engine", "route"), ("route", "/search"), ("index", "0")];
    for (engine, status) in [
        (&[("engine", "global")][..], &status["global"]),
        (&route[..], &status["routes"][0]),
    ] {
        let get = |name: &str| scrape.get(name, engine);
        assert_eq!(get("powgate_protection_level"), status["level"], "{status}");
        let sources = &status["sources"];
        assert_eq!(get("powgate_sources_tracked"), sources["tracked"]);
        assert_eq!(get("powgate_sources_gated"), sources["gated"]);
        assert_eq!(
            get("powgate_untracked_events_total"),
            sources["untracked_hits"]
        );
        for (kind, key) in [
            ("requests", "rps"),
            ("not_found", "not_found_per_sec"),
            ("gated", "gated_per_sec"),
        ] {
            let rate = |scope| {
                let labels = [engine, &[("kind", kind), ("scope", scope)]].concat();
                scrape.get("powgate_engine_rate", &labels)
            };
            assert_eq!(rate("total"), status[key], "{kind}: {status}");
            assert_eq!(rate("counted"), status["counted"][key], "{kind}: {status}");
        }
    }
    // The numbers are not trivial ones: route and global engine, total and counted, level
    // and groups differ.
    let global = &status["global"];
    assert_eq!(global["sources"]["gated"], 0, "{status}");
    assert_eq!(global["sources"]["untracked_hits"], 4, "{status}");
    assert_eq!(global["not_found_per_sec"], 3.0 / 40.0, "{status}");
    let route = &status["routes"][0];
    assert_eq!(route["sources"]["gated"], 1, "{status}");
    assert_eq!(route["rps"], 60.0 / 40.0, "{status}");
    assert_ne!(route["counted"]["rps"], route["rps"], "{status}");
    assert_ne!(route["gated_per_sec"], 0.0, "{status}");
}

#[tokio::test]
async fn capacity_is_shown_with_its_limits() {
    let gate = Gate::start(&format!(
        "{METRICS}{ALWAYS}limits:\n  max_connections: 11\n  max_tunnels: 12\n  \
         per_block_tunnels: 13\n  per_block_in_flight: 14\n  max_keys: 2\n\
         routes:\n  - {{ prefix: \"/sse\", action: pass }}\n  \
         - {{ prefix: \"/ws\", action: pass }}\n  \
         - {{ prefix: \"/api/\", action: ratelimit, per_ip_rps: 1, burst: 10 }}\n"
    ))
    .await;
    let _tunnel = open_tunnel(gate.addr, "203.0.113.7").await;
    // Two requests of one client group, so that requests and groups in flight differ.
    let held = [(); 2].map(|()| gate.hold(&CLIENT));
    let _silent = TcpStream::connect(gate.addr).await.unwrap();
    // The connections of the other listeners are not counted.
    let _others = (
        TcpStream::connect(gate.admin).await.unwrap(),
        TcpStream::connect(gate.metrics.unwrap()).await.unwrap(),
    );
    // Four clients for two places in a limiter: the last two share the overflow bucket. The
    // others ask so often that the limiter does not forget them for ten seconds.
    for (i, requests) in [(0, 10), (1, 10), (2, 1), (3, 1)] {
        let client = group(i);
        let client = [("x-forwarded-for", client.as_str())];
        for _ in 0..requests {
            gate.send(api("/api/x", &client)).await;
        }
    }
    let cookie = mint_token(&gate, "203.0.113.7", "ua-1", 8).await;
    let with_token = [CLIENT[0], CLIENT[1], ("cookie", cookie.as_str())];
    assert_eq!(gate.send(api("/", &with_token)).await.status, 200);

    let scrape = gate
        .scrape_when("the short connections are closed", |scrape| {
            scrape.get("powgate_connections", &[]) == 4.0
        })
        .await;
    for (name, value) in [
        ("powgate_connections_limit", 11.0),
        ("powgate_tunnels", 1.0),
        ("powgate_tunnels_limit", 12.0),
        ("powgate_tunnels_per_group_limit", 13.0),
        ("powgate_requests_in_flight", 2.0),
        ("powgate_requests_in_flight_per_group_limit", 14.0),
        ("powgate_limiter_overflow_total", 2.0),
    ] {
        assert_eq!(scrape.get(name, &[]), value, "{name}");
    }
    let keys = scrape.counted("powgate_limiter_keys", "limiter");
    assert_eq!(
        keys,
        [
            ("per_token", 1),
            ("per_block", 1),
            ("verify", 1),
            ("route", 2)
        ]
        .into()
    );
    gate.complete(held).await;
}

/// Places of the metrics listener.
const PLACES: usize = 32;

#[tokio::test]
async fn the_metrics_listener_has_a_few_places_of_its_own() {
    let gate = Gate::start(&format!("{METRICS}limits:\n  max_connections: 2\n")).await;
    let metrics = gate.metrics.unwrap();
    let probe = b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n";
    let mut silent = Vec::new();
    for _ in 1..PLACES {
        silent.push(TcpStream::connect(metrics).await.unwrap());
    }
    // There is one place left, for one connection after the other.
    for _ in 0..3 {
        let served = tokio::time::timeout(Duration::from_secs(5), raw(metrics, probe));
        let response = served.await.expect("there should be a place left");
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    }
    // Once it is taken, too, the next connection waits, although the other listeners go on.
    silent.push(TcpStream::connect(metrics).await.unwrap());
    let mut waiting = TcpStream::connect(metrics).await.unwrap();
    waiting.write_all(probe).await.unwrap();
    let mut byte = [0u8; 1];
    let early = tokio::time::timeout(Duration::from_millis(500), waiting.read(&mut byte)).await;
    assert!(early.is_err(), "a connection beyond the cap was served");
    assert_eq!(gate.send(api("/", &[])).await.status, StatusCode::OK);
    let status = gate.status().await;
    assert_eq!(status["connections"]["max"], 2);
    assert!(status["connections"]["open"].as_u64().unwrap() <= 1);
    // A place becomes free.
    drop(silent.pop());
    let head = read_head(&mut waiting).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    drop(silent);

    // The other way round: visitors that take every place of the proxy listener.
    let _first = TcpStream::connect(gate.addr).await.unwrap();
    let _second = TcpStream::connect(gate.addr).await.unwrap();
    gate.status_when("the proxy listener is full", |status| {
        status["connections"]["open"] == 2
    })
    .await;
    let reply = send(metrics, request("GET", "/metrics", &[], "")).await;
    let scrape = Scrape::parse(&reply.text());
    assert_eq!(scrape.get("powgate_connections_limit", &[]), 2.0);
}

#[tokio::test]
async fn connections_to_the_metrics_listener_end_soon() {
    let gate = Gate::start(&format!(
        "{METRICS}timeouts:\n  header_read: 1s\n  idle: 1h\n"
    ))
    .await;
    let metrics = gate.metrics.unwrap();
    // Silence, and a request head that does not end.
    for start in ["", "GET /metrics HTTP/1.1\r\nHost: x\r\n"] {
        let began = Instant::now();
        let mut stream = TcpStream::connect(metrics).await.unwrap();
        stream.write_all(start.as_bytes()).await.unwrap();
        time_until_closed(&mut stream).await;
        let elapsed = began.elapsed();
        assert!(
            elapsed >= Duration::from_secs(1) && elapsed < Duration::from_secs(5),
            "{elapsed:?}"
        );
    }
    // One request per connection: nothing is left open for `timeouts.idle`.
    for path in ["/metrics", "/healthz", "/status"] {
        let started = Instant::now();
        let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n");
        let response = raw(metrics, request.as_bytes()).await;
        assert!(response.contains("\r\nconnection: close\r\n"), "{response}");
        assert!(started.elapsed() < AT_ONCE, "{path}");
    }
    // The admin listener keeps its connections.
    let mut admin = Connection::open(gate.admin).await;
    for _ in 0..2 {
        let metrics = request("GET", "/metrics", &[("host", "localhost")], "");
        assert_eq!(admin.send(metrics).await.status, StatusCode::OK);
    }
}

/// However often somebody asks, there are at most four new texts per second.
#[tokio::test]
async fn asking_more_often_does_not_render_more_often() {
    let gate = Gate::start(METRICS).await;
    let mut proxy = Connection::open(gate.addr).await;
    let mut texts = BTreeSet::new();
    let started = Instant::now();
    let mut asked = 0;
    while texts.len() < 5 || asked <= 2 * texts.len() {
        // Something to report every time.
        proxy.send(api("/", &[])).await;
        let reply = send(gate.metrics.unwrap(), request("GET", "/metrics", &[], "")).await;
        texts.insert(reply.text());
        asked += 1;
        let elapsed = started.elapsed();
        let most = usize::try_from(elapsed.as_millis() / 250).unwrap() + 1;
        assert!(texts.len() <= most, "{} texts in {elapsed:?}", texts.len());
        assert!(elapsed < Duration::from_secs(20), "only {asked} requests");
    }
}

/// Whoever opens a new connection after every answer is slowed down: a place is free again
/// after 100 ms at the earliest.
#[tokio::test]
async fn the_metrics_listener_answers_only_so_many_requests_per_second() {
    let gate = Gate::start(METRICS).await;
    let started = Instant::now();
    for _ in 0..3 * PLACES + 1 {
        let reply = send(gate.metrics.unwrap(), request("GET", "/healthz", &[], ""));
        assert_eq!(reply.await.status, StatusCode::OK);
    }
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
}

#[tokio::test]
async fn shutdown_closes_the_metrics_listener() {
    let mut gate = Gate::start(METRICS).await;
    let metrics = gate.metrics.unwrap();
    let mut silent = TcpStream::connect(metrics).await.unwrap();
    send(metrics, request("GET", "/healthz", &[], "")).await;
    let server = gate.begin_shutdown();
    let closed = time_until_closed(&mut silent).await;
    assert!(closed < AT_ONCE, "{closed:?}");
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_nobody_listens(&silent).await;
}

/// Clients that send a request and close the connection before powgate has read it.
#[tokio::test]
async fn requests_whose_client_is_gone_before_they_are_read_are_counted() {
    use std::io::Write as _;
    const EACH: u64 = 10;
    let gate = Gate::start(ALWAYS).await;
    // hyper reads into 8 KiB at first. If a request fills them, it reads on at once, finds
    // the connection closed, and drops the request before powgate has done anything about
    // it. (On Linux this also happens to smaller ones.)
    let sizes = [100, 8191, 8192, 8193, 20_000];
    for path in ["/", "/.powgate/verify", "/.powgate/challenge.js"] {
        for size in sizes {
            for _ in 0..EACH {
                let head = format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nX-Pad: ");
                let pad = "x".repeat(size - head.len() - 4);
                let mut client = std::net::TcpStream::connect(gate.addr).unwrap();
                let request = format!("{head}{pad}\r\n\r\n");
                client.write_all(request.as_bytes()).unwrap();
            }
            // This blocks the only thread, so powgate finds data and end of each connection.
            std::thread::sleep(Duration::from_millis(20));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    let sent = EACH as f64 * sizes.len() as f64;
    let scrape = gate
        .scrape_when("all requests have ended", |scrape| {
            scrape.sum(REQUESTS, &[]) >= sent && scrape.sum(VERIFICATIONS, &[]) >= sent
        })
        .await;
    assert_eq!(scrape.sum(REQUESTS, &[]), sent);
    assert_eq!(scrape.sum(VERIFICATIONS, &[]), sent);
}

#[tokio::test]
async fn shutdown_lets_a_scrape_finish() {
    // 2.8 MB, more than fits into the buffers between powgate and a client that waits.
    let prefix = "x".repeat(1000);
    let routes: Vec<String> = (0..256)
        .map(|i| {
            format!(
                "  - {{ prefix: \"/{i}/{prefix}\", action: challenge, \
                 adaptive: {{ levels: [{{ bits: 8, rps: 1000 }}] }} }}\n"
            )
        })
        .collect();
    let mut gate = Gate::start(&format!("{METRICS}routes:\n{}", routes.concat())).await;
    let mut stream = connect_with_buffer(gate.metrics.unwrap(), 64 * 1024).await;
    let request = b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n";
    stream.write_all(request).await.unwrap();
    let head = read_head(&mut stream).await;
    let server = gate.begin_shutdown();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!server.is_finished(), "powgate did not wait");
    let mut body = String::new();
    stream.read_to_string(&mut body).await.unwrap();
    let length = format!("\r\ncontent-length: {}\r\n", body.len());
    assert!(head.contains(&length), "{} bytes after {head}", body.len());
    assert_eq!(
        Scrape::parse(&body)
            .series("powgate_protection_level")
            .len(),
        257
    );
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
