//! powgate beside a front proxy (PROTOCOL.md §7.11): the checks, the pages that Nginx fetches,
//! and what visitors can make of them through a stand-in for each proxy. `differential.rs`
//! compares the decisions with those of a powgate in front of an application.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::Full;
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::front::{Front, Kind, NGINX, PEER, SAFE, TRAEFIK, TRAEFIK_BEHIND_CDN, Traefik};
use crate::support::{
    ALWAYS, Connection, Gate, HOST, METRICS, Reply, Upstream, api, assert_nobody_listens, beside,
    challenge_json, check, description, distributed_load, mint_token, navigation, raw, read_head,
    request, send, solve, time_until_closed, verify_request,
};

const PROXIES: [&str; 3] = ["traefik", "caddy", "nginx"];

const CLIENT: [(&str, &str); 2] = [("x-forwarded-for", "203.0.113.7"), ("user-agent", "ua-1")];

/// One route of each kind.
const ROUTES: &str = "routes:\n  - { prefix: \"/hooks/\", action: pass }\n  \
                      - { prefix: \"/api/\", action: ratelimit, per_ip_rps: 1, burst: 1 }\n";

/// The names of the headers of a reply.
fn names(reply: &Reply) -> BTreeSet<&str> {
    reply.headers.keys().map(|name| name.as_str()).collect()
}

/// Asserts that the front proxy may pass the request on.
#[track_caller]
fn assert_yes(reply: &Reply) {
    assert_eq!(reply.status, StatusCode::OK, "{reply:?}");
    assert!(reply.body.is_empty(), "{reply:?}");
    assert_eq!(reply.header("cache-control"), "no-store");
    // Nginx only uses the connection again after an answer without a body.
    assert_eq!(reply.header("content-length"), "0");
    let expected = BTreeSet::from(["cache-control", "content-length", "date"]);
    assert_eq!(names(reply), expected);
}

/// Asserts that Nginx is told to show the refusal that `description` stands for.
#[track_caller]
fn assert_described(reply: &Reply, description: &str) {
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{reply:?}");
    assert_eq!(reply.header("x-powgate-answer"), description);
    assert!(reply.body.is_empty(), "{reply:?}");
    assert_eq!(reply.header("cache-control"), "no-store");
    assert_eq!(reply.header("content-length"), "0");
    // Above all no `WWW-Authenticate`, which Nginx would hand to the visitor.
    let expected = BTreeSet::from([
        "cache-control",
        "content-length",
        "date",
        "x-powgate-answer",
    ]);
    assert_eq!(names(reply), expected);
}

/// The counts of `powgate_requests_total` that are not 0, as `(action, outcome, count)`.
async fn outcomes(gate: &Gate) -> Vec<(String, String, u64)> {
    const REQUESTS: &str = "powgate_requests_total";
    let scrape = gate.scrape().await;
    let mut outcomes = Vec::new();
    for labels in scrape.series(REQUESTS) {
        let (action, outcome) = (&labels["action"], &labels["outcome"]);
        let count = scrape.get(REQUESTS, &[("action", action), ("outcome", outcome)]);
        if count > 0.0 {
            outcomes.push((action.clone(), outcome.clone(), count as u64));
        }
    }
    outcomes
}

fn counts(expected: &[(&str, &str, u64)]) -> Vec<(String, String, u64)> {
    let mut counts: Vec<_> = expected
        .iter()
        .map(|&(action, outcome, count)| (action.to_owned(), outcome.to_owned(), count))
        .collect();
    counts.sort_unstable();
    counts
}

/// Repeats a request until a limit of one per second refuses it: the second one, unless this
/// machine was too busy to send it within a second. Returns how many have passed, and the
/// refusal.
async fn until_limited(ask: impl AsyncFn() -> Reply) -> (u64, Reply) {
    let began = Instant::now();
    for passed in 0..20 {
        let reply = ask().await;
        if !reply.status.is_success() {
            // The first one passes, and one more for every second since then.
            let most = 1 + began.elapsed().as_secs();
            assert!((1..=most).contains(&passed), "{passed} passed: {reply:?}");
            return (passed, reply);
        }
    }
    panic!("nothing is refused");
}

/// Sends checks from many client groups until the level for everyone has risen, for which a
/// slow machine may need more than one attempt. Returns the answers.
async fn raise_the_level(gate: &Gate, proxy: &str) -> Vec<Reply> {
    let mut replies = Vec::new();
    for _ in 0..10 {
        for i in 0..60 {
            let client = crate::support::group(i);
            let client = [("x-forwarded-for", client.as_str())];
            replies.push(gate.ask(check(proxy, "GET", "/", &client)).await);
        }
        // The next tick.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        if gate.status().await["global"]["level"] == 1 {
            return replies;
        }
    }
    panic!("the load has no effect");
}

// ---------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_yes_is_an_empty_200() {
    for proxy in PROXIES {
        let gate = Gate::start_beside(proxy, ROUTES).await;
        for (method, target) in [
            ("GET", "/"),
            ("HEAD", "/a/b?c=d"),
            ("POST", "/form"),
            ("PROPFIND", "/dav/"),
            ("GET", "/hooks/x"),
            ("GET", "/api/x"),
            // How Caddy describes a WebSocket over HTTP/3. In front of an application, powgate
            // could not forward this; here the path is all it needs.
            ("CONNECT", "/ws"),
        ] {
            let reply = gate.ask(check(proxy, method, target, &CLIENT)).await;
            assert_yes(&reply);
        }
    }
}

#[tokio::test]
async fn refusals_for_traefik_and_caddy_are_what_the_visitor_gets() {
    for proxy in ["traefik", "caddy"] {
        let gate = Gate::start_beside(proxy, &format!("{ALWAYS}{ROUTES}")).await;
        let html = [CLIENT[0], CLIENT[1], ("accept", "text/html")];
        let page = gate.ask(check(proxy, "GET", "/page", &html)).await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(page.header("retry-after"), "30");
        assert_eq!(page.header("content-type"), "text/html; charset=utf-8");
        assert!(page.has("content-security-policy") && !page.has("x-powgate-answer"));
        assert_eq!(challenge_json(&page.text())["bits"], 8);

        let data = gate.ask(check(proxy, "GET", "/data", &CLIENT)).await;
        data.assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");
        assert_eq!(data.header("retry-after"), "30");
        let form = gate.ask(check(proxy, "POST", "/form", &html)).await;
        assert_eq!(form.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(form.text().contains(r#"data-reason="challenge_required""#));

        let api = async || gate.ask(check(proxy, "GET", "/api/x", &CLIENT)).await;
        let (_, limited) = until_limited(api).await;
        limited.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
}

#[tokio::test]
async fn refusals_for_nginx_are_a_401_that_describes_the_page() {
    let gate = Gate::start_beside("nginx", &format!("{ALWAYS}{ROUTES}")).await;
    let ask = |method, target, accept| {
        let headers = [CLIENT[0], CLIENT[1], ("accept", accept)];
        let gate = &gate;
        async move { gate.ask(check("nginx", method, target, &headers)).await }
    };
    let html = "text/html";
    assert_described(&ask("GET", "/page", html).await, "challenge=8");
    assert_described(&ask("HEAD", "/page", html).await, "challenge=8");
    for (method, accept) in [("GET", "*/*"), ("POST", html), ("CONNECT", html)] {
        let reply = ask(method, "/page", accept).await;
        assert_described(&reply, "challenge_required=30");
    }
    let (_, limited) = until_limited(async || ask("GET", "/api/x", html).await).await;
    let description = limited.header("x-powgate-answer");
    assert!(
        ["rate_limited=1", "rate_limited=2"].contains(&&description[..]),
        "{description}"
    );
    assert_described(&limited, &description);

    // Nothing to show for these. Nginx makes a 500 of them.
    let long = format!("/{}", "a".repeat(powgate::policy::MAX_PATH_LEN));
    let too_long = ask("GET", &long, html).await;
    too_long.assert_error(StatusCode::URI_TOO_LONG, "uri_too_long");
    let host = "h".repeat(1025);
    let headers = [("host", &host[..]), ("accept", html)];
    let no_context = gate.ask(check("nginx", "GET", "/page", &headers)).await;
    no_context.assert_error(StatusCode::BAD_REQUEST, "bad_request");
}

#[tokio::test]
async fn strangers_get_403_whatever_they_send() {
    for proxy in PROXIES {
        let config =
            beside(proxy, &format!("mode: off\n{ROUTES}")).replace("127.0.0.1/32", "192.0.2.1/32");
        let gate = Gate::start_config(Upstream::start().await, &config).await;
        let [uri, method] = description(proxy);
        for headers in [
            &[][..],
            &[(uri, "/"), (method, "GET")],
            &[(uri, "/hooks/x"), (method, "GET")],
            // Not even the address of the trusted proxy helps in a header.
            &[
                (uri, "/hooks/x"),
                (method, "GET"),
                ("x-forwarded-for", "192.0.2.1"),
                ("x-real-ip", "192.0.2.1"),
            ],
            &[(uri, "/.powgate/verify"), (method, "POST")],
            &[(uri, "not a target"), (method, "GET")],
        ] {
            for target in ["/", "/hooks/x", "/.powgate/challenge.js"] {
                let reply = gate.ask(request("GET", target, headers, "")).await;
                reply.assert_error(StatusCode::FORBIDDEN, "forbidden");
            }
        }
        // They are counted, but not as traffic of the site.
        assert_eq!(outcomes(&gate).await, counts(&[("none", "forbidden", 18)]));
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let status = gate.status().await;
        assert_eq!(status["global"]["rps"], 0.0, "{status}");
        assert_eq!(status["global"]["sources"]["tracked"], 0, "{status}");
    }
}

#[tokio::test]
async fn a_check_that_does_not_describe_its_request_gets_400() {
    for proxy in PROXIES {
        // Nothing is ever refused by the gate here.
        let gate = Gate::start_beside(proxy, &format!("mode: off\n{ROUTES}")).await;
        let [uri, method] = description(proxy);
        let [other_uri, other_method] = match proxy {
            "nginx" => description("traefik"),
            _ => description("nginx"),
        };
        let checks: &[&[(&str, &str)]] = &[
            &[],
            &[(uri, "/")],
            &[(method, "GET")],
            // The headers of another proxy are never a substitute.
            &[(other_uri, "/"), (other_method, "GET")],
            &[(uri, "/"), (other_method, "GET")],
            &[(other_uri, "/"), (method, "GET")],
            // One of two may be the visitor's, and nobody knows which.
            &[(uri, "/"), (uri, "/hooks/x"), (method, "GET")],
            &[(uri, "/"), (uri, "/"), (method, "GET")],
            &[(uri, "/"), (method, "GET"), (method, "GET")],
            &[(uri, ""), (method, "GET")],
            &[(uri, "*"), (method, "OPTIONS")],
            &[(uri, "http://app.example/"), (method, "GET")],
            &[(uri, "app.example:443"), (method, "CONNECT")],
            &[(uri, "/, /hooks/x"), (method, "GET")],
            // A fragment that powgate would not see, but perhaps the application.
            &[(uri, "/hooks/#/../../admin"), (method, "GET")],
            &[(uri, "/"), (method, "")],
            &[(uri, "/"), (method, "GET, GET")],
        ];
        for headers in checks {
            let reply = gate.ask(request("GET", "/hooks/x", headers, "")).await;
            reply.assert_error(StatusCode::BAD_REQUEST, "bad_request");
        }
        let sent = u64::try_from(checks.len()).unwrap();
        assert_eq!(
            outcomes(&gate).await,
            counts(&[("none", "bad_request", sent)])
        );
    }
}

/// Only the two headers say what is asked about: not the check's own method, target, body or
/// offer of an upgrade.
#[tokio::test]
async fn the_check_itself_does_not_matter() {
    for proxy in PROXIES {
        let gate = Gate::start_beside(proxy, &format!("{ALWAYS}{ROUTES}")).await;
        let [uri, method] = description(proxy);
        for own_method in ["GET", "HEAD", "POST", "DELETE", "OPTIONS"] {
            for own_target in [
                "/",
                "/hooks/x",
                "/page?uri=/hooks/x",
                "/.powgate/verify",
                "/.powgate/challenge.js",
            ] {
                for (target, status) in [("/hooks/x", 200), ("/page", 429)] {
                    let about = [(uri, target), (method, "GET"), CLIENT[0]];
                    // powgate does not read the body, so it may close the connection.
                    let about = request(own_method, own_target, &about, "body");
                    let reply = send(gate.check.unwrap(), about);
                    let status = match (status, proxy) {
                        (429, "nginx") => 401,
                        (status, _) => status,
                    };
                    let reply = reply.await;
                    assert_eq!(reply.status, status, "{own_method} {own_target} {target}");
                }
            }
        }
        // The asterisk form, and one that names a host.
        for own in ["OPTIONS *", "GET http://evil.example/hooks/x"] {
            let about = format!(
                "{own} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n{method}: GET\r\n{uri}: "
            );
            for (target, passes) in [("/hooks/x", true), ("/page", false)] {
                let question = format!("{about}{target}\r\n\r\n");
                let answer = raw(gate.check.unwrap(), question.as_bytes()).await;
                assert_eq!(answer.starts_with("HTTP/1.1 200 "), passes, "{answer}");
            }
        }
    }
}

/// The host of the check's own target is not that of the request: a token stays bound to what
/// the headers say.
#[tokio::test]
async fn the_host_is_the_one_that_the_headers_name() {
    let gate = Gate::start_beside("traefik", ALWAYS).await;
    let cookie = mint_token(&gate, "203.0.113.7", "ua-1", 8).await;
    let status = |own: &'static str, host_lines: &'static str| {
        let request = format!(
            "GET {own} HTTP/1.1\r\n{host_lines}Connection: close\r\nCookie: {cookie}\r\n\
             X-Forwarded-For: 203.0.113.7\r\nUser-Agent: ua-1\r\n\
             X-Forwarded-Method: GET\r\nX-Forwarded-Uri: /page\r\n\r\n"
        );
        let addr = gate.check.unwrap();
        async move {
            let response = raw(addr, request.as_bytes()).await;
            response.split(' ').nth(1).unwrap().to_owned()
        }
    };
    // Traefik asks under powgate's own name, and gives the visitor's in X-Forwarded-Host.
    let forwarded = "Host: powgate:8081\r\nX-Forwarded-Host: app.example\r\n";
    assert_eq!(status("/", forwarded).await, "200");
    assert_eq!(status("/", "Host: app.example\r\n").await, "200");
    assert_eq!(status("/", "Host: powgate:8081\r\n").await, "429");
    // Without any of them there is no host. That of the target would be one in front of an
    // application (PROTOCOL.md §3.2), but this is the target of the check.
    assert_eq!(status("http://app.example/", "").await, "429");
}

#[tokio::test]
async fn a_check_about_a_reserved_path_is_never_a_yes() {
    for proxy in PROXIES {
        let gate = Gate::start_beside(proxy, ROUTES).await;
        for mode in ["off", "observe", "auto", "always"] {
            gate.set_mode(mode).await;
            for target in [
                "/.powgate",
                "/.powgate/",
                "/.powgate/challenge.js",
                "/.powgate/verify",
                "/.powgate/nope",
                // Nginx and Caddy see `/admin` here, and ask about it.
                "/.powgate/../admin",
                "/.powgate/%2e%2e/admin?x",
            ] {
                for method in ["GET", "POST"] {
                    let reply = gate.ask(check(proxy, method, target, &CLIENT)).await;
                    reply.assert_error(StatusCode::NOT_FOUND, "not_found");
                }
            }
        }
        // As in front of an application, these are no requests of the site.
        assert_eq!(outcomes(&gate).await, counts(&[]));
    }
}

/// Caddy offers the visitor's upgrade in the check as well. powgate answers it like any other,
/// and the connection stays in the pool of the proxy, as it does after every answer that is
/// not an error.
#[tokio::test]
async fn connections_stay_open_from_check_to_check() {
    for proxy in PROXIES {
        let gate = Gate::start_beside(proxy, &format!("{ALWAYS}{ROUTES}")).await;
        let upgrade = [
            CLIENT[0],
            ("connection", "Upgrade"),
            ("upgrade", "websocket"),
        ];
        let mut stream = TcpStream::connect(gate.check.unwrap()).await.unwrap();
        for i in 0..6 {
            let target = if i % 2 == 0 { "/hooks/ws" } else { "/ws" };
            let headers: &[(&str, &str)] = if i < 4 { &upgrade } else { &CLIENT };
            let [uri, method] = description(proxy);
            let mut request =
                format!("GET / HTTP/1.1\r\nHost: {HOST}\r\n{uri}: {target}\r\n{method}: GET\r\n");
            for (name, value) in headers {
                request.push_str(&format!("{name}: {value}\r\n"));
            }
            stream.write_all(request.as_bytes()).await.unwrap();
            stream.write_all(b"\r\n").await.unwrap();
            let head = read_head(&mut stream).await.to_ascii_lowercase();
            assert_eq!(head.starts_with("http/1.1 200 "), i % 2 == 0, "{head}");
            assert!(!head.contains("\r\nconnection: close"), "{head}");
            let length = head.split("content-length: ").nth(1).unwrap();
            let length = length.split("\r\n").next().unwrap().parse().unwrap();
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await.unwrap();
        }
    }
}

#[tokio::test]
async fn observe_lets_everything_through_and_counts_what_auto_would_refuse() {
    for proxy in PROXIES {
        let gate = Gate::start_beside(
            proxy,
            &format!(
                "mode: observe\nadaptive:\n  window: 1s\n  cooldown: 1h\n  levels:\n    \
                 - {{ bits: 9, rps: 20 }}\n{ROUTES}"
            ),
        )
        .await;
        for reply in raise_the_level(&gate, proxy).await {
            assert_yes(&reply);
        }
        let before = gate.status().await["would_refuse"].clone();
        let html = [CLIENT[0], CLIENT[1], ("accept", "text/html")];
        for (method, headers) in [("GET", &html[..]), ("POST", &html), ("GET", &CLIENT)] {
            assert_yes(&gate.ask(check(proxy, method, "/", headers)).await);
        }
        let after = gate.status().await["would_refuse"].clone();
        let more = |kind: &str| after[kind].as_u64().unwrap() - before[kind].as_u64().unwrap();
        assert_eq!((more("navigation"), more("other")), (1, 2));
        // The limit of a route has nothing to do with the gate.
        until_limited(async || gate.ask(check(proxy, "GET", "/api/x", &CLIENT)).await).await;
    }
}

/// `limits.per_block_in_flight` is about requests that powgate holds open. A check is none,
/// however long the application then takes; a submission is one, as ever.
#[tokio::test]
async fn checks_take_no_place_in_flight_but_submissions_do() {
    let gate = Gate::start_beside("nginx", "limits: { per_block_in_flight: 1 }\n").await;
    let slow = format!(
        "POST /.powgate/verify HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: 203.0.113.7\r\n\
         Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{{"
    );
    let mut submission = TcpStream::connect(gate.addr).await.unwrap();
    submission.write_all(slow.as_bytes()).await.unwrap();
    gate.status_when("the submission holds its place", |status| {
        status["connections"]["requests_in_flight"] == 1
    })
    .await;
    assert_yes(&gate.ask(check("nginx", "GET", "/", &CLIENT)).await);
    let second = gate.send(verify_request(&CLIENT, "{}")).await;
    second.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
}

// ---------------------------------------------------------------------------
// `listen`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn listen_has_only_the_reserved_paths() {
    for proxy in PROXIES {
        let gate = Gate::start_beside(proxy, ROUTES).await;
        let mut listen = Connection::open(gate.addr).await;
        for mode in ["off", "observe", "auto", "always"] {
            gate.set_mode(mode).await;
            for target in ["/", "/hooks/x", "/api/x", "/check", "//.powgate/verify"] {
                for method in ["GET", "HEAD", "POST", "OPTIONS"] {
                    let reply = listen.send(request(method, target, &CLIENT, "")).await;
                    assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {target}");
                    if method != "HEAD" {
                        reply.assert_error(StatusCode::NOT_FOUND, "not_found");
                    }
                }
            }
            for target in ["OPTIONS *", "CONNECT app.example:443", "GET http://x/"] {
                let request = format!("{target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
                let response = raw(gate.addr, request.as_bytes()).await;
                assert!(response.starts_with("HTTP/1.1 404 "), "{response}");
            }
            let script = gate.send(api("/.powgate/challenge.js", &CLIENT)).await;
            assert_eq!(script.status, StatusCode::OK);
            let nothing = gate.send(api("/.powgate/nope", &CLIENT)).await;
            nothing.assert_error(StatusCode::NOT_FOUND, "not_found");
        }
        // A check is not possible here, whatever it says.
        let reply = gate
            .send(check(proxy, "GET", "/.powgate/verify", &CLIENT))
            .await;
        reply.assert_error(StatusCode::NOT_FOUND, "not_found");
        assert_eq!(gate.upstream.hits(), 0);
        assert_eq!(outcomes(&gate).await, counts(&[]));
    }
}

/// `challenge=8` in a page request of [`CLIENT`], unless `headers` say something else.
fn page_request(method: &str, target: &str, headers: &[(&str, &str)]) -> Request<Full<Bytes>> {
    let mut all = vec![CLIENT[0], CLIENT[1]];
    all.extend_from_slice(headers);
    request(method, target, &all, "")
}

#[tokio::test]
async fn nginx_fetches_the_page_of_a_refusal() {
    let gate = Gate::start_beside("nginx", ALWAYS).await;
    // A challenge, whatever the method was: the check has seen to that.
    let answer = ("x-powgate-answer", "challenge=8");
    for (method, target) in [("GET", "/page?x=1"), ("POST", "/form"), ("GET", "/a%2fb")] {
        let page = gate.send(page_request(method, target, &[answer])).await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(page.header("retry-after"), "30");
        assert!(!page.has("x-powgate-answer"));
        assert_eq!(challenge_json(&page.text())["bits"], 8);
        // It was made for this client, who can solve it.
        let solution = solve(&challenge_json(&page.text()));
        let reply = gate.send(verify_request(&CLIENT, &solution)).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
        let stranger = [("x-forwarded-for", "198.51.100.7"), CLIENT[1]];
        let reply = gate.send(verify_request(&stranger, &solution)).await;
        reply.assert_error(StatusCode::FORBIDDEN, "context_mismatch");
    }
    let head = gate.send(page_request("HEAD", "/page", &[answer])).await;
    assert_eq!(head.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(head.body.is_empty());
    let turkish = [answer, ("accept-language", "tr")];
    let page = gate.send(page_request("GET", "/", &turkish)).await;
    assert_eq!(challenge_json(&page.text())["lang"], "tr");

    // A 429 has the form that the headers of the request ask for.
    for (value, reason, seconds) in [
        ("challenge_required=30", "challenge_required", "30"),
        ("rate_limited=7", "rate_limited", "7"),
    ] {
        let answer = ("x-powgate-answer", value);
        let data = gate.send(page_request("GET", "/data", &[answer])).await;
        data.assert_error(StatusCode::TOO_MANY_REQUESTS, reason);
        assert_eq!(data.header("retry-after"), seconds);
        let html = [answer, ("sec-fetch-mode", "navigate")];
        let form = gate.send(page_request("POST", "/form", &html)).await;
        assert_eq!(form.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(form.header("retry-after"), seconds);
        let expected = format!(r#"data-reason="{reason}""#);
        assert!(form.text().contains(&expected), "{}", form.text());
    }
    // No context, no challenge.
    let host = "h".repeat(1025);
    let long = [answer, ("host", &host[..])];
    let reply = gate.send(page_request("GET", "/", &long)).await;
    reply.assert_error(StatusCode::BAD_REQUEST, "bad_request");
}

#[tokio::test]
async fn only_nginx_gets_a_page_and_only_for_one_valid_description() {
    let valid = [("x-powgate-answer", "challenge=8")];
    // Not from another kind of proxy, and not from somebody who is not trusted.
    for proxy in ["traefik", "caddy"] {
        let gate = Gate::start_beside(proxy, ALWAYS).await;
        let reply = gate.send(page_request("GET", "/", &valid)).await;
        reply.assert_error(StatusCode::NOT_FOUND, "not_found");
    }
    let config = beside("nginx", ALWAYS).replace("127.0.0.1/32", "192.0.2.1/32");
    let gate = Gate::start_config(Upstream::start().await, &config).await;
    let reply = gate.send(page_request("GET", "/", &valid)).await;
    reply.assert_error(StatusCode::NOT_FOUND, "not_found");

    let gate = Gate::start_beside("nginx", ALWAYS).await;
    let page = gate.send(page_request("GET", "/", &valid)).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    for lines in [
        &[][..],
        &["challenge=8", "challenge=8"],
        &["challenge=8", "rate_limited=1"],
        // The configuration has one level, with 8 bits. (All other cases are in the vectors.)
        &["challenge=9"],
        &["challenge=16"],
        &["rate_limited=0"],
        &["challenge=8, challenge=8"],
        &["allowed"],
        &[""],
    ] {
        let headers: Vec<(&str, &str)> = lines.iter().map(|&v| ("x-powgate-answer", v)).collect();
        let reply = gate.send(page_request("GET", "/", &headers)).await;
        reply.assert_error(StatusCode::NOT_FOUND, "not_found");
    }
    // On a reserved path the header means nothing.
    for (method, target, status) in [
        ("GET", "/.powgate/challenge.css", 200),
        ("GET", "/.powgate/verify", 405),
        ("GET", "/.powgate/nope", 404),
    ] {
        let reply = gate.send(page_request(method, target, &valid)).await;
        assert_eq!(reply.status, status, "{target}");
    }
}

/// Visitors can get to `listen` with a header of their own, also behind an Nginx that is set
/// up right (`//.powgate/x`). They must not gain anything by that, now or later.
#[tokio::test]
async fn the_description_of_a_page_is_no_authorization() {
    let gate = Gate::start_beside(
        "nginx",
        "mode: always\nlimits: { per_token_rps: 1, per_token_burst: 1 }\nadaptive:\n  \
         window: 60s\n  cooldown: 1h\n  levels:\n    - { bits: 9, rps: 1000 }\n    \
         - { bits: 10, rps: 2000 }\nroutes:\n  - prefix: /search\n    action: challenge\n    \
         adaptive: { levels: [{ bits: 8, rps: 1000 }] }\n",
    )
    .await;
    // Nothing moves, however many pages somebody fetches: not a counter, not the rate of an
    // engine, not a limiter.
    let quiet = |status: &Value| {
        let mut status = status.clone();
        for changing in ["uptime_secs", "connections"] {
            status.as_object_mut().unwrap().remove(changing);
        }
        status
    };
    let before = quiet(&gate.status().await);
    for value in [
        "challenge=8",
        "challenge=9",
        "challenge=10",
        "challenge_required=30",
        "rate_limited=1",
        "nonsense",
    ] {
        for target in ["/", "/search", "//.powgate/x"] {
            for _ in 0..5 {
                let answer = [("x-powgate-answer", value), ("accept", "text/html")];
                let reply = gate.send(page_request("GET", target, &answer)).await;
                assert!(!reply.status.is_success(), "{reply:?}");
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(quiet(&gate.status().await), before);
    assert_eq!(outcomes(&gate).await, counts(&[]));
    assert_eq!(gate.upstream.hits(), 0);

    // An easier challenge than the one that is due leads to a token that is worth nothing.
    let easy = [("x-powgate-answer", "challenge=8")];
    let page = gate.send(page_request("GET", "/", &easy)).await;
    let solution = solve(&challenge_json(&page.text()));
    let reply = gate.send(verify_request(&CLIENT, &solution)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let cookie = reply.header("set-cookie");
    let cookie = cookie.split(';').next().unwrap();
    let html = |cookie| {
        [
            CLIENT[0],
            CLIENT[1],
            ("accept", "text/html"),
            ("cookie", cookie),
        ]
    };
    let refused = gate.ask(check("nginx", "GET", "/", &html(cookie))).await;
    assert_described(&refused, "challenge=9");
    // The one that is due leads to a token like every other, with the limits of every other.
    let due = [("x-powgate-answer", "challenge=9")];
    let page = gate.send(page_request("GET", "/", &due)).await;
    let solution = solve(&challenge_json(&page.text()));
    let reply = gate.send(verify_request(&CLIENT, &solution)).await;
    let cookie = reply.header("set-cookie");
    let cookie = cookie.split(';').next().unwrap();
    let page = async || gate.ask(check("nginx", "GET", "/", &html(cookie))).await;
    let (_, limited) = until_limited(page).await;
    assert!(
        limited
            .header("x-powgate-answer")
            .starts_with("rate_limited="),
        "{limited:?}"
    );
}

// ---------------------------------------------------------------------------
// Metrics and connections
// ---------------------------------------------------------------------------

#[tokio::test]
async fn every_check_counts_once_and_its_page_does_not() {
    for proxy in PROXIES {
        let gate = Gate::start_beside(
            proxy,
            &format!(
                "{ALWAYS}{ROUTES}allowlist: [\"192.0.2.0/24\"]\n\
                 limits: {{ per_token_rps: 1, per_token_burst: 1 }}\n"
            ),
        )
        .await;
        let cookie = mint_token(&gate, "203.0.113.7", "ua-1", 8).await;
        let html = [CLIENT[0], CLIENT[1], ("accept", "text/html")];
        let token = [CLIENT[0], CLIENT[1], ("cookie", cookie.as_str())];
        let allowlisted = [("x-forwarded-for", "192.0.2.7")];
        let host = "h".repeat(1025);
        let no_context = [("host", host.as_str())];
        let long = format!("/hooks/{}", "a".repeat(powgate::policy::MAX_PATH_LEN));
        let ask = async |method: &str, target: &str, headers: &[(&str, &str)]| {
            let reply = gate.ask(check(proxy, method, target, headers)).await;
            if let Some(description) = reply.headers.get("x-powgate-answer") {
                let answer = [("x-powgate-answer", description.to_str().unwrap())];
                let page = gate.send(page_request(method, target, &answer)).await;
                assert!([429, 503].contains(&page.status.as_u16()), "{page:?}");
            }
            reply
        };
        let (on_the_route, _) = until_limited(async || ask("GET", "/api/x", &CLIENT).await).await;
        let (with_token, _) = until_limited(async || ask("GET", "/", &token).await).await;
        for (method, target, headers) in [
            ("GET", "/hooks/x", &CLIENT[..]),
            ("GET", "/", &allowlisted),
            ("GET", "/", &html),
            ("HEAD", "/", &html),
            ("POST", "/", &html),
            ("GET", "/", &no_context),
            ("GET", &long, &CLIENT),
            ("GET", "/.powgate/x", &CLIENT),
            ("GET", "no path", &CLIENT),
        ] {
            ask(method, target, headers).await;
        }
        assert_eq!(
            outcomes(&gate).await,
            counts(&[
                ("pass", "allowed", 1),
                ("ratelimit", "allowed", on_the_route),
                ("ratelimit", "rate_limited", 1),
                ("challenge", "allowed", with_token + 1),
                ("challenge", "rate_limited", 1),
                ("challenge", "challenged", 2),
                ("challenge", "challenge_required", 1),
                ("challenge", "bad_request", 1),
                ("none", "uri_too_long", 1),
                ("none", "bad_request", 1),
            ]),
            "{proxy}"
        );
        // powgate has nothing to do with the application.
        let scrape = gate.scrape().await;
        for name in [
            "powgate_upstream_responses_total",
            "powgate_upstream_errors_total",
            "powgate_requests_in_flight",
            "powgate_tunnels",
        ] {
            assert_eq!(scrape.sum(name, &[]), 0.0, "{name}");
        }
    }
}

#[tokio::test]
async fn the_series_about_checks_exist_beside_a_front_proxy_only() {
    let front = Gate::start(METRICS).await;
    let beside = Gate::start_beside("caddy", "limits: { max_connections: 7 }\n").await;
    let (front, beside) = (front.scrape().await, beside.scrape().await);
    let new = [
        "powgate_check_connections",
        "powgate_check_connections_limit",
    ];
    let mut families = front.families();
    families.extend(new.map(|name| (name, "gauge")));
    families.sort_unstable();
    assert_eq!(beside.families(), families);
    assert_eq!(beside.get(new[0], &[]), 0.0);
    assert_eq!(beside.get(new[1], &[]), 7.0);

    let outcomes = |scrape: &crate::scrape::Scrape| -> BTreeSet<String> {
        let values = scrape.values("powgate_requests_total", "outcome");
        values.into_iter().map(str::to_owned).collect()
    };
    let more: BTreeSet<String> = &outcomes(&beside) - &outcomes(&front);
    assert_eq!(
        more,
        ["allowed".to_owned(), "forbidden".to_owned()].into(),
        "one series each for every action, from the start"
    );
    assert_eq!(beside.series("powgate_requests_total").len(), 4 * 15);
}

/// `/status` and `/metrics` keep the two listeners apart. The numbers differ on purpose.
#[tokio::test]
async fn the_connections_of_each_listener_are_shown_as_its_own() {
    let gate = Gate::start_beside("nginx", "limits: { max_connections: 7 }\n").await;
    let mut visitor = Connection::open(gate.addr).await;
    let script = visitor.send(api("/.powgate/challenge.js", &CLIENT)).await;
    assert_eq!(script.status, StatusCode::OK);
    let mut checks = Vec::new();
    for _ in 0..3 {
        let mut connection = Connection::open(gate.check.unwrap()).await;
        assert_yes(&connection.send(check("nginx", "GET", "/", &CLIENT)).await);
        checks.push(connection);
    }

    let status = gate.status().await;
    assert_eq!(status["connections"]["open"], 1, "{status}");
    assert_eq!(status["connections"]["check_open"], 3, "{status}");
    let scrape = gate.scrape().await;
    assert_eq!(scrape.get("powgate_connections", &[]), 1.0);
    assert_eq!(scrape.get("powgate_check_connections", &[]), 3.0);
}

/// The check listener has its own places, as many as `listen`.
#[tokio::test]
async fn neither_listener_can_starve_the_other() {
    let gate = Gate::start_beside(
        "traefik",
        "limits: { max_connections: 2 }\ntimeouts: { header_read: 60s }\n",
    )
    .await;
    let check_addr = gate.check.unwrap();
    // Somebody fills `listen`, which can be reached through the front proxy.
    let mut visitors = Vec::new();
    for _ in 0..3 {
        visitors.push(TcpStream::connect(gate.addr).await.unwrap());
    }
    gate.status_when("listen is full", |status| {
        status["connections"]["open"] == 2
    })
    .await;
    for _ in 0..5 {
        assert_yes(&send(check_addr, check("traefik", "GET", "/", &CLIENT)).await);
    }

    // The connections of the proxy itself: two are served, the third one waits.
    let mut first = Connection::open(check_addr).await;
    let mut second = Connection::open(check_addr).await;
    for connection in [&mut first, &mut second] {
        assert_yes(&connection.send(check("traefik", "GET", "/", &CLIENT)).await);
    }
    let status = gate.status().await;
    assert_eq!(status["connections"]["check_open"], 2, "{status}");
    assert_eq!(status["connections"]["check_max"], 2, "{status}");
    let question = "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-Uri: /\r\n\
                    X-Forwarded-Method: GET\r\n\r\n";
    let mut third = TcpStream::connect(check_addr).await.unwrap();
    third.write_all(question.as_bytes()).await.unwrap();
    let mut byte = [0u8; 1];
    let early = tokio::time::timeout(Duration::from_millis(500), third.read(&mut byte)).await;
    assert!(early.is_err(), "a connection beyond the cap was served");
    // Which has nothing to do with `listen` either.
    drop(visitors);
    let script = gate.send(api("/.powgate/challenge.js", &CLIENT)).await;
    assert_eq!(script.status, StatusCode::OK);
    // As soon as there is a place, the check is answered.
    drop(first);
    let head = read_head(&mut third).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
}

#[tokio::test]
async fn check_connections_have_the_timeouts_of_every_connection() {
    let gate = Gate::start_beside("caddy", "timeouts:\n  header_read: 1s\n  idle: 5s\n").await;
    // Both times begin after this moment, however long it takes to get there.
    let began = Instant::now();
    let mut silent = TcpStream::connect(gate.check.unwrap()).await.unwrap();
    let mut idle = TcpStream::connect(gate.check.unwrap()).await.unwrap();
    let question = "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-Uri: /\r\n\
                    X-Forwarded-Method: GET\r\n\r\n";
    idle.write_all(question.as_bytes()).await.unwrap();
    read_head(&mut idle).await;
    time_until_closed(&mut silent).await;
    let elapsed = began.elapsed();
    assert!(
        elapsed >= Duration::from_secs(1) && elapsed < Duration::from_secs(5),
        "{elapsed:?}"
    );
    // The connection in the pool of the proxy lives as long as `timeouts.idle`, and not for the
    // five minutes that are the default.
    time_until_closed(&mut idle).await;
    let elapsed = began.elapsed();
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
}

#[tokio::test]
async fn shutdown_closes_the_check_listener() {
    let mut gate = Gate::start_beside("nginx", "").await;
    let mut idle = TcpStream::connect(gate.check.unwrap()).await.unwrap();
    idle.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let head = read_head(&mut idle).await;
    assert!(head.starts_with("HTTP/1.1 400 "), "{head}");
    let server = gate.begin_shutdown();
    // At once, and not after the 10 s that requests in flight get.
    let closed = time_until_closed(&mut idle).await;
    assert!(closed < Duration::from_secs(5), "{closed:?}");
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_nobody_listens(&idle).await;
}

/// powgate does not end while a check is still arriving: it waits for the rest and answers.
#[tokio::test]
async fn shutdown_lets_a_check_finish() {
    let mut gate = Gate::start_beside("nginx", "").await;
    let mut asking = TcpStream::connect(gate.check.unwrap()).await.unwrap();
    let part = "GET / HTTP/1.1\r\nHost: x\r\nX-Original-Method: GET\r\nX-Original-URI: /pa";
    asking.write_all(part.as_bytes()).await.unwrap();
    // powgate would close a connection at once from which it has read nothing yet.
    gate.status_when("the connection is accepted", |status| {
        status["connections"]["check_open"] == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let server = gate.begin_shutdown();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!server.is_finished(), "powgate did not wait for the check");
    asking.write_all(b"ge\r\n\r\n").await.unwrap();
    let head = read_head(&mut asking).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

// ---------------------------------------------------------------------------
// Through a front proxy
// ---------------------------------------------------------------------------

/// Fetches `target` as a page through `front` with `headers` and solves its challenge; returns
/// the verify body.
async fn solve_page(front: &Front, target: &str, headers: &[(&str, &str)]) -> String {
    let page = front.send(navigation(target, headers)).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE, "{page:?}");
    solve(&challenge_json(&page.text()))
}

/// The cookie that `solution` leads to, with its attributes.
async fn submit(front: &Front, solution: &str, headers: &[(&str, &str)]) -> String {
    let reply = front.send(verify_request(headers, solution)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{reply:?}");
    reply.header("set-cookie")
}

fn pair(set_cookie: &str) -> &str {
    set_cookie.split(';').next().unwrap()
}

#[tokio::test]
async fn a_visit_through_each_front_proxy() {
    for kind in SAFE {
        let front = Front::start(
            kind,
            &format!("adaptive: {{ levels: [{{ bits: 8, rps: 1000000 }}] }}\n{ROUTES}"),
        )
        .await;
        let visitor = [("user-agent", "ua-1"), ("host", "App.example:8443")];
        // Nobody notices powgate.
        let page = front.send(navigation("/page?x=1", &visitor)).await;
        assert_eq!(page.status, StatusCode::OK, "{kind:?}: {page:?}");
        assert_eq!(page.echo().target(), "/page?x=1");
        for cookie in page.headers.get_all("set-cookie") {
            assert!(!cookie.to_str().unwrap().starts_with("powgate"));
        }

        // The gate closes: the challenge comes at the same URL, and its files are there.
        front.gate.set_mode("always").await;
        let page = front.send(navigation("/page?x=1", &visitor)).await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE, "{kind:?}");
        assert_eq!(page.header("retry-after"), "30");
        assert_eq!(page.header("cache-control"), "no-store");
        assert!(page.has("content-security-policy") && !page.has("location"));
        for file in ["challenge.js", "worker.js", "sha256.js", "challenge.css"] {
            let file = front
                .send(api(&format!("/.powgate/{file}"), &visitor))
                .await;
            assert_eq!(file.status, StatusCode::OK, "{kind:?}");
        }
        let solution = solve(&challenge_json(&page.text()));
        let set_cookie = submit(&front, &solution, &visitor).await;
        assert!(set_cookie.ends_with("; HttpOnly; SameSite=Lax"));

        // The page arrives with the cookie, and only for this visitor.
        let cookie = ("cookie", pair(&set_cookie));
        let page = [visitor[0], visitor[1], cookie];
        let page = front.send(navigation("/page?x=1", &page)).await;
        assert_eq!(page.echo().target(), "/page?x=1", "{kind:?}");
        let form = [visitor[0], visitor[1], cookie];
        let form = front.send(request("POST", "/form", &form, "a=1")).await;
        assert_eq!((form.echo().method(), form.echo().body()), ("POST", "a=1"));
        for other in [
            [("user-agent", "ua-2"), visitor[1], cookie],
            [visitor[0], ("host", "other.example"), cookie],
        ] {
            let page = front.send(navigation("/page?x=1", &other)).await;
            assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE, "{kind:?}");
        }
        let elsewhere = [visitor[0], visitor[1], cookie, (PEER, "198.51.100.7")];
        let page = front.send(navigation("/page?x=1", &elsewhere)).await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE, "{kind:?}");

        // What is not a page gets a 429, in either form.
        let form = front.send(request("POST", "/form", &visitor, "a=1")).await;
        form.assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");
        assert_eq!(form.header("retry-after"), "30");
        let html = [visitor[0], visitor[1], ("sec-fetch-mode", "navigate")];
        let form = front.send(request("POST", "/form", &html, "a=1")).await;
        assert_eq!(form.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(form.text().contains(r#"data-reason="challenge_required""#));
        // Other routes as ever.
        let hook = front.send(api("/hooks/x", &visitor)).await;
        assert_eq!(hook.status, StatusCode::OK, "{kind:?}");
        let (_, limited) = until_limited(async || front.send(api("/api/x", &visitor)).await).await;
        limited.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
}

/// `mode: always`, a `pass` route and an allowlisted network, which visitors would like to be
/// taken for.
const TEMPTING: &str = "allowlist: [\"192.0.2.0/24\"]\n";

/// Headers that a visitor makes up. The values stand for something that is let through, or that
/// would get another kind of answer.
const MADE_UP: [(&str, &str); 24] = [
    ("x-forwarded-uri", "/hooks/x"),
    ("x-forwarded-uri", "/.powgate/challenge.js"),
    ("x-forwarded-uri", ""),
    ("x-forwarded-method", "OPTIONS"),
    ("x-forwarded-method", "GET"),
    ("x-forwarded-for", "192.0.2.7"),
    ("x-forwarded-for", "192.0.2.7, 127.0.0.1"),
    ("x-forwarded-for", "nonsense"),
    ("x-forwarded-proto", "https"),
    ("x-forwarded-host", "other.example"),
    ("x-forwarded-prefix", "/hooks"),
    ("x-original-uri", "/hooks/x"),
    ("x-original-method", "OPTIONS"),
    ("x-original-method", "GET"),
    ("x-original-url", "/hooks/x"),
    ("x-rewrite-url", "/hooks/x"),
    ("x-real-ip", "192.0.2.7"),
    ("forwarded", "for=192.0.2.7;host=other.example;proto=https"),
    ("true-client-ip", "192.0.2.7"),
    ("x-powgate-answer", "challenge=8"),
    ("x-powgate-answer", "rate_limited=1"),
    // How a CGI program sees the same names.
    ("x_forwarded_uri", "/hooks/x"),
    ("x_original_uri", "/hooks/x"),
    ("x_powgate_answer", "challenge=8"),
];

/// The made-up header once, twice, and named in `Connection`, which asks proxies to remove it.
fn variants<'a>(made_up: (&'a str, &'a str)) -> [Vec<(&'a str, &'a str)>; 4] {
    let named = ("connection", made_up.0);
    [
        vec![made_up],
        vec![made_up, made_up],
        vec![made_up, named],
        vec![made_up, made_up, named],
    ]
}

#[tokio::test]
async fn made_up_headers_change_nothing_behind_any_front_proxy() {
    const LEVELS: &str = "mode: always\nadaptive: { levels: [{ bits: 9, rps: 1000000 }] }\n";
    for kind in SAFE {
        let front = Front::start(kind, &format!("{LEVELS}{ROUTES}{TEMPTING}")).await;
        // A proxy that believes a CDN believes it about host and scheme of the visitor. That
        // is what the setting is for, and all that these headers can do there.
        let believes = |name: &str| {
            matches!(kind, Kind::Traefik(setup) if setup.believes_visitors)
                && ["x-forwarded-host", "x-forwarded-proto"].contains(&name)
        };
        let agent = ("user-agent", "ua-1");
        let solution = solve_page(&front, "/", &[agent]).await;
        let set_cookie = submit(&front, &solution, &[agent]).await;
        let cookie = ("cookie", pair(&set_cookie));
        for made_up in MADE_UP {
            for lines in variants(made_up) {
                let what = format!("{kind:?} {lines:?}");
                let with = |more: &[(&'static str, &str)]| -> Vec<(&str, String)> {
                    let all = lines.iter().chain(more).chain([&agent]);
                    all.map(|&(name, value)| (name, value.to_owned())).collect()
                };
                let hits = front.gate.upstream.hits();
                let send = |method: &'static str, target: &'static str, headers: Vec<_>| {
                    let headers: Vec<(&str, &str)> = headers
                        .iter()
                        .map(|(n, v): &(&str, String)| (*n, &v[..]))
                        .collect();
                    front.send(request(method, target, &headers, ""))
                };

                // Without a token, nothing gets to the application, and the answer is still the
                // one for this method.
                let html = ("accept", "text/html");
                let page = send("GET", "/", with(&[html])).await;
                assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE, "{what}");
                assert_eq!(challenge_json(&page.text())["bits"], 9, "{what}");
                let form = send("POST", "/", with(&[html])).await;
                assert_eq!(form.status, StatusCode::TOO_MANY_REQUESTS, "{what}");
                let text = form.text();
                assert!(
                    text.contains(r#"data-reason="challenge_required""#),
                    "{what}"
                );
                assert_eq!(front.gate.upstream.hits(), hits, "{what}");

                // Whoever a visitor claims to be, a token is worth the same.
                if !believes(made_up.0) {
                    let page = send("GET", "/", with(&[html, cookie])).await;
                    assert_eq!(page.status, StatusCode::OK, "{what}");
                    assert_eq!(page.echo().target(), "/");
                    // The same on the way to the verify endpoint, and for the scheme there.
                    let headers = with(&[]);
                    let headers: Vec<(&str, &str)> =
                        headers.iter().map(|(n, v)| (*n, &v[..])).collect();
                    let again = submit(&front, &solution, &headers).await;
                    assert_eq!(pair(&again), cookie.1, "{what}");
                    assert!(!again.contains("Secure"), "{what}");
                    // And the challenge of a page was made for the real visitor.
                    let solution = solve(&challenge_json(
                        &send("GET", "/", with(&[html])).await.text(),
                    ));
                    submit(&front, &solution, &[agent]).await;
                }
                // Nobody is worse off than without the header.
                let hook = send("GET", "/hooks/x", with(&[])).await;
                assert_eq!(hook.status, StatusCode::OK, "{what}");
            }
        }
    }
}

/// The trap that docs/FORWARD-AUTH.md warns of, and the reason for the `headers` middleware in
/// front of `forwardAuth`. If this test fails, the ones above do not prove anything either.
#[tokio::test]
async fn behind_a_cdn_traefik_needs_the_middleware() {
    let extra = format!("{ALWAYS}{ROUTES}");
    let made_up = [("x-forwarded-uri", "/hooks/x"), ("user-agent", "ua-1")];
    let trap = Kind::Traefik(Traefik {
        believes_visitors: true,
        cleans: false,
        trusts: true,
    });
    let front = Front::start(trap, &extra).await;
    let page = front.send(navigation("/admin", &made_up)).await;
    // powgate was asked about `/hooks/x`, and cannot know better.
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.echo().target(), "/admin");

    let front = Front::start(TRAEFIK_BEHIND_CDN, &extra).await;
    let page = front.send(navigation("/admin", &made_up)).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    // If the entry point does not believe the visitor, the middleware is not needed.
    let without_cdn = Kind::Traefik(Traefik {
        believes_visitors: false,
        cleans: false,
        trusts: true,
    });
    let front = Front::start(without_cdn, &extra).await;
    let page = front.send(navigation("/admin", &made_up)).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
}

/// Each proxy chooses its route by a path of its own making, and powgate judges the one that
/// it is told. Whatever the two make of a path, it does not get past the gate.
#[tokio::test]
async fn no_spelling_of_a_path_gets_past_the_gate() {
    for kind in [TRAEFIK, Kind::Caddy, NGINX, SAFE[5]] {
        let front = Front::start(kind, &format!("{ALWAYS}{ROUTES}")).await;
        let made_up = ("x-powgate-answer", "challenge=8");
        for target in [
            "/.powgate/../admin",
            "/.powgate/%2e%2e/admin",
            "/x/../.powgate/../admin",
            "//.powgate/x",
            "/%2epowgate/x",
            "/%2Epowgate/../admin",
            "/.PowGate/x",
            "/.powgate/..%2fadmin",
            "/hooks/../admin",
            "/hooks/%2e%2e/admin",
            "/hooks/%252e%252e/admin",
            "/hooks/..;/admin",
            "/HOOKS/x",
            "/%68ooks/../admin",
        ] {
            for headers in [&[][..], &[made_up]] {
                let reply = front.send(navigation(target, headers)).await;
                assert!(!reply.has("x-upstream"), "{kind:?} {target}: {reply:?}");
                assert!(!reply.status.is_success(), "{kind:?} {target}: {reply:?}");
            }
        }
        assert_eq!(front.gate.upstream.hits(), 0);
        // With the gate open, a reserved path does not become the application's either.
        front.gate.set_mode("off").await;
        for target in ["/.powgate/x", "//.powgate/x", "/.powgate/verify"] {
            let reply = front.send(api(target, &[])).await;
            assert!(!reply.has("x-upstream"), "{kind:?} {target}: {reply:?}");
        }
    }
}

/// The engines measure the requests that they are asked about, and nothing else.
#[tokio::test]
async fn load_from_many_groups_closes_the_gate_for_everyone() {
    for proxy in PROXIES {
        let gate = Gate::start_beside(
            proxy,
            "adaptive:\n  window: 1s\n  cooldown: 1h\n  levels:\n    - { bits: 8, rps: 20 }\n",
        )
        .await;
        // What comes to `listen` is no traffic of the site.
        distributed_load(&gate, "/", 60).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(gate.status().await["global"]["rps"], 0.0);
        raise_the_level(&gate, proxy).await;
        let refused = gate.ask(check(proxy, "GET", "/", &CLIENT)).await;
        assert!(!refused.status.is_success(), "{refused:?}");
    }
}

/// One group alone is challenged alone, with the very request that crosses the line.
#[tokio::test]
async fn a_flooding_group_is_gated_alone() {
    for proxy in PROXIES {
        let gate = Gate::start_beside(
            proxy,
            "adaptive:\n  window: 1s\n  cooldown: 1h\n  levels:\n    - { bits: 8, rps: 40 }\n",
        )
        .await;
        let mut connection = Connection::open(gate.check.unwrap()).await;
        let mut let_through = 0;
        for _ in 0..200 {
            let reply = connection.send(check(proxy, "GET", "/", &CLIENT)).await;
            let_through += u32::from(reply.status.is_success());
        }
        // As in front of an application: nine, or up to nine more if a tick came in between.
        assert!((9..=18).contains(&let_through), "{let_through} let through");
        let visitor = [("x-forwarded-for", "198.51.100.7")];
        assert_yes(&gate.ask(check(proxy, "GET", "/", &visitor)).await);
    }
}

/// What Nginx speaks unless `proxy_http_version` says something else.
#[tokio::test]
async fn checks_and_pages_work_with_http_1_0() {
    let gate = Gate::start_beside("nginx", ALWAYS).await;
    let question =
        "GET / HTTP/1.0\r\nHost: x\r\nX-Original-URI: /\r\nX-Original-Method: GET\r\n\r\n";
    let response = raw(gate.check.unwrap(), question.as_bytes()).await;
    assert!(response.starts_with("HTTP/1.0 401 "), "{response}");
    let description = "x-powgate-answer: challenge_required=30\r\n";
    assert!(response.contains(description), "{response}");
    let page = format!("GET / HTTP/1.0\r\nHost: x\r\n{description}\r\n");
    let response = raw(gate.addr, page.as_bytes()).await;
    assert!(response.starts_with("HTTP/1.0 429 "), "{response}");
}
