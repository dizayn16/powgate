//! The gate (PROTOCOL.md §7.3 to §7.7): challenge page, verification flow, token
//! binding, `429` refusals, routes, rate limits and adaptive escalation.

use std::time::Duration;

use crate::support::{
    ALWAYS, Connection, Gate, Reply, api, challenge_json, challenge_text, group, navigation, now,
    request, send, solve, verify_request,
};
use http::StatusCode;

const CSP: &str = "default-src 'none'; script-src 'self'; worker-src 'self'; child-src 'self'; \
                   connect-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; \
                   form-action 'none'; frame-ancestors 'self'";

const CLIENT: [(&str, &str); 2] = [("x-forwarded-for", "203.0.113.7"), ("user-agent", "ua-1")];

/// The page headers of PROTOCOL.md §7.3.
fn assert_page_headers(reply: &Reply) {
    assert_eq!(reply.header("content-type"), "text/html; charset=utf-8");
    assert_eq!(reply.header("cache-control"), "no-store");
    assert_eq!(reply.header("x-robots-tag"), "noindex, nofollow");
    assert_eq!(reply.header("x-content-type-options"), "nosniff");
    assert_eq!(reply.header("referrer-policy"), "no-referrer");
    assert_eq!(reply.header("content-security-policy"), CSP);
}

#[tokio::test]
async fn always_mode_full_flow() {
    let gate = Gate::start(ALWAYS).await;

    // 1. A navigation without a token gets the challenge page.
    let page = gate.send(navigation("/page?x=1", &CLIENT)).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(page.header("retry-after"), "30");
    assert_page_headers(&page);
    let html = page.text();
    assert!(html.contains(r#"<html lang="en">"#));
    assert!(!html.contains("{{POWGATE_"));
    let text = challenge_text(&html);
    assert!(text.starts_with(r#"{"v":1,"ts":"#), "{text}");
    assert!(text.contains(r#","bits":8,"k":4,"rand":""#), "{text}");
    assert!(text.ends_with(r#"","lang":"en"}"#), "{text}");
    let challenge = challenge_json(&html);
    assert_eq!(challenge["rand"].as_str().unwrap().len(), 22);
    assert_eq!(challenge["seed"].as_str().unwrap().len(), 43);
    let ts = challenge["ts"].as_u64().unwrap();
    assert!(ts.abs_diff(now()) <= 5);

    // 2. Solve and submit: 204 with the cookie.
    let body = solve(&challenge);
    let reply = gate.send(verify_request(&CLIENT, &body)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
    assert_eq!(reply.header("cache-control"), "no-store");
    assert!(reply.body.is_empty());
    let set_cookie = reply.header("set-cookie");
    let token = set_cookie
        .strip_prefix("powgate=")
        .and_then(|rest| rest.split(';').next())
        .unwrap()
        .to_owned();
    assert!(
        token.starts_with(&format!("v1.k1.{}.8.", ts + 1800)),
        "{token}"
    );
    let attributes = set_cookie.split_once(';').unwrap().1;
    let max_age: u64 = attributes
        .strip_prefix(" Path=/; Max-Age=")
        .and_then(|rest| rest.strip_suffix("; HttpOnly; SameSite=Lax"))
        .unwrap_or_else(|| panic!("{set_cookie}"))
        .parse()
        .unwrap();
    assert!((1795..=1800).contains(&max_age), "{max_age}");

    // 3. Behind HTTPS (trusted X-Forwarded-Proto) the cookie is `Secure`.
    let https = [CLIENT[0], CLIENT[1], ("x-forwarded-proto", "https")];
    let reply = gate.send(verify_request(&https, &body)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(
        reply
            .header("set-cookie")
            .ends_with("; HttpOnly; SameSite=Lax; Secure")
    );
    // A replay yields the same token (PROTOCOL.md §5.5).
    assert!(
        reply
            .header("set-cookie")
            .starts_with(&format!("powgate={token};"))
    );

    // 4. The reload with the cookie reaches the upstream, without the cookie.
    assert_eq!(gate.upstream.hits(), 0);
    let cookie = format!("theme=dark; powgate={token}");
    let reply = gate
        .send(navigation(
            "/page?x=1",
            &[CLIENT[0], CLIENT[1], ("cookie", &cookie)],
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    let echo = reply.echo();
    assert_eq!(echo.target(), "/page?x=1");
    assert_eq!(echo.one("cookie").as_deref(), Some("theme=dark"));
    assert_eq!(gate.upstream.hits(), 1);
}

#[tokio::test]
async fn head_navigation_gets_the_challenge_headers_without_body() {
    let gate = Gate::start(ALWAYS).await;
    let get = gate.send(navigation("/", &CLIENT)).await;
    let mut head = navigation("/", &CLIENT);
    *head.method_mut() = http::Method::HEAD;
    let reply = gate.send(head).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_page_headers(&reply);
    assert!(reply.body.is_empty());
    assert_eq!(
        reply.header("content-length"),
        get.body.len().to_string(),
        "HEAD and GET differ"
    );
}

#[tokio::test]
async fn turkish_challenge_page() {
    let gate = Gate::start(ALWAYS).await;
    let page = gate
        .send(navigation(
            "/",
            &[("accept-language", "tr-TR,tr;q=0.9,en;q=0.8")],
        ))
        .await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(page.text().contains(r#"<html lang="tr">"#));
    assert_eq!(challenge_json(&page.text())["lang"], "tr");
}

#[tokio::test]
async fn token_is_bound_to_ip_block_user_agent_and_host() {
    let gate = Gate::start(ALWAYS).await;
    let cookie = gate.obtain_token(&CLIENT).await;
    let with = |xff, ua, host| status_with(&gate, xff, ua, host, &cookie);
    // Same /24, same User-Agent, same host (compared in lowercase): accepted.
    assert_eq!(
        with("203.0.113.7", "ua-1", "app.example").await,
        StatusCode::OK
    );
    assert_eq!(
        with("203.0.113.200", "ua-1", "APP.example").await,
        StatusCode::OK
    );
    // Another /24, another User-Agent or another host: challenged again.
    for (xff, ua, host) in [
        ("198.51.100.7", "ua-1", "app.example"),
        ("203.0.113.7", "ua-2", "app.example"),
        ("203.0.113.7", "ua-1", "other.example"),
    ] {
        assert_eq!(
            with(xff, ua, host).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "{xff} {ua} {host}"
        );
    }
}

/// The status of a navigation with the given client, host and cookie.
async fn status_with(gate: &Gate, xff: &str, ua: &str, host: &str, cookie: &str) -> StatusCode {
    let headers = [
        ("x-forwarded-for", xff),
        ("user-agent", ua),
        ("host", host),
        ("cookie", cookie),
    ];
    gate.send(navigation("/", &headers)).await.status
}

#[tokio::test]
async fn refusals_without_a_token() {
    let gate = Gate::start(ALWAYS).await;

    // Not navigation-like: JSON.
    let reply = gate.send(api("/data", &CLIENT)).await;
    reply.assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");
    assert_eq!(reply.header("retry-after"), "30");

    // `Sec-Fetch-Mode` decides when present, even with `Accept: text/html`.
    let reply = gate
        .send(navigation("/data", &[("sec-fetch-mode", "cors")]))
        .await;
    reply.assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");

    // A form submission (navigation-like POST): the blocked page.
    let reply = gate
        .send(request(
            "POST",
            "/form",
            &[("sec-fetch-mode", "navigate")],
            "a=1",
        ))
        .await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(reply.header("retry-after"), "30");
    assert_page_headers(&reply);
    let html = reply.text();
    assert!(html.contains(r#"<html lang="en" data-reason="challenge_required">"#));
    assert!(html.contains("<strong>30</strong>"));
    assert!(!html.contains("{{POWGATE_"));

    let reply = gate
        .send(request(
            "POST",
            "/form",
            &[("accept", "text/html"), ("accept-language", "tr")],
            "",
        ))
        .await;
    assert!(
        reply
            .text()
            .contains(r#"<html lang="tr" data-reason="challenge_required">"#)
    );

    // HEAD: status and headers only.
    let reply = gate
        .send(request(
            "HEAD",
            "/data",
            &[("accept", "application/json")],
            "",
        ))
        .await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(reply.body.is_empty());
    assert_eq!(gate.upstream.hits(), 0);
}

#[tokio::test]
async fn pass_and_ratelimit_routes() {
    let gate = Gate::start(&format!(
        "{ALWAYS}routes:\n  - {{ prefix: \"/hooks/\", action: pass }}\n  \
         - {{ prefix: \"/api/\", action: ratelimit, per_ip_rps: 1, burst: 2 }}\n"
    ))
    .await;

    // `pass`: forwarded without a token, even in mode `always`.
    assert_eq!(
        gate.send(api("/hooks/x", &CLIENT)).await.status,
        StatusCode::OK
    );

    // `ratelimit`: forwarded while the IP block is within its burst.
    for _ in 0..2 {
        assert_eq!(
            gate.send(api("/api/x", &CLIENT)).await.status,
            StatusCode::OK
        );
    }
    let reply = gate.send(api("/api/x", &CLIENT)).await;
    reply.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    let retry_after: u64 = reply.header("retry-after").parse().unwrap();
    assert!((1..=2).contains(&retry_after), "{retry_after}");

    // A navigation gets the blocked page with the limiter's reason.
    let reply = gate.send(navigation("/api/x", &CLIENT)).await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_page_headers(&reply);
    assert!(reply.text().contains(r#"data-reason="rate_limited""#));

    // Another IP block has its own budget.
    let other = [("x-forwarded-for", "198.51.100.7")];
    assert_eq!(
        gate.send(api("/api/x", &other)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn suspicious_paths_under_a_pass_prefix_are_gated() {
    let gate = Gate::start(&format!(
        "{ALWAYS}routes:\n  - {{ prefix: \"/hooks/\", action: pass }}\n"
    ))
    .await;
    assert_eq!(
        gate.send(api("/hooks/ok", &CLIENT)).await.status,
        StatusCode::OK
    );
    for path in [
        "/hooks/../admin",
        "/hooks/%2e%2e/admin",
        "/hooks/.%2E/admin",
        "/hooks/a%2fb",
        "/hooks/./x",
        "/hooks/a%00",
    ] {
        gate.send(api(path, &CLIENT))
            .await
            .assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");
    }
    assert_eq!(gate.upstream.hits(), 1);
}

#[tokio::test]
async fn per_token_limit() {
    let gate = Gate::start(&format!(
        "{ALWAYS}limits:\n  per_token_rps: 1\n  per_token_burst: 2\n"
    ))
    .await;
    let cookie = gate.obtain_token(&CLIENT).await;
    let headers = [CLIENT[0], CLIENT[1], ("cookie", cookie.as_str())];
    for _ in 0..2 {
        assert_eq!(gate.send(api("/", &headers)).await.status, StatusCode::OK);
    }
    let reply = gate.send(api("/", &headers)).await;
    reply.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(reply.header("retry-after").parse::<u64>().unwrap() >= 1);
}

#[tokio::test]
async fn per_block_cap_spans_tokens() {
    let gate = Gate::start(&format!(
        "{ALWAYS}limits:\n  per_token_rps: 1000\n  per_token_burst: 1000\n  \
         per_block_rps: 1\n  per_block_burst: 3\n"
    ))
    .await;
    // Two tokens of one IP block (different User-Agents give different tokens).
    let a_headers = [("x-forwarded-for", "203.0.113.7"), ("user-agent", "ua-a")];
    let b_headers = [("x-forwarded-for", "203.0.113.8"), ("user-agent", "ua-b")];
    let a = gate.obtain_token(&a_headers).await;
    let b = gate.obtain_token(&b_headers).await;
    assert_ne!(a, b);
    let with = |headers: [(&'static str, &'static str); 2], cookie: &str| {
        let all = [headers[0], headers[1], ("cookie", cookie)];
        send(gate.addr, api("/", &all))
    };
    assert_eq!(with(a_headers, &a).await.status, StatusCode::OK);
    assert_eq!(with(a_headers, &a).await.status, StatusCode::OK);
    assert_eq!(with(b_headers, &b).await.status, StatusCode::OK);
    // The block's burst of 3 is used up, whichever token asks.
    with(b_headers, &b)
        .await
        .assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    with(a_headers, &a)
        .await
        .assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");

    // Another block is not affected.
    let c_headers = [("x-forwarded-for", "198.51.100.7"), ("user-agent", "ua-c")];
    let c = gate.obtain_token(&c_headers).await;
    assert_eq!(with(c_headers, &c).await.status, StatusCode::OK);
}

#[tokio::test]
async fn allowlisted_networks_skip_the_challenge_but_not_route_limits() {
    let gate = Gate::start(&format!(
        "{ALWAYS}allowlist: [\"203.0.113.0/24\"]\nroutes:\n  \
         - {{ prefix: \"/api/\", action: ratelimit, per_ip_rps: 1, burst: 1 }}\n"
    ))
    .await;
    assert_eq!(
        gate.send(navigation("/", &CLIENT)).await.status,
        StatusCode::OK
    );
    let other = [("x-forwarded-for", "198.51.100.7")];
    assert_eq!(
        gate.send(navigation("/", &other)).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        gate.send(api("/api/x", &CLIENT)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        gate.send(api("/api/x", &CLIENT)).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn no_context_is_400_only_when_needed() {
    let long_host = "h".repeat(1025);
    let headers = [("host", long_host.as_str())];
    let gate = Gate::start(ALWAYS).await;
    gate.send(navigation("/", &headers))
        .await
        .assert_error(StatusCode::BAD_REQUEST, "bad_request");
    // At level 0 no context is needed: forwarded.
    let gate = Gate::start("mode: off\n").await;
    assert_eq!(
        gate.send(navigation("/", &headers)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn mode_off_never_challenges() {
    let gate = Gate::start(
        "mode: off\nroutes:\n  - { prefix: \"/api/\", action: ratelimit, per_ip_rps: 1, burst: 1 }\n",
    )
    .await;
    assert_eq!(
        gate.send(navigation("/", &CLIENT)).await.status,
        StatusCode::OK
    );
    // Rate-limit routes still apply.
    assert_eq!(
        gate.send(api("/api/x", &CLIENT)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        gate.send(api("/api/x", &CLIENT)).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// Sends `count` requests concurrently, each on its own connection and from a client
/// group of its own: load that no group is to blame for.
async fn distributed_load(gate: &Gate, path: &str, count: usize) {
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..count {
        let client = group(i);
        let request = api(path, &[("x-forwarded-for", client.as_str())]);
        tasks.spawn(send(gate.addr, request));
    }
    while let Some(reply) = tasks.join_next().await {
        reply.unwrap();
    }
}

/// Asserts that a visitor who has sent nothing before is challenged on `path`;
/// returns the difficulty.
async fn assert_gated(gate: &Gate, path: &str) -> u64 {
    gate.send(api(path, &CLIENT))
        .await
        .assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");
    let page = gate.send(navigation(path, &CLIENT)).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    challenge_json(&page.text())["bits"].as_u64().unwrap()
}

#[tokio::test]
async fn load_raises_the_level() {
    let gate = Gate::start(
        "adaptive:\n  window: 1s\n  cooldown: 1h\n  levels:\n    - { bits: 8, rps: 20 }\n",
    )
    .await;
    assert_eq!(gate.send(api("/", &CLIENT)).await.status, StatusCode::OK);
    distributed_load(&gate, "/", 60).await;
    let status = gate
        .status_when("the level rises", |status| status["global"]["level"] == 1)
        .await;
    assert_eq!(status["global"]["bits"], 8);
    assert_eq!(status["global"]["required"]["level"], 1);
    assert_eq!(status["global"]["sources"]["gated"], 0, "{status}");
    // For everyone.
    assert_eq!(assert_gated(&gate, "/").await, 8);
}

/// The upstream's name is looked up on tokio's blocking thread pool. When these lookups
/// hang, the level must rise all the same.
#[test]
fn ticks_do_not_wait_for_the_blocking_pool() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let hanging = runtime.spawn_blocking(move || released.recv());
    runtime.block_on(async {
        let gate = Gate::start(
            "adaptive:\n  window: 1s\n  cooldown: 1h\n  levels:\n    - { bits: 8, rps: 20 }\n",
        )
        .await;
        distributed_load(&gate, "/", 60).await;
        gate.status_when("the level rises", |status| status["global"]["level"] == 1)
            .await;
    });
    assert!(!hanging.is_finished());
    drop(release);
}

#[tokio::test]
async fn upstream_404s_raise_the_level() {
    let gate = Gate::start(
        "adaptive:\n  window: 1s\n  cooldown: 1h\n  levels:\n    - { bits: 8, not_found_per_sec: 10 }\n",
    )
    .await;
    distributed_load(&gate, "/missing", 40).await;
    let status = gate
        .status_when("the level rises", |status| status["global"]["level"] == 1)
        .await;
    assert_eq!(status["global"]["sources"]["gated"], 0, "{status}");
    assert_gated(&gate, "/").await;
}

#[tokio::test]
async fn pass_and_ratelimit_traffic_does_not_count() {
    let gate = Gate::start(
        "adaptive:\n  window: 10s\n  cooldown: 1h\n  levels:\n    - { bits: 8, rps: 1 }\n\
         routes:\n  - { prefix: \"/hooks/\", action: pass }\n  \
         - { prefix: \"/api/\", action: ratelimit, per_ip_rps: 1000, burst: 1000 }\n",
    )
    .await;
    let mut one_client = Connection::open(gate.addr).await;
    for path in ["/hooks/x", "/api/x", "/.powgate/challenge.css"] {
        distributed_load(&gate, path, 30).await;
        for _ in 0..30 {
            one_client.send(api(path, &CLIENT)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let status = gate.status().await;
    assert_eq!(status["global"]["level"], 0, "{status}");
    assert_eq!(status["global"]["rps"], 0.0, "{status}");
    assert_eq!(status["global"]["sources"]["tracked"], 0, "{status}");
    assert_eq!(gate.send(api("/", &CLIENT)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn route_engine_only_gates_its_route() {
    let gate = Gate::start(
        "adaptive:\n  window: 1s\n  cooldown: 1h\nroutes:\n  - prefix: \"/search\"\n    \
         action: challenge\n    adaptive:\n      levels:\n        - { bits: 9, rps: 10 }\n",
    )
    .await;
    distributed_load(&gate, "/search?q=1", 40).await;
    let status = gate
        .status_when("the route's level rises", |status| {
            status["routes"][0]["level"] == 1
        })
        .await;
    let route = &status["routes"][0];
    assert_eq!(route["index"], 0);
    assert_eq!(route["prefix"], "/search");
    assert_eq!(route["required"]["bits"], 9);
    assert_eq!(route["sources"]["gated"], 0, "{status}");
    assert_eq!(status["global"]["level"], 0);
    assert_eq!(assert_gated(&gate, "/search").await, 9);
    // Other paths stay open: the global engine's threshold (200 rps) is far away.
    assert_eq!(
        gate.send(api("/other", &CLIENT)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn server_binds_ephemeral_ports() {
    let gate = Gate::start("").await;
    assert_ne!(gate.addr.port(), 0);
    assert_ne!(gate.admin.port(), 0);
}
