//! The admin API (PROTOCOL.md §7.9).

use http::StatusCode;

use crate::support::{Gate, api, raw, request};

const LOCAL: [(&str, &str); 1] = [("host", "localhost")];

#[tokio::test]
async fn healthz() {
    let gate = Gate::start("").await;
    let reply = gate.admin(request("GET", "/healthz", &LOCAL, "")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("content-type"), "text/plain; charset=utf-8");
    assert_eq!(reply.text(), "ok\n");
    let reply = gate.admin(request("HEAD", "/healthz", &LOCAL, "")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body.is_empty());
}

#[tokio::test]
async fn status_shape() {
    let gate = Gate::start(
        "routes:\n  - { prefix: \"/api/\", action: ratelimit, per_ip_rps: 5 }\n  \
         - prefix: \"/search\"\n    action: challenge\n    adaptive:\n      levels:\n        \
         - { bits: 12, rps: 50 }\n",
    )
    .await;
    gate.send(api("/api/x", &[])).await;
    let reply = gate.admin(request("GET", "/status", &LOCAL, "")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("content-type"), "application/json");
    assert_eq!(reply.header("cache-control"), "no-store");
    let status = reply.json();
    assert_eq!(status["version"], env!("CARGO_PKG_VERSION"));
    assert!(status["uptime_secs"].is_u64());
    assert_eq!(status["mode"], "auto");
    let engine_keys = [
        "level",
        "bits",
        "rps",
        "not_found_per_sec",
        "gated_per_sec",
        "counted",
        "sources",
        "calm_for_secs",
        "required",
    ];
    for key in engine_keys {
        assert!(status["global"].get(key).is_some(), "global.{key}");
    }
    for key in ["rps", "not_found_per_sec", "gated_per_sec"] {
        assert!(
            status["global"]["counted"][key].is_f64(),
            "global.counted.{key}"
        );
    }
    for key in ["tracked", "gated", "untracked_hits"] {
        assert!(
            status["global"]["sources"][key].is_u64(),
            "global.sources.{key}"
        );
    }
    assert_eq!(status["global"]["level"], 0);
    assert_eq!(status["global"]["required"]["level"], 0);
    assert_eq!(status["global"]["required"]["bits"], 0);
    // Only the route with its own engine is listed.
    let routes = status["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["index"], 1);
    assert_eq!(routes[0]["prefix"], "/search");
    for key in engine_keys {
        assert!(routes[0].get(key).is_some(), "routes[0].{key}");
    }
    let limiters = &status["limiters"];
    for key in [
        "per_token_keys",
        "per_block_keys",
        "verify_keys",
        "route_keys",
        "overflow_hits",
    ] {
        assert!(limiters[key].is_u64(), "limiters.{key}");
    }
    assert_eq!(limiters["route_keys"], 1);
}

#[tokio::test]
async fn put_mode_changes_gating() {
    let gate = Gate::start("adaptive:\n  levels:\n    - { bits: 8, rps: 1000000 }\n").await;
    let put = |body: &'static str| gate.admin(request("PUT", "/mode", &LOCAL, body));
    let probe = || gate.send(api("/", &[]));

    assert_eq!(probe().await.status, StatusCode::OK);

    let reply = put("always\n").await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(reply.body.is_empty());
    assert_eq!(gate.status().await["mode"], "always");
    probe()
        .await
        .assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");

    assert_eq!(put(" \toff\r\n ").await.status, StatusCode::NO_CONTENT);
    assert_eq!(probe().await.status, StatusCode::OK);

    assert_eq!(put("auto").await.status, StatusCode::NO_CONTENT);
    assert_eq!(gate.status().await["mode"], "auto");

    let too_long = "auto ".repeat(20);
    for invalid in [
        "",
        "ALWAYS",
        "on",
        "auto auto",
        "\"auto\"",
        too_long.as_str(),
    ] {
        let reply = gate.admin(request("PUT", "/mode", &LOCAL, invalid)).await;
        reply.assert_error(StatusCode::BAD_REQUEST, "bad_request");
    }
    assert_eq!(gate.status().await["mode"], "auto");
}

#[tokio::test]
async fn host_guard() {
    let gate = Gate::start("").await;
    for host in [
        "localhost",
        "LOCALHOST:9090",
        "127.0.0.1",
        "127.0.0.1:1",
        "[::1]",
        "[::1]:65535",
    ] {
        let reply = gate
            .admin(request("GET", "/healthz", &[("host", host)], ""))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{host}");
    }
    for host in [
        "evil.example",
        "localhost.",
        "127.0.0.2",
        "localhost:",
        "localhost:123456",
        "localhost.evil.example",
    ] {
        for path in ["/healthz", "/status", "/nope"] {
            gate.admin(request("GET", path, &[("host", host)], ""))
                .await
                .assert_error(StatusCode::FORBIDDEN, "forbidden");
        }
        let reply = gate
            .admin(request("PUT", "/mode", &[("host", host)], "off"))
            .await;
        reply.assert_error(StatusCode::FORBIDDEN, "forbidden");
    }
    assert_eq!(gate.status().await["mode"], "auto");

    // No Host at all (HTTP/1.0).
    let response = raw(gate.admin, b"GET /healthz HTTP/1.0\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.0 403 "), "{response}");
    assert!(response.ends_with(r#"{"error":"forbidden"}"#), "{response}");
}

#[tokio::test]
async fn unknown_paths_and_methods() {
    let gate = Gate::start("").await;
    gate.admin(request("GET", "/nope", &LOCAL, ""))
        .await
        .assert_error(StatusCode::NOT_FOUND, "not_found");
    for (method, path, allow) in [
        ("POST", "/healthz", "GET, HEAD"),
        ("PUT", "/status", "GET, HEAD"),
        ("GET", "/mode", "PUT"),
        ("POST", "/mode", "PUT"),
    ] {
        let reply = gate.admin(request(method, path, &LOCAL, "")).await;
        reply.assert_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        assert_eq!(reply.header("allow"), allow);
    }
}
