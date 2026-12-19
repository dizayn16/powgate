//! Forwarding (PROTOCOL.md §7.8): pass-through at level 0, forwarding headers,
//! hop-by-hop headers, the token cookie, streaming, upgrades and upstream errors.

use std::time::{Duration, Instant};

use http::StatusCode;
use http_body_util::BodyExt as _;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::support::{Echo, Gate, Upstream, api, closed_port, raw, read_head, request, yaml};

#[tokio::test]
async fn level_0_is_transparent() {
    let gate = Gate::start("").await;
    let reply = gate
        .send(request(
            "PUT",
            "/echo/a%20b?x=1&y=2",
            &[
                (
                    "cookie",
                    "a=1; powgate=v1.k1.1.8.AAAAAAAAAAAAAAAAAAAAAA; b=2",
                ),
                ("cookie", "c=3;; powgate=second"),
                ("connection", "keep-alive, X-Hop"),
                ("x-hop", "removed"),
                ("keep-alive", "timeout=5"),
                ("te", "trailers"),
                ("trailer", "x-checksum"),
                ("proxy-authorization", "Basic Zm9vOmJhcg=="),
                ("proxy-connection", "keep-alive"),
                ("x-forwarded-for", "203.0.113.7"),
                ("x-real-ip", "6.6.6.6"),
                ("x-real-ip", "7.7.7.7"),
                ("x-forwarded-host", "front.example"),
                ("x-forwarded-proto", "https"),
                ("forwarded", "for=192.0.2.60;proto=http"),
                ("user-agent", "test-agent"),
                ("x-custom", "kept"),
            ],
            "hello",
        ))
        .await;

    // The response: status, body and end-to-end headers unchanged, hop-by-hop gone.
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("x-upstream"), "yes");
    assert_eq!(reply.header("content-type"), "application/json");
    let cookies: Vec<_> = reply.headers.get_all("set-cookie").iter().collect();
    assert_eq!(cookies, ["a=1", "b=2"]);
    for hop in ["connection", "x-up-hop", "keep-alive"] {
        assert!(!reply.has(hop), "{hop} was forwarded to the client");
    }

    // The request as the upstream saw it.
    let echo = reply.echo();
    assert_eq!(echo.method(), "PUT");
    assert_eq!(echo.target(), "/echo/a%20b?x=1&y=2");
    assert_eq!(echo.body(), "hello");
    assert_eq!(echo.one("host").as_deref(), Some("app.example"));
    assert_eq!(echo.one("cookie").as_deref(), Some("a=1; b=2; c=3"));
    assert_eq!(
        echo.one("x-forwarded-for").as_deref(),
        Some("203.0.113.7, 127.0.0.1")
    );
    assert_eq!(echo.one("x-real-ip").as_deref(), Some("203.0.113.7"));
    assert_eq!(
        echo.one("x-forwarded-host").as_deref(),
        Some("front.example")
    );
    assert_eq!(echo.one("x-forwarded-proto").as_deref(), Some("https"));
    assert_eq!(
        echo.one("forwarded").as_deref(),
        Some("for=192.0.2.60;proto=http")
    );
    assert_eq!(echo.one("user-agent").as_deref(), Some("test-agent"));
    assert_eq!(echo.one("x-custom").as_deref(), Some("kept"));
    assert_eq!(echo.one("content-length").as_deref(), Some("5"));
    for hop in [
        "connection",
        "x-hop",
        "keep-alive",
        "te",
        "trailer",
        "proxy-authorization",
        "proxy-connection",
        "upgrade",
        "transfer-encoding",
    ] {
        assert!(echo.all(hop).is_empty(), "{hop} was forwarded upstream");
    }
}

#[tokio::test]
async fn untrusted_peer_cannot_set_forwarding_headers() {
    // `yaml()` trusts 127.0.0.1; this configuration trusts nobody.
    let upstream = Upstream::start().await;
    let config = yaml(upstream.addr, "")
        .replace("trusted_proxies: [\"127.0.0.1/32\"]", "trusted_proxies: []");
    let gate = Gate::start_config(upstream, &config).await;
    let echo = gate
        .send(request(
            "GET",
            "/",
            &[
                ("x-forwarded-for", "203.0.113.7"),
                ("x-forwarded-host", "front.example"),
                ("x-forwarded-proto", "https"),
                ("x-real-ip", "203.0.113.7"),
            ],
            "",
        ))
        .await
        .echo();
    assert_eq!(echo.one("x-forwarded-for").as_deref(), Some("127.0.0.1"));
    assert_eq!(echo.one("x-real-ip").as_deref(), Some("127.0.0.1"));
    assert_eq!(echo.one("x-forwarded-proto").as_deref(), Some("http"));
    assert_eq!(echo.one("x-forwarded-host").as_deref(), Some("app.example"));
}

#[tokio::test]
async fn token_cookie_alone_removes_the_cookie_header() {
    let gate = Gate::start("").await;
    let echo = gate
        .send(request("GET", "/", &[("cookie", "powgate=abc")], ""))
        .await
        .echo();
    assert!(echo.all("cookie").is_empty());
}

/// The upstream's echo in a raw response (the body after the head).
fn raw_echo(response: &str) -> Echo {
    let body = &response[response.find("\r\n\r\n").unwrap() + 4..];
    Echo(serde_json::from_str(body).unwrap())
}

#[tokio::test]
async fn absolute_form_targets_are_forwarded_in_origin_form() {
    let gate = Gate::start("").await;
    for (request, host) in [
        // Without `Host`: the target's host moves into the header.
        (
            &b"GET http://app.example/abs/path?q=1 HTTP/1.1\r\nConnection: close\r\n\r\n"[..],
            "app.example",
        ),
        (
            b"GET http://user:pw@app.example:8443/abs/path?q=1 HTTP/1.1\r\nConnection: close\r\n\r\n",
            "app.example:8443",
        ),
        // With `Host`: forwarded as received.
        (
            b"GET http://app.example/abs/path?q=1 HTTP/1.1\r\nHost: other.example\r\n\
              Connection: close\r\n\r\n",
            "other.example",
        ),
    ] {
        let response = raw(gate.addr, request).await;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        let echo = raw_echo(&response);
        assert_eq!(echo.target(), "/abs/path?q=1");
        assert_eq!(echo.one("host").as_deref(), Some(host));
        assert_eq!(echo.one("x-forwarded-host").as_deref(), Some(host));
    }
}

#[tokio::test]
async fn connection_cannot_remove_host() {
    let gate = Gate::start("").await;
    let echo = gate
        .send(request(
            "GET",
            "/",
            &[("connection", "Host, X-Hop"), ("x-hop", "1")],
            "",
        ))
        .await
        .echo();
    assert_eq!(echo.one("host").as_deref(), Some("app.example"));
    assert!(echo.all("x-hop").is_empty());
}

#[tokio::test]
async fn request_without_host_has_no_forwarded_host() {
    let gate = Gate::start("").await;
    let response = raw(gate.addr, b"GET /old HTTP/1.0\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.0 200 "), "{response}");
    let echo = raw_echo(&response);
    assert!(echo.all("host").is_empty());
    assert!(echo.all("x-forwarded-host").is_empty());
    assert_eq!(echo.one("x-forwarded-for").as_deref(), Some("127.0.0.1"));
    assert_eq!(echo.one("x-real-ip").as_deref(), Some("127.0.0.1"));
    assert_eq!(echo.one("x-forwarded-proto").as_deref(), Some("http"));
}

#[tokio::test]
async fn targets_without_a_path_are_refused() {
    let gate = Gate::start("").await;
    for target in [
        &b"OPTIONS * HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\r\n"[..],
        b"CONNECT app.example:443 HTTP/1.1\r\nHost: app.example:443\r\nConnection: close\r\n\r\n",
    ] {
        let response = raw(gate.addr, target).await;
        assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
        assert!(
            response.ends_with(r#"{"error":"bad_request"}"#),
            "{response}"
        );
    }
    assert_eq!(gate.upstream.hits(), 0);
}

#[tokio::test]
async fn server_sent_events_are_streamed() {
    let gate = Gate::start("").await;
    let stream = TcpStream::connect(gate.addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let response = sender
        .send_request(request(
            "GET",
            "/sse",
            &[("accept", "text/event-stream")],
            "",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let mut body = response.into_body();

    // The upstream has not finished (it waits for `release_sse`), yet the first
    // event is already here.
    let first = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("the first event was buffered")
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(&first[..], b"data: first\n\n");

    gate.upstream.release_sse.notify_one();
    let rest = tokio::time::timeout(Duration::from_secs(5), body.collect())
        .await
        .unwrap()
        .unwrap()
        .to_bytes();
    assert_eq!(&rest[..], b"data: second\n\n");
}

#[tokio::test]
async fn websocket_upgrade_is_tunnelled() {
    let gate = Gate::start("").await;
    let mut stream = TcpStream::connect(gate.addr).await.unwrap();
    stream
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: app.example\r\nConnection: keep-alive, Upgrade\r\n\
              Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .unwrap();
    let head = read_head(&mut stream).await.to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 101 "), "{head}");
    assert!(head.contains("\r\nconnection: upgrade\r\n"), "{head}");
    assert!(head.contains("\r\nupgrade: websocket\r\n"), "{head}");
    // What the upstream received.
    assert!(
        head.contains("\r\nx-seen-connection: upgrade\r\n"),
        "{head}"
    );
    assert!(head.contains("\r\nx-seen-upgrade: websocket\r\n"), "{head}");

    for message in [&b"ping"[..], b"a longer second message"] {
        stream.write_all(message).await.unwrap();
        let mut echoed = vec![0u8; message.len()];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, message);
    }
}

#[tokio::test]
async fn h2c_upgrades_are_not_forwarded() {
    let gate = Gate::start("").await;
    let reply = gate
        .send(request(
            "GET",
            "/ws",
            &[
                ("connection", "Upgrade, HTTP2-Settings"),
                ("upgrade", "h2c"),
                ("http2-settings", "AAMAAABkAAQCAAAAAAIAAAAA"),
            ],
            "",
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    let echo = reply.echo();
    for header in ["connection", "upgrade", "http2-settings"] {
        assert!(echo.all(header).is_empty(), "{header} was forwarded");
    }
}

#[tokio::test]
async fn unreachable_upstream_is_502() {
    let config = yaml(closed_port().await, "");
    let gate = Gate::start_config(Upstream::start().await, &config).await;
    gate.send(api("/", &[]))
        .await
        .assert_error(StatusCode::BAD_GATEWAY, "bad_gateway");
}

#[tokio::test]
async fn slow_response_head_is_504() {
    let gate = Gate::start("timeouts:\n  upstream: 1s\n").await;
    let started = Instant::now();
    let reply = gate.send(api("/slow?ms=4000", &[])).await;
    let elapsed = started.elapsed();
    reply.assert_error(StatusCode::GATEWAY_TIMEOUT, "gateway_timeout");
    assert!(
        elapsed >= Duration::from_secs(1) && elapsed < Duration::from_secs(3),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn upstream_status_and_reason_pass_through() {
    let gate = Gate::start("").await;
    let reply = gate.send(api("/missing/page", &[])).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.echo().target(), "/missing/page");
}
