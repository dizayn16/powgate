//! Forwarding (PROTOCOL.md §7.8): pass-through at level 0, forwarding headers,
//! hop-by-hop headers, the token cookie, streaming, upgrades and upstream errors.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use http::StatusCode;
use http_body_util::BodyExt as _;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::support::{
    ALWAYS, Echo, Gate, Upstream, api, closed_port, mint_token, raw, read_head, request, yaml,
};

/// powgate with a configuration that trusts nobody. (`yaml()` trusts 127.0.0.1.)
async fn trusting_nobody() -> Gate {
    let upstream = Upstream::start().await;
    let config = yaml(upstream.addr, "")
        .replace("trusted_proxies: [\"127.0.0.1/32\"]", "trusted_proxies: []");
    Gate::start_config(upstream, &config).await
}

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
        // Not hop-by-hop, but never forwarded either.
        "forwarded",
    ] {
        assert!(echo.all(hop).is_empty(), "{hop} was forwarded upstream");
    }
}

#[tokio::test]
async fn untrusted_peer_cannot_set_forwarding_headers() {
    let gate = trusting_nobody().await;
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
    for request in [
        &b"GET /old HTTP/1.0\r\n\r\n"[..],
        // An empty one is none either, also from a trusted proxy.
        b"GET /old HTTP/1.0\r\nX-Forwarded-Host:\r\n\r\n",
    ] {
        let response = raw(gate.addr, request).await;
        assert!(response.starts_with("HTTP/1.0 200 "), "{response}");
        let echo = raw_echo(&response);
        assert!(echo.all("host").is_empty());
        assert!(echo.all("x-forwarded-host").is_empty());
        assert_eq!(echo.one("x-forwarded-for").as_deref(), Some("127.0.0.1"));
        assert_eq!(echo.one("x-real-ip").as_deref(), Some("127.0.0.1"));
        assert_eq!(echo.one("x-forwarded-proto").as_deref(), Some("http"));
    }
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
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nX_Original_URL: /admin\r\n\
              X.Forwarded.User: admin\r\nX_Real-IP: 192.0.2.60\r\nKeep_Alive: x\r\n\
              X_Request_Id: 7\r\n\r\n",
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
    let names = head
        .lines()
        .find_map(|line| line.strip_prefix("x-seen-names: "));
    let names: BTreeSet<&str> = names.unwrap().split(' ').collect();
    let expected = [
        "connection",
        "host",
        "sec-websocket-key",
        "sec-websocket-version",
        "upgrade",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "x_request_id",
    ];
    assert_eq!(names, expected.into());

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

/// Headers that a client sends to influence the upstream.
/// The first four are always stripped, the others unless the peer is trusted.
const SPOOFED: [(&str, &str); 25] = [
    ("expect", "100-continue"),
    ("x-original-url", "/admin"),
    ("x-rewrite-url", "/admin"),
    ("forwarded", "for=192.0.2.60;proto=https"),
    ("x-forwarded-port", "443"),
    ("x-forwarded-prefix", "/app"),
    ("x-forwarded-server", "front.example"),
    ("x-forwarded-ssl", "on"),
    ("x-forwarded-scheme", "https"),
    ("x-forwarded-uri", "/admin"),
    ("x-forwarded-path", "/admin"),
    ("x-forwarded-protocol", "https"),
    ("x-forwarded-user", "admin"),
    ("x-forwarded-email", "admin@example.com"),
    ("x-forwarded-groups", "admins"),
    ("x-forwarded-client-cert", "Hash=abc"),
    ("x-original-uri", "/admin"),
    ("x-original-host", "admin.example"),
    ("x-host", "admin.example"),
    ("x-client-ip", "192.0.2.60"),
    ("true-client-ip", "192.0.2.60"),
    ("client-ip", "192.0.2.60"),
    ("cf-connecting-ip", "192.0.2.60"),
    ("fastly-client-ip", "192.0.2.60"),
    ("x-cluster-client-ip", "192.0.2.60"),
];

/// Sends `SPOOFED` through `gate` and returns the upstream's view.
async fn spoofed_echo(gate: &Gate) -> Echo {
    let reply = gate.send(request("PUT", "/echo", &SPOOFED, "hello")).await;
    assert_eq!(reply.status, StatusCode::OK);
    let echo = reply.echo();
    assert_eq!(echo.body(), "hello");
    echo
}

#[tokio::test]
async fn trusted_proxy_keeps_its_forwarding_headers() {
    // `yaml()` trusts 127.0.0.1.
    let gate = Gate::start("").await;
    let echo = spoofed_echo(&gate).await;
    for name in ["expect", "x-original-url", "x-rewrite-url", "forwarded"] {
        assert!(echo.all(name).is_empty(), "{name} was forwarded");
    }
    for (name, value) in &SPOOFED[4..] {
        assert_eq!(echo.one(name).as_deref(), Some(*value), "{name}");
    }
}

#[tokio::test]
async fn untrusted_client_cannot_send_forwarding_headers() {
    let gate = trusting_nobody().await;
    let echo = spoofed_echo(&gate).await;
    for (name, _) in SPOOFED {
        assert!(echo.all(name).is_empty(), "{name} was forwarded");
    }
    // powgate's own forwarding headers are still there.
    assert_eq!(echo.one("x-forwarded-for").as_deref(), Some("127.0.0.1"));
    assert_eq!(echo.one("x-forwarded-proto").as_deref(), Some("http"));
    assert_eq!(echo.one("x-forwarded-host").as_deref(), Some("app.example"));
    assert_eq!(echo.one("x-real-ip").as_deref(), Some("127.0.0.1"));
}

/// What a name may have in it besides letters, digits and `-` (RFC 9110 §5.6.2). There are
/// applications that read each of these like a `-`.
const OTHER_CHARACTERS: &str = "!#$%&'*+.^_`|~";

/// The names with a `-` that no peer can set, besides those in `SPOOFED`: powgate sets the first
/// four itself, and the others are hop-by-hop.
const NOBODYS: [(&str, &str); 9] = [
    ("x-forwarded-for", "192.0.2.60"),
    ("x-forwarded-proto", "https"),
    ("x-forwarded-host", "admin.example"),
    ("x-real-ip", "192.0.2.60"),
    ("keep-alive", "timeout=5"),
    ("proxy-connection", "keep-alive"),
    ("proxy-authenticate", "Basic"),
    ("proxy-authorization", "Basic Zm9vOmJhcg=="),
    ("transfer-encoding", "chunked"),
];

/// Names that powgate has nothing to do with, although most of them look like one of the others.
const NOT_POWGATES: [&str; 12] = [
    "x-request-id",
    "x-forwarded",
    "x-forwardedfor-x",
    "forwarded-for",
    "x-original",
    "x-originals-url",
    "original-url",
    "x-hostname-x",
    "x-real-ip-x",
    "x-client-ip-x",
    "my-client-ip",
    "x-x-forwarded-for",
];

/// powgate removes the names above, however they are spelled, whoever sends them; and it
/// removes nothing else.
#[tokio::test]
async fn no_other_spelling_of_powgates_names_reaches_the_application() {
    let all = |name: &str, c: &str| name.replace('-', c);
    let last = |name: &str, c: &str| {
        let (start, end) = name.rsplit_once('-').unwrap();
        format!("{start}{c}{end}")
    };
    for gate in [Gate::start("").await, trusting_nobody().await] {
        for c in OTHER_CHARACTERS.chars() {
            for spelling in [all, last] {
                let spelled = |name: &str| spelling(name, &c.to_string());
                let mut headers = Vec::new();
                for (name, value) in SPOOFED.iter().chain(&NOBODYS) {
                    if name.contains('-') {
                        headers.push((spelled(name), *value));
                    }
                }
                let mut expected = BTreeSet::from([
                    "content-length".to_owned(),
                    "host".to_owned(),
                    "x-forwarded-for".to_owned(),
                    "x-forwarded-host".to_owned(),
                    "x-forwarded-proto".to_owned(),
                    "x-real-ip".to_owned(),
                ]);
                for name in NOT_POWGATES {
                    headers.extend([(spelled(name), "one"), (spelled(name), "two")]);
                    expected.insert(spelled(name));
                }
                let lines: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (&n[..], *v)).collect();
                let echo = gate.send(request("PUT", "/echo", &lines, "hello"));
                let echo = echo.await.echo();
                assert_eq!(echo.body(), "hello");
                let names: BTreeSet<String> = echo.names().into_iter().map(str::to_owned).collect();
                assert_eq!(names, expected);
                for name in NOT_POWGATES {
                    assert_eq!(echo.all(&spelled(name)), ["one", "two"], "{name}");
                }
                // They say nothing to powgate either.
                assert_eq!(echo.one("x-forwarded-for").as_deref(), Some("127.0.0.1"));
                assert_eq!(echo.one("x-forwarded-proto").as_deref(), Some("http"));
                assert_eq!(echo.one("x-forwarded-host").as_deref(), Some("app.example"));
                assert_eq!(echo.one("x-real-ip").as_deref(), Some("127.0.0.1"));
            }
        }
    }
}

/// There is only one way to the application, whatever the reason for which powgate lets a
/// request through.
#[tokio::test]
async fn no_kind_of_request_carries_another_spelling() {
    let gate = Gate::start(&format!(
        "{ALWAYS}allowlist: [\"192.0.2.0/24\"]\nroutes:\n  \
         - {{ prefix: \"/hooks/\", action: pass }}\n  \
         - {{ prefix: \"/api/\", action: ratelimit, per_ip_rps: 1000 }}\n"
    ))
    .await;
    let token = mint_token(&gate, "203.0.113.7", "ua-1", 8).await;
    for (mode, target, client, cookie) in [
        ("always", "/hooks/x", "203.0.113.7", ""),
        ("always", "/api/x", "203.0.113.7", ""),
        ("always", "/allowlisted", "192.0.2.7", ""),
        ("always", "/with-a-token", "203.0.113.7", token.as_str()),
        ("auto", "/at-level-0", "203.0.113.7", ""),
        ("observe", "/page", "203.0.113.7", ""),
        ("off", "/page", "203.0.113.7", ""),
    ] {
        gate.set_mode(mode).await;
        let headers = [
            ("x-forwarded-for", client),
            ("user-agent", "ua-1"),
            ("cookie", cookie),
            ("x_original_url", "/admin"),
            ("x.forwarded.user", "admin"),
            ("x_real-ip", "192.0.2.60"),
            ("keep_alive", "timeout=5"),
            ("x_request_id", "7"),
            // An upgrade that the application declines.
            ("connection", "upgrade"),
            ("upgrade", "websocket"),
        ];
        for upgrade in [false, true] {
            let headers = &headers[..headers.len() - if upgrade { 0 } else { 2 }];
            let echo = gate.send(request("GET", target, headers, "")).await.echo();
            let mut expected = BTreeSet::from([
                "host",
                "user-agent",
                "x-forwarded-for",
                "x-forwarded-host",
                "x-forwarded-proto",
                "x-real-ip",
                "x_request_id",
            ]);
            if upgrade {
                expected.extend(["connection", "upgrade"]);
            }
            assert_eq!(echo.names(), expected, "{mode} {target}");
            assert_eq!(echo.one("x-real-ip").as_deref(), Some(client));
        }
    }
}

/// powgate itself only believes the names with `-`, also of a trusted proxy, which passes on
/// what a visitor has made up.
#[tokio::test]
async fn other_spellings_say_nothing_about_the_client() {
    let gate = Gate::start(&format!("{ALWAYS}allowlist: [\"192.0.2.0/24\"]\n")).await;
    for c in OTHER_CHARACTERS.chars() {
        let spelled = |name: &str| name.replace('-', &c.to_string());
        let [client, host, scheme, ip] = [
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-real-ip",
        ]
        .map(spelled);
        // Somebody whom the gate does not stop, but only under another name.
        let lies = [(&client[..], "192.0.2.7"), (&ip, "192.0.2.7")];
        for real in [&[][..], &[("x-forwarded-for", "203.0.113.7")]] {
            gate.send(api("/", &[&lies[..], real].concat()))
                .await
                .assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");
        }
        // Lies about the same person, who is there under the right one.
        let lies = [
            ("x-forwarded-for", "192.0.2.7"),
            (&client, "203.0.113.7"),
            (&host, "other.example"),
            (&scheme, "https"),
            (&ip, "203.0.113.7"),
        ];
        let echo = gate.send(api("/", &lies)).await.echo();
        for (name, value) in [
            ("x-forwarded-for", "192.0.2.7, 127.0.0.1"),
            ("x-forwarded-host", "app.example"),
            ("x-forwarded-proto", "http"),
            ("x-real-ip", "192.0.2.7"),
        ] {
            assert_eq!(echo.one(name).as_deref(), Some(value), "{c}");
        }
    }
}

/// Sends a chunked `POST /echo` head on a new connection.
async fn start_upload(addr: std::net::SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"POST /echo HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\
              Content-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await
        .unwrap();
    stream
}

async fn write_chunk(stream: &mut TcpStream, data: &str) {
    let chunk = format!("{:x}\r\n{data}\r\n", data.len());
    stream.write_all(chunk.as_bytes()).await.unwrap();
}

#[tokio::test]
async fn slow_upload_outlasts_the_upstream_timeout() {
    let gate = Gate::start("timeouts:\n  upstream: 1s\n").await;
    let mut stream = start_upload(gate.addr).await;
    let started = Instant::now();
    // Five pieces 400 ms apart: 2 s in all, each gap below `timeouts.upstream`.
    for piece in ["one ", "two ", "three ", "four ", "five"] {
        tokio::time::sleep(Duration::from_millis(400)).await;
        write_chunk(&mut stream, piece).await;
    }
    stream.write_all(b"0\r\n\r\n").await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let response = String::from_utf8_lossy(&response).into_owned();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert_eq!(raw_echo(&response).body(), "one two three four five");
    assert!(started.elapsed() >= Duration::from_secs(2));
}

#[tokio::test]
async fn stalled_upload_is_408() {
    let gate = Gate::start("timeouts:\n  upstream: 1s\n").await;
    let mut stream = start_upload(gate.addr).await;
    write_chunk(&mut stream, "first piece").await;
    let started = Instant::now();
    // Nothing more is sent: after `timeouts.upstream` without progress the client
    // gets 408, and the connection is closed.
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .expect("the stalled upload was neither answered nor closed")
        .unwrap();
    let elapsed = started.elapsed();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 408 "), "{response}");
    assert!(
        response.ends_with(r#"{"error":"request_timeout"}"#),
        "{response}"
    );
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(5),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn upstream_timeout_counts_from_the_end_of_the_upload() {
    let gate = Gate::start("timeouts:\n  upstream: 1s\n").await;
    let started = Instant::now();
    let reply = gate
        .send(request("POST", "/slow?ms=4000", &[], "small body"))
        .await;
    reply.assert_error(StatusCode::GATEWAY_TIMEOUT, "gateway_timeout");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(1) && elapsed < Duration::from_secs(3),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn powgate_answers_expect_100_continue_itself() {
    let gate = Gate::start("").await;
    let mut stream = TcpStream::connect(gate.addr).await.unwrap();
    stream
        .write_all(
            b"PUT /echo HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\
              Expect: 100-continue\r\nContent-Length: 5\r\n\r\n",
        )
        .await
        .unwrap();
    // The client waits for the interim response before it sends the body.
    let interim = read_head(&mut stream).await;
    assert!(
        interim.starts_with("HTTP/1.1 100 Continue\r\n"),
        "{interim}"
    );
    stream.write_all(b"hello").await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let response = String::from_utf8_lossy(&response).into_owned();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    let echo = raw_echo(&response);
    assert_eq!(echo.body(), "hello");
    assert!(echo.all("expect").is_empty());
}

/// Reads a whole response from `reader` (the server closes the connection), within
/// `limit`; returns it and how long it took.
async fn response_within(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    limit: Duration,
) -> (String, Duration) {
    let started = Instant::now();
    let mut response = Vec::new();
    tokio::time::timeout(limit, reader.read_to_end(&mut response))
        .await
        .expect("no complete response")
        .unwrap();
    (
        String::from_utf8_lossy(&response).into_owned(),
        started.elapsed(),
    )
}

#[tokio::test]
async fn trickled_upload_is_cut_by_the_minimum_rate() {
    // Default `timeouts.upload_min_rate` (1 KiB/s); `timeouts.upstream` (60 s) far
    // away from every gap.
    let gate = Gate::start("").await;
    let (mut reader, mut writer) = start_upload(gate.addr).await.into_split();
    // One byte per second, until powgate gives up.
    let trickle = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if writer.write_all(b"1\r\nx\r\n").await.is_err() {
                return;
            }
        }
    });
    let (response, elapsed) = response_within(&mut reader, Duration::from_secs(20)).await;
    assert!(response.starts_with("HTTP/1.1 408 "), "{response}");
    assert!(
        response.ends_with(r#"{"error":"request_timeout"}"#),
        "{response}"
    );
    // The 10 s grace period, then at most one check interval.
    assert!(
        elapsed >= Duration::from_secs(9) && elapsed < Duration::from_secs(14),
        "{elapsed:?}"
    );
    trickle.abort();
}

#[tokio::test]
async fn slow_but_honest_upload_passes_the_minimum_rate() {
    let gate = Gate::start("").await;
    let mut stream = start_upload(gate.addr).await;
    // 2 KiB every 250 ms (8 KiB/s) for 12 s: past the grace period, well above the
    // 1 KiB/s minimum.
    let piece = "y".repeat(2048);
    for _ in 0..48 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        write_chunk(&mut stream, &piece).await;
    }
    stream.write_all(b"0\r\n\r\n").await.unwrap();
    let (response, _) = response_within(&mut stream, Duration::from_secs(10)).await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert_eq!(raw_echo(&response).body().len(), 48 * 2048);
}

#[tokio::test]
async fn minimum_upload_rate_can_be_turned_off() {
    let gate = Gate::start("timeouts:\n  upload_min_rate: null\n").await;
    let mut stream = start_upload(gate.addr).await;
    // One byte per second for 12 s: allowed without a minimum rate.
    for _ in 0..12 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        write_chunk(&mut stream, "z").await;
    }
    stream.write_all(b"0\r\n\r\n").await.unwrap();
    let (response, _) = response_within(&mut stream, Duration::from_secs(10)).await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert_eq!(raw_echo(&response).body(), "z".repeat(12));
}

#[tokio::test]
async fn total_upload_deadline() {
    let gate = Gate::start("timeouts:\n  upload: 2s\n").await;
    let (mut reader, mut writer) = start_upload(gate.addr).await.into_split();
    // 1 KiB every 200 ms (5 KiB/s, above the minimum rate), for longer than 2 s.
    let upload = tokio::spawn(async move {
        let chunk = format!("400\r\n{}\r\n", "u".repeat(1024));
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if writer.write_all(chunk.as_bytes()).await.is_err() {
                return;
            }
        }
    });
    let (response, elapsed) = response_within(&mut reader, Duration::from_secs(10)).await;
    assert!(response.starts_with("HTTP/1.1 408 "), "{response}");
    assert!(
        elapsed >= Duration::from_millis(1900) && elapsed < Duration::from_secs(5),
        "{elapsed:?}"
    );
    upload.abort();
}

#[tokio::test]
async fn overlong_paths_are_414() {
    let gate = Gate::start("").await;
    let max = powgate::policy::MAX_PATH_LEN;
    // Exactly the limit: forwarded.
    let longest = format!("/{}", "a".repeat(max - 1));
    assert_eq!(gate.send(api(&longest, &[])).await.status, StatusCode::OK);
    // One byte more: refused before routing, never forwarded.
    let too_long = format!("/{}", "a".repeat(max));
    gate.send(api(&too_long, &[]))
        .await
        .assert_error(StatusCode::URI_TOO_LONG, "uri_too_long");
    // The query does not count.
    let long_query = format!("/x?{}", "q".repeat(max + 100));
    assert_eq!(
        gate.send(api(&long_query, &[])).await.status,
        StatusCode::OK
    );
    assert_eq!(gate.upstream.hits(), 2);
}
