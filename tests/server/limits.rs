//! Resource bounds: `limits.max_connections`, `timeouts.write_stall`, the tunnel
//! caps, `timeouts.tunnel_idle` and `limits.per_block_in_flight`.

use std::time::{Duration, Instant};

use http::StatusCode;
use http_body_util::BodyExt as _;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpSocket, TcpStream};

use crate::support::{
    ALWAYS, Gate, HOST, Reply, api, echo_through, mint_token, navigation, open_tunnel, read_head,
    request, send, solution, time_until_closed, verify_request,
};

/// Polls `condition` every 50 ms; panics after `limit`.
async fn eventually(limit: Duration, what: &str, mut condition: impl FnMut() -> bool) -> Duration {
    let started = Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < limit,
            "{what}: still not true after {limit:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    started.elapsed()
}

#[tokio::test]
async fn connection_cap_holds_new_connections_back() {
    let gate = Gate::start("limits:\n  max_connections: 2\n").await;
    // Nothing is open yet (the accept loop's reserved place does not count).
    assert_eq!(gate.status().await["connections"]["open"], 0);
    // Two silent connections take both places (until `header_read`, 10 s).
    let first = TcpStream::connect(gate.addr).await.unwrap();
    let _second = TcpStream::connect(gate.addr).await.unwrap();

    // A third one gets through the kernel's accept queue but is not served.
    let mut third = TcpStream::connect(gate.addr).await.unwrap();
    third
        .write_all(
            b"GET /.powgate/favicon.svg HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut byte = [0u8; 1];
    let early = tokio::time::timeout(Duration::from_millis(800), third.read(&mut byte)).await;
    assert!(early.is_err(), "a connection beyond the cap was served");

    // The admin listener is not counted.
    let status = gate.status().await;
    assert_eq!(status["connections"]["open"], 2, "{status}");
    assert_eq!(status["connections"]["max"], 2, "{status}");

    // A place frees up: the waiting connection is served.
    drop(first);
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), third.read_to_end(&mut response))
        .await
        .expect("the waiting connection was not served")
        .unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
}

/// A connection with a small receive buffer, so that a reader that stops is
/// noticed quickly.
async fn small_window_connection(addr: std::net::SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.connect(addr).await.unwrap()
}

#[tokio::test]
async fn write_stall_cuts_a_client_that_stops_reading() {
    let gate = Gate::start("timeouts:\n  write_stall: 1s\n").await;
    let mut stream = small_window_connection(gate.addr).await;
    stream
        .write_all(b"GET /big?mb=64 HTTP/1.1\r\nHost: app.example\r\n\r\n")
        .await
        .unwrap();
    let started = Instant::now();
    let mut buffer = vec![0u8; 4096];
    assert!(stream.read(&mut buffer).await.unwrap() > 0);
    eventually(Duration::from_secs(5), "upstream stream started", || {
        gate.upstream.big_streams() == 1
    })
    .await;

    // The client stops reading: powgate gives up after `write_stall` and drops the
    // upstream response, which ends the upstream's stream.
    eventually(Duration::from_secs(10), "upstream stream dropped", || {
        gate.upstream.big_streams() == 0
    })
    .await;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(1),
        "cut too early: {elapsed:?}"
    );

    // The client finds the connection closed after what was already buffered.
    let mut received = 0;
    loop {
        match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buffer))
            .await
            .expect("the connection stayed open")
        {
            Ok(0) | Err(_) => break,
            Ok(n) => received += n,
        }
    }
    assert!(received < 16 * 1024 * 1024, "{received} bytes arrived");
}

#[tokio::test]
async fn slow_but_steady_reader_is_not_cut() {
    let gate = Gate::start("timeouts:\n  write_stall: 1s\n").await;
    let mut stream = small_window_connection(gate.addr).await;
    stream
        .write_all(b"GET /big?mb=1 HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    // 1 MiB read in 64 KiB pieces with a pause after each: well over `write_stall`
    // in total, but every write moves within it.
    let mut received = 0;
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        if n == 0 {
            break;
        }
        received += n;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(received > 1024 * 1024, "only {received} bytes");
}

#[tokio::test]
async fn sparse_event_stream_survives_write_stall() {
    // One event every 2 s for 6 s, with `write_stall: 1s`.
    let gate = Gate::start("timeouts:\n  write_stall: 1s\n").await;
    let stream = TcpStream::connect(gate.addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let started = Instant::now();
    let response = sender
        .send_request(request("GET", "/ticks?n=4&ms=2000", &[], ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = tokio::time::timeout(Duration::from_secs(20), response.into_body().collect())
        .await
        .expect("the stream did not end")
        .expect("the stream was cut")
        .to_bytes();
    assert_eq!(
        &body[..],
        b"data: tick 0\n\ndata: tick 1\n\ndata: tick 2\n\ndata: tick 3\n\n"
    );
    assert!(started.elapsed() >= Duration::from_secs(6));
}

/// An upgrade request that powgate refuses.
async fn refused_upgrade(gate: &Gate, xff: &str) {
    let reply = gate
        .send(request(
            "GET",
            "/ws",
            &[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("x-forwarded-for", xff),
            ],
            "",
        ))
        .await;
    reply.assert_error(StatusCode::SERVICE_UNAVAILABLE, "too_many_tunnels");
    assert_eq!(reply.header("retry-after"), "30");
}

#[tokio::test]
async fn tunnel_caps() {
    let gate = Gate::start("limits:\n  max_tunnels: 2\n  per_block_tunnels: 1\n").await;
    let mut a = open_tunnel(gate.addr, "203.0.113.1").await;
    // Same /24: over `per_block_tunnels`.
    refused_upgrade(&gate, "203.0.113.2").await;
    let mut b = open_tunnel(gate.addr, "198.51.100.1").await;
    // A third block: over `max_tunnels`.
    refused_upgrade(&gate, "192.0.2.1").await;
    // Refused upgrades never reach the upstream.
    assert_eq!(gate.upstream.upgrades(), 2);
    assert_eq!(gate.status().await["connections"]["tunnels"], 2);
    echo_through(&mut a, b"a").await;
    echo_through(&mut b, b"b").await;

    // Closing a tunnel frees both of its places.
    drop(a);
    let admin = gate.admin;
    let mut freed = false;
    for _ in 0..100 {
        let status = crate::support::send(
            admin,
            request("GET", "/status", &[("host", "localhost")], ""),
        )
        .await
        .json();
        if status["connections"]["tunnels"] == 1 {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(freed, "the closed tunnel kept its place");
    let mut c = open_tunnel(gate.addr, "203.0.113.2").await;
    echo_through(&mut c, b"c").await;
}

#[tokio::test]
async fn idle_tunnel_is_closed() {
    let gate = Gate::start("timeouts:\n  tunnel_idle: 1s\n").await;
    let mut tunnel = open_tunnel(gate.addr, "203.0.113.1").await;
    // Traffic every 400 ms for 2 s keeps it open.
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        echo_through(&mut tunnel, b"ping").await;
    }
    // Then silence: closed about 1 s later.
    let closed = time_until_closed(&mut tunnel).await;
    assert!(
        closed >= Duration::from_millis(800) && closed < Duration::from_secs(4),
        "{closed:?}"
    );
    let status = gate.status().await;
    assert_eq!(status["connections"]["tunnels"], 0, "{status}");
}

#[tokio::test]
async fn per_block_in_flight_cap() {
    let gate = Gate::start("limits:\n  per_block_in_flight: 2\n").await;
    let slow = |xff: &'static str| {
        tokio::spawn(send(
            gate.addr,
            api("/slow?ms=1500", &[("x-forwarded-for", xff)]),
        ))
    };
    let first = slow("203.0.113.1");
    let second = slow("203.0.113.2");
    eventually(Duration::from_secs(5), "two requests in flight", || {
        gate.upstream.hits() == 2
    })
    .await;

    // A third request of the same /24 is refused at once, a navigation with the
    // blocked page.
    let reply = gate
        .send(api("/", &[("x-forwarded-for", "203.0.113.3")]))
        .await;
    reply.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert_eq!(reply.header("retry-after"), "1");
    let reply = gate
        .send(navigation("/", &[("x-forwarded-for", "203.0.113.3")]))
        .await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(reply.text().contains(r#"data-reason="rate_limited""#));
    let status = gate.status().await;
    assert_eq!(status["connections"]["requests_in_flight"], 2, "{status}");
    assert_eq!(status["connections"]["blocks_in_flight"], 1, "{status}");

    // Another block is not affected, and reserved paths are not forwarded.
    let other = gate
        .send(api("/", &[("x-forwarded-for", "198.51.100.1")]))
        .await;
    assert_eq!(other.status, StatusCode::OK);
    let asset = gate
        .send(request(
            "GET",
            "/.powgate/favicon.svg",
            &[("x-forwarded-for", "203.0.113.3")],
            "",
        ))
        .await;
    assert_eq!(asset.status, StatusCode::OK);

    // When the slow responses are complete, the block's places are free again.
    assert_eq!(first.await.unwrap().status, StatusCode::OK);
    assert_eq!(second.await.unwrap().status, StatusCode::OK);
    let reply = gate
        .send(api("/", &[("x-forwarded-for", "203.0.113.3")]))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[tokio::test]
async fn ipv6_clients_share_places_per_48() {
    let gate = Gate::start("limits:\n  per_block_in_flight: 2\n").await;
    let slow = |xff: &'static str| {
        tokio::spawn(send(
            gate.addr,
            api("/slow?ms=1500", &[("x-forwarded-for", xff)]),
        ))
    };
    // Two /64s of 2001:db8:1::/48 take both places of that /48 ...
    let first = slow("2001:db8:1:1::1");
    let second = slow("2001:db8:1:2::1");
    eventually(Duration::from_secs(5), "two requests in flight", || {
        gate.upstream.hits() == 2
    })
    .await;
    // ... so a third /64 of it is refused,
    gate.send(api("/", &[("x-forwarded-for", "2001:db8:1:3::1")]))
        .await
        .assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    // while another /48 is not affected.
    let other = gate
        .send(api("/", &[("x-forwarded-for", "2001:db8:2:1::1")]))
        .await;
    assert_eq!(other.status, StatusCode::OK);
    let status = gate.status().await;
    assert_eq!(status["connections"]["blocks_in_flight"], 1, "{status}");
    assert_eq!(first.await.unwrap().status, StatusCode::OK);
    assert_eq!(second.await.unwrap().status, StatusCode::OK);
}

#[tokio::test]
async fn ipv6_concurrency_prefix_is_configurable() {
    let gate =
        Gate::start("limits:\n  per_block_in_flight: 1\n  ipv6_concurrency_prefix: 64\n").await;
    let first = tokio::spawn(send(
        gate.addr,
        api("/slow?ms=1500", &[("x-forwarded-for", "2001:db8:1:1::1")]),
    ));
    eventually(Duration::from_secs(5), "one request in flight", || {
        gate.upstream.hits() == 1
    })
    .await;
    // Grouped per /64: another /64 of the same /48 has its own place ...
    let other = gate
        .send(api("/", &[("x-forwarded-for", "2001:db8:1:2::1")]))
        .await;
    assert_eq!(other.status, StatusCode::OK);
    // ... and the same /64 does not.
    gate.send(api("/", &[("x-forwarded-for", "2001:db8:1:1::2")]))
        .await
        .assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert_eq!(first.await.unwrap().status, StatusCode::OK);
}

#[tokio::test]
async fn ipv6_tunnels_share_places_per_48() {
    let gate = Gate::start("limits:\n  per_block_tunnels: 1\n").await;
    let mut a = open_tunnel(gate.addr, "2001:db8:1:1::1").await;
    // Another /64 of the same /48.
    refused_upgrade(&gate, "2001:db8:1:2::1").await;
    // Another /48.
    let mut b = open_tunnel(gate.addr, "2001:db8:2:1::1").await;
    echo_through(&mut a, b"a").await;
    echo_through(&mut b, b"b").await;
    assert_eq!(gate.upstream.upgrades(), 2);
}

/// A request of the client `xff` with a body of 3 bytes, of which only the first arrives.
async fn slow_body(gate: &Gate, line: &str, xff: &str) -> TcpStream {
    let mut stream = TcpStream::connect(gate.addr).await.unwrap();
    let request = format!(
        "{line} HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: {xff}\r\n\
         Content-Type: application/json\r\nContent-Length: 3\r\n\r\n{{"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    stream
}

const SUBMIT: &str = "POST /.powgate/verify";

/// Submits an empty object: `400` if the submission gets a place.
async fn submit(gate: &Gate, xff: &str) -> Reply {
    let headers = [("x-forwarded-for", xff)];
    gate.send(verify_request(&headers, "{}")).await
}

async fn wait_in_flight(gate: &Gate, requests: u64, groups: u64) {
    gate.status_when("the requests in flight", |status| {
        let connections = &status["connections"];
        connections["requests_in_flight"] == requests && connections["blocks_in_flight"] == groups
    })
    .await;
}

fn assert_no_place(reply: &Reply) {
    reply.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert_eq!(reply.header("retry-after"), "1");
}

#[tokio::test]
async fn slow_submissions_take_only_the_places_of_their_group() {
    // Three clients of one group, and one of another: IPv4 blocks, and the /64s of a /48.
    for [first, second, third, other] in [
        ["203.0.113.1", "203.0.113.2", "203.0.113.3", "198.51.100.7"],
        [
            "2001:db8:1:1::1",
            "2001:db8:1:2::1",
            "2001:db8:1:3::1",
            "2001:db8:2:1::1",
        ],
    ] {
        let gate = Gate::start(&format!("{ALWAYS}limits:\n  per_block_in_flight: 2\n")).await;
        let _slow = [
            slow_body(&gate, SUBMIT, first).await,
            slow_body(&gate, SUBMIT, second).await,
        ];
        wait_in_flight(&gate, 2, 1).await;

        // Refused before its body arrives, and without its connection: that is the point.
        let mut refused = slow_body(&gate, SUBMIT, third).await;
        let head = read_head(&mut refused).await;
        assert!(head.starts_with("HTTP/1.1 429 "), "{head}");
        let closed = time_until_closed(&mut refused).await;
        assert!(closed < Duration::from_secs(2), "{closed:?}");
        // JSON also for what looks like a navigation.
        let navigation_like = [
            ("x-forwarded-for", third),
            ("accept", "text/html"),
            ("sec-fetch-mode", "navigate"),
        ];
        assert_no_place(&gate.send(verify_request(&navigation_like, "{}")).await);

        // What reads no body needs no place: the static files, and the gate's refusals.
        let headers = [("x-forwarded-for", third)];
        for (request, status) in [
            (api("/.powgate/challenge.js", &headers), 200),
            (api("/.powgate/verify", &headers), 405),
            (navigation("/", &headers), 503),
        ] {
            assert_eq!(gate.send(request).await.status, status);
        }
        // The other group gets its solution accepted and its page forwarded.
        let cookie = mint_token(&gate, other, "ua-1", 8).await;
        let headers = [
            ("x-forwarded-for", other),
            ("user-agent", "ua-1"),
            ("cookie", cookie.as_str()),
        ];
        assert_eq!(gate.send(api("/", &headers)).await.status, StatusCode::OK);

        wait_in_flight(&gate, 2, 1).await;
        let scrape = gate.scrape().await;
        assert_eq!(scrape.get("powgate_requests_in_flight", &[]), 2.0);
        assert_eq!(
            scrape.counted("powgate_verifications_total", "result"),
            [
                ("ok", 1),
                ("in_flight_limited", 2),
                ("method_not_allowed", 1)
            ]
            .into()
        );
    }
}

#[tokio::test]
async fn submissions_and_forwarded_requests_share_the_places() {
    let gate = Gate::start("limits:\n  per_block_in_flight: 2\n").await;
    let client = "203.0.113.1";
    let headers = [("x-forwarded-for", client)];
    // A forwarded request whose response is complete when the test says so.
    let forwarded = || tokio::spawn(send(gate.addr, api("/sse", &headers)));
    let complete = || gate.upstream.release_sse.notify_one();
    let page = || gate.send(api("/", &headers));

    // One of each: neither kind gets a third place.
    let first = forwarded();
    let submission = slow_body(&gate, SUBMIT, client).await;
    wait_in_flight(&gate, 2, 1).await;
    assert_no_place(&submit(&gate, client).await);
    assert_no_place(&page().await);
    // The place of the forwarded request serves a submission ...
    complete();
    assert_eq!(first.await.unwrap().status, StatusCode::OK);
    wait_in_flight(&gate, 1, 1).await;
    assert_eq!(submit(&gate, client).await.status, StatusCode::BAD_REQUEST);
    // ... and that of the submission a forwarded request.
    let second = forwarded();
    wait_in_flight(&gate, 2, 1).await;
    assert_no_place(&page().await);
    drop(submission);
    wait_in_flight(&gate, 1, 1).await;
    assert_eq!(page().await.status, StatusCode::OK);
    complete();
    assert_eq!(second.await.unwrap().status, StatusCode::OK);
}

/// A submission holds its place until it has ended, however that comes about. Then a
/// visitor of the same group who was refused gets through, with the same solution.
#[tokio::test]
async fn a_place_comes_back_when_the_submission_ends() {
    const LIMITS: &str = "limits:\n  per_block_in_flight: 1\n";
    let (client, visitor) = ("203.0.113.1", "203.0.113.2");
    let headers = [("x-forwarded-for", visitor), ("user-agent", "ua-1")];
    let gate = Gate::start(LIMITS).await;
    let body = solution(&gate, visitor, "ua-1", 8);
    let ask = || gate.send(verify_request(&headers, &body));

    // The body is complete. That the connection stays open does not matter.
    let mut slow = slow_body(&gate, SUBMIT, client).await;
    wait_in_flight(&gate, 1, 1).await;
    assert_no_place(&ask().await);
    slow.write_all(b"}}").await.unwrap();
    let head = read_head(&mut slow).await;
    assert!(head.starts_with("HTTP/1.1 400 "), "{head}");
    wait_in_flight(&gate, 0, 0).await;
    assert_eq!(ask().await.status, StatusCode::NO_CONTENT);

    // The client goes away.
    let slow = slow_body(&gate, SUBMIT, client).await;
    wait_in_flight(&gate, 1, 1).await;
    assert_no_place(&ask().await);
    drop(slow);
    wait_in_flight(&gate, 0, 0).await;
    assert_eq!(ask().await.status, StatusCode::NO_CONTENT);

    // A body that breaks off is a bad one, like the first.
    let scrape = gate.scrape().await;
    assert_eq!(
        scrape.counted("powgate_verifications_total", "result"),
        [("ok", 2), ("bad_request", 2), ("in_flight_limited", 2)].into()
    );

    // The rest of the body does not come in time.
    let gate = Gate::start(&format!("{LIMITS}timeouts:\n  header_read: 1s\n")).await;
    let mut slow = slow_body(&gate, SUBMIT, client).await;
    let closed = time_until_closed(&mut slow).await;
    assert!(
        closed > Duration::from_millis(800) && closed < Duration::from_secs(4),
        "{closed:?}"
    );
    wait_in_flight(&gate, 0, 0).await;
    mint_token(&gate, visitor, "ua-1", 8).await;
}

/// The verify limiter is asked first, as the limiters are for a forwarded request.
#[tokio::test]
async fn a_submission_over_the_rate_limit_is_refused_for_that() {
    let gate = Gate::start("limits:\n  per_block_in_flight: 1\n  verify_per_ip_per_min: 1\n").await;
    let _slow = slow_body(&gate, SUBMIT, "203.0.113.1").await;
    wait_in_flight(&gate, 1, 1).await;
    let reply = submit(&gate, "203.0.113.2").await;
    reply.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    let retry_after: u64 = reply.header("retry-after").parse().unwrap();
    assert!((30..=60).contains(&retry_after), "{retry_after}");
    let scrape = gate.scrape().await;
    assert_eq!(
        scrape.counted("powgate_verifications_total", "result"),
        [("rate_limited", 1)].into()
    );
}

/// Requests that powgate refuses without reading their body take no place in flight. They
/// need none, because they lose their connection at once.
#[tokio::test]
async fn refused_requests_do_not_keep_their_connection() {
    let gate = Gate::start(ALWAYS).await;
    for (line, status) in [
        ("POST /form", 429),
        ("POST /.powgate/challenge.js", 405),
        ("GET /.powgate/challenge.js", 200),
        ("GET /.powgate/verify", 405),
        ("POST /.powgate/nothing", 404),
    ] {
        let mut stream = slow_body(&gate, line, "203.0.113.1").await;
        let head = read_head(&mut stream).await;
        assert!(
            head.starts_with(&format!("HTTP/1.1 {status} ")),
            "{line}: {head}"
        );
        let closed = time_until_closed(&mut stream).await;
        assert!(closed < Duration::from_secs(2), "{line}: {closed:?}");
    }
    wait_in_flight(&gate, 0, 0).await;
}
