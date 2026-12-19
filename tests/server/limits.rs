//! Resource bounds: `limits.max_connections`, `timeouts.write_stall`, the tunnel
//! caps, `timeouts.tunnel_idle` and `limits.per_block_in_flight`.

use std::time::{Duration, Instant};

use http::StatusCode;
use http_body_util::BodyExt as _;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpSocket, TcpStream};

use crate::support::{
    Gate, api, echo_through, navigation, open_tunnel, request, send, time_until_closed,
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
