//! Connection handling: `timeouts.header_read`, `timeouts.idle`, graceful shutdown.

use std::io::ErrorKind;
use std::time::{Duration, Instant};

use http::StatusCode;
use http_body_util::BodyExt as _;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpSocket, TcpStream};

use crate::support::{
    AT_ONCE, Gate, HOST, METRICS, api, assert_nobody_listens, read_head, request, send,
    time_until_closed,
};

/// They are so far apart that it is clear which one has closed a connection.
const TIMEOUTS: &str = "timeouts:\n  header_read: 1s\n  idle: 5s\n";

/// Asserts that powgate closes `stream`, which was opened after `began`, after `header_read`.
async fn assert_cut_after_header_read(mut stream: TcpStream, began: Instant) {
    time_until_closed(&mut stream).await;
    let elapsed = began.elapsed();
    assert!(
        elapsed >= Duration::from_secs(1) && elapsed < Duration::from_secs(5),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn stalled_request_head_is_cut_after_header_read() {
    let gate = Gate::start(TIMEOUTS).await;
    let began = Instant::now();
    let mut stream = TcpStream::connect(gate.addr).await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: app.example\r\n")
        .await
        .unwrap();
    assert_cut_after_header_read(stream, began).await;
}

#[tokio::test]
async fn silent_new_connection_is_cut_after_header_read() {
    let gate = Gate::start(TIMEOUTS).await;
    let began = Instant::now();
    let stream = TcpStream::connect(gate.addr).await.unwrap();
    assert_cut_after_header_read(stream, began).await;
}

#[tokio::test]
async fn idle_keep_alive_connection_lives_until_idle() {
    let gate = Gate::start(TIMEOUTS).await;
    let stream = TcpStream::connect(gate.addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let connection = tokio::spawn(connection);

    let response = sender.send_request(api("/", &[])).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap();

    // Idle for twice `header_read`: the connection is still usable.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let began = Instant::now();
    let response = sender.send_request(api("/", &[])).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap();

    // Then powgate closes it after `idle`, which begins with that answer, and not after the
    // five minutes that are the default.
    tokio::time::timeout(Duration::from_secs(10), connection)
        .await
        .expect("the idle connection stayed open")
        .unwrap()
        .unwrap();
    let elapsed = began.elapsed();
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
}

#[tokio::test]
async fn slow_upstream_response_is_not_cut_by_connection_timeouts() {
    // A request in flight has no connection deadline; only `timeouts.upstream`.
    let gate = Gate::start(TIMEOUTS).await;
    let reply = gate.send(api("/slow?ms=2000", &[])).await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[tokio::test]
async fn shutdown_lets_requests_in_flight_finish() {
    let mut gate = Gate::start("").await;
    let addr = gate.addr;
    // Its response is complete when the test says so.
    let in_flight = tokio::spawn(send(addr, api("/sse", &[])));
    while gate.upstream.hits() == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Idle keep-alive connections are closed at once.
    let mut idle = Vec::new();
    for (listener, request) in [
        (
            addr,
            "GET /.powgate/favicon.svg HTTP/1.1\r\nHost: app.example\r\n\r\n",
        ),
        (
            gate.admin,
            "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ),
    ] {
        let mut stream = TcpStream::connect(listener).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buffer = vec![0u8; 4096];
        let n = stream.read(&mut buffer).await.unwrap();
        assert!(n > 0);
        idle.push(stream);
    }

    let server = gate.begin_shutdown();
    for stream in &mut idle {
        let closed = time_until_closed(stream).await;
        assert!(closed < AT_ONCE, "{closed:?}");
    }

    // The request in flight still gets the rest of its response, a second later, and that is all
    // that powgate has waited for.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!server.is_finished(), "powgate did not wait");
    gate.upstream.release_sse.notify_one();
    let reply = in_flight.await.unwrap();
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.text(), "data: first\n\ndata: second\n\n");
    tokio::time::timeout(AT_ONCE, server)
        .await
        .expect("powgate waits for nothing")
        .unwrap()
        .unwrap();

    for stream in &idle {
        assert_nobody_listens(stream).await;
    }
}

/// As soon as shutdown begins, nobody can connect any more, although powgate still waits for a
/// request. The check and the metrics listener have accept loops of their own, which have to
/// hear of it.
#[tokio::test]
async fn shutdown_closes_every_listener_at_once() {
    let mut gate = Gate::start_beside("nginx", METRICS).await;
    // A connection to every listener, whose end here stays open, keeps the port taken, as in
    // `assert_nobody_listens`. For that, powgate has to have accepted it, which an answer
    // shows. It changes nothing else: it is idle, and powgate closes it when shutdown begins
    // or, on the metrics listener, already after that answer.
    let mut held = Vec::new();
    for (listener, addr) in [
        ("listen", gate.addr),
        ("forward_auth.listen", gate.check.unwrap()),
        ("admin_listen", gate.admin),
        ("metrics_listen", gate.metrics.unwrap()),
    ] {
        let mut connection = TcpStream::connect(addr).await.unwrap();
        let request = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";
        connection.write_all(request).await.unwrap();
        read_head(&mut connection).await;
        held.push((listener, addr, connection));
    }
    // powgate waits up to 10 s for the body of a submission.
    let mut submission = TcpStream::connect(gate.addr).await.unwrap();
    let head = format!(
        "POST /.powgate/verify HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/json\r\n\
         Content-Length: 2\r\n\r\n"
    );
    submission.write_all(head.as_bytes()).await.unwrap();
    gate.status_when("powgate waits for the body", |status| {
        status["connections"]["requests_in_flight"] == 1
    })
    .await;

    let server = gate.begin_shutdown();
    // It takes a second to try that often. Counting tries instead of seconds gives powgate, which
    // shares this thread, its turns on a machine that is busy with something else.
    let mut tries = 0;
    for (listener, addr, _) in &held {
        while TcpStream::connect(addr).await.is_ok() {
            tries += 1;
            assert!(tries < 100, "{listener} is still open");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The port was taken all the time, so no parallel test has answered or will.
        let error = TcpSocket::new_v4().unwrap().bind(*addr).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AddrInUse, "{listener}");
    }
    assert!(
        !server.is_finished(),
        "powgate did not wait for the submission"
    );

    // Which still gets its answer.
    submission.write_all(b"{}").await.unwrap();
    let head = read_head(&mut submission).await;
    assert!(head.starts_with("HTTP/1.1 400 "), "{head}");
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn shutdown_closes_upgraded_connections() {
    let mut gate = Gate::start("").await;
    let mut stream = TcpStream::connect(gate.addr).await.unwrap();
    stream
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: app.example\r\nConnection: Upgrade\r\n\
              Upgrade: websocket\r\n\r\n",
        )
        .await
        .unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");

    let server = gate.begin_shutdown();
    let closed = time_until_closed(&mut stream).await;
    assert!(closed < AT_ONCE, "{closed:?}");
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn http_1_0_clients_are_served() {
    let gate = Gate::start("").await;
    let response =
        crate::support::raw(gate.addr, b"GET /old HTTP/1.0\r\nHost: app.example\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.0 200 "), "{response}");
    let reply = gate.send(request("GET", "/new", &[], "")).await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[tokio::test]
async fn request_heads_are_limited_to_64_kib() {
    let gate = Gate::start("").await;
    // A complete head of about 60 KB is served.
    let big = "a".repeat(60_000);
    let reply = gate
        .send(request("GET", "/", &[("x-big", big.as_str())], ""))
        .await;
    assert_eq!(reply.status, StatusCode::OK);

    // 64 KiB without the end of the head: 431. Exactly 65 536 bytes, so that
    // powgate has read everything when it answers (unread bytes would turn its
    // close into a reset that can discard the response). Complete heads over the
    // limit are refused the same way (`max_header_size`).
    let start = format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nX-Big: ",
        crate::support::HOST
    );
    let mut head = start.into_bytes();
    head.resize(64 * 1024, b'a');
    let response = crate::support::raw(gate.addr, &head).await;
    assert!(response.starts_with("HTTP/1.1 431 "), "{response}");
}
