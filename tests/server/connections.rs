//! Connection handling: `timeouts.header_read`, `timeouts.idle`, graceful shutdown.

use std::time::{Duration, Instant};

use http::StatusCode;
use http_body_util::BodyExt as _;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::support::{Gate, api, request, send};

const TIMEOUTS: &str = "timeouts:\n  header_read: 1s\n  idle: 3s\n";

/// Waits until the server closes `stream`; returns how long that took.
async fn time_until_closed(stream: &mut TcpStream) -> Duration {
    let started = Instant::now();
    let mut buffer = [0u8; 256];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buffer))
            .await
            .expect("the connection stayed open");
        match read {
            Ok(0) | Err(_) => return started.elapsed(),
            Ok(_) => {}
        }
    }
}

#[tokio::test]
async fn stalled_request_head_is_cut_after_header_read() {
    let gate = Gate::start(TIMEOUTS).await;
    let mut stream = TcpStream::connect(gate.addr).await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: app.example\r\n")
        .await
        .unwrap();
    let elapsed = time_until_closed(&mut stream).await;
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_millis(2500),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn silent_new_connection_is_cut_after_header_read() {
    let gate = Gate::start(TIMEOUTS).await;
    let mut stream = TcpStream::connect(gate.addr).await.unwrap();
    let elapsed = time_until_closed(&mut stream).await;
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_millis(2500),
        "{elapsed:?}"
    );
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
    let response = sender.send_request(api("/", &[])).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap();

    // Then powgate closes it after `idle`.
    let started = Instant::now();
    tokio::time::timeout(Duration::from_secs(10), connection)
        .await
        .expect("the idle connection stayed open")
        .unwrap()
        .unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(2500) && elapsed < Duration::from_millis(4500),
        "{elapsed:?}"
    );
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
    let mut gate = Gate::start("timeouts:\n  upstream: 10s\n").await;
    let addr = gate.addr;
    let in_flight = tokio::spawn(send(addr, api("/slow?ms=1500", &[])));
    tokio::time::sleep(Duration::from_millis(300)).await;

    // An idle keep-alive connection is closed at once.
    let mut idle = TcpStream::connect(addr).await.unwrap();
    idle.write_all(b"GET /.powgate/favicon.svg HTTP/1.1\r\nHost: app.example\r\n\r\n")
        .await
        .unwrap();
    let mut buffer = vec![0u8; 4096];
    let n = idle.read(&mut buffer).await.unwrap();
    assert!(n > 0);

    let started = Instant::now();
    let server = gate.begin_shutdown();
    let closed = time_until_closed(&mut idle).await;
    assert!(closed < Duration::from_secs(1), "{closed:?}");

    // The request in flight still gets its response.
    let reply = in_flight.await.unwrap();
    assert_eq!(reply.status, StatusCode::OK);
    server.await.unwrap().unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));

    // Nothing listens any more.
    assert!(TcpStream::connect(addr).await.is_err());
    assert!(TcpStream::connect(gate.admin).await.is_err());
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
    let head = crate::support::read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");

    let server = gate.begin_shutdown();
    let closed = time_until_closed(&mut stream).await;
    assert!(closed < Duration::from_secs(2), "{closed:?}");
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
