//! `POST /.powgate/verify` (PROTOCOL.md §5.3 and §5.4): every failure code, in
//! the order of the spec.

use std::time::{Duration, Instant};

use http::StatusCode;
use powgate::pow::{self, VerifyRequest};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::support::{
    ALWAYS, Gate, challenge_json, craft_challenge, navigation, now, raw, request, solve,
    verify_request,
};

const CLIENT: [(&str, &str); 2] = [("x-forwarded-for", "203.0.113.7"), ("user-agent", "ua-1")];

/// A fresh challenge page for `CLIENT`, solved.
async fn solved(gate: &Gate) -> String {
    let page = gate.send(navigation("/", &CLIENT)).await;
    solve(&challenge_json(&page.text()))
}

/// A body that parses but fails later steps (bad seed, `ts` given).
fn parsable(ts: u64) -> String {
    VerifyRequest {
        ts,
        bits: 8,
        rand: [1; 16],
        seed: [2; 32],
        nonces: [0; 4],
    }
    .to_json()
}

#[tokio::test]
async fn wrong_method_is_405() {
    let gate = Gate::start(ALWAYS).await;
    for method in ["GET", "HEAD", "PUT", "OPTIONS"] {
        let reply = gate
            .send(request(method, "/.powgate/verify", &CLIENT, ""))
            .await;
        assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert_eq!(reply.header("allow"), "POST");
        if method != "HEAD" {
            reply.assert_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        }
    }
}

#[tokio::test]
async fn content_type_must_be_json() {
    let gate = Gate::start(ALWAYS).await;
    let body = solved(&gate).await;
    for content_type in ["text/plain", "application/jsonx", "multipart/form-data"] {
        let reply = gate
            .send(request(
                "POST",
                "/.powgate/verify",
                &[CLIENT[0], CLIENT[1], ("content-type", content_type)],
                &body,
            ))
            .await;
        reply.assert_error(StatusCode::BAD_REQUEST, "bad_request");
    }
    let reply = gate
        .send(request("POST", "/.powgate/verify", &CLIENT, &body))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "bad_request");
    // Parameters and letter case do not matter.
    let reply = gate
        .send(request(
            "POST",
            "/.powgate/verify",
            &[
                CLIENT[0],
                CLIENT[1],
                ("content-type", " Application/JSON ; charset=utf-8"),
            ],
            &body,
        ))
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
}

#[tokio::test]
async fn large_content_length_is_refused_before_reading() {
    let gate = Gate::start(ALWAYS).await;
    let mut stream = TcpStream::connect(gate.addr).await.unwrap();
    stream
        .write_all(
            b"POST /.powgate/verify HTTP/1.1\r\nHost: app.example\r\n\
              Content-Type: application/json\r\nContent-Length: 2049\r\n\r\n",
        )
        .await
        .unwrap();
    // No body is sent: an answer proves that powgate did not wait for one.
    let started = Instant::now();
    let mut response = vec![0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut response))
        .await
        .expect("powgate waited for the body")
        .unwrap();
    let response = String::from_utf8_lossy(&response[..n]).into_owned();
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
    assert!(
        response.ends_with(r#"{"error":"bad_request"}"#),
        "{response}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn streamed_body_is_capped() {
    let gate = Gate::start(ALWAYS).await;
    let chunk = "x".repeat(3000);
    let request = format!(
        "POST /.powgate/verify HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\
         Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n\
         {:x}\r\n{chunk}\r\n0\r\n\r\n",
        chunk.len()
    );
    let response = raw(gate.addr, request.as_bytes()).await;
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
    assert!(
        response.ends_with(r#"{"error":"bad_request"}"#),
        "{response}"
    );
}

#[tokio::test]
async fn chunked_solution_is_accepted() {
    let gate = Gate::start(ALWAYS).await;
    let body = solved(&gate).await;
    let request = format!(
        "POST /.powgate/verify HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\
         X-Forwarded-For: 203.0.113.7\r\nUser-Agent: ua-1\r\n\
         Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n\
         10\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        &body[..16],
        body.len() - 16,
        &body[16..]
    );
    let response = raw(gate.addr, request.as_bytes()).await;
    assert!(response.starts_with("HTTP/1.1 204 "), "{response}");
}

#[tokio::test]
async fn malformed_bodies_are_400() {
    let gate = Gate::start(ALWAYS).await;
    let valid = solved(&gate).await;
    for body in [
        String::new(),
        "{}".to_owned(),
        "null".to_owned(),
        r#"{"v":1}"#.to_owned(),
        valid.replace(r#""v":1"#, r#""v":2"#),
        valid.replace('{', "{ \"x\":1,"),
        format!("{valid} {{}}"),
        format!("\u{feff}{valid}"),
    ] {
        gate.send(verify_request(&CLIENT, &body))
            .await
            .assert_error(StatusCode::BAD_REQUEST, "bad_request");
    }
}

#[tokio::test]
async fn context_is_formed_after_parsing() {
    let gate = Gate::start(ALWAYS).await;
    let long_host = "h".repeat(1025);
    // `ts: 0` would be `expired`, but the context (step 6) comes first.
    let reply = gate
        .send(verify_request(
            &[("host", long_host.as_str())],
            &parsable(0),
        ))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "bad_request");
}

#[tokio::test]
async fn stale_and_future_challenges_are_expired() {
    let gate = Gate::start(ALWAYS).await;
    // Default challenge TTL: 300 s; future allowance: 30 s.
    for ts in [0, now() - 301, now() + 60] {
        gate.send(verify_request(&CLIENT, &parsable(ts)))
            .await
            .assert_error(StatusCode::FORBIDDEN, "expired");
    }
    // Fresh but not authentic.
    gate.send(verify_request(&CLIENT, &parsable(now())))
        .await
        .assert_error(StatusCode::FORBIDDEN, "context_mismatch");
}

#[tokio::test]
async fn another_context_is_a_mismatch() {
    let gate = Gate::start(ALWAYS).await;
    let body = solved(&gate).await;
    for headers in [
        [("x-forwarded-for", "198.51.100.7"), ("user-agent", "ua-1")],
        [("x-forwarded-for", "203.0.113.7"), ("user-agent", "ua-2")],
    ] {
        gate.send(verify_request(&headers, &body))
            .await
            .assert_error(StatusCode::FORBIDDEN, "context_mismatch");
    }
    let other_host = [CLIENT[0], CLIENT[1], ("host", "other.example")];
    gate.send(verify_request(&other_host, &body))
        .await
        .assert_error(StatusCode::FORBIDDEN, "context_mismatch");
}

#[tokio::test]
async fn authentic_bits_out_of_range_are_expired() {
    // `max_bits: 9`: a challenge for 10 bits (or 7) is authentic but unacceptable.
    let gate = Gate::start(
        "mode: always\nadaptive:\n  max_bits: 9\n  levels:\n    - { bits: 8, rps: 1000000 }\n",
    )
    .await;
    for bits in [7, 10] {
        let challenge = craft_challenge(
            &gate.secret,
            "203.0.113.7",
            "app.example",
            Some("ua-1"),
            bits,
            now(),
        );
        let body = VerifyRequest {
            ts: challenge.ts,
            bits,
            rand: challenge.rand,
            seed: challenge.seed,
            nonces: pow::solve(&challenge.seed, bits),
        }
        .to_json();
        gate.send(verify_request(&CLIENT, &body))
            .await
            .assert_error(StatusCode::FORBIDDEN, "expired");
    }
    // The same construction within the range is accepted.
    let challenge = craft_challenge(
        &gate.secret,
        "203.0.113.7",
        "app.example",
        Some("ua-1"),
        9,
        now(),
    );
    let body = VerifyRequest {
        ts: challenge.ts,
        bits: 9,
        rand: challenge.rand,
        seed: challenge.seed,
        nonces: pow::solve(&challenge.seed, 9),
    }
    .to_json();
    let reply = gate.send(verify_request(&CLIENT, &body)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
}

#[tokio::test]
async fn wrong_nonces_are_an_invalid_solution() {
    let gate = Gate::start(ALWAYS).await;
    let page = gate.send(navigation("/", &CLIENT)).await;
    let challenge = challenge_json(&page.text());
    let mut request: VerifyRequest = {
        let body = solve(&challenge);
        VerifyRequest::parse(body.as_bytes()).unwrap()
    };
    // Replace puzzle 3's nonce with one that misses the difficulty (8 - 2 bits).
    request.nonces[3] = (0..)
        .find(|&nonce| pow::leading_zero_bits(&pow::puzzle_hash(&request.seed, 3, nonce)) < 6)
        .unwrap();
    gate.send(verify_request(&CLIENT, &request.to_json()))
        .await
        .assert_error(StatusCode::FORBIDDEN, "invalid_solution");
}

#[tokio::test]
async fn verify_limit_is_per_ip_block_and_always_json() {
    let gate = Gate::start(&format!("{ALWAYS}limits:\n  verify_per_ip_per_min: 2\n")).await;
    for _ in 0..2 {
        let reply = gate.send(verify_request(&CLIENT, "{}")).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    }
    // The limit comes before every other check, and navigations still get JSON.
    let headers = [
        CLIENT[0],
        CLIENT[1],
        ("accept", "text/html"),
        ("sec-fetch-mode", "navigate"),
    ];
    let reply = gate.send(verify_request(&headers, "{}")).await;
    reply.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    let retry_after: u64 = reply.header("retry-after").parse().unwrap();
    assert!((1..=30).contains(&retry_after), "{retry_after}");
    // Same /24: same budget. Another /24: its own.
    let neighbour = [("x-forwarded-for", "203.0.113.99")];
    assert_eq!(
        gate.send(verify_request(&neighbour, "{}")).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    let other = [("x-forwarded-for", "198.51.100.7")];
    assert_eq!(
        gate.send(verify_request(&other, "{}")).await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn verify_works_at_level_0_and_is_never_forwarded() {
    let gate = Gate::start("mode: off\n").await;
    let challenge = craft_challenge(
        &gate.secret,
        "203.0.113.7",
        "app.example",
        Some("ua-1"),
        8,
        now(),
    );
    let body = VerifyRequest {
        ts: challenge.ts,
        bits: 8,
        rand: challenge.rand,
        seed: challenge.seed,
        nonces: pow::solve(&challenge.seed, 8),
    }
    .to_json();
    let reply = gate.send(verify_request(&CLIENT, &body)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert_eq!(gate.upstream.hits(), 0);
}
