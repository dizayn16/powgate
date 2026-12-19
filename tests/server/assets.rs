//! Reserved paths (PROTOCOL.md §7.1, §7.2): the embedded assets and `404`s.

use http::StatusCode;

use crate::support::{ALWAYS, Gate, request};

const ASSETS: [(&str, &str, &str); 5] = [
    (
        "/.powgate/challenge.js",
        "challenge.js",
        "text/javascript; charset=utf-8",
    ),
    (
        "/.powgate/worker.js",
        "worker.js",
        "text/javascript; charset=utf-8",
    ),
    (
        "/.powgate/sha256.js",
        "sha256.js",
        "text/javascript; charset=utf-8",
    ),
    (
        "/.powgate/challenge.css",
        "challenge.css",
        "text/css; charset=utf-8",
    ),
    ("/.powgate/favicon.svg", "favicon.svg", "image/svg+xml"),
];

fn file(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/assets/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[tokio::test]
async fn assets_are_served_with_their_headers() {
    // Mode `always`: reserved paths are never gated.
    let gate = Gate::start(ALWAYS).await;
    for (path, name, content_type) in ASSETS {
        let reply = gate
            .send(request("GET", path, &[("accept", "application/json")], ""))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
        assert_eq!(reply.header("content-type"), content_type, "{path}");
        assert_eq!(reply.header("cache-control"), "no-cache");
        assert_eq!(reply.header("x-content-type-options"), "nosniff");
        let etag = reply.header("etag");
        assert_eq!(etag.len(), 18, "{etag}");
        assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");
        assert!(
            etag[1..17]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{etag}"
        );
        assert_eq!(reply.body, file(name), "{path}");

        // Conditional requests.
        for condition in [etag.clone(), format!("W/{etag}"), "*".to_owned()] {
            let reply = gate
                .send(request(
                    "GET",
                    path,
                    &[("if-none-match", condition.as_str())],
                    "",
                ))
                .await;
            assert_eq!(reply.status, StatusCode::NOT_MODIFIED, "{path} {condition}");
            assert!(reply.body.is_empty());
            assert_eq!(reply.header("etag"), etag);
            assert_eq!(reply.header("cache-control"), "no-cache");
        }
        let reply = gate
            .send(request(
                "GET",
                path,
                &[("if-none-match", "\"0000000000000000\"")],
                "",
            ))
            .await;
        assert_eq!(reply.status, StatusCode::OK);

        // HEAD: the GET headers without a body.
        let reply = gate.send(request("HEAD", path, &[], "")).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert!(reply.body.is_empty());
        assert_eq!(reply.header("content-length"), file(name).len().to_string());
        assert_eq!(reply.header("etag"), etag);

        // Other methods.
        for method in ["POST", "PUT", "DELETE", "OPTIONS"] {
            let reply = gate.send(request(method, path, &[], "")).await;
            reply.assert_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
            assert_eq!(reply.header("allow"), "GET, HEAD");
        }
    }
    assert_eq!(gate.upstream.hits(), 0);
}

#[tokio::test]
async fn query_strings_are_ignored() {
    let gate = Gate::start("").await;
    let reply = gate
        .send(request("GET", "/.powgate/challenge.js?v=123", &[], ""))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, file("challenge.js"));
}

#[tokio::test]
async fn other_reserved_paths_are_404_and_never_forwarded() {
    let gate = Gate::start("").await;
    for path in [
        "/.powgate",
        "/.powgate/",
        "/.powgate/unknown",
        "/.powgate/challenge.html",
        "/.powgate/blocked.html",
        "/.powgate/challenge.js/x",
        "/.powgate/verify/",
        "/.powgate?x=1",
    ] {
        for method in ["GET", "POST"] {
            gate.send(request(method, path, &[], ""))
                .await
                .assert_error(StatusCode::NOT_FOUND, "not_found");
        }
    }
    assert_eq!(gate.upstream.hits(), 0);
    // Not reserved: forwarded.
    for path in ["/.powgatex", "/.powgate.js", "/x/.powgate/verify"] {
        assert_eq!(
            gate.send(request("GET", path, &[], "")).await.status,
            StatusCode::OK,
            "{path}"
        );
    }
    assert_eq!(gate.upstream.hits(), 3);
}
