//! Per-source attribution (`adaptive.source_share`): a client group that floods is
//! gated by itself, and nobody else notices.

use std::time::Duration;

use http::StatusCode;

use crate::support::{
    Connection, Gate, api, challenge_json, group, mint_token, navigation, request,
};

/// A group gets a level of its own with its 10th request or its 5th upstream 404 at once, a
/// quarter of what raises the shared level. Every tick that comes in between takes a fiftieth
/// of the count away, so it hardly matters how long the requests take. The long cooldown
/// keeps levels up for the rest of a test.
const CONFIG: &str = "adaptive:\n  window: 50s\n  cooldown: 1h\n  levels:\n    \
                      - { bits: 8, rps: 0.8, not_found_per_sec: 0.4 }\n";

const FLOODER: [(&str, &str); 2] = [
    ("x-forwarded-for", "203.0.113.7"),
    ("user-agent", "flooder"),
];
const VISITOR: [(&str, &str); 2] = [
    ("x-forwarded-for", "198.51.100.7"),
    ("user-agent", "visitor"),
];

/// Sends `count` requests for `path` with `headers`, one after the other on the same
/// connection; returns how many were forwarded. The others must have been refused by
/// the gate.
async fn flood(gate: &Gate, path: &str, headers: &[(&str, &str)], count: usize) -> usize {
    let mut connection = Connection::open(gate.addr).await;
    let mut forwarded = 0;
    for _ in 0..count {
        let reply = connection.send(api(path, headers)).await;
        if reply.has("x-upstream") {
            forwarded += 1;
        } else {
            reply.assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");
        }
    }
    forwarded
}

/// Asserts that a visitor with `headers` notices nothing: the page comes from the
/// application, without a cookie of powgate's.
async fn assert_undisturbed(gate: &Gate, headers: &[(&str, &str)]) {
    let page = gate.send(navigation("/page", headers)).await;
    assert_eq!(page.status, StatusCode::OK);
    page.echo();
    for cookie in page.headers.get_all("set-cookie") {
        assert!(!cookie.to_str().unwrap().starts_with("powgate="));
    }
    let data = gate.send(api("/data", headers)).await;
    assert_eq!(data.status, StatusCode::OK);
}

#[tokio::test]
async fn a_flooding_group_is_gated_alone() {
    let gate = Gate::start(CONFIG).await;
    assert_undisturbed(&gate, &VISITOR).await;

    // The gate closes on the request that crosses the threshold, not at the next tick:
    // nine get through, or a few more if ticks came in between.
    let forwarded = flood(&gate, "/", &FLOODER, 200).await;
    assert!((9..=11).contains(&forwarded), "{forwarded} forwarded");
    assert_eq!(gate.upstream.hits(), 2 + forwarded);

    // A page of the flooding group is answered with the challenge, also for another
    // address of its /24 ...
    let page = gate.send(navigation("/page", &FLOODER)).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(challenge_json(&page.text())["bits"], 8);
    let neighbour = [("x-forwarded-for", "203.0.113.200")];
    assert_eq!(
        gate.send(navigation("/page", &neighbour)).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // ... while everyone else notices nothing, now and after the tick.
    assert_undisturbed(&gate, &VISITOR).await;
    let status = gate
        .status_when("one gated source", |status| {
            status["global"]["sources"]["gated"] == 1
        })
        .await;
    assert_eq!(status["global"]["level"], 0, "{status}");
    assert_eq!(status["global"]["required"]["level"], 0, "{status}");
    assert_undisturbed(&gate, &VISITOR).await;

    // The flooder can still solve the challenge and get through.
    let cookie = gate.obtain_token(&FLOODER).await;
    let with_token = [FLOODER[0], FLOODER[1], ("cookie", cookie.as_str())];
    let reply = gate.send(navigation("/page", &with_token)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.echo().target(), "/page");
}

#[tokio::test]
async fn a_scanner_is_gated_alone() {
    let gate = Gate::start(CONFIG).await;
    // The fifth 404 closes the gate, long before the tenth request.
    let forwarded = flood(&gate, "/missing", &FLOODER, 100).await;
    assert!((5..=6).contains(&forwarded), "{forwarded} forwarded");
    assert_undisturbed(&gate, &VISITOR).await;
    let status = gate
        .status_when("one gated source", |status| {
            status["global"]["sources"]["gated"] == 1
        })
        .await;
    assert_eq!(status["global"]["level"], 0, "{status}");
}

#[tokio::test]
async fn status_separates_what_counts_for_everyone() {
    // A window that holds everything the test sends. The 100th request at once gates a
    // group, or one of the next if ticks come in between.
    let gate = Gate::start(
        "adaptive:\n  window: 200s\n  cooldown: 1h\n  levels:\n    - { bits: 8, rps: 2 }\n",
    )
    .await;
    // One of the 150 requests is for a page, so both kinds of refusal are among them.
    let forwarded = flood(&gate, "/", &FLOODER, 149).await;
    assert!((99..=102).contains(&forwarded), "{forwarded} forwarded");
    let page = gate.send(navigation("/", &FLOODER)).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(flood(&gate, "/", &VISITOR, 11).await, 11);
    let per_sec = |n: usize| n as f64 / 200.0;
    let status = gate
        .status_when("everything is ticked", |status| {
            status["global"]["rps"] == per_sec(150 + 11)
        })
        .await;
    let global = &status["global"];
    assert_eq!(
        global["gated_per_sec"],
        per_sec(150 - forwarded),
        "{status}"
    );
    assert_eq!(
        global["counted"]["rps"],
        per_sec(forwarded + 11),
        "{status}"
    );
    assert_eq!(global["counted"]["gated_per_sec"], 0.0, "{status}");
    assert_eq!(global["sources"]["tracked"], 2, "{status}");
    assert_eq!(global["sources"]["gated"], 1, "{status}");
    assert_eq!(global["sources"]["untracked_hits"], 0, "{status}");
}

/// Groups that exceed their own threshold and solve the puzzles get through, up to the limits
/// for verified traffic. The shared level does not react to that (docs/CONFIG.md, "Known
/// effects"), but `/status` shows it.
#[tokio::test]
async fn what_gated_groups_send_with_tokens_reaches_the_application_and_counts_for_nobody_else() {
    // A window that holds everything the test sends. A group is gated by its 100th request at
    // once, or one of the next if ticks come in between; 400 together raise the shared level.
    const CONFIG: &str = "adaptive:\n  window: 200s\n  cooldown: 1h\n  levels:\n    \
                          - { bits: 8, rps: 2 }\n";
    const GROUPS: usize = 3;
    for (share, level) in [("", 0), ("  source_share: null\n", 1)] {
        let gate = Gate::start(&format!("{CONFIG}{share}")).await;
        let (mut without_token, mut with_token) = (0, 0);
        for i in 0..GROUPS {
            let client = group(i);
            let headers = [
                ("x-forwarded-for", client.as_str()),
                ("user-agent", "solver"),
            ];
            without_token += flood(&gate, "/", &headers, 110).await;
            let cookie = mint_token(&gate, &client, "solver", 8).await;
            let headers = [headers[0], headers[1], ("cookie", cookie.as_str())];
            with_token += flood(&gate, "/", &headers, 150).await;
        }
        assert_eq!(with_token, GROUPS * 150, "all of it was let through");
        assert_eq!(gate.upstream.hits(), without_token + with_token);
        let per_sec = |n: usize| n as f64 / 200.0;
        let status = gate
            .status_when("everything is ticked", |status| {
                status["global"]["rps"] == per_sec(GROUPS * 260)
            })
            .await;
        let global = &status["global"];
        assert_eq!(global["level"], level, "{status}");
        if level == 0 {
            assert_eq!(global["counted"]["rps"], per_sec(without_token), "{status}");
            assert_eq!(global["sources"]["gated"], GROUPS, "{status}");
        }
    }
}

#[tokio::test]
async fn max_keys_bounds_the_groups_that_are_measured_separately() {
    let gate = Gate::start(
        "adaptive:\n  window: 300s\n  cooldown: 1h\n  levels:\n    - { bits: 8, rps: 0.4 }\n\
         limits:\n  max_keys: 2\n",
    )
    .await;
    // The 30th request at once gates a group, but only two groups fit into the table.
    // The third one is only counted together with the others, and all of them stay below
    // the 120 requests that raise the shared level.
    for i in 0..3 {
        let client = group(i);
        let headers = [("x-forwarded-for", client.as_str())];
        let forwarded = flood(&gate, "/", &headers, 35).await;
        let expected = if i < 2 { 29..=31 } else { 35..=35 };
        assert!(expected.contains(&forwarded), "group {i}: {forwarded}");
    }
    let status = gate.status().await;
    let sources = &status["global"]["sources"];
    assert_eq!(sources["tracked"], 2, "{status}");
    assert_eq!(sources["untracked_hits"], 35, "{status}");
}

#[tokio::test]
async fn an_allowlisted_flood_changes_nothing() {
    // Thresholds that the flood would cross many times over, by itself (`source_share`)
    // and for everyone, and a window long enough to see it in the rates.
    let gate = Gate::start(
        "adaptive:\n  window: 60s\n  cooldown: 1h\n  levels:\n    \
         - { bits: 8, rps: 0.5, not_found_per_sec: 0.1 }\n\
         allowlist: [\"203.0.113.0/24\"]\n",
    )
    .await;
    assert_eq!(flood(&gate, "/", &FLOODER, 100).await, 100);
    assert_eq!(flood(&gate, "/missing", &FLOODER, 100).await, 100);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let status = gate.status().await;
    let global = &status["global"];
    for rate in ["rps", "not_found_per_sec", "gated_per_sec"] {
        assert_eq!(global[rate], 0.0, "{status}");
        assert_eq!(global["counted"][rate], 0.0, "{status}");
    }
    assert_eq!(global["level"], 0, "{status}");
    assert_eq!(global["sources"]["tracked"], 0, "{status}");
    assert_undisturbed(&gate, &VISITOR).await;
    // Not even in mode `always` is an allowlisted client challenged or recorded.
    let put = request("PUT", "/mode", &[("host", "localhost")], "always");
    assert_eq!(gate.admin(put).await.status, StatusCode::NO_CONTENT);
    assert_eq!(flood(&gate, "/", &FLOODER, 10).await, 10);
}

#[tokio::test]
async fn without_a_source_share_one_client_raises_the_level_for_everyone() {
    let gate = Gate::start(&format!("{CONFIG}  source_share: null\n")).await;
    flood(&gate, "/", &FLOODER, 200).await;
    let status = gate
        .status_when("the shared level rises", |status| {
            status["global"]["level"] == 1
        })
        .await;
    assert_eq!(status["global"]["sources"]["tracked"], 0, "{status}");
    assert_eq!(
        gate.send(navigation("/page", &VISITOR)).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn ipv6_clients_are_one_source_per_48() {
    let gate = Gate::start(CONFIG).await;
    // One allocation that sends every request from another /64.
    let mut forwarded = 0;
    for i in 0..60 {
        let client = format!("2001:db8:1:{i:x}::1");
        let headers = [("x-forwarded-for", client.as_str())];
        forwarded += flood(&gate, "/", &headers, 1).await;
    }
    assert!((9..=11).contains(&forwarded), "{forwarded} forwarded");
    // Its neighbour /48 is another source.
    assert_undisturbed(&gate, &[("x-forwarded-for", "2001:db8:2::1")]).await;
}

#[tokio::test]
async fn a_route_engine_gates_a_group_on_its_route_only() {
    let gate = Gate::start(&format!(
        "{CONFIG}routes:\n  - prefix: \"/search\"\n    action: challenge\n    \
         adaptive:\n      levels:\n        - {{ bits: 9, rps: 0.24 }}\n"
    ))
    .await;
    // The route's engine gates a group at its 3rd request at once there, the global one at
    // its 10th anywhere.
    let forwarded = flood(&gate, "/search", &FLOODER, 6).await;
    assert!((2..=3).contains(&forwarded), "{forwarded} forwarded");
    let page = gate.send(navigation("/search", &FLOODER)).await;
    assert_eq!(challenge_json(&page.text())["bits"], 9);
    assert_eq!(
        gate.send(api("/other", &FLOODER)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        gate.send(api("/search", &VISITOR)).await.status,
        StatusCode::OK
    );
    let status = gate
        .status_when("one gated source on the route", |status| {
            status["routes"][0]["sources"]["gated"] == 1
        })
        .await;
    assert_eq!(status["routes"][0]["level"], 0, "{status}");
    assert_eq!(status["global"]["sources"]["gated"], 0, "{status}");
}
