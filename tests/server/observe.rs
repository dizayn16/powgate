//! Mode `observe`, the dry run of `auto`: the gate decides, but nothing is refused; and
//! changes of the mode while requests come in.

use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::Full;
use serde_json::Value;

use crate::support::{
    Connection, Gate, Limit, Reply, api, challenge_json, distributed_load, echo_through,
    mint_token, navigation, open_tunnel, request,
};

const CLIENT: [(&str, &str); 2] = [("x-forwarded-for", "203.0.113.7"), ("user-agent", "ua-1")];

/// A level (9 bits) that 60 small clients raise at once, and that then stays up.
const LEVEL: &str = "mode: observe\nadaptive:\n  window: 1s\n  cooldown: 1h\n  levels:\n    \
                     - { bits: 9, rps: 20 }\n";

/// powgate in mode `observe` with the shared level raised to 1 by its traffic.
async fn raised(extra: &str) -> Gate {
    let gate = Gate::start(&format!("{LEVEL}{extra}")).await;
    distributed_load(&gate, "/", 60).await;
    // All of it was forwarded, before and after the level rose.
    assert_eq!(gate.upstream.hits(), 60);
    gate.status_when("the level rises", |status| status["global"]["level"] == 1)
        .await;
    gate
}

/// `(navigation, other)` of `would_refuse` in `/status`.
async fn would_refuse(gate: &Gate) -> (u64, u64) {
    let status = gate.status().await;
    let count = |kind: &str| status["would_refuse"][kind].as_u64().unwrap();
    (count("navigation"), count("other"))
}

/// Requests of [`CLIENT`] without a token: whether they are navigations, and the
/// request.
fn without_token() -> Vec<(bool, Request<Full<Bytes>>)> {
    let head = {
        let mut head = navigation("/page", &CLIENT);
        *head.method_mut() = http::Method::HEAD;
        head
    };
    let form = [CLIENT[0], CLIENT[1], ("sec-fetch-mode", "navigate")];
    let forged = [CLIENT[0], CLIENT[1], ("cookie", "powgate=v1.k1.1.9.x")];
    let long_host = "h".repeat(1025);
    let no_context = [CLIENT[0], CLIENT[1], ("host", long_host.as_str())];
    vec![
        (true, navigation("/page?x=1", &CLIENT)),
        (true, head),
        (true, navigation("/page", &forged)),
        (true, navigation("/page", &no_context)),
        (false, api("/data", &CLIENT)),
        (false, request("POST", "/form", &form, "a=1")),
        (false, request("PUT", "/data", &CLIENT, "{}")),
        (false, api("/data", &no_context)),
    ]
}

#[tokio::test]
async fn observe_forwards_and_counts_what_auto_refuses() {
    let gate = raised("").await;
    let status = gate.status().await;
    assert_eq!(status["mode"], "observe");
    assert_eq!(status["global"]["bits"], 9);
    // The level is what the traffic makes it, but nothing is required.
    assert_eq!(status["global"]["required"]["level"], 0, "{status}");
    assert_eq!(status["global"]["required"]["bits"], 0, "{status}");

    let mut expected = would_refuse(&gate).await;
    for (navigation, request) in without_token() {
        let what = format!("{request:?}");
        let reply = gate.send(request).await;
        assert_eq!(reply.status, StatusCode::OK, "{what}");
        assert!(reply.has("x-upstream"), "{what}");
        if navigation {
            expected.0 += 1;
        } else {
            expected.1 += 1;
        }
        assert_eq!(would_refuse(&gate).await, expected, "{what}");
    }
    // Too few bits are no token; enough are one, also in a request that is no navigation.
    for (bits, counts) in [(8, true), (9, false)] {
        let cookie = mint_token(&gate, "203.0.113.7", "ua-1", bits).await;
        let headers = [CLIENT[0], CLIENT[1], ("cookie", cookie.as_str())];
        for request in [navigation("/page", &headers), api("/data", &headers)] {
            assert_eq!(gate.send(request).await.status, StatusCode::OK);
        }
        expected.0 += u64::from(counts);
        expected.1 += u64::from(counts);
        assert_eq!(would_refuse(&gate).await, expected, "{bits} bits");
    }
    assert_eq!(gate.upstream.hits(), 60 + 8 + 4);
    // Nothing was refused, so the engine hears of no refusal.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(gate.status().await["global"]["gated_per_sec"], 0.0);

    // The same requests in mode `auto`: the counts were right, and now they stay.
    gate.set_mode("auto").await;
    for (navigation, request) in without_token() {
        let long_host = request.headers()["host"].len() > 1024;
        let what = format!("{request:?}");
        let status = match (long_host, navigation) {
            (true, _) => StatusCode::BAD_REQUEST,
            (false, true) => StatusCode::SERVICE_UNAVAILABLE,
            (false, false) => StatusCode::TOO_MANY_REQUESTS,
        };
        assert_eq!(gate.send(request).await.status, status, "{what}");
    }
    assert_eq!(gate.upstream.hits(), 60 + 8 + 4);
    assert_eq!(would_refuse(&gate).await, expected);
    let required = &gate.status().await["global"]["required"];
    assert_eq!(
        (&required["level"], &required["bits"]),
        (&1.into(), &9.into())
    );
}

/// Everything of a reply but its date.
fn comparable(reply: &Reply) -> (StatusCode, Vec<(String, String)>, String) {
    let headers = reply
        .headers
        .iter()
        .filter(|(name, _)| *name != "date")
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    (reply.status, headers, reply.text())
}

#[tokio::test]
async fn the_application_gets_the_same_as_in_mode_off() {
    let gate = raised("").await;
    let token = mint_token(&gate, "203.0.113.7", "ua-1", 9).await;
    let requests = || {
        let cookies = format!("a=1; {token}; b=2; powgate=forged");
        let spoofing = [
            ("cookie", cookies.as_str()),
            ("x-forwarded-user", "admin"),
            ("x-original-url", "/admin"),
            ("x_original_url", "/admin"),
            ("x-real-ip", "192.0.2.1"),
            ("connection", "keep-alive, x-hop"),
            ("x-hop", "1"),
            ("expect", "100-continue"),
        ];
        let h2c = [
            ("connection", "Upgrade, HTTP2-Settings"),
            ("upgrade", "h2c"),
            ("http2-settings", "AAMAAABkAAQCAAAAAAIAAAAA"),
        ];
        let with = |headers: &[(&'static str, &str)]| -> Vec<(&'static str, String)> {
            let all = CLIENT.iter().chain(headers);
            all.map(|&(name, value)| (name, value.to_owned())).collect()
        };
        // The upstream echoes what it has received.
        let mut requests: Vec<Request<Full<Bytes>>> =
            without_token().into_iter().map(|(_, r)| r).collect();
        for headers in [with(&spoofing), with(&h2c)] {
            let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, &v[..])).collect();
            requests.push(navigation("/page", &headers));
            requests.push(request("POST", "/echo?q=%20", &headers, "a body"));
            requests.push(api("/missing", &headers));
        }
        requests
    };
    let mut seen = Vec::new();
    for mode in ["off", "observe", "auto"] {
        gate.set_mode(mode).await;
        let mut replies = Vec::new();
        for request in requests() {
            replies.push(comparable(&gate.send(request).await));
        }
        seen.push(replies);
    }
    let [off, observe, auto] = &seen[..] else {
        unreachable!()
    };
    assert_eq!(off, observe);
    // The comparison is about requests that the gate would refuse, and others.
    let refused = |replies: &[(StatusCode, _, _)]| {
        let refusals = [
            StatusCode::BAD_REQUEST,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ];
        let refused = replies.iter().filter(|r| refusals.contains(&r.0));
        refused.count()
    };
    assert_eq!((refused(observe), refused(auto)), (0, 8 + 3));

    // An upgrade as well.
    gate.set_mode("observe").await;
    let (_, before) = would_refuse(&gate).await;
    let mut tunnel = open_tunnel(gate.addr, "203.0.113.7").await;
    echo_through(&mut tunnel, b"hello").await;
    assert_eq!(would_refuse(&gate).await.1, before + 1);
}

#[tokio::test]
async fn limits_that_are_not_the_gate_hold_in_observe() {
    let gate = raised(
        "limits:\n  per_block_in_flight: 1\n  per_block_tunnels: 1\nroutes:\n  \
         - { prefix: \"/api/\", action: ratelimit, per_ip_rps: 1, burst: 1 }\n",
    )
    .await;
    let ask = async || gate.send(api("/api/x", &CLIENT)).await;
    let limited = Limit::with_burst(1).refusal(ask).await;
    limited.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");

    let held = gate.hold(&CLIENT);
    gate.status_when("a request is in flight", |status| {
        status["connections"]["requests_in_flight"] == 1
    })
    .await;
    let limited = gate.send(api("/", &CLIENT)).await;
    limited.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert_eq!(limited.header("retry-after"), "1");
    gate.complete([held]).await;

    let _tunnel = open_tunnel(gate.addr, "203.0.113.7").await;
    let upgrade = [
        CLIENT[0],
        ("connection", "Upgrade"),
        ("upgrade", "websocket"),
    ];
    let refused = gate.send(request("GET", "/ws", &upgrade, "")).await;
    refused.assert_error(StatusCode::SERVICE_UNAVAILABLE, "too_many_tunnels");
}

#[tokio::test]
async fn limiters_for_verified_traffic_are_not_asked_in_observe() {
    let gate = raised("limits:\n  per_token_rps: 1\n  per_token_burst: 1\n").await;
    let cookie = mint_token(&gate, "203.0.113.7", "ua-1", 9).await;
    let headers = [CLIENT[0], CLIENT[1], ("cookie", cookie.as_str())];
    let before = would_refuse(&gate).await;
    for _ in 0..5 {
        assert_eq!(gate.send(api("/", &headers)).await.status, 200);
    }
    assert_eq!(would_refuse(&gate).await, before);
    let limiters = &gate.status().await["limiters"];
    assert_eq!(limiters["per_token_keys"], 0, "{limiters}");
    assert_eq!(limiters["per_block_keys"], 0, "{limiters}");
    // In mode `auto` the second request is one too many.
    gate.set_mode("auto").await;
    let ask = async || gate.send(api("/", &headers)).await;
    let limited = Limit::with_burst(1).refusal(ask).await;
    limited.assert_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
}

#[tokio::test]
async fn a_flooding_group_is_observed_alone() {
    // A group gets a level of its own with its 10th request at once.
    let gate = Gate::start(
        "mode: observe\nadaptive:\n  window: 50s\n  cooldown: 1h\n  levels:\n    \
         - { bits: 8, rps: 0.8 }\n",
    )
    .await;
    let mut flooder = Connection::open(gate.addr).await;
    for _ in 0..200 {
        let reply = flooder.send(api("/", &CLIENT)).await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    let visitor = [("x-forwarded-for", "198.51.100.7")];
    gate.send(navigation("/page", &visitor)).await.echo();
    let status = gate
        .status_when("one gated source", |status| {
            status["global"]["sources"]["gated"] == 1
        })
        .await;
    assert_eq!(status["global"]["level"], 0, "{status}");
    // As in mode `auto`, nine get through, or a few more if ticks come in between.
    let (navigation, other) = would_refuse(&gate).await;
    assert_eq!(navigation, 0, "the visitor was not concerned");
    assert!((189..=191).contains(&other), "{other} would be refused");
    assert_eq!(gate.upstream.hits(), 201);
}

#[tokio::test]
async fn levels_fall_again_in_observe() {
    // 18 of the requests within three seconds raise the level, which then stays for some seconds:
    // on a machine that is busy with something else, nobody must miss it.
    let gate = Gate::start(
        "mode: observe\nadaptive:\n  window: 3s\n  cooldown: 1s\n  levels:\n    \
         - { bits: 9, rps: 6 }\n",
    )
    .await;
    for _ in 0..2 {
        distributed_load(&gate, "/", 60).await;
        gate.status_when("the level rises", |status| status["global"]["level"] == 1)
            .await;
        gate.status_when("the level falls", |status| status["global"]["level"] == 0)
            .await;
        // Now nobody would be refused.
        let before = would_refuse(&gate).await;
        let visitor = [("x-forwarded-for", "192.0.2.7")];
        assert_eq!(gate.send(navigation("/", &visitor)).await.status, 200);
        assert_eq!(would_refuse(&gate).await, before);
    }
}

#[tokio::test]
async fn every_change_of_mode_takes_effect_at_once() {
    let modes = ["off", "observe", "auto", "always"];
    // First at level 0, out of reach of any other; then at one that the traffic has raised.
    let quiet = "adaptive:\n  levels:\n    - { bits: 9, rps: 1000000 }\n";
    for level in [0, 1] {
        let gate = match level {
            0 => Gate::start(quiet).await,
            _ => raised("").await,
        };
        for from in modes {
            for to in modes {
                gate.set_mode(from).await;
                gate.set_mode(to).await;
                let status = gate.status().await;
                let closed = to == "always" || (to == "auto" && level == 1);
                let required = &status["global"]["required"];
                let bits: Value = if closed { 9.into() } else { 0.into() };
                assert_eq!(status["mode"], to);
                assert_eq!(status["global"]["level"], level, "{status}");
                assert_eq!(required["bits"], bits, "{from} to {to}: {status}");
                assert_eq!(required["level"], u8::from(closed), "{status}");

                let before = would_refuse(&gate).await;
                let page = gate.send(navigation("/page", &CLIENT)).await;
                let data = gate.send(api("/data", &CLIENT)).await;
                let after = would_refuse(&gate).await;
                if closed {
                    assert_eq!(challenge_json(&page.text())["bits"], 9);
                    data.assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");
                } else {
                    assert_eq!(page.echo().target(), "/page", "{from} to {to}");
                    assert_eq!(data.echo().target(), "/data", "{from} to {to}");
                }
                let observed = u64::from(to == "observe" && level == 1);
                assert_eq!(after, (before.0 + observed, before.1 + observed));
            }
        }
    }
}

/// Neither `off` nor `observe` refuses these requests, so nobody may be refused while the
/// mode changes from one to the other: a decision for one mode that is executed for the
/// other would do that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_request_is_refused_between_two_modes_that_refuse_nothing() {
    const CLIENTS: usize = 4;
    const ROUNDS: usize = 150;
    let gate = raised("limits:\n  per_token_rps: 1\n  per_token_burst: 1\n").await;
    let cookie = mint_token(&gate, "203.0.113.7", "ua-1", 9).await;
    let before = would_refuse(&gate).await;

    let mut admin = Connection::open(gate.admin).await;
    let changing = tokio::spawn(async move {
        for mode in ["off", "observe"].into_iter().cycle() {
            let put = request("PUT", "/mode", &[("host", "localhost")], mode);
            assert_eq!(admin.send(put).await.status, StatusCode::NO_CONTENT);
        }
    });
    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..CLIENTS {
        let (addr, cookie) = (gate.addr, cookie.clone());
        clients.spawn(async move {
            let mut connection = Connection::open(addr).await;
            for _ in 0..ROUNDS {
                let with_token = [CLIENT[0], CLIENT[1], ("cookie", cookie.as_str())];
                let mut requests = vec![api("/", &with_token)];
                requests.extend(without_token().into_iter().map(|(_, request)| request));
                for request in requests {
                    let what = format!("{request:?}");
                    let reply = connection.send(request).await;
                    assert_eq!(reply.status, StatusCode::OK, "{what}: {reply:?}");
                    assert!(reply.has("x-upstream"), "{what}: {reply:?}");
                }
            }
        });
    }
    while let Some(client) = clients.join_next().await {
        client.unwrap();
    }
    changing.abort();
    // Both modes were met: some of the requests were observed, others not.
    let after = would_refuse(&gate).await;
    let observed = after.0 + after.1 - before.0 - before.1;
    let without_token = u64::try_from(CLIENTS * ROUNDS * 8).unwrap();
    assert!(
        observed > 100 && observed < without_token - 100,
        "{observed} of {without_token} observed"
    );
}
