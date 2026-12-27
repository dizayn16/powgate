//! Lists of suspects (`suspects`, PROTOCOL.md §7.4): their clients are challenged while the
//! gate is open for everybody else, what they are refused leaves no trace in the engines, and
//! the lists follow their files.
//!
//! That every row of the decision table is right for them, in every mode, on every kind of
//! route, and also beside a front proxy, is tested in `differential.rs`.

use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::Full;
use serde_json::{Value, json};

use crate::support::{
    AT_ONCE, Connection, Gate, Lists, api, challenge_json, distributed_load, mint_token,
    navigation, request,
};

/// The only client on the list of [`listed`].
const SUSPECT: [(&str, &str); 2] = [("x-forwarded-for", "203.0.113.7"), ("user-agent", "ua-1")];
/// On no list, but in the same /24, which the engines measure as one group.
const NEIGHBOUR: [(&str, &str); 2] = [("x-forwarded-for", "203.0.113.8"), ("user-agent", "ua-1")];
const VISITOR: [(&str, &str); 2] = [("x-forwarded-for", "198.51.100.7"), ("user-agent", "ua-1")];

/// A level that no traffic of a test reaches.
const CALM: &str = "adaptive:\n  levels:\n    - { bits: 9, rps: 1000000 }\n";

/// A group gets a level of its own with its 10th request or its 5th upstream 404 at once, and
/// everybody gets one with 40 requests or 20 upstream 404s. The window holds everything that a
/// test sends, and the level stays.
const SENSITIVE: &str = "adaptive:\n  window: 50s\n  cooldown: 1h\n  levels:\n    \
                         - { bits: 9, rps: 0.8, not_found_per_sec: 0.4 }\n";

/// For everybody, whoever sends what: one more line for the block `adaptive`.
const TOGETHER: &str = "  source_share: null\n";

/// powgate with a list on which [`SUSPECT`] is, and which asks for `bits`.
async fn listed(bits: u8, extra: &str) -> (Gate, Lists) {
    let lists = Lists::with("bots", "203.0.113.7\n");
    let gate = Gate::start(&format!("{extra}{}", lists.yaml(bits, &["bots"]))).await;
    (gate, lists)
}

/// `n` events in the window of [`SENSITIVE`], per second.
fn per_sec(n: usize) -> f64 {
    n as f64 / 50.0
}

/// Asserts that the application answers a client with these headers, who has no cookie for it.
async fn assert_undisturbed(gate: &Gate, headers: &[(&str, &str)]) {
    for request in [navigation("/page", headers), api("/data", headers)] {
        let reply = gate.send(request).await;
        assert_eq!(reply.status, StatusCode::OK, "{headers:?}");
        reply.echo();
    }
}

/// Asserts that a client with these headers has to solve a challenge; returns its bits.
async fn assert_challenged(gate: &Gate, headers: &[(&str, &str)]) -> u64 {
    let hits = gate.upstream.hits();
    gate.send(api("/data", headers))
        .await
        .assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");
    let page = gate.send(navigation("/page", headers)).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE, "{headers:?}");
    assert_eq!(gate.upstream.hits(), hits);
    challenge_json(&page.text())["bits"].as_u64().unwrap()
}

/// The headers of [`SUSPECT`] with this cookie.
fn with(cookie: &str) -> [(&str, &str); 3] {
    [SUSPECT[0], SUSPECT[1], ("cookie", cookie)]
}

/// How often the clients of list `list` came, as `/status` says it.
fn requests(status: &Value, list: usize) -> [u64; 3] {
    let requests = &status["suspects"][list]["requests"];
    ["verified", "navigation", "other"].map(|kind| requests[kind].as_u64().unwrap())
}

#[tokio::test]
async fn a_suspect_is_challenged_while_the_gate_is_open_for_everybody_else() {
    let (gate, _lists) = listed(10, CALM).await;
    for others in [VISITOR, NEIGHBOUR] {
        assert_undisturbed(&gate, &others).await;
    }
    assert_eq!(assert_challenged(&gate, &SUSPECT).await, 10);
    assert_eq!(requests(&gate.status().await, 0), [0, 1, 1]);

    // It is a person: the browser solves the puzzle, and goes on.
    let cookie = gate.obtain_token(&SUSPECT).await;
    assert_undisturbed(&gate, &with(&cookie)).await;
    assert_eq!(requests(&gate.status().await, 0), [2, 2, 1]);
    for (bits, enough) in [(9, false), (10, true), (11, true)] {
        let cookie = mint_token(&gate, "203.0.113.7", "ua-1", bits).await;
        if enough {
            assert_undisturbed(&gate, &with(&cookie)).await;
        } else {
            assert_eq!(assert_challenged(&gate, &with(&cookie)).await, 10);
        }
    }
    let status = gate.status().await;
    assert_eq!(requests(&status, 0), [6, 3, 2]);
    // All the time, the gate was open.
    assert_eq!(status["global"]["level"], 0);
    assert_eq!(status["global"]["required"]["level"], 0);
    for others in [VISITOR, NEIGHBOUR] {
        assert_undisturbed(&gate, &others).await;
    }
}

/// What a bot sends that does not solve puzzles: pages and other things, some of which would
/// be a `404`.
fn knock(i: usize) -> Request<Full<Bytes>> {
    knock_with(i, &SUSPECT)
}

fn knock_with(i: usize, headers: &[(&str, &str)]) -> Request<Full<Bytes>> {
    match i % 4 {
        0 => navigation("/page", headers),
        1 => api("/missing", headers),
        2 => navigation("/missing", headers),
        _ => request("POST", "/login", headers, "user=admin"),
    }
}

/// Neither its network nor anybody else notices how much a suspect sends that is refused,
/// whether it comes without a token or with one that has too few bits for the list. (It has
/// enough for the levels.)
#[tokio::test]
async fn what_a_suspect_is_refused_leaves_no_trace() {
    const KNOCKS: usize = 200;
    for (mode, share) in [("auto", ""), ("auto", TOGETHER), ("always", TOGETHER)] {
        let (gate, _lists) = listed(10, &format!("mode: {mode}\n{SENSITIVE}{share}")).await;
        let too_easy = mint_token(&gate, "203.0.113.7", "ua-1", 9).await;
        let mut connection = Connection::open(gate.addr).await;
        for i in 0..KNOCKS {
            let request = match i / 4 % 2 {
                0 => knock(i),
                _ => knock_with(i, &with(&too_easy)),
            };
            let status = connection.send(request).await.status;
            assert!(matches!(status.as_u16(), 429 | 503), "{status}");
        }
        assert_eq!(gate.upstream.hits(), 0);
        let others = [NEIGHBOUR, VISITOR];
        for headers in &others {
            match mode {
                "auto" => assert_undisturbed(&gate, headers).await,
                // Here everybody is, but not because of the suspect.
                _ => assert_eq!(assert_challenged(&gate, headers).await, 9),
            }
        }
        // The engines have seen the others, two requests each, and nobody else.
        let status = gate
            .status_when("the others are ticked", |status| {
                status["global"]["rps"] == per_sec(4)
            })
            .await;
        let global = &status["global"];
        assert_eq!(global["level"], 0, "{status}");
        assert_eq!(global["not_found_per_sec"], 0.0, "{status}");
        let gated = if mode == "auto" { 0 } else { 4 };
        assert_eq!(global["gated_per_sec"], per_sec(gated), "{status}");
        let groups = if share.is_empty() { 2 } else { 0 };
        assert_eq!(global["sources"]["tracked"], groups, "{status}");
        assert_eq!(global["sources"]["gated"], 0, "{status}");
        assert_eq!(requests(&status, 0), [0, 100, 100]);
        if mode == "auto" {
            for headers in &others {
                assert_undisturbed(&gate, headers).await;
            }
        }
    }
}

/// Asserts that a level that others have raised falls again although a suspect keeps knocking:
/// that of everybody, and without [`TOGETHER`] also that of the suspect's own network.
async fn assert_levels_fall_again(mode: &str, share: &str) {
    // 18 requests within three seconds raise the level of everybody, 5 that of a group. It
    // would take five per second to hold up the first one, and two for the second.
    const LEVELS: &str = "adaptive:\n  window: 3s\n  cooldown: 1s\n  levels:\n    \
                          - { bits: 9, rps: 6 }\n";
    let (gate, _lists) = listed(10, &format!("mode: {mode}\n{LEVELS}{share}")).await;
    let addr = gate.addr;
    let knocking = tokio::spawn(async move {
        let mut connection = Connection::open(addr).await;
        for i in (0..4).cycle() {
            connection.send(knock(i)).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    distributed_load(&gate, "/", 60).await;
    gate.status_when("the level rises", |status| status["global"]["level"] == 1)
        .await;
    gate.status_when("the level falls", |status| status["global"]["level"] == 0)
        .await;
    if share.is_empty() {
        let mut neighbour = Connection::open(gate.addr).await;
        for _ in 0..30 {
            neighbour.send(api("/", &NEIGHBOUR)).await;
        }
        let gated =
            |count: u64| move |status: &Value| status["global"]["sources"]["gated"] == count;
        gate.status_when("the network gets a level", gated(1)).await;
        gate.status_when("the network loses it", gated(0)).await;
    }
    assert!(!knocking.is_finished(), "nobody has knocked");
    knocking.abort();
}

#[tokio::test]
async fn a_level_falls_again_although_a_suspect_keeps_knocking() {
    assert_levels_fall_again("auto", TOGETHER).await;
}

#[tokio::test]
async fn the_level_of_its_network_falls_again_although_a_suspect_keeps_knocking() {
    assert_levels_fall_again("auto", "").await;
}

#[tokio::test]
async fn a_level_falls_again_in_a_dry_run_although_a_suspect_keeps_knocking() {
    assert_levels_fall_again("observe", TOGETHER).await;
}

/// With a token, a suspect's requests get to the application. So they count as they would
/// without any list: otherwise a list would make powgate laxer.
#[tokio::test]
async fn what_a_suspect_sends_with_a_token_counts_like_anybodys() {
    const REQUESTS: usize = 50;
    let lists = Lists::with("bots", "203.0.113.7\n");
    for suspects in [String::new(), lists.yaml(8, &["bots"])] {
        for share in ["", TOGETHER] {
            let gate = Gate::start(&format!("{SENSITIVE}{share}{suspects}")).await;
            // Enough for the list, but not for the level that these requests will raise.
            let cookie = mint_token(&gate, "203.0.113.7", "ua-1", 8).await;
            let headers = with(&cookie);
            let mut connection = Connection::open(gate.addr).await;
            for i in 0..REQUESTS {
                let path = if i == 0 { "/missing" } else { "/" };
                let reply = connection.send(api(path, &headers)).await;
                if !reply.has("x-upstream") {
                    reply.assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");
                }
            }
            let forwarded = gate.upstream.hits();
            let status = gate
                .status_when("everything is ticked", |status| {
                    status["global"]["rps"] == per_sec(REQUESTS)
                })
                .await;
            let global = &status["global"];
            assert_eq!(global["not_found_per_sec"], per_sec(1), "{status}");
            // What the level has refused is recorded as such.
            let refused = per_sec(REQUESTS - forwarded);
            assert_eq!(global["gated_per_sec"], refused, "{status}");
            if share.is_empty() {
                // The level is that of its network.
                assert!((9..=11).contains(&forwarded), "{forwarded} forwarded");
                assert_eq!(global["sources"]["gated"], 1, "{status}");
                assert_eq!(global["level"], 0, "{status}");
                assert_undisturbed(&gate, &VISITOR).await;
            } else {
                assert_eq!(global["level"], 1, "{status}");
                assert_eq!(assert_challenged(&gate, &VISITOR).await, 9);
            }
            assert_eq!(assert_challenged(&gate, &NEIGHBOUR).await, 9);
            // Not good enough any more, for a reason that has nothing to do with the list.
            assert_eq!(assert_challenged(&gate, &headers).await, 9);
            // One that is good enough for the level lets it through again.
            let cookie = mint_token(&gate, "203.0.113.7", "ua-1", 9).await;
            let headers = with(&cookie);
            assert_undisturbed(&gate, &headers).await;
        }
    }
}

/// Of the list and the levels, the one that asks for more wins, also when a level concerns only
/// the network of the suspect.
#[tokio::test]
async fn a_suspect_has_to_meet_the_levels_as_well() {
    let lists = Lists::with("bots", "203.0.113.7\n198.51.100.7\n");
    for (bits, with_level) in [(8, 9), (10, 10)] {
        let suspects = lists.yaml(bits, &["bots"]);
        let gate = Gate::start(&format!("{SENSITIVE}{suspects}")).await;
        for suspect in [SUSPECT, VISITOR] {
            assert_eq!(assert_challenged(&gate, &suspect).await, u64::from(bits));
        }
        // A neighbour floods until their /24 has a level of its own.
        let mut neighbour = Connection::open(gate.addr).await;
        while neighbour.send(api("/", &NEIGHBOUR)).await.has("x-upstream") {}
        assert_eq!(assert_challenged(&gate, &NEIGHBOUR).await, 9);
        assert_eq!(assert_challenged(&gate, &SUSPECT).await, with_level);
        // The other suspect lives elsewhere.
        assert_eq!(assert_challenged(&gate, &VISITOR).await, u64::from(bits));
    }
}

/// `(navigation, other)` of `would_refuse` in `/status`.
fn would_refuse(status: &Value) -> [u64; 2] {
    ["navigation", "other"].map(|kind| status["would_refuse"][kind].as_u64().unwrap())
}

/// In mode `auto`, these requests never get to the application. So although they do in a dry
/// run, the engines must not hear of them, or of the `404`s that they cause.
#[tokio::test]
async fn a_dry_run_lets_suspects_through_and_tells_the_engines_nothing() {
    let (gate, _lists) = listed(10, &format!("mode: observe\n{SENSITIVE}{TOGETHER}")).await;
    let mut connection = Connection::open(gate.addr).await;
    for i in 0..100 {
        assert!(connection.send(knock(i)).await.has("x-upstream"));
    }
    assert_eq!(gate.upstream.hits(), 100);
    assert_undisturbed(&gate, &VISITOR).await;
    let status = gate
        .status_when("the visitor is ticked", |status| {
            status["global"]["rps"] == per_sec(2)
        })
        .await;
    let global = &status["global"];
    assert_eq!(global["not_found_per_sec"], 0.0, "{status}");
    assert_eq!(global["gated_per_sec"], 0.0, "{status}");
    assert_eq!(global["level"], 0, "{status}");
    // Counted as what they would have been, here and there.
    assert_eq!(would_refuse(&status), [50, 50]);
    assert_eq!(requests(&status, 0), [0, 50, 50]);

    // With a token they would get there, and count.
    let cookie = mint_token(&gate, "203.0.113.7", "ua-1", 10).await;
    let headers = with(&cookie);
    for _ in 0..3 {
        assert_eq!(gate.send(api("/missing", &headers)).await.status, 404);
    }
    let status = gate
        .status_when("the suspect is ticked", |status| {
            status["global"]["rps"] == per_sec(5)
        })
        .await;
    assert_eq!(status["global"]["not_found_per_sec"], per_sec(3));
    assert_eq!(would_refuse(&status), [50, 50]);
    assert_eq!(requests(&status, 0), [3, 50, 50]);
}

/// In mode `off` a suspect is a client like any other, for the engines too. But its list stays
/// up to date for the next mode.
#[tokio::test]
async fn mode_off_does_not_look_at_the_lists() {
    let (gate, lists) = listed(10, &format!("mode: off\n{SENSITIVE}")).await;
    for i in 0..20 {
        assert!(gate.send(knock(i)).await.has("x-upstream"));
    }
    let status = gate
        .status_when("the suspect is ticked", |status| {
            status["global"]["rps"] == per_sec(20)
        })
        .await;
    assert_eq!(status["global"]["not_found_per_sec"], per_sec(10));
    assert_eq!(status["global"]["sources"]["gated"], 1, "{status}");
    assert_eq!(requests(&status, 0), [0, 0, 0]);
    assert_eq!(would_refuse(&status), [0, 0]);

    lists.put("bots", "203.0.113.0/28\n198.51.100.7\n");
    gate.status_when("the list is renewed", |status| {
        status["suspects"][0]["networks"] == 2
    })
    .await;
    assert_undisturbed(&gate, &VISITOR).await;
    gate.set_mode("auto").await;
    assert_eq!(assert_challenged(&gate, &VISITOR).await, 10);
}

/// Neither of these modes refuses anything, so nobody may be refused while one changes to the
/// other, as would happen if the mode were read once more for the lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_of_mode_never_mixes_two_modes() {
    const REQUESTS: usize = 1500;
    let (gate, _lists) = listed(10, CALM).await;
    let mut admin = Connection::open(gate.admin).await;
    let changing = tokio::spawn(async move {
        for mode in ["off", "observe"].into_iter().cycle() {
            let put = request("PUT", "/mode", &[("host", "localhost")], mode);
            assert_eq!(admin.send(put).await.status, StatusCode::NO_CONTENT);
        }
    });
    gate.status_when("the first change", |status| status["mode"] != "auto")
        .await;
    let mut connection = Connection::open(gate.addr).await;
    for i in 0..REQUESTS {
        let reply = connection.send(knock(i)).await;
        assert!(reply.has("x-upstream"), "{reply:?}");
    }
    changing.abort();
    // Both modes were met, and what one of them counted, both counters have.
    let status = gate.status().await;
    let [verified, navigation, other] = requests(&status, 0);
    assert_eq!((verified, would_refuse(&status)), (0, [navigation, other]));
    let observed = usize::try_from(navigation + other).unwrap();
    assert!(
        (50..REQUESTS - 50).contains(&observed),
        "{observed} of {REQUESTS} observed"
    );
}

/// Without a context there is no challenge that somebody could solve (PROTOCOL.md §7.1). That
/// is no reason to let a suspect pass, and none to hear of it.
#[tokio::test]
async fn a_suspect_whose_host_is_too_long_gets_400() {
    const ROUTES: &str = "routes:\n  - { prefix: /hooks/, action: pass }\n  \
                          - { prefix: /api/, action: ratelimit, per_ip_rps: 100 }\n";
    let (gate, _lists) = listed(10, &format!("{SENSITIVE}{ROUTES}")).await;
    let host = "h".repeat(1025);
    let with_host = |client: (&'static str, &'static str)| [client, ("host", host.as_str())];
    let suspect = with_host(SUSPECT[0]);
    for mode in ["auto", "always"] {
        gate.set_mode(mode).await;
        for request in [navigation("/", &suspect), api("/", &suspect)] {
            let reply = gate.send(request).await;
            reply.assert_error(StatusCode::BAD_REQUEST, "bad_request");
        }
        // Nor does anything depend on the lists where there is no gate.
        for path in ["/hooks/x", "/api/x"] {
            assert!(gate.send(api(path, &suspect)).await.has("x-upstream"));
        }
    }
    gate.set_mode("auto").await;
    // For anybody else nothing depends on it.
    let visitor = gate.send(navigation("/", &with_host(VISITOR[0]))).await;
    assert_eq!(visitor.status, StatusCode::OK);
    let status = gate
        .status_when("the visitor is ticked", |status| {
            status["global"]["rps"] == per_sec(1)
        })
        .await;
    // It is none of the rows that the lists count.
    assert_eq!(requests(&status, 0), [0, 0, 0]);

    // In a dry run it is one without a token, as for everybody.
    gate.set_mode("observe").await;
    for request in [navigation("/", &suspect), api("/", &suspect)] {
        assert!(gate.send(request).await.has("x-upstream"));
    }
    let status = gate.status().await;
    assert_eq!(requests(&status, 0), [0, 1, 1]);
    assert_eq!(would_refuse(&status), [1, 1]);
}

/// Whoever is on the allowlist is no suspect: nothing is asked, counted or recorded, also not
/// of a request that a suspect could not even get a challenge for.
#[tokio::test]
async fn an_allowlisted_client_is_no_suspect() {
    let allowlist = "allowlist: [\"203.0.113.0/29\"]\n";
    for mode in ["auto", "always"] {
        let extra = format!("mode: {mode}\n{SENSITIVE}{allowlist}");
        let (gate, _lists) = listed(10, &extra).await;
        assert_undisturbed(&gate, &SUSPECT).await;
        let cookie = mint_token(&gate, "203.0.113.7", "ua-1", 10).await;
        assert_undisturbed(&gate, &with(&cookie)).await;
        let host = "h".repeat(1025);
        let long_host = [SUSPECT[0], ("host", host.as_str())];
        assert_undisturbed(&gate, &long_host).await;
        // Somebody else, to know when all of that is ticked.
        gate.send(api("/", &VISITOR)).await;
        let status = gate
            .status_when("the visitor is ticked", |status| {
                status["global"]["rps"] == per_sec(1)
            })
            .await;
        assert_eq!(requests(&status, 0), [0, 0, 0]);
        assert_eq!(status["global"]["sources"]["tracked"], 1, "{status}");
    }
}

/// Files whose content is older than the test, so that nobody takes the time at which powgate
/// has read them for theirs.
fn age(lists: &Lists, name: &str, unix_secs: u64) {
    let file = std::fs::File::options()
        .append(true)
        .open(lists.path(name))
        .unwrap();
    file.set_modified(UNIX_EPOCH + Duration::from_secs(unix_secs))
        .unwrap();
}

#[tokio::test]
async fn a_list_follows_its_file_and_survives_a_broken_one() {
    let lists = Lists::with("bots", "203.0.113.7\n");
    age(&lists, "bots", 1_700_000_000);
    let gate = Gate::start(&format!("{CALM}{}", lists.yaml(10, &["bots"]))).await;
    let nothing = json!({ "verified": 0, "navigation": 0, "other": 0 });
    assert_eq!(
        gate.status().await["suspects"],
        json!([{
            "name": "bots",
            "networks": 1,
            "updated": 1_700_000_000,
            "requests": nothing,
            "problem": null,
        }])
    );
    assert_challenged(&gate, &SUSPECT).await;

    lists.put("bots", "203.0.113.8\n198.51.100.0/24\n");
    let status = gate
        .status_when("the list is renewed", |status| {
            status["suspects"][0]["networks"] == 2
        })
        .await;
    let updated = status["suspects"][0]["updated"].clone();
    assert!(updated.as_u64().unwrap() > 1_700_000_000, "{status}");
    assert_undisturbed(&gate, &SUSPECT).await;
    for new in [NEIGHBOUR, VISITOR] {
        assert_challenged(&gate, &new).await;
    }

    // What a failed download leaves behind, and nothing at all.
    let page = "<!DOCTYPE html>\n<title>429 Too Many Requests</title>\n";
    for (text, problem) in [(Some(page), "line 1 is neither"), (None, "cannot be read")] {
        match text {
            Some(text) => lists.put("bots", text),
            None => lists.remove("bots"),
        }
        let status = gate
            .status_when("the problem is noticed", |status| {
                let text = status["suspects"][0]["problem"].as_str();
                text.is_some_and(|text| text.contains(problem))
            })
            .await;
        let list = &status["suspects"][0];
        let shown = lists.path("bots").display().to_string();
        assert!(list["problem"].as_str().unwrap().starts_with(&shown));
        assert_eq!((&list["networks"], &list["updated"]), (&json!(2), &updated));
        assert_undisturbed(&gate, &SUSPECT).await;
        assert_challenged(&gate, &VISITOR).await;
    }

    lists.put("bots", "203.0.113.7\n");
    let status = gate
        .status_when("the list is good again", |status| {
            status["suspects"][0]["problem"].is_null()
        })
        .await;
    assert_eq!(status["suspects"][0]["networks"], 1);
    assert_challenged(&gate, &SUSPECT).await;
    assert_undisturbed(&gate, &VISITOR).await;
}

/// powgate stands in front of a website: it starts without the file, which a cron job may
/// bring later.
#[tokio::test]
async fn a_list_that_is_not_there_yet_is_empty_until_it_is() {
    let lists = Lists::new();
    let gate = Gate::start(&format!("{CALM}{}", lists.yaml(10, &["bots"]))).await;
    let status = gate.status().await;
    let list = &status["suspects"][0];
    assert_eq!(
        (&list["networks"], &list["updated"]),
        (&json!(0), &Value::Null)
    );
    let problem = list["problem"].as_str().unwrap();
    assert!(problem.contains("cannot be read"), "{problem}");
    assert_undisturbed(&gate, &SUSPECT).await;

    lists.put("bots", "203.0.113.7\n");
    let status = gate
        .status_when("the list is there", |status| {
            status["suspects"][0]["networks"] == 1
        })
        .await;
    assert_eq!(status["suspects"][0]["problem"], Value::Null, "{status}");
    assert_eq!(assert_challenged(&gate, &SUSPECT).await, 10);
}

/// While a big list is read and takes the place of another one, every request is answered, and
/// by one of the two: never by none of them, or by a part of one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_answer_is_lost_or_wrong_while_a_big_list_is_renewed() {
    const SIZE: usize = 150_000;
    // The addresses of the two versions differ, except for that of the suspect.
    let big = |version: usize| {
        let mut text = String::from("203.0.113.7\n");
        for n in 0..SIZE {
            let (high, low) = (n >> 16, n & 0xffff);
            text.push_str(&format!(
                "2001:db8:{version}:{high:x}::{low:x} ; EXAMPLE{n}\n"
            ));
        }
        text
    };
    let lists = Lists::with("bots", &big(1));
    let gate = Gate::start(&format!("{CALM}{}", lists.yaml(10, &["bots"]))).await;
    assert_eq!(gate.status().await["suspects"][0]["networks"], SIZE + 1);
    lists.put("bots", &(big(2) + "192.0.2.1\n"));

    // Connections that are kept: with new ones for every turn, the machine would soon have no
    // ports left.
    let mut suspect = Connection::open(gate.addr).await;
    let mut visitor = Connection::open(gate.addr).await;
    let mut admin = Connection::open(gate.admin).await;
    let mut asked = 0;
    let started = std::time::Instant::now();
    loop {
        let suspect = suspect.send(api("/", &SUSPECT));
        let visitor = visitor.send(api("/", &VISITOR));
        let both = async { tokio::join!(suspect, visitor) };
        let answers = tokio::time::timeout(AT_ONCE, both).await;
        let (suspect, visitor) = answers.expect("an answer is late");
        suspect.assert_error(StatusCode::TOO_MANY_REQUESTS, "challenge_required");
        assert_eq!(visitor.status, StatusCode::OK);
        asked += 1;
        let status = request("GET", "/status", &[("host", "localhost")], "");
        if admin.send(status).await.json()["suspects"][0]["networks"] == SIZE + 2 {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "no renewal");
    }
    assert_eq!(requests(&gate.status().await, 0), [0, 0, asked]);
    assert_challenged(&gate, &[("x-forwarded-for", "2001:db8:2::7")]).await;
    assert_undisturbed(&gate, &[("x-forwarded-for", "2001:db8:1::7")]).await;
}

/// A pipe that nobody writes to takes the place of a file: whoever opens it waits for ever, as
/// for a file system that does not answer.
#[cfg(unix)]
#[tokio::test]
async fn a_file_system_that_hangs_stops_nothing() {
    let lists = Lists::with("hangs", "203.0.113.7\n");
    lists.put("other", "192.0.2.1\n");
    let suspects = lists.yaml(10, &["hangs", "other"]);
    let mut gate = Gate::start(&format!("{SENSITIVE}{suspects}")).await;
    let pipe = lists.path("pipe");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    std::fs::rename(&pipe, lists.path("hangs")).unwrap();

    // Another list is renewed. That takes two looks at its file, and one at the pipe is enough.
    lists.put("other", "192.0.2.1\n198.51.100.7\n");
    let status = gate
        .status_when("the other list is renewed", |status| {
            status["suspects"][1]["networks"] == 2
        })
        .await;
    assert_eq!(status["suspects"][0]["networks"], 1, "{status}");
    // Requests are answered, with the list that was there before.
    for suspect in [SUSPECT, VISITOR] {
        assert_eq!(assert_challenged(&gate, &suspect).await, 10);
    }
    assert_undisturbed(&gate, &NEIGHBOUR).await;
    // The engines tick.
    let mut neighbour = Connection::open(gate.addr).await;
    while neighbour.send(api("/", &NEIGHBOUR)).await.has("x-upstream") {}
    gate.status_when("a tick", |status| status["global"]["sources"]["gated"] == 1)
        .await;
    // And nobody waits for that file at the end.
    drop(neighbour);
    let server = gate.begin_shutdown();
    tokio::time::timeout(AT_ONCE, server)
        .await
        .expect("powgate waits for the file")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn metrics_and_status_show_every_list() {
    const NETWORKS: &str = "powgate_suspect_list_networks";
    const MODIFIED: &str = "powgate_suspect_list_modified_time_seconds";
    const REQUESTS: &str = "powgate_suspect_requests_total";
    let lists = Lists::with("bots", "203.0.113.7\n203.0.113.9\n203.0.113.9 ; again\n");
    lists.put("more_bots-2", "203.0.113.7/32\n");
    age(&lists, "bots", 1_700_000_000);
    age(&lists, "more_bots-2", 1_700_000_001);
    let names = ["bots", "more_bots-2", "missing"];
    let gate = Gate::start(&format!("{CALM}{}", lists.yaml(10, &names))).await;

    // Everything is there from the start.
    let scrape = gate.scrape().await;
    let families = scrape.families();
    for family in [
        (NETWORKS, "gauge"),
        (MODIFIED, "gauge"),
        (REQUESTS, "counter"),
    ] {
        assert!(families.contains(&family), "{families:?}");
    }
    for (list, networks, modified) in [
        ("bots", 2.0, 1_700_000_000.0),
        ("more_bots-2", 1.0, 1_700_000_001.0),
        // An alert about a file that is too old also notices one that has never been there.
        ("missing", 0.0, 0.0),
    ] {
        assert_eq!(scrape.get(NETWORKS, &[("list", list)]), networks);
        assert_eq!(scrape.get(MODIFIED, &[("list", list)]), modified);
        for kind in ["verified", "navigation", "other"] {
            assert_eq!(scrape.get(REQUESTS, &[("list", list), ("kind", kind)]), 0.0);
        }
    }
    assert_eq!(scrape.series(NETWORKS).len(), 3);
    assert_eq!(scrape.series(MODIFIED).len(), 3);
    assert_eq!(scrape.series(REQUESTS).len(), 9);

    // One client is on two lists, another one on the first only.
    let cookie = mint_token(&gate, "203.0.113.7", "ua-1", 10).await;
    let with_token = with(&cookie);
    for _ in 0..3 {
        assert_eq!(gate.send(api("/", &with_token)).await.status, 200);
    }
    assert_challenged(&gate, &SUSPECT).await;
    let other = [("x-forwarded-for", "203.0.113.9")];
    gate.send(api("/", &other)).await;
    assert_undisturbed(&gate, &VISITOR).await;
    let (scrape, status) = (gate.scrape().await, gate.status().await);
    for (n, (list, expected)) in names
        .into_iter()
        .zip([[3, 1, 2], [3, 1, 1], [0, 0, 0]])
        .enumerate()
    {
        assert_eq!(status["suspects"][n]["name"], list);
        assert_eq!(requests(&status, n), expected, "{list}");
        for (kind, count) in ["verified", "navigation", "other"]
            .into_iter()
            .zip(expected)
        {
            let labels = [("list", list), ("kind", kind)];
            assert_eq!(scrape.get(REQUESTS, &labels), count as f64, "{labels:?}");
        }
    }

    // Without the key there is nothing about it.
    let gate = Gate::start(CALM).await;
    let scrape = gate.scrape().await;
    for name in [NETWORKS, MODIFIED, REQUESTS] {
        assert!(!scrape.has(name), "{name}");
    }
    assert!(gate.status().await.get("suspects").is_none());
}
