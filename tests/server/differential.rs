//! The same requests to a powgate in front of an application and, as checks, to one beside a
//! front proxy with the same settings (PROTOCOL.md §7.11): both must decide the same. What the
//! first one forwards, the second one lets through; what the first one refuses, the second one
//! refuses with the same answer, or for Nginx with a description that leads to that answer.
//!
//! Requests are written byte by byte, so that they can contain what no HTTP client sends.
//!
//! Left out on purpose, because there is nothing to compare: requests that a front proxy
//! never describes like this (`*`, absolute form, a fragment), `CONNECT`, which powgate cannot
//! forward but judge, and the limits for what it holds open while it forwards.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use powgate::clientip::{ClientContext, IpBlock};
use powgate::config::Secret;
use powgate::token::{self, Kid, TokenKey};
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::support::{
    Gate, HOST, Lists, Upstream, beside, challenge_json, challenge_text, group, now, yaml,
};

/// A request as its visitor sends it, and the address that the front proxy sees.
#[derive(Clone, Debug)]
struct Asked {
    method: String,
    target: Vec<u8>,
    host: String,
    /// The value of `X-Forwarded-For`.
    client: String,
    headers: Vec<(&'static str, String)>,
}

impl Asked {
    fn new(method: &str, target: impl AsRef<[u8]>) -> Asked {
        Asked {
            method: method.to_owned(),
            target: target.as_ref().to_vec(),
            host: HOST.to_owned(),
            client: "203.0.113.7".to_owned(),
            headers: Vec::new(),
        }
    }

    fn with(mut self, name: &'static str, value: &str) -> Asked {
        self.headers.push((name, value.to_owned()));
        self
    }

    fn from(mut self, client: &str) -> Asked {
        self.client = client.to_owned();
        self
    }

    /// The header lines that all kinds of request have in common.
    fn lines(&self) -> Vec<u8> {
        let mut lines = format!(
            "X-Forwarded-For: {}\r\nX-Forwarded-Host: {}\r\n",
            self.client, self.host
        );
        for (name, value) in &self.headers {
            lines.push_str(&format!("{name}: {value}\r\n"));
        }
        lines.into_bytes()
    }

    /// The request as it comes to `listen`, with these further lines.
    fn itself(&self, more: &str) -> Vec<u8> {
        [
            self.method.as_bytes(),
            b" ",
            &self.target,
            b" HTTP/1.1\r\nHost: ",
            self.host.as_bytes(),
            b"\r\n",
            more.as_bytes(),
            &self.lines(),
            b"\r\n",
        ]
        .concat()
    }

    /// The check about it, with these two headers for the target and the method.
    fn check(&self, [uri, method]: [&str; 2]) -> Vec<u8> {
        [
            b"GET /check HTTP/1.1\r\nHost: powgate:8081\r\n",
            uri.as_bytes(),
            b": ",
            &self.target,
            format!("\r\n{method}: {}\r\n", self.method).as_bytes(),
            &self.lines(),
            b"\r\n",
        ]
        .concat()
    }
}

/// An answer, without what is different every time: the date, and when and with which random
/// part a challenge was made.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Answer {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    /// It does not come from powgate's own code, but from hyper, which could not read the
    /// request.
    fn is_hypers(&self) -> bool {
        self.status == 400 && self.body.is_empty()
    }
}

/// An HTTP/1.1 client for requests of any kind. It keeps its connection.
struct Client {
    addr: SocketAddr,
    connection: Option<TcpStream>,
}

impl Client {
    fn new(addr: SocketAddr) -> Client {
        Client {
            addr,
            connection: None,
        }
    }

    /// Sends `request` and reads the answer, which has no body if the method is `HEAD`.
    async fn send(&mut self, request: &[u8], head: bool) -> Answer {
        let mut stream = match self.connection.take() {
            Some(stream) => stream,
            None => {
                let stream = TcpStream::connect(self.addr).await.unwrap();
                stream.set_nodelay(true).unwrap();
                stream
            }
        };
        let asked_at = now();
        stream.write_all(request).await.unwrap();
        let mut received = Vec::new();
        let end = loop {
            if let Some(at) = received.windows(4).position(|four| four == b"\r\n\r\n") {
                break at + 4;
            }
            let read = stream.read_buf(&mut received).await.unwrap();
            assert_ne!(read, 0, "no answer to {}", String::from_utf8_lossy(request));
        };
        let start = String::from_utf8(received[..end].to_vec()).unwrap();
        let mut lines = start.trim_end().split("\r\n");
        let status = lines.next().unwrap().split(' ').nth(1).unwrap();
        let mut headers = BTreeMap::new();
        for line in lines {
            let (name, value) = line.split_once(": ").unwrap();
            // The echo of the application has two `set-cookie`; nothing here depends on them.
            headers.insert(name.to_ascii_lowercase(), value.to_owned());
        }
        let length = headers
            .get("content-length")
            .map_or(0, |n| n.parse().unwrap());
        let length = if head { 0 } else { length };
        while received.len() < end + length {
            assert_ne!(stream.read_buf(&mut received).await.unwrap(), 0);
        }
        assert_eq!(received.len(), end + length);
        let mut body = String::from_utf8(received.split_off(end)).unwrap();
        if headers.remove("connection").as_deref() != Some("close") {
            self.connection = Some(stream);
        }
        headers.remove("date");
        if body.contains("powgate-challenge") {
            body = without_random_parts(&body, asked_at);
        }
        Answer {
            status: status.parse().unwrap(),
            headers,
            body,
        }
    }
}

/// A challenge page, for which somebody has asked at `asked_at`, with a fixed challenge in the
/// place of its own.
fn without_random_parts(page: &str, asked_at: u64) -> String {
    let text = challenge_text(page);
    let challenge: Value = serde_json::from_str(&text).unwrap();
    assert!((asked_at..=now()).contains(&challenge["ts"].as_u64().unwrap()));
    let mut fixed = text.clone();
    for (key, value) in [("ts", "0"), ("rand", "\"R\""), ("seed", "\"S\"")] {
        fixed = fixed.replace(
            &format!("\"{key}\":{}", challenge[key]),
            &format!("\"{key}\":{value}"),
        );
    }
    assert!(fixed.contains(r#""ts":0,"#) && fixed.contains(r#""rand":"R","seed":"S""#));
    page.replace(&text, &fixed)
}

/// What becomes of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Fate {
    /// It gets to the application.
    Through,
    Refused(Answer),
}

/// What the three instances of a [`Trio`] make of the same request.
struct Answers {
    proxy: Fate,
    traefik: Answer,
    /// With the page that Nginx has fetched, if there is one.
    nginx: Answer,
}

impl Answers {
    /// Asserts that they are the same for `asked`, and returns what all three say.
    #[track_caller]
    fn agreed(self, asked: &Asked) -> Fate {
        let shown = || format!("{asked:?} {}", String::from_utf8_lossy(&asked.target));
        assert_same(&self.proxy, self.traefik, &shown);
        assert_same(&self.proxy, self.nginx, &shown);
        self.proxy
    }
}

/// How many requests an instance has counted, by action and outcome, as `would_refuse` what
/// a dry run would have refused, and by list and kind those of suspects.
type Counts = BTreeMap<(String, String), u64>;

/// How long after its start an instance first drops the keys of its limiters that are idle:
/// `CLEANUP_INTERVAL` in `src/server/mod.rs`. Where the limits are out of reach, all of them are.
const FIRST_CLEANUP: Duration = Duration::from_secs(10);

/// Three instances with the same settings and the same secret: in front of an application,
/// beside Traefik (which is like Caddy) and beside Nginx.
struct Trio {
    /// Before the first of them was started.
    started: Instant,
    gates: [Gate; 3],
    /// What [`Trio::assert_same_counts`] leaves out.
    forgotten: [Counts; 3],
    proxy: Client,
    traefik: Client,
    nginx: Client,
    pages: Client,
    key: TokenKey,
}

impl Trio {
    async fn start(extra: &str) -> Trio {
        let started = Instant::now();
        let secret = Secret::generate().unwrap();
        let upstream = Upstream::start().await;
        let config = yaml(upstream.addr, extra);
        let proxy = Gate::start_with(upstream, &config, secret.clone()).await;
        let traefik = beside("traefik", extra);
        let traefik = Gate::start_with(Upstream::start().await, &traefik, secret.clone()).await;
        let nginx = beside("nginx", extra);
        let nginx = Gate::start_with(Upstream::start().await, &nginx, secret.clone()).await;
        Trio {
            proxy: Client::new(proxy.addr),
            traefik: Client::new(traefik.check.unwrap()),
            nginx: Client::new(nginx.check.unwrap()),
            pages: Client::new(nginx.addr),
            started,
            gates: [proxy, traefik, nginx],
            forgotten: Default::default(),
            key: TokenKey {
                kid: Kid::default(),
                secret,
            },
        }
    }

    /// Asks all three about the same request and returns what they agree on.
    async fn ask(&mut self, asked: &Asked) -> Fate {
        self.answers(asked).await.agreed(asked)
    }

    /// Asks all three about the same request.
    async fn answers(&mut self, asked: &Asked) -> Answers {
        let head = asked.method == "HEAD";
        let proxy = self.proxy.send(&asked.itself(""), head).await;
        let proxy = match proxy.header("x-upstream") {
            Some(_) => Fate::Through,
            None => Fate::Refused(proxy),
        };

        let names = ["X-Forwarded-Uri", "X-Forwarded-Method"];
        let mut traefik = self.traefik.send(&asked.check(names), false).await;
        let names = ["X-Original-URI", "X-Original-Method"];
        let mut nginx = self.nginx.send(&asked.check(names), false).await;
        if head {
            // The check is a GET, so its answer has a body, and the proxy drops it.
            traefik.body.clear();
            nginx.body.clear();
        }
        if let Some(description) = nginx.header("x-powgate-answer") {
            assert_eq!(nginx.status, 401, "{asked:?}");
            // Nginx fetches the page with the request itself.
            let more = format!("X-Powgate-Answer: {description}\r\n");
            nginx = self.pages.send(&asked.itself(&more), head).await;
            assert_ne!(nginx.status, 200, "{asked:?}");
        }
        Answers {
            proxy,
            traefik,
            nginx,
        }
    }

    async fn set_mode(&self, mode: &str) {
        for gate in &self.gates {
            gate.set_mode(mode).await;
        }
    }

    /// A token cookie for the client of `asked`, for `bits` and with an expiry `ttl` seconds
    /// from now.
    fn cookie(&self, asked: &Asked, bits: u8, ttl: i64) -> String {
        let agent = asked.headers.iter().find(|(name, _)| *name == "user-agent");
        let client = asked.client.split(", ").last().unwrap();
        let context = ClientContext::new(
            asked.host.as_bytes(),
            IpBlock::new(client.parse().unwrap(), 24, 64),
            agent.map(|(_, value)| value.as_bytes()),
        )
        .unwrap();
        let exp = now().checked_add_signed(ttl).unwrap();
        format!("powgate={}", token::issue(&self.key, exp, bits, &context))
    }

    /// What each of the three has counted so far, whatever it calls it.
    async fn counts(&self) -> [Counts; 3] {
        let [proxy, traefik, nginx] = &self.gates;
        let (proxy, traefik, nginx) =
            tokio::join!(proxy.scrape(), traefik.scrape(), nginx.scrape());
        [proxy, traefik, nginx].map(|scrape| {
            let mut counts = Counts::new();
            let name = "powgate_requests_total";
            for labels in scrape.series(name) {
                let (action, outcome) = (&labels["action"], &labels["outcome"]);
                let count = scrape.get(name, &[("action", action), ("outcome", outcome)]);
                let outcome = outcome.replace("allowed", "forwarded");
                *counts.entry((action.clone(), outcome)).or_default() += count as u64;
            }
            for (kind, count) in scrape.counted("powgate_would_refuse_total", "kind") {
                counts.insert(("would_refuse".to_owned(), kind.to_owned()), count);
            }
            let name = "powgate_suspect_requests_total";
            if scrape.has(name) {
                for labels in scrape.series(name) {
                    let (list, kind) = (&labels["list"], &labels["kind"]);
                    let count = scrape.get(name, &[("list", list), ("kind", kind)]);
                    counts.insert((format!("list {list}"), kind.clone()), count as u64);
                }
            }
            counts
        })
    }

    /// Leaves what has been counted so far out of [`Trio::assert_same_counts`].
    async fn forget_counts(&mut self) {
        self.forgotten = self.counts().await;
    }

    /// Asserts that all three have counted the same, and that their limiters know as many
    /// tokens, networks and routes: most limits here are out of reach, so that nothing else
    /// shows that a limiter was asked.
    async fn assert_same_counts(&self) {
        let mut limiters = Vec::new();
        for gate in &self.gates {
            limiters.push(gate.status().await["limiters"].clone());
        }
        // After that, one may have dropped its idle keys already, and another one not yet.
        if self.started.elapsed() >= FIRST_CLEANUP {
            for limiters in &mut limiters {
                let hits = limiters["overflow_hits"].clone();
                *limiters = serde_json::json!({ "overflow_hits": hits });
            }
        }
        assert_eq!(limiters[0], limiters[1]);
        assert_eq!(limiters[0], limiters[2]);

        let mut counts = self.counts().await;
        for (counts, forgotten) in counts.iter_mut().zip(&self.forgotten) {
            for (what, count) in forgotten {
                *counts.get_mut(what).unwrap() -= count;
            }
            counts.retain(|_, count| *count > 0);
        }
        assert_eq!(counts[0], counts[1]);
        assert_eq!(counts[0], counts[2]);
        assert!(!counts[0].is_empty());
    }
}

/// Asserts that `answer`, which a visitor gets beside a proxy, is what `expected` says.
#[track_caller]
fn assert_same(expected: &Fate, answer: Answer, shown: &impl Fn() -> String) {
    match expected {
        Fate::Through => {
            assert_eq!(answer.status, 200, "{}\n{answer:?}", shown());
            assert_eq!(answer.body, "", "{}", shown());
        }
        // hyper refuses a request line that it cannot read before powgate sees it. In a check
        // powgate reads the same bytes in a header.
        Fate::Refused(refusal) if refusal.is_hypers() => {
            assert_eq!(answer.status, 400, "{}\n{answer:?}", shown());
        }
        Fate::Refused(refusal) => assert_eq!(answer, *refusal, "{}", shown()),
    }
}

/// Kinds of refusal, to see that a test has met them.
fn kind(fate: &Fate) -> &'static str {
    match fate {
        Fate::Through => "through",
        Fate::Refused(answer) if answer.is_hypers() => "unreadable",
        Fate::Refused(answer) => match (answer.status, answer.body.as_str()) {
            (503, _) => "challenge",
            (429, r#"{"error":"challenge_required"}"#) => "challenge_required, JSON",
            (429, r#"{"error":"rate_limited"}"#) => "rate_limited, JSON",
            (429, "") => "429 to HEAD",
            (429, body) if body.contains(r#"data-reason="challenge_required""#) => {
                "challenge_required, HTML"
            }
            (429, body) if body.contains(r#"data-reason="rate_limited""#) => "rate_limited, HTML",
            (414, _) => "uri_too_long",
            (400, _) => "bad_request",
            other => panic!("{other:?}"),
        },
    }
}

/// Levels that no traffic of a test reaches: in mode `always` the gate asks for 9 bits, on
/// `/search` for 10.
const OUT_OF_REACH: &str = "adaptive: { levels: [{ bits: 9, rps: 1000000 }] }\n";

/// Every kind of route, limits that no test reaches by chance, and an allowlisted network.
const SETTINGS: &str = "allowlist: [\"192.0.2.0/24\", \"2001:db8:7::/48\"]\n\
     limits: { per_token_rps: 100000, per_token_burst: 100000, per_block_rps: 100000, \
     per_block_burst: 100000 }\n\
     routes:\n  - { prefix: /hooks/, action: pass }\n  \
     - { prefix: /oauth/callback, action: pass }\n  \
     - { prefix: /api/, action: ratelimit, per_ip_rps: 100000 }\n  \
     - { prefix: /admin/, action: challenge }\n  \
     - prefix: /search\n    action: challenge\n    \
     adaptive: { levels: [{ bits: 10, rps: 1000000 }] }\n";

/// One path for every kind of route, and one that no route matches.
const TARGETS: [&str; 5] = ["/hooks/x", "/api/x?q=1", "/admin/x", "/search?q=a", "/page"];

/// The forms of a request that the gate distinguishes.
fn forms(target: &str) -> Vec<Asked> {
    let html = "text/html,application/xhtml+xml";
    vec![
        Asked::new("GET", target).with("accept", html),
        Asked::new("HEAD", target).with("accept", html),
        Asked::new("POST", target).with("accept", html),
        Asked::new("GET", target).with("accept", "application/json"),
        Asked::new("HEAD", target),
        Asked::new("GET", target)
            .with("accept", html)
            .with("sec-fetch-mode", "cors"),
        Asked::new("GET", target)
            .with("sec-fetch-mode", "navigate")
            .with("accept-language", "tr-TR,tr;q=0.9"),
        Asked::new("PROPFIND", target)
            .with("sec-fetch-mode", "navigate")
            .with("accept-language", "tr"),
        // Methods are case-sensitive, so this one is no navigation.
        Asked::new("get", target).with("accept", html),
    ]
}

/// Two clients, and two that are allowlisted.
const CLIENTS: [&str; 4] = ["203.0.113.7", "192.0.2.7", "2001:db8::7", "2001:db8:7::1"];

/// Asks about every combination of the decision table (PROTOCOL.md §7.4) in the state that
/// the three are in: action, allowlisted or not, token, form of the request. Returns how often
/// each kind of answer came.
async fn every_row(trio: &mut Trio) -> BTreeMap<&'static str, usize> {
    every_row_for(trio, &CLIENTS, |_, _| {}).await
}

/// One of these combinations.
struct Row {
    target: &'static str,
    client: String,
    /// The difficulty of its token, if that is valid.
    bits: Option<u8>,
}

/// The same for these clients. `check` hears what became of every request.
async fn every_row_for(
    trio: &mut Trio,
    clients: &[&str],
    mut check: impl FnMut(Row, &Fate),
) -> BTreeMap<&'static str, usize> {
    let mut kinds = BTreeMap::new();
    for target in TARGETS {
        for &client in clients {
            for form in forms(target) {
                let asked = form.from(client).with("user-agent", "ua-1");
                let mut other = asked.clone();
                other.headers.last_mut().unwrap().1 = "ua-2".to_owned();
                for (bits, cookie) in [
                    (None, None),
                    (Some(10), Some(trio.cookie(&asked, 10, 60))),
                    // Enough for `/page`, too few bits for `/search`.
                    (Some(9), Some(trio.cookie(&asked, 9, 60))),
                    (Some(8), Some(trio.cookie(&asked, 8, 60))),
                    (None, Some(trio.cookie(&asked, 22, -1))),
                    (None, Some(trio.cookie(&other, 22, 60))),
                    (None, Some("powgate=v1.k1.nonsense; a=b".to_owned())),
                ] {
                    let mut asked = asked.clone();
                    if let Some(cookie) = &cookie {
                        asked = asked.with("cookie", cookie);
                    }
                    let fate = trio.ask(&asked).await;
                    *kinds.entry(kind(&fate)).or_default() += 1;
                    let client = client.to_owned();
                    check(
                        Row {
                            target,
                            client,
                            bits,
                        },
                        &fate,
                    );
                }
            }
        }
    }
    kinds
}

#[tokio::test]
async fn every_row_of_the_decision_table_in_every_mode() {
    let all = TARGETS.len() * 4 * forms("/").len() * 7;
    for mode in ["off", "observe", "auto", "always"] {
        // New instances for each mode, so that this takes much less than `FIRST_CLEANUP`, also
        // on a slow machine.
        let mut trio = Trio::start(&format!("mode: {mode}\n{OUT_OF_REACH}{SETTINGS}")).await;
        let kinds = every_row(&mut trio).await;
        trio.assert_same_counts().await;
        if mode != "always" {
            // Level 0: everything gets through.
            assert_eq!(kinds, [("through", all)].into(), "{mode}");
            continue;
        }
        let refusals = [
            "challenge",
            "challenge_required, JSON",
            "challenge_required, HTML",
            "429 to HEAD",
        ];
        for kind in refusals.iter().chain(&["through"]) {
            assert!(
                kinds.get(kind).is_some_and(|&n| n > 30),
                "{kind}: {kinds:?}"
            );
        }
        assert_eq!(kinds.len(), 5, "{kinds:?}");
    }
}

/// The rows for clients on lists of suspects, against the rules of PROTOCOL.md §7.4 written
/// down once more: what all three do together could still be wrong.
#[tokio::test]
async fn every_row_for_suspects_in_every_mode() {
    // On both lists, on one, on none although next to one that is, allowlisted, and with an
    // address that is not public.
    const BOTH: &str = "203.0.113.7";
    const ONE: &str = "2001:db8::7";
    const CLIENTS: [&str; 5] = [BOTH, ONE, "203.0.113.8", "192.0.2.7", "10.1.2.3"];
    let lists = Lists::with("some", "203.0.113.7\n192.0.2.0/24\n10.0.0.0/8\n");
    lists.put("more", "2001:db8::/48\n203.0.113.6/31\n");
    // More than the levels ask for on most paths, and less: the larger one counts.
    for (suspects, mode) in [
        (10, "off"),
        (10, "observe"),
        (10, "auto"),
        (10, "always"),
        (8, "auto"),
        (8, "always"),
    ] {
        let mut trio = Trio::start(&format!(
            "mode: {mode}\n{OUT_OF_REACH}{SETTINGS}{}",
            lists.yaml(suspects, &["some", "more"])
        ))
        .await;
        let mut expected = Counts::new();
        let kinds = every_row_for(&mut trio, &CLIENTS, |row, fate| {
            let Row {
                target,
                client,
                bits,
            } = row;
            let context = format!("{mode}, {suspects}: {client} {target} {bits:?}: {fate:?}");
            let gated = !target.starts_with("/hooks") && !target.starts_with("/api");
            let on: &[&str] = match &client[..] {
                _ if !gated || mode == "off" => &[],
                BOTH => &["some", "more"],
                ONE => &["more"],
                _ => &[],
            };
            // What the levels ask for, and what the lists do.
            let level = match (mode, target) {
                _ if !gated || client == "192.0.2.7" => None,
                ("always", "/search?q=a") => Some(10),
                ("always", _) => Some(9),
                _ => None,
            };
            let list = (!on.is_empty()).then_some(suspects);
            let required = level.max(list);
            let enough = required.is_none_or(|required| bits.is_some_and(|b| b >= required));
            let refused = match fate {
                Fate::Through => None,
                Fate::Refused(answer) => Some(answer),
            };
            let expect_refusal = !enough && mode != "observe";
            assert_eq!(refused.is_some(), expect_refusal, "{context}");
            if let Some(answer) = refused
                && answer.body.contains("powgate-challenge")
            {
                let challenge = challenge_json(&answer.body);
                assert_eq!(challenge["bits"], required.unwrap(), "{context}");
            }
            for list in on {
                let kind = if enough { "verified" } else { "refused" };
                let key = (format!("list {list}"), kind.to_owned());
                *expected.entry(key).or_default() += 1;
            }
        })
        .await;
        trio.assert_same_counts().await;
        // Whether a refusal is one of a navigation is not up to the lists. The kinds add up.
        let [counts, ..] = trio.counts().await;
        let mut counted = Counts::new();
        for ((list, kind), count) in counts {
            if list.starts_with("list ") && count > 0 {
                let kind = kind
                    .replace("navigation", "refused")
                    .replace("other", "refused");
                *counted.entry((list, kind)).or_default() += count;
            }
        }
        assert_eq!(counted, expected, "{mode}, {suspects}");
        assert_eq!(expected.is_empty(), mode == "off");
        assert_eq!(
            kinds.len() > 1,
            matches!(mode, "auto" | "always"),
            "{kinds:?}"
        );
    }
}

/// Sends `load` to all three until `arrived` is true of the status of each, for which a slow
/// machine may need more than one attempt. The answers are not compared: levels change at ticks,
/// which come at another moment in each, so one may refuse what another one lets through.
async fn load_until(trio: &mut Trio, load: &[Asked], arrived: impl Fn(&Value) -> bool) {
    for _ in 0..10 {
        for asked in load {
            trio.answers(asked).await;
        }
        // The next tick.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let mut all = true;
        for gate in &trio.gates {
            all &= arrived(&gate.status().await);
        }
        if all {
            return;
        }
    }
    panic!("the load has no effect");
}

/// The rows again with a level that traffic has raised, for everyone.
#[tokio::test]
async fn every_row_with_a_level_that_traffic_has_raised() {
    let mut trio = Trio::start(&format!(
        "adaptive: {{ window: 1s, cooldown: 1h, levels: [{{ bits: 9, rps: 20 }}] }}\n{SETTINGS}"
    ))
    .await;
    let load: Vec<Asked> = (0..60)
        .map(|i| Asked::new("GET", "/").from(&group(i)))
        .collect();
    load_until(&mut trio, &load, |status| status["global"]["level"] == 1).await;
    trio.forget_counts().await;
    let refused = every_row(&mut trio).await;
    assert!(refused["challenge"] > 50, "{refused:?}");
    trio.assert_same_counts().await;
    // A dry run decides the same and lets everything through, which only the counts show.
    trio.set_mode("observe").await;
    let observed = every_row(&mut trio).await;
    assert_eq!(observed.keys().collect::<Vec<_>>(), [&"through"]);
    trio.assert_same_counts().await;
}

/// A group with a level of its own, and one without.
#[tokio::test]
async fn a_group_that_floods_is_judged_alike() {
    let mut trio = Trio::start(&format!(
        "adaptive: {{ window: 1s, cooldown: 1h, levels: [{{ bits: 9, rps: 40 }}] }}\n{SETTINGS}"
    ))
    .await;
    let flooder = Asked::new("GET", "/page").with("accept", "text/html");
    load_until(&mut trio, &vec![flooder.clone(); 40], |status| {
        assert_eq!(status["global"]["level"], 0, "{status}");
        status["global"]["sources"]["gated"] == 1
    })
    .await;
    // Its /24, with any address; not its neighbour, and nobody else.
    for (client, expected) in [
        ("203.0.113.7", "challenge"),
        ("203.0.113.200", "challenge"),
        ("203.0.114.7", "through"),
        ("198.51.100.7", "through"),
        ("192.0.2.7", "through"),
    ] {
        let fate = trio.ask(&flooder.clone().from(client)).await;
        assert_eq!(kind(&fate), expected, "{client}");
    }
}

/// The limiters admit the same request and refuse the same one. Each of them admits one more
/// after a second, so the answers only say something if all of them came within one.
#[tokio::test]
async fn limiters_refuse_the_same_request() {
    for _ in 0..10 {
        let mut trio = Trio::start(&format!(
            "{OUT_OF_REACH}limits: {{ per_token_rps: 1, per_token_burst: 3, per_block_rps: 1, \
             per_block_burst: 5 }}\nmode: always\nroutes:\n  \
             - {{ prefix: /api/, action: ratelimit, per_ip_rps: 1, burst: 4 }}\n"
        ))
        .await;
        let html = |target: &str| {
            Asked::new("GET", target)
                .with("accept", "text/html")
                .with("user-agent", "ua-1")
        };
        let json = |target: &str, agent| Asked::new("GET", target).with("user-agent", agent);
        let with_token = |asked: Asked| {
            let cookie = trio.cookie(&asked, 9, 60);
            asked.with("cookie", &cookie)
        };
        let page = with_token(html("/page"));
        let first = with_token(json("/page", "ua-1"));
        let second = with_token(json("/page", "ua-2"));
        let requests = [
            // The limit of a route: four at once.
            (json("/api/x", "ua-1"), "through"),
            (json("/api/x", "ua-1"), "through"),
            (json("/api/x", "ua-1"), "through"),
            (json("/api/x", "ua-1"), "through"),
            (json("/api/x", "ua-1"), "rate_limited, JSON"),
            (html("/api/x"), "rate_limited, HTML"),
            // That of a token: three.
            (first.clone(), "through"),
            (first.clone(), "through"),
            (page.clone(), "through"),
            (first.clone(), "rate_limited, JSON"),
            (page, "rate_limited, HTML"),
            // That of the network, over all of its tokens: five.
            (second.clone(), "through"),
            (second.clone(), "through"),
            (second, "rate_limited, JSON"),
        ];

        let began = Instant::now();
        let mut answers = Vec::new();
        for (asked, _) in &requests {
            answers.push(trio.answers(asked).await);
        }
        if began.elapsed() >= Duration::from_secs(1) {
            // Too slow this time. New instances have new limiters.
            continue;
        }
        for ((asked, expected), answers) in requests.iter().zip(answers) {
            let fate = answers.agreed(asked);
            assert_eq!(kind(&fate), *expected, "{asked:?}");
            if let Fate::Refused(answer) = fate {
                assert_eq!(answer.header("retry-after"), Some("1"));
            }
        }
        trio.assert_same_counts().await;
        return;
    }
    panic!("a few requests took longer than a second, ten times in a row");
}

/// The paths of the test vectors, among them every kind of suspicious one.
fn vector_paths() -> Vec<Vec<u8>> {
    let vectors: Value =
        serde_json::from_str(include_str!("../../docs/vectors/vectors.json")).unwrap();
    let mut paths = Vec::new();
    let mut add = |path: &Value| {
        let path = match path {
            Value::String(path) => path.clone().into_bytes(),
            Value::Object(object) => {
                let digits = object["hex"].as_str().unwrap().as_bytes();
                let byte = |pair: &[u8]| {
                    u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
                };
                digits.chunks(2).map(byte).collect()
            }
            other => panic!("{other}"),
        };
        paths.push(path);
    };
    for section in [
        "suspicious_path_cases",
        "path_variant_cases",
        "normalized_path_cases",
    ] {
        for case in vectors[section].as_array().unwrap() {
            add(&case["path"]);
        }
    }
    for table in vectors["route_match_cases"].as_array().unwrap() {
        for case in table["cases"].as_array().unwrap() {
            if let Some(path) = case.get("path") {
                add(path);
            }
        }
    }
    paths
}

/// Whether `target` is one that a front proxy describes like this, and that can be written into
/// a request line.
fn comparable(target: &[u8]) -> bool {
    target.starts_with(b"/")
        && !target.iter().any(|&b| b == b'#' || b <= b' ' || b == 0x7f)
        // A reserved path has another handler in front of an application, and is refused here.
        && !powgate::policy::is_reserved(target.split(|&b| b == b'?').next().unwrap())
}

#[tokio::test]
async fn paths_are_judged_alike_however_they_are_spelled() {
    let mut trio = Trio::start(&format!("{OUT_OF_REACH}{SETTINGS}mode: always\n")).await;
    let paths = vector_paths();
    assert!(paths.len() > 300, "{}", paths.len());
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    let mut ask = async |target: Vec<u8>| {
        if comparable(&target) {
            let fate = trio.ask(&Asked::new("GET", target)).await;
            *kinds.entry(kind(&fate)).or_default() += 1;
        }
    };
    for path in paths {
        ask(path.clone()).await;
        // Under each kind of route.
        for prefix in ["/hooks", "/api", "/oauth/callback"] {
            ask([prefix.as_bytes(), &path].concat()).await;
        }
        ask([&path, &b"?a=/hooks/x&b=%2e%2e/"[..]].concat()).await;
    }
    for kind in ["through", "challenge_required, JSON", "unreadable"] {
        assert!(
            kinds.get(kind).is_some_and(|&n| n >= 10),
            "{kind}: {kinds:?}"
        );
    }
}

#[tokio::test]
async fn long_paths_and_hosts_are_judged_alike() {
    let mut trio = Trio::start(&format!("{OUT_OF_REACH}{SETTINGS}")).await;
    let path =
        |length: usize, prefix: &str| format!("{prefix}{}", "a".repeat(length - prefix.len()));
    for mode in ["off", "observe", "always"] {
        trio.set_mode(mode).await;
        for prefix in ["/hooks/", "/api/", "/"] {
            for (length, query) in [(8192, ""), (8192, "?x=1"), (8193, ""), (8193, "?x=1")] {
                let asked = Asked::new("GET", path(length, prefix) + query);
                let fate = trio.ask(&asked).await;
                let expected = match (length, prefix, mode) {
                    (8193, ..) => "uri_too_long",
                    (_, "/", "always") => "challenge_required, JSON",
                    _ => "through",
                };
                assert_eq!(kind(&fate), expected, "{mode} {prefix} {length}{query}");
            }
        }
        // The query does not count.
        let asked = Asked::new("GET", format!("/hooks/x?{}", "a".repeat(20_000)));
        assert_eq!(trio.ask(&asked).await, Fate::Through);
        for (length, target, expected) in [
            (1024, "/page", "challenge_required, JSON"),
            (1025, "/page", "bad_request"),
            (1025, "/hooks/x", "through"),
            (1025, "/api/x", "through"),
        ] {
            let mut asked = Asked::new("GET", target);
            asked.host = "h".repeat(length);
            let fate = trio.ask(&asked).await;
            let expected = if mode == "always" {
                expected
            } else {
                "through"
            };
            assert_eq!(kind(&fate), expected, "{mode} {target} {length}");
        }
    }
    trio.assert_same_counts().await;
}

/// SplitMix64: the same requests in every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

/// A target made of pieces that mean something to somebody.
fn random_target(rng: &mut Rng) -> Vec<u8> {
    const PIECES: [&[u8]; 44] = [
        b"hooks",
        b"/hooks/",
        b"api",
        b"/api/",
        b"/API/",
        b"search",
        b"/search",
        b"/admin/",
        b"/oauth/callback",
        b"/index.php",
        b"admin",
        b"x",
        b"a.b",
        b"..",
        b".",
        b"...",
        b"%2e",
        b"%2E%2e",
        b"%2f",
        b"%5c",
        b"\\",
        b";v=1",
        b";",
        b"%3b",
        b"%00",
        b"%25",
        b"%252e",
        b"%c0%ae",
        b"%u002e",
        b"%",
        b"%zz",
        b"%20",
        b"::$DATA",
        b"\xc3\xbc",
        b"\xff",
        b"\"",
        b"{",
        b"|",
        b"^",
        b"<",
        b"?",
        b"&q=/hooks/",
        b"//",
        b"/",
    ];
    let mut target = b"/".to_vec();
    for _ in 0..rng.below(7) {
        target.extend_from_slice(rng.pick(&PIECES));
        if rng.below(2) == 0 {
            target.push(b'/');
        }
    }
    target
}

fn random_request(trio: &Trio, rng: &mut Rng) -> Asked {
    let method = rng.pick(&[
        "GET", "GET", "GET", "HEAD", "POST", "PUT", "OPTIONS", "get", "X-Y",
    ]);
    let target = match rng.below(3) {
        0 => rng.pick(&TARGETS).as_bytes().to_vec(),
        _ => random_target(rng),
    };
    let mut asked = Asked::new(method, target);
    // Ending with the client's own address, so that a token can be made for it.
    asked.client = rng
        .pick(&[
            "203.0.113.7",
            "203.0.113.99",
            "192.0.2.7",
            "2001:db8::1",
            "2001:db8:7::9",
            "::ffff:192.0.2.9",
            "192.0.2.7, 203.0.113.7",
            "nonsense, 198.51.100.7",
        ])
        .to_owned();
    asked.host = rng
        .pick(&[
            HOST,
            HOST,
            "App.Example",
            "app.example:8443",
            "other.example",
        ])
        .to_owned();
    if rng.below(4) > 0 {
        let agent = rng.pick(&["ua-1", "ua-2", "", "Mozilla/5.0 (X11)"]);
        asked = asked.with("user-agent", agent);
    }
    let token = match rng.below(8) {
        0..=2 => Some(trio.cookie(&asked, rng.pick(&[9, 10, 22]), 60)),
        3 => Some(trio.cookie(&asked, 8, 60)),
        4 => Some(trio.cookie(&asked, 10, -1)),
        5 => Some("powgate=v1.k1.1.9.AAAAAAAAAAAAAAAAAAAAAA".to_owned()),
        _ => None,
    };
    for _ in 0..rng.below(4) {
        let (name, values): (_, &[&str]) = match rng.below(5) {
            0 => (
                "accept",
                &["text/html", "*/*", "application/json, TEXT/HTML;q=0", ""],
            ),
            1 => (
                "sec-fetch-mode",
                &["navigate", " Navigate ", "cors", "websocket", ""],
            ),
            2 => ("accept-language", &["tr", "TR-tr;q=1", "en, tr", "*"]),
            3 => (
                "cookie",
                &["a=b", "powgate=x", ";;", "Powgate=v1", "a=1; powgate="],
            ),
            _ => (
                "x-forwarded-proto",
                &["https", "http", "wss", "https, http"],
            ),
        };
        let value = rng.pick(values);
        asked = asked.with(name, value);
    }
    if let Some(token) = token {
        asked = asked.with("cookie", &token);
    }
    asked
}

/// The same with lists on which many of the clients are, in every mode.
#[tokio::test]
async fn random_requests_of_suspects_are_judged_alike() {
    const EACH: usize = 600;
    let lists = Lists::with("some", "203.0.113.7\n192.0.2.9\n2001:db8::/32\n");
    let suspects = lists.yaml(10, &["some"]);
    let mut trio = Trio::start(&format!("{OUT_OF_REACH}{SETTINGS}{suspects}")).await;
    let mut rng = Rng(11);
    let mut kinds: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for mode in ["auto", "off", "always", "observe"] {
        trio.set_mode(mode).await;
        for _ in 0..EACH {
            let asked = random_request(&trio, &mut rng);
            if comparable(&asked.target) {
                let fate = trio.ask(&asked).await;
                *kinds.entry((mode, kind(&fate))).or_default() += 1;
            }
        }
    }
    for (mode, kind, met) in [
        ("auto", "through", true),
        ("auto", "challenge", true),
        ("auto", "challenge_required, JSON", true),
        ("auto", "challenge_required, HTML", true),
        ("always", "challenge", true),
        ("off", "challenge", false),
        ("observe", "challenge", false),
    ] {
        let count = kinds.get(&(mode, kind)).copied().unwrap_or(0);
        assert_eq!(count > 5, met, "{mode}, {kind}: {kinds:?}");
    }
}

#[tokio::test]
async fn random_requests_are_judged_alike() {
    const EACH: usize = 1500;
    let mut trio = Trio::start(&format!("{OUT_OF_REACH}{SETTINGS}")).await;
    let mut rng = Rng(7);
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for mode in ["always", "off", "observe"] {
        trio.set_mode(mode).await;
        for _ in 0..EACH {
            let asked = random_request(&trio, &mut rng);
            if !comparable(&asked.target) {
                continue;
            }
            let fate = trio.ask(&asked).await;
            *kinds.entry(kind(&fate)).or_default() += 1;
            if mode != "always" && !matches!(kind(&fate), "through" | "unreadable") {
                panic!("{mode} refuses {asked:?}: {fate:?}");
            }
        }
    }
    // They have met every kind of answer.
    for kind in [
        "through",
        "unreadable",
        "challenge",
        "challenge_required, JSON",
        "challenge_required, HTML",
        "429 to HEAD",
    ] {
        assert!(
            kinds.get(kind).is_some_and(|&n| n > 20),
            "{kind}: {kinds:?}"
        );
    }
    // A request that hyper cannot read counts nowhere, but a check about it does.
    let unreadable = kinds["unreadable"] as f64;
    let total = |action: &'static str| {
        let gates = &trio.gates;
        async move {
            let mut sums = Vec::new();
            for gate in gates {
                let scrape = gate.scrape().await;
                sums.push(scrape.sum("powgate_requests_total", &[("action", action)]));
            }
            sums
        }
    };
    assert_eq!(total("none").await, [0.0, unreadable, unreadable]);
    for action in ["pass", "ratelimit", "challenge"] {
        let sums = total(action).await;
        assert!(
            sums[0] > 100.0 && sums[0] == sums[1] && sums[0] == sums[2],
            "{sums:?}"
        );
    }
}
