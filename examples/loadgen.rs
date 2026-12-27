//! A load generator for powgate: one command, no other tools.
//!
//! ```sh
//! cargo run --release --example loadgen -- all
//! ```
//!
//! It starts a trivial application and powgate in front of it on loopback ports, and
//! plays the trusted front proxy: `X-Forwarded-For` says which client a request comes
//! from, so one process can pose as any number of client groups. The scenarios:
//!
//! * `overhead`: requests straight to the application and through powgate at level 0.
//!   What does powgate cost while nothing is challenged?
//! * `flood`: one client group floods while ordinary visitors open pages. What do the
//!   visitors see, and what does the flooder get?
//! * `swarm`: many client groups that are each harmless, but not together. When does
//!   the gate close, and how much reaches the application?
//!
//! The scenarios report what happened and expect nothing in particular, so that two
//! versions of powgate can be compared.
//!
//! # How to read the numbers
//!
//! Load generator, powgate and application run in one process on one machine. Each has
//! a runtime with threads of its own, so they only meet at their sockets, but they
//! compete for the same cores: a throughput measured here is a lower bound, and the
//! latencies contain no network. Compare results of one machine with each other, not
//! with those of another one. Every scenario runs several rounds, in alternating order
//! where it compares something, and shows how far the rounds are apart. In `flood` and
//! `swarm`, requests are sent at fixed times, whether or not earlier ones have been
//! answered (up to the number of connections), and every round has a new powgate and
//! starts at another point of its one-second tick.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use clap::{Parser, ValueEnum};
use http::header::{ACCEPT, CONTENT_TYPE, COOKIE, HOST, HeaderValue, SET_COOKIE, USER_AGENT};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http1::SendRequest;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use powgate::config::{Config, Secret};
use powgate::pow::{self, VerifyRequest};
use powgate::server::Server;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::task::JoinSet;
use tokio::time::sleep_until;

/// Load generator for powgate; see the comment at the top of examples/loadgen.rs.
#[derive(Debug, Parser)]
struct Args {
    /// What to measure. Each scenario takes less than a minute.
    #[arg(value_enum)]
    scenario: Scenario,

    /// Print one JSON document instead of tables.
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Scenario {
    /// Direct against through powgate at level 0: throughput and latency.
    Overhead,
    /// One flooding client group next to ordinary visitors.
    Flood,
    /// Many small client groups that together exceed the threshold.
    Swarm,
    /// All of them, in this order.
    All,
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("loadgen: {error:#}");
            if format!("{error:#}").contains("Too many open files") {
                eprintln!("loadgen: raise the limit first, for example with `ulimit -n 1024`");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> anyhow::Result<()> {
    let wanted = |scenario| args.scenario == scenario || args.scenario == Scenario::All;
    let mut reports = Vec::new();
    if wanted(Scenario::Overhead) {
        reports.push(overhead(&OverheadPlan::default())?);
    }
    if wanted(Scenario::Flood) {
        reports.push(flood(&FloodPlan::default())?);
    }
    if wanted(Scenario::Swarm) {
        reports.push(swarm(&SwarmPlan::default())?);
    }

    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let notes = [
        "Load generator, powgate and application have threads of their own, but share this \
         machine and its cores; there is no network in between.",
        if cfg!(debug_assertions) {
            "This is a DEBUG build: its throughput and latencies mean nothing. Use --release."
        } else {
            "Release build."
        },
    ];
    if args.json {
        let scenarios: Vec<&Value> = reports.iter().map(|report| &report.json).collect();
        let document = json!({
            "powgate": env!("CARGO_PKG_VERSION"),
            "machine": {
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "logical_cores": cores,
            },
            "debug_build": cfg!(debug_assertions),
            "notes": notes,
            "scenarios": scenarios,
        });
        println!("{document:#}");
        return Ok(());
    }
    println!(
        "powgate {} on {}/{}, {cores} logical cores",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    for note in notes {
        println!("{note}");
    }
    for report in &reports {
        println!("\n{}", report.text);
    }
    Ok(())
}

/// The result of a scenario, for people and for programs.
struct Report {
    text: String,
    json: Value,
}

// ---------------------------------------------------------------------------
// The setup: application, powgate, client connections
// ---------------------------------------------------------------------------

const ANY_PORT: &str = "127.0.0.1:0";

/// The header that tells the application's page from powgate's own responses.
const PAGE_MARK: &str = "x-loadgen-page";

/// Threads for one part of the setup, as many as powgate itself would start.
fn runtime(name: &str) -> anyhow::Result<Runtime> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_name(name)
        .enable_all()
        .build();
    runtime.with_context(|| format!("cannot start the threads of the {name}"))
}

/// An application that answers every request with the same page of 1 KiB.
struct Application {
    address: SocketAddr,
    /// Requests received.
    requests: Arc<AtomicU64>,
    _runtime: Runtime,
}

impl Application {
    fn start() -> anyhow::Result<Application> {
        let runtime = runtime("application")?;
        let listener = runtime.block_on(TcpListener::bind(ANY_PORT))?;
        let address = listener.local_addr()?;
        let requests = Arc::new(AtomicU64::new(0));
        runtime.spawn(serve_pages(listener, Arc::clone(&requests)));
        Ok(Application {
            address,
            requests,
            _runtime: runtime,
        })
    }

    fn requests(&self) -> u64 {
        self.requests.load(Ordering::SeqCst)
    }
}

async fn serve_pages(listener: TcpListener, requests: Arc<AtomicU64>) {
    let page = Bytes::from(vec![b'x'; 1024]);
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        let requests = Arc::clone(&requests);
        let page = page.clone();
        tokio::spawn(async move {
            let _ = stream.set_nodelay(true);
            let service = service_fn(move |_| {
                requests.fetch_add(1, Ordering::SeqCst);
                let mut response = Response::new(Full::new(page.clone()));
                let headers = response.headers_mut();
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
                headers.insert(PAGE_MARK, HeaderValue::from_static("1"));
                std::future::ready(Ok::<_, Infallible>(response))
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

/// A powgate in front of the application. It trusts the load generator like a front
/// proxy; everything else is the default unless `extra` changes it.
struct Gate {
    address: SocketAddr,
    admin: SocketAddr,
    _runtime: Runtime,
}

fn configuration(application: &str, extra: &str) -> String {
    format!(
        "listen: \"{ANY_PORT}\"\nadmin_listen: \"{ANY_PORT}\"\n\
         upstream: \"http://{application}\"\ntrusted_proxies: [\"127.0.0.1/32\"]\n{extra}"
    )
}

impl Gate {
    fn start(application: &Application, extra: &str) -> anyhow::Result<Gate> {
        let config = configuration(&application.address.to_string(), extra);
        let config = Config::from_yaml_str(&config)?;
        let runtime = runtime("powgate")?;
        let server = runtime.block_on(Server::bind(config, Secret::generate()?))?;
        let address = server.local_addr();
        let admin = server.admin_addr().context("no admin listener")?;
        // Stopped by dropping the runtime.
        runtime.spawn(server.serve(std::future::pending()));
        Ok(Gate {
            address,
            admin,
            _runtime: runtime,
        })
    }
}

/// What a request got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// The application's page.
    Page,
    /// `503` with the challenge page.
    Challenge,
    /// `429 challenge_required`.
    ChallengeRequired,
    /// `429 rate_limited`: a rate limit or the cap on requests in flight.
    RateLimited,
    /// Any other response, or a broken connection.
    Failed,
}

impl Outcome {
    /// Whether the gate refused the request for lack of a token.
    fn is_gated(self) -> bool {
        matches!(self, Outcome::Challenge | Outcome::ChallengeRequired)
    }
}

/// A keep-alive connection, as a front proxy holds them.
struct Connection {
    address: SocketAddr,
    sender: SendRequest<Full<Bytes>>,
}

impl Connection {
    async fn open(address: SocketAddr) -> anyhow::Result<Connection> {
        let stream = TcpStream::connect(address)
            .await
            .with_context(|| format!("cannot connect to {address}"))?;
        stream.set_nodelay(true)?;
        let (sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        // Ends when the sender is dropped.
        tokio::spawn(connection);
        Ok(Connection { address, sender })
    }

    async fn send(&mut self, request: Request<Full<Bytes>>) -> anyhow::Result<Response<Bytes>> {
        self.sender.ready().await?;
        let (parts, body) = self.sender.send_request(request).await?.into_parts();
        let body = body.collect().await?.to_bytes();
        Ok(Response::from_parts(parts, body))
    }

    /// Sends `request` and says what it got; replaces a broken connection.
    async fn ask(
        &mut self,
        request: Request<Full<Bytes>>,
    ) -> anyhow::Result<(Outcome, Option<Response<Bytes>>)> {
        match self.send(request).await {
            Ok(response) => Ok((outcome(&response), Some(response))),
            Err(error) => {
                static FIRST: Once = Once::new();
                FIRST.call_once(|| eprintln!("loadgen: the first request that failed: {error:#}"));
                *self = Connection::open(self.address).await?;
                Ok((Outcome::Failed, None))
            }
        }
    }
}

fn outcome(response: &Response<Bytes>) -> Outcome {
    let says = |text: &str| {
        let body = response.body();
        body.windows(text.len()).any(|part| part == text.as_bytes())
    };
    // The reason of a `429`, as JSON or in the page for browsers.
    let because = |reason: &str| {
        says(&format!(r#""error":"{reason}""#)) || says(&format!(r#"data-reason="{reason}">"#))
    };
    match response.status() {
        StatusCode::OK if response.headers().contains_key(PAGE_MARK) => Outcome::Page,
        StatusCode::SERVICE_UNAVAILABLE if says(CHALLENGE_START) => Outcome::Challenge,
        StatusCode::TOO_MANY_REQUESTS if because("challenge_required") => {
            Outcome::ChallengeRequired
        }
        StatusCode::TOO_MANY_REQUESTS if because("rate_limited") => Outcome::RateLimited,
        _ => Outcome::Failed,
    }
}

/// A `GET` as the front proxy passes it on for `client`.
fn get(target: &'static str, client: &HeaderValue, accept: &'static str) -> Request<Full<Bytes>> {
    let mut request = Request::new(Full::default());
    *request.uri_mut() = Uri::from_static(target);
    let headers = request.headers_mut();
    headers.insert(HOST, HeaderValue::from_static("app.example"));
    headers.insert(
        USER_AGENT,
        HeaderValue::from_static("Mozilla/5.0 (loadgen)"),
    );
    headers.insert(ACCEPT, HeaderValue::from_static(accept));
    headers.insert("x-forwarded-for", client.clone());
    request
}

const HTML: &str = "text/html,application/xhtml+xml";
const ANYTHING: &str = "*/*";

/// Client number `n` below 65 536; every client is in a /24 of its own.
fn client(n: u32) -> HeaderValue {
    let [_, _, a, b] = n.to_be_bytes();
    HeaderValue::try_from(format!("10.{a}.{b}.7")).expect("an address is a valid value")
}

/// The number of a client that no scenario uses as a visitor.
const FLOODER: u32 = 65_535;

/// Waits for every task and returns their results.
async fn join<T: 'static>(mut tasks: JoinSet<anyhow::Result<T>>) -> anyhow::Result<Vec<T>> {
    let mut results = Vec::new();
    while let Some(result) = tasks.join_next().await {
        results.push(result??);
    }
    Ok(results)
}

// ---------------------------------------------------------------------------
// overhead
// ---------------------------------------------------------------------------

struct OverheadPlan {
    rounds: usize,
    connections: [usize; 2],
    warm_up: Duration,
    measure: Duration,
}

impl Default for OverheadPlan {
    fn default() -> Self {
        OverheadPlan {
            rounds: 5,
            connections: [1, 32],
            warm_up: Duration::from_millis(300),
            measure: Duration::from_millis(1500),
        }
    }
}

/// Client groups that take turns, so that powgate sees ordinary mixed traffic.
const OVERHEAD_CLIENTS: u32 = 1000;

/// The default levels would close the gate at 200 requests per second, so this
/// threshold is out of reach. Everything else works as it does at level 0.
const OPEN_GATE: &str = "adaptive: { levels: [{ bits: 16, rps: 1000000000 }] }\n";

/// Requests per second and latency percentiles of one measurement.
#[derive(Clone, Copy)]
struct Speed {
    rps: f64,
    /// In microseconds: p50, p95, p99.
    latency: [f64; 3],
}

const PERCENTILES: [(&str, f64); 3] = [("p50", 0.50), ("p95", 0.95), ("p99", 0.99)];

fn overhead(plan: &OverheadPlan) -> anyhow::Result<Report> {
    let application = Application::start()?;
    let gate = Gate::start(&application, OPEN_GATE)?;
    let load = runtime("load generator")?;

    // speeds[c][t]: one entry per round, for connections[c] and target t.
    let mut speeds = plan.connections.map(|_| [Vec::new(), Vec::new()]);
    for round in 0..plan.rounds {
        eprintln!("overhead: round {} of {}", round + 1, plan.rounds);
        for (connections, speeds) in plan.connections.into_iter().zip(&mut speeds) {
            // Direct first in one round, powgate first in the next, so that a machine
            // that gets slower or faster favours neither.
            for target in [round % 2, 1 - round % 2] {
                let address = [application.address, gate.address][target];
                let speed = load.block_on(measure(address, connections, plan))?;
                speeds[target].push(speed);
            }
        }
    }
    let status = load.block_on(status(gate.admin))?;
    ensure!(
        level(&status) == Some(0),
        "the gate did not stay open: {status}"
    );

    let mut text = format!(
        "overhead: GET / with a 1 KiB answer, straight to the application and through powgate at\n\
         level 0 (mode auto, with a threshold out of reach). {} rounds of {} s per line, in\n\
         alternating order, each after a warm-up. Median of the rounds (lowest to highest).\n",
        plan.rounds,
        plan.measure.as_secs_f64(),
    );
    let mut results = Vec::new();
    for (connections, [direct, gated]) in plan.connections.iter().zip(&speeds) {
        let _ = writeln!(
            text,
            "\n{connections} {}\n{:18}{:>30}{:>26}{:>26}{:>26}",
            if *connections == 1 {
                "connection, one request at a time"
            } else {
                "connections, each sending the next request as soon as it has an answer"
            },
            "",
            "requests/s",
            "p50 in µs",
            "p95 in µs",
            "p99 in µs",
        );
        // Per round, because neighbouring measurements are the most alike.
        let pairs = || direct.iter().zip(gated);
        let change = pairs().map(|(d, g)| (g.rps / d.rps - 1.0) * 100.0);
        let added = [0, 1, 2].map(|p| {
            let added = pairs().map(|(d, g)| g.latency[p] - d.latency[p]);
            Spread::of(added)
        });
        let mut rows = Vec::new();
        for (name, speeds) in [("direct", direct), ("through powgate", gated)] {
            let rps = Spread::of(speeds.iter().map(|speed| speed.rps));
            let latency = [0, 1, 2].map(|p| Spread::of(speeds.iter().map(|s| s.latency[p])));
            let _ = write!(text, "  {name:16}{:>30}", rps.show(0, false, ""));
            for latency in latency {
                let _ = write!(text, "{:>26}", latency.show(1, false, ""));
            }
            text.push('\n');
            rows.push(json!({
                "target": name,
                "requests_per_sec": rps.json(),
                "latency_us": percentiles_json(&latency),
            }));
        }
        let change = Spread::of(change);
        let _ = write!(
            text,
            "  {:16}{:>30}",
            "difference",
            change.show(1, true, " %")
        );
        for added in added {
            let _ = write!(text, "{:>26}", added.show(1, true, ""));
        }
        text.push('\n');
        results.push(json!({
            "connections": connections,
            "targets": rows,
            "difference": {
                "requests_per_sec_percent": change.json(),
                "latency_us": percentiles_json(&added),
            },
        }));
    }
    text.push_str(
        "\nWith one connection, the difference is what powgate adds to a request on an idle\n\
         machine. With many, the requests wait for each other: the throughput is what load\n\
         generator, powgate and application reach together, and the latency is mostly waiting.\n",
    );
    Ok(Report {
        text,
        json: json!({
            "scenario": "overhead",
            "powgate_config": configuration("<application>", OPEN_GATE),
            "rounds": plan.rounds,
            "seconds_per_measurement": plan.measure.as_secs_f64(),
            "results": results,
        }),
    })
}

fn percentiles_json(spreads: &[Spread; 3]) -> Value {
    let named = PERCENTILES.iter().zip(spreads);
    named
        .map(|((name, _), spread)| ((*name).to_owned(), spread.json()))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// Sends requests over `connections` connections, on each the next one as soon as the
/// last one is answered.
async fn measure(
    address: SocketAddr,
    connections: usize,
    plan: &OverheadPlan,
) -> anyhow::Result<Speed> {
    let clients: Arc<[HeaderValue]> = (0..OVERHEAD_CLIENTS).map(client).collect();
    let start = Instant::now() + plan.warm_up;
    let end = start + plan.measure;
    let mut tasks = JoinSet::new();
    for first in 0..connections {
        let clients = Arc::clone(&clients);
        tasks.spawn(async move {
            let mut connection = Connection::open(address).await?;
            let mut latencies = Vec::new();
            for client in clients.iter().cycle().skip(first * 31) {
                let request = get("/", client, HTML);
                let sent = Instant::now();
                if sent >= end {
                    break;
                }
                let response = connection.send(request).await?;
                let took = sent.elapsed();
                let got = outcome(&response);
                // Anything else would measure a refusal instead of a page.
                ensure!(got == Outcome::Page, "got {got:?} instead of the page");
                if sent >= start {
                    latencies.push(took.as_secs_f64() * 1e6);
                }
            }
            Ok(latencies)
        });
    }
    let mut latencies = join(tasks).await?.concat();
    ensure!(!latencies.is_empty(), "no request was answered in time");
    latencies.sort_by(f64::total_cmp);
    Ok(Speed {
        rps: latencies.len() as f64 / plan.measure.as_secs_f64(),
        latency: PERCENTILES.map(|(_, p)| percentile(&latencies, p)),
    })
}

/// The smallest value that at least the share `p` of the sorted values do not exceed.
fn percentile(sorted: &[f64], p: f64) -> f64 {
    let rank = (sorted.len() as f64 * p).ceil() as usize;
    let index = rank.clamp(1, sorted.len().max(1)) - 1;
    sorted.get(index).copied().unwrap_or(f64::NAN)
}

/// Median, lowest and highest value of the rounds.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Spread {
    median: f64,
    min: f64,
    max: f64,
}

impl Spread {
    fn of(values: impl IntoIterator<Item = f64>) -> Spread {
        let mut values: Vec<f64> = values.into_iter().collect();
        values.sort_by(f64::total_cmp);
        Spread {
            median: percentile(&values, 0.5),
            min: percentile(&values, 0.0),
            max: percentile(&values, 1.0),
        }
    }

    /// `median (min to max)`, with `decimals` below 1000 and the unit after the median.
    fn show(self, decimals: usize, sign: bool, unit: &str) -> String {
        let show = |value: f64| {
            let digits = if value.abs() < 1000.0 {
                format!("{:.decimals$}", value.abs())
            } else {
                grouped(value.abs().round() as u64)
            };
            let sign = match sign {
                _ if value < 0.0 => "-",
                true => "+",
                false => "",
            };
            format!("{sign}{digits}")
        };
        format!(
            "{}{unit} ({} to {})",
            show(self.median),
            show(self.min),
            show(self.max)
        )
    }

    fn json(self) -> Value {
        let round = |value: f64| (value * 100.0).round() / 100.0;
        json!({"median": round(self.median), "min": round(self.min), "max": round(self.max)})
    }
}

/// `1234567` as `1 234 567`.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(digit);
    }
    out
}

// ---------------------------------------------------------------------------
// Requests at a fixed rate, and what powgate says about itself
// ---------------------------------------------------------------------------

/// A request of [`send_at_rate`].
#[derive(Clone, Copy)]
struct Sent {
    /// When it was due, counted from the start.
    due: Duration,
    /// How much later it was sent.
    late: Duration,
    outcome: Outcome,
}

/// Sends `rate` requests per second between `start` and `end`, evenly spaced; the
/// `clients` take turns. A request is late if every connection is still waiting.
async fn send_at_rate(
    address: SocketAddr,
    clients: Arc<[HeaderValue]>,
    rate: u32,
    start: Instant,
    end: Instant,
) -> anyhow::Result<Vec<Sent>> {
    /// Few enough for the 256 open files that some systems allow by default.
    const CONNECTIONS: u32 = 16;
    let mut tasks = JoinSet::new();
    for first in 0..CONNECTIONS {
        let clients = Arc::clone(&clients);
        tasks.spawn(async move {
            let mut connection = Connection::open(address).await?;
            let mut requests = Vec::new();
            for number in (first..).step_by(CONNECTIONS as usize) {
                let due = Duration::from_secs_f64(f64::from(number) / f64::from(rate));
                if start + due >= end {
                    break;
                }
                let Some(client) = clients.get(number as usize % clients.len()) else {
                    break;
                };
                sleep_until((start + due).into()).await;
                let late = (start + due).elapsed();
                let request = get("/search?q=powgate", client, ANYTHING);
                let (outcome, _) = connection.ask(request).await?;
                requests.push(Sent { due, late, outcome });
            }
            Ok(requests)
        });
    }
    let mut requests = join(tasks).await?.concat();
    requests.sort_by_key(|request| request.due);
    Ok(requests)
}

/// What a series of requests got.
struct Tally {
    sent: usize,
    pages: usize,
    gated: usize,
    rate_limited: usize,
    failed: usize,
    /// When the first refusal for lack of a token was due.
    first_gated: Option<Duration>,
    /// Pages for requests that were due after that.
    pages_after: usize,
    /// The longest delay of a request.
    latest: Duration,
}

impl Tally {
    fn of(requests: &[Sent]) -> Tally {
        let count = |wanted: fn(Outcome) -> bool| {
            let matching = requests.iter().filter(|request| wanted(request.outcome));
            matching.count()
        };
        let first_gated = requests.iter().find(|request| request.outcome.is_gated());
        let first_gated = first_gated.map(|request| request.due);
        Tally {
            sent: requests.len(),
            pages: count(|outcome| outcome == Outcome::Page),
            gated: count(Outcome::is_gated),
            rate_limited: count(|outcome| outcome == Outcome::RateLimited),
            failed: count(|outcome| outcome == Outcome::Failed),
            first_gated,
            pages_after: requests
                .iter()
                .filter(|request| request.outcome == Outcome::Page)
                .filter(|request| first_gated.is_some_and(|first| request.due > first))
                .count(),
            latest: requests
                .iter()
                .map(|request| request.late)
                .max()
                .unwrap_or_default(),
        }
    }

    fn json(&self) -> Value {
        json!({
            "sent": self.sent,
            "reached_application": self.pages,
            "refused_challenge_required": self.gated,
            "refused_rate_limited": self.rate_limited,
            "failed": self.failed,
            "first_refused_after_secs": self.first_gated.map(|after| after.as_secs_f64()),
            "reached_application_after_first_refusal": self.pages_after,
            "sent_late_by_at_most_ms": self.latest.as_secs_f64() * 1e3,
        })
    }
}

/// A warning if the machine was too busy to send the requests on time.
fn lateness(tallies: &[Tally]) -> String {
    let latest = tallies.iter().map(|tally| tally.latest).max();
    match latest.map(|latest| latest.as_millis()) {
        Some(ms @ 100..) => format!(
            "\nNote: a request was sent {ms} ms late, so the load was less even than intended.\n"
        ),
        _ => String::new(),
    }
}

/// The `/status` document of the admin API. Its shape may change between versions.
async fn status(admin: SocketAddr) -> anyhow::Result<Value> {
    let mut connection = Connection::open(admin).await?;
    let mut request = get("/status", &client(0), ANYTHING);
    let host = HeaderValue::from_static("localhost");
    request.headers_mut().insert(HOST, host);
    let response = connection.send(request).await?;
    Ok(serde_json::from_slice(response.body())?)
}

/// The protection level that applies to everybody.
fn level(status: &Value) -> Option<u64> {
    status.get("global")?.get("level")?.as_u64()
}

/// Asks for the level ten times per second until `end`. Returns when each level was
/// first seen, in seconds from `start`, and the last status of the global engine.
async fn watch_levels(
    admin: SocketAddr,
    start: Instant,
    end: Instant,
) -> anyhow::Result<(Vec<(u64, f64)>, Value)> {
    let mut seen: Vec<(u64, f64)> = Vec::new();
    loop {
        let status = status(admin).await?;
        let now = Instant::now();
        if let Some(level) = level(&status)
            && level != seen.last().map_or(0, |&(level, _)| level)
        {
            seen.push((level, (now - start).as_secs_f64()));
        }
        if now >= end {
            return Ok((seen, status.get("global").cloned().unwrap_or_default()));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A round starts this long after powgate did, so that the rounds meet different
/// points of its one-second tick.
fn round_offset(round: usize, rounds: usize) -> Duration {
    Duration::from_millis(100) + Duration::from_secs(1).mul_f64(round as f64 / rounds as f64)
}

// ---------------------------------------------------------------------------
// flood
// ---------------------------------------------------------------------------

struct FloodPlan {
    rounds: usize,
    /// Visitors, each in a client group of its own, and how often each opens a page.
    visitors: u32,
    every: Duration,
    /// Time with visitors only, then time with the flood.
    before: Duration,
    during: Duration,
    /// Requests per second of the flooding group.
    rate: u32,
    config: &'static str,
}

impl Default for FloodPlan {
    fn default() -> Self {
        FloodPlan {
            rounds: 3,
            visitors: 20,
            every: Duration::from_secs(1),
            before: Duration::from_secs(3),
            during: Duration::from_secs(12),
            rate: 1000,
            config: "",
        }
    }
}

/// One page that a visitor opened.
struct View {
    visitor: u32,
    during_flood: bool,
    /// The answer to the first request.
    first: Outcome,
    /// Whether the visitor had the page in the end.
    page: bool,
}

/// What the visitors saw before or during the flood.
struct Seen {
    views: usize,
    at_once: usize,
    after_challenge: usize,
    without_page: usize,
    challenged_visitors: usize,
}

impl Seen {
    fn of(views: &[View], during_flood: bool) -> Seen {
        let views: Vec<&View> = views
            .iter()
            .filter(|view| view.during_flood == during_flood)
            .collect();
        let count = |wanted: &dyn Fn(&View) -> bool| views.iter().filter(|v| wanted(v)).count();
        let challenged: BTreeSet<u32> = views
            .iter()
            .filter(|view| view.first.is_gated())
            .map(|view| view.visitor)
            .collect();
        Seen {
            views: views.len(),
            at_once: count(&|view| view.first == Outcome::Page),
            after_challenge: count(&|view| view.first != Outcome::Page && view.page),
            without_page: count(&|view| !view.page),
            challenged_visitors: challenged.len(),
        }
    }

    fn json(&self) -> Value {
        json!({
            "page_views": self.views,
            "page_at_once": self.at_once,
            "page_after_solving_a_challenge": self.after_challenge,
            "no_page": self.without_page,
            "visitors_challenged": self.challenged_visitors,
        })
    }
}

fn flood(plan: &FloodPlan) -> anyhow::Result<Report> {
    let application = Application::start()?;
    let load = runtime("load generator")?;
    let (mut before, mut during, mut flooder) = (Vec::new(), Vec::new(), Vec::new());
    let (mut levels, mut rounds) = (Vec::new(), Vec::new());
    for round in 0..plan.rounds {
        eprintln!("flood: round {} of {}", round + 1, plan.rounds);
        let received = application.requests();
        let gate = Gate::start(&application, plan.config)?;
        let (views, requests, (seen, engine)) = load.block_on(async {
            let start = Instant::now() + round_offset(round, plan.rounds);
            let flood = start + plan.before;
            let end = flood + plan.during;
            let mut visitors = JoinSet::new();
            for number in 0..plan.visitors {
                // Spread over the interval between two pages of one visitor.
                let first = start
                    + plan
                        .every
                        .mul_f64(f64::from(number) / f64::from(plan.visitors));
                visitors.spawn(visit(gate.address, number, first, plan.every, flood, end));
            }
            let one_group = Arc::new([client(FLOODER)]);
            tokio::try_join!(
                join(visitors),
                send_at_rate(gate.address, one_group, plan.rate, flood, end),
                watch_levels(gate.admin, flood, end),
            )
        })?;
        let views = views.into_iter().flatten().collect::<Vec<View>>();
        let tally = Tally::of(&requests);
        let pages = tally.pages + views.iter().filter(|view| view.page).count();
        check_total(&application, received, pages, tally.failed)?;
        let (calm, flooded) = (Seen::of(&views, false), Seen::of(&views, true));
        rounds.push(json!({
            "visitors_before": calm.json(),
            "visitors_during": flooded.json(),
            "flooder": tally.json(),
            "level_seen_after_secs": levels_json(&seen),
            "global_engine_at_the_end": engine,
        }));
        before.push(calm);
        during.push(flooded);
        flooder.push(tally);
        levels.push(seen);
    }

    let mut text = format!(
        "flood: {} visitors, each in a client group of its own, open a page every {} s; after {} s,\n\
         one other group sends {} requests/s for {} s. powgate has its default levels. A\n\
         visitor who gets the challenge page solves it and goes on, like a browser. {} rounds.\n\n",
        plan.visitors,
        plan.every.as_secs_f64(),
        plan.before.as_secs_f64(),
        grouped(plan.rate.into()),
        plan.during.as_secs_f64(),
        plan.rounds,
    );
    let mut table = Table::new(&mut text, 34, plan.rounds);
    let visitors = plan.visitors;
    for (heading, seen) in [
        ("Visitors before the flood", &before),
        ("Visitors during the flood", &during),
    ] {
        table.heading(heading);
        table.counts("page views", seen, |seen| seen.views);
        table.counts("got the page at once", seen, |seen| seen.at_once);
        table.counts("had to solve a challenge first", seen, |seen| {
            seen.after_challenge
        });
        table.counts("did not get the page", seen, |seen| seen.without_page);
        table.row("visitors challenged", seen, |seen| {
            format!("{} of {visitors}", seen.challenged_visitors)
        });
    }
    table.heading("The flooding group");
    table.counts("requests sent", &flooder, |tally| tally.sent);
    table.counts("reached the application", &flooder, |tally| tally.pages);
    table.counts("refused: challenge required", &flooder, |tally| tally.gated);
    table.counts("refused: rate limited", &flooder, |tally| {
        tally.rate_limited
    });
    table.counts("failed", &flooder, |tally| tally.failed);
    table.row("first refused after", &flooder, |tally| {
        seconds(tally.first_gated.map(|after| after.as_secs_f64()))
    });
    table.heading("The level for everybody");
    for wanted in [1, 2] {
        table.row(&format!("level {wanted} after"), &levels, |seen| {
            seconds(seen.iter().find(|(level, _)| *level == wanted).map(|s| s.1))
        });
    }
    text.push_str(&lateness(&flooder));
    Ok(Report {
        text,
        json: json!({
            "scenario": "flood",
            "powgate_config": configuration("<application>", plan.config),
            "visitors": plan.visitors,
            "seconds_between_page_views": plan.every.as_secs_f64(),
            "seconds_before": plan.before.as_secs_f64(),
            "seconds_flooded": plan.during.as_secs_f64(),
            "flood_requests_per_sec": plan.rate,
            "rounds": rounds,
        }),
    })
}

/// Fails if the application did not receive exactly the requests that got its page:
/// the numbers of the report would then be wrong.
fn check_total(
    application: &Application,
    before: u64,
    pages: usize,
    failed: usize,
) -> anyhow::Result<()> {
    let received = application.requests() - before;
    ensure!(
        failed > 0 || received == pages as u64,
        "the application received {received} requests, but {pages} got its page"
    );
    Ok(())
}

fn levels_json(seen: &[(u64, f64)]) -> Value {
    let level = |&(level, after): &(u64, f64)| json!({"level": level, "after_secs": after});
    seen.iter().map(level).collect()
}

fn seconds(value: Option<f64>) -> String {
    value.map_or("never".to_owned(), |value| format!("{value:.1} s"))
}

/// A visitor who opens a page at `first` and then `every` so often until `end`.
async fn visit(
    address: SocketAddr,
    number: u32,
    first: Instant,
    every: Duration,
    flood: Instant,
    end: Instant,
) -> anyhow::Result<Vec<View>> {
    let mut browser = Browser {
        connection: Connection::open(address).await?,
        address: client(number),
        cookie: None,
    };
    let mut views = Vec::new();
    let mut due = first;
    while due < end {
        sleep_until(due.into()).await;
        let (first, page) = browser.open_page().await?;
        views.push(View {
            visitor: number,
            during_flood: due >= flood,
            first,
            page,
        });
        due += every;
    }
    Ok(views)
}

/// What a visitor's browser does with powgate's pages.
struct Browser {
    connection: Connection,
    address: HeaderValue,
    cookie: Option<HeaderValue>,
}

impl Browser {
    /// Opens the page; solves a challenge as the script of the challenge page would,
    /// which reloads at most three times. Returns the answer to the first request,
    /// and whether the page came in the end.
    async fn open_page(&mut self) -> anyhow::Result<(Outcome, bool)> {
        let (first, mut response) = self.request().await?;
        let mut last = first;
        for _ in 0..3 {
            let Some(page) = response.take().filter(|_| last == Outcome::Challenge) else {
                break;
            };
            self.solve(page.body()).await?;
            (last, response) = self.request().await?;
        }
        Ok((first, last == Outcome::Page))
    }

    async fn request(&mut self) -> anyhow::Result<(Outcome, Option<Response<Bytes>>)> {
        let mut request = get("/", &self.address, HTML);
        if let Some(cookie) = &self.cookie {
            request.headers_mut().insert(COOKIE, cookie.clone());
        }
        self.connection.ask(request).await
    }

    /// Solves the challenge in `page`, submits it and keeps the cookie. The solver is
    /// native code, so this takes far less time than it takes a browser.
    async fn solve(&mut self, page: &Bytes) -> anyhow::Result<()> {
        let challenge = Challenge::find(page).context("cannot read the challenge")?;
        let body = tokio::task::spawn_blocking(move || challenge.solve()).await?;
        let mut request = get("/.powgate/verify", &self.address, ANYTHING);
        *request.method_mut() = Method::POST;
        *request.body_mut() = Full::new(Bytes::from(body));
        let json = HeaderValue::from_static("application/json");
        request.headers_mut().insert(CONTENT_TYPE, json);
        let response = self.connection.send(request).await?;
        if response.status() != StatusCode::NO_CONTENT {
            bail!("the solution got {}", response.status());
        }
        let cookie = response.headers().get(SET_COOKIE);
        let cookie = cookie.and_then(|cookie| cookie.as_bytes().split(|&b| b == b';').next());
        self.cookie = Some(HeaderValue::from_bytes(cookie.context("no cookie")?)?);
        Ok(())
    }
}

/// What precedes the challenge in the page.
const CHALLENGE_START: &str = r#"<script id="powgate-challenge" type="application/json">"#;

/// The challenge of a challenge page (docs/PROTOCOL.md §4.5).
struct Challenge {
    ts: u64,
    bits: u8,
    rand: [u8; pow::RAND_LEN],
    seed: [u8; pow::SEED_LEN],
}

impl Challenge {
    fn find(page: &[u8]) -> Option<Challenge> {
        let (_, page) = std::str::from_utf8(page)
            .ok()?
            .split_once(CHALLENGE_START)?;
        let (json, _) = page.split_once("</script>")?;
        let json: Value = serde_json::from_str(json).ok()?;
        let bytes = |key: &str| URL_SAFE_NO_PAD.decode(json.get(key)?.as_str()?).ok();
        Some(Challenge {
            ts: json.get("ts")?.as_u64()?,
            bits: json.get("bits")?.as_u64()?.try_into().ok()?,
            rand: bytes("rand")?.try_into().ok()?,
            seed: bytes("seed")?.try_into().ok()?,
        })
    }

    /// The body for the verify endpoint.
    fn solve(&self) -> String {
        VerifyRequest {
            ts: self.ts,
            bits: self.bits,
            rand: self.rand,
            seed: self.seed,
            nonces: pow::solve(&self.seed, self.bits),
        }
        .to_json()
    }
}

// ---------------------------------------------------------------------------
// swarm
// ---------------------------------------------------------------------------

struct SwarmPlan {
    rounds: usize,
    /// Requests per second of one client group.
    rate_per_group: u32,
    /// Numbers of groups to try.
    groups: [u32; 3],
    /// A swarm ends this long after the average should have reached the threshold ...
    after: Duration,
    /// ... which takes this many requests: 200 per second over 10 seconds.
    threshold: u32,
    config: &'static str,
}

impl Default for SwarmPlan {
    fn default() -> Self {
        SwarmPlan {
            rounds: 3,
            rate_per_group: 5,
            groups: [80, 160, 320],
            after: Duration::from_millis(2000),
            threshold: 2000,
            config: "",
        }
    }
}

fn swarm(plan: &SwarmPlan) -> anyhow::Result<Report> {
    let application = Application::start()?;
    let load = runtime("load generator")?;
    let mut tallies = plan.groups.map(|_| Vec::new());
    let mut rounds = plan.groups.map(|_| Vec::new());
    for round in 0..plan.rounds {
        eprintln!("swarm: round {} of {}", round + 1, plan.rounds);
        // Every size in every round, so that slow changes of the machine hit all.
        for (size, &groups) in plan.groups.iter().enumerate() {
            let received = application.requests();
            let gate = Gate::start(&application, plan.config)?;
            let clients: Arc<[HeaderValue]> = (0..groups).map(client).collect();
            let rate = groups * plan.rate_per_group;
            let (requests, (seen, engine)) = load.block_on(async {
                let start = Instant::now() + round_offset(round, plan.rounds);
                let reached = Duration::from_secs_f64(f64::from(plan.threshold) / f64::from(rate));
                let end = start + reached + plan.after;
                tokio::try_join!(
                    send_at_rate(gate.address, clients, rate, start, end),
                    watch_levels(gate.admin, start, end),
                )
            })?;
            let tally = Tally::of(&requests);
            check_total(&application, received, tally.pages, tally.failed)?;
            let mut round = tally.json();
            round["level_seen_after_secs"] = levels_json(&seen);
            round["global_engine_at_the_end"] = engine;
            rounds[size].push(round);
            tallies[size].push(tally);
        }
    }

    let mut text = format!(
        "swarm: client groups that send {} requests/s each. powgate has its default levels, so\n\
         level 1 needs an average of 200 requests/s over 10 s from all of them together.\n\
         Median of {} rounds (lowest to highest).\n\n\
         {:>7}{:>13}{:>24}{:>28}{:>22}{:>28}\n",
        plan.rate_per_group,
        plan.rounds,
        "groups",
        "requests/s",
        "gate closed after (s)",
        "reached the application",
        "after closing",
        "refused by the gate",
    );
    let mut results = Vec::new();
    for ((groups, tallies), rounds) in plan.groups.iter().zip(&tallies).zip(&rounds) {
        let spread = |value: fn(&Tally) -> usize| {
            Spread::of(tallies.iter().map(|tally| value(tally) as f64)).show(0, false, "")
        };
        let closed: Option<Vec<f64>> = tallies
            .iter()
            .map(|tally| tally.first_gated.map(|after| after.as_secs_f64()))
            .collect();
        let _ = writeln!(
            text,
            "{groups:>7}{:>13}{:>24}{:>28}{:>22}{:>28}",
            grouped((groups * plan.rate_per_group).into()),
            closed.map_or("not in every round".to_owned(), |closed| {
                Spread::of(closed).show(1, false, "")
            }),
            spread(|tally| tally.pages),
            spread(|tally| tally.pages_after),
            spread(|tally| tally.gated),
        );
        results.push(json!({
            "groups": groups,
            "requests_per_sec": groups * plan.rate_per_group,
            "rounds": rounds,
        }));
    }
    let failed: usize = tallies.iter().flatten().map(|tally| tally.failed).sum();
    if failed > 0 {
        let _ = writeln!(text, "\nNote: {failed} requests failed.");
    }
    text.push_str(&lateness(
        &tallies.into_iter().flatten().collect::<Vec<_>>(),
    ));
    Ok(Report {
        text,
        json: json!({
            "scenario": "swarm",
            "powgate_config": configuration("<application>", plan.config),
            "requests_per_sec_per_group": plan.rate_per_group,
            "results": results,
        }),
    })
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// A table with one column per round.
struct Table<'a> {
    text: &'a mut String,
    width: usize,
}

impl Table<'_> {
    fn new(text: &mut String, width: usize, rounds: usize) -> Table<'_> {
        let _ = write!(text, "{:width$}", "");
        for round in 1..=rounds {
            let _ = write!(text, "{:>12}", format!("round {round}"));
        }
        text.push('\n');
        Table { text, width }
    }

    fn heading(&mut self, heading: &str) {
        let _ = writeln!(self.text, "{heading}");
    }

    fn row<T>(&mut self, name: &str, rounds: &[T], value: impl Fn(&T) -> String) {
        let width = self.width - 2;
        let _ = write!(self.text, "  {name:width$}");
        for round in rounds {
            let _ = write!(self.text, "{:>12}", value(round));
        }
        self.text.push('\n');
    }

    fn counts<T>(&mut self, name: &str, rounds: &[T], value: impl Fn(&T) -> usize) {
        self.row(name, rounds, |round| grouped(value(round) as u64));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_and_spreads() {
        let values: Vec<f64> = (1..=200).map(f64::from).collect();
        assert_eq!(percentile(&values, 0.50), 100.0);
        assert_eq!(percentile(&values, 0.99), 198.0);
        assert_eq!(percentile(&values, 1.0), 200.0);
        assert_eq!(percentile(&[7.0], 0.99), 7.0);
        let spread = Spread::of([3.0, -1234.5, 2.26]);
        assert_eq!(spread.show(1, false, ""), "2.3 (-1 235 to 3.0)");
        assert_eq!(spread.show(0, true, " %"), "+2 % (-1 235 to +3)");
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(1_234_567), "1 234 567");
        assert_eq!(grouped(123_456), "123 456");
    }

    #[test]
    fn clients_are_in_groups_of_their_own() {
        assert_eq!(client(0), "10.0.0.7");
        assert_eq!(client(258), "10.1.2.7");
        assert_eq!(client(FLOODER), "10.255.255.7");
    }

    #[test]
    fn answers_are_told_apart() {
        let answer = |status: u16, body: &'static str| {
            let mut response = Response::new(Bytes::from_static(body.as_bytes()));
            *response.status_mut() = StatusCode::from_u16(status).unwrap();
            outcome(&response)
        };
        let page = include_str!("../assets/challenge.html");
        assert_eq!(answer(503, page), Outcome::Challenge);
        let json = r#"{"error":"challenge_required"}"#;
        assert_eq!(answer(429, json), Outcome::ChallengeRequired);
        let json = r#"{"error":"rate_limited"}"#;
        assert_eq!(answer(429, json), Outcome::RateLimited);
        // The page for browsers has the texts for both reasons, and one attribute.
        let page = include_str!("../assets/blocked.html");
        assert!(page.contains(r#"data-reason="{{POWGATE_REASON}}">"#));
        for (reason, expected) in [
            ("challenge_required", Outcome::ChallengeRequired),
            ("rate_limited", Outcome::RateLimited),
        ] {
            let page = page.replace("{{POWGATE_REASON}}", reason);
            assert_eq!(answer(429, page.leak()), expected);
        }
        // Without the mark of the application, a 200 is not its page.
        assert_eq!(answer(200, "xxx"), Outcome::Failed);
        assert_eq!(answer(502, r#"{"error":"bad_gateway"}"#), Outcome::Failed);
    }

    /// Short runs of every scenario: they work, and their numbers add up. How fast
    /// powgate is and whom it challenges is not tested here.
    #[test]
    fn overhead_measures_pages_only() {
        let report = overhead(&OverheadPlan {
            rounds: 1,
            connections: [1, 4],
            warm_up: Duration::from_millis(50),
            measure: Duration::from_millis(200),
        })
        .unwrap();
        let results = report.json["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        for target in results
            .iter()
            .flat_map(|r| r["targets"].as_array().unwrap())
        {
            assert!(target["requests_per_sec"]["min"].as_f64().unwrap() > 0.0);
            assert!(target["latency_us"]["p50"]["min"].as_f64().unwrap() > 0.0);
        }
    }

    #[test]
    fn flood_accounts_for_every_page_view_and_request() {
        let report = flood(&FloodPlan {
            rounds: 1,
            visitors: 5,
            every: Duration::from_millis(250),
            before: Duration::from_millis(500),
            during: Duration::from_millis(2500),
            rate: 200,
            config: "adaptive: { window: 1s, levels: [{ bits: 8, rps: 50 }] }\n",
        })
        .unwrap();
        let round = &report.json["rounds"][0];
        let number = |object: &Value, key: &str| object[key].as_u64().unwrap();
        for (visitors, views) in [("visitors_before", 10), ("visitors_during", 50)] {
            let seen = &round[visitors];
            assert_eq!(number(seen, "page_views"), views, "{round:#}");
            let outcomes = ["page_at_once", "page_after_solving_a_challenge", "no_page"];
            let total: u64 = outcomes.iter().map(|key| number(seen, key)).sum();
            assert_eq!(total, views, "{round:#}");
            assert_eq!(number(seen, "no_page"), 0, "{round:#}");
        }
        let flooder = &round["flooder"];
        assert_eq!(number(flooder, "sent"), 500);
        assert_eq!(number(flooder, "failed"), 0);
        let answered = ["reached_application", "refused_challenge_required"];
        let total: u64 = answered.iter().map(|key| number(flooder, key)).sum();
        assert_eq!(total, 500, "{round:#}");
        // At four times the threshold, whoever the gate closes for.
        assert!(
            number(flooder, "refused_challenge_required") > 0,
            "{round:#}"
        );
    }

    #[test]
    fn swarm_closes_the_gate() {
        let report = swarm(&SwarmPlan {
            rounds: 1,
            rate_per_group: 5,
            groups: [20, 30, 40],
            after: Duration::from_millis(2000),
            threshold: 50,
            config: "adaptive: { window: 1s, levels: [{ bits: 8, rps: 50 }] }\n",
        })
        .unwrap();
        for result in report.json["results"].as_array().unwrap() {
            let round = &result["rounds"][0];
            assert!(round["first_refused_after_secs"].is_f64(), "{round:#}");
            assert_eq!(round["failed"], 0, "{round:#}");
        }
    }
}
