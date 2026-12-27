//! `/metrics` in the Prometheus text format, version 0.0.4 (PROTOCOL.md §7.9), and the
//! listener that serves nothing but this and `/healthz` (`metrics_listen`).
//!
//! Everything is a counter or a gauge. The values of the labels come from fixed sets
//! ([`metrics`](super::metrics)) and from the configuration (route prefixes), never from
//! a request: so no client can add a time series or write into the text. All series
//! exist from the start, with the value 0, so that the first event is an increase that a
//! query sees. The few that are about the checks of a front proxy exist with `forward_auth`
//! only, and those about lists of suspects with `suspects`.

use std::fmt::{self, Display, Write as _};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::request::Parts;
use http::{HeaderValue, Method, Response};
use tokio::sync::Mutex;

use super::admin;
use super::body::ResBody;
use super::metrics::{Action, Counters, Label};
use super::respond;
use super::state::State;
use super::suspects::{List, Suspects};
use crate::adaptive::{EngineSnapshot, Mode};

/// The media type of the text format.
const TEXT_FORMAT: &str = "text/plain; version=0.0.4; charset=utf-8";

/// How long a text is served again before a new one is rendered. Rendering takes longer
/// the more routes there are, and `metrics_listen` may be open to others: this bounds
/// what they can make powgate do, however often they ask. A scraper that comes every few
/// seconds always gets a new text.
const MAX_AGE: Duration = Duration::from_millis(250);

/// The text of `/metrics` that was rendered last, and when.
#[derive(Debug)]
pub(crate) struct Exposition(Mutex<Option<(Instant, Bytes)>>);

impl Exposition {
    pub(crate) fn new() -> Exposition {
        Exposition(Mutex::new(None))
    }

    /// The text of `/metrics`, at most [`MAX_AGE`] old.
    async fn text(&self, state: &State) -> Bytes {
        // An async lock: requests that come while the text is being rendered wait for it
        // without blocking a thread, and then all of them get the same one.
        let mut last = self.0.lock().await;
        if let Some((rendered, text)) = &*last
            && rendered.elapsed() < MAX_AGE
        {
            return text.clone();
        }
        let text = Bytes::from(render(state));
        *last = Some((Instant::now(), text.clone()));
        text
    }
}

/// A request on `metrics_listen`. It knows nothing of the rest of the admin API, and has
/// no `Host` check: a Prometheus asks for the name under which it knows powgate, and there
/// is nothing to change here and no secret to read.
pub(crate) async fn handle(state: &State, parts: &Parts) -> Response<ResBody> {
    let read_only = parts.method == Method::GET || parts.method == Method::HEAD;
    match parts.uri.path() {
        "/metrics" if read_only => metrics(state).await,
        "/healthz" if read_only => admin::healthz(),
        "/metrics" | "/healthz" => respond::method_not_allowed("GET, HEAD"),
        _ => respond::not_found(),
    }
}

/// `200` with the text, for both listeners that serve it.
pub(crate) async fn metrics(state: &State) -> Response<ResBody> {
    let text = state.exposition.text(state).await;
    let mut response = Response::new(ResBody::full(text));
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(TEXT_FORMAT));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// A metric family whose samples are being written.
///
/// It borrows the text, so the samples of a family follow its `HELP` and `TYPE` lines
/// and are not mixed with those of another one, as the format demands.
struct Family<'a> {
    text: &'a mut String,
    name: &'static str,
}

impl<'a> Family<'a> {
    /// A family of counters; `name` ends in `_total`.
    fn counter(text: &'a mut String, name: &'static str, help: &str) -> Family<'a> {
        Family::start(text, "counter", name, help)
    }

    fn gauge(text: &'a mut String, name: &'static str, help: &str) -> Family<'a> {
        Family::start(text, "gauge", name, help)
    }

    /// `help` is one line without a backslash, which would have to be escaped.
    fn start(text: &'a mut String, kind: &str, name: &'static str, help: &str) -> Family<'a> {
        // Writing to a `String` cannot fail, here and below.
        let _ = write!(text, "# HELP {name} {help}\n# TYPE {name} {kind}\n");
        Family { text, name }
    }

    /// The only sample of a family without labels.
    fn value(self, value: impl Display) {
        let _ = writeln!(self.text, "{} {value}", self.name);
    }

    /// A sample; `labels` is what goes between the braces, with escaped values.
    fn sample(&mut self, labels: fmt::Arguments<'_>, value: impl Display) {
        let _ = writeln!(self.text, "{}{{{labels}}} {value}", self.name);
    }

    /// A sample for every value of the label `name`.
    fn counts<L: Label>(mut self, name: &str, counters: &Counters<L>) {
        for (label, count) in counters.iter() {
            self.sample(format_args!("{name}=\"{}\"", label.as_str()), count);
        }
    }
}

/// A label value with `\`, `"` and line breaks escaped.
struct Escaped<'a>(&'a str);

impl Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for part in self.0.split_inclusive(['\\', '"', '\n']) {
            let mut chars = part.chars();
            match chars.next_back() {
                Some('\\') => write!(f, "{}\\\\", chars.as_str())?,
                Some('"') => write!(f, "{}\\\"", chars.as_str())?,
                Some('\n') => write!(f, "{}\\n", chars.as_str())?,
                _ => f.write_str(part)?,
            }
        }
        Ok(())
    }
}

/// Everything that `/metrics` shows. The numbers are read one after the other while
/// requests go on, so they need not fit together to the last request.
fn render(state: &State) -> String {
    let mut text = String::with_capacity(16 * 1024);
    let adaptive = state.adaptive.snapshot();
    render_process(&mut text, state, adaptive.mode);
    render_requests(&mut text, state);
    if let Some(suspects) = &state.suspects {
        render_suspects(&mut text, suspects);
    }
    let engines: Vec<(String, &EngineSnapshot)> =
        std::iter::once((r#"engine="global""#.to_owned(), &adaptive.global))
            .chain(adaptive.routes.iter().map(|(index, engine)| {
                let route = state.config.routes.get(*index);
                let prefix = Escaped(route.map_or("", |route| &route.prefix));
                // The index as well: prefixes that differ for powgate may look the same
                // to whoever reads them.
                let labels = format!(r#"engine="route",route="{prefix}",index="{index}""#);
                (labels, engine)
            }))
            .collect();
    render_engines(&mut text, &engines);
    render_capacity(&mut text, state);
    text
}

/// What is running, since when, and in which mode.
fn render_process(text: &mut String, state: &State, current: Mode) {
    Family::gauge(
        text,
        "powgate_build_info",
        "The version of powgate; the value is always 1.",
    )
    .sample(format_args!("version=\"{}\"", env!("CARGO_PKG_VERSION")), 1);
    Family::gauge(
        text,
        "powgate_start_time_seconds",
        "When powgate started, in seconds since the Unix epoch.",
    )
    .value(state.started_at);
    let mut mode = Family::gauge(
        text,
        "powgate_mode",
        "The protection mode: 1 for the current one, 0 for the others.",
    );
    for each in Mode::ALL {
        mode.sample(format_args!("mode=\"{each}\""), u8::from(each == current));
    }
}

/// What became of the requests.
fn render_requests(text: &mut String, state: &State) {
    let metrics = &state.metrics;
    let checks = state.config.forward_auth.is_some();
    let mut requests = Family::counter(
        text,
        "powgate_requests_total",
        "Requests on non-reserved paths by the action of their route and by what became of \
         them.",
    );
    for &action in Action::ALL {
        for (outcome, count) in metrics.requests(action).iter() {
            if outcome.only_of_checks() && !checks {
                continue;
            }
            let (action, outcome) = (action.as_str(), outcome.as_str());
            requests.sample(
                format_args!("action=\"{action}\",outcome=\"{outcome}\""),
                count,
            );
        }
    }
    Family::counter(
        text,
        "powgate_would_refuse_total",
        "Requests in mode observe that the gate would have refused in mode auto: page \
         navigations with the challenge page, others with 429.",
    )
    .counts("kind", &metrics.would_refuse);
    Family::counter(
        text,
        "powgate_verifications_total",
        "Requests to the verify endpoint by their result.",
    )
    .counts("result", &metrics.verifications);
    Family::counter(
        text,
        "powgate_upstream_responses_total",
        "Answers of the upstream that were passed on, by the class of their status.",
    )
    .counts("class", &metrics.upstream_responses);
    Family::counter(
        text,
        "powgate_upstream_errors_total",
        "Requests that got no usable answer from the upstream, by the reason.",
    )
    .counts("reason", &metrics.upstream_errors);
}

/// The lists of suspects. Their names are plain words, so there is nothing to escape.
fn render_suspects(text: &mut String, suspects: &Suspects) {
    let lists: Vec<(&List, _)> = suspects.lists().map(|list| (list, list.status())).collect();
    let mut networks = Family::gauge(
        text,
        "powgate_suspect_list_networks",
        "Networks on the list of suspects.",
    );
    for (list, status) in &lists {
        networks.sample(format_args!("list=\"{}\"", list.name), status.networks);
    }
    let mut modified = Family::gauge(
        text,
        "powgate_suspect_list_modified_time_seconds",
        "When the file that is in use for the list of suspects was last modified, in seconds \
         since the Unix epoch; 0 as long as there has been none.",
    );
    for (list, status) in &lists {
        let updated = status.updated.unwrap_or(0);
        modified.sample(format_args!("list=\"{}\"", list.name), updated);
    }
    let mut requests = Family::counter(
        text,
        "powgate_suspect_requests_total",
        "Requests of clients on the list of suspects: with a sufficient token (verified), and \
         refused with the challenge page (navigation) or with 429 (other); in mode observe, \
         what mode auto would have done.",
    );
    for (list, _) in &lists {
        for (kind, count) in list.requests.iter() {
            let (list, kind) = (&list.name, kind.as_str());
            requests.sample(format_args!("list=\"{list}\",kind=\"{kind}\""), count);
        }
    }
}

/// The adaptive engines, each with its labels.
fn render_engines(text: &mut String, engines: &[(String, &EngineSnapshot)]) {
    let mut level = Family::gauge(
        text,
        "powgate_protection_level",
        "The protection level that holds for everyone, as the engine computes it in every \
         mode.",
    );
    for (labels, engine) in engines {
        level.sample(format_args!("{labels}"), engine.level);
    }
    let mut rate = Family::gauge(
        text,
        "powgate_engine_rate",
        "Events per second over the window of the engine: all of them (total), and those \
         that the level for everyone is computed from (counted).",
    );
    for (labels, engine) in engines {
        let counted = &engine.counted;
        for (kind, scope, value) in [
            ("requests", "total", engine.rps),
            ("requests", "counted", counted.rps),
            ("not_found", "total", engine.not_found_per_sec),
            ("not_found", "counted", counted.not_found_per_sec),
            ("gated", "total", engine.gated_per_sec),
            ("gated", "counted", counted.gated_per_sec),
        ] {
            rate.sample(
                format_args!("{labels},kind=\"{kind}\",scope=\"{scope}\""),
                value,
            );
        }
    }
    let mut tracked = Family::gauge(
        text,
        "powgate_sources_tracked",
        "Client groups that the engine measures by themselves.",
    );
    for (labels, engine) in engines {
        tracked.sample(format_args!("{labels}"), engine.sources.tracked);
    }
    let mut gated = Family::gauge(
        text,
        "powgate_sources_gated",
        "Client groups that have a protection level of their own.",
    );
    for (labels, engine) in engines {
        gated.sample(format_args!("{labels}"), engine.sources.gated);
    }
    let mut untracked = Family::counter(
        text,
        "powgate_untracked_events_total",
        "Events of client groups for which the table of the engine had no room left.",
    );
    for (labels, engine) in engines {
        untracked.sample(format_args!("{labels}"), engine.sources.untracked_hits);
    }
}

/// What is held open and limited, next to the configured limits.
fn render_capacity(text: &mut String, state: &State) {
    let capacity = &state.capacity;
    let limits = &state.config.limits;
    let (requests_in_flight, _) = capacity.in_flight_stats();
    for (name, help, value) in [
        (
            "powgate_connections",
            "Open connections of the proxy listener.",
            capacity.connections.open(),
        ),
        (
            "powgate_connections_limit",
            "limits.max_connections: most open connections of the proxy listener.",
            capacity.connections.max(),
        ),
        (
            "powgate_tunnels",
            "Open upgraded (WebSocket) connections.",
            capacity.open_tunnels(),
        ),
        (
            "powgate_tunnels_limit",
            "limits.max_tunnels: most open upgraded connections.",
            capacity.max_tunnels(),
        ),
        (
            "powgate_tunnels_per_group_limit",
            "limits.per_block_tunnels: most open upgraded connections of one client group.",
            limits.per_block_tunnels.get(),
        ),
        (
            "powgate_requests_in_flight",
            "Forwarded requests and submitted solutions whose response is not complete yet.",
            requests_in_flight,
        ),
        (
            "powgate_requests_in_flight_per_group_limit",
            "limits.per_block_in_flight: most such requests of one client group.",
            limits.per_block_in_flight.get(),
        ),
    ] {
        Family::gauge(text, name, help).value(value);
    }
    if state.config.forward_auth.is_some() {
        Family::gauge(
            text,
            "powgate_check_connections",
            "Open connections of the check listener.",
        )
        .value(capacity.checks.open());
        Family::gauge(
            text,
            "powgate_check_connections_limit",
            "limits.max_connections: most open connections of the check listener.",
        )
        .value(capacity.checks.max());
    }
    let limiters = state.limits.stats();
    let mut keys = Family::gauge(
        text,
        "powgate_limiter_keys",
        "Keys that the rate limiters hold (route: those of all ratelimit routes together).",
    );
    for (limiter, count) in [
        ("per_token", limiters.per_token),
        ("per_block", limiters.per_block),
        ("verify", limiters.verify),
        ("route", limiters.routes),
    ] {
        keys.sample(format_args!("limiter=\"{limiter}\""), count);
    }
    Family::counter(
        text,
        "powgate_limiter_overflow_total",
        "Checks of keys for which a rate limiter had no room left, and which therefore \
         share one bucket.",
    )
    .value(limiters.overflow_hits);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adaptive::{CountedRates, SourcesSnapshot};
    use crate::config::{Config, Secret};
    use crate::policy::RouteMatch;
    use crate::server::metrics::RequestTally;

    fn state(extra: &str) -> State {
        let yaml = format!("upstream: http://127.0.0.1:3000\n{extra}");
        let config = Config::from_yaml_str(&yaml).unwrap();
        State::new(config, Secret::generate().unwrap()).unwrap()
    }

    #[test]
    fn label_values_are_escaped() {
        for (value, escaped) in [
            ("", ""),
            ("/search", "/search"),
            (r"\", r"\\"),
            (r#"""#, r#"\""#),
            ("\n", r"\n"),
            (r#"/a"b\c"#, r#"/a\"b\\c"#),
            ("\\\"\n\\", r#"\\\"\n\\"#),
            ("\\n", r"\\n"),
            ("\"} 1\nevil 2", r#"\"} 1\nevil 2"#),
            ("/ürün", "/ürün"),
        ] {
            assert_eq!(Escaped(value).to_string(), escaped, "{value:?}");
        }
    }

    /// Two families as they are written, to the last character; the server tests parse the
    /// whole text.
    #[test]
    fn samples_follow_the_lines_of_their_family() {
        let global = EngineSnapshot {
            level: 1,
            rps: 12.5,
            not_found_per_sec: 0.1,
            counted: CountedRates {
                rps: 1e9,
                ..CountedRates::default()
            },
            sources: SourcesSnapshot {
                untracked_hits: u64::MAX,
                ..SourcesSnapshot::default()
            },
            ..EngineSnapshot::default()
        };
        let mut text = String::new();
        render_engines(&mut text, &[(r#"engine="global""#.to_owned(), &global)]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[..3],
            [
                "# HELP powgate_protection_level The protection level that holds for everyone, \
                 as the engine computes it in every mode.",
                "# TYPE powgate_protection_level gauge",
                r#"powgate_protection_level{engine="global"} 1"#,
            ]
        );
        assert_eq!(
            lines[4..8],
            [
                "# TYPE powgate_engine_rate gauge",
                r#"powgate_engine_rate{engine="global",kind="requests",scope="total"} 12.5"#,
                r#"powgate_engine_rate{engine="global",kind="requests",scope="counted"} 1000000000"#,
                r#"powgate_engine_rate{engine="global",kind="not_found",scope="total"} 0.1"#,
            ]
        );
        assert_eq!(
            lines.last(),
            Some(&r#"powgate_untracked_events_total{engine="global"} 18446744073709551615"#)
        );
    }

    #[tokio::test]
    async fn a_text_is_reused_until_it_is_too_old() {
        let state = state("");
        let started = Instant::now();
        let first = state.exposition.text(&state).await;
        let again = state.exposition.text(&state).await;
        // Unless this thread had to wait in between.
        if started.elapsed() < MAX_AGE {
            // The very same bytes, not equal ones.
            assert_eq!(first.as_ptr(), again.as_ptr());
        }
        drop(RequestTally::new(&state.metrics));
        tokio::time::sleep(MAX_AGE).await;
        let later = state.exposition.text(&state).await;
        assert_ne!(first, later, "the aborted request is missing");
    }

    /// A measurement to run by hand, in a release build:
    ///
    /// ```sh
    /// cargo test --release --lib --locked -- --ignored --nocapture bench_render
    /// ```
    #[test]
    #[ignore = "a measurement"]
    fn bench_render() {
        const GROUPS: u128 = 100_000;
        let routes = |route: &dyn Fn(usize) -> String| {
            let routes: Vec<String> = (0..256).map(route).collect();
            format!("limits: {{max_keys: 200000}}\nroutes:\n{}", routes.concat())
        };
        let engine = "action: challenge, adaptive: {levels: [{bits: 16, rps: 30}]}";
        let long = "x".repeat(1000);
        for (name, extra) in [
            ("no routes", String::new()),
            (
                "256 routes with an engine",
                routes(&|i| format!("  - {{prefix: /route-{i:03}/, {engine}}}\n")),
            ),
            (
                "256 routes with an engine, prefixes of 1 KB",
                routes(&|i| format!("  - {{prefix: /{i:03}/{long}/, {engine}}}\n")),
            ),
            (
                "256 ratelimit routes",
                routes(&|i| {
                    format!("  - {{prefix: /route-{i:03}/, action: ratelimit, per_ip_rps: 5}}\n")
                }),
            ),
        ] {
            let state = state(&extra);
            // The groups in the global engine, and as many keys over the route limiters.
            for group in 0..GROUPS {
                let adaptive = &state.adaptive;
                adaptive.record_request(Mode::Auto, RouteMatch::Default, group);
                let route = usize::try_from(group % 256).unwrap();
                state.limits.check_route(route, group);
            }
            state.adaptive.tick(1);
            let mut length = 0;
            let mut times: Vec<f64> = (0..200)
                .map(|_| {
                    let started = Instant::now();
                    length = render(&state).len();
                    started.elapsed().as_secs_f64() * 1e3
                })
                .collect();
            times.sort_by(f64::total_cmp);
            println!(
                "{name:<45} {:>5} KB, ms: median {:.3} ({:.3} to {:.3})",
                length / 1000,
                times[times.len() / 2],
                times[0],
                times[times.len() - 1],
            );
        }
    }
}
