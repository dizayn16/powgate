//! The admin API on `admin_listen` (PROTOCOL.md §7.9).

use http::header::{CACHE_CONTROL, CONTENT_TYPE, HOST};
use http::request::Parts;
use http::{HeaderValue, Method, Response, StatusCode};
use hyper::body::Incoming;
use serde_json::{Value, json};

use super::body::ResBody;
use super::exposition;
use super::headers::first;
use super::metrics::{Counters, Label};
use super::respond;
use super::state::State;
use super::suspects::List;
use super::verify::read_body;
use crate::adaptive::{Engine, EngineSnapshot, Mode, Requirement};
use crate::config::ActionKind;
use crate::policy::{self, RouteMatch};

/// Longest accepted `PUT /mode` body.
const MAX_MODE_BODY_LEN: usize = 64;

pub(crate) async fn handle(state: &State, parts: Parts, body: Incoming) -> Response<ResBody> {
    // DNS rebinding guard, before anything else.
    if !policy::is_loopback_host(first(&parts.headers, &HOST)) {
        return respond::forbidden();
    }
    let read_only = parts.method == Method::GET || parts.method == Method::HEAD;
    match parts.uri.path() {
        "/healthz" if read_only => healthz(),
        "/status" if read_only => status(state),
        "/metrics" if read_only => exposition::metrics(state).await,
        "/healthz" | "/status" | "/metrics" => respond::method_not_allowed("GET, HEAD"),
        "/mode" if parts.method == Method::PUT => set_mode(state, body).await,
        "/mode" => respond::method_not_allowed("PUT"),
        _ => respond::not_found(),
    }
}

/// `200 ok\n`.
pub(crate) fn healthz() -> Response<ResBody> {
    let mut response = Response::new(ResBody::full("ok\n"));
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `200` with the mode, the would-be refusals of mode `observe`, every engine, the limiter
/// statistics and the lists of suspects (informational; the shape may change before 1.0).
fn status(state: &State) -> Response<ResBody> {
    let adaptive = &state.adaptive;
    let snapshot = adaptive.snapshot();
    let routes: Vec<Value> = snapshot
        .routes
        .iter()
        .filter_map(|(index, engine_snapshot)| {
            let engine = adaptive.route_engine(*index)?;
            let route = RouteMatch::Route {
                index: *index,
                action: ActionKind::Challenge,
            };
            let required = adaptive.shared_requirement(snapshot.mode, route);
            let mut value = engine_json(engine, engine_snapshot, required);
            if let Value::Object(object) = &mut value {
                object.insert("index".to_owned(), json!(index));
                object.insert(
                    "prefix".to_owned(),
                    json!(state.config.routes.get(*index).map(|route| &route.prefix)),
                );
            }
            Some(value)
        })
        .collect();
    let limits = state.limits.stats();
    let capacity = &state.capacity;
    let (requests_in_flight, blocks_in_flight) = capacity.in_flight_stats();
    let mut body = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": state.started.elapsed().as_secs(),
        "mode": snapshot.mode.as_str(),
        // Since the start: what the gate would have refused in mode `auto`, but did not in
        // mode `observe`.
        "would_refuse": counts_json(&state.metrics.would_refuse),
        "global": engine_json(
            adaptive.global(),
            &snapshot.global,
            adaptive.shared_requirement(snapshot.mode, RouteMatch::Default),
        ),
        "routes": routes,
        "limiters": {
            "per_token_keys": limits.per_token,
            "per_block_keys": limits.per_block,
            "verify_keys": limits.verify,
            "route_keys": limits.routes,
            "overflow_hits": limits.overflow_hits,
        },
        "connections": {
            "open": capacity.connections.open(),
            "max": capacity.connections.max(),
            "tunnels": capacity.open_tunnels(),
            "max_tunnels": capacity.max_tunnels(),
            "requests_in_flight": requests_in_flight,
            "blocks_in_flight": blocks_in_flight,
        },
    });
    if state.config.forward_auth.is_some()
        && let Some(Value::Object(connections)) = body.get_mut("connections")
    {
        connections.insert("check_open".to_owned(), json!(capacity.checks.open()));
        connections.insert("check_max".to_owned(), json!(capacity.checks.max()));
    }
    if let Some(suspects) = &state.suspects
        && let Value::Object(object) = &mut body
    {
        let lists: Vec<Value> = suspects.lists().map(suspect_list_json).collect();
        object.insert("suspects".to_owned(), json!(lists));
    }
    let mut response = Response::new(ResBody::full(body.to_string()));
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// One engine: its shared level (mode not applied) and window rates; `counted`, the
/// part of those rates that the level is computed from; `sources`, how many client
/// groups it tracks and how many of them have a level of their own; and `required`, the
/// level and difficulty that requests it counts must meet once the mode is applied
/// (nothing in the modes `off` and `observe`), unless their group's own level asks for
/// more. Networks are only named in the log.
fn engine_json(engine: &Engine, snapshot: &EngineSnapshot, required: Requirement) -> Value {
    json!({
        "level": snapshot.level,
        "bits": engine.bits_at(snapshot.level),
        "rps": snapshot.rps,
        "not_found_per_sec": snapshot.not_found_per_sec,
        "gated_per_sec": snapshot.gated_per_sec,
        "counted": {
            "rps": snapshot.counted.rps,
            "not_found_per_sec": snapshot.counted.not_found_per_sec,
            "gated_per_sec": snapshot.counted.gated_per_sec,
        },
        "sources": {
            "tracked": snapshot.sources.tracked,
            "gated": snapshot.sources.gated,
            "untracked_hits": snapshot.sources.untracked_hits,
        },
        "calm_for_secs": snapshot.calm_for_secs,
        "required": { "level": required.level, "bits": required.bits },
    })
}

/// One list of suspects: how many networks are in use, since when their file is as it is, how
/// many requests of its clients there were since the start, and what is wrong with the file.
fn suspect_list_json(list: &List) -> Value {
    let status = list.status();
    json!({
        "name": list.name,
        "networks": status.networks,
        "updated": status.updated,
        "requests": counts_json(&list.requests),
        "problem": status.problem,
    })
}

/// An object with the count of every value of a label.
fn counts_json<L: Label>(counters: &Counters<L>) -> Value {
    counters
        .iter()
        .map(|(label, count)| (label.as_str().to_owned(), json!(count)))
        .collect()
}

/// `PUT /mode`: `off`, `observe`, `auto` or `always`, surrounding ASCII whitespace ignored.
async fn set_mode(state: &State, body: Incoming) -> Response<ResBody> {
    let mode = read_body(body, MAX_MODE_BODY_LEN, state.config.timeouts.header_read)
        .await
        .and_then(|body| {
            std::str::from_utf8(body.trim_ascii())
                .ok()
                .and_then(|text| text.parse::<Mode>().ok())
        });
    let Some(mode) = mode else {
        return respond::bad_request();
    };
    let previous = state.adaptive.mode();
    state.adaptive.set_mode(mode);
    if previous != mode {
        tracing::warn!("protection mode changed from {previous} to {mode} through the admin API");
        if let Some(warning) = mode.warning() {
            tracing::warn!("{warning}");
        }
    }
    let mut response = Response::new(ResBody::empty());
    *response.status_mut() = StatusCode::NO_CONTENT;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
