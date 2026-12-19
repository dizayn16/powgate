//! Checks the `policy` module against `docs/vectors/vectors.json`, the executable
//! form of PROTOCOL.md §7.4–§7.7 and §7.9 produced by the independent Python
//! reference (`docs/vectors/gen_vectors.py`): `decision_cases`,
//! `navigation_cases` (both `expected` and `wants_html`), `normalized_path_cases`,
//! `path_variant_cases`, `suspicious_path_cases`, `route_match_cases` and
//! `admin_host_cases`.
//!
//! Every case is checked; an unknown route, action, token status or decision
//! string fails the test instead of being skipped.

use std::collections::HashSet;
use std::num::NonZeroU32;

use powgate::adaptive::Requirement;
use powgate::config::{ActionKind, Route, RouteAction};
use powgate::policy::{
    Decision, Facts, RouteMatch, decide, is_loopback_host, is_navigation, is_suspicious_path,
    match_route, normalize_path, normalize_path_decoded, normalize_path_windows, wants_html,
};
use powgate::token::{TokenStatus, VerifiedToken};
use serde_json::Value;

const VECTORS: &str = include_str!("../docs/vectors/vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("vectors.json is valid JSON")
}

/// The array `v[key]`, which must hold exactly `len` entries (so that a truncated
/// vector file cannot quietly reduce coverage).
fn cases<'a>(v: &'a Value, key: &str, len: usize) -> &'a [Value] {
    let cases = v[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key} is an array"));
    assert_eq!(cases.len(), len, "number of {key}");
    cases
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// A byte string: a JSON string, or `{"hex": …}` for values that are not printable
/// ASCII (see the `_comment` of vectors.json).
fn bytes(v: &Value) -> Vec<u8> {
    match v {
        Value::String(s) => s.as_bytes().to_vec(),
        Value::Object(o) => hex(o["hex"].as_str().expect("hex string")),
        other => panic!("not a byte string: {other}"),
    }
}

/// A byte string, or `None` for JSON `null`.
fn opt_bytes(v: &Value) -> Option<Vec<u8>> {
    (!v.is_null()).then(|| bytes(v))
}

fn bool_of(v: &Value, key: &str) -> bool {
    v[key]
        .as_bool()
        .unwrap_or_else(|| panic!("{key} is a boolean in {v}"))
}

fn u64_of(v: &Value, key: &str) -> u64 {
    v[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key} is an integer in {v}"))
}

fn u8_of(v: &Value, key: &str) -> u8 {
    u8::try_from(u64_of(v, key)).unwrap_or_else(|_| panic!("{key} fits a u8 in {v}"))
}

fn usize_of(v: &Value, key: &str) -> usize {
    usize::try_from(u64_of(v, key)).unwrap_or_else(|_| panic!("{key} fits a usize in {v}"))
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is a string in {v}"))
}

/// `u64` given as 16 hex digits (`id_hex`).
fn u64_hex(v: &Value, key: &str) -> u64 {
    let s = str_of(v, key);
    assert_eq!(s.len(), 16, "{key} has 16 hex digits");
    u64::from_str_radix(s, 16).unwrap_or_else(|_| panic!("{key} is hex in {v}"))
}

fn action(name: &str) -> ActionKind {
    match name {
        "pass" => ActionKind::Pass,
        "ratelimit" => ActionKind::RateLimit,
        "challenge" => ActionKind::Challenge,
        other => panic!("unknown action {other:?}"),
    }
}

/// `"default"` or `{"index": …, "action": …}`.
fn route_match(v: &Value) -> RouteMatch {
    match v {
        Value::String(s) if s == "default" => RouteMatch::Default,
        Value::Object(_) => RouteMatch::Route {
            index: usize_of(v, "index"),
            action: action(str_of(v, "action")),
        },
        other => panic!("unknown route match {other}"),
    }
}

fn token_status(v: &Value) -> TokenStatus {
    match str_of(v, "status") {
        "missing" => TokenStatus::Missing,
        "invalid" => TokenStatus::Invalid,
        "expired" => TokenStatus::Expired,
        "valid" => TokenStatus::Valid(VerifiedToken {
            exp: u64_of(v, "exp"),
            bits: u8_of(v, "bits"),
            id: u64_hex(v, "id_hex"),
        }),
        other => panic!("unknown token status {other:?}"),
    }
}

fn decision(v: &Value) -> Decision {
    match str_of(v, "decision") {
        "pass" => Decision::Pass,
        "rate_limit_ip" => Decision::RateLimitIp {
            route: usize_of(v, "route"),
        },
        "rate_limit_token" => Decision::RateLimitToken {
            token_id: u64_hex(v, "token_id_hex"),
        },
        "challenge" => Decision::Challenge {
            bits: u8_of(v, "bits"),
        },
        "too_many_requests" => Decision::TooManyRequests,
        other => panic!("unknown decision {other:?}"),
    }
}

#[test]
fn decision_cases() {
    let v = vectors();
    // PROTOCOL.md §7.4: "the complete table, 192 rows".
    let cases = cases(&v, "decision_cases", 192);
    let mut seen = HashSet::new();
    for case in cases {
        let req = &case["requirement"];
        let facts = Facts {
            allowlisted: bool_of(case, "allowlisted"),
            route: route_match(&case["route"]),
            requirement: Requirement {
                level: u8_of(req, "level"),
                bits: u8_of(req, "bits"),
            },
            token: token_status(&case["token"]),
            navigation: bool_of(case, "navigation"),
        };
        assert_eq!(
            decide(&facts),
            decision(&case["expected"]),
            "{case} ({facts:?})"
        );
        assert!(seen.insert(format!("{facts:?}")), "duplicate case {case}");
    }
    assert_eq!(seen.len(), 192);
}

#[test]
fn navigation_cases() {
    let v = vectors();
    for case in cases(&v, "navigation_cases", 20) {
        let method = bytes(&case["method"]);
        let mode = opt_bytes(&case["sec_fetch_mode"]);
        let accept: Vec<Vec<u8>> = case["accept"]
            .as_array()
            .expect("accept is an array")
            .iter()
            .map(bytes)
            .collect();
        let accept: Vec<&[u8]> = accept.iter().map(Vec::as_slice).collect();
        assert_eq!(
            is_navigation(&method, mode.as_deref(), &accept),
            bool_of(case, "expected"),
            "navigation: {case}"
        );
        assert_eq!(
            wants_html(mode.as_deref(), &accept),
            bool_of(case, "wants_html"),
            "wants_html: {case}"
        );
    }
}

#[test]
fn normalized_path_cases() {
    let v = vectors();
    for case in cases(&v, "normalized_path_cases", 47) {
        let path = bytes(&case["path"]);
        let expected = bytes(&case["expected"]);
        assert_eq!(*normalize_path(&path), *expected, "{case}");
        // The normal form is its own normal form.
        assert_eq!(*normalize_path(&expected), *expected, "{case}");
    }
}

#[test]
fn path_variant_cases() {
    let v = vectors();
    for case in cases(&v, "path_variant_cases", 46) {
        let path = bytes(&case["path"]);
        let n1 = bytes(&case["n1"]);
        let ninf = bytes(&case["ninf"]);
        let nw = bytes(&case["nw"]);
        assert_eq!(*normalize_path(&path), *n1, "N1: {case}");
        assert_eq!(*normalize_path_decoded(&path), *ninf, "N∞: {case}");
        assert_eq!(*normalize_path_windows(&path), *nw, "Nw: {case}");
        // N1 and Nw are idempotent (N∞ is not when its rounds run out: `/%61`).
        assert_eq!(*normalize_path(&n1), *n1, "{case}");
        assert_eq!(*normalize_path_windows(&nw), *nw, "{case}");
    }
}

#[test]
fn suspicious_path_cases() {
    let v = vectors();
    for case in cases(&v, "suspicious_path_cases", 62) {
        let path = bytes(&case["path"]);
        assert_eq!(
            is_suspicious_path(&path),
            bool_of(case, "expected"),
            "{case}"
        );
    }
}

#[test]
fn route_match_cases() {
    let v = vectors();
    // (number of routes, number of cases) of each route table.
    let sizes = [
        (4, 46),
        (4, 19),
        (3, 15),
        (3, 22),
        (3, 9),
        (4, 19),
        (3, 23),
        (2, 3),
        (2, 2),
        (2, 7),
    ];
    let mut targets = 0;
    let tables = cases(&v, "route_match_cases", sizes.len());
    for (table, (n_routes, n_cases)) in tables.iter().zip(sizes) {
        let routes: Vec<Route> = cases(table, "routes", n_routes)
            .iter()
            .map(|r| {
                let action = match action(str_of(r, "action")) {
                    ActionKind::Pass => RouteAction::Pass,
                    ActionKind::RateLimit => RouteAction::RateLimit {
                        per_ip_rps: NonZeroU32::new(20).expect("non-zero"),
                        burst: NonZeroU32::new(40).expect("non-zero"),
                    },
                    ActionKind::Challenge => RouteAction::Challenge { adaptive: None },
                };
                let route = Route::new(str_of(r, "prefix"), action);
                // A table without `strip_prefixes` uses the default list.
                match table.get("strip_prefixes") {
                    Some(list) => {
                        let list: Vec<&str> = list
                            .as_array()
                            .expect("strip_prefixes is an array")
                            .iter()
                            .map(|entry| entry.as_str().expect("a strip prefix is a string"))
                            .collect();
                        route.with_strip_prefixes(&list)
                    }
                    None => route,
                }
            })
            .collect();
        for case in cases(table, "cases", n_cases) {
            let path = bytes(&case["path"]);
            // A case with a request target pins that only its path component, the
            // part before `?`, is matched.
            if let Some(target) = case.get("target") {
                let target = bytes(target);
                let before_query = target.split(|&b| b == b'?').next().unwrap_or_default();
                assert_eq!(before_query, &path[..], "{case}");
                targets += 1;
            }
            assert_eq!(
                match_route(&path, &routes),
                route_match(&case["expected"]),
                "{case} with {routes:?}"
            );
        }
    }
    assert_eq!(targets, 2, "cases with a request target");
}

#[test]
fn admin_host_cases() {
    let v = vectors();
    for case in cases(&v, "admin_host_cases", 21) {
        let host = opt_bytes(&case["host"]);
        assert_eq!(
            is_loopback_host(host.as_deref()),
            bool_of(case, "expected"),
            "{case}"
        );
    }
}
