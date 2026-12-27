//! Target `path`: normal forms, suspicious paths and route matching
//! (PROTOCOL.md §7.6, the cross-key rules of CONFIG.md).
//!
//! The first line of an input is a request path as raw bytes. Every further line adds
//! to the route table, in order; other lines are ignored:
//!
//! ```text
//! /webhooks/%2e%2e/admin
//! pass /webhooks/
//! ratelimit /api/
//! challenge /admin
//! strip /index.php
//! ```
//!
//! `strip` lines replace the default of `path_normalization.strip_prefixes`; a single
//! `strip` without a value is an empty list.
//!
//! Properties:
//!
//! * the normal forms `N1`, `N∞` and `Nw` are what the steps of §7.6 give, have the
//!   documented shape, and `N1` and `Nw` are idempotent; so is `N∞` unless four
//!   rounds did not decode everything;
//! * other spellings of a path (encoded up to four times, overlong, in another letter
//!   case, with path parameters, dot-segments, extra slashes, trailing dots, stream
//!   suffixes) have the same normal form;
//! * a path is suspicious exactly by the four rules; one that matches a `pass` route
//!   gains no separator or dot-segment by further decoding, and stays under the prefix
//!   in every normal form;
//! * the first route that matches under its own rule wins; a `pass` route matches only
//!   its exact spelling, as whole segments, and never a suspicious path;
//! * in a table that the configuration accepts, every `pass` route can be reached, no
//!   protecting prefix is forwarded by a `pass` route, and no `pass` route takes a
//!   path from a later, more specific protecting route.

use std::num::NonZeroU32;

use powgate::config::{ActionKind, Config, DEFAULT_STRIP_PREFIXES, Route, RouteAction};
use powgate::policy::{
    RouteMatch, is_segment_prefix, is_suspicious_path, match_route, normalize_path,
    normalize_path_decoded, normalize_path_windows,
};

use crate::Reached;
use crate::input::{self, Rng};

/// Most routes and strip prefixes read from an input: enough for every interaction,
/// and few enough to keep the target fast.
const MAX_ENTRIES: usize = 12;

struct Input<'a> {
    path: &'a [u8],
    routes: Vec<(ActionKind, &'a str)>,
    strip: Vec<&'a str>,
}

impl<'a> Input<'a> {
    fn parse(data: &'a [u8]) -> Input<'a> {
        let mut lines = input::lines(data);
        let path = lines.next().unwrap_or_default();
        let mut routes = Vec::new();
        let mut strip = None;
        for line in lines {
            let (keyword, value) = input::keyword(line);
            // Prefixes are `String`s; anything else cannot be configured.
            let Some(value) = input::text(value) else {
                continue;
            };
            let kind = match keyword {
                b"pass" => ActionKind::Pass,
                b"ratelimit" => ActionKind::RateLimit,
                b"challenge" => ActionKind::Challenge,
                b"strip" => {
                    let strip = strip.get_or_insert_with(Vec::new);
                    if !value.is_empty() && strip.len() < MAX_ENTRIES {
                        strip.push(value);
                    }
                    continue;
                }
                _ => continue,
            };
            if routes.len() < MAX_ENTRIES {
                routes.push((kind, value));
            }
        }
        Input {
            path,
            routes,
            strip: strip.unwrap_or_else(|| DEFAULT_STRIP_PREFIXES.to_vec()),
        }
    }
}

/// Runs one input.
pub fn check(data: &[u8], reached: Reached) {
    let input = Input::parse(data);
    normal_forms(input.path, reached);
    spellings(input.path, &mut Rng::from_bytes(data), reached);
    suspicious_paths(input.path, reached);

    let routes: Vec<Route> = input
        .routes
        .iter()
        .map(|&(kind, prefix)| route(kind, prefix, &input.strip))
        .collect();
    matching(input.path, &routes, &input.strip, reached);
    accepted_table(&input, &routes, reached);
}

fn route(kind: ActionKind, prefix: &str, strip: &[&str]) -> Route {
    let action = match kind {
        ActionKind::Pass => RouteAction::Pass,
        ActionKind::RateLimit => RouteAction::RateLimit {
            per_ip_rps: NonZeroU32::MIN,
            burst: NonZeroU32::MIN,
        },
        ActionKind::Challenge => RouteAction::Challenge { adaptive: None },
    };
    Route::new(prefix, action).with_strip_prefixes(strip)
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

fn normal_forms(path: &[u8], reached: Reached) {
    let n1 = normalize_path(path);
    let decoded = normalize_path_decoded(path);
    let windows = normalize_path_windows(path);
    for (name, form, expected) in [
        ("N1", &n1, spec::n1(path)),
        ("N∞", &decoded, spec::n_decoded(path)),
        ("Nw", &windows, spec::n_windows(path)),
    ] {
        assert_eq!(show(form), show(&expected), "{name} of {}", show(path));
        assert_normal_shape(name, path, form);
    }

    assert_eq!(normalize_path(&n1), n1, "N1(N1(p)) for {}", show(path));
    assert_eq!(
        normalize_path_windows(&windows),
        windows,
        "Nw(Nw(p)) for {}",
        show(path)
    );
    if spec::is_fully_decoded(&decoded) {
        assert_eq!(
            normalize_path_decoded(&decoded),
            decoded,
            "N∞(N∞(p)) for {}",
            show(path)
        );
        if spec::rounds(path) == 4 {
            reached("path: encoded exactly four times");
        }
    } else {
        reached("path: encoded more than four times");
    }
    for segment in windows.split(|&b| b == b'/') {
        let trimmed = ![&b"."[..], b" ", b"%20"]
            .iter()
            .any(|end| segment.ends_with(end))
            && !segment.starts_with(b" ")
            && !segment.starts_with(b"%20");
        assert!(trimmed, "Nw of {} is {}", show(path), show(&windows));
    }
}

/// "All three forms start with `/` and contain no `//`, no `.` or `..` segment, no
/// `;`, no `\` and no ASCII uppercase letter."
fn assert_normal_shape(name: &str, path: &[u8], form: &[u8]) {
    let normal = form.starts_with(b"/")
        && !form.windows(2).any(|pair| pair == b"//")
        && !form
            .split(|&b| b == b'/')
            .any(|segment| segment == b"." || segment == b"..")
        && !form
            .iter()
            .any(|&b| b == b';' || b == b'\\' || b.is_ascii_uppercase());
    assert!(normal, "{name} of {} is {}", show(path), show(form));
}

/// Other spellings of a normal form have that same normal form. This does not rely on
/// the transcription in [`spec`].
fn spellings(path: &[u8], rng: &mut Rng, reached: Reached) {
    let n1 = normalize_path(path);
    let spelling = respell::n1(&n1, rng);
    assert_eq!(
        show(&normalize_path(&spelling)),
        show(&n1),
        "N1 of the spelling {}",
        show(&spelling)
    );

    let decoded = normalize_path_decoded(path);
    if decoded.iter().all(|&b| b.is_ascii() && b != b'%') {
        let spelling = respell::n_decoded(&decoded, rng);
        assert_eq!(
            show(&normalize_path_decoded(&spelling)),
            show(&decoded),
            "N∞ of the spelling {}",
            show(&spelling)
        );
        reached("path: respelled with several encodings");
    }

    let windows = normalize_path_windows(path);
    let spelling = respell::n_windows(&windows, rng);
    assert_eq!(
        show(&normalize_path_windows(&spelling)),
        show(&windows),
        "Nw of the spelling {}",
        show(&spelling)
    );
}

fn suspicious_paths(path: &[u8], reached: Reached) {
    let suspicious = is_suspicious_path(path);
    assert_eq!(
        suspicious,
        spec::is_suspicious(path),
        "is_suspicious_path({})",
        show(path)
    );
    if suspicious {
        reached("path: suspicious");
    }
}

/// `match_route` is the first route that matches under its own rule, and what a `pass`
/// route matches keeps its meaning however often an upstream decodes it.
fn matching(path: &[u8], routes: &[Route], strip: &[&str], reached: Reached) {
    let found = match_route(path, routes);
    let expected = routes
        .iter()
        .position(|route| spec::matches(path, route.prefix.as_bytes(), route.action.kind(), strip));
    assert_eq!(
        found.index(),
        expected,
        "match_route({}) with {}",
        show(path),
        show_table(routes)
    );
    // "If a prefix contains no `%` and is its own `N1`, a path that starts with it and
    // is not suspicious also has an `N1` under it."
    for route in routes {
        let prefix = route.prefix.as_bytes();
        if route.action.kind() != ActionKind::Pass
            && path.starts_with(prefix)
            && !prefix.contains(&b'%')
            && normalize_path(prefix) == prefix
            && !is_suspicious_path(path)
        {
            assert_ne!(
                match_route(path, std::slice::from_ref(route)),
                RouteMatch::Default,
                "{} with {:?}",
                show(path),
                route.prefix
            );
        }
    }
    let RouteMatch::Route { index, action } = found else {
        assert_eq!(found.action(), ActionKind::Challenge);
        reached("route: none matched");
        if routes.iter().any(|route| {
            route.action.kind() == ActionKind::Pass
                && is_segment_prefix(route.prefix.as_bytes(), path)
        }) {
            reached("route: suspicious path under a pass prefix, no route");
        }
        return;
    };
    let prefix = routes[index].prefix.as_bytes();
    assert_eq!(action, routes[index].action.kind());
    if action != ActionKind::Pass {
        reached("route: a protecting route matched");
        if !path.starts_with(prefix) {
            reached("route: a protecting route matched another spelling");
        }
        return;
    }

    reached("route: a pass route matched");
    // Promised twice in §7.6, so stated here without the shared helpers.
    assert!(!is_suspicious_path(path));
    let rest = path
        .strip_prefix(prefix)
        .expect("a pass prefix is a prefix of the raw path");
    assert!(
        prefix.ends_with(b"/") || rest.is_empty() || rest.starts_with(b"/"),
        "the pass prefix {} ends inside a segment of {}",
        show(prefix),
        show(path)
    );
    // "After one decoding pass, a path that matches a `pass` route is therefore pure
    // ASCII without `%`, so no further decoding [...] can give it a new dot-segment or
    // separator."
    let once = spec::decode_escapes(path);
    assert!(
        once.iter().all(|&b| b.is_ascii() && b != b'%'),
        "{} decodes to {}",
        show(path),
        show(&once)
    );
    let separators = |p: &[u8]| {
        p.iter()
            .filter(|b| matches!(b, b'/' | b'\\' | b';' | b'\0'))
            .count()
    };
    assert_eq!(separators(&once), separators(path), "{}", show(path));
    for segment in once.split(|&b| b == b'/') {
        let segment = spec::before(segment, b';');
        assert!(segment != b"." && segment != b"..", "{}", show(path));
    }
    // So whichever way the upstream reads the path, it stays under the prefix.
    for (prefix, path) in [
        (normalize_path(prefix), normalize_path(path)),
        (normalize_path_decoded(prefix), normalize_path_decoded(path)),
        (normalize_path_windows(prefix), normalize_path_windows(path)),
    ] {
        assert!(
            is_segment_prefix(&prefix, &path),
            "{} leaves {}",
            show(&path),
            show(&prefix)
        );
    }
}

/// The promises of CONFIG.md's cross-key rules for tables that the configuration
/// accepts.
fn accepted_table(input: &Input, routes: &[Route], reached: Reached) {
    if routes.is_empty() {
        return;
    }
    let Some(yaml) = yaml(input) else { return };
    let Ok(config) = Config::from_yaml_str(&yaml) else {
        reached("table: rejected");
        return;
    };
    let table = &config.routes;
    assert_eq!(table.len(), routes.len());
    for (accepted, route) in table.iter().zip(routes) {
        assert_eq!(accepted.prefix, route.prefix);
        assert_eq!(accepted.action.kind(), route.action.kind());
        assert_eq!(accepted.normalized_prefix(), route.normalized_prefix());
        assert_eq!(accepted.decoded_prefix(), route.decoded_prefix());
        assert_eq!(accepted.strip_prefixes(), route.strip_prefixes());
    }
    if table.len() > 1 {
        reached("table: accepted with several routes");
    }

    own_prefixes(table);

    // "A `ratelimit` or `challenge` route may not lie under an earlier `pass` route in
    // any spelling", while a more specific `pass` route before a broader protecting
    // one is fine. So if a `pass` route takes a path that a later protecting route
    // matches too, that route also covers the `pass` prefix itself.
    if let RouteMatch::Route {
        index,
        action: ActionKind::Pass,
    } = match_route(input.path, table)
    {
        let pass = table[index].prefix.as_bytes();
        for later in &table[index + 1..] {
            let alone = std::slice::from_ref(later);
            if later.action.kind() != ActionKind::Pass
                && match_route(input.path, alone) != RouteMatch::Default
            {
                assert!(
                    match_route(pass, alone) != RouteMatch::Default,
                    "the pass route {} forwards {}, a path of the later route {:?}, in {}",
                    show(pass),
                    show(input.path),
                    later.prefix,
                    show_table(table)
                );
                reached("table: pass route inside a broader protecting route");
            }
        }
    }
}

/// In a table that the configuration accepts, no earlier route takes the prefix of a
/// `pass` route, which could then never match. The prefix of a protecting route may go
/// to an earlier protecting route (`/a` after `/a/`), but never to a `pass` route,
/// which would forward it unchecked.
pub(crate) fn own_prefixes(table: &[Route]) {
    for (index, route) in table.iter().enumerate() {
        let own = match_route(route.prefix.as_bytes(), table);
        let fine = match route.action.kind() {
            ActionKind::Pass => own.index() == Some(index),
            _ => own.index().is_some() && own.action() != ActionKind::Pass,
        };
        assert!(
            fine,
            "{:?} gets {own:?} in {}",
            route.prefix,
            show_table(table)
        );
    }
}

/// The route table as a configuration, or `None` if a prefix cannot be written in it.
fn yaml(input: &Input) -> Option<String> {
    let quoted = |text: &str| {
        text.bytes()
            .all(|b| (0x20..0x7F).contains(&b))
            .then(|| format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"")))
    };
    let strip: Option<Vec<String>> = input.strip.iter().map(|&entry| quoted(entry)).collect();
    let mut yaml = format!(
        "upstream: \"http://127.0.0.1:3000\"\n\
         path_normalization: {{ strip_prefixes: [{}] }}\nroutes: [",
        strip?.join(", ")
    );
    for &(kind, prefix) in &input.routes {
        let action = match kind {
            ActionKind::Pass => "pass",
            ActionKind::RateLimit => "ratelimit, per_ip_rps: 1",
            ActionKind::Challenge => "challenge",
        };
        yaml += &format!("{{ prefix: {}, action: {action} }}, ", quoted(prefix)?);
    }
    yaml += "]\n";
    Some(yaml)
}

/// Bytes as text for messages; also makes them easy to compare by eye.
fn show(bytes: &[u8]) -> String {
    format!("\"{}\"", bytes.escape_ascii())
}

fn show_table(routes: &[Route]) -> String {
    let strip: Vec<String> = routes
        .first()
        .map(|route| route.strip_prefixes().iter().map(|s| show(s)).collect())
        .unwrap_or_default();
    let routes: Vec<String> = routes
        .iter()
        .map(|route| format!("{:?} {:?}", route.action.kind(), route.prefix))
        .collect();
    format!(
        "[{}] with strip prefixes [{}]",
        routes.join(", "),
        strip.join(", ")
    )
}

// ---------------------------------------------------------------------------
// §7.6, transcribed
// ---------------------------------------------------------------------------

/// The rules of PROTOCOL.md §7.6, written down step by step and without any concern
/// for speed. Shares no code with `powgate::policy`.
mod spec {
    use powgate::config::ActionKind;

    /// The byte that an escape `%XX` at `at` stands for.
    fn escape(path: &[u8], at: usize) -> Option<u8> {
        if path.get(at) != Some(&b'%') {
            return None;
        }
        hex_byte(path.get(at + 1..at + 3)?)
    }

    fn hex_byte(digits: &[u8]) -> Option<u8> {
        // `from_str_radix` alone would accept a sign.
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
    }

    /// `piece` up to its first `end`.
    pub(super) fn before(piece: &[u8], end: u8) -> &[u8] {
        piece.split(|&b| b == end).next().unwrap_or_default()
    }

    /// Every escape `%XX` replaced by its byte, in one pass.
    pub(super) fn decode_escapes(path: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < path.len() {
            let byte = escape(path, at);
            out.push(byte.unwrap_or(path[at]));
            at += if byte.is_some() { 3 } else { 1 };
        }
        out
    }

    /// The four rules for suspicious paths.
    pub(super) fn is_suspicious(path: &[u8]) -> bool {
        let rule_1 = path.iter().any(|&b| b == b'\\' || b > 0x7F);
        let mut percents = (0..path.len()).filter(|&at| path[at] == b'%');
        let rules_2_and_3 = percents.any(|at| match escape(path, at) {
            None => true,
            Some(byte) => matches!(byte, b'/' | b'\\' | b'\0' | b'%' | b';') || byte > 0x7F,
        });
        let rule_4 = path.split(|&b| b == b'/').any(|segment| {
            let text = String::from_utf8_lossy(before(segment, b';'))
                .replace("%2e", ".")
                .replace("%2E", ".");
            text == "." || text == ".."
        });
        rule_1 || rules_2_and_3 || rule_4
    }

    /// Normal form `N1`.
    pub(super) fn n1(path: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut at = 0;
        while at < path.len() {
            let byte = escape(path, at).filter(|&byte| {
                let decoded = byte.is_ascii_alphanumeric() || b"-._~/\\;".contains(&byte);
                let open = match out.as_slice() {
                    [.., b'%'] => true,
                    [.., b'%', digit] => digit.is_ascii_hexdigit(),
                    _ => false,
                };
                decoded && !(open && byte.is_ascii_hexdigit())
            });
            out.push(byte.unwrap_or(path[at]));
            at += if byte.is_some() { 3 } else { 1 };
        }
        steps_2_to_6(&out)
    }

    /// Steps 2 to 6 of `N1`.
    fn steps_2_to_6(path: &[u8]) -> Vec<u8> {
        let mut segments: Vec<&[u8]> = Vec::new();
        // Whether what was read so far ends with a `/`: after an empty segment (a run
        // of slashes) and after a dot-segment.
        let mut slash = true;
        for segment in path.split(|&b| b == b'/' || b == b'\\') {
            slash = true;
            match before(segment, b';') {
                b"" | b"." => {}
                b".." => {
                    segments.pop();
                }
                kept => {
                    segments.push(kept);
                    slash = false;
                }
            }
        }
        join(&segments, slash).to_ascii_lowercase()
    }

    fn join(segments: &[&[u8]], slash: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for segment in segments {
            out.push(b'/');
            out.extend_from_slice(segment);
        }
        if slash || out.is_empty() {
            out.push(b'/');
        }
        out
    }

    /// Normal form `N∞`.
    pub(super) fn n_decoded(path: &[u8]) -> Vec<u8> {
        let mut path = path.to_vec();
        for _ in 0..4 {
            let next = decoding_round(&path);
            if next == path {
                break;
            }
            path = next;
        }
        steps_2_to_6(&path)
    }

    /// The number of rounds of `N∞` that change something.
    pub(super) fn rounds(path: &[u8]) -> usize {
        let mut path = path.to_vec();
        let mut rounds = 0;
        while !is_fully_decoded(&path) {
            path = decoding_round(&path);
            rounds += 1;
        }
        rounds
    }

    /// Whether a round of `N∞` changes nothing.
    pub(super) fn is_fully_decoded(path: &[u8]) -> bool {
        decoding_round(path) == path
    }

    fn decoding_round(path: &[u8]) -> Vec<u8> {
        let mut unescaped = Vec::new();
        let mut at = 0;
        while at < path.len() {
            if let Some(byte) = escape(path, at) {
                unescaped.push(byte);
                at += 3;
            } else if let Some(unit) = iis_escape(path, at) {
                unescaped.extend(utf8(unit));
                at += 6;
            } else {
                unescaped.push(path[at]);
                at += 1;
            }
        }
        let mut out = Vec::new();
        let mut at = 0;
        while at < unescaped.len() {
            let (byte, len) = overlong(&unescaped[at..]).unwrap_or((unescaped[at], 1));
            out.push(byte);
            at += len;
        }
        out
    }

    /// The code point of an escape `%uXXXX` at `at`.
    fn iis_escape(path: &[u8], at: usize) -> Option<u32> {
        let [b'%', b'u' | b'U', digits @ ..] = path.get(at..at + 6)? else {
            return None;
        };
        let (high, low) = digits.split_at(2);
        Some(u32::from(hex_byte(high)?) * 256 + u32::from(hex_byte(low)?))
    }

    /// The UTF-8 encoding of a code point up to U+FFFF; a surrogate gets three bytes
    /// like its neighbours.
    fn utf8(unit: u32) -> Vec<u8> {
        if let Some(char) = char::from_u32(unit) {
            return char.to_string().into_bytes();
        }
        [
            0xE0 | (unit >> 12),
            0x80 | ((unit >> 6) & 0x3F),
            0x80 | (unit & 0x3F),
        ]
        .map(|byte| byte as u8)
        .to_vec()
    }

    /// The ASCII byte that `bytes` starts with an overlong form of, and the length of
    /// that form.
    fn overlong(bytes: &[u8]) -> Option<(u8, usize)> {
        let leads: [&[u8]; 5] = [
            b"",
            b"\xE0",
            b"\xF0\x80",
            b"\xF8\x80\x80",
            b"\xFC\x80\x80\x80",
        ];
        leads.iter().find_map(|lead| {
            let [x, c, ..] = *bytes.strip_prefix(*lead)? else {
                return None;
            };
            let first = if lead.is_empty() {
                x == 0xC0 || x == 0xC1
            } else {
                x == 0x80 || x == 0x81
            };
            (first && (0x80..=0xBF).contains(&c))
                .then(|| (((x & 1) << 6) | (c & 0x3F), lead.len() + 2))
        })
    }

    /// Normal form `Nw`.
    pub(super) fn n_windows(path: &[u8]) -> Vec<u8> {
        let n1 = n1(path);
        // Between two segments there is one `/`; the text before the first is empty.
        let mut segments: Vec<&[u8]> = Vec::new();
        let mut slash = true;
        for segment in n1.split(|&b| b == b'/').skip(1) {
            let segment = windows_name(segment);
            slash = segment.is_empty();
            if !slash {
                segments.push(segment);
            }
        }
        join(&segments, slash)
    }

    /// A segment of `N1` as Windows reads it.
    fn windows_name(segment: &[u8]) -> &[u8] {
        // The characters of the segment with their places: `%20`, `%3a` and `%24`
        // count as the character they stand for.
        let mut chars: Vec<(usize, u8)> = Vec::new();
        let mut at = 0;
        while at < segment.len() {
            let byte = escape(segment, at).filter(|byte| b" :$".contains(byte));
            chars.push((at, byte.unwrap_or(segment[at])));
            at += if byte.is_some() { 3 } else { 1 };
        }
        // 1. Ends before the first `:` if `:$` follows later.
        if let Some(colon) = chars.iter().position(|&(_, char)| char == b':')
            && chars[colon + 1..]
                .windows(2)
                .any(|pair| pair[0].1 == b':' && pair[1].1 == b'$')
        {
            at = chars[colon].0;
            chars.truncate(colon);
        }
        // 2. and 3. Dots and spaces at the end, spaces at the start.
        while let Some(&(place, b'.' | b' ')) = chars.last() {
            at = place;
            chars.pop();
        }
        let start = chars
            .iter()
            .find(|&&(_, char)| char != b' ')
            .map_or(at, |&(place, _)| place);
        &segment[start..at]
    }

    /// Whether a route with `prefix` matches `path` under the rule of its kind.
    pub(super) fn matches(path: &[u8], prefix: &[u8], kind: ActionKind, strip: &[&str]) -> bool {
        if kind == ActionKind::Pass {
            return under(prefix, path) && !is_suspicious(path);
        }
        let strip: Vec<Vec<u8>> = strip
            .iter()
            .map(|entry| {
                let entry = n1(entry.as_bytes());
                entry.strip_suffix(b"/").unwrap_or(&entry).to_vec()
            })
            .filter(|entry| !entry.is_empty())
            .collect();
        // A prefix that ends with `/` also covers the bare directory.
        let covers = |prefix: &[u8], form: &[u8]| {
            form.starts_with(prefix) || prefix.strip_suffix(b"/") == Some(form)
        };
        let reaches = |prefix: &[u8], form: &[u8]| {
            covers(prefix, form)
                || strip.iter().any(|entry| {
                    under(entry, form)
                        && match &form[entry.len()..] {
                            b"" => covers(prefix, b"/"),
                            rest => covers(prefix, rest),
                        }
                })
        };
        let normalized = n1(prefix);
        [n1(path), n_decoded(path), n_windows(path)]
            .iter()
            .any(|form| reaches(&normalized, form))
            || reaches(&n_decoded(prefix), &n_decoded(path))
    }

    /// Whether `prefix` is a prefix of `path` that ends at a segment boundary.
    fn under(prefix: &[u8], path: &[u8]) -> bool {
        path.starts_with(prefix)
            && (prefix.ends_with(b"/") || path.len() == prefix.len() || path[prefix.len()] == b'/')
    }
}

// ---------------------------------------------------------------------------
// Other spellings
// ---------------------------------------------------------------------------

/// Writes a path in normal form in some of the ways that §7.6 lists as spellings of
/// the same path.
mod respell {
    use crate::input::Rng;

    /// Spellings that `N1` resolves.
    pub(super) fn n1(normal: &[u8], rng: &mut Rng) -> Vec<u8> {
        let mut out = Vec::new();
        if rng.one_in(4) {
            out.extend_from_slice(b"/../%2E%2e/.");
        }
        for (at, &byte) in normal.iter().enumerate() {
            if byte == b'/' {
                if rng.one_in(4) {
                    // A path parameter of the segment that this slash ends.
                    out.extend_from_slice(rng.pick(&[&b";"[..], b";v=1", b"%3Bx;y", b"%3b.."]));
                }
                let slash: &[u8] = rng.pick(&[
                    b"/",
                    b"/",
                    b"/",
                    b"/",
                    b"//",
                    b"\\",
                    b"%2F",
                    b"%5c",
                    b"/./",
                    b"/%2e/",
                    b"/zz/../",
                    b"/zz/y;/%2e./.%2E;/",
                ]);
                out.extend_from_slice(slash);
                continue;
            }
            let byte = if rng.one_in(3) {
                byte.to_ascii_uppercase()
            } else {
                byte
            };
            // An escape of a hex digit stays encoded where it would complete an escape.
            let open = match &normal[..at] {
                [.., b'%'] => true,
                [.., b'%', digit] => digit.is_ascii_hexdigit(),
                _ => false,
            };
            let unreserved = byte.is_ascii_alphanumeric() || b"-._~".contains(&byte);
            if unreserved && !open && rng.one_in(3) {
                out.extend(escape(byte, rng));
            } else {
                out.push(byte);
            }
        }
        out
    }

    /// Spellings that `N∞` resolves, for a path of ASCII bytes without `%`.
    pub(super) fn n_decoded(normal: &[u8], rng: &mut Rng) -> Vec<u8> {
        let mut out = Vec::new();
        for &byte in normal {
            let byte = if rng.one_in(3) {
                byte.to_ascii_uppercase()
            } else {
                byte
            };
            if rng.one_in(2) {
                out.push(byte);
                continue;
            }
            // One round decodes either of these ...
            let (high, low) = (byte >> 6, 0x80 | (byte & 0x3F));
            let mut spelled = match rng.below(6) {
                0 => format!("%u00{byte:02x}").into_bytes(),
                1 => format!("%U00{byte:02X}").into_bytes(),
                2 => vec![0xC0 | high, low],
                3 => format!("%{:02x}%{low:02X}", 0xC0 | high).into_bytes(),
                4 => format!("%e0%{:02x}%{low:02x}", 0x80 | high).into_bytes(),
                _ => escape(byte, rng),
            };
            // ... and up to three more rounds undo as many further encodings.
            for _ in 0..rng.below(4) {
                spelled = spelled
                    .iter()
                    .flat_map(|&b| match b {
                        b'%' => b"%25".to_vec(),
                        0x80.. => format!("%{b:02x}").into_bytes(),
                        _ => vec![b],
                    })
                    .collect();
            }
            out.extend(spelled);
        }
        out
    }

    /// Spellings that `Nw` resolves.
    pub(super) fn n_windows(normal: &[u8], rng: &mut Rng) -> Vec<u8> {
        let mut out = Vec::new();
        for (index, segment) in normal.split(|&b| b == b'/').enumerate() {
            if index > 0 {
                out.push(b'/');
            }
            if segment.is_empty() {
                continue;
            }
            if rng.one_in(3) {
                out.extend_from_slice(rng.pick(&[&b" "[..], b"%20", b"%20 "]));
            }
            out.extend_from_slice(segment);
            // A stream suffix would also cut the segment at a colon of its own.
            let colon = segment.contains(&b':')
                || segment.windows(3).any(|w| w.eq_ignore_ascii_case(b"%3a"));
            if !colon && rng.one_in(3) {
                out.extend_from_slice(rng.pick(&[
                    &b"::$DATA"[..],
                    b"%3A%3a%24data",
                    b":$i30:$INDEX_ALLOCATION",
                ]));
            } else if rng.one_in(2) {
                out.extend_from_slice(rng.pick(&[&b"."[..], b"%20", b"..", b" .%20", b"%2e"]));
            }
        }
        out
    }

    fn escape(byte: u8, rng: &mut Rng) -> Vec<u8> {
        if rng.one_in(2) {
            format!("%{byte:02x}").into_bytes()
        } else {
            format!("%{byte:02X}").into_bytes()
        }
    }
}
