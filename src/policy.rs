//! Request classification and the pure gate decision (PROTOCOL.md §7).
//!
//! Nothing here performs I/O or touches shared state. The server computes the
//! [`Facts`] of a request, calls [`decide`], and executes the [`Decision`]
//! (including the limiter check the decision names, because checking a limiter
//! consumes quota and must only happen when the decision needs it).
//!
//! The rules are pinned by the `normalized_path_cases`, `path_variant_cases`,
//! `suspicious_path_cases`, `route_match_cases`, `navigation_cases`,
//! `admin_host_cases` and `decision_cases` entries of `docs/vectors/vectors.json`.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::net::IpAddr;

use crate::adaptive::Requirement;
use crate::clientip::IpSet;
use crate::config::{ActionKind, Route};
use crate::token::TokenStatus;

/// Paths under this prefix (and the path `/.powgate` itself) belong to powgate and
/// are never forwarded upstream.
pub const RESERVED_PREFIX: &str = "/.powgate/";

/// Longest request path, in bytes, that powgate is meant to route: 8 KiB. It is
/// for the server to refuse a longer path with `414 URI Too Long` before routing,
/// which bounds the work of [`match_route`] per request; nothing here enforces it.
pub const MAX_PATH_LEN: usize = 8 * 1024;

/// Whether `path` is reserved: it equals `/.powgate` or starts with `/.powgate/`.
pub fn is_reserved(path: &[u8]) -> bool {
    path == b"/.powgate" || path.starts_with(RESERVED_PREFIX.as_bytes())
}

/// Whether a request path could be interpreted by the upstream as a path outside
/// the prefix it appears to be under (PROTOCOL.md §7.6). `path` is the raw path
/// component (no query), exactly as received. Suspicious iff any of:
///
/// 1. it contains a backslash (`\`) or a byte above `0x7F`;
/// 2. it contains a `%` that is not followed by two hex digits (`%u0061`, `%%32e`,
///    `%2%65`, a `%` at the end);
/// 3. it contains an escape `%XX` (two hex digits, any letter case) of `/`, `\`,
///    NUL, `%` or `;` (`%2f`, `%5c`, `%00`, `%25`, `%3b`), or of a byte above
///    `0x7F` (`%80` to `%ff`);
/// 4. one of its segments (the pieces between `/` characters), after cutting it at
///    its first `;` and replacing every `%2e` / `%2E` with `.`, is `.` or `..`.
///
/// Only `pass` routes use this rule: a suspicious path never matches one
/// ([`match_route`]). Rules 2 and 3 leave a path that matches a `pass` route with
/// nothing that a second decoding pass could turn into an escape, and rules 1 and
/// 3 leave it pure ASCII after one decoding pass, so neither double decoding nor
/// lenient UTF-8 decoding nor Unicode normalization can give it a dot-segment.
pub fn is_suspicious_path(path: &[u8]) -> bool {
    !path.is_ascii()
        || path.contains(&b'\\')
        || has_suspicious_escape(path)
        || path.split(|&b| b == b'/').any(is_dot_segment)
}

/// Rules 2 and 3 of [`is_suspicious_path`]: a `%` that does not start an escape, or
/// an escape of an encoded separator (`%2f`, `%5c`), NUL (`%00`), `%` itself
/// (`%25`, double encoding), the path-parameter delimiter (`%3b`) or a byte above
/// `0x7F` (overlong UTF-8 such as `%c0%ae` or `%e0%80%ae`, fullwidth forms such as
/// `%ef%bc%8e`).
fn has_suspicious_escape(path: &[u8]) -> bool {
    // Every piece after a `%` starts with what that `%` escapes.
    path.split(|&b| b == b'%')
        .skip(1)
        .any(|escaped| match escaped {
            [hi, lo, ..] => escaped_byte(*hi, *lo).is_none_or(|byte| {
                matches!(byte, b'/' | b'\\' | b'\0' | b'%' | b';' | 0x80..=0xFF)
            }),
            _ => true,
        })
}

/// Rule 4 of [`is_suspicious_path`] for one segment.
///
/// Cut at the first `;`, the segment becomes `.` or `..` after replacing `%2e` /
/// `%2E` with `.` exactly when it consists of one or two "dot tokens" (`.`, `%2e`,
/// `%2E`) and nothing else: a replacement only ever turns a whole token into one
/// `.`, and any other byte survives it.
fn is_dot_segment(segment: &[u8]) -> bool {
    let segment = segment.split(|&b| b == b';').next().unwrap_or_default();
    match strip_dot_token(segment) {
        None => false,
        Some(rest) => rest.is_empty() || strip_dot_token(rest).is_some_and(<[u8]>::is_empty),
    }
}

/// Removes one leading dot token (`.`, `%2e` or `%2E`), if there is one.
fn strip_dot_token(s: &[u8]) -> Option<&[u8]> {
    s.strip_prefix(b".")
        .or_else(|| s.strip_prefix(b"%2e"))
        .or_else(|| s.strip_prefix(b"%2E"))
}

/// The normal form `N1(path)` of a request path (PROTOCOL.md §7.6), also written
/// `N(path)`. `ratelimit` and `challenge` routes match it, and the variants
/// [`normalize_path_decoded`] and [`normalize_path_windows`], against the normal
/// forms of their prefix:
///
/// 1. decode, in one pass, every escape `%XX` (two hex digits, any case) of an
///    unreserved byte (`A-Z a-z 0-9 - . _ ~`), `/`, `\` or `;`; every other escape
///    (`%25` included) and every `%` that does not start an escape stays as it is,
///    and so does an escape of a hex digit that would complete an escape with the
///    output so far (in `%%34%31`, the `%34`);
/// 2. replace every `\` with `/`;
/// 3. cut every segment (the pieces between `/`) at its first `;`, which drops
///    path parameters;
/// 4. merge every run of `/` into one, and prepend `/` if the path does not start
///    with one;
/// 5. remove dot-segments (RFC 3986 §5.2.4);
/// 6. lowercase ASCII letters.
///
/// The result starts with `/` and contains no `//`, no `.` or `..` segment, no
/// `;`, no `\` and no ASCII uppercase letter; normalizing it again changes nothing.
/// `path` may be any bytes. The work is linear in `path.len()`, and a path that is
/// plainly in normal form already (it starts with `/` and has no `%`, `\`, `;`,
/// ASCII uppercase letter, `//` or `/.`) is returned without allocating.
pub fn normalize_path(path: &[u8]) -> Cow<'_, [u8]> {
    if is_plainly_normal(path) {
        return Cow::Borrowed(path);
    }
    let mut normal = decode_selected(path);
    normalize_segments(&mut normal);
    Cow::Owned(normal)
}

/// A conservative test for `normalize_path(path) == path`: `path` starts with `/`
/// and has no `%`, `\`, `;`, ASCII uppercase letter, `//` or `/.`, so no step of
/// [`normalize_path`] changes it.
fn is_plainly_normal(path: &[u8]) -> bool {
    path.first() == Some(&b'/')
        && !path
            .iter()
            .any(|&b| matches!(b, b'%' | b'\\' | b';') || b.is_ascii_uppercase())
        && !path.windows(2).any(|pair| pair == b"//" || pair == b"/.")
}

/// Step 1 of [`normalize_path`]: one left-to-right pass that decodes the escapes
/// [`decoded_byte`] accepts.
///
/// A decoded hex digit right after `%` or `%` and a hex digit in the output would
/// form an escape that was not in the path (`%%34%31` would become `%41`). Such an
/// escape stays encoded instead, so running this step on its own output changes
/// nothing, and normalizing is idempotent. Decoding again until nothing changes
/// would be idempotent too, but it would turn `/api/%%32e%%32e/x` into `/x`, while
/// an upstream that decodes once sees a path under `/api/`.
fn decode_selected(path: &[u8]) -> Vec<u8> {
    // One spare byte for the `/` that step 4 may prepend.
    let mut out = Vec::with_capacity(path.len().saturating_add(1));
    let mut rest = path;
    while let [first, tail @ ..] = rest {
        if let [b'%', hi, lo, after @ ..] = rest
            && let Some(byte) = decoded_byte(*hi, *lo)
            && !(byte.is_ascii_hexdigit() && ends_with_partial_escape(&out))
        {
            out.push(byte);
            rest = after;
        } else {
            out.push(*first);
            rest = tail;
        }
    }
    out
}

/// Whether `out` ends with `%`, or with `%` and one hex digit: the start of an
/// escape that a hex digit written next would continue.
fn ends_with_partial_escape(out: &[u8]) -> bool {
    match out {
        [.., b'%'] => true,
        [.., b'%', digit] => digit.is_ascii_hexdigit(),
        _ => false,
    }
}

/// The byte that the escape `%{hi}{lo}` stands for, if step 1 of
/// [`normalize_path`] decodes it: an unreserved byte (`A-Z a-z 0-9 - . _ ~`), `/`,
/// `\` or `;`.
fn decoded_byte(hi: u8, lo: u8) -> Option<u8> {
    let byte = escaped_byte(hi, lo)?;
    let decoded = byte.is_ascii_alphanumeric()
        || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/' | b'\\' | b';');
    decoded.then_some(byte)
}

/// The byte that the escape `%{hi}{lo}` stands for, if `hi` and `lo` are hex digits.
fn escaped_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((hex_value(hi)? << 4) | hex_value(lo)?)
}

/// The value of an ASCII hex digit (either case).
fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// Steps 2 to 6 of [`normalize_path`], in place on the result of step 1.
///
/// The path is read as if it started with `/`. Every byte is copied to a position
/// no later than the one it is read from, so the output never overwrites unread
/// input: `/` and `\` end the current segment, `;` drops the rest of it, and other
/// bytes are copied lowercased. An ended segment is kept followed by `/`, unless it
/// is empty (a run of slashes), `.` or `..` ([`end_segment`]).
fn normalize_segments(buf: &mut Vec<u8>) {
    match buf.first_mut() {
        Some(first @ (b'/' | b'\\')) => *first = b'/',
        _ => buf.insert(0, b'/'),
    }
    // `buf[..len]` is the output so far: `/`, every kept segment followed by `/`,
    // then the current segment, which starts at `segment` (so `buf[segment - 1]` is
    // always `/`).
    let mut len = 1;
    let mut segment = 1;
    // Whether the rest of the current segment is a path parameter.
    let mut cut = false;
    let mut read = 1;
    while let Some(&byte) = buf.get(read) {
        read += 1;
        match byte {
            b'/' | b'\\' => {
                len = end_segment(buf, segment, len);
                if len > segment {
                    buf[len] = b'/';
                    len += 1;
                }
                segment = len;
                cut = false;
            }
            _ if cut => {}
            b';' => cut = true,
            _ => {
                buf[len] = byte.to_ascii_lowercase();
                len += 1;
            }
        }
    }
    len = end_segment(buf, segment, len);
    buf.truncate(len);
}

/// Ends the segment `buf[segment..len]` of [`normalize_segments`] and returns the
/// new output length: a `.` segment is dropped, a `..` segment is dropped together
/// with the segment before it (if any), any other segment is kept.
fn end_segment(buf: &[u8], segment: usize, len: usize) -> usize {
    match &buf[segment..len] {
        b"." => segment,
        b".." => buf[..segment - 1]
            .iter()
            .rposition(|&b| b == b'/')
            .map_or(segment, |slash| slash + 1),
        _ => len,
    }
}

/// Most decoding rounds of [`normalize_path_decoded`]: four levels of percent
/// encoding are resolved (`%25252561` becomes `a`), a fifth is not
/// (`%2525252561` becomes `%61`).
pub const DECODE_ROUNDS: usize = 4;

/// The fully decoded normal form `N∞(path)` (PROTOCOL.md §7.6): `path` as an
/// upstream sees it that decodes it repeatedly, leniently and completely.
///
/// 1. Decode in rounds, at most [`DECODE_ROUNDS`], until a round changes nothing.
///    A round is one left-to-right pass that replaces every escape `%XX` (two hex
///    digits, any case; `%25` included) with its byte and every IIS escape `%uXXXX`
///    (`u` or `U`, four hex digits) with the UTF-8 encoding of U+XXXX (a surrogate
///    on its own, in three bytes), followed by one pass that replaces every overlong
///    UTF-8 form of an ASCII byte with that byte: `C0` or `C1` followed by a
///    continuation byte, or `E0`, `F0 80`, `F8 80 80` or `FC 80 80 80` followed by
///    `80` or `81` and a continuation byte. Bytes that a round produces are only
///    decoded by the next round.
/// 2. Steps 2 to 6 of [`normalize_path`].
///
/// So `/%2561pi/x`, `/%4%31pi/x`, `/%u0061pi/x` and `/%c1%a1pi/x` all become
/// `/api/x`. The result has the shape of a [`normalize_path`] result; normalizing it
/// again changes nothing unless the last round still decoded something. The work is
/// linear in `path.len()` (no round makes the path longer), and a path without `%`
/// and without bytes above `0x7F` gets `normalize_path(path)`, which does not
/// allocate if `path` is plainly in normal form.
pub fn normalize_path_decoded(path: &[u8]) -> Cow<'_, [u8]> {
    match decode_fully(path) {
        None => normalize_path(path),
        Some(mut decoded) => {
            normalize_segments(&mut decoded);
            Cow::Owned(decoded)
        }
    }
}

/// Step 1 of [`normalize_path_decoded`], or `None` if `path` has neither a `%` nor
/// a byte above `0x7F`: then no round changes it, step 1 of [`normalize_path`] does
/// not either, and `N∞(path) = N1(path)`.
fn decode_fully(path: &[u8]) -> Option<Vec<u8>> {
    if !path.iter().any(|&b| b == b'%' || b > 0x7F) {
        return None;
    }
    // One spare byte for the `/` that step 4 may prepend.
    let mut current = Vec::with_capacity(path.len().saturating_add(1));
    current.extend_from_slice(path);
    let mut next = Vec::with_capacity(current.capacity());
    for _ in 0..DECODE_ROUNDS {
        next.clear();
        let decoded = decode_escapes(&current, &mut next);
        let folded = fold_overlong(&mut next);
        if !decoded && !folded {
            break;
        }
        std::mem::swap(&mut current, &mut next);
    }
    Some(current)
}

/// The escape pass of one round of [`decode_fully`]: appends `input` to `out` with
/// every `%XX` and every `%uXXXX` decoded, and returns whether there was one.
fn decode_escapes(input: &[u8], out: &mut Vec<u8>) -> bool {
    let mut decoded = false;
    let mut rest = input;
    while let [first, tail @ ..] = rest {
        if let [b'%', hi, lo, after @ ..] = rest
            && let Some(byte) = escaped_byte(*hi, *lo)
        {
            out.push(byte);
            rest = after;
            decoded = true;
        } else if let [b'%', b'u' | b'U', a, b, c, d, after @ ..] = rest
            && let (Some(high), Some(low)) = (escaped_byte(*a, *b), escaped_byte(*c, *d))
        {
            push_utf8(out, high, low);
            rest = after;
            decoded = true;
        } else {
            out.push(*first);
            rest = tail;
        }
    }
    decoded
}

/// Appends the UTF-8 encoding of the code point `0x{high}{low}` (U+0000 to U+FFFF;
/// a surrogate is encoded on its own, in three bytes, like any other code point).
fn push_utf8(out: &mut Vec<u8>, high: u8, low: u8) {
    match (high, low) {
        (0, 0..=0x7F) => out.push(low),
        (0..=0x07, _) => out.extend([0xC0 | (high << 2) | (low >> 6), 0x80 | (low & 0x3F)]),
        _ => out.extend([
            0xE0 | (high >> 4),
            0x80 | ((high & 0x0F) << 2) | (low >> 6),
            0x80 | (low & 0x3F),
        ]),
    }
}

/// The overlong pass of one round of [`decode_fully`]: replaces, left to right,
/// every overlong UTF-8 form of an ASCII byte in `buf` with that byte, and returns
/// whether there was one.
fn fold_overlong(buf: &mut Vec<u8>) -> bool {
    // A form is longer than its byte, so writing never overtakes reading.
    let mut len = 0;
    let mut read = 0;
    while let Some(&first) = buf.get(read) {
        let (byte, width) = overlong_ascii(&buf[read..]).unwrap_or((first, 1));
        buf[len] = byte;
        len += 1;
        read += width;
    }
    let folded = len < buf.len();
    buf.truncate(len);
    folded
}

/// The ASCII byte that `s` starts with an overlong UTF-8 form of, and the length of
/// that form: `C0` or `C1` followed by a continuation byte (`80` to `BF`), or `E0`,
/// `F0 80`, `F8 80 80` or `FC 80 80 80` followed by `80` or `81` and a continuation
/// byte. These are the 2- to 6-byte encodings of U+0000 to U+007F that a lenient
/// decoder accepts (`C0 AE`, `E0 80 AE` and `F0 80 80 AE` all mean `.`).
fn overlong_ascii(s: &[u8]) -> Option<(u8, usize)> {
    let (high, low, width) = match *s {
        [lead @ (0xC0 | 0xC1), low, ..] => (lead, low, 2),
        [0xE0, high @ (0x80 | 0x81), low, ..] => (high, low, 3),
        [0xF0, 0x80, high @ (0x80 | 0x81), low, ..] => (high, low, 4),
        [0xF8, 0x80, 0x80, high @ (0x80 | 0x81), low, ..] => (high, low, 5),
        [0xFC, 0x80, 0x80, 0x80, high @ (0x80 | 0x81), low, ..] => (high, low, 6),
        _ => return None,
    };
    (low & 0xC0 == 0x80).then_some((((high & 1) << 6) | (low & 0x3F), width))
}

/// The Windows normal form `Nw(path)` (PROTOCOL.md §7.6): [`normalize_path`], then
/// every segment is changed as Windows, IIS and some Java servers read names, and
/// runs of `/` that this leaves are merged:
///
/// 1. an NTFS stream suffix is cut off: at the first `:` of the segment, if `:$`
///    follows later in it (`admin::$INDEX_ALLOCATION`, `file::$DATA`,
///    `admin:$i30:$INDEX_ALLOCATION` all become `admin` or `file`);
/// 2. the trailing run of `.` and spaces goes (`/api./x`, `/api%20/x`);
/// 3. the leading run of spaces goes (`/%20admin/x`).
///
/// `%20`, `%3a` and `%24` count as a space, `:` and `$` (`N1` keeps these escapes,
/// with lowercase hex digits). So `/api./x`, `/API.%20./x`, `/%20api/x` and
/// `/api::$DATA/x` all become `/api/x`.
///
/// Dot-segments are removed before the trimming, as Windows path normalization
/// evaluates `.` and `..` segments before it trims trailing periods and spaces: a
/// segment such as `..%20` or `...` is trimmed to an empty segment, which the
/// merging drops, and never resolved as `..`. The result has the shape of a
/// [`normalize_path`] result, and normalizing it again changes nothing. When no
/// segment of `N1(path)` changes, the result is `normalize_path(path)` itself, which
/// does not allocate if `path` is plainly in normal form.
pub fn normalize_path_windows(path: &[u8]) -> Cow<'_, [u8]> {
    let normal = normalize_path(path);
    match trim_segments(&normal) {
        None => normal,
        Some(trimmed) => Cow::Owned(trimmed),
    }
}

/// The segment changes of [`normalize_path_windows`] applied to `normal`, a result
/// of [`normalize_path`], or `None` if they change no segment of it.
fn trim_segments(normal: &[u8]) -> Option<Vec<u8>> {
    let mut segments = normal.split(|&b| b == b'/');
    if segments
        .clone()
        .all(|segment| windows_segment(segment).len() == segment.len())
    {
        return None;
    }
    // `normal` starts with `/`, so the first piece is empty. Every kept segment is
    // written followed by `/`; that `/` goes again if the last segment is kept.
    segments.next();
    let mut out = Vec::with_capacity(normal.len());
    out.push(b'/');
    let mut last_kept = false;
    for segment in segments {
        let segment = windows_segment(segment);
        last_kept = !segment.is_empty();
        if last_kept {
            out.extend_from_slice(segment);
            out.push(b'/');
        }
    }
    if last_kept {
        out.pop();
    }
    Some(out)
}

/// One segment of `N1(path)` as [`normalize_path_windows`] keeps it: cut before an
/// NTFS stream suffix, then without its trailing run of `.` and spaces and its
/// leading run of spaces. Always a part of `segment`.
fn windows_segment(segment: &[u8]) -> &[u8] {
    let mut segment = cut_stream_suffix(segment);
    loop {
        if let [rest @ .., b'.' | b' '] = segment {
            segment = rest;
        } else if let Some(rest) = segment.strip_suffix(b"%20") {
            segment = rest;
        } else {
            break;
        }
    }
    loop {
        if let [b' ', rest @ ..] = segment {
            segment = rest;
        } else if let Some(rest) = segment.strip_prefix(b"%20") {
            segment = rest;
        } else {
            return segment;
        }
    }
}

/// `segment` up to its first `:` if `:$` follows later in it, else all of it. Reads
/// `%3a` as `:` and `%24` as `$`. (In `N1(path)` these escapes always start where
/// they appear: the two bytes after an escape's `%` are hex digits, never `%`.)
fn cut_stream_suffix(segment: &[u8]) -> &[u8] {
    let mut chars = windows_chars(segment).skip_while(|&(_, char)| char != b':');
    let Some((colon, _)) = chars.next() else {
        return segment;
    };
    let mut previous = None;
    for (_, char) in chars {
        if previous == Some(b':') && char == b'$' {
            return &segment[..colon];
        }
        previous = Some(char);
    }
    segment
}

/// The characters of a segment of `N1(path)` as [`cut_stream_suffix`] reads them,
/// with the offset of each: `%3a` is `:`, `%24` is `$`, any other byte is itself.
fn windows_chars(segment: &[u8]) -> impl Iterator<Item = (usize, u8)> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        let (char, len) = match segment.get(at..)? {
            [] => return None,
            [b'%', b'3', b'a', ..] => (b':', 3),
            [b'%', b'2', b'4', ..] => (b'$', 3),
            [byte, ..] => (*byte, 1),
        };
        let item = (at, char);
        at += len;
        Some(item)
    })
}

/// Which route a request matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RouteMatch {
    /// No route matched: action `challenge`, no route engine, no route limiter.
    Default,
    /// Route `index` (into `Config::routes`) matched.
    Route {
        /// Route id.
        index: usize,
        /// The route's action.
        action: ActionKind,
    },
}

impl RouteMatch {
    /// The action to apply ([`ActionKind::Challenge`] for [`RouteMatch::Default`]).
    pub fn action(self) -> ActionKind {
        match self {
            RouteMatch::Default => ActionKind::Challenge,
            RouteMatch::Route { action, .. } => action,
        }
    }

    /// The route id, if a route matched.
    pub fn index(self) -> Option<usize> {
        match self {
            RouteMatch::Default => None,
            RouteMatch::Route { index, .. } => Some(index),
        }
    }
}

/// Whether `prefix` is a byte-wise prefix of `path` that ends at a path-segment
/// boundary: `path` starts with `prefix`, and `prefix` ends with `/`, or `path` is
/// `prefix`, or the byte of `path` after `prefix` is `/`. This is how a `pass` route
/// compares its prefix with the raw path (PROTOCOL.md §7.6): `/oauth/callback`
/// matches `/oauth/callback` and `/oauth/callback/x`, but not `/oauth/callback-x`,
/// `/oauth/callbackx` or `/oauth/callback;x`. Case-sensitive, no decoding.
pub fn is_segment_prefix(prefix: &[u8], path: &[u8]) -> bool {
    match path.strip_prefix(prefix) {
        Some(rest) => prefix.ends_with(b"/") || matches!(rest, [] | [b'/', ..]),
        None => false,
    }
}

/// Route matching (PROTOCOL.md §7.6): the first route, in configuration order, that
/// matches `path` (the raw path, as for [`is_suspicious_path`]) under its own rule,
/// or [`RouteMatch::Default`] if none does.
///
/// * A `pass` route matches iff its `prefix` is a [segment prefix](is_segment_prefix)
///   of `path` (case-sensitive, no decoding) and `path` is not
///   [suspicious](is_suspicious_path).
/// * A `ratelimit` or `challenge` route matches iff its
///   [normalized prefix](Route::normalized_prefix) `N1(prefix)` covers `N1(path)`,
///   `N∞(path)` or `Nw(path)` ([`normalize_path`], [`normalize_path_decoded`],
///   [`normalize_path_windows`]), or its [decoded prefix](Route::decoded_prefix)
///   `N∞(prefix)` covers `N∞(path)`. A prefix covers a form if it is a byte-wise
///   prefix of it, or if the prefix ends with `/` and the form is the prefix
///   without that `/` (`/admin/` covers `/admin`). A form also counts with a
///   [strip prefix](Route::strip_prefixes) (`/index.php`) removed, when it starts
///   with one at a segment boundary: `/index.php/admin/x` counts as `/admin/x`,
///   and `/index.php` as `/`.
///
/// Other spellings of a path (`/%61pi/x`, `//api/x`, `/API/x`, `/x/../api/x`,
/// `/%2561pi/x`, `/%u0061pi/x`, `/api./x`) thus reach the `ratelimit` and `challenge`
/// routes that an upstream may resolve them to, but never a `pass` route. The
/// variants only add matches to `ratelimit` and `challenge` routes, and routes are
/// still tried in order: the first route that matches under any variant wins, even
/// if a later one matches the variant that the actual upstream implements.
///
/// The two kinds of prefix differ on purpose: a `pass` prefix is a path-segment
/// prefix, so that the unchecked route stays narrow, while a `ratelimit` or
/// `challenge` prefix is a plain string prefix of the normal forms, deliberately
/// broad (`/api` also protects `/apix`), and the strip prefixes and the bare
/// directory only ever widen it.
///
/// The suspicious check and each normal form of `path` are computed at most once,
/// and only when a route needs them. None of them allocates for the common path that
/// is already in normal form: ASCII without uppercase letters, starting with `/`,
/// with no `%`, `\`, `;`, `//` or `/.`, and with no segment that ends in `.` or a
/// space.
pub fn match_route(path: &[u8], routes: &[Route]) -> RouteMatch {
    let mut suspicious = None;
    let forms = NormalForms::new(path);
    for (index, route) in routes.iter().enumerate() {
        let action = route.action.kind();
        let matched = match action {
            ActionKind::Pass => {
                is_segment_prefix(route.prefix.as_bytes(), path)
                    && !*suspicious.get_or_insert_with(|| is_suspicious_path(path))
            }
            ActionKind::RateLimit | ActionKind::Challenge => forms.are_under(route),
        };
        if matched {
            return RouteMatch::Route { index, action };
        }
    }
    RouteMatch::Default
}

/// The normal forms `N1`, `N∞` and `Nw` of one request path for [`match_route`],
/// each computed on first use.
struct NormalForms<'a> {
    path: &'a [u8],
    once: OnceCell<Cow<'a, [u8]>>,
    /// `N∞(path)`, or `None` where it is `N1(path)` ([`decode_fully`]).
    decoded: OnceCell<Option<Vec<u8>>>,
    /// `Nw(path)`, or `None` where it is `N1(path)` ([`trim_segments`]).
    windows: OnceCell<Option<Vec<u8>>>,
}

impl<'a> NormalForms<'a> {
    fn new(path: &'a [u8]) -> Self {
        NormalForms {
            path,
            once: OnceCell::new(),
            decoded: OnceCell::new(),
            windows: OnceCell::new(),
        }
    }

    fn once(&self) -> &[u8] {
        self.once.get_or_init(|| normalize_path(self.path))
    }

    fn decoded(&self) -> &[u8] {
        let decoded = self.decoded.get_or_init(|| {
            decode_fully(self.path).map(|mut decoded| {
                normalize_segments(&mut decoded);
                decoded
            })
        });
        match decoded {
            Some(decoded) => decoded,
            None => self.once(),
        }
    }

    fn windows(&self) -> Option<&[u8]> {
        self.windows
            .get_or_init(|| trim_segments(self.once()))
            .as_deref()
    }

    /// Whether the path lies under the prefix of `route`, a `ratelimit` or
    /// `challenge` route, in one of its normal forms ([`match_route`]). The forms are
    /// tried in the order `N1`, `N∞`, `Nw`, so the later ones are only computed
    /// when needed; stripping a prefix only takes a part of a form.
    fn are_under(&self, route: &Route) -> bool {
        let strip = route.strip_prefixes();
        let under = |form: &[u8], prefix: &[u8]| {
            stripped_forms(form, strip).any(|form| covers(prefix, form))
        };
        let normalized = route.normalized_prefix();
        under(self.once(), normalized) || {
            let decoded = self.decoded();
            under(decoded, normalized)
                || under(decoded, route.decoded_prefix())
                || self
                    .windows()
                    .is_some_and(|windows| under(windows, normalized))
        }
    }
}

/// Whether `route`, a `ratelimit` or `challenge` route, matches `path` on its own:
/// the rule of [`match_route`] for that one route.
pub(crate) fn lies_under(path: &[u8], route: &Route) -> bool {
    NormalForms::new(path).are_under(route)
}

/// `form`, then, for every entry of `strip` that `form` starts with at a segment
/// boundary, what follows that entry in `form` (`/` if nothing does). The entries
/// start with `/` and do not end with it, so each result is a path in normal form.
fn stripped_forms<'a>(
    form: &'a [u8],
    strip: &'a [Box<[u8]>],
) -> impl Iterator<Item = &'a [u8]> + 'a {
    std::iter::once(form).chain(strip.iter().filter_map(move |entry| {
        match form.strip_prefix(&entry[..])? {
            [] => Some(&b"/"[..]),
            rest @ [b'/', ..] => Some(rest),
            _ => None,
        }
    }))
}

/// Whether the normalized prefix `prefix` of a `ratelimit` or `challenge` route
/// covers the normal form `form`: `form` starts with `prefix`, or `prefix` ends with
/// `/` and `form` is `prefix` without that `/` (the bare directory: `/admin/`
/// covers `/admin`; `/` covers no empty form, as forms are never empty).
fn covers(prefix: &[u8], form: &[u8]) -> bool {
    form.starts_with(prefix)
        || matches!(prefix.split_last(), Some((b'/', bare)) if !bare.is_empty() && form == bare)
}

/// Whether the client is allowlisted: `allowlist.contains(client_ip)` (which
/// normalizes IPv4-mapped addresses).
pub fn is_allowlisted(allowlist: &IpSet, client_ip: IpAddr) -> bool {
    allowlist.contains(client_ip)
}

/// Whether a request is navigation-like, whatever its method (PROTOCOL.md §7.5):
///
/// * if `sec_fetch_mode` (first `Sec-Fetch-Mode` line) is present: its value,
///   trimmed of SP/HTAB, equals `navigate` ASCII-case-insensitively;
/// * if it is absent: some `Accept` line contains `text/html`
///   ASCII-case-insensitively.
///
/// Selects an HTML body (`assets/blocked.html`) instead of JSON for `429`
/// responses outside the verify endpoint, so that form submissions (`POST`) see a
/// page.
pub fn wants_html(sec_fetch_mode: Option<&[u8]>, accept: &[&[u8]]) -> bool {
    match sec_fetch_mode {
        Some(mode) => trim_sp_htab(mode).eq_ignore_ascii_case(b"navigate"),
        None => accept.iter().any(|line| {
            line.windows(b"text/html".len())
                .any(|w| w.eq_ignore_ascii_case(b"text/html"))
        }),
    }
}

/// Removes SP and HTAB (and only those, PROTOCOL.md §2.1) from both ends.
fn trim_sp_htab(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// Whether a request is a page navigation (PROTOCOL.md §7.5): `method` is exactly
/// `GET` or `HEAD` (case-sensitive) and [`wants_html`] holds.
///
/// This only selects the *kind* of refusal (challenge page vs `429`); no header
/// ever grants access.
pub fn is_navigation(method: &[u8], sec_fetch_mode: Option<&[u8]>, accept: &[&[u8]]) -> bool {
    matches!(method, b"GET" | b"HEAD") && wants_html(sec_fetch_mode, accept)
}

/// Admin API guard against DNS rebinding (PROTOCOL.md §7.9): whether `host` (the
/// first `Host` field line, `None` if absent) is, ASCII-case-insensitively,
/// `localhost`, `127.0.0.1` or `[::1]`, optionally followed by `:` and 1 to 5 ASCII
/// digits. No trimming; anything else (including other loopback addresses and a
/// trailing dot) is rejected.
pub fn is_loopback_host(host: Option<&[u8]>) -> bool {
    let Some(host) = host else {
        return false;
    };
    [&b"localhost"[..], b"127.0.0.1", b"[::1]"]
        .into_iter()
        .any(|name| match host.split_at_checked(name.len()) {
            Some((head, tail)) if head.eq_ignore_ascii_case(name) => match tail {
                [] => true,
                [b':', port @ ..] => {
                    (1..=5).contains(&port.len()) && port.iter().all(u8::is_ascii_digit)
                }
                _ => false,
            },
            _ => false,
        })
}

/// Everything [`decide`] needs, computed by the server beforehand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Facts {
    /// [`is_allowlisted`] for the resolved client IP.
    pub allowlisted: bool,
    /// [`match_route`] for the request path.
    pub route: RouteMatch,
    /// The requirement that `Adaptive::record_request` returned; none for an allowlisted
    /// client. (Whether it is enforced is not decided here.)
    pub requirement: Requirement,
    /// `token::evaluate` for the request. The server may pass
    /// [`TokenStatus::Missing`] without evaluating when it is irrelevant (allowlisted,
    /// `pass`/`ratelimit` route, or `requirement.level == 0`).
    pub token: TokenStatus,
    /// [`is_navigation`] for the request.
    pub navigation: bool,
}

/// What the server must do with a (non-reserved) request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Decision {
    /// Forward upstream.
    Pass,
    /// Forward iff `RateLimits::check_route(route, block.key())` admits the
    /// request; otherwise `429 rate_limited`.
    RateLimitIp {
        /// Route id.
        route: usize,
    },
    /// Forward iff `RateLimits::check_verified(token_id, block.key())` admits the
    /// request (the per-token limiter, then the per-IP-block cap); otherwise
    /// `429 rate_limited`.
    RateLimitToken {
        /// [`crate::token::VerifiedToken::id`].
        token_id: u64,
    },
    /// Serve the `503` challenge page asking for `bits` total difficulty.
    Challenge {
        /// Total difficulty (`Requirement::bits`).
        bits: u8,
    },
    /// Refuse with `429 challenge_required` (a non-navigation request without a
    /// satisfying token on a protected route). The body is HTML or JSON according
    /// to [`wants_html`].
    TooManyRequests,
}

/// The gate decision (PROTOCOL.md §7.4), evaluated top to bottom:
///
/// 1. action `pass`: [`Decision::Pass`];
/// 2. action `ratelimit`: [`Decision::RateLimitIp`] (allowlisted clients too);
/// 3. action `challenge` and allowlisted: [`Decision::Pass`];
/// 4. action `challenge` and `requirement.level == 0`: [`Decision::Pass`];
/// 5. `token` is `Valid` with `bits >= requirement.bits`:
///    [`Decision::RateLimitToken`] (per-token limiter, then per-IP-block cap);
/// 6. `navigation`: [`Decision::Challenge`] with `requirement.bits`;
/// 7. otherwise: [`Decision::TooManyRequests`].
pub fn decide(facts: &Facts) -> Decision {
    match facts.route {
        // Row 1.
        RouteMatch::Route {
            action: ActionKind::Pass,
            ..
        } => Decision::Pass,
        // Row 2.
        RouteMatch::Route {
            index,
            action: ActionKind::RateLimit,
        } => Decision::RateLimitIp { route: index },
        RouteMatch::Default
        | RouteMatch::Route {
            action: ActionKind::Challenge,
            ..
        } => {
            let required = facts.requirement;
            if facts.allowlisted || required.level == 0 {
                // Rows 3 and 4.
                Decision::Pass
            } else if let TokenStatus::Valid(token) = facts.token
                && token.bits >= required.bits
            {
                // Row 5.
                Decision::RateLimitToken { token_id: token.id }
            } else if facts.navigation {
                // Row 6.
                Decision::Challenge {
                    bits: required.bits,
                }
            } else {
                // Row 7.
                Decision::TooManyRequests
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RouteAction;
    use crate::token::VerifiedToken;
    use ipnet::IpNet;
    use proptest::prelude::*;
    use std::num::NonZeroU32;

    #[test]
    fn route_match_accessors() {
        assert_eq!(RouteMatch::Default.action(), ActionKind::Challenge);
        assert_eq!(RouteMatch::Default.index(), None);
        let m = RouteMatch::Route {
            index: 3,
            action: ActionKind::Pass,
        };
        assert_eq!(m.action(), ActionKind::Pass);
        assert_eq!(m.index(), Some(3));
    }

    #[test]
    fn reserved_paths() {
        for path in [
            "/.powgate",
            "/.powgate/",
            "/.powgate/verify",
            "/.powgate/a/b?",
        ] {
            assert!(is_reserved(path.as_bytes()), "{path}");
        }
        for path in [
            "",
            "/",
            "/.powgatex",
            "/.powgate.",
            "/.powgate%2fverify",
            "/.POWGATE/verify",
            "//.powgate/verify",
            "/x/.powgate/verify",
            ".powgate/verify",
        ] {
            assert!(!is_reserved(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn suspicious_path_edge_cases() {
        for path in [
            ".",
            "..",
            "/a/.;x/b",
            "/a/..;",
            "/a/%2e%2E",
            "/a/%2E.",
            "/%2F",
            "/%5C",
            "/%5c",
            "/%00",
            "/a\\b",
            "\\",
            // Double encoding, an encoded `;`, IIS escapes and overlong UTF-8.
            "/a/%252e%252e/b",
            "/%25",
            "%25",
            "/a/..%3b/b",
            "/%3B",
            "/%u002e",
            "/%U",
            "%u",
            "/%%u",
            "/%c0%ae",
            "/%C0",
            "/%c1",
            "/%C1%9C",
            // A `%` that does not start an escape: a second decoding pass may
            // complete it (`%%32e` and `%2%65` are `%2e`, then `.`).
            "/a/%%32e%%32e/b",
            "/a/%2%65%2%65/b",
            "/%",
            "/a%",
            "/%2",
            "/%0",
            "/%5",
            "/%2g",
            "/%g2",
            "/%2%5",
            "/%3%b",
            "/%c",
            "/%5u",
            "/%%",
            "/a/.%2",
            "/a/%2e%2",
            // Any escape of a byte above 0x7F: overlong UTF-8 of any length,
            // fullwidth forms, and every other non-ASCII byte.
            "/a/%e0%80%ae%e0%80%ae/b",
            "/a/%f0%80%80%ae/b",
            "/a/%ef%bc%8e%ef%bc%8e/b",
            "/%c2%a0",
            "/%C3%A9",
            "/%80",
            "/%fF",
        ] {
            assert!(is_suspicious_path(path.as_bytes()), "{path}");
        }
        for path in [
            "",
            "/",
            "//",
            "/a/;/b",
            "/a/;../b",
            "/a/%2E%2E%2E",
            "/%01",
            "/%7f",
            "/%7E",
            "/a/.x",
            "/a/x.",
            "/a/..%20/b",
            "/%3a",
            "/%20",
            "/u",
            "/%41%2e%2E",
        ] {
            assert!(!is_suspicious_path(path.as_bytes()), "{path}");
        }
        // Raw bytes above 0x7F are suspicious too (a raw fullwidth dot is `.` after
        // Unicode normalization), whether they are valid UTF-8 or not.
        for path in [
            &b"/a/\xef\xbc\x8e\xef\xbc\x8e/b"[..],
            "/caf\u{e9}".as_bytes(),
            b"/\xff\xfe/\x80",
            b"\x80",
        ] {
            assert!(is_suspicious_path(path), "{path:?}");
        }
    }

    fn route(prefix: &str, action: RouteAction) -> Route {
        Route::new(prefix, action)
    }

    fn ratelimit() -> RouteAction {
        RouteAction::RateLimit {
            per_ip_rps: NonZeroU32::MIN,
            burst: NonZeroU32::MIN,
        }
    }

    fn challenge() -> RouteAction {
        RouteAction::Challenge { adaptive: None }
    }

    #[test]
    fn route_matching() {
        let routes = [
            route("/api/", ratelimit()),
            route("/api/public", RouteAction::Pass),
            route("/search", challenge()),
        ];
        let at = |index, action| RouteMatch::Route { index, action };
        assert_eq!(
            match_route(b"/api/x", &routes),
            at(0, ActionKind::RateLimit)
        );
        // The first match wins, even if a later prefix is longer.
        assert_eq!(
            match_route(b"/api/public/x", &routes),
            at(0, ActionKind::RateLimit)
        );
        assert_eq!(
            match_route(b"/search?q=1", &routes),
            at(2, ActionKind::Challenge)
        );
        assert_eq!(match_route(b"/ap", &routes), RouteMatch::Default);
        assert_eq!(match_route(b"", &routes), RouteMatch::Default);
        assert_eq!(match_route(b"/api/x", &[]), RouteMatch::Default);
        // `ratelimit` and `challenge` routes match the normal forms: N1 ...
        for path in [
            &b"/API/x"[..],
            b"/%61pi/x",
            b"//api/x",
            b"/x/../api/y",
            b"/api/a%2Fb",
            b"/api;v=1/x",
            b"/api\\x",
            // ... N∞ (double encoding, `%` completed by a second pass, IIS `%u`,
            // overlong UTF-8) ...
            b"/%2561pi/x",
            b"/%4%31pi/x",
            b"/%u0061pi/x",
            b"/%c1%a1pi/x",
            b"/%e0%81%a1pi/x",
            b"/x/%252e%252e/api/y",
            b"/x/%%32e%%32e/api/y",
            b"/x/%c0%ae%c0%ae/api/y",
            // ... and Nw (trailing dots and spaces).
            b"/api./x",
            b"/api%20/x",
            b"/API.%20./x",
        ] {
            assert_eq!(
                match_route(path, &routes),
                at(0, ActionKind::RateLimit),
                "{path:?}"
            );
        }
        assert_eq!(
            match_route(b"/%73earch", &routes),
            at(2, ActionKind::Challenge)
        );
        assert_eq!(
            match_route(b"/Search", &routes),
            at(2, ActionKind::Challenge)
        );
        // ... so a dot-segment can also lead out of them.
        assert_eq!(match_route(b"/api/../admin", &routes), RouteMatch::Default);
        assert_eq!(
            match_route(b"/api/../search", &routes),
            at(2, ActionKind::Challenge)
        );
    }

    #[test]
    fn pass_routes_need_the_exact_spelling() {
        let routes = [
            route("/webhooks/", RouteAction::Pass),
            route("/login", ratelimit()),
        ];
        let pass = RouteMatch::Route {
            index: 0,
            action: ActionKind::Pass,
        };
        assert_eq!(match_route(b"/webhooks/github", &routes), pass);
        assert_eq!(match_route(b"/webhooks//github", &routes), pass);
        // Spellings that an upstream may resolve to a `pass` path, or from one to
        // somewhere else, fall through to the later routes or to `Default`.
        for path in [
            &b"/WEBHOOKS/github"[..],
            b"/%77ebhooks/github",
            b"//webhooks/github",
            b"/x/../webhooks/github",
            b"/webhooks/../admin",
            b"/webhooks/%2e%2e/admin",
            b"/webhooks/%252e%252e/admin",
            b"/webhooks/..%3b/admin",
            b"/webhooks/%u002e%u002e/admin",
            b"/webhooks/%c0%ae%c0%ae/admin",
            b"/webhooks\\..\\admin",
            // Spellings that only an upstream decoding twice, a lenient UTF-8
            // decoder or Unicode normalization resolves to `/webhooks/../admin`.
            b"/webhooks/%%32e%%32e/admin",
            b"/webhooks/%2%65%2%65/admin",
            b"/webhooks/%e0%80%ae%e0%80%ae/admin",
            b"/webhooks/%ef%bc%8e%ef%bc%8e/admin",
            b"/webhooks/\xef\xbc\x8e\xef\xbc\x8e/admin",
            b"/webhooks/caf%C3%A9",
        ] {
            assert_eq!(match_route(path, &routes), RouteMatch::Default, "{path:?}");
        }
        let login = RouteMatch::Route {
            index: 1,
            action: ActionKind::RateLimit,
        };
        for path in [
            &b"/webhooks/../login"[..],
            b"/webhooks/%%32e%%32e/login",
            b"/webhooks/%e0%80%ae%e0%80%ae/login",
            b"/webhooks/%u002e%u002e/login",
        ] {
            assert_eq!(match_route(path, &routes), login, "{path:?}");
        }
    }

    #[test]
    fn segment_prefixes() {
        for (prefix, path) in [
            ("/a", "/a"),
            ("/a", "/a/"),
            ("/a", "/a/b"),
            ("/a/", "/a/"),
            ("/a/", "/a/b"),
            ("/a/", "/a/b-c"),
            ("/", "/"),
            ("/", "/x"),
            ("", ""),
            ("", "/x"),
        ] {
            assert!(
                is_segment_prefix(prefix.as_bytes(), path.as_bytes()),
                "{prefix} {path}"
            );
        }
        for (prefix, path) in [
            ("/a", "/ab"),
            ("/a", "/a-b"),
            ("/a", "/a;b"),
            ("/a", "/a."),
            ("/a", "/a?b"),
            ("/a", "/a%2Fb"),
            ("/a", "/A"),
            ("/a", "/"),
            ("/a/", "/a"),
            ("", "x"),
        ] {
            assert!(
                !is_segment_prefix(prefix.as_bytes(), path.as_bytes()),
                "{prefix} {path}"
            );
        }
    }

    #[test]
    fn pass_prefixes_match_whole_segments() {
        let routes = [
            route("/oauth/callback", RouteAction::Pass),
            route("/api", ratelimit()),
        ];
        let at = |index, action| RouteMatch::Route { index, action };
        // The callback itself and the paths below it.
        for path in [
            &b"/oauth/callback"[..],
            b"/oauth/callback/",
            b"/oauth/callback/x",
        ] {
            assert_eq!(
                match_route(path, &routes),
                at(0, ActionKind::Pass),
                "{path:?}"
            );
        }
        // Not a longer name, a path parameter or a trailing dot. (`match_route` gets
        // the path without the query, so a `?` here is just another byte.)
        for path in [
            &b"/oauth/callback-x"[..],
            b"/oauth/callbackx",
            b"/oauth/callback;x",
            b"/oauth/callback.",
            b"/oauth/callback%2Fx",
            b"/oauth/callback?code=1",
            b"/OAuth/callback",
        ] {
            assert_eq!(match_route(path, &routes), RouteMatch::Default, "{path:?}");
        }
        // `ratelimit` and `challenge` prefixes stay plain string prefixes.
        for path in [&b"/api"[..], b"/apix", b"/api-v2/x", b"/api/x"] {
            assert_eq!(
                match_route(path, &routes),
                at(1, ActionKind::RateLimit),
                "{path:?}"
            );
        }
        // A `pass` prefix that ends with `/` matches what starts with it.
        let routes = [route("/webhooks/", RouteAction::Pass)];
        assert_eq!(
            match_route(b"/webhooks/github-x", &routes),
            at(0, ActionKind::Pass)
        );
        assert_eq!(match_route(b"/webhooks", &routes), RouteMatch::Default);
    }

    #[test]
    fn front_controller_prefixes_are_looked_behind() {
        let routes = [
            route("/admin/", challenge()),
            route("/api", ratelimit()),
            route("/", RouteAction::Pass),
        ];
        let at = |index, action| RouteMatch::Route { index, action };
        // `/index.php/<path>` is also matched as `<path>`, in every normal form.
        for path in [
            &b"/index.php/admin/x"[..],
            b"/index.php/admin/",
            b"/index.php/admin",
            b"/INDEX.PHP/Admin/x",
            b"/index.php;x/admin/x",
            b"/index.php./admin/x",
            b"/index.php/%61dmin/x",
            b"/./index.php/admin/x",
            b"/index.php/%2561dmin/x",
        ] {
            assert_eq!(
                match_route(path, &routes),
                at(0, ActionKind::Challenge),
                "{path:?}"
            );
        }
        assert_eq!(
            match_route(b"/index.php/api/v1", &routes),
            at(1, ActionKind::RateLimit)
        );
        // Only a whole leading segment, and only once.
        for path in [
            &b"/index.php"[..],
            b"/index.phpx/admin/x",
            b"/app/index.php/admin/x",
            b"/index.php/index.php/admin/x",
        ] {
            assert_eq!(
                match_route(path, &routes),
                at(2, ActionKind::Pass),
                "{path:?}"
            );
        }
        // Other lists of strip prefixes, and none.
        let custom: Vec<Route> = routes
            .iter()
            .cloned()
            .map(|route| route.with_strip_prefixes(&["/app.php", "/cgi-bin/run/"]))
            .collect();
        assert_eq!(
            custom[0].strip_prefixes(),
            [&b"/app.php"[..], b"/cgi-bin/run"].map(Box::from)
        );
        for path in [&b"/app.php/admin/x"[..], b"/CGI-BIN/run/admin"] {
            assert_eq!(
                match_route(path, &custom),
                at(0, ActionKind::Challenge),
                "{path:?}"
            );
        }
        assert_eq!(
            match_route(b"/index.php/admin/x", &custom),
            at(2, ActionKind::Pass)
        );
        let none: Vec<Route> = routes
            .iter()
            .cloned()
            .map(|route| route.with_strip_prefixes::<&str>(&[]))
            .collect();
        assert_eq!(
            match_route(b"/index.php/admin/x", &none),
            at(2, ActionKind::Pass)
        );
        // `/` alone strips nothing; `pass` routes never strip.
        let root = [route("/admin/", challenge()).with_strip_prefixes(&["/"])];
        assert!(root[0].strip_prefixes().is_empty());
        let hooks = [route("/hooks/", RouteAction::Pass)];
        assert_eq!(
            match_route(b"/index.php/hooks/x", &hooks),
            RouteMatch::Default
        );
    }

    #[test]
    fn a_directory_prefix_also_covers_the_bare_directory() {
        let routes = [
            route("/admin/", challenge()),
            route("/api/v1/", ratelimit()),
            route("/", RouteAction::Pass),
        ];
        let at = |index, action| RouteMatch::Route { index, action };
        for path in [
            &b"/admin"[..],
            b"/ADMIN",
            b"/admin/",
            b"/admin.",
            b"/%61dmin",
            b"/x/../admin",
            b"/admin;x",
            b"/admin%20",
            b"/admin::$DATA",
            b"/index.php/admin",
        ] {
            assert_eq!(
                match_route(path, &routes),
                at(0, ActionKind::Challenge),
                "{path:?}"
            );
        }
        assert_eq!(
            match_route(b"/api/v1", &routes),
            at(1, ActionKind::RateLimit)
        );
        for path in [&b"/adminx"[..], b"/admi", b"/admin-x", b"/api/v", b"/api"] {
            assert_eq!(
                match_route(path, &routes),
                at(2, ActionKind::Pass),
                "{path:?}"
            );
        }
        // Keyed on the normalized prefix: `/admin/.` and `/admin/;v` are `/admin/`.
        for prefix in ["/admin/.", "/admin/;v", "/ADMIN//"] {
            let routes = [route(prefix, challenge())];
            assert_eq!(
                match_route(b"/admin", &routes),
                at(0, ActionKind::Challenge),
                "{prefix}"
            );
        }
        // `/` has no bare form, and `pass` prefixes have none either.
        let hooks = [route("/hooks/", RouteAction::Pass)];
        assert_eq!(match_route(b"/hooks", &hooks), RouteMatch::Default);
    }

    #[test]
    fn decoded_prefixes_match_the_bytes_their_escapes_stand_for() {
        // Prefixes with escapes that N1 keeps: a non-ASCII name and an escaped `:`.
        let routes = [
            route("/%C3%BCr%C3%BCn/", ratelimit()),
            route("/a%3Ab/", challenge()),
            route("/", RouteAction::Pass),
        ];
        assert_eq!(routes[0].normalized_prefix(), b"/%c3%bcr%c3%bcn/");
        assert_eq!(routes[0].decoded_prefix(), "/\u{fc}r\u{fc}n/".as_bytes());
        assert_eq!(routes[1].decoded_prefix(), b"/a:b/");
        let at = |index, action| RouteMatch::Route { index, action };
        for path in [
            &b"/%c3%bcr%c3%bcn/x"[..],
            "/\u{fc}r\u{fc}n/x".as_bytes(),
            b"/%25C3%25BCr%25C3%25BCn/x",
            b"/%u00fcr%u00FCn/x",
        ] {
            assert_eq!(
                match_route(path, &routes),
                at(0, ActionKind::RateLimit),
                "{path:?}"
            );
        }
        for path in [&b"/a:b/x"[..], b"/A%3ab/x", b"/a%253Ab/x"] {
            assert_eq!(
                match_route(path, &routes),
                at(1, ActionKind::Challenge),
                "{path:?}"
            );
        }
        // Unicode case folding is out of scope (`Ü` is `%C3%9C`); being non-ASCII,
        // the path does not reach the `pass` route either.
        assert_eq!(
            match_route(b"/%C3%9Cr%C3%BCn/x", &routes),
            RouteMatch::Default
        );
        assert_eq!(match_route(b"/x", &routes), at(2, ActionKind::Pass));
    }

    #[test]
    fn the_first_route_matching_under_any_variant_wins() {
        let routes = [route("/v1.", challenge()), route("/v1/", ratelimit())];
        let at = |index, action| RouteMatch::Route { index, action };
        // N1 puts `/v1./x` under `/v1.`, which is tried first, although an upstream
        // that ignores trailing dots serves it as `/v1/x`.
        for path in [&b"/v1./x"[..], b"/v1%2e/x", b"/v1.0/x"] {
            assert_eq!(
                match_route(path, &routes),
                at(0, ActionKind::Challenge),
                "{path:?}"
            );
        }
        for path in [&b"/v1/x"[..], b"/V1/x", b"/v1%20/x"] {
            assert_eq!(
                match_route(path, &routes),
                at(1, ActionKind::RateLimit),
                "{path:?}"
            );
        }
    }

    #[test]
    fn routes_are_tried_in_order_each_under_its_own_rule() {
        let at = |index, action| RouteMatch::Route { index, action };
        // An earlier `ratelimit` route wins over a later `pass` route that the raw
        // path matches.
        let routes = [
            route("/API/", ratelimit()),
            route("/api/public", RouteAction::Pass),
        ];
        assert_eq!(
            match_route(b"/api/public/x", &routes),
            at(0, ActionKind::RateLimit)
        );
        // An earlier `pass` route wins over a later `challenge` route ...
        let routes = [
            route("/api/public/", RouteAction::Pass),
            route("/", challenge()),
        ];
        assert_eq!(
            match_route(b"/api/public/x", &routes),
            at(0, ActionKind::Pass)
        );
        // ... but only for the exact spelling.
        assert_eq!(
            match_route(b"/api/Public/x", &routes),
            at(1, ActionKind::Challenge)
        );
        // Prefixes are normalized too.
        let routes = [route("/Login;x", ratelimit())];
        assert_eq!(
            match_route(b"/login/x", &routes),
            at(0, ActionKind::RateLimit)
        );
    }

    #[test]
    fn normalize_step_1_decodes_unreserved_bytes_and_separators() {
        for (path, expected) in [
            ("/%61pi/%41%5A", "/api/az"),
            ("/%30%39%2D%2e%5F%7E%7e", "/09-._~~"),
            ("/a%2Fb%2fc", "/a/b/c"),
            ("/a%5Cb%5cc", "/a/b/c"),
            ("/a%3Bx/b%3bx", "/a/b"),
            ("/a%2E%2e/%2e%2E", "/"),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_1_keeps_other_escapes_and_lone_percent_signs() {
        for (path, expected) in [
            ("/a%20b", "/a%20b"),
            ("/%3A%3f%23%40%2B%2C", "/%3a%3f%23%40%2b%2c"),
            ("/%00/%7F/%80/%C3%A9", "/%00/%7f/%80/%c3%a9"),
            ("/%2541", "/%2541"),
            ("/%u0041", "/%u0041"),
            ("/%", "/%"),
            ("/a%", "/a%"),
            ("/%4", "/%4"),
            ("/%4g", "/%4g"),
            ("/%g4", "/%g4"),
            ("/%%", "/%%"),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_1_never_forms_a_new_escape() {
        for (path, expected) in [
            // A hex digit that would complete `%` or `%` and a hex digit in the
            // output stays encoded ...
            ("/%%34%31", "/%%341"),
            ("/%4%31", "/%4%31"),
            ("/%%61", "/%%61"),
            ("/%a%61", "/%a%61"),
            ("/%%32e%%32e/x", "/%%32e%%32e/x"),
            ("/api/%%32e%%32e/x", "/api/%%32e%%32e/x"),
            ("/%3%3%3%31", "/%3%3%3%31"),
            ("/%%%32%35", "/%%%325"),
            ("/%2%30", "/%2%30"),
            // ... other decoded bytes cannot form one.
            ("/%%67", "/%g"),
            ("/%a%67", "/%ag"),
            ("/%%2F", "/%/"),
            ("/%4%2F", "/%4/"),
            ("/%%5C", "/%/"),
            ("/%%3B", "/%"),
            // `%25` is never decoded, so neither is what it encodes.
            ("/%25%34%31", "/%2541"),
            ("/%252F", "/%252f"),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_2_turns_backslashes_into_slashes() {
        for (path, expected) in [
            ("/a\\b", "/a/b"),
            ("\\a", "/a"),
            ("\\", "/"),
            ("/a\\\\b\\", "/a/b/"),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_3_cuts_path_parameters() {
        for (path, expected) in [
            ("/a;x/b", "/a/b"),
            ("/a;x;y/b;z", "/a/b"),
            ("/a;x/b%2Fc", "/a/b/c"),
            ("/a;x%2Fb", "/a/b"),
            ("/a;x\\b", "/a/b"),
            ("/;x/a", "/a"),
            (";x/a", "/a"),
            ("/a/;", "/a/"),
            ("/..;x/a", "/a"),
            ("/a/.;x", "/a/"),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_4_merges_slashes_and_makes_the_path_absolute() {
        for (path, expected) in [
            ("//a///b", "/a/b"),
            ("/a/", "/a/"),
            ("/a//", "/a/"),
            ("///", "/"),
            ("", "/"),
            ("a", "/a"),
            ("a/b", "/a/b"),
            ("*", "/*"),
            ("%2Fa", "/a"),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_5_removes_dot_segments() {
        for (path, expected) in [
            // RFC 3986 §5.2.4.
            ("/a/b/c/./../../g", "/a/g"),
            ("mid/content=5/../6", "/mid/6"),
            // RFC 3986 §5.4, with the base path `/b/c/d;p` already merged.
            ("/b/c/g", "/b/c/g"),
            ("/b/c/./g", "/b/c/g"),
            ("/b/c/g/", "/b/c/g/"),
            ("/b/c/.", "/b/c/"),
            ("/b/c/./", "/b/c/"),
            ("/b/c/..", "/b/"),
            ("/b/c/../", "/b/"),
            ("/b/c/../g", "/b/g"),
            ("/b/c/../..", "/"),
            ("/b/c/../../", "/"),
            ("/b/c/../../g", "/g"),
            ("/b/c/../../../g", "/g"),
            ("/b/c/../../../../g", "/g"),
            ("/./g", "/g"),
            ("/../g", "/g"),
            ("/b/c/g.", "/b/c/g."),
            ("/b/c/.g", "/b/c/.g"),
            ("/b/c/g..", "/b/c/g.."),
            ("/b/c/..g", "/b/c/..g"),
            ("/b/c/./../g", "/b/g"),
            ("/b/c/./g/.", "/b/c/g/"),
            ("/b/c/g/./h", "/b/c/g/h"),
            ("/b/c/g/../h", "/b/c/h"),
            // Merged slashes do not count as segments.
            ("/a//../b", "/b"),
            ("/.", "/"),
            ("/..", "/"),
            (".", "/"),
            ("..", "/"),
            ("/...", "/..."),
        ] {
            assert_eq!(normalize(path), expected, "{path}");
        }
    }

    #[test]
    fn normalize_step_6_lowercases_ascii_letters_only() {
        assert_eq!(normalize("/API/Search"), "/api/search");
        assert_eq!(normalize("/%C3%89"), "/%c3%89");
        assert_eq!(
            normalize_path("/\u{c9}T\u{130}".as_bytes()),
            "/\u{c9}t\u{130}".as_bytes()
        );
        assert_eq!(normalize_path(b"/\xff\xc0A"), &b"/\xff\xc0a"[..]);
    }

    #[test]
    fn normalize_borrows_paths_that_are_plainly_normal() {
        for path in ["/", "/api/v1", "/a-b_c~d.e/x.y/", "/a..b/c.."] {
            assert!(
                matches!(normalize_path(path.as_bytes()), Cow::Borrowed(_)),
                "{path}"
            );
        }
        // Paths that some step might change are normalized, even when the result
        // is the same.
        for path in ["", "a", "/A", "/%20", "/a;", "/a\\", "//", "/.a", "/a/."] {
            assert!(
                matches!(normalize_path(path.as_bytes()), Cow::Owned(_)),
                "{path}"
            );
        }
        assert_eq!(normalize("/.a"), "/.a");
        assert_eq!(normalize("/%20"), "/%20");
        // The variants borrow too when nothing in them changes the path.
        for path in ["/", "/api/v1", "/a-b_c~d.e/x.y/", "/a..b/c"] {
            let path = path.as_bytes();
            assert!(matches!(normalize_path_decoded(path), Cow::Borrowed(_)));
            assert!(matches!(normalize_path_windows(path), Cow::Borrowed(_)));
        }
        // N∞ decodes whenever there is a `%` or a byte above 0x7F; Nw trims a
        // segment that ends in `.`.
        assert!(matches!(normalize_path_decoded(b"/%zz"), Cow::Owned(_)));
        assert!(matches!(
            normalize_path_decoded(b"/\xc3\xa9"),
            Cow::Owned(_)
        ));
        assert!(matches!(normalize_path_windows(b"/a./b"), Cow::Owned(_)));
        assert!(matches!(normalize_path_windows(b"/a%20%41"), Cow::Owned(_)));
    }

    /// `normalize_path` as a string, for readable assertions.
    fn normalize(path: &str) -> String {
        String::from_utf8(normalize_path(path.as_bytes()).into_owned()).unwrap()
    }

    #[test]
    fn decoded_form_decodes_every_escape_repeatedly() {
        for (path, expected) in [
            // Every `%XX`, `%25` and escapes of reserved bytes included.
            (&b"/%61pi/x"[..], &b"/api/x"[..]),
            (b"/a%20b%3A%3f%23", b"/a b:?#"),
            (b"/caf%C3%A9", b"/caf\xc3\xa9"),
            (b"/%00", b"/\x00"),
            (b"/a%2Fb%5cc%3Bd/e", b"/a/b/c/e"),
            // Bytes that a round produces are decoded by the next one.
            (b"/%2561pi/x", b"/api/x"),
            (b"/%4%31pi/x", b"/api/x"),
            (b"/%%34%31pi/x", b"/api/x"),
            (b"/api/%%32e%%32e/x", b"/x"),
            (b"/api/%2%65%2%65/x", b"/x"),
            (b"/api/%252e%252e/x", b"/x"),
            (b"/api/%25252e/x", b"/api/x"),
            // At most four rounds: four levels of encoding, but not five.
            (b"/%25252561", b"/a"),
            (b"/%2525252561", b"/%61"),
            // IIS escapes, `u` in either case, as UTF-8.
            (b"/%u0061pi/x", b"/api/x"),
            (b"/%U0041PI/%u002E%u002e/x", b"/x"),
            (b"/%u00e9", b"/\xc3\xa9"),
            (b"/%u07FF%u0800", b"/\xdf\xbf\xe0\xa0\x80"),
            (b"/%uff0e", b"/\xef\xbc\x8e"),
            (b"/%ud800", b"/\xed\xa0\x80"),
            (b"/%u006/%u/%u00g1", b"/%u006/%u/%u00g1"),
            (b"/%u0025%u0034%u0031", b"/a"),
            // Overlong UTF-8 forms of ASCII bytes, escaped or raw, of every length.
            (b"/%c1%a1pi/x", b"/api/x"),
            (b"/%C0%AE%c0%ae/x", b"/x"),
            (b"/%e0%81%a1pi", b"/api"),
            (b"/%f0%80%81%a1pi", b"/api"),
            (b"/%f8%80%80%81%a1pi", b"/api"),
            (b"/%fc%80%80%80%81%a1pi", b"/api"),
            (b"/\xc1\xa1pi/\xe0\x80\xaf", b"/api/"),
            (b"/%c0%a561pi", b"/api"),
            // Not overlong forms of ASCII bytes: kept.
            (
                b"/%c2%a1%e0%82%80%c1%2f%c1",
                b"/\xc2\xa1\xe0\x82\x80\xc1/\xc1",
            ),
            (b"/%f0%81%81%a1", b"/\xf0\x81\x81\xa1"),
            // A `%` that never forms an escape stays.
            (b"/100%/%zz/%4g", b"/100%/%zz/%4g"),
        ] {
            assert_eq!(
                *normalize_path_decoded(path),
                *expected,
                "{:?}",
                path.escape_ascii().to_string()
            );
        }
    }

    #[test]
    fn windows_form_trims_segments() {
        for (path, expected) in [
            ("/api./x", "/api/x"),
            ("/api%20/x", "/api/x"),
            ("/API.%20./x", "/api/x"),
            ("/api%2e/x", "/api/x"),
            ("/api. /x.", "/api/x"),
            ("/a%20%20", "/a"),
            ("/a./", "/a/"),
            ("/a/...", "/a/"),
            ("/a/.../b", "/a/b"),
            ("/...", "/"),
            ("/.%20./b", "/b"),
            // Dot-segments are resolved first: `..%20` is trimmed away, not `..`.
            ("/x/..%20/api", "/x/api"),
            ("/x/y./../api", "/x/api"),
            // Trailing dots and spaces, and leading spaces, go.
            ("/a.b/.c/%20d", "/a.b/.c/d"),
            ("/%20admin/x", "/admin/x"),
            ("/%20%20admin%20/x", "/admin/x"),
            ("/a%20b/x", "/a%20b/x"),
            ("/.a/x", "/.a/x"),
            ("/%20/x", "/x"),
            ("/a%2", "/a%2"),
            ("/a%202", "/a%202"),
            ("/a%%20", "/a%"),
            // NTFS stream suffixes, also escaped, and also after other trimming.
            ("/admin::$INDEX_ALLOCATION/x", "/admin/x"),
            ("/Admin::$Index_Allocation", "/admin"),
            ("/file.txt::$DATA", "/file.txt"),
            ("/admin:$i30:$INDEX_ALLOCATION/x", "/admin/x"),
            ("/admin%3A%3A%24DATA/x", "/admin/x"),
            ("/admin:%3a$data/x", "/admin/x"),
            ("/admin.%20::$DATA/x", "/admin/x"),
            ("/%20admin::$DATA./x", "/admin/x"),
            ("/::$DATA/x", "/x"),
            // Colons without a stream suffix stay.
            ("/a:b/x", "/a:b/x"),
            ("/a::b/x", "/a::b/x"),
            ("/a:$b/x", "/a:$b/x"),
            ("/a$:/x", "/a$:/x"),
            ("/a%3a%3a%2524/x", "/a%3a%3a%2524/x"),
        ] {
            assert_eq!(
                *normalize_path_windows(path.as_bytes()),
                *expected.as_bytes(),
                "{path}"
            );
        }
    }

    #[test]
    fn allowlist_uses_normalized_addresses() {
        let net: IpNet = "10.0.0.0/8".parse().unwrap();
        let set = IpSet::new([net]);
        assert!(is_allowlisted(&set, "10.1.2.3".parse().unwrap()));
        assert!(is_allowlisted(&set, "::ffff:10.1.2.3".parse().unwrap()));
        assert!(!is_allowlisted(&set, "11.0.0.1".parse().unwrap()));
        assert!(!is_allowlisted(&set, "::a01:203".parse().unwrap()));
        assert!(!is_allowlisted(
            &IpSet::default(),
            "10.1.2.3".parse().unwrap()
        ));
    }

    #[test]
    fn navigation_trims_only_sp_and_htab() {
        let html: &[&[u8]] = &[b"text/html"];
        assert!(wants_html(Some(b"\t navigate \t"), &[]));
        assert!(wants_html(Some(b"NAVIGATE"), &[]));
        for mode in [
            &b"\rnavigate"[..],
            b"navigate\n",
            b"navigate\x0c",
            b"",
            b" ",
        ] {
            assert!(!wants_html(Some(mode), html), "{mode:?}");
        }
        // A present Sec-Fetch-Mode wins over Accept, even when empty.
        assert!(!wants_html(Some(b""), html));
        // Each Accept line is searched on its own.
        assert!(!wants_html(None, &[b"text/", b"html"]));
        assert!(wants_html(None, &[b"application/json;q=1, Text/HTML"]));
        assert!(is_navigation(b"HEAD", None, html));
        for method in [&b"POST"[..], b"get", b"GET ", b" GET", b"", b"HEADER"] {
            assert!(!is_navigation(method, None, html), "{method:?}");
            assert!(!is_navigation(method, Some(b"navigate"), &[]), "{method:?}");
        }
    }

    #[test]
    fn loopback_host_edge_cases() {
        for host in [
            "LOCALHOST",
            "LocalHost:1",
            "[::1]:65535",
            "[::1]:0",
            "127.0.0.1:00000",
            "127.0.0.1:99999",
        ] {
            assert!(is_loopback_host(Some(host.as_bytes())), "{host}");
        }
        for host in [
            "localhost:",
            "localhost:+80",
            "localhost:-1",
            "localhost:8080 ",
            "localhost: 8080",
            "127.0.0.1:000000",
            "127.0.0.1\t",
            "[::1]:",
            "[0:0:0:0:0:0:0:1]",
            "127.1",
            "localhost:80:80",
            "localhostlocalhost",
        ] {
            assert!(!is_loopback_host(Some(host.as_bytes())), "{host}");
        }
        assert!(!is_loopback_host(Some("localhost:\u{663}".as_bytes())));
        assert!(!is_loopback_host(Some(b"localhost\x00")));
    }

    fn facts(route: RouteMatch, level: u8, bits: u8, token: TokenStatus, nav: bool) -> Facts {
        Facts {
            allowlisted: false,
            route,
            requirement: Requirement { level, bits },
            token,
            navigation: nav,
        }
    }

    fn valid(bits: u8) -> TokenStatus {
        TokenStatus::Valid(VerifiedToken {
            exp: 1_767_227_400,
            bits,
            id: 0x0123_4567_89ab_cdef,
        })
    }

    #[test]
    fn decision_rows() {
        let challenge = RouteMatch::Route {
            index: 4,
            action: ActionKind::Challenge,
        };
        let pass = RouteMatch::Route {
            index: 1,
            action: ActionKind::Pass,
        };
        let limited = RouteMatch::Route {
            index: 2,
            action: ActionKind::RateLimit,
        };
        // Rows 1 and 2 ignore everything else, including the allowlist.
        let mut f = facts(pass, 2, 20, TokenStatus::Missing, true);
        assert_eq!(decide(&f), Decision::Pass);
        f.route = limited;
        assert_eq!(decide(&f), Decision::RateLimitIp { route: 2 });
        f.allowlisted = true;
        assert_eq!(decide(&f), Decision::RateLimitIp { route: 2 });
        // Row 3.
        f.route = challenge;
        assert_eq!(decide(&f), Decision::Pass);
        // Row 4: level 0 passes even with stray bits.
        let f = facts(RouteMatch::Default, 0, 16, TokenStatus::Invalid, true);
        assert_eq!(decide(&f), Decision::Pass);
        // Row 5: bits >= B, whether or not the request is a navigation.
        for nav in [false, true] {
            for bits in [16, 17, 255] {
                let f = facts(challenge, 1, 16, valid(bits), nav);
                assert_eq!(
                    decide(&f),
                    Decision::RateLimitToken {
                        token_id: 0x0123_4567_89ab_cdef
                    }
                );
            }
        }
        // Rows 6 and 7: a valid token with too few bits counts as none.
        for token in [
            TokenStatus::Missing,
            TokenStatus::Invalid,
            TokenStatus::Expired,
            valid(15),
            valid(0),
        ] {
            let f = facts(RouteMatch::Default, 2, 16, token, true);
            assert_eq!(decide(&f), Decision::Challenge { bits: 16 });
            let f = facts(RouteMatch::Default, 2, 16, token, false);
            assert_eq!(decide(&f), Decision::TooManyRequests);
        }
    }

    // --- Literal ports of the reference implementation (gen_vectors.py) ---

    fn reference_is_suspicious(path: &[u8]) -> bool {
        if path.contains(&b'\\') || path.iter().any(|&b| b >= 0x80) {
            return true;
        }
        for (i, &b) in path.iter().enumerate() {
            if b != b'%' {
                continue;
            }
            let Some(digits) = path
                .get(i + 1..i + 3)
                .filter(|d| d.iter().all(u8::is_ascii_hexdigit))
            else {
                return true;
            };
            let byte = u8::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap();
            if [0x2F, 0x5C, 0x00, 0x25, 0x3B].contains(&byte) || byte >= 0x80 {
                return true;
            }
        }
        path.split(|&b| b == b'/').any(|segment| {
            let segment = segment.split(|&b| b == b';').next().unwrap();
            let replaced = replace(&replace(segment, b"%2e", b"."), b"%2E", b".");
            replaced == b"." || replaced == b".."
        })
    }

    /// `decode_selected`: one left-to-right pass over `path`.
    fn reference_decode(path: &[u8]) -> Vec<u8> {
        let decoded = |b: u8| b.is_ascii_alphanumeric() || b"-._~/\\;".contains(&b);
        let mut out: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < path.len() {
            let escape = path
                .get(i..i + 3)
                .filter(|e| e[0] == b'%' && e[1].is_ascii_hexdigit() && e[2].is_ascii_hexdigit());
            if let Some(escape) = escape {
                let digits = std::str::from_utf8(&escape[1..]).unwrap();
                let byte = u8::from_str_radix(digits, 16).unwrap();
                let n = out.len();
                let partial = out.ends_with(b"%")
                    || (n >= 2 && out[n - 2] == b'%' && out[n - 1].is_ascii_hexdigit());
                if decoded(byte) && !(byte.is_ascii_hexdigit() && partial) {
                    out.push(byte);
                    i += 3;
                    continue;
                }
            }
            out.push(path[i]);
            i += 1;
        }
        out
    }

    /// `remove_dot_segments`: RFC 3986 §5.2.4, literally.
    fn reference_remove_dot_segments(path: &[u8]) -> Vec<u8> {
        let slash_then = |rest: &[u8]| [&b"/"[..], rest].concat();
        let mut input = path.to_vec();
        let mut out = Vec::new();
        while !input.is_empty() {
            if input.starts_with(b"../") {
                input = input[3..].to_vec();
            } else if input.starts_with(b"./") {
                input = input[2..].to_vec();
            } else if input.starts_with(b"/./") {
                input = slash_then(&input[3..]);
            } else if input == b"/." {
                input = b"/".to_vec();
            } else if input.starts_with(b"/../") || input == b"/.." {
                input = slash_then(input.get(4..).unwrap_or_default());
                let last = out.iter().rposition(|&b| b == b'/').unwrap_or(0);
                out.truncate(last);
            } else if input == b"." || input == b".." {
                input.clear();
            } else {
                let from = usize::from(input.starts_with(b"/"));
                let end = input[from..]
                    .iter()
                    .position(|&b| b == b'/')
                    .map_or(input.len(), |i| i + from);
                out.extend(input.drain(..end));
            }
        }
        out
    }

    /// `normalize_path`, one step at a time.
    fn reference_normalize(path: &[u8]) -> Vec<u8> {
        reference_later_steps(&reference_decode(path))
    }

    /// `merge_slashes`: runs of `/` become one `/`.
    fn reference_merge_slashes(path: &[u8]) -> Vec<u8> {
        let mut merged = Vec::new();
        for &b in path {
            if !(b == b'/' && merged.last() == Some(&b'/')) {
                merged.push(b);
            }
        }
        merged
    }

    /// `later_steps`: steps 2 to 6 of `normalize_path`.
    fn reference_later_steps(path: &[u8]) -> Vec<u8> {
        let path: Vec<u8> = path
            .iter()
            .map(|&b| if b == b'\\' { b'/' } else { b })
            .collect();
        let segments: Vec<&[u8]> = path
            .split(|&b| b == b'/')
            .map(|s| s.split(|&b| b == b';').next().unwrap())
            .collect();
        let mut merged = reference_merge_slashes(&segments.join(&b'/'));
        if !merged.starts_with(b"/") {
            merged.insert(0, b'/');
        }
        reference_remove_dot_segments(&merged).to_ascii_lowercase()
    }

    /// `chr(unit).encode("utf-8", "surrogatepass")`.
    fn reference_utf8(unit: u32) -> Vec<u8> {
        match char::from_u32(unit) {
            Some(c) => c.to_string().into_bytes(),
            // A surrogate: the three-byte pattern 1110xxxx 10xxxxxx 10xxxxxx.
            None => vec![
                0xE0 | (unit >> 12) as u8,
                0x80 | ((unit >> 6) & 0x3F) as u8,
                0x80 | (unit & 0x3F) as u8,
            ],
        }
    }

    /// `fold_overlong`: the regular expression `OVERLONG_ASCII`, replaced left to
    /// right.
    fn reference_fold_overlong(path: &[u8]) -> Vec<u8> {
        let continuation = |b: u8| (0x80..=0xBF).contains(&b);
        let mut out = Vec::new();
        let mut i = 0;
        'bytes: while i < path.len() {
            let rest = &path[i..];
            if let [lead @ (0xC0 | 0xC1), low, ..] = rest
                && continuation(*low)
            {
                out.push(((lead & 1) << 6) | (low & 0x3F));
                i += 2;
                continue;
            }
            let leads: [&[u8]; 4] = [b"\xe0", b"\xf0\x80", b"\xf8\x80\x80", b"\xfc\x80\x80\x80"];
            for lead in leads {
                if let Some([high @ (0x80 | 0x81), low, ..]) = rest.strip_prefix(lead)
                    && continuation(*low)
                {
                    out.push(((high & 1) << 6) | (low & 0x3F));
                    i += lead.len() + 2;
                    continue 'bytes;
                }
            }
            out.push(path[i]);
            i += 1;
        }
        out
    }

    /// `decode_round`: one pass over `%XX` and `%uXXXX`, then `fold_overlong`.
    fn reference_decode_round(path: &[u8]) -> Vec<u8> {
        let hex = |s: &[u8]| s.iter().all(u8::is_ascii_hexdigit);
        let value = |s: &[u8]| u32::from_str_radix(std::str::from_utf8(s).unwrap(), 16).unwrap();
        let mut out = Vec::new();
        let mut i = 0;
        while i < path.len() {
            if path[i] == b'%' {
                if let Some(two) = path.get(i + 1..i + 3).filter(|s| hex(s)) {
                    out.push(value(two) as u8);
                    i += 3;
                    continue;
                }
                if matches!(path.get(i + 1), Some(b'u' | b'U'))
                    && let Some(four) = path.get(i + 2..i + 6).filter(|s| hex(s))
                {
                    out.extend(reference_utf8(value(four)));
                    i += 6;
                    continue;
                }
            }
            out.push(path[i]);
            i += 1;
        }
        reference_fold_overlong(&out)
    }

    /// `decode_fully`: rounds until one changes nothing, at most four.
    fn reference_decode_fully(path: &[u8]) -> Vec<u8> {
        let mut path = path.to_vec();
        for _ in 0..4 {
            let decoded = reference_decode_round(&path);
            if decoded == path {
                break;
            }
            path = decoded;
        }
        path
    }

    /// `normalize_decoded`: N∞.
    fn reference_normalize_decoded(path: &[u8]) -> Vec<u8> {
        reference_later_steps(&reference_decode_fully(path))
    }

    /// `normalize_windows`: Nw.
    fn reference_normalize_windows(path: &[u8]) -> Vec<u8> {
        let normal = reference_normalize(path);
        let segments: Vec<Vec<u8>> = normal
            .split(|&b| b == b'/')
            .map(reference_windows_segment)
            .collect();
        reference_merge_slashes(&segments.join(&b'/'))
    }

    /// `windows_segment`: units are `%20`, `%3a`, `%24` or one byte.
    fn reference_windows_segment(segment: &[u8]) -> Vec<u8> {
        let mut units: Vec<&[u8]> = Vec::new();
        let mut i = 0;
        while i < segment.len() {
            let special = [&b"%20"[..], b"%3a", b"%24"]
                .iter()
                .any(|unit| segment[i..].starts_with(unit));
            let len = if special { 3 } else { 1 };
            units.push(&segment[i..i + len]);
            i += len;
        }
        let char_of = |unit: &[u8]| match unit {
            b"%20" => b' ',
            b"%3a" => b':',
            b"%24" => b'$',
            _ => unit[0],
        };
        let mut chars: Vec<u8> = units.iter().map(|unit| char_of(unit)).collect();
        // An NTFS stream: from the first ':' on, if ':$' follows later.
        if let Some(first) = chars.iter().position(|&c| c == b':')
            && chars[first + 1..].windows(2).any(|pair| pair == b":$")
        {
            units.truncate(first);
            chars.truncate(first);
        }
        while matches!(chars.last(), Some(b'.' | b' ')) {
            units.pop();
            chars.pop();
        }
        while chars.first() == Some(&b' ') {
            units.remove(0);
            chars.remove(0);
        }
        units.concat()
    }

    /// `match_route`.
    fn reference_match_route(path: &[u8], routes: &[Route]) -> RouteMatch {
        for (index, route) in routes.iter().enumerate() {
            let prefix = route.prefix.as_bytes();
            let action = route.action.kind();
            let matched = if action == ActionKind::Pass {
                let under = path.starts_with(prefix) && {
                    // `path[len(prefix):len(prefix) + 1] in (b"", b"/")`.
                    let after = &path[prefix.len()..path.len().min(prefix.len() + 1)];
                    prefix.ends_with(b"/") || after.is_empty() || after == b"/"
                };
                under && !reference_is_suspicious(path)
            } else {
                let normalized = reference_normalize(prefix);
                let decoded = reference_normalize_decoded(prefix);
                let strip: Vec<&[u8]> = route.strip_prefixes().iter().map(|s| &s[..]).collect();
                // `stripped`: the form, and what follows each strip prefix it
                // starts with at a segment boundary.
                let stripped = |form: Vec<u8>| -> Vec<Vec<u8>> {
                    let mut out = vec![form.clone()];
                    for s in &strip {
                        if form == *s || form.starts_with(&[s, &b"/"[..]].concat()) {
                            let rest = form[s.len()..].to_vec();
                            out.push(if rest.is_empty() { b"/".to_vec() } else { rest });
                        }
                    }
                    out
                };
                // `covers`: a byte-wise prefix, or the bare directory.
                let covers = |prefix: &[u8], form: &[u8]| {
                    form.starts_with(prefix)
                        || (prefix.len() > 1
                            && prefix.ends_with(b"/")
                            && form == &prefix[..prefix.len() - 1])
                };
                [
                    reference_normalize(path),
                    reference_normalize_decoded(path),
                    reference_normalize_windows(path),
                ]
                .into_iter()
                .flat_map(stripped)
                .any(|form| covers(&normalized, &form))
                    || stripped(reference_normalize_decoded(path))
                        .iter()
                        .any(|form| covers(&decoded, form))
            };
            if matched {
                return RouteMatch::Route { index, action };
            }
        }
        RouteMatch::Default
    }

    /// `match_route` with `N1` as the only normal form, to show that the variants
    /// only add matches to `ratelimit` and `challenge` routes.
    fn match_route_n1(path: &[u8], routes: &[Route]) -> RouteMatch {
        for (index, route) in routes.iter().enumerate() {
            let action = route.action.kind();
            let matched = match action {
                ActionKind::Pass => {
                    is_segment_prefix(route.prefix.as_bytes(), path) && !is_suspicious_path(path)
                }
                _ => normalize_path(path).starts_with(route.normalized_prefix()),
            };
            if matched {
                return RouteMatch::Route { index, action };
            }
        }
        RouteMatch::Default
    }

    /// Python's `bytes.replace`: non-overlapping occurrences, left to right.
    fn replace(haystack: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < haystack.len() {
            if haystack[i..].starts_with(from) {
                out.extend_from_slice(to);
                i += from.len();
            } else {
                out.push(haystack[i]);
                i += 1;
            }
        }
        out
    }

    fn reference_is_loopback(host: Option<&[u8]>) -> bool {
        let Some(host) = host else { return false };
        let h = host.to_ascii_lowercase();
        for name in [&b"localhost"[..], b"127.0.0.1", b"[::1]"] {
            if h == name {
                return true;
            }
            let mut with_colon = name.to_vec();
            with_colon.push(b':');
            if h.starts_with(&with_colon) {
                let port = &h[with_colon.len()..];
                return (1..=5).contains(&port.len()) && port.iter().all(u8::is_ascii_digit);
            }
        }
        false
    }

    fn reference_wants_html(mode: Option<&[u8]>, accept: &[Vec<u8>]) -> bool {
        match mode {
            Some(mode) => {
                let start = mode.iter().position(|&b| b != b' ' && b != b'\t');
                let end = mode.iter().rposition(|&b| b != b' ' && b != b'\t');
                let trimmed = match (start, end) {
                    (Some(s), Some(e)) => &mode[s..=e],
                    _ => &[][..],
                };
                // Python: `mode.strip(b" \t").lower() == b"navigate"`.
                let lowered = trimmed.to_ascii_lowercase();
                lowered == b"navigate"
            }
            None => accept
                .iter()
                .any(|a| a.to_ascii_lowercase().windows(9).any(|w| w == b"text/html")),
        }
    }

    /// PROTOCOL.md §7.4 as a list of rows, the first matching one deciding.
    fn reference_decide(f: &Facts) -> Decision {
        let action = f.route.action();
        let token_ok = matches!(f.token, TokenStatus::Valid(t) if t.bits >= f.requirement.bits);
        let level = f.requirement.level;
        let rows: [(bool, Decision); 7] = [
            (action == ActionKind::Pass, Decision::Pass),
            (
                action == ActionKind::RateLimit,
                Decision::RateLimitIp {
                    route: f.route.index().unwrap_or(usize::MAX),
                },
            ),
            (f.allowlisted, Decision::Pass),
            (level == 0, Decision::Pass),
            (
                token_ok,
                Decision::RateLimitToken {
                    token_id: match f.token {
                        TokenStatus::Valid(t) => t.id,
                        _ => 0,
                    },
                },
            ),
            (
                f.navigation,
                Decision::Challenge {
                    bits: f.requirement.bits,
                },
            ),
            (true, Decision::TooManyRequests),
        ];
        rows.into_iter().find(|(applies, _)| *applies).unwrap().1
    }

    /// Bytes drawn mostly from the characters the path rules look at.
    fn path_bytes() -> impl Strategy<Value = Vec<u8>> {
        let alphabet = b"/.%25eEfFcC01;\\aA3bBuU46".to_vec();
        prop::collection::vec(
            prop_oneof![4 => prop::sample::select(alphabet), 1 => any::<u8>()],
            0..24,
        )
    }

    /// Paths made of the pieces that the normal forms act on: lone `%` signs and
    /// hex digits, escapes of `%`, `.`, `/`, a space and letters, IIS escapes,
    /// escaped and raw overlong UTF-8 bytes, `;`, `\`, dots and spaces.
    fn path_tokens() -> impl Strategy<Value = Vec<u8>> {
        let tokens: Vec<&'static [u8]> = vec![
            b"/",
            b"/",
            b".",
            b"a",
            b"A",
            b"p",
            b";",
            b"\\",
            b" ",
            b"%",
            b"2",
            b"5",
            b"e",
            b"0",
            b"1",
            b"6",
            b"c",
            b"%25",
            b"%2e",
            b"%2E",
            b"%2f",
            b"%20",
            b"%61",
            b"%41",
            b"%u00",
            b"%U",
            b"%c0",
            b"%c1",
            b"%e0",
            b"%80",
            b"%81",
            b"%ae",
            b"%a1",
            b"\xc0",
            b"\xc1",
            b"\xe0",
            b"\x80",
            b"\xae",
            b"\xa1",
            b"/index.php",
            b":",
            b"$",
            b"%3a",
            b"%24",
        ];
        prop::collection::vec(prop::sample::select(tokens), 0..12).prop_map(|t| t.concat())
    }

    /// Paths of segments made of what the Windows normal form looks at: colons and
    /// dollar signs (raw and escaped), stream suffixes, dots and spaces.
    fn windows_paths() -> impl Strategy<Value = Vec<u8>> {
        let tokens: Vec<&'static [u8]> = vec![
            b"/", b"/", b"a", b"A", b":", b"$", b"%3a", b"%3A", b"%24", b"::$DATA", b":$i30", b".",
            b" ", b"%20", b"%2e", b"x",
        ];
        prop::collection::vec(prop::sample::select(tokens), 0..14).prop_map(|t| t.concat())
    }

    /// Paths from [`path_bytes`], [`path_tokens`] or any bytes.
    fn any_path() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            path_bytes(),
            path_tokens(),
            prop::collection::vec(any::<u8>(), 0..64)
        ]
    }

    /// Up to five routes with short prefixes over the same kind of alphabet (not
    /// necessarily valid in a configuration), any actions, and one list of strip
    /// prefixes for all of them, as configuration loading gives them.
    fn route_table() -> impl Strategy<Value = Vec<Route>> {
        let tokens = vec![
            "/", "a", "A", "p", ".", ";", "\\", " ", "%", "4", "%2e", "%25", "%61", "%20", "%c1",
        ];
        // Half of the prefixes end with `/`, as directory prefixes do.
        let prefix = (
            prop::collection::vec(prop::sample::select(tokens), 0..6),
            any::<bool>(),
        )
            .prop_map(|(tail, slash)| {
                format!("/{}{}", tail.concat(), if slash { "/" } else { "" })
            });
        let action = prop::sample::select(vec![RouteAction::Pass, ratelimit(), challenge()]);
        let strip = prop::sample::select(vec![
            vec![],
            vec!["/index.php"],
            vec!["/a"],
            vec!["/A", "/p/a"],
        ]);
        (prop::collection::vec((prefix, action), 0..5), strip).prop_map(|(routes, strip)| {
            routes
                .into_iter()
                .map(|(prefix, action)| Route::new(prefix, action).with_strip_prefixes(&strip))
                .collect()
        })
    }

    /// One to four routes with short plain prefixes (`/` and the bytes `a b - .`)
    /// and any actions.
    fn plain_route_table() -> impl Strategy<Value = Vec<Route>> {
        let prefix =
            prop::collection::vec(prop::sample::select(vec!["/", "a", "b", "-", "."]), 0..4)
                .prop_map(|tail| format!("/{}", tail.concat()));
        let action = prop::sample::select(vec![RouteAction::Pass, ratelimit(), challenge()]);
        prop::collection::vec(
            (prefix, action).prop_map(|(prefix, action)| Route::new(prefix, action)),
            1..5,
        )
    }

    /// Prefixes that configuration loading accepts for a `pass` route, once
    /// [`is_suspicious_path`] is checked: visible ASCII, every `%` followed by two
    /// hex digits.
    fn pass_prefix() -> impl Strategy<Value = Vec<u8>> {
        let tokens: Vec<&'static [u8]> = vec![
            b"/", b"a", b"B", b".", b";", b"~", b"%2e", b"%2E", b"%41", b"%61", b"%20", b"%3a",
            b"%7E", b"%2d",
        ];
        prop::collection::vec(prop::sample::select(tokens), 0..8)
            .prop_map(|t| [&b"/"[..], &t.concat()].concat())
    }

    /// Whether one more decoding round of `normalize_path_decoded` would leave
    /// `decoded`, the result of its rounds, unchanged.
    fn is_fully_decoded(decoded: &[u8]) -> bool {
        let mut next = Vec::new();
        let decoded_again = decode_escapes(decoded, &mut next);
        !decoded_again && !fold_overlong(&mut next)
    }

    /// Whether `normal` has the shape that `normalize_path` promises.
    fn is_normal_shape(normal: &[u8]) -> bool {
        normal.starts_with(b"/")
            && !normal.windows(2).any(|pair| pair == b"//")
            && !normal
                .split(|&b| b == b'/')
                .any(|s| s == b"." || s == b"..")
            && !normal
                .iter()
                .any(|&b| matches!(b, b';' | b'\\') || b.is_ascii_uppercase())
    }

    fn host_bytes() -> impl Strategy<Value = Vec<u8>> {
        let alphabet = b"localhostLOCALHOST127.0[]::19 \t".to_vec();
        prop::collection::vec(
            prop_oneof![8 => prop::sample::select(alphabet), 1 => any::<u8>()],
            0..20,
        )
    }

    fn token_status() -> impl Strategy<Value = TokenStatus> {
        prop_oneof![
            Just(TokenStatus::Missing),
            Just(TokenStatus::Invalid),
            Just(TokenStatus::Expired),
            (any::<u64>(), any::<u8>(), any::<u64>())
                .prop_map(|(exp, bits, id)| TokenStatus::Valid(VerifiedToken { exp, bits, id })),
        ]
    }

    fn route_match() -> impl Strategy<Value = RouteMatch> {
        prop_oneof![
            Just(RouteMatch::Default),
            (
                any::<usize>(),
                prop::sample::select(vec![
                    ActionKind::Pass,
                    ActionKind::RateLimit,
                    ActionKind::Challenge
                ])
            )
                .prop_map(|(index, action)| RouteMatch::Route { index, action }),
        ]
    }

    proptest! {
        #[test]
        fn classifiers_never_panic(
            a in prop::collection::vec(any::<u8>(), 0..300),
            b in prop::collection::vec(any::<u8>(), 0..300),
            lines in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..40), 0..4),
        ) {
            let lines: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
            let routes = [
                route("/", RouteAction::Pass),
                route("/x", ratelimit()),
            ];
            let _ = is_reserved(&a);
            let _ = is_suspicious_path(&a);
            let _ = normalize_path(&a);
            let _ = normalize_path_decoded(&a);
            let _ = normalize_path_windows(&a);
            let _ = match_route(&a, &routes);
            let _ = is_loopback_host(Some(&a));
            let _ = wants_html(Some(&a), &lines);
            let _ = wants_html(None, &lines);
            let _ = is_navigation(&a, Some(&b), &lines);
            let _ = is_navigation(&a, None, &lines);
        }

        #[test]
        fn suspicious_path_matches_reference(path in any_path()) {
            prop_assert_eq!(is_suspicious_path(&path), reference_is_suspicious(&path));
        }

        #[test]
        fn suspicious_paths_match_no_route(tail in any_path()) {
            let path = [&b"/"[..], &tail].concat();
            let routes = [route("/", RouteAction::Pass)];
            let m = match_route(&path, &routes);
            prop_assert_eq!(m == RouteMatch::Default, is_suspicious_path(&path));
        }

        #[test]
        fn normalize_never_panics_and_is_idempotent(
            path in prop::collection::vec(any::<u8>(), 0..300),
        ) {
            let normal = normalize_path(&path);
            prop_assert!(is_normal_shape(&normal), "{:?} -> {:?}", path, normal);
            prop_assert_eq!(&*normalize_path(&normal), &*normal);
        }

        #[test]
        fn normalize_matches_reference(path in path_bytes()) {
            let normal = normalize_path(&path);
            prop_assert_eq!(&*normal, &reference_normalize(&path)[..]);
            // N(N(p)) = N(p); the result starts with `/` and has no `//` and no
            // `.` or `..` segment.
            prop_assert_eq!(&*normalize_path(&normal), &*normal);
            prop_assert!(is_normal_shape(&normal), "{:?} -> {:?}", path, normal);
            // A borrowed result is the path itself.
            if let Cow::Borrowed(normal) = normal {
                prop_assert_eq!(normal, &path[..]);
            }
        }

        #[test]
        fn decoded_form_matches_reference(path in any_path()) {
            let decoded = normalize_path_decoded(&path);
            prop_assert_eq!(&*decoded, &reference_normalize_decoded(&path)[..]);
            prop_assert!(is_normal_shape(&decoded), "{:?} -> {:?}", path, decoded);
            // A borrowed result is the path itself.
            if let Cow::Borrowed(decoded) = decoded {
                prop_assert_eq!(decoded, &path[..]);
            }
        }

        /// Paths built from a strip prefix, a route prefix (at times without its
        /// trailing `/`) and a tail, so that stripping and bare directories are
        /// common.
        #[test]
        fn stripped_and_bare_forms_match_reference(
            routes in route_table(),
            pick in any::<prop::sample::Index>(),
            strip in any::<bool>(),
            bare in any::<bool>(),
            tail in prop_oneof![Just(Vec::new()), path_tokens()],
        ) {
            let mut path = Vec::new();
            if let Some(route) = routes.get(pick.index(routes.len().max(1))) {
                if strip && let Some(entry) = route.strip_prefixes().first() {
                    path.extend_from_slice(entry);
                }
                let prefix = route.prefix.as_bytes();
                path.extend_from_slice(match prefix.split_last() {
                    Some((b'/', rest)) if bare => rest,
                    _ => prefix,
                });
            }
            path.extend_from_slice(&tail);
            prop_assert_eq!(match_route(&path, &routes), reference_match_route(&path, &routes));
        }

        #[test]
        fn windows_extras_match_reference(path in windows_paths()) {
            prop_assert_eq!(
                &*normalize_path_windows(&path),
                &reference_normalize_windows(&path)[..]
            );
        }

        #[test]
        fn windows_form_matches_reference(path in any_path()) {
            let windows = normalize_path_windows(&path);
            prop_assert_eq!(&*windows, &reference_normalize_windows(&path)[..]);
            prop_assert!(is_normal_shape(&windows), "{:?} -> {:?}", path, windows);
            // No segment changes again, and Nw only depends on N1.
            prop_assert!(windows
                .split(|&b| b == b'/')
                .all(|segment| windows_segment(segment) == segment));
            let normal = normalize_path(&path);
            prop_assert_eq!(&*normalize_path_windows(&normal), &*windows);
            if let Cow::Borrowed(windows) = windows {
                prop_assert_eq!(windows, &path[..]);
            }
        }

        /// The variants never panic, have the shape of `N1` results, and are
        /// idempotent: `Nw` always, `N∞` whenever its rounds decoded everything
        /// (a path with more than four levels of encoding may need more).
        #[test]
        fn variants_never_panic_and_are_idempotent(
            path in prop_oneof![any_path(), prop::collection::vec(any::<u8>(), 0..300)],
        ) {
            let decoded = normalize_path_decoded(&path);
            prop_assert!(is_normal_shape(&decoded), "{:?} -> {:?}", path, decoded);
            if is_fully_decoded(&decode_fully(&path).unwrap_or_else(|| path.clone())) {
                prop_assert_eq!(&*normalize_path_decoded(&decoded), &*decoded);
            }
            let windows = normalize_path_windows(&path);
            prop_assert!(is_normal_shape(&windows), "{:?} -> {:?}", path, windows);
            prop_assert_eq!(&*normalize_path_windows(&windows), &*windows);
        }

        #[test]
        fn match_route_never_panics(
            path in prop::collection::vec(any::<u8>(), 0..300),
            routes in route_table(),
        ) {
            let _ = match_route(&path, &routes);
        }

        #[test]
        fn match_route_matches_reference(path in any_path(), routes in route_table()) {
            prop_assert_eq!(match_route(&path, &routes), reference_match_route(&path, &routes));
        }

        /// The variants only add matches to `ratelimit` and `challenge` routes:
        /// compared with matching on `N1` alone, a path matches the same route, or
        /// an earlier `ratelimit` or `challenge` route; it never matches a `pass`
        /// route that `N1` alone would not give it.
        #[test]
        fn variants_only_widen_protect_routes(path in any_path(), routes in route_table()) {
            let all = match_route(&path, &routes);
            let n1 = match_route_n1(&path, &routes);
            let rank = |m: RouteMatch| m.index().unwrap_or(usize::MAX);
            prop_assert!(
                all == n1
                    || (all.index().is_some()
                        && all.action() != ActionKind::Pass
                        && rank(all) < rank(n1)),
                "{:?}: {:?} with the variants, {:?} with N1 alone",
                path,
                all,
                n1
            );
        }

        /// The safety argument of PROTOCOL.md §7.6: whatever the route table, a
        /// path that matches a `pass` route is the exact raw spelling of its prefix
        /// and not suspicious, and a suspicious path never matches one.
        #[test]
        fn pass_matches_are_exact_and_never_suspicious(
            path in any_path(),
            routes in route_table(),
        ) {
            if let RouteMatch::Route { index, action: ActionKind::Pass } = match_route(&path, &routes) {
                prop_assert!(!is_suspicious_path(&path), "{:?}", path);
                prop_assert!(path.starts_with(routes[index].prefix.as_bytes()));
            }
            if is_suspicious_path(&path) {
                prop_assert!(match_route(&path, &routes).action() != ActionKind::Pass);
            }
        }

        /// A `pass` match ends at a segment boundary: unless the prefix ends with
        /// `/`, the path either ends right after it or continues with `/`. The tables
        /// and paths use plain bytes, which are not suspicious, and each path starts
        /// with one of the prefixes of the table, so that `pass` matches, and longer
        /// names after a `pass` prefix, are common.
        #[test]
        fn pass_matches_end_at_a_segment_boundary(
            routes in plain_route_table(),
            pick in any::<prop::sample::Index>(),
            tail in prop::collection::vec(prop::sample::select(b"/ab-.;".to_vec()), 0..5),
        ) {
            let start = match routes.len() {
                0 => &b""[..],
                len => routes[pick.index(len)].prefix.as_bytes(),
            };
            let path = [start, &tail].concat();
            if let RouteMatch::Route { index, action: ActionKind::Pass } = match_route(&path, &routes) {
                let prefix = routes[index].prefix.as_bytes();
                prop_assert!(path.starts_with(prefix));
                prop_assert!(
                    prefix.ends_with(b"/") || matches!(path.get(prefix.len()), None | Some(b'/')),
                    "{:?} matched the pass prefix {:?}",
                    path,
                    routes[index].prefix
                );
            }
        }

        /// Normalization only widens `ratelimit` and `challenge` routes: a path that
        /// the strict `pass` rule puts under a prefix in normal form (such as
        /// `/api/`) is under it after normalization too, so a `ratelimit` or
        /// `challenge` route with that prefix matches it.
        #[test]
        fn strict_matches_stay_under_the_prefix(
            prefix in "/([a-z0-9_~-][a-z0-9._~-]{0,2}/?){0,3}",
            tail in path_bytes(),
        ) {
            prop_assert!(is_plainly_normal(prefix.as_bytes()), "{:?}", prefix);
            let path = [prefix.as_bytes(), &tail].concat();
            if !is_suspicious_path(&path) {
                prop_assert!(
                    normalize_path(&path).starts_with(prefix.as_bytes()),
                    "{:?} -> {:?}",
                    path,
                    normalize_path(&path)
                );
                let routes = [route(&prefix, ratelimit())];
                prop_assert_eq!(
                    match_route(&path, &routes),
                    RouteMatch::Route { index: 0, action: ActionKind::RateLimit }
                );
            }
        }

        /// What makes the configuration rule against `pass` routes under an
        /// earlier `ratelimit` or `challenge` route sound: a path that starts with a
        /// valid `pass` prefix and is not suspicious has an `N1` that starts with
        /// the prefix's `N1`, so a route matching `N1(prefix)` matches it too.
        #[test]
        fn paths_under_a_pass_prefix_normalize_under_it(
            prefix in pass_prefix(),
            tail in any_path(),
        ) {
            // A suspicious prefix is not a valid `pass` prefix (about one in fifteen
            // here, too many to reject with `prop_assume!` at high case counts).
            let path = [&prefix[..], &tail].concat();
            if !is_suspicious_path(&prefix) && !is_suspicious_path(&path) {
                let normal = normalize_path(&path);
                prop_assert!(
                    normal.starts_with(&normalize_path(&prefix)),
                    "{:?} -> {:?}",
                    path,
                    normal
                );
            }
        }

        /// What makes the configuration rule against `pass` routes under an
        /// earlier `ratelimit` or `challenge` route sound: if such a route matches a
        /// valid `pass` prefix itself, read as a path, it matches every path that the
        /// `pass` route would match, so the `pass` route is dead.
        #[test]
        fn routes_that_match_a_pass_prefix_match_every_path_under_it(
            front in prop::sample::select(vec![&b""[..], b"/index.php", b"/a"]),
            prefix in pass_prefix(),
            cut in any::<prop::sample::Index>(),
            slash in any::<bool>(),
            strip in prop::sample::select(vec![vec![], vec!["/index.php"], vec!["/a"]]),
            tail in prop::collection::vec(
                prop::sample::select(vec!["/", "a", "B", ".", ";", "%2e", "%20", "%3a", "::$x", "~"]),
                0..5,
            ),
        ) {
            let prefix = [front, &prefix[..]].concat();
            // The protecting prefix: a start of the pass prefix, at times with `/`.
            let mut protecting = prefix[..1 + cut.index(prefix.len())].to_vec();
            if slash {
                protecting.push(b'/');
            }
            let route = Route::new(String::from_utf8(protecting).unwrap(), challenge())
                .with_strip_prefixes(&strip);
            if is_suspicious_path(&prefix) || !lies_under(&prefix, &route) {
                return Ok(());
            }
            let tail = tail.concat();
            for path in [
                prefix.clone(),
                [&prefix[..], b"/", tail.as_bytes()].concat(),
                [&prefix[..], tail.as_bytes()].concat(),
            ] {
                if is_segment_prefix(&prefix, &path) && !is_suspicious_path(&path) {
                    prop_assert!(
                        lies_under(&path, &route),
                        "{:?} matches {:?} but not {:?}",
                        route.prefix,
                        String::from_utf8_lossy(&prefix),
                        String::from_utf8_lossy(&path)
                    );
                }
            }
        }

        #[test]
        fn loopback_host_matches_reference(host in host_bytes()) {
            prop_assert_eq!(is_loopback_host(Some(&host)), reference_is_loopback(Some(&host)));
        }

        #[test]
        fn wants_html_matches_reference(
            mode in prop::option::of(host_bytes()),
            accept in prop::collection::vec(
                prop::sample::select(vec![
                    b"text/html".to_vec(),
                    b"TEXT/HTML;q=0.1".to_vec(),
                    b"text/htm".to_vec(),
                    b"*/*".to_vec(),
                    b"application/json".to_vec(),
                ]),
                0..3,
            ),
        ) {
            let lines: Vec<&[u8]> = accept.iter().map(Vec::as_slice).collect();
            prop_assert_eq!(
                wants_html(mode.as_deref(), &lines),
                reference_wants_html(mode.as_deref(), &accept)
            );
        }

        #[test]
        fn decide_is_total(
            allowlisted in any::<bool>(),
            route in route_match(),
            level in any::<u8>(),
            bits in any::<u8>(),
            token in token_status(),
            navigation in any::<bool>(),
        ) {
            let f = Facts {
                allowlisted,
                route,
                requirement: Requirement { level, bits },
                token,
                navigation,
            };
            prop_assert_eq!(decide(&f), reference_decide(&f));
        }
    }
}
