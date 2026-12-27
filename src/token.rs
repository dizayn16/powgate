//! Cookie tokens (PROTOCOL.md §6): `v1.<kid>.<exp>.<bits>.<mac>`.
//!
//! A token proves that the holder solved a challenge of `bits` total difficulty
//! for one [`ClientContext`] (host, IP block, User-Agent digest). The context is
//! covered by the MAC but not written into the token.
//!
//! The rules are pinned by the `token`, `token_verification_cases`,
//! `cookie_header_cases` and `strip_cookie_cases` entries of
//! `docs/vectors/vectors.json`.
//!
//! Security requirements for the implementation:
//! * The MAC comparison must be constant-time (`subtle::ConstantTimeEq` or
//!   `hmac::Mac::verify_truncated_left`).
//! * Parsing untrusted cookie bytes must never panic, allocate without bound or
//!   accept non-canonical spellings (see the grammar on [`verify`]).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::Mac as _;
use subtle::ConstantTimeEq as _;

use crate::clientip::{ClientContext, trim_sp_htab};
use crate::config::Secret;

/// Domain-separation label of the token MAC input (followed by one `0x00` byte).
pub const LABEL: &[u8] = b"powgate-tok-v1";

/// Length of the (truncated) token MAC in bytes.
pub const MAC_LEN: usize = 16;

/// Longest well-formed token: `v1` + `.` + 8 (kid) + `.` + 20 (exp) + `.` + 3 (bits)
/// + `.` + 22 (mac).
pub const MAX_TOKEN_LEN: usize = 59;

/// At most this many cookies with the configured name are verified per request;
/// further ones are ignored.
pub const MAX_COOKIES_CHECKED: usize = 8;

/// The key id of the only key.
pub const DEFAULT_KID: &str = "k1";

/// A key id: 1 to 8 characters from `[a-z0-9]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Kid(String);

impl Kid {
    /// Validates `s` against `^[a-z0-9]{1,8}$`.
    pub fn new(s: &str) -> Option<Kid> {
        is_kid(s.as_bytes()).then(|| Kid(s.to_owned()))
    }

    /// The key id as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for Kid {
    /// [`DEFAULT_KID`].
    fn default() -> Self {
        Kid(DEFAULT_KID.to_owned())
    }
}

/// The key that issues and verifies tokens: a key id plus the shared secret.
/// powgate knows exactly one key; tokens with another kid are rejected with
/// [`TokenError::UnknownKid`].
#[derive(Clone, Debug)]
pub struct TokenKey {
    /// Key id written into issued tokens.
    pub kid: Kid,
    /// HMAC secret.
    pub secret: Secret,
}

/// A token whose MAC is valid and which has not expired.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedToken {
    /// Expiry, unix seconds. The token is valid while `now < exp`.
    pub exp: u64,
    /// Total difficulty of the challenge that was solved for this token.
    pub bits: u8,
    /// Rate-limit id: the first 8 MAC bytes as a big-endian `u64` ([`token_id`]).
    pub id: u64,
}

/// What the cookies of a request amount to (see [`evaluate`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenStatus {
    /// No cookie with the configured name.
    Missing,
    /// Only malformed, wrongly keyed or badly signed tokens.
    Invalid,
    /// At least one authentic token, but all authentic ones have expired.
    Expired,
    /// The best valid token (highest `bits`; first one on ties).
    Valid(VerifiedToken),
}

/// Why [`verify`] rejected a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum TokenError {
    /// Does not match the token grammar.
    #[error("malformed token")]
    Malformed,
    /// Well-formed, but signed with a key id this server does not have.
    #[error("unknown key id")]
    UnknownKid,
    /// Well-formed, but the MAC does not match this request's context.
    #[error("bad token MAC")]
    BadMac,
    /// Authentic, but `now >= exp`.
    #[error("token expired")]
    Expired,
}

/// Token MAC (PROTOCOL.md §6.2): the first 16 bytes of
/// `HMAC-SHA256(secret, "powgate-tok-v1" ‖ 0x00 ‖ lp(kid) ‖ u64be(exp) ‖ u8(bits) ‖
/// lp(host) ‖ lp(ipblock) ‖ ua_digest)`.
pub fn compute_mac(key: &TokenKey, exp: u64, bits: u8, ctx: &ClientContext) -> [u8; MAC_LEN] {
    let kid = key.kid.as_str().as_bytes();
    // A `Kid` holds 1 to 8 bytes, so the length always fits; the fallback only
    // exists to avoid a panic path.
    let kid_len = u16::try_from(kid.len()).unwrap_or(u16::MAX);
    let mut mac = key.secret.hmac();
    mac.update(LABEL);
    mac.update(&[0]);
    mac.update(&kid_len.to_be_bytes());
    mac.update(kid);
    mac.update(&exp.to_be_bytes());
    mac.update(&[bits]);
    ctx.write(&mut |part| mac.update(part));
    let full: [u8; 32] = mac.finalize().into_bytes().into();
    let mut truncated = [0u8; MAC_LEN];
    for (out, byte) in truncated.iter_mut().zip(full) {
        *out = byte;
    }
    truncated
}

/// Rate-limit id of a token: `mac[0..8]` read as a big-endian `u64`.
pub fn token_id(mac: &[u8; MAC_LEN]) -> u64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *mac;
    u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

/// Token expiry for a solved challenge: `challenge_ts + cookie_ttl_secs`
/// (saturating). Deriving `exp` from the challenge timestamp, not from the time of
/// verification, makes re-submitting the same solution yield the same token
/// (PROTOCOL.md §5.5).
pub fn expiry(challenge_ts: u64, cookie_ttl_secs: u64) -> u64 {
    challenge_ts.saturating_add(cookie_ttl_secs)
}

/// `Max-Age` for a token issued at `now`: `exp - now` (saturating).
pub fn max_age(exp: u64, now: u64) -> u64 {
    exp.saturating_sub(now)
}

/// Issues a token: `v1.<kid>.<exp>.<bits>.<base64url(mac)>`, with `exp` and `bits`
/// in canonical decimal.
pub fn issue(key: &TokenKey, exp: u64, bits: u8, ctx: &ClientContext) -> String {
    let mac = compute_mac(key, exp, bits, ctx);
    let mut token = format!("v1.{}.{exp}.{bits}.", key.kid.as_str());
    URL_SAFE_NO_PAD.encode_string(mac, &mut token);
    token
}

/// Verifies one cookie value (PROTOCOL.md §6.3).
///
/// Grammar (anything else is [`TokenError::Malformed`]; no trimming):
///
/// ```text
/// token = "v1" "." kid "." exp "." bits "." mac      ; at most 59 bytes
/// kid   = 1*8( %x61-7A / %x30-39 )                    ; [a-z0-9]
/// exp   = "0" / ( %x31-39 *19DIGIT )                  ; value <= u64::MAX
/// bits  = "0" / ( %x31-39 *2DIGIT )                   ; value <= 255
/// mac   = 22( ALPHA / DIGIT / "-" / "_" )             ; canonical base64url, 16 bytes
/// ```
///
/// Then, in this order: kid must equal `key.kid` ([`TokenError::UnknownKid`]); the
/// MAC is recomputed for `ctx` and compared in constant time
/// ([`TokenError::BadMac`]); `now >= exp` gives [`TokenError::Expired`].
pub fn verify(
    key: &TokenKey,
    value: &[u8],
    ctx: &ClientContext,
    now: u64,
) -> Result<VerifiedToken, TokenError> {
    // Everything up to the kid check is cheap; the MAC is computed only for a
    // well-formed token with a known kid.
    let token = ParsedToken::parse(value).ok_or(TokenError::Malformed)?;
    if token.kid != key.kid.as_str().as_bytes() {
        return Err(TokenError::UnknownKid);
    }
    let expected = compute_mac(key, token.exp, token.bits, ctx);
    if !bool::from(expected.as_slice().ct_eq(token.mac.as_slice())) {
        return Err(TokenError::BadMac);
    }
    if now >= token.exp {
        return Err(TokenError::Expired);
    }
    Ok(VerifiedToken {
        exp: token.exp,
        bits: token.bits,
        id: token_id(&token.mac),
    })
}

/// The fields of a token that matches the grammar of [`verify`].
struct ParsedToken<'a> {
    kid: &'a [u8],
    exp: u64,
    bits: u8,
    mac: [u8; MAC_LEN],
}

impl<'a> ParsedToken<'a> {
    /// Checks the complete grammar (PROTOCOL.md §6.1); `None` means malformed.
    fn parse(value: &'a [u8]) -> Option<ParsedToken<'a>> {
        if value.len() > MAX_TOKEN_LEN {
            return None;
        }
        let mut parts = value.strip_prefix(b"v1.")?.split(|&b| b == b'.');
        let (kid, exp, bits, mac) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() || !is_kid(kid) {
            return None;
        }
        Some(ParsedToken {
            kid,
            exp: parse_canonical_decimal(exp)?,
            bits: u8::try_from(parse_canonical_decimal(bits)?).ok()?,
            mac: decode_b64url(mac)?,
        })
    }
}

/// Whether `bytes` is a key id: 1 to 8 bytes from `[a-z0-9]`.
fn is_kid(bytes: &[u8]) -> bool {
    (1..=8).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Parses a canonical decimal integer (PROTOCOL.md §2.4): ASCII digits only, no
/// sign, no leading zero unless the value is `0`, at most `u64::MAX`.
///
/// Unlike `str::parse`, a leading `+` is rejected.
pub(crate) fn parse_canonical_decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with(b"0")) {
        return None;
    }
    digits.iter().try_fold(0u64, |acc, &b| {
        // `to_digit(10)` only accepts the ASCII digits `0`-`9`.
        let digit = char::from(b).to_digit(10)?;
        acc.checked_mul(10)?.checked_add(u64::from(digit))
    })
}

/// Decodes canonical unpadded base64url (PROTOCOL.md §2.3) of exactly `N` bytes.
///
/// Rejects any other length, characters outside the URL-safe alphabet (including
/// `=`, `+`, `/` and whitespace) and non-zero unused bits in the last character.
pub(crate) fn decode_b64url<const N: usize>(encoded: &[u8]) -> Option<[u8; N]> {
    // Unpadded length of N bytes: ceil(4N / 3) characters (16 -> 22, 32 -> 43).
    if encoded.len() != N.checked_mul(4)?.div_ceil(3) {
        return None;
    }
    let mut out = [0u8; N];
    // The engine rejects padding and non-canonical trailing bits
    // (`decode_allow_trailing_bits` is false in its `NO_PAD` configuration).
    match URL_SAFE_NO_PAD.decode_slice(encoded, &mut out) {
        Ok(len) if len == N => Some(out),
        _ => None,
    }
}

/// The value of `piece` if it is a cookie named `name` (`<name>=<value>`).
fn cookie_value<'a>(piece: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    piece.strip_prefix(name)?.strip_prefix(b"=")
}

/// Every piece of the `Cookie` field lines (split on `;`), trimmed of SP/HTAB.
fn cookie_pieces<'a>(cookie_headers: &[&'a [u8]]) -> impl Iterator<Item = &'a [u8]> {
    cookie_headers
        .iter()
        .copied()
        .flat_map(|line| line.split(|&b| b == b';'))
        .map(trim_sp_htab)
}

/// Lazily yields what [`cookie_values`] returns.
fn named_cookie_values<'a>(
    cookie_headers: &[&'a [u8]],
    cookie_name: &str,
) -> impl Iterator<Item = &'a [u8]> {
    cookie_pieces(cookie_headers)
        .filter_map(move |piece| cookie_value(piece, cookie_name.as_bytes()))
}

/// The values of all cookies named `cookie_name` in the given `Cookie` field lines,
/// in order of appearance (PROTOCOL.md §6.4).
///
/// Each line is split on `;`; each piece is trimmed of SP/HTAB; a piece is a
/// cookie named `cookie_name` iff it starts with `cookie_name` followed by `=`
/// (exact, case-sensitive). The value is everything after that `=`.
pub fn cookie_values<'a>(cookie_headers: &[&'a [u8]], cookie_name: &str) -> Vec<&'a [u8]> {
    named_cookie_values(cookie_headers, cookie_name).collect()
}

/// Evaluates the token cookies of a request (PROTOCOL.md §6.4).
///
/// Verifies the first [`MAX_COOKIES_CHECKED`] values from [`cookie_values`].
/// Result: [`TokenStatus::Missing`] if there is none; otherwise
/// [`TokenStatus::Valid`] with the highest `bits` among valid tokens (first one on
/// ties); otherwise [`TokenStatus::Expired`] if any token failed only because it
/// expired; otherwise [`TokenStatus::Invalid`].
pub fn evaluate(
    key: &TokenKey,
    cookie_headers: &[&[u8]],
    cookie_name: &str,
    ctx: &ClientContext,
    now: u64,
) -> TokenStatus {
    let mut seen = false;
    let mut expired = false;
    let mut best: Option<VerifiedToken> = None;
    // Lazily: cookies after the first MAX_COOKIES_CHECKED are not even split off.
    for value in named_cookie_values(cookie_headers, cookie_name).take(MAX_COOKIES_CHECKED) {
        seen = true;
        match verify(key, value, ctx, now) {
            Ok(token) => {
                // Strictly greater: the first one wins on ties.
                if best.is_none_or(|b| token.bits > b.bits) {
                    best = Some(token);
                }
            }
            Err(TokenError::Expired) => expired = true,
            Err(TokenError::Malformed | TokenError::UnknownKid | TokenError::BadMac) => {}
        }
    }
    match best {
        Some(token) => TokenStatus::Valid(token),
        None if expired => TokenStatus::Expired,
        None if seen => TokenStatus::Invalid,
        None => TokenStatus::Missing,
    }
}

/// The `Set-Cookie` value for a freshly issued token (PROTOCOL.md §6.5):
///
/// ```text
/// <name>=<token>; Path=/; Max-Age=<max_age>; HttpOnly; SameSite=Lax
/// ```
///
/// followed by `; Secure` when `secure` is true (effective scheme is https).
pub fn set_cookie_header(cookie_name: &str, token: &str, max_age: u64, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{cookie_name}={token}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}")
}

/// The `Cookie` value to forward upstream, with every cookie named `cookie_name`
/// removed (PROTOCOL.md §7.8).
///
/// All lines are split on `;`, pieces are trimmed of SP/HTAB, empty pieces are
/// dropped, pieces that are cookies named `cookie_name` (same test as
/// [`cookie_values`]) are dropped, and the rest are joined with `"; "` in their
/// original order. Returns `None` if nothing remains (the header is then omitted).
pub fn strip_cookie(cookie_headers: &[&[u8]], cookie_name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for piece in cookie_pieces(cookie_headers) {
        if piece.is_empty() || cookie_value(piece, cookie_name.as_bytes()).is_some() {
            continue;
        }
        if !out.is_empty() {
            out.extend_from_slice(b"; ");
        }
        out.extend_from_slice(piece);
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_and_max_age() {
        assert_eq!(expiry(1_767_225_600, 1800), 1_767_227_400);
        assert_eq!(expiry(u64::MAX - 1, 1800), u64::MAX);
        assert_eq!(max_age(1_767_227_400, 1_767_225_607), 1793);
        assert_eq!(max_age(10, 20), 0);
    }

    #[test]
    fn default_kid() {
        assert_eq!(Kid::default().as_str(), "k1");
    }

    #[test]
    fn shared_types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<TokenKey>();
        assert_send_sync::<TokenStatus>();
    }

    use crate::clientip::IpBlock;
    use proptest::prelude::*;
    use std::net::IpAddr;

    const SECRET: &[u8] = b"token unit test secret, 32+ bytes long";
    const EXP: u64 = 1_767_227_400;
    const NOW: u64 = EXP - 1_000;

    fn key_with(kid: &str, secret: &[u8]) -> TokenKey {
        TokenKey {
            kid: Kid::new(kid).unwrap(),
            secret: Secret::from_bytes(secret.to_vec()).unwrap(),
        }
    }

    fn key() -> TokenKey {
        key_with("k1", SECRET)
    }

    fn ctx_with(host: &[u8], ip: &str, ua: Option<&[u8]>) -> ClientContext {
        let block = IpBlock::new(ip.parse::<IpAddr>().unwrap(), 24, 64);
        ClientContext::new(host, block, ua).unwrap()
    }

    fn ctx() -> ClientContext {
        ctx_with(b"example.com", "203.0.113.77", Some(b"Mozilla/5.0"))
    }

    #[test]
    fn kid_grammar() {
        for kid in ["k1", "a", "0", "abcdefgh", "z9z9z9z9"] {
            assert_eq!(
                Kid::new(kid).map(|k| k.as_str().to_owned()),
                Some(kid.to_owned())
            );
        }
        for kid in [
            "",
            "K1",
            "k-1",
            "k_1",
            "k.1",
            "abcdefghi",
            "k 1",
            " k1",
            "\u{e4}",
        ] {
            assert_eq!(Kid::new(kid), None, "{kid:?}");
        }
    }

    #[test]
    fn canonical_decimal() {
        for (text, value) in [
            ("0", 0),
            ("7", 7),
            ("255", 255),
            ("18446744073709551615", u64::MAX),
        ] {
            assert_eq!(
                parse_canonical_decimal(text.as_bytes()),
                Some(value),
                "{text}"
            );
        }
        for text in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            "-0",
            " 1",
            "1 ",
            "1e3",
            "0x1",
            "1_000",
            "\u{661}",
            "18446744073709551616",
            "99999999999999999999",
            "100000000000000000000",
        ] {
            assert_eq!(parse_canonical_decimal(text.as_bytes()), None, "{text:?}");
        }
    }

    const B64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    #[test]
    fn base64url_is_strict() {
        assert_eq!(
            decode_b64url::<16>(b"AAAAAAAAAAAAAAAAAAAAAA"),
            Some([0; 16])
        );
        assert_eq!(
            decode_b64url::<16>(b"_____________________w"),
            Some([0xff; 16])
        );
        assert_eq!(
            decode_b64url::<32>(b"__________________________________________8"),
            Some([0xff; 32])
        );
        // Only last characters whose unused bits are zero: 4 of 64 for 16 bytes
        // (`A`, `Q`, `g`, `w`) and 16 of 64 for 32 bytes.
        let accepted = |n: usize, prefix: &[u8]| {
            B64URL
                .iter()
                .filter(|&&last| {
                    let mut s = prefix.to_vec();
                    s.push(last);
                    match n {
                        16 => decode_b64url::<16>(&s).is_some(),
                        _ => decode_b64url::<32>(&s).is_some(),
                    }
                })
                .count()
        };
        assert_eq!(accepted(16, &[b'A'; 21]), 4);
        assert_eq!(accepted(32, &[b'A'; 42]), 16);
        for bad in [
            &b""[..],
            b"AAAAAAAAAAAAAAAAAAAAA",
            b"AAAAAAAAAAAAAAAAAAAAAAA",
            b"AAAAAAAAAAAAAAAAAAAAAA==",
            b"AAAAAAAAAAAAAAAAAAAA==",
            b"+AAAAAAAAAAAAAAAAAAAAA",
            b"/AAAAAAAAAAAAAAAAAAAAA",
            b" AAAAAAAAAAAAAAAAAAAAA",
            b"AAAAAAAAAAAAAAAAAAAAA\n",
            b"AAAAAAAAAA.AAAAAAAAAAA",
            b"AAAAAAAAAAAAAAAAAAAAAB",
        ] {
            assert_eq!(decode_b64url::<16>(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn token_id_is_the_big_endian_mac_prefix() {
        let mac = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        assert_eq!(token_id(&mac), 0x0102_0304_0506_0708);
    }

    #[test]
    fn issued_tokens_verify() {
        let (key, ctx) = (key(), ctx());
        let token = issue(&key, EXP, 16, &ctx);
        assert!(token.starts_with("v1.k1.1767227400.16."), "{token}");
        assert_eq!(token.len(), "v1.k1.1767227400.16.".len() + 22);
        let mac = compute_mac(&key, EXP, 16, &ctx);
        let expected = VerifiedToken {
            exp: EXP,
            bits: 16,
            id: token_id(&mac),
        };
        assert_eq!(verify(&key, token.as_bytes(), &ctx, NOW), Ok(expected));
        assert_eq!(verify(&key, token.as_bytes(), &ctx, EXP - 1), Ok(expected));
        // Same IP block, uppercase host: same context.
        let same = ctx_with(b"EXAMPLE.COM", "203.0.113.1", Some(b"Mozilla/5.0"));
        assert_eq!(verify(&key, token.as_bytes(), &same, NOW), Ok(expected));
    }

    #[test]
    fn expiry_is_checked_after_the_mac() {
        let (key, ctx) = (key(), ctx());
        let token = issue(&key, EXP, 16, &ctx);
        assert_eq!(
            verify(&key, token.as_bytes(), &ctx, EXP),
            Err(TokenError::Expired)
        );
        assert_eq!(
            verify(&key, token.as_bytes(), &ctx, u64::MAX),
            Err(TokenError::Expired)
        );
        let other = ctx_with(b"example.org", "203.0.113.77", Some(b"Mozilla/5.0"));
        assert_eq!(
            verify(&key, token.as_bytes(), &other, EXP + 5),
            Err(TokenError::BadMac)
        );
        let zero = issue(&key, 0, 0, &ctx);
        assert!(zero.starts_with("v1.k1.0.0."), "{zero}");
        assert_eq!(
            verify(&key, zero.as_bytes(), &ctx, 0),
            Err(TokenError::Expired)
        );
    }

    #[test]
    fn tokens_are_bound_to_the_context_and_key() {
        let (key, ctx) = (key(), ctx());
        let token = issue(&key, EXP, 16, &ctx);
        for other in [
            ctx_with(b"example.org", "203.0.113.77", Some(b"Mozilla/5.0")),
            ctx_with(b"example.com:8443", "203.0.113.77", Some(b"Mozilla/5.0")),
            ctx_with(b"example.com", "203.0.114.77", Some(b"Mozilla/5.0")),
            ctx_with(b"example.com", "2001:db8::1", Some(b"Mozilla/5.0")),
            ctx_with(b"example.com", "203.0.113.77", Some(b"Mozilla/5.1")),
            ctx_with(b"example.com", "203.0.113.77", None),
        ] {
            assert_eq!(
                verify(&key, token.as_bytes(), &other, NOW),
                Err(TokenError::BadMac),
                "{other:?}"
            );
        }
        let other_secret = key_with("k1", b"another secret of at least 32 bytes!");
        assert_eq!(
            verify(&other_secret, token.as_bytes(), &ctx, NOW),
            Err(TokenError::BadMac)
        );
        // A token of another key id is rejected before any MAC work.
        let k2 = issue(&key_with("k2", SECRET), EXP, 16, &ctx);
        assert_eq!(
            verify(&key, k2.as_bytes(), &ctx, NOW),
            Err(TokenError::UnknownKid)
        );
    }

    #[test]
    fn tampered_tokens_fail() {
        let (key, ctx) = (key(), ctx());
        let token = issue(&key, EXP, 16, &ctx);
        let check = |value: &str| verify(&key, value.as_bytes(), &ctx, NOW);
        assert_eq!(
            check(&token.replace(".16.", ".17.")),
            Err(TokenError::BadMac)
        );
        assert_eq!(
            check(&token.replace(".16.", ".15.")),
            Err(TokenError::BadMac)
        );
        assert_eq!(
            check(&token.replace(".1767227400.", ".1767227401.")),
            Err(TokenError::BadMac)
        );
        // Every single-character change of the MAC is rejected.
        let mac_start = token.len() - 22;
        for i in mac_start..token.len() {
            for &c in B64URL {
                let mut bytes = token.clone().into_bytes();
                if bytes[i] == c {
                    continue;
                }
                bytes[i] = c;
                let result = verify(&key, &bytes, &ctx, NOW);
                assert!(
                    matches!(result, Err(TokenError::BadMac | TokenError::Malformed)),
                    "{result:?}"
                );
            }
        }
    }

    #[test]
    fn malformed_tokens() {
        let (key, ctx) = (key(), ctx());
        let token = issue(&key, EXP, 16, &ctx);
        let mac = &token[token.len() - 22..];
        for value in [
            String::new(),
            "v1".to_owned(),
            format!("v2{}", &token[2..]),
            format!("V1{}", &token[2..]),
            token.replace("v1.k1.", "v1.K1."),
            token.replace("v1.k1.", "v1.."),
            token.replace("v1.k1.", "v1.k-1."),
            token.replace("v1.k1.", "v1.k12345678."),
            token.replace(".1767227400.", ".01767227400."),
            token.replace(".1767227400.", ".+1767227400."),
            token.replace(".1767227400.", ".-1767227400."),
            token.replace(".1767227400.", ".."),
            token.replace(".1767227400.", ".18446744073709551616."),
            token.replace(".16.", ".016."),
            token.replace(".16.", ".+16."),
            token.replace(".16.", ".256."),
            token.replace(".16.", ".1e1."),
            format!("{token}=="),
            format!("{token}."),
            format!("{token}.x"),
            token[..token.len() - 1].to_owned(),
            token.rsplit_once('.').unwrap().0.to_owned(),
            format!("{}+{}", &token[..token.len() - 22], &mac[1..]),
            format!("{}/{}", &token[..token.len() - 22], &mac[1..]),
            format!(" {token}"),
            format!("{token} "),
            format!("{token}\t"),
            format!("\"{token}\""),
            token.replace('.', ","),
        ] {
            assert_eq!(
                verify(&key, value.as_bytes(), &ctx, NOW),
                Err(TokenError::Malformed),
                "{value:?}"
            );
        }
    }

    #[test]
    fn longest_token_is_59_bytes() {
        let key = key_with("abcdefgh", SECRET);
        let ctx = ctx();
        let token = issue(&key, u64::MAX, 255, &ctx);
        assert_eq!(token.len(), MAX_TOKEN_LEN);
        let verified = verify(&key, token.as_bytes(), &ctx, NOW).unwrap();
        assert_eq!((verified.exp, verified.bits), (u64::MAX, 255));
        // Anything longer is malformed before its fields are looked at.
        let padded = format!("{token}A");
        assert_eq!(
            verify(&key, padded.as_bytes(), &ctx, NOW),
            Err(TokenError::Malformed)
        );
    }

    fn header(cookies: &[String]) -> String {
        cookies.join("; ")
    }

    fn status(lines: &[&str], ctx: &ClientContext) -> TokenStatus {
        let lines: Vec<&[u8]> = lines.iter().map(|l| l.as_bytes()).collect();
        evaluate(&key(), &lines, "powgate", ctx, NOW)
    }

    #[test]
    fn evaluate_selects_the_best_valid_token() {
        let (key, ctx) = (key(), ctx());
        let t12 = issue(&key, EXP, 12, &ctx);
        let t16 = issue(&key, EXP, 16, &ctx);
        let t16_later = issue(&key, EXP + 60, 16, &ctx);
        let expired = issue(&key, NOW, 20, &ctx);
        let foreign = issue(
            &key,
            EXP,
            20,
            &ctx_with(b"example.org", "203.0.113.77", None),
        );
        let valid = |token: &str| match verify(&key, token.as_bytes(), &ctx, NOW) {
            Ok(t) => TokenStatus::Valid(t),
            Err(e) => panic!("{e}"),
        };
        assert_eq!(status(&[], &ctx), TokenStatus::Missing);
        assert_eq!(status(&["a=1; b=2", ""], &ctx), TokenStatus::Missing);
        assert_eq!(
            status(&["Powgate=x; powgate =x; powgatex=1"], &ctx),
            TokenStatus::Missing
        );
        assert_eq!(status(&["powgate="], &ctx), TokenStatus::Invalid);
        assert_eq!(status(&["powgate=garbage"], &ctx), TokenStatus::Invalid);
        assert_eq!(
            status(&[&format!("powgate={foreign}")], &ctx),
            TokenStatus::Invalid
        );
        assert_eq!(
            status(&[&format!("powgate={expired}")], &ctx),
            TokenStatus::Expired
        );
        assert_eq!(
            status(&[&format!("powgate=garbage; powgate={expired}")], &ctx),
            TokenStatus::Expired
        );
        // Highest bits wins, the first one on ties; position and lines do not matter.
        let cookies = [
            format!("powgate={t12}"),
            format!("powgate={expired}"),
            format!("powgate={t16}"),
            format!("powgate={foreign}"),
            format!("powgate={t16_later}"),
        ];
        assert_eq!(status(&[&header(&cookies)], &ctx), valid(&t16));
        assert_eq!(
            status(&["a=1", &format!(" b=2 ;\tpowgate={t12}\t;")], &ctx),
            valid(&t12)
        );
        assert_eq!(
            status(
                &[&format!("powgate={t16_later}"), &format!("powgate={t16}")],
                &ctx
            ),
            valid(&t16_later)
        );
    }

    #[test]
    fn evaluate_checks_at_most_eight_cookies() {
        let ctx = ctx();
        let good = issue(&key(), EXP, 12, &ctx);
        let mut cookies = vec!["powgate=garbage".to_owned(); MAX_COOKIES_CHECKED - 1];
        cookies.push(format!("powgate={good}"));
        assert!(matches!(
            status(&[&header(&cookies)], &ctx),
            TokenStatus::Valid(_)
        ));
        cookies.insert(0, "powgate=garbage".to_owned());
        assert_eq!(status(&[&header(&cookies)], &ctx), TokenStatus::Invalid);
        // Other cookies do not count against the limit.
        let mut mixed: Vec<String> = (0..20).map(|i| format!("c{i}=v")).collect();
        mixed.push(format!("powgate={good}"));
        assert!(matches!(
            status(&[&header(&mixed)], &ctx),
            TokenStatus::Valid(_)
        ));
    }

    #[test]
    fn cookie_values_in_order() {
        // Pieces are trimmed, values are not: `powgate= y ` gives ` y`.
        let lines: [&[u8]; 3] = [
            b"a=1; powgate=x;powgate= y ;",
            b"",
            b"\tpowgate=z=1\t; powgate; =powgate; xpowgate=w; powgate=\r",
        ];
        assert_eq!(
            cookie_values(&lines, "powgate"),
            vec![&b"x"[..], b" y", b"z=1", b"\r"]
        );
        assert!(cookie_values(&[], "powgate").is_empty());
        assert_eq!(cookie_values(&lines, "a"), vec![&b"1"[..]]);
    }

    #[test]
    fn set_cookie_forms() {
        assert_eq!(
            set_cookie_header("powgate", "v1.k1.1.2.x", 1793, false),
            "powgate=v1.k1.1.2.x; Path=/; Max-Age=1793; HttpOnly; SameSite=Lax"
        );
        assert_eq!(
            set_cookie_header("__Host-pg", "t", 0, true),
            "__Host-pg=t; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure"
        );
    }

    #[test]
    fn strip_cookie_rules() {
        let strip = |lines: &[&str]| {
            let lines: Vec<&[u8]> = lines.iter().map(|l| l.as_bytes()).collect();
            strip_cookie(&lines, "powgate").map(|v| String::from_utf8(v).unwrap())
        };
        assert_eq!(strip(&["a=1; powgate=x; b=2"]).as_deref(), Some("a=1; b=2"));
        assert_eq!(strip(&["powgate=x", "powgate=y;powgate="]), None);
        assert_eq!(
            strip(&["a=1;b=2", "", "c=3"]).as_deref(),
            Some("a=1; b=2; c=3")
        );
        assert_eq!(strip(&[";; a=1 ;\t; "]).as_deref(), Some("a=1"));
        assert_eq!(
            strip(&["powgatex=1; xpowgate=2; Powgate=3; powgate"]).as_deref(),
            Some("powgatex=1; xpowgate=2; Powgate=3; powgate")
        );
        assert_eq!(strip(&["flag; powgate=1"]).as_deref(), Some("flag"));
        assert_eq!(
            strip(&["a=x=y; powgate=v1.k1.1.1.x"]).as_deref(),
            Some("a=x=y")
        );
        assert_eq!(strip(&["a=1\r; powgate=x"]).as_deref(), Some("a=1\r"));
        assert_eq!(strip(&[]), None);
        assert_eq!(strip(&["", " ; \t"]), None);
    }

    proptest! {
        #[test]
        fn verify_never_panics_on_arbitrary_bytes(value in prop::collection::vec(any::<u8>(), 0..80), now in any::<u64>()) {
            let result = verify(&key(), &value, &ctx(), now);
            if let Ok(token) = result {
                // Only canonical tokens can be valid.
                let reissued = issue(&key(), token.exp, token.bits, &ctx());
                prop_assert_eq!(reissued.as_bytes(), &value[..]);
            }
        }

        #[test]
        fn mutated_tokens_never_verify(exp in any::<u64>(), bits in any::<u8>(), pos in any::<prop::sample::Index>(), byte in any::<u8>()) {
            let (key, ctx) = (key(), ctx());
            let token = issue(&key, exp, bits, &ctx);
            let mut mutated = token.clone().into_bytes();
            let i = pos.index(mutated.len());
            prop_assume!(mutated[i] != byte);
            mutated[i] = byte;
            prop_assert!(verify(&key, &mutated, &ctx, 0).is_err());
            // Truncation and extension are rejected as well.
            prop_assert!(verify(&key, &token.as_bytes()[..i], &ctx, 0).is_err());
            let mut extended = token.into_bytes();
            extended.insert(i, byte);
            prop_assert!(verify(&key, &extended, &ctx, 0).is_err());
        }

        #[test]
        fn issue_verify_round_trip(
            exp in any::<u64>(),
            bits in any::<u8>(),
            now in any::<u64>(),
            host in prop::collection::vec(any::<u8>(), 0..64),
            ip in any::<[u8; 16]>(),
            ua in prop::option::of(prop::collection::vec(any::<u8>(), 0..64)),
        ) {
            let key = key();
            let block = IpBlock::new(IpAddr::from(ip), 24, 64);
            let ctx = ClientContext::new(&host, block, ua.as_deref()).unwrap();
            let token = issue(&key, exp, bits, &ctx);
            prop_assert!(token.len() <= MAX_TOKEN_LEN);
            let mac = compute_mac(&key, exp, bits, &ctx);
            let expected = if now < exp {
                Ok(VerifiedToken { exp, bits, id: token_id(&mac) })
            } else {
                Err(TokenError::Expired)
            };
            prop_assert_eq!(verify(&key, token.as_bytes(), &ctx, now), expected);
        }

        #[test]
        fn cookie_handling_never_panics(
            lines in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..96), 0..4),
            name in "[a-z]{1,8}",
        ) {
            let lines: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
            let values = cookie_values(&lines, &name);
            let status = evaluate(&key(), &lines, &name, &ctx(), NOW);
            prop_assert_eq!(values.is_empty(), status == TokenStatus::Missing);
            if let Some(rest) = strip_cookie(&lines, &name) {
                // Nothing named `name` survives, and no piece is empty.
                let rest: [&[u8]; 1] = [&rest];
                prop_assert!(cookie_values(&rest, &name).is_empty());
                prop_assert!(rest[0].split(|&b| b == b';').all(|p| !trim_sp_htab(p).is_empty()));
            }
        }
    }
}
