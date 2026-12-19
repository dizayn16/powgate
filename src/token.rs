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

use crate::clientip::ClientContext;
use crate::config::Secret;

// Crates the Phase 2 implementation of this module needs; delete these lines once
// they are used for real (they only silence cargo's `unused_dependencies` lint).
use base64 as _;
use hmac as _;
use sha2 as _;
use subtle as _;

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

/// The key id used by v0.1.
pub const DEFAULT_KID: &str = "k1";

/// A key id: 1 to 8 characters from `[a-z0-9]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Kid(String);

impl Kid {
    /// Validates `s` against `^[a-z0-9]{1,8}$`.
    pub fn new(s: &str) -> Option<Kid> {
        let _ = s;
        todo!("Phase 2")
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
/// v0.1 knows exactly one key; tokens with another kid are rejected with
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
    let _ = (key, exp, bits, ctx);
    todo!("Phase 2")
}

/// Rate-limit id of a token: `mac[0..8]` read as a big-endian `u64`.
pub fn token_id(mac: &[u8; MAC_LEN]) -> u64 {
    let _ = mac;
    todo!("Phase 2")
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
    let _ = (key, exp, bits, ctx);
    todo!("Phase 2")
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
    let _ = (key, value, ctx, now);
    todo!("Phase 2")
}

/// The values of all cookies named `cookie_name` in the given `Cookie` field lines,
/// in order of appearance (PROTOCOL.md §6.4).
///
/// Each line is split on `;`; each piece is trimmed of SP/HTAB; a piece is a
/// cookie named `cookie_name` iff it starts with `cookie_name` followed by `=`
/// (exact, case-sensitive). The value is everything after that `=`.
pub fn cookie_values<'a>(cookie_headers: &[&'a [u8]], cookie_name: &str) -> Vec<&'a [u8]> {
    let _ = (cookie_headers, cookie_name);
    todo!("Phase 2")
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
    let _ = (key, cookie_headers, cookie_name, ctx, now);
    todo!("Phase 2")
}

/// The `Set-Cookie` value for a freshly issued token (PROTOCOL.md §6.5):
///
/// ```text
/// <name>=<token>; Path=/; Max-Age=<max_age>; HttpOnly; SameSite=Lax
/// ```
///
/// followed by `; Secure` when `secure` is true (effective scheme is https).
pub fn set_cookie_header(cookie_name: &str, token: &str, max_age: u64, secure: bool) -> String {
    let _ = (cookie_name, token, max_age, secure);
    todo!("Phase 2")
}

/// The `Cookie` value to forward upstream, with every cookie named `cookie_name`
/// removed (PROTOCOL.md §7.8).
///
/// All lines are split on `;`, pieces are trimmed of SP/HTAB, empty pieces are
/// dropped, pieces that are cookies named `cookie_name` (same test as
/// [`cookie_values`]) are dropped, and the rest are joined with `"; "` in their
/// original order. Returns `None` if nothing remains (the header is then omitted).
pub fn strip_cookie(cookie_headers: &[&[u8]], cookie_name: &str) -> Option<Vec<u8>> {
    let _ = (cookie_headers, cookie_name);
    todo!("Phase 2")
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
}
