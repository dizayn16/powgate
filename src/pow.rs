//! Proof-of-work challenges (PROTOCOL.md §4 and §5).
//!
//! A challenge of total difficulty `bits` consists of [`K`] = 4 independent
//! puzzles. Puzzle `j` asks for a `nonce` such that
//! `SHA-256(seed ‖ u32be(j) ‖ u64be(nonce))` has at least `bits - 2` leading zero
//! bits, so the expected total work is `4 · 2^(bits-2) = 2^bits` hashes.
//!
//! The `seed` is an HMAC over the challenge parameters and the [`ClientContext`],
//! which makes challenges stateless: the server recomputes it at verification time.
//!
//! The rules are pinned by the `challenge_seed`, `puzzle_hashes`,
//! `leading_zero_bits`, `solved_challenge`, `verify_cases`,
//! `invalid_verify_bodies`, `valid_verify_bodies` and `lang_cases` entries of
//! `docs/vectors/vectors.json`.
//!
//! Security requirements for the implementation:
//! * Compare the submitted seed with the recomputed one in constant time.
//! * [`VerifyRequest::parse`] handles untrusted bytes: it must never panic and must
//!   reject everything outside the strict grammar described there.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::Mac as _;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::clientip::{ClientContext, trim_sp_htab};
use crate::config::Secret;
use crate::token::decode_b64url;

/// Domain-separation label of the seed MAC input (followed by one `0x00` byte).
pub const LABEL: &[u8] = b"powgate-chal-v1";

/// Protocol version carried as `"v"` in the challenge and verify JSON.
pub const VERSION: u8 = 1;

/// Number of puzzles per challenge.
pub const K: usize = 4;

/// Smallest accepted total difficulty (so every puzzle needs at least 6 bits).
pub const MIN_BITS: u8 = 8;

/// Largest total difficulty the protocol allows; `adaptive.max_bits` is capped here.
pub const MAX_BITS: u8 = 32;

/// Length of the random challenge component in bytes.
pub const RAND_LEN: usize = 16;

/// Length of the seed in bytes.
pub const SEED_LEN: usize = 32;

/// Length of a puzzle message: seed (32) + j (4) + nonce (8).
pub const MESSAGE_LEN: usize = 44;

/// A challenge timestamp may be at most this many seconds in the future.
pub const MAX_FUTURE_SKEW_SECS: u64 = 30;

/// Largest accepted `POST /.powgate/verify` body in bytes.
pub const MAX_VERIFY_BODY_LEN: usize = 2048;

/// Largest integer accepted for `"ts"` (2^53 - 1, exact in JavaScript numbers).
pub const MAX_JSON_INT: u64 = (1 << 53) - 1;

/// Largest `"bits"` value the verify body may carry (§5.2); the range check
/// against [`MIN_BITS`] and `adaptive.max_bits` happens in [`verify`].
const MAX_BITS_FIELD: u64 = 255;

/// Per-puzzle difficulty for a total difficulty: `bits - 2` (saturating at 0).
pub fn puzzle_bits(bits: u8) -> u8 {
    bits.saturating_sub(2)
}

/// Language of the challenge page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Lang {
    /// English (the default).
    #[default]
    En,
    /// Turkish.
    Tr,
}

impl Lang {
    /// `"en"` or `"tr"`, as used in the challenge JSON and `<html lang>`.
    pub fn as_str(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Tr => "tr",
        }
    }

    /// Picks the page language from the `Accept-Language` value (first field
    /// line): take the first comma-separated element, cut it at the first `;`, trim
    /// SP/HTAB, then cut it at the first `-`; [`Lang::Tr`] iff the rest equals `tr`
    /// ASCII-case-insensitively, else [`Lang::En`] (also when the header is absent).
    pub fn negotiate(accept_language: Option<&[u8]>) -> Lang {
        let Some(value) = accept_language else {
            return Lang::En;
        };
        let first = value.split(|&b| b == b',').next().unwrap_or_default();
        let range = trim_sp_htab(first.split(|&b| b == b';').next().unwrap_or_default());
        let primary = range.split(|&b| b == b'-').next().unwrap_or_default();
        if primary.eq_ignore_ascii_case(b"tr") {
            Lang::Tr
        } else {
            Lang::En
        }
    }
}

/// An issued challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Challenge {
    /// Issue time, unix seconds.
    pub ts: u64,
    /// Total difficulty.
    pub bits: u8,
    /// Random component.
    pub rand: [u8; RAND_LEN],
    /// HMAC seed, see [`compute_seed`].
    pub seed: [u8; SEED_LEN],
}

impl Challenge {
    /// Builds the challenge for the given parameters (deterministic):
    /// `seed = compute_seed(secret, ctx, now, bits, &rand)`, `ts = now`.
    pub fn new(
        secret: &Secret,
        ctx: &ClientContext,
        bits: u8,
        now: u64,
        rand: [u8; RAND_LEN],
    ) -> Challenge {
        Challenge {
            ts: now,
            bits,
            rand,
            seed: compute_seed(secret, ctx, now, bits, &rand),
        }
    }

    /// Like [`Challenge::new`] with `rand` drawn from the OS CSPRNG.
    pub fn generate(
        secret: &Secret,
        ctx: &ClientContext,
        bits: u8,
        now: u64,
    ) -> Result<Challenge, getrandom::Error> {
        let mut rand = [0u8; RAND_LEN];
        getrandom::fill(&mut rand)?;
        Ok(Challenge::new(secret, ctx, bits, now, rand))
    }

    /// The JSON embedded in the challenge page (PROTOCOL.md §4.5), exactly:
    ///
    /// ```text
    /// {"v":1,"ts":<ts>,"bits":<bits>,"k":4,"rand":"<b64url>","seed":"<b64url>","lang":"<en|tr>"}
    /// ```
    ///
    /// No whitespace; integers in canonical decimal. The output contains only
    /// characters that are safe inside `<script type="application/json">`.
    pub fn to_json(&self, lang: Lang) -> String {
        format!(
            r#"{{"v":{VERSION},"ts":{},"bits":{},"k":{K},"rand":"{}","seed":"{}","lang":"{}"}}"#,
            self.ts,
            self.bits,
            URL_SAFE_NO_PAD.encode(self.rand),
            URL_SAFE_NO_PAD.encode(self.seed),
            lang.as_str()
        )
    }
}

/// Seed derivation (PROTOCOL.md §4.2):
/// `HMAC-SHA256(secret, "powgate-chal-v1" ‖ 0x00 ‖ u64be(ts) ‖ u8(bits) ‖ rand ‖
/// lp(host) ‖ lp(ipblock) ‖ ua_digest)`.
pub fn compute_seed(
    secret: &Secret,
    ctx: &ClientContext,
    ts: u64,
    bits: u8,
    rand: &[u8; RAND_LEN],
) -> [u8; SEED_LEN] {
    let mut mac = secret.hmac();
    mac.update(LABEL);
    mac.update(&[0]);
    mac.update(&ts.to_be_bytes());
    mac.update(&[bits]);
    mac.update(rand);
    ctx.write(&mut |part| mac.update(part));
    mac.finalize().into_bytes().into()
}

/// The puzzle indices `j`, in order.
const PUZZLES: [u32; K] = [0, 1, 2, 3];

/// The 44-byte puzzle message `seed ‖ u32be(j) ‖ u64be(nonce)`.
pub fn puzzle_message(seed: &[u8; SEED_LEN], j: u32, nonce: u64) -> [u8; MESSAGE_LEN] {
    let j = j.to_be_bytes();
    let nonce = nonce.to_be_bytes();
    let mut message = [0u8; MESSAGE_LEN];
    // 32 + 4 + 8 bytes fill the message exactly.
    let parts = seed.iter().chain(&j).chain(&nonce);
    for (out, byte) in message.iter_mut().zip(parts) {
        *out = *byte;
    }
    message
}

/// `SHA-256(puzzle_message(seed, j, nonce))`.
pub fn puzzle_hash(seed: &[u8; SEED_LEN], j: u32, nonce: u64) -> [u8; 32] {
    Sha256::digest(puzzle_message(seed, j, nonce)).into()
}

/// Number of leading zero bits of a digest read as a big-endian bit string: bit 0
/// is the most significant bit (`0x80`) of byte 0. Range 0..=256.
pub fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut zeros = 0u32;
    for byte in hash {
        // `leading_zeros` of a zero byte is 8.
        zeros = zeros.saturating_add(byte.leading_zeros());
        if *byte != 0 {
            break;
        }
    }
    zeros
}

/// Reference solver for one puzzle: the smallest `nonce` (counting up from 0) with
/// `leading_zero_bits(puzzle_hash(seed, j, nonce)) >= difficulty`.
///
/// Meant for tests and tooling; it runs on the calling thread. Expect about
/// `2^difficulty` hashes. Should no nonce qualify (practically impossible below
/// 64 bits), the result is `u64::MAX`.
pub fn solve_puzzle(seed: &[u8; SEED_LEN], j: u32, difficulty: u8) -> u64 {
    (0..=u64::MAX)
        .find(|&nonce| leading_zero_bits(&puzzle_hash(seed, j, nonce)) >= u32::from(difficulty))
        .unwrap_or(u64::MAX)
}

/// Reference solver: `[solve_puzzle(seed, j, puzzle_bits(bits)) for j in 0..4]`.
/// Returns the same nonces as `docs/vectors/vectors.json` (`solved_challenge`).
pub fn solve(seed: &[u8; SEED_LEN], bits: u8) -> [u64; K] {
    PUZZLES.map(|j| solve_puzzle(seed, j, puzzle_bits(bits)))
}

/// A parsed `POST /.powgate/verify` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyRequest {
    /// Challenge timestamp (`0..=MAX_JSON_INT`).
    pub ts: u64,
    /// Challenge total difficulty as submitted.
    pub bits: u8,
    /// Challenge random component.
    pub rand: [u8; RAND_LEN],
    /// Challenge seed as submitted.
    pub seed: [u8; SEED_LEN],
    /// One nonce per puzzle, in puzzle order.
    pub nonces: [u64; K],
}

impl VerifyRequest {
    /// Strict parser for the verify body (PROTOCOL.md §5.2). Every violation is
    /// [`VerifyError::BadRequest`]:
    ///
    /// * at most [`MAX_VERIFY_BODY_LEN`] bytes of UTF-8 JSON (no BOM), one object,
    ///   nothing but JSON whitespace after it;
    /// * exactly the keys `v`, `ts`, `bits`, `rand`, `seed`, `nonces`, each once,
    ///   in any order;
    /// * `v`: the integer 1; `ts`: integer in `0..=MAX_JSON_INT`; `bits`: integer in
    ///   `0..=255` (no fraction, exponent or sign);
    /// * `rand` / `seed`: strings of exactly 22 / 43 canonical unpadded base64url
    ///   characters (16 / 32 bytes);
    /// * `nonces`: array of exactly 4 strings, each exactly 16 characters of
    ///   `[0-9a-f]`, read as a big-endian `u64`.
    pub fn parse(body: &[u8]) -> Result<VerifyRequest, VerifyError> {
        const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";
        if body.len() > MAX_VERIFY_BODY_LEN || body.starts_with(UTF8_BOM) {
            return Err(VerifyError::BadRequest);
        }
        let text = std::str::from_utf8(body).map_err(|_| VerifyError::BadRequest)?;
        // `from_str` accepts JSON whitespace around the value and nothing else.
        serde_json::from_str::<VerifyBody>(text)
            .map(|body| body.0)
            .map_err(|_| VerifyError::BadRequest)
    }

    /// Canonical body for this request (key order `v, ts, bits, rand, seed, nonces`,
    /// no whitespace), as produced by the reference client and the test vectors.
    pub fn to_json(&self) -> String {
        let [n0, n1, n2, n3] = self.nonces;
        format!(
            r#"{{"v":{VERSION},"ts":{},"bits":{},"rand":"{}","seed":"{}","nonces":["{n0:016x}","{n1:016x}","{n2:016x}","{n3:016x}"]}}"#,
            self.ts,
            self.bits,
            URL_SAFE_NO_PAD.encode(self.rand),
            URL_SAFE_NO_PAD.encode(self.seed),
        )
    }
}

/// Deserializes the verify body: an object with exactly the six keys of
/// PROTOCOL.md §5.2, each once. Only `serde_json` drives it.
struct VerifyBody(VerifyRequest);

impl<'de> Deserialize<'de> for VerifyBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<VerifyBody, D::Error> {
        deserializer.deserialize_map(VerifyBodyVisitor)
    }
}

struct VerifyBodyVisitor;

impl<'de> Visitor<'de> for VerifyBodyVisitor {
    type Value = VerifyBody;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a verify object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<VerifyBody, A::Error> {
        let mut v = None;
        let mut ts = None;
        let mut bits = None;
        let mut rand = None;
        let mut seed = None;
        let mut nonces = None;
        // The key is checked before its value is parsed, so an unknown or repeated
        // key fails without looking at the value. `v` is read as an integer in 0..=1
        // and compared with VERSION below.
        while let Some(key) = map.next_key::<BodyKey>()? {
            match key {
                BodyKey::V if v.is_none() => v = Some(map.next_value::<JsonInt<1>>()?.0),
                BodyKey::Ts if ts.is_none() => {
                    ts = Some(map.next_value::<JsonInt<MAX_JSON_INT>>()?.0);
                }
                BodyKey::Bits if bits.is_none() => {
                    bits = Some(map.next_value::<JsonInt<MAX_BITS_FIELD>>()?.0);
                }
                BodyKey::Rand if rand.is_none() => {
                    rand = Some(map.next_value::<Base64<RAND_LEN>>()?.0);
                }
                BodyKey::Seed if seed.is_none() => {
                    seed = Some(map.next_value::<Base64<SEED_LEN>>()?.0);
                }
                BodyKey::Nonces if nonces.is_none() => {
                    nonces = Some(map.next_value::<Nonces>()?.0);
                }
                _ => return Err(de::Error::custom("duplicate key")),
            }
        }
        let missing = || <A::Error as de::Error>::custom("missing key");
        if v.ok_or_else(missing)? != u64::from(VERSION) {
            return Err(de::Error::custom("unsupported version"));
        }
        let bits = bits.ok_or_else(missing)?;
        Ok(VerifyBody(VerifyRequest {
            ts: ts.ok_or_else(missing)?,
            // JsonInt<MAX_BITS_FIELD> already limits `bits` to 0..=255.
            bits: u8::try_from(bits).map_err(|_| de::Error::custom("bits out of range"))?,
            rand: rand.ok_or_else(missing)?,
            seed: seed.ok_or_else(missing)?,
            nonces: nonces.ok_or_else(missing)?,
        }))
    }
}

/// The keys of the verify object; any other key is an error.
enum BodyKey {
    V,
    Ts,
    Bits,
    Rand,
    Seed,
    Nonces,
}

impl<'de> Deserialize<'de> for BodyKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<BodyKey, D::Error> {
        deserializer.deserialize_identifier(BodyKeyVisitor)
    }
}

struct BodyKeyVisitor;

impl Visitor<'_> for BodyKeyVisitor {
    type Value = BodyKey;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("one of the keys v, ts, bits, rand, seed, nonces")
    }

    // Also receives keys written with JSON escapes, after unescaping.
    fn visit_str<E: de::Error>(self, key: &str) -> Result<BodyKey, E> {
        match key {
            "v" => Ok(BodyKey::V),
            "ts" => Ok(BodyKey::Ts),
            "bits" => Ok(BodyKey::Bits),
            "rand" => Ok(BodyKey::Rand),
            "seed" => Ok(BodyKey::Seed),
            "nonces" => Ok(BodyKey::Nonces),
            _ => Err(E::custom("unknown key")),
        }
    }
}

/// A JSON integer in `0..=MAX`: no fraction, exponent or sign. `serde_json` reports
/// such a number through `visit_u64` only; `-0`, `1.0` and `1e3` arrive through
/// `visit_f64` (and negative integers through `visit_i64`), which are rejected.
struct JsonInt<const MAX: u64>(u64);

impl<'de, const MAX: u64> Deserialize<'de> for JsonInt<MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<JsonInt<MAX>, D::Error> {
        deserializer.deserialize_u64(JsonIntVisitor::<MAX>)
    }
}

struct JsonIntVisitor<const MAX: u64>;

impl<const MAX: u64> Visitor<'_> for JsonIntVisitor<MAX> {
    type Value = JsonInt<MAX>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an integer from 0 to {MAX}")
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<JsonInt<MAX>, E> {
        if value <= MAX {
            Ok(JsonInt(value))
        } else {
            Err(E::custom("integer out of range"))
        }
    }
}

/// A JSON string holding canonical unpadded base64url of exactly `N` bytes (§2.3).
struct Base64<const N: usize>([u8; N]);

impl<'de, const N: usize> Deserialize<'de> for Base64<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Base64<N>, D::Error> {
        deserializer.deserialize_str(Base64Visitor::<N>)
    }
}

struct Base64Visitor<const N: usize>;

impl<const N: usize> Visitor<'_> for Base64Visitor<N> {
    type Value = Base64<N>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unpadded base64url of {N} bytes")
    }

    // Also receives strings written with JSON escapes, after unescaping.
    fn visit_str<E: de::Error>(self, value: &str) -> Result<Base64<N>, E> {
        decode_b64url(value.as_bytes())
            .map(Base64)
            .ok_or_else(|| E::custom("invalid base64url"))
    }
}

/// A JSON string of exactly 16 lowercase hex digits, read as a big-endian `u64`
/// (§2.5).
struct Nonce(u64);

/// Parses exactly 16 characters of `[0-9a-f]`. Unlike `u64::from_str_radix`, a
/// leading `+` and uppercase digits are rejected.
fn parse_nonce(hex: &[u8]) -> Option<u64> {
    if hex.len() != 16 {
        return None;
    }
    hex.iter().try_fold(0u64, |acc, &b| {
        if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return None;
        }
        let digit = char::from(b).to_digit(16)?;
        acc.checked_mul(16)?.checked_add(u64::from(digit))
    })
}

impl<'de> Deserialize<'de> for Nonce {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Nonce, D::Error> {
        deserializer.deserialize_str(NonceVisitor)
    }
}

struct NonceVisitor;

impl Visitor<'_> for NonceVisitor {
    type Value = Nonce;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("16 lowercase hex digits")
    }

    // Also receives strings written with JSON escapes, after unescaping.
    fn visit_str<E: de::Error>(self, value: &str) -> Result<Nonce, E> {
        parse_nonce(value.as_bytes())
            .map(Nonce)
            .ok_or_else(|| E::custom("invalid nonce"))
    }
}

/// A JSON array of exactly [`K`] nonces.
struct Nonces([u64; K]);

impl<'de> Deserialize<'de> for Nonces {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Nonces, D::Error> {
        deserializer.deserialize_seq(NoncesVisitor)
    }
}

struct NoncesVisitor;

impl<'de> Visitor<'de> for NoncesVisitor {
    type Value = Nonces;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an array of {K} nonces")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Nonces, A::Error> {
        let mut nonces = [0u64; K];
        for slot in &mut nonces {
            let Some(Nonce(nonce)) = seq.next_element()? else {
                return Err(de::Error::custom("too few nonces"));
            };
            *slot = nonce;
        }
        if seq.next_element::<Nonce>()?.is_some() {
            return Err(de::Error::custom("too many nonces"));
        }
        Ok(Nonces(nonces))
    }
}

/// Whether a `Content-Type` value is acceptable for the verify endpoint: the media
/// type (the part before the first `;`, trimmed of SP/HTAB) equals
/// `application/json` ASCII-case-insensitively. `None` (header absent) is not.
pub fn is_json_content_type(content_type: Option<&[u8]>) -> bool {
    content_type.is_some_and(|value| {
        let media_type = value.split(|&b| b == b';').next().unwrap_or_default();
        trim_sp_htab(media_type).eq_ignore_ascii_case(b"application/json")
    })
}

/// Server-side limits for [`verify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyParams {
    /// Challenge lifetime in seconds (`challenge.ttl`).
    pub challenge_ttl: u64,
    /// Largest accepted total difficulty (`adaptive.max_bits`).
    pub max_bits: u8,
}

/// A successfully verified challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Solved {
    /// Challenge timestamp; the token expires at `ts + cookie.ttl`.
    pub ts: u64,
    /// Total difficulty that was solved; becomes the token's `bits`.
    pub bits: u8,
}

/// Verifies a parsed request for the requesting client's context
/// (PROTOCOL.md §5.3). Checks, in this order:
///
/// 1. freshness: [`VerifyError::Expired`] unless
///    `ts <= now + MAX_FUTURE_SKEW_SECS` and `now - ts <= challenge_ttl`
///    (no overflow: use saturating or checked arithmetic);
/// 2. seed: recompute [`compute_seed`] from `ctx` and the submitted `ts`, `bits`,
///    `rand`, compare in constant time with the submitted seed
///    ([`VerifyError::ContextMismatch`]);
/// 3. difficulty range: [`VerifyError::Expired`] unless
///    `MIN_BITS <= bits <= max_bits` (the challenge is authentic but no longer
///    acceptable under the current configuration);
/// 4. every puzzle `j`: `leading_zero_bits(puzzle_hash(seed, j, nonces[j])) >=
///    puzzle_bits(bits)` ([`VerifyError::InvalidSolution`]).
pub fn verify(
    secret: &Secret,
    ctx: &ClientContext,
    req: &VerifyRequest,
    now: u64,
    params: &VerifyParams,
) -> Result<Solved, VerifyError> {
    // 1. Freshness. Saturating: `now + 30` and `now - ts` cannot overflow, and a
    //    `ts` in the future gives `now - ts = 0`, which is within the TTL.
    if req.ts > now.saturating_add(MAX_FUTURE_SKEW_SECS)
        || now.saturating_sub(req.ts) > params.challenge_ttl
    {
        return Err(VerifyError::Expired);
    }
    // 2. Authenticity for this client context (the only MAC of this function).
    let expected = compute_seed(secret, ctx, req.ts, req.bits, &req.rand);
    if !bool::from(expected.as_slice().ct_eq(req.seed.as_slice())) {
        return Err(VerifyError::ContextMismatch);
    }
    // 3. Only an authentic `bits` is judged against the current configuration.
    if !(MIN_BITS..=params.max_bits).contains(&req.bits) {
        return Err(VerifyError::Expired);
    }
    // 4. The four puzzles.
    let difficulty = u32::from(puzzle_bits(req.bits));
    let solved = PUZZLES
        .into_iter()
        .zip(req.nonces)
        .all(|(j, nonce)| leading_zero_bits(&puzzle_hash(&req.seed, j, nonce)) >= difficulty);
    if !solved {
        return Err(VerifyError::InvalidSolution);
    }
    Ok(Solved {
        ts: req.ts,
        bits: req.bits,
    })
}

/// Verify endpoint errors and their wire representation (PROTOCOL.md §5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum VerifyError {
    /// Malformed request (`400`, `{"error":"bad_request"}`).
    #[error("bad request")]
    BadRequest,
    /// Challenge too old, from the future, or no longer acceptable (`403`, `expired`).
    #[error("challenge expired")]
    Expired,
    /// Seed does not match this client's context (`403`, `context_mismatch`).
    #[error("challenge does not match the client context")]
    ContextMismatch,
    /// At least one nonce does not meet the difficulty (`403`, `invalid_solution`).
    #[error("invalid solution")]
    InvalidSolution,
}

impl VerifyError {
    /// The `"error"` value of the JSON response body.
    pub fn code(self) -> &'static str {
        match self {
            VerifyError::BadRequest => "bad_request",
            VerifyError::Expired => "expired",
            VerifyError::ContextMismatch => "context_mismatch",
            VerifyError::InvalidSolution => "invalid_solution",
        }
    }

    /// The HTTP status code of the response.
    pub fn http_status(self) -> u16 {
        match self {
            VerifyError::BadRequest => 400,
            VerifyError::Expired | VerifyError::ContextMismatch | VerifyError::InvalidSolution => {
                403
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_wire_mapping() {
        let all = [
            (VerifyError::BadRequest, "bad_request", 400),
            (VerifyError::Expired, "expired", 403),
            (VerifyError::ContextMismatch, "context_mismatch", 403),
            (VerifyError::InvalidSolution, "invalid_solution", 403),
        ];
        for (e, code, status) in all {
            assert_eq!(e.code(), code);
            assert_eq!(e.http_status(), status);
        }
    }

    #[test]
    fn puzzle_bits_is_bits_minus_two() {
        assert_eq!(puzzle_bits(12), 10);
        assert_eq!(puzzle_bits(MIN_BITS), 6);
        assert_eq!(puzzle_bits(1), 0);
        assert_eq!(MAX_JSON_INT, 9_007_199_254_740_991);
        assert_eq!(MESSAGE_LEN, SEED_LEN + 4 + 8);
    }

    #[test]
    fn lang_strings() {
        assert_eq!(Lang::default(), Lang::En);
        assert_eq!(Lang::En.as_str(), "en");
        assert_eq!(Lang::Tr.as_str(), "tr");
    }

    use crate::clientip::IpBlock;
    use proptest::prelude::*;
    use std::net::IpAddr;

    const SECRET: &[u8] = b"pow unit test secret, at least 32 bytes";
    const TS: u64 = 1_767_225_600;
    const RAND: [u8; RAND_LEN] = [7; RAND_LEN];
    const PARAMS: VerifyParams = VerifyParams {
        challenge_ttl: 300,
        max_bits: 22,
    };

    fn secret() -> Secret {
        Secret::from_bytes(SECRET.to_vec()).unwrap()
    }

    fn ctx_with(host: &[u8], ip: &str, ua: Option<&[u8]>) -> ClientContext {
        let block = IpBlock::new(ip.parse::<IpAddr>().unwrap(), 24, 64);
        ClientContext::new(host, block, ua).unwrap()
    }

    fn ctx() -> ClientContext {
        ctx_with(b"example.com", "203.0.113.77", Some(b"Mozilla/5.0"))
    }

    /// A solved challenge of `bits` for the default context.
    fn solved(bits: u8) -> VerifyRequest {
        let challenge = Challenge::new(&secret(), &ctx(), bits, TS, RAND);
        VerifyRequest {
            ts: challenge.ts,
            bits: challenge.bits,
            rand: challenge.rand,
            seed: challenge.seed,
            nonces: solve(&challenge.seed, bits),
        }
    }

    fn check(req: &VerifyRequest, ctx: &ClientContext, now: u64) -> Result<Solved, VerifyError> {
        verify(&secret(), ctx, req, now, &PARAMS)
    }

    #[test]
    fn language_negotiation() {
        for (value, lang) in [
            (None, Lang::En),
            (Some(""), Lang::En),
            (Some("tr"), Lang::Tr),
            (Some("TR"), Lang::Tr),
            (Some("tr-TR,en;q=0.5"), Lang::Tr),
            (Some(" \ttr ;q=1"), Lang::Tr),
            (Some("tr;q=0"), Lang::Tr),
            (Some("tr-"), Lang::Tr),
            (Some("en, tr"), Lang::En),
            (Some(",tr"), Lang::En),
            (Some("-tr"), Lang::En),
            (Some("trk"), Lang::En),
            (Some("tr -TR"), Lang::En),
            (Some("tr\r"), Lang::En),
            (Some("*"), Lang::En),
        ] {
            assert_eq!(Lang::negotiate(value.map(str::as_bytes)), lang, "{value:?}");
        }
    }

    #[test]
    fn json_content_type() {
        for (value, ok) in [
            (Some("application/json"), true),
            (Some("APPLICATION/JSON"), true),
            (Some("application/json;"), true),
            (Some("\tapplication/json\t; charset=utf-8"), true),
            (Some("application/json ;x=y;z"), true),
            (Some("application/json\r"), false),
            (Some("application/ json"), false),
            (Some("application/json,text/plain"), false),
            (Some("application/jsonp"), false),
            (Some("text/json"), false),
            (Some(";application/json"), false),
            (Some(""), false),
            (None, false),
        ] {
            assert_eq!(
                is_json_content_type(value.map(str::as_bytes)),
                ok,
                "{value:?}"
            );
        }
    }

    #[test]
    fn puzzle_message_layout() {
        let seed: [u8; SEED_LEN] = std::array::from_fn(|i| i as u8);
        let message = puzzle_message(&seed, 0x0102_0304, 0x1122_3344_5566_7788);
        assert_eq!(message[..32], seed);
        assert_eq!(message[32..36], [1, 2, 3, 4]);
        assert_eq!(
            message[36..],
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
        );
        let expected: [u8; 32] = Sha256::digest(message).into();
        assert_eq!(
            puzzle_hash(&seed, 0x0102_0304, 0x1122_3344_5566_7788),
            expected
        );
    }

    #[test]
    fn leading_zero_bits_of_every_position() {
        assert_eq!(leading_zero_bits(&[0; 32]), 256);
        for bit in 0..256usize {
            let mut hash = [0u8; 32];
            hash[bit / 8] = 0x80 >> (bit % 8);
            assert_eq!(leading_zero_bits(&hash), bit as u32, "bit {bit}");
            // Bits after the first set bit do not matter.
            for byte in &mut hash[bit / 8 + 1..] {
                *byte = 0xff;
            }
            assert_eq!(leading_zero_bits(&hash), bit as u32, "bit {bit}");
        }
    }

    #[test]
    fn solver_returns_the_smallest_nonce() {
        let seed = [42u8; SEED_LEN];
        assert_eq!(solve_puzzle(&seed, 0, 0), 0);
        for difficulty in [1u8, 4, 8] {
            for j in PUZZLES {
                let nonce = solve_puzzle(&seed, j, difficulty);
                assert!(leading_zero_bits(&puzzle_hash(&seed, j, nonce)) >= difficulty.into());
                for smaller in 0..nonce {
                    assert!(leading_zero_bits(&puzzle_hash(&seed, j, smaller)) < difficulty.into());
                }
            }
        }
        let nonces = solve(&seed, 10);
        for (j, nonce) in PUZZLES.into_iter().zip(nonces) {
            assert_eq!(nonce, solve_puzzle(&seed, j, puzzle_bits(10)));
        }
    }

    #[test]
    fn challenges() {
        let (secret, ctx) = (secret(), ctx());
        let challenge = Challenge::new(&secret, &ctx, 16, TS, RAND);
        assert_eq!(challenge.ts, TS);
        assert_eq!(challenge.bits, 16);
        assert_eq!(challenge.rand, RAND);
        assert_eq!(challenge.seed, compute_seed(&secret, &ctx, TS, 16, &RAND));
        let json = challenge.to_json(Lang::Tr);
        assert!(
            json.starts_with(
                r#"{"v":1,"ts":1767225600,"bits":16,"k":4,"rand":"BwcHBwcHBwcHBwcHBwcHBw","seed":""#
            ),
            "{json}"
        );
        assert!(json.ends_with(r#"","lang":"tr"}"#), "{json}");
        assert!(
            json.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-\":,{}".contains(&b)),
            "{json}"
        );
        let a = Challenge::generate(&secret, &ctx, 16, TS).unwrap();
        let b = Challenge::generate(&secret, &ctx, 16, TS).unwrap();
        assert_ne!(a.rand, b.rand);
        assert_eq!(a.seed, compute_seed(&secret, &ctx, TS, 16, &a.rand));
        // Every input of the seed matters.
        let seeds = [
            compute_seed(&secret, &ctx, TS, 16, &RAND),
            compute_seed(&secret, &ctx, TS + 1, 16, &RAND),
            compute_seed(&secret, &ctx, TS, 17, &RAND),
            compute_seed(&secret, &ctx, TS, 16, &[8; RAND_LEN]),
            compute_seed(
                &secret,
                &ctx_with(b"example.org", "203.0.113.77", Some(b"Mozilla/5.0")),
                TS,
                16,
                &RAND,
            ),
            compute_seed(
                &secret,
                &ctx_with(b"example.com", "203.0.114.77", Some(b"Mozilla/5.0")),
                TS,
                16,
                &RAND,
            ),
            compute_seed(
                &secret,
                &ctx_with(b"example.com", "203.0.113.77", None),
                TS,
                16,
                &RAND,
            ),
            compute_seed(
                &Secret::from_bytes(vec![1; 32]).unwrap(),
                &ctx,
                TS,
                16,
                &RAND,
            ),
        ];
        for (i, a) in seeds.iter().enumerate() {
            for b in &seeds[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn verify_accepts_a_solution_until_the_ttl() {
        let req = solved(12);
        let ok = Ok(Solved { ts: TS, bits: 12 });
        assert_eq!(check(&req, &ctx(), TS), ok);
        assert_eq!(check(&req, &ctx(), TS + 300), ok);
        assert_eq!(check(&req, &ctx(), TS - 30), ok);
        assert_eq!(check(&req, &ctx(), TS + 301), Err(VerifyError::Expired));
        assert_eq!(check(&req, &ctx(), TS - 31), Err(VerifyError::Expired));
        assert_eq!(check(&req, &ctx(), u64::MAX), Err(VerifyError::Expired));
        assert_eq!(check(&req, &ctx(), 0), Err(VerifyError::Expired));
        // Same IP block and uppercase host form the same context.
        let same = ctx_with(b"EXAMPLE.com", "203.0.113.200", Some(b"Mozilla/5.0"));
        assert_eq!(check(&req, &same, TS), ok);
    }

    #[test]
    fn freshness_arithmetic_saturates() {
        let mut req = solved(12);
        for (ts, now) in [
            (0, u64::MAX),
            (u64::MAX, 0),
            (u64::MAX, u64::MAX),
            (MAX_JSON_INT, 0),
        ] {
            req.ts = ts;
            let result = check(&req, &ctx(), now);
            // Fresh only when both clocks agree; then the seed no longer matches.
            assert!(
                matches!(
                    result,
                    Err(VerifyError::Expired | VerifyError::ContextMismatch)
                ),
                "{ts} {now}: {result:?}"
            );
        }
    }

    #[test]
    fn verify_rejects_other_contexts_and_tampering() {
        let req = solved(12);
        for other in [
            ctx_with(b"example.org", "203.0.113.77", Some(b"Mozilla/5.0")),
            ctx_with(b"example.com:8443", "203.0.113.77", Some(b"Mozilla/5.0")),
            ctx_with(b"example.com", "203.0.114.77", Some(b"Mozilla/5.0")),
            ctx_with(b"example.com", "203.0.113.77", Some(b"Mozilla/5.1")),
            ctx_with(b"example.com", "203.0.113.77", None),
        ] {
            assert_eq!(check(&req, &other, TS), Err(VerifyError::ContextMismatch));
        }
        let tampered = [
            VerifyRequest { ts: TS + 1, ..req },
            VerifyRequest { bits: 13, ..req },
            VerifyRequest { bits: 30, ..req },
            VerifyRequest {
                rand: [8; RAND_LEN],
                ..req
            },
            VerifyRequest {
                seed: [0; SEED_LEN],
                ..req
            },
        ];
        for t in tampered {
            assert_eq!(
                check(&t, &ctx(), TS),
                Err(VerifyError::ContextMismatch),
                "{t:?}"
            );
        }
        // Another secret makes every seed foreign.
        let other = Secret::from_bytes(vec![1; 32]).unwrap();
        assert_eq!(
            verify(&other, &ctx(), &req, TS, &PARAMS),
            Err(VerifyError::ContextMismatch)
        );
        // Expiry is checked first, before any MAC work.
        let other_host = ctx_with(b"example.org", "203.0.113.77", Some(b"Mozilla/5.0"));
        assert_eq!(
            check(&req, &other_host, TS + 301),
            Err(VerifyError::Expired)
        );
    }

    #[test]
    fn every_bit_of_the_seed_counts() {
        let req = solved(8);
        for bit in 0..8 * SEED_LEN {
            let mut tampered = req;
            tampered.seed[bit / 8] ^= 1 << (bit % 8);
            // Not `InvalidSolution`, which the puzzles would make of a seed that passes.
            assert_eq!(
                check(&tampered, &ctx(), TS),
                Err(VerifyError::ContextMismatch),
                "bit {bit}"
            );
        }
    }

    #[test]
    fn authentic_bits_outside_the_range_count_as_expired() {
        let (secret, ctx) = (secret(), ctx());
        for bits in [0u8, 6, 7, 23, 32, 255] {
            let seed = compute_seed(&secret, &ctx, TS, bits, &RAND);
            let req = VerifyRequest {
                ts: TS,
                bits,
                rand: RAND,
                seed,
                nonces: [0; K],
            };
            assert_eq!(
                check(&req, &ctx, TS),
                Err(VerifyError::Expired),
                "bits {bits}"
            );
        }
        // The bounds themselves are accepted.
        assert_eq!(
            check(&solved(MIN_BITS), &ctx, TS),
            Ok(Solved {
                ts: TS,
                bits: MIN_BITS
            })
        );
        let low_max = VerifyParams {
            challenge_ttl: 300,
            max_bits: 12,
        };
        assert_eq!(
            verify(&secret, &ctx, &solved(12), TS, &low_max),
            Ok(Solved { ts: TS, bits: 12 })
        );
        assert_eq!(
            verify(&secret, &ctx, &solved(13), TS, &low_max),
            Err(VerifyError::Expired)
        );
    }

    #[test]
    fn insufficient_work_is_an_invalid_solution() {
        let req = solved(12);
        let d = u32::from(puzzle_bits(12));
        for j in 0..K {
            // The next nonce after the solution that misses the difficulty.
            let mut nonces = req.nonces;
            let index = u32::try_from(j).unwrap();
            nonces[j] = (req.nonces[j] + 1..)
                .find(|&n| leading_zero_bits(&puzzle_hash(&req.seed, index, n)) < d)
                .unwrap();
            let bad = VerifyRequest { nonces, ..req };
            assert_eq!(
                check(&bad, &ctx(), TS),
                Err(VerifyError::InvalidSolution),
                "puzzle {j}"
            );
        }
        // A nonce that meets d - 1 bits but not d.
        let mut nonces = req.nonces;
        nonces[0] = (0..)
            .find(|&n| leading_zero_bits(&puzzle_hash(&req.seed, 0, n)) == d - 1)
            .unwrap();
        let almost = VerifyRequest { nonces, ..req };
        assert_eq!(
            check(&almost, &ctx(), TS),
            Err(VerifyError::InvalidSolution)
        );
        // Each nonce belongs to its puzzle index.
        let [n0, n1, n2, n3] = req.nonces;
        let swapped = VerifyRequest {
            nonces: [n1, n0, n2, n3],
            ..req
        };
        assert_eq!(
            check(&swapped, &ctx(), TS),
            Err(VerifyError::InvalidSolution)
        );
        // The context is checked before the solution.
        let other_host = ctx_with(b"example.org", "203.0.113.77", Some(b"Mozilla/5.0"));
        assert_eq!(
            check(&swapped, &other_host, TS),
            Err(VerifyError::ContextMismatch)
        );
    }

    const RAND_B64: &str = "BwcHBwcHBwcHBwcHBwcHBw";
    const SEED_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const NONCES: &str =
        r#"["0000000000000000","0000000000000001","00000000000000ff","ffffffffffffffff"]"#;

    /// A body with the given raw JSON values.
    fn body(v: &str, ts: &str, bits: &str, rand: &str, seed: &str, nonces: &str) -> String {
        format!(
            r#"{{"v":{v},"ts":{ts},"bits":{bits},"rand":{rand},"seed":{seed},"nonces":{nonces}}}"#
        )
    }

    fn good_body() -> String {
        body(
            "1",
            "1767225600",
            "12",
            &format!("\"{RAND_B64}\""),
            &format!("\"{SEED_B64}\""),
            NONCES,
        )
    }

    fn good_request() -> VerifyRequest {
        VerifyRequest {
            ts: TS,
            bits: 12,
            rand: RAND,
            seed: [0; SEED_LEN],
            nonces: [0, 1, 0xff, u64::MAX],
        }
    }

    fn parses(text: &str) -> Result<VerifyRequest, VerifyError> {
        VerifyRequest::parse(text.as_bytes())
    }

    #[test]
    fn verify_body_round_trip() {
        assert_eq!(parses(&good_body()), Ok(good_request()));
        assert_eq!(good_request().to_json(), good_body());
        // JSON escapes decode to the same values, as in any JSON parser.
        let escaped = good_body()
            .replacen("\"v\"", "\"\\u0076\"", 1)
            .replacen(RAND_B64, "Bwc\\u0048BwcHBwcHBwcHBwcHBw", 1)
            .replacen("00000000000000ff", "00000000000000\\u0066f", 1);
        assert_eq!(parses(&escaped), Ok(good_request()));
        // JSON whitespace around and inside the object.
        let spaced = format!(
            " \t\r\n{}\n\r\t ",
            good_body().replace(',', " ,\n\t").replace(':', "\r: ")
        );
        assert_eq!(parses(&spaced), Ok(good_request()));
        // Integer bounds.
        let edge = body(
            "1",
            "9007199254740991",
            "255",
            &format!("\"{RAND_B64}\""),
            &format!("\"{SEED_B64}\""),
            NONCES,
        );
        let req = parses(&edge).unwrap();
        assert_eq!((req.ts, req.bits), (MAX_JSON_INT, 255));
        let zero = body(
            "1",
            "0",
            "0",
            &format!("\"{RAND_B64}\""),
            &format!("\"{SEED_B64}\""),
            NONCES,
        );
        assert_eq!(parses(&zero).map(|r| (r.ts, r.bits)), Ok((0, 0)));
    }

    #[test]
    fn verify_body_size_limit() {
        let good = good_body();
        let padding = MAX_VERIFY_BODY_LEN - good.len();
        let exact = format!("{good}{}", " ".repeat(padding));
        assert_eq!(exact.len(), MAX_VERIFY_BODY_LEN);
        assert_eq!(parses(&exact), Ok(good_request()));
        assert_eq!(parses(&format!("{exact} ")), Err(VerifyError::BadRequest));
    }

    #[test]
    fn verify_body_rejections() {
        let r = format!("\"{RAND_B64}\"");
        let s = format!("\"{SEED_B64}\"");
        let good = good_body();
        let with_nonces = |nonces: &str| body("1", "1767225600", "12", &r, &s, nonces);
        let bad_bodies = [
            String::new(),
            " ".to_owned(),
            "{}".to_owned(),
            "null".to_owned(),
            "[]".to_owned(),
            format!("[{good}]"),
            format!("\"{good}\""),
            format!("{good}x"),
            format!("{good}{good}"),
            format!("{good},"),
            format!("\u{feff}{good}"),
            format!(" \u{feff}{good}"),
            format!("\u{c}{good}"),
            format!("\u{a0}{good}"),
            format!("{good}// comment"),
            good.replacen('{', "{'v':1,", 1),
            good.replacen("}", ",}", 1),
            good.replacen("\"nonces\"", "\"k\":4,\"nonces\"", 1),
            good.replacen("\"nonces\"", "\"v\":1,\"nonces\"", 1),
            good.replacen("\"nonces\"", "\"\\u0076\":1,\"nonces\"", 1),
            good.replacen("\"v\":1,", "", 1),
            good.replacen("\"v\"", "\"V\"", 1),
            good.replacen("\"v\"", "\"v \"", 1),
            // v
            body("0", "1767225600", "12", &r, &s, NONCES),
            body("2", "1767225600", "12", &r, &s, NONCES),
            body("\"1\"", "1767225600", "12", &r, &s, NONCES),
            body("1.0", "1767225600", "12", &r, &s, NONCES),
            body("true", "1767225600", "12", &r, &s, NONCES),
            body("null", "1767225600", "12", &r, &s, NONCES),
            body("-1", "1767225600", "12", &r, &s, NONCES),
            // ts
            body("1", "-0", "12", &r, &s, NONCES),
            body("1", "-1", "12", &r, &s, NONCES),
            body("1", "+1", "12", &r, &s, NONCES),
            body("1", "01767225600", "12", &r, &s, NONCES),
            body("1", "1767225600.0", "12", &r, &s, NONCES),
            body("1", "1.7672256e9", "12", &r, &s, NONCES),
            body("1", "1767225600e0", "12", &r, &s, NONCES),
            body("1", "9007199254740992", "12", &r, &s, NONCES),
            body("1", "18446744073709551616", "12", &r, &s, NONCES),
            body("1", "NaN", "12", &r, &s, NONCES),
            body("1", "Infinity", "12", &r, &s, NONCES),
            body("1", "\"1767225600\"", "12", &r, &s, NONCES),
            body("1", "null", "12", &r, &s, NONCES),
            body("1", "[1767225600]", "12", &r, &s, NONCES),
            // bits
            body("1", "1767225600", "-0", &r, &s, NONCES),
            body("1", "1767225600", "256", &r, &s, NONCES),
            body("1", "1767225600", "-12", &r, &s, NONCES),
            body("1", "1767225600", "12.0", &r, &s, NONCES),
            body("1", "1767225600", "1.2e1", &r, &s, NONCES),
            body("1", "1767225600", "true", &r, &s, NONCES),
            // rand and seed
            body(
                "1",
                "1767225600",
                "12",
                &format!("\"{RAND_B64}==\""),
                &s,
                NONCES,
            ),
            body(
                "1",
                "1767225600",
                "12",
                &format!("\"{}\"", &RAND_B64[1..]),
                &s,
                NONCES,
            ),
            body(
                "1",
                "1767225600",
                "12",
                &format!("\"{RAND_B64}A\""),
                &s,
                NONCES,
            ),
            body(
                "1",
                "1767225600",
                "12",
                &format!("\"{}x\"", &RAND_B64[..21]),
                &s,
                NONCES,
            ),
            body(
                "1",
                "1767225600",
                "12",
                &format!("\"+{}\"", &RAND_B64[1..]),
                &s,
                NONCES,
            ),
            body(
                "1",
                "1767225600",
                "12",
                &format!("\" {}\"", &RAND_B64[1..]),
                &s,
                NONCES,
            ),
            body("1", "1767225600", "12", "null", &s, NONCES),
            body("1", "1767225600", "12", "7", &s, NONCES),
            body(
                "1",
                "1767225600",
                "12",
                &r,
                &format!("\"{}\"", &SEED_B64[1..]),
                NONCES,
            ),
            body(
                "1",
                "1767225600",
                "12",
                &r,
                &format!("\"{}B\"", &SEED_B64[..42]),
                NONCES,
            ),
            body("1", "1767225600", "12", &r, &r, NONCES),
            body("1", "1767225600", "12", &s, &s, NONCES),
            // nonces
            with_nonces("[]"),
            with_nonces("null"),
            with_nonces(r#"{"0":"0000000000000000"}"#),
            with_nonces(r#""0000000000000000""#),
            with_nonces(r#"["0000000000000000","0000000000000000","0000000000000000"]"#),
            with_nonces(
                r#"["0000000000000000","0000000000000000","0000000000000000","0000000000000000","0000000000000000"]"#,
            ),
            with_nonces(
                r#"["0000000000000000","0000000000000000","0000000000000000","0000000000000000",]"#,
            ),
            with_nonces(
                r#"["00000000000000AB","0000000000000000","0000000000000000","0000000000000000"]"#,
            ),
            with_nonces(
                r#"["+000000000000084","0000000000000000","0000000000000000","0000000000000000"]"#,
            ),
            with_nonces(
                r#"["-000000000000084","0000000000000000","0000000000000000","0000000000000000"]"#,
            ),
            with_nonces(
                r#"["0x00000000000084","0000000000000000","0000000000000000","0000000000000000"]"#,
            ),
            with_nonces(
                r#"[" 000000000000084","0000000000000000","0000000000000000","0000000000000000"]"#,
            ),
            with_nonces(
                r#"["000000000000084","0000000000000000","0000000000000000","0000000000000000"]"#,
            ),
            with_nonces(
                r#"["00000000000000084","0000000000000000","0000000000000000","0000000000000000"]"#,
            ),
            with_nonces(
                r#"["000000000000008g","0000000000000000","0000000000000000","0000000000000000"]"#,
            ),
            with_nonces(r#"[132,"0000000000000000","0000000000000000","0000000000000000"]"#),
            with_nonces(r#"[null,"0000000000000000","0000000000000000","0000000000000000"]"#),
            with_nonces(
                r#"[["0000000000000000"],"0000000000000000","0000000000000000","0000000000000000"]"#,
            ),
        ];
        for bad in bad_bodies {
            assert_eq!(parses(&bad), Err(VerifyError::BadRequest), "{bad:?}");
        }
        // Invalid UTF-8 anywhere is rejected, even in whitespace.
        let mut bytes = good.clone().into_bytes();
        bytes.push(0xff);
        assert_eq!(VerifyRequest::parse(&bytes), Err(VerifyError::BadRequest));
        let mut bytes = good.into_bytes();
        bytes.insert(0, 0xc3);
        assert_eq!(VerifyRequest::parse(&bytes), Err(VerifyError::BadRequest));
    }

    #[test]
    fn deeply_nested_values_are_rejected_without_recursion() {
        let deep = format!("{}{}", "[".repeat(1000), "]".repeat(1000));
        let r = format!("\"{RAND_B64}\"");
        let s = format!("\"{SEED_B64}\"");
        for candidate in [
            body("1", &deep, "12", &r, &s, NONCES),
            body(&deep, "1767225600", "12", &r, &s, NONCES),
            body("1", "1767225600", "12", &r, &s, &deep),
            format!("{{\"x\":{deep}}}"),
        ] {
            assert_eq!(parses(&candidate), Err(VerifyError::BadRequest));
        }
    }

    fn arb_request() -> impl Strategy<Value = VerifyRequest> {
        (
            0..=MAX_JSON_INT,
            any::<u8>(),
            any::<[u8; RAND_LEN]>(),
            any::<[u8; SEED_LEN]>(),
            any::<[u64; K]>(),
        )
            .prop_map(|(ts, bits, rand, seed, nonces)| VerifyRequest {
                ts,
                bits,
                rand,
                seed,
                nonces,
            })
    }

    proptest! {
        #[test]
        fn parse_never_panics(body in prop::collection::vec(any::<u8>(), 0..300)) {
            let _ = VerifyRequest::parse(&body);
        }

        #[test]
        fn parse_never_panics_on_mutated_bodies(pos in any::<prop::sample::Index>(), byte in any::<u8>(), cut in any::<bool>()) {
            let mut body = good_body().into_bytes();
            let i = pos.index(body.len());
            if cut {
                body.truncate(i);
            } else {
                body[i] = byte;
            }
            if let Ok(req) = VerifyRequest::parse(&body) {
                // Whatever parses survives a canonical round trip.
                prop_assert_eq!(VerifyRequest::parse(req.to_json().as_bytes()), Ok(req));
            }
        }

        #[test]
        fn to_json_round_trips(req in arb_request()) {
            let json = req.to_json();
            prop_assert!(json.len() <= MAX_VERIFY_BODY_LEN);
            prop_assert_eq!(VerifyRequest::parse(json.as_bytes()), Ok(req));
        }

        #[test]
        fn verify_never_panics(req in arb_request(), ts in any::<u64>(), now in any::<u64>(), ttl in any::<u64>(), max_bits in any::<u8>()) {
            let req = VerifyRequest { ts, ..req };
            let params = VerifyParams { challenge_ttl: ttl, max_bits };
            let result = verify(&secret(), &ctx(), &req, now, &params);
            // A random seed is never authentic.
            prop_assert!(matches!(result, Err(VerifyError::Expired | VerifyError::ContextMismatch)));
        }

        #[test]
        fn header_helpers_never_panic(value in prop::collection::vec(any::<u8>(), 0..64)) {
            let _ = Lang::negotiate(Some(&value));
            let _ = is_json_content_type(Some(&value));
        }
    }
}
