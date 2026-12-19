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

use crate::clientip::ClientContext;
use crate::config::Secret;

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
        let _ = accept_language;
        todo!("Phase 2")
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
        let _ = (secret, ctx, bits, now, rand);
        todo!("Phase 2")
    }

    /// Like [`Challenge::new`] with `rand` drawn from the OS CSPRNG.
    pub fn generate(
        secret: &Secret,
        ctx: &ClientContext,
        bits: u8,
        now: u64,
    ) -> Result<Challenge, getrandom::Error> {
        let _ = (secret, ctx, bits, now);
        todo!("Phase 2")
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
        let _ = lang;
        todo!("Phase 2")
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
    let _ = (secret, ctx, ts, bits, rand);
    todo!("Phase 2")
}

/// The 44-byte puzzle message `seed ‖ u32be(j) ‖ u64be(nonce)`.
pub fn puzzle_message(seed: &[u8; SEED_LEN], j: u32, nonce: u64) -> [u8; MESSAGE_LEN] {
    let _ = (seed, j, nonce);
    todo!("Phase 2")
}

/// `SHA-256(puzzle_message(seed, j, nonce))`.
pub fn puzzle_hash(seed: &[u8; SEED_LEN], j: u32, nonce: u64) -> [u8; 32] {
    let _ = (seed, j, nonce);
    todo!("Phase 2")
}

/// Number of leading zero bits of a digest read as a big-endian bit string: bit 0
/// is the most significant bit (`0x80`) of byte 0. Range 0..=256.
pub fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let _ = hash;
    todo!("Phase 2")
}

/// Reference solver for one puzzle: the smallest `nonce` (counting up from 0) with
/// `leading_zero_bits(puzzle_hash(seed, j, nonce)) >= difficulty`.
///
/// Meant for tests and tooling; it runs on the calling thread.
pub fn solve_puzzle(seed: &[u8; SEED_LEN], j: u32, difficulty: u8) -> u64 {
    let _ = (seed, j, difficulty);
    todo!("Phase 2")
}

/// Reference solver: `[solve_puzzle(seed, j, puzzle_bits(bits)) for j in 0..4]`.
/// Returns the same nonces as `docs/vectors/vectors.json` (`solved_challenge`).
pub fn solve(seed: &[u8; SEED_LEN], bits: u8) -> [u64; K] {
    let _ = (seed, bits);
    todo!("Phase 2")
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
        let _ = body;
        todo!("Phase 2")
    }

    /// Canonical body for this request (key order `v, ts, bits, rand, seed, nonces`,
    /// no whitespace), as produced by the reference client and the test vectors.
    pub fn to_json(&self) -> String {
        todo!("Phase 2")
    }
}

/// Whether a `Content-Type` value is acceptable for the verify endpoint: the media
/// type (the part before the first `;`, trimmed of SP/HTAB) equals
/// `application/json` ASCII-case-insensitively. `None` (header absent) is not.
pub fn is_json_content_type(content_type: Option<&[u8]>) -> bool {
    let _ = content_type;
    todo!("Phase 2")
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
    let _ = (secret, ctx, req, now, params);
    todo!("Phase 2")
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
}
