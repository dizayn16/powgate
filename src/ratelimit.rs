//! Keyed rate limiters with bounded memory, built on `governor` (GCRA).
//!
//! # Limiters
//!
//! | Limiter      | Key                                      | Quota                                                | Consulted for |
//! |--------------|------------------------------------------|------------------------------------------------------|---------------|
//! | per token    | [`crate::token::VerifiedToken::id`]      | `limits.per_token_rps` / `limits.per_token_burst`    | decision `RateLimitToken` |
//! | per block    | [`crate::clientip::IpBlock::key`]        | `limits.per_block_rps` / `limits.per_block_burst`; absent when disabled | decision `RateLimitToken`, after the per-token limiter admitted |
//! | verify       | `IpBlock::key`                           | `limits.verify_per_ip_per_min` per minute, burst the same | `POST /.powgate/verify` |
//! | per route    | `IpBlock::key`                           | `per_ip_rps` / `burst` of the route                  | decision `RateLimitIp` on that `ratelimit` route |
//!
//! Keys are plain integers so this module does not depend on how they are derived.
//! The per-block cap bounds what one IP block can push through with many tokens
//! (a native solver can mint tokens much faster than a browser). Because many users
//! can share one address behind CGNAT, it only applies to verified traffic on
//! `challenge` routes while the level is at least 1 (PROTOCOL.md §7.4).
//!
//! # Bounded memory
//!
//! Every limiter holds at most `limits.max_keys` keys (an IPv6 attacker can rotate
//! /64 blocks: a /48 alone holds 65 536 of them). [`KeyedLimiter::check`] works as
//! follows:
//!
//! 1. A key that is already present is checked against its own state.
//! 2. A new key is inserted while the limiter holds fewer than `max_keys` keys.
//! 3. When a new key arrives at capacity, the limiter first runs
//!    [`KeyedLimiter::cleanup`], at most once per second (measured on the limiter's
//!    clock), and inserts the key if that freed room.
//! 4. If the map is still full, the request is checked against the limiter's single
//!    shared **overflow bucket**, which has the same quota as one key; the key is
//!    not inserted. Each such check increments [`KeyedLimiter::overflow_hits`], and
//!    the limiter logs a `warn` through `tracing` (naming the limiter and
//!    `max_keys`) at most once per 60 seconds.
//!
//! Under concurrency the key count may exceed `max_keys` by the number of
//! simultaneous insertions. Independently, the server calls [`RateLimits::cleanup`]
//! every 10 seconds; cleanup drops every key whose state is indistinguishable from a
//! fresh one (`governor`'s `retain_recent`) and shrinks the maps.
//!
//! Implementation hint: `governor`'s public `StateStore` and
//! `ShrinkableKeyedStateStore` traits, `InMemoryState` and `nanos::Nanos` allow a
//! custom capped store (for example a `dashmap::DashMap<K, InMemoryState>` plus one
//! overflow `InMemoryState`) to be passed to `governor::RateLimiter::new`, so GCRA
//! itself stays `governor`'s. `dashmap` is a direct dependency for this purpose.
//!
//! # Time
//!
//! Limiters run on a `governor` clock. Production uses
//! `governor::clock::DefaultClock`; tests can pass `governor::clock::FakeRelativeClock`
//! (cheap to clone, shared state) to [`KeyedLimiter::with_clock`] /
//! [`RateLimits::with_clock`] and advance it explicitly.

use std::hash::Hash;
use std::marker::PhantomData;
use std::num::NonZeroUsize;

use governor::Quota;
use governor::clock::{Clock, DefaultClock};

use crate::config::{LimitsConfig, Route};

// Crates the Phase 2 implementation of this module needs; delete these lines once
// they are used for real (they only silence cargo's `unused_dependencies` lint).
use dashmap as _;

/// Result of a limiter check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Admission {
    /// The request may proceed (one cell was consumed).
    Admitted,
    /// The request must be refused with `429 rate_limited`.
    Limited {
        /// Value for `Retry-After`: seconds until the next request would be
        /// admitted, rounded up, at least 1.
        retry_after_secs: u64,
    },
}

impl Admission {
    /// Whether the request was admitted.
    pub fn is_admitted(self) -> bool {
        matches!(self, Admission::Admitted)
    }
}

/// One keyed GCRA limiter with at most `max_keys` keys plus an overflow bucket
/// (see the module docs). `Send + Sync`; all methods take `&self`.
pub struct KeyedLimiter<K, C = DefaultClock>
where
    K: Hash + Eq + Clone,
    C: Clock,
{
    // Phase 2 replaces this placeholder with the real state: a
    // `governor::RateLimiter` over a capped store, the clock reading of the last
    // at-capacity cleanup, the overflow counter and the last warning time.
    _todo: PhantomData<fn() -> (K, C)>,
}

impl<K> KeyedLimiter<K>
where
    K: Hash + Eq + Clone,
{
    /// A limiter on the default (monotonic) clock. `name` identifies it in log
    /// messages (for example `per_token`, `verify` or `route[2]`).
    pub fn new(name: &str, quota: Quota, max_keys: NonZeroUsize) -> Self {
        let _ = (name, quota, max_keys);
        todo!("Phase 2")
    }
}

impl<K, C> KeyedLimiter<K, C>
where
    K: Hash + Eq + Clone,
    C: Clock + Clone,
{
    /// A limiter on an explicit clock (tests).
    pub fn with_clock(name: &str, quota: Quota, max_keys: NonZeroUsize, clock: C) -> Self {
        let _ = (name, quota, max_keys, clock);
        todo!("Phase 2")
    }

    /// Consumes one cell for `key` if possible, following the capacity rules of the
    /// module docs.
    pub fn check(&self, key: &K) -> Admission {
        let _ = key;
        todo!("Phase 2")
    }

    /// Drops keys whose state equals a fresh state, then shrinks the map.
    pub fn cleanup(&self) {
        todo!("Phase 2")
    }

    /// Number of live keys (may be approximate under concurrency).
    pub fn len(&self) -> usize {
        todo!("Phase 2")
    }

    /// Whether no key is live.
    pub fn is_empty(&self) -> bool {
        todo!("Phase 2")
    }

    /// How many checks so far were made against the overflow bucket.
    pub fn overflow_hits(&self) -> u64 {
        todo!("Phase 2")
    }
}

/// Live key counts and overflow counters, for `/status`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LimiterStats {
    /// Keys in the per-token limiter.
    pub per_token: usize,
    /// Keys in the per-block limiter (0 when the cap is disabled).
    pub per_block: usize,
    /// Keys in the verify limiter.
    pub verify: usize,
    /// Keys over all route limiters.
    pub routes: usize,
    /// Overflow-bucket checks over all limiters.
    pub overflow_hits: u64,
}

/// All limiters of the server. `Send + Sync`; all methods take `&self`.
pub struct RateLimits<C = DefaultClock>
where
    C: Clock,
{
    // Phase 2 replaces this placeholder with the real limiters.
    _todo: PhantomData<fn() -> C>,
}

impl RateLimits {
    /// Builds the limiters on the default clock from `limits` (each holding at
    /// most `limits.max_keys` keys): per token, per block (unless disabled) and
    /// verify, plus one limiter for every route whose action is `RateLimit` (route
    /// ids are indices into `routes`).
    pub fn new(limits: &LimitsConfig, routes: &[Route]) -> Self {
        let _ = (limits, routes);
        todo!("Phase 2")
    }
}

impl<C> RateLimits<C>
where
    C: Clock + Clone,
{
    /// Like [`RateLimits::new`] on an explicit clock (tests).
    pub fn with_clock(limits: &LimitsConfig, routes: &[Route], clock: C) -> Self {
        let _ = (limits, routes, clock);
        todo!("Phase 2")
    }

    /// The check for decision `RateLimitToken` (PROTOCOL.md §7.4, row 5): the
    /// per-token limiter first; only if it admits, the per-block cap. Returns the
    /// first refusal, or `Admitted` if both admit (or the cap is disabled).
    pub fn check_verified(&self, token_id: u64, ip_block_key: u128) -> Admission {
        let _ = (token_id, ip_block_key);
        todo!("Phase 2")
    }

    /// Per-token limiter alone.
    pub fn check_token(&self, token_id: u64) -> Admission {
        let _ = token_id;
        todo!("Phase 2")
    }

    /// Per-block cap alone, keyed by `IpBlock::key`. `Admitted` when the cap is
    /// disabled.
    pub fn check_block(&self, ip_block_key: u128) -> Admission {
        let _ = ip_block_key;
        todo!("Phase 2")
    }

    /// Verify-endpoint limiter, keyed by `IpBlock::key`.
    pub fn check_verify(&self, ip_block_key: u128) -> Admission {
        let _ = ip_block_key;
        todo!("Phase 2")
    }

    /// Limiter of route `route`, keyed by `IpBlock::key`. A route without a
    /// limiter (not a `ratelimit` route, or out of range) admits everything.
    pub fn check_route(&self, route: usize, ip_block_key: u128) -> Admission {
        let _ = (route, ip_block_key);
        todo!("Phase 2")
    }

    /// Runs [`KeyedLimiter::cleanup`] on every limiter.
    pub fn cleanup(&self) {
        todo!("Phase 2")
    }

    /// Key counts and overflow counters.
    pub fn stats(&self) -> LimiterStats {
        todo!("Phase 2")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_helpers() {
        assert!(Admission::Admitted.is_admitted());
        assert!(
            !Admission::Limited {
                retry_after_secs: 1
            }
            .is_admitted()
        );
    }

    #[test]
    fn shared_types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<KeyedLimiter<u64>>();
        assert_send_sync::<KeyedLimiter<u128>>();
        assert_send_sync::<RateLimits>();
        assert_send_sync::<RateLimits<governor::clock::FakeRelativeClock>>();
    }
}
