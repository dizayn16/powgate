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
//! `challenge` routes while the level is at least 1, as it always is for suspects
//! (PROTOCOL.md §7.4).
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

use std::fmt;
use std::hash::Hash;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use governor::clock::{Clock, DefaultClock, Reference};
use governor::middleware::NoOpMiddleware;
use governor::nanos::Nanos;
use governor::state::keyed::ShrinkableKeyedStateStore;
use governor::state::{InMemoryState, NotKeyed, StateStore};
use governor::{Quota, RateLimiter};

use crate::config::{LimitsConfig, Route, RouteAction};

/// Minimum time between two at-capacity cleanups of one limiter (1 s), in
/// nanoseconds of the limiter's clock.
const CAPACITY_CLEANUP_INTERVAL_NANOS: u64 = 1_000_000_000;

/// Minimum time between two "limiter is full" warnings of one limiter (60 s), in
/// nanoseconds of the limiter's clock.
const FULL_WARNING_INTERVAL_NANOS: u64 = 60_000_000_000;

/// "Has not happened yet" in the timestamp atomics of [`KeyedLimiter`].
const NEVER: u64 = u64::MAX;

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

/// Which GCRA state a check uses: the key's own, or the shared overflow bucket.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Slot<K> {
    Key(K),
    Overflow,
}

/// The GCRA states of one limiter.
struct Buckets<K> {
    keys: DashMap<K, InMemoryState>,
    /// The single state that new keys share while `keys` is full.
    overflow: InMemoryState,
    /// Number of keys: incremented before every insertion, decremented for every
    /// removal, so it never drifts and is exact whenever no check or cleanup is in
    /// flight. It lets the hot path test the capacity without `DashMap::len`,
    /// which locks every shard.
    count: AtomicUsize,
}

impl<K: Hash + Eq + Clone> Buckets<K> {
    /// `StateStore::measure_and_replace` for `key`, inserting a fresh state if the
    /// key is new. At most one shard guard is held at a time, and nothing else is
    /// called on the map while it is held, so this cannot deadlock.
    fn measure_key<T, F, E>(&self, key: &K, f: F) -> Result<T, E>
    where
        F: Fn(Option<Nanos>) -> Result<(T, Nanos), E>,
    {
        if let Some(state) = self.keys.get(key) {
            return state.measure_and_replace(&NotKeyed::NonKey, f);
        }
        match self.keys.entry(key.clone()) {
            Entry::Occupied(entry) => entry.get().measure_and_replace(&NotKeyed::NonKey, f),
            Entry::Vacant(entry) => {
                // Counted before the shard lock is released, so a concurrent
                // cleanup that removes this key again never sees it uncounted.
                self.count.fetch_add(1, Ordering::Relaxed);
                entry
                    .insert(InMemoryState::default())
                    .measure_and_replace(&NotKeyed::NonKey, f)
            }
        }
    }

    /// Drops every key whose theoretical arrival time is at most `drop_below`, the
    /// rule of `governor`'s own keyed stores (`governor` computes `drop_below` so
    /// that exactly the keys indistinguishable from fresh ones go).
    fn retain_recent(&self, drop_below: Nanos) {
        self.keys.retain(|_, state| {
            let keep = theoretical_arrival(state).is_some_and(|tat| tat > drop_below);
            if !keep {
                saturating_decrement(&self.count);
            }
            keep
        });
    }
}

/// Decrements `counter` unless it is 0: a wrapped key count would make a limiter
/// look full forever. (A plain CAS loop: `fetch_update` is deprecated on current
/// toolchains and its replacement is newer than the crate's `rust-version`.)
fn saturating_decrement(counter: &AtomicUsize) {
    let mut current = counter.load(Ordering::Relaxed);
    while let Err(actual) = counter.compare_exchange_weak(
        current,
        current.saturating_sub(1),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        current = actual;
    }
}

/// The theoretical arrival time held by `state` (`None` while it is fresh), read
/// through the public `StateStore` API: a closure that refuses makes
/// `measure_and_replace` return the value it was shown and change nothing.
fn theoretical_arrival(state: &InMemoryState) -> Option<Nanos> {
    match state.measure_and_replace(&NotKeyed::NonKey, Err::<((), Nanos), _>) {
        Ok(()) => None,
        Err(tat) => tat,
    }
}

/// The `governor` state store of a [`KeyedLimiter`]. The limiter keeps a second
/// handle on the same [`Buckets`] for presence checks and its key count.
struct Store<K>(Arc<Buckets<K>>);

impl<K: Hash + Eq + Clone> StateStore for Store<K> {
    type Key = Slot<K>;

    fn measure_and_replace<T, F, E>(&self, slot: &Slot<K>, f: F) -> Result<T, E>
    where
        F: Fn(Option<Nanos>) -> Result<(T, Nanos), E>,
    {
        match slot {
            Slot::Key(key) => self.0.measure_key(key, f),
            Slot::Overflow => self.0.overflow.measure_and_replace(&NotKeyed::NonKey, f),
        }
    }
}

impl<K: Hash + Eq + Clone> ShrinkableKeyedStateStore<Slot<K>> for Store<K> {
    fn retain_recent(&self, drop_below: Nanos) {
        self.0.retain_recent(drop_below);
    }

    fn shrink_to_fit(&self) {
        self.0.keys.shrink_to_fit();
    }

    fn len(&self) -> usize {
        self.0.keys.len()
    }

    fn is_empty(&self) -> bool {
        self.0.keys.is_empty()
    }
}

/// One keyed GCRA limiter with at most `max_keys` keys plus an overflow bucket
/// (see the module docs). `Send + Sync`; all methods take `&self`.
pub struct KeyedLimiter<K, C = DefaultClock>
where
    K: Hash + Eq + Clone,
    C: Clock,
{
    /// Identifies the limiter in log messages.
    name: String,
    max_keys: usize,
    buckets: Arc<Buckets<K>>,
    /// GCRA (`governor`) over `buckets`.
    limiter: RateLimiter<Slot<K>, Store<K>, C, NoOpMiddleware<C::Instant>>,
    /// Clock reading at construction; the two timestamps below count nanoseconds
    /// from it.
    origin: C::Instant,
    /// When the last at-capacity cleanup ran, or [`NEVER`].
    last_capacity_cleanup: AtomicU64,
    /// When the last "limiter is full" warning was logged, or [`NEVER`].
    last_full_warning: AtomicU64,
    /// "Limiter is full" warnings logged so far (at most one a minute). Counted
    /// where they are logged, whatever `tracing` subscriber receives them, so tests
    /// can check the rate without capturing log output.
    full_warnings: AtomicU64,
    /// Checks made against the overflow bucket. One increment per request, so it
    /// cannot realistically wrap.
    overflow_hits: AtomicU64,
}

impl<K> KeyedLimiter<K>
where
    K: Hash + Eq + Clone,
{
    /// A limiter on the default (monotonic) clock. `name` identifies it in log
    /// messages (for example `per_token`, `verify` or `route[2]`).
    pub fn new(name: &str, quota: Quota, max_keys: NonZeroUsize) -> Self {
        Self::with_clock(name, quota, max_keys, DefaultClock::default())
    }
}

impl<K, C> KeyedLimiter<K, C>
where
    K: Hash + Eq + Clone,
    C: Clock + Clone,
{
    /// A limiter on an explicit clock (tests).
    pub fn with_clock(name: &str, quota: Quota, max_keys: NonZeroUsize, clock: C) -> Self {
        let origin = clock.now();
        let buckets = Arc::new(Buckets {
            keys: DashMap::new(),
            overflow: InMemoryState::default(),
            count: AtomicUsize::new(0),
        });
        let limiter = RateLimiter::new(quota, Store(Arc::clone(&buckets)), clock);
        KeyedLimiter {
            name: name.to_owned(),
            max_keys: max_keys.get(),
            buckets,
            limiter,
            origin,
            last_capacity_cleanup: AtomicU64::new(NEVER),
            last_full_warning: AtomicU64::new(NEVER),
            full_warnings: AtomicU64::new(0),
            overflow_hits: AtomicU64::new(0),
        }
    }

    /// Consumes one cell for `key` if possible, following the capacity rules of the
    /// module docs.
    pub fn check(&self, key: &K) -> Admission {
        let slot = self.slot(key);
        match self.limiter.check_key(&slot) {
            Ok(()) => Admission::Admitted,
            Err(not_until) => Admission::Limited {
                retry_after_secs: retry_after_secs(
                    not_until.wait_time_from(self.limiter.clock().now()),
                ),
            },
        }
    }

    /// Drops keys whose state equals a fresh state, then shrinks the map.
    pub fn cleanup(&self) {
        self.limiter.retain_recent();
        self.limiter.shrink_to_fit();
    }

    /// Number of live keys (may be approximate under concurrency).
    pub fn len(&self) -> usize {
        self.buckets.keys.len()
    }

    /// Whether no key is live.
    pub fn is_empty(&self) -> bool {
        self.buckets.keys.is_empty()
    }

    /// How many checks so far were made against the overflow bucket.
    pub fn overflow_hits(&self) -> u64 {
        self.overflow_hits.load(Ordering::Relaxed)
    }

    /// Steps 1 to 4 of the module docs: which state `key` is checked against.
    fn slot(&self, key: &K) -> Slot<K> {
        // Steps 1 and 2. Each call below takes and releases its own shard locks.
        if self.buckets.keys.contains_key(key) || self.has_room() {
            return Slot::Key(key.clone());
        }
        // Step 3: a new key at capacity.
        let now = self.elapsed_nanos();
        if claim(
            &self.last_capacity_cleanup,
            now,
            CAPACITY_CLEANUP_INTERVAL_NANOS,
        ) {
            self.cleanup();
        }
        if self.has_room() {
            return Slot::Key(key.clone());
        }
        // Step 4.
        let hits = self
            .overflow_hits
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if claim(&self.last_full_warning, now, FULL_WARNING_INTERVAL_NANOS) {
            self.full_warnings.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                "{}",
                FullWarning {
                    name: &self.name,
                    max_keys: self.max_keys,
                    overflow_hits: hits,
                }
            );
        }
        Slot::Overflow
    }

    fn has_room(&self) -> bool {
        self.buckets.count.load(Ordering::Relaxed) < self.max_keys
    }

    /// Nanoseconds since construction on the limiter's clock (saturating).
    fn elapsed_nanos(&self) -> u64 {
        self.limiter
            .clock()
            .now()
            .duration_since(self.origin)
            .as_u64()
    }
}

/// The text of the "limiter is full" warning (step 4 of the module docs).
struct FullWarning<'a> {
    /// The limiter's name.
    name: &'a str,
    max_keys: usize,
    /// Overflow-bucket checks so far, this one included.
    overflow_hits: u64,
}

impl fmt::Display for FullWarning<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rate limiter {} is full (limits.max_keys = {}): new keys share one overflow \
             bucket until old keys expire ({} overflow checks so far)",
            self.name, self.max_keys, self.overflow_hits,
        )
    }
}

/// Claims something that may happen at most once per `interval` nanoseconds:
/// `last` holds the time of the previous occurrence (or [`NEVER`]) and `now` the
/// current time. Of several concurrent callers at most one wins. A `now` before
/// the previous occurrence claims nothing.
fn claim(last: &AtomicU64, now: u64, interval: u64) -> bool {
    let previous = last.load(Ordering::Relaxed);
    if previous != NEVER && now.saturating_sub(previous) < interval {
        return false;
    }
    last.compare_exchange(
        previous,
        now.min(NEVER - 1),
        Ordering::Relaxed,
        Ordering::Relaxed,
    )
    .is_ok()
}

/// `Retry-After` for a refusal: `wait` rounded up to whole seconds, at least 1.
fn retry_after_secs(wait: Duration) -> u64 {
    let secs = wait.as_secs();
    let secs = if wait.subsec_nanos() > 0 {
        secs.saturating_add(1)
    } else {
        secs
    };
    secs.max(1)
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
    per_token: KeyedLimiter<u64, C>,
    /// `None` when the cap is disabled (`limits.per_block_rps: null`).
    per_block: Option<KeyedLimiter<u128, C>>,
    verify: KeyedLimiter<u128, C>,
    /// One entry per configured route (index = route id); `Some` for `ratelimit`
    /// routes.
    routes: Vec<Option<KeyedLimiter<u128, C>>>,
}

impl RateLimits {
    /// Builds the limiters on the default clock from `limits` (each holding at
    /// most `limits.max_keys` keys): per token, per block (unless disabled) and
    /// verify, plus one limiter for every route whose action is `RateLimit` (route
    /// ids are indices into `routes`).
    pub fn new(limits: &LimitsConfig, routes: &[Route]) -> Self {
        Self::with_clock(limits, routes, DefaultClock::default())
    }
}

impl<C> RateLimits<C>
where
    C: Clock + Clone,
{
    /// Like [`RateLimits::new`] on an explicit clock (tests).
    pub fn with_clock(limits: &LimitsConfig, routes: &[Route], clock: C) -> Self {
        let max_keys = limits.max_keys;
        let per_second =
            |rps: NonZeroU32, burst: NonZeroU32| Quota::per_second(rps).allow_burst(burst);
        RateLimits {
            per_token: KeyedLimiter::with_clock(
                "per_token",
                per_second(limits.per_token_rps, limits.per_token_burst),
                max_keys,
                clock.clone(),
            ),
            per_block: limits.per_block.map(|block| {
                KeyedLimiter::with_clock(
                    "per_block",
                    per_second(block.rps, block.burst),
                    max_keys,
                    clock.clone(),
                )
            }),
            // `n` per minute with a burst of `n`.
            verify: KeyedLimiter::with_clock(
                "verify",
                Quota::per_minute(limits.verify_per_ip_per_min),
                max_keys,
                clock.clone(),
            ),
            routes: routes
                .iter()
                .enumerate()
                .map(|(index, route)| match route.action {
                    RouteAction::RateLimit { per_ip_rps, burst } => Some(KeyedLimiter::with_clock(
                        &format!("route[{index}]"),
                        per_second(per_ip_rps, burst),
                        max_keys,
                        clock.clone(),
                    )),
                    RouteAction::Pass | RouteAction::Challenge { .. } => None,
                })
                .collect(),
        }
    }

    /// The check for decision `RateLimitToken` (PROTOCOL.md §7.4, row 5): the
    /// per-token limiter first; only if it admits, the per-block cap. Returns the
    /// first refusal, or `Admitted` if both admit (or the cap is disabled).
    pub fn check_verified(&self, token_id: u64, ip_block_key: u128) -> Admission {
        match self.check_token(token_id) {
            Admission::Admitted => self.check_block(ip_block_key),
            refused @ Admission::Limited { .. } => refused,
        }
    }

    /// Per-token limiter alone.
    pub fn check_token(&self, token_id: u64) -> Admission {
        self.per_token.check(&token_id)
    }

    /// Per-block cap alone, keyed by `IpBlock::key`. `Admitted` when the cap is
    /// disabled.
    pub fn check_block(&self, ip_block_key: u128) -> Admission {
        self.per_block
            .as_ref()
            .map_or(Admission::Admitted, |limiter| limiter.check(&ip_block_key))
    }

    /// Verify-endpoint limiter, keyed by `IpBlock::key`.
    pub fn check_verify(&self, ip_block_key: u128) -> Admission {
        self.verify.check(&ip_block_key)
    }

    /// Limiter of route `route`, keyed by `IpBlock::key`. A route without a
    /// limiter (not a `ratelimit` route, or out of range) admits everything.
    pub fn check_route(&self, route: usize, ip_block_key: u128) -> Admission {
        self.routes
            .get(route)
            .and_then(Option::as_ref)
            .map_or(Admission::Admitted, |limiter| limiter.check(&ip_block_key))
    }

    /// Runs [`KeyedLimiter::cleanup`] on every limiter.
    pub fn cleanup(&self) {
        self.per_token.cleanup();
        if let Some(limiter) = &self.per_block {
            limiter.cleanup();
        }
        self.verify.cleanup();
        for limiter in self.routes.iter().flatten() {
            limiter.cleanup();
        }
    }

    /// Key counts and overflow counters.
    pub fn stats(&self) -> LimiterStats {
        let routes = self.routes.iter().flatten();
        let overflow_hits = [Some(self.per_token.overflow_hits())]
            .into_iter()
            .chain([self.per_block.as_ref().map(KeyedLimiter::overflow_hits)])
            .chain([Some(self.verify.overflow_hits())])
            .flatten()
            .chain(routes.clone().map(KeyedLimiter::overflow_hits))
            .fold(0, u64::saturating_add);
        LimiterStats {
            per_token: self.per_token.len(),
            per_block: self.per_block.as_ref().map_or(0, KeyedLimiter::len),
            verify: self.verify.len(),
            routes: routes.fold(0, |sum, limiter| sum.saturating_add(limiter.len())),
            overflow_hits,
        }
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

    use crate::config::BlockLimit;
    use governor::clock::FakeRelativeClock;
    use std::sync::atomic::AtomicBool;

    const OK: Admission = Admission::Admitted;

    fn limited(retry_after_secs: u64) -> Admission {
        Admission::Limited { retry_after_secs }
    }

    fn nz(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).unwrap()
    }

    fn nzu(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap()
    }

    fn limiter(
        quota: Quota,
        max_keys: usize,
    ) -> (KeyedLimiter<u64, FakeRelativeClock>, FakeRelativeClock) {
        let clock = FakeRelativeClock::default();
        let limiter = KeyedLimiter::with_clock("test", quota, nzu(max_keys), clock.clone());
        (limiter, clock)
    }

    /// The key count is exact whenever nothing is in flight.
    fn assert_count_exact<K: Hash + Eq + Clone, C: Clock + Clone>(l: &KeyedLimiter<K, C>) {
        assert_eq!(l.buckets.count.load(Ordering::Relaxed), l.len());
    }

    fn limits(
        per_token: (u32, u32),
        per_block: Option<(u32, u32)>,
        verify_per_min: u32,
        max_keys: usize,
    ) -> LimitsConfig {
        LimitsConfig {
            per_token_rps: nz(per_token.0),
            per_token_burst: nz(per_token.1),
            per_block: per_block.map(|(rps, burst)| BlockLimit {
                rps: nz(rps),
                burst: nz(burst),
            }),
            verify_per_ip_per_min: nz(verify_per_min),
            max_keys: nzu(max_keys),
            ..LimitsConfig::default()
        }
    }

    fn route(prefix: &str, action: RouteAction) -> Route {
        Route::new(prefix, action)
    }

    fn ratelimit(per_ip_rps: u32, burst: u32) -> RouteAction {
        RouteAction::RateLimit {
            per_ip_rps: nz(per_ip_rps),
            burst: nz(burst),
        }
    }

    #[test]
    fn quota_and_burst() {
        // 2 per second, burst 3.
        let (l, clock) = limiter(Quota::per_second(nz(2)).allow_burst(nz(3)), 10);
        assert_eq!([1, 1, 1, 1].map(|k| l.check(&k)), [OK, OK, OK, limited(1)]);
        // Other keys have their own state.
        assert_eq!(l.check(&2), OK);
        // One cell comes back every 500 ms.
        clock.advance(Duration::from_millis(499));
        assert_eq!(l.check(&1), limited(1));
        clock.advance(Duration::from_millis(1));
        assert_eq!([l.check(&1), l.check(&1)], [OK, limited(1)]);
        // After a long pause the whole burst is back, and no more.
        clock.advance(Duration::from_secs(10));
        assert_eq!([1, 1, 1, 1].map(|k| l.check(&k)), [OK, OK, OK, limited(1)]);
        assert_eq!((l.len(), l.overflow_hits()), (2, 0));
        assert_count_exact(&l);
    }

    #[test]
    fn retry_after_rounds_up_to_whole_seconds() {
        // One per minute, burst 1.
        let (l, clock) = limiter(Quota::per_minute(nz(1)), 10);
        assert_eq!(l.check(&7), OK);
        assert_eq!(l.check(&7), limited(60));
        clock.advance(Duration::from_millis(500));
        assert_eq!(l.check(&7), limited(60), "59.5 s");
        clock.advance(Duration::from_millis(58_600));
        assert_eq!(l.check(&7), limited(1), "0.9 s");
        clock.advance(Duration::from_millis(900));
        assert_eq!(l.check(&7), OK);

        assert_eq!(retry_after_secs(Duration::ZERO), 1);
        assert_eq!(retry_after_secs(Duration::from_nanos(1)), 1);
        assert_eq!(retry_after_secs(Duration::from_secs(2)), 2);
        assert_eq!(retry_after_secs(Duration::from_millis(2001)), 3);
        assert_eq!(retry_after_secs(Duration::MAX), u64::MAX);
    }

    #[test]
    fn check_verified_consults_the_block_cap_only_after_the_token_admits() {
        const BLOCK: u128 = 0xffff_cb00_7100;
        let clock = FakeRelativeClock::default();
        // Per token: burst 1. Per block: burst 2.
        let limits = limits((1, 1), Some((1, 2)), 300, 100);
        let r = RateLimits::with_clock(&limits, &[], clock.clone());
        assert_eq!(r.check_verified(1, BLOCK), OK);
        // Token 1 is refused; the cap is not consulted, so it keeps its second cell.
        assert_eq!(r.check_verified(1, BLOCK), limited(1));
        assert_eq!(r.check_verified(1, BLOCK), limited(1));
        assert_eq!(r.check_verified(2, BLOCK), OK);
        // Token 3 admits, the cap refuses: the first refusal is returned...
        assert_eq!(r.check_verified(3, BLOCK), limited(1));
        // ... and token 3 has spent its cell (token first, then cap).
        assert_eq!(r.check_token(3), limited(1));
        // Another IP block has its own cap.
        assert_eq!(r.check_verified(4, BLOCK + 1), OK);
        // `check_block` alone is the same cap.
        assert_eq!(r.check_block(BLOCK), limited(1));
        clock.advance(Duration::from_secs(1));
        assert_eq!(r.check_block(BLOCK), OK);
        assert_eq!(r.check_block(BLOCK), limited(1));
    }

    #[test]
    fn disabled_block_cap_admits_everything() {
        let limits = limits((1, 1), None, 300, 100);
        let r = RateLimits::with_clock(&limits, &[], FakeRelativeClock::default());
        for _ in 0..1000 {
            assert_eq!(r.check_block(42), OK);
        }
        assert_eq!(r.check_verified(1, 42), OK);
        assert_eq!(r.check_verified(1, 42), limited(1));
        assert_eq!(r.stats().per_block, 0);
    }

    #[test]
    fn verify_and_route_limiters() {
        let routes = [
            route("/hooks/", RouteAction::Pass),
            route("/api/", ratelimit(1, 2)),
            route("/search", RouteAction::Challenge { adaptive: None }),
            route("/v2/", ratelimit(5, 1)),
        ];
        let limits = limits((50, 200), Some((300, 600)), 3, 100);
        let r = RateLimits::with_clock(&limits, &routes, FakeRelativeClock::default());
        // Verify: 3 per minute, burst 3; then one cell every 20 s.
        assert_eq!(
            [7, 7, 7, 7].map(|k| r.check_verify(k)),
            [OK, OK, OK, limited(20)]
        );
        assert_eq!(r.check_verify(8), OK);
        // Route 1: 1 per second, burst 2, per IP block.
        assert_eq!([9, 9, 9].map(|k| r.check_route(1, k)), [OK, OK, limited(1)]);
        assert_eq!(r.check_route(1, 10), OK);
        // Route 3 has a limiter of its own.
        assert_eq!([9, 9].map(|k| r.check_route(3, k)), [OK, limited(1)]);
        // Routes without a limiter, and unknown route ids, admit everything.
        for index in [0, 2, 4, usize::MAX] {
            for _ in 0..100 {
                assert_eq!(r.check_route(index, 9), OK);
            }
        }
        let stats = r.stats();
        assert_eq!((stats.verify, stats.routes), (2, 3));
    }

    #[test]
    fn overflow_bucket_at_capacity_and_recovery_after_cleanup() {
        // 1 per second, burst 1, at most 2 keys.
        let (l, clock) = limiter(Quota::per_second(nz(1)), 2);
        assert_eq!([l.check(&1), l.check(&2)], [OK, OK]);
        assert_eq!(l.len(), 2);
        // A new key finds the limiter full and nothing stale, so it is checked
        // against the (still fresh) overflow bucket and not inserted.
        assert_eq!(l.check(&3), OK);
        assert_eq!((l.len(), l.overflow_hits()), (2, 1));
        // All new keys share that bucket; admitted or refused, every check counts.
        assert_eq!(l.check(&4), limited(1));
        assert_eq!(l.check(&3), limited(1));
        assert_eq!((l.len(), l.overflow_hits()), (2, 3));
        // Existing keys keep their own state.
        assert_eq!(l.check(&1), limited(1));
        clock.advance(Duration::from_secs(1));
        assert_eq!(l.check(&1), OK);
        assert_eq!(l.overflow_hits(), 3);

        // Once the keys are stale, a new key at capacity triggers a cleanup and
        // gets its own state.
        clock.advance(Duration::from_secs(10));
        assert_eq!(l.check(&5), OK);
        assert_eq!((l.len(), l.overflow_hits()), (1, 3));
        assert_eq!(l.check(&5), limited(1), "its own state, now used up");
        assert_eq!(l.check(&6), OK);
        assert_eq!((l.len(), l.overflow_hits()), (2, 3));
        assert_count_exact(&l);
    }

    #[test]
    fn at_capacity_cleanup_runs_at_most_once_per_second() {
        // 10 per second, burst 1: a key checked once is stale 200 ms later.
        let (l, clock) = limiter(Quota::per_second(nz(10)), 3);
        for key in 0..3 {
            assert_eq!(l.check(&key), OK);
        }
        // t = 500 ms: full and stale. The first cleanup is allowed at once.
        clock.advance(Duration::from_millis(500));
        assert_eq!(l.check(&10), OK);
        assert_eq!((l.len(), l.overflow_hits()), (1, 0));
        for key in 11..13 {
            assert_eq!(l.check(&key), OK);
        }
        assert_eq!(l.len(), 3);
        // t = 1000 ms and 1499 ms: full and stale again, but less than a second
        // after the last cleanup, so new keys go to the overflow bucket.
        clock.advance(Duration::from_millis(500));
        assert_eq!(l.check(&20), OK);
        clock.advance(Duration::from_millis(499));
        assert_eq!(l.check(&21), OK);
        assert_eq!((l.len(), l.overflow_hits()), (3, 2));
        // t = 1500 ms: a second after the last cleanup; the next one runs.
        clock.advance(Duration::from_millis(1));
        assert_eq!(l.check(&22), OK);
        assert_eq!((l.len(), l.overflow_hits()), (1, 2));
        assert_count_exact(&l);
    }

    #[test]
    fn claim_gates_by_interval() {
        let last = AtomicU64::new(NEVER);
        assert!(claim(&last, 5, 10), "nothing happened yet");
        assert!(!claim(&last, 5, 10));
        assert!(!claim(&last, 14, 10));
        assert!(claim(&last, 15, 10));
        assert!(!claim(&last, 3, 10), "a reading before the last one");
        assert!(claim(&last, u64::MAX, 10));
        // Stored as `u64::MAX - 1`, not as `NEVER`.
        assert!(!claim(&last, u64::MAX, 10));
    }

    #[test]
    fn periodic_cleanup_and_stats() {
        let clock = FakeRelativeClock::default();
        let routes = [
            route("/a/", ratelimit(1, 1)),
            route("/b/", RouteAction::Pass),
            route("/c/", ratelimit(1, 1)),
        ];
        // At most 2 keys per limiter; verify: 3 per minute.
        let limits = limits((1, 1), Some((1, 1)), 3, 2);
        let r = RateLimits::with_clock(&limits, &routes, clock.clone());
        assert_eq!(r.stats(), LimiterStats::default());
        assert_eq!(r.check_verified(1, 100), OK);
        assert_eq!(r.check_verified(2, 100), limited(1));
        // Token 3 meets a full per-token limiter: overflow bucket.
        assert_eq!(r.check_verified(3, 101), OK);
        // Block 102 meets a full verify limiter: overflow bucket.
        for block in [100, 101, 102] {
            assert_eq!(r.check_verify(block), OK);
        }
        for (route, block) in [(0, 100), (2, 100), (2, 101)] {
            assert_eq!(r.check_route(route, block), OK);
        }
        assert_eq!(
            r.stats(),
            LimiterStats {
                per_token: 2,
                per_block: 2,
                verify: 2,
                routes: 3,
                overflow_hits: 2,
            }
        );
        // Nothing is stale yet.
        r.cleanup();
        assert_eq!(r.stats().per_token, 2);
        // The verify keys (one cell per 20 s) are stale last.
        clock.advance(Duration::from_secs(39));
        r.cleanup();
        assert_eq!(
            r.stats(),
            LimiterStats {
                verify: 2,
                overflow_hits: 2,
                ..LimiterStats::default()
            }
        );
        clock.advance(Duration::from_secs(1));
        r.cleanup();
        assert_eq!(
            r.stats(),
            LimiterStats {
                overflow_hits: 2,
                ..LimiterStats::default()
            }
        );
        // Freed room is used again.
        assert_eq!(r.check_verified(3, 101), OK);
        assert_eq!(r.stats().per_token, 1);
    }

    #[test]
    fn full_limiter_warns_at_most_once_a_minute() {
        // Counted where the warning is logged, not from captured log output: a
        // thread-local subscriber can miss it whenever another test thread is the
        // first to reach the `warn!` (`tracing` then caches that callsite as
        // disabled for the whole process).
        let warnings =
            |l: &KeyedLimiter<u64, FakeRelativeClock>| l.full_warnings.load(Ordering::Relaxed);
        // One per hour: no key goes stale during the test.
        let clock = FakeRelativeClock::default();
        let l = KeyedLimiter::with_clock("route[7]", Quota::per_hour(nz(1)), nzu(1), clock.clone());
        let mut warnings_after_each_step = Vec::new();
        assert_eq!(l.check(&1), OK);
        warnings_after_each_step.push(warnings(&l));
        for (advance, key) in [(0, 2), (59, 3), (1, 4), (59, 5), (0, 6), (1, 7)] {
            clock.advance(Duration::from_secs(advance));
            let _ = l.check(&key);
            warnings_after_each_step.push(warnings(&l));
        }
        assert_eq!(l.overflow_hits(), 6);
        // Warnings at t = 0, 60 and 120 s.
        assert_eq!(warnings_after_each_step, [0, 1, 1, 2, 2, 2, 3]);
    }

    #[test]
    fn full_warning_text() {
        let warning = FullWarning {
            name: "route[7]",
            max_keys: 1,
            overflow_hits: 3,
        };
        assert_eq!(
            warning.to_string(),
            "rate limiter route[7] is full (limits.max_keys = 1): new keys share one overflow \
             bucket until old keys expire (3 overflow checks so far)"
        );
    }

    #[test]
    fn default_clock_constructors() {
        // One per hour: nothing replenishes during the test, whatever the wall time.
        let l: KeyedLimiter<u64> = KeyedLimiter::new("smoke", Quota::per_hour(nz(1)), nzu(1));
        assert_eq!(l.check(&1), OK);
        match l.check(&1) {
            Admission::Limited { retry_after_secs } => {
                assert!(
                    (3599..=3600).contains(&retry_after_secs),
                    "{retry_after_secs}"
                );
            }
            Admission::Admitted => panic!("burst 1 admitted twice"),
        }
        // A second key finds the limiter full: overflow bucket (still fresh).
        assert_eq!(l.check(&2), OK);
        assert_eq!((l.len(), l.overflow_hits()), (1, 1));

        let routes = [
            route("/api/", ratelimit(1, 1)),
            route("/", RouteAction::Pass),
        ];
        let r = RateLimits::new(&LimitsConfig::default(), &routes);
        assert_eq!(r.check_verified(7, 100), OK);
        assert_eq!(r.check_verify(100), OK);
        assert_eq!(r.check_route(0, 100), OK);
        assert!(!r.check_route(0, 100).is_admitted());
        assert_eq!(r.check_route(1, 100), OK);
        assert_eq!(
            r.stats(),
            LimiterStats {
                per_token: 1,
                per_block: 1,
                verify: 1,
                routes: 1,
                overflow_hits: 0,
            }
        );
        // On the real clock some of these keys may already be stale; either way
        // cleanup only ever removes keys.
        r.cleanup();
        let stats = r.stats();
        assert!(stats.per_token <= 1 && stats.per_block <= 1);
        assert!(stats.verify <= 1 && stats.routes <= 1 && stats.overflow_hits == 0);
    }

    #[test]
    fn concurrent_checks_and_cleanups() {
        const THREADS: u64 = 4;
        const MAX_KEYS: usize = 64;
        let clock = FakeRelativeClock::default();
        // 1000 per second, burst 5: keys go stale after a few milliseconds.
        let quota = Quota::per_second(nz(1000)).allow_burst(nz(5));
        let l: KeyedLimiter<u64, _> =
            KeyedLimiter::with_clock("concurrent", quota, nzu(MAX_KEYS), clock.clone());
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            let checkers: Vec<_> = (0..THREADS)
                .map(|thread| {
                    let (l, clock) = (&l, &clock);
                    s.spawn(move || {
                        for i in 0..20_000u64 {
                            let _ = l.check(&((thread << 32) | (i % 500)));
                            if i % 500 == 0 {
                                clock.advance(Duration::from_millis(1));
                            }
                        }
                    })
                })
                .collect();
            // Periodic cleanups for as long as the checkers run.
            s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    l.cleanup();
                    let _ = (l.len(), l.is_empty(), l.overflow_hits());
                    std::thread::yield_now();
                }
            });
            for checker in checkers {
                checker.join().unwrap();
            }
            done.store(true, Ordering::Relaxed);
        });
        // Memory stays bounded: at most `max_keys` plus one in-flight insertion
        // per thread.
        assert!(l.len() <= MAX_KEYS + THREADS as usize, "{}", l.len());
        assert!(l.overflow_hits() > 0);
        assert_count_exact(&l);
        // Everything goes stale eventually.
        clock.advance(Duration::from_secs(1));
        l.cleanup();
        assert!(l.is_empty());
        assert_count_exact(&l);
    }
}
