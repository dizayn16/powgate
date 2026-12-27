//! Adaptive protection level: fast escalation, slow hysteretic de-escalation.
//!
//! There is one global [`Engine`] plus one engine per route that has its own
//! `adaptive:` block. [`Adaptive`] bundles them with the runtime [`Mode`].
//!
//! An engine asks two questions about the traffic it measures:
//!
//! * Is one client group a flood all by itself? Then that group gets a level **of its
//!   own**, starting with the very request that crosses the line, and only that group
//!   is challenged.
//! * Is the traffic of all the others, who have no such level, too much in total? Then the
//!   engine's **shared** level rises and everyone is challenged.
//!
//! So one client cannot put the gate in front of everyone else, while load that is
//! spread over many groups which are each small is still seen for what it is.
//!
//! # Time
//!
//! `now` is **monotonic seconds** (`u64`) from an arbitrary fixed origin, never
//! decreasing; the server derives it from a start `Instant`. The server calls
//! [`Adaptive::tick`] about once per second.
//!
//! # Sources
//!
//! A **source** is a client group, identified by the `u128` key of its network
//! ([`IpBlock::key`](crate::clientip::IpBlock::key)): an IPv4 client's block
//! (`cookie.ipv4_prefix`, /24 by default) or an IPv6 client's network of
//! `limits.ipv6_concurrency_prefix` bits (/48 by default). A single allocation holds
//! IPv6 /64s by the thousands, so counting per /64 would let it pose as thousands of
//! sources.
//!
//! # Events
//!
//! Only **challenge-action traffic** is measured: requests that matched no route
//! and requests on `challenge` routes ([`RouteMatch::Default`] and
//! [`RouteMatch::Route`] with [`ActionKind::Challenge`]). Requests on
//! `pass` and `ratelimit` routes, and their upstream statuses, are recorded
//! nowhere: legitimate bulk webhook or API traffic must not raise the level for
//! pages, and the gate can only act on challenge traffic anyway. For the same reason
//! the server does not record **allowlisted clients**: the gate never stops them, so
//! they must not raise the level for others. Reserved paths (`/.powgate/...`) are
//! never recorded.
//!
//! Nor does the server record a request that is refused because its client is on a list of
//! **suspects** (`suspects` in `docs/CONFIG.md`): it costs the application nothing, and one
//! listed address that keeps knocking must not raise or hold up the level of its whole
//! network. Only a request with a token that satisfies `suspects.bits` counts, and then like
//! anybody's. For the others, [`Adaptive::demand`] says what the levels ask at that moment.
//!
//! The server passes every event of every other request to [`Adaptive::record`] (its
//! arrival to [`Adaptive::record_request`]) together with the request's
//! [`RouteMatch`] and source; both ignore events of `pass` and `ratelimit` routes, and
//! feed the rest to the global engine, and also to the engine of the matched route if
//! that route has one:
//!
//! * [`Event::Request`] for every request, before the decision;
//! * [`Event::UpstreamStatus`] with the upstream status code of a forwarded request;
//! * [`Event::Challenged`] when the gate refused the request for lack of a
//!   satisfying token: a `503` challenge page or a `429 challenge_required` (JSON or
//!   HTML). Limiter refusals (`429 rate_limited`) are not counted.
//!
//! Solved challenges are deliberately **not** an input. A solution may be
//! resubmitted while its challenge is fresh (PROTOCOL.md §5.5), so an attacker
//! spread over many IP blocks could replay one solution to inflate a "solved"
//! count and talk the level down while the attack continues.
//!
//! # Algorithm (one engine)
//!
//! Configuration: `levels[0..n]` (level `i` = `levels[i-1]`), window `W` seconds,
//! `cooldown` seconds, hysteresis `h`, `source_share` `s` (or none), and the most
//! sources to track (`limits.max_keys`).
//!
//! State:
//!
//! * two open buckets of three counters each (requests, not-found, challenged), which
//!   recording increments (lock-free atomics): **counted** for the events that the
//!   shared level is computed from, **attributed** for those of sources that have a
//!   level of their own. Every event goes to exactly one of them, so together they
//!   are the engine's total (for logging and `/status` only);
//! * for each of the two, a ring of its last `W` one-second buckets;
//! * the shared `level` (starts at 0); `calm_since: Option<u64>`; `last_tick` (the
//!   `now` given to [`Engine::new`]);
//! * only with a `source_share`, a table with an entry per source: its `open` events
//!   since the last tick, its moving averages `avg` of requests, not-found and
//!   challenged per second, its own `level` (starts at 0) and `calm_since`.
//!
//! ## Recording an event of a source
//!
//! Without a `source_share`, the event is counted; that is all. Otherwise:
//!
//! 1. A source that is not in the table is inserted while the table has room. If it is
//!    full, the event is counted and the source has no level of its own: a flood from
//!    more groups than the table holds is a distributed one, which is what the shared
//!    level is for.
//! 2. Add the event to the source's `open` events and evaluate the source as a tick at
//!    this moment would: `x = avg * d + open / W` with `d = 1 - 1/W`, for requests and
//!    not-found. If `x` triggers a level (step 4 below, with every threshold
//!    multiplied by `s`) above the source's own, the source has that level from now
//!    on, without a calm time.
//! 3. If the source has no level of its own (still 0), the event is counted. If it has
//!    one, the event is attributed to the source.
//!
//! [`Engine::record_request`] returns the resulting level, so the request that crosses
//! the line is the first one that is challenged, and it is not counted.
//!
//! ## [`Engine::tick`]`(now)`
//!
//! 1. If `now <= last_tick`, do nothing. Let `e = now - last_tick`; set
//!    `last_tick = now`.
//! 2. For every source: take its `open` events (resetting them to 0) and set
//!    `avg = avg * d^(e-1) * d + open / W`: an average that rises with the first
//!    second and settles at the same value as the window's, without a ring per source.
//!    Then apply steps 4 to 6 to the source's own level and averages, with every
//!    threshold multiplied by `s`. A source is forgotten when it has no level and all
//!    its averages are below `1 / (8 W)`, about `2 W` seconds after a last single
//!    request.
//! 3. For each of the two open buckets: push `min(e - 1, W)` empty buckets, then its
//!    counts (taken atomically, resetting them to 0) as the newest bucket; keep only
//!    the newest `W`. The rates over the window are the sum of its `W` buckets divided
//!    by `W`: `rps` (requests), `nf` (upstream 404s) and `gated` (challenged requests),
//!    each per second. The shared level uses those of the *counted* events:
//! 4. Level `i` is *triggered* iff (`levels[i].rps` is set and `rps >= rps_i`) or
//!    (`levels[i].not_found_per_sec` is set and `nf >= nf_i`). Let `target` be the
//!    highest triggered level, or 0.
//! 5. **Escalation (fast):** if `target > level`: `level = target`,
//!    `calm_since = None`; done.
//! 6. **De-escalation (slow):** otherwise, if `level > 0`: the engine (or the source)
//!    is *calm* iff both hold for the current level:
//!    * (a) every metric is below `h ×` its own threshold: `rps < h · rps_T` if the
//!      level has an `rps` threshold, and `nf < h · nf_T` if it has a
//!      `not_found_per_sec` threshold;
//!    * (b) `gated < h · T_max`, where `T_max` is the largest threshold value set on
//!      the current level (`max(rps_T, nf_T)` over those that are set).
//!
//!    [`Event::Request`] is recorded before the decision, so `rps` already includes
//!    the gated requests: for a level with an `rps` threshold, (b) follows from (a).
//!    (b) only adds information for a level that has nothing but
//!    `not_found_per_sec`, where it keeps the level up while the gate absorbs an
//!    attack that no longer reaches the upstream and so no longer produces 404s.
//!    With the default level 1 (`rps` 200, `not_found_per_sec` 30, `h` 0.7), calm
//!    means `rps < 140` and `nf < 21`.
//!
//!    Then:
//!    * calm: if `calm_since` is `None`, set it to `now`; then, if
//!      `now - calm_since >= cooldown`, set `level -= 1` and `calm_since = None`
//!      (each further step needs a new full cooldown);
//!    * not calm: `calm_since = None`.
//!
//! The current level is readable lock-free ([`Engine::level`]).
//!
//! ## What the shared level sees
//!
//! **The shared level of an engine counts exactly the events after which their source
//! still has no level of its own in that engine**: of the requests, those that met no such
//! level. (An upstream status comes later than its request, which was let through; it
//! counts if the source has no level by then.) That is less than what reaches the upstream,
//! because a level does not stop requests with a token; see the known effects. Two other
//! rules look simpler and fail:
//!
//! * *Counting each source up to its threshold per second* misses groups that burst.
//!   39 groups that each send 320 requests in one second of every ten never cross
//!   their own threshold (their averages peak at 49 of 50) and make 1 248 requests per
//!   second together; clipped to 50 a second, they would count as 195.
//! * *Deciding at the tick, once it is known which sources crossed their threshold*,
//!   misses sources that are always new. Two fresh groups per second that send 600
//!   requests each, once, bring 1 200 requests per second to the upstream; none of
//!   them would ever be counted, because each has a level by the end of its second.
//!
//! ## What one source can do to the shared level
//!
//! Let `T` be the lowest threshold of a metric in the level table and `S = s · T` its
//! scaled value. Let `c_n` be the events of that metric that one source adds to the
//! counted bucket between the ticks `n - 1` and `n`. When the last of them was counted,
//! the source was below its threshold: `avg_(n-1) · d + c_n / W < S`. The moving average
//! of the counted events alone, `a_n = a_(n-1) · d + c_n / W`, is never above `avg_n`,
//! which includes every event; so `a_n < S` after every tick, and any `W` consecutive
//! ticks bring
//!
//! ```text
//! (c_(n+1) + ... + c_(n+W)) / W = a_(n+W) - d · a_n + (a_(n+1) + ... + a_(n+W-1)) / W
//!                               < S + (W - 1) / W · S = (2 - 1/W) · s · T
//! ```
//!
//! With `s <= 0.5` that is below `T`: whatever the rate and the shape of its traffic,
//! one source alone cannot raise the shared level. If also `(2 - 1/W) · s <= h`, which
//! `s <= h / 2` ensures, it cannot keep a level with that threshold up either. (Late
//! ticks change nothing: the seconds they skip decay `a` and are empty buckets. Nor
//! does forgetting a source: it has had no event for more than a window.)
//!
//! Known effects (documented for operators in `docs/CONFIG.md`):
//!
//! * the bound is about one source *alone*. It adds up to almost `2 s · T` to what
//!   everyone else sends. At `s = 0.25` and `h = 0.7` it takes three sources to raise the
//!   shared level (five if their traffic is steady) and two to hold it (three), and
//!   fewer if the ordinary traffic is already close to the threshold;
//! * a source with a level of its own whose clients solve the puzzles gets through, up to
//!   the limits for verified traffic (`limits.per_token_rps`, `limits.per_block_rps`), and
//!   the shared level does not react to that, however many such sources there are: 40 of
//!   them with 190 requests per second each stay at level 1, and everyone else at 0. The
//!   engine hears of a request before its token is looked at. If it counted those with a
//!   token, one source could raise the shared level by itself, and the higher difficulty
//!   would hardly slow down somebody who solves puzzles anyway;
//! * all clients of a group share its level, and a group that is merely large (a
//!   carrier's NAT, an office) is judged like any other;
//! * upstream statuses come after the requests that caused them. The 404s of requests
//!   that were on their way when the source got its level reached the upstream, but are
//!   attributed. So of a source's parallel requests (`limits.per_block_in_flight`) that
//!   all end in 404s, only the first `s · T · W` count, and a scan that rotates through
//!   fresh sources can cause a multiple of `T` before the shared level rises. Counting
//!   them would let one source raise it;
//! * a source whose first event already crosses the line (`s · T · W <= 1`) is
//!   challenged from its first request on, and nothing of it is ever counted. With a
//!   `not_found_per_sec` that low, the 404 that crosses the line has reached the
//!   upstream uncounted, so a scan from ever new groups does not raise the shared
//!   level;
//! * a 404 scanner that the gate is absorbing on a level that also has an `rps`
//!   threshold produces no 404s while gated, so the level can drop after
//!   `cooldown`; it re-triggers within about one window, giving the scanner
//!   roughly one window of passthrough per cooldown;
//! * a level with only `not_found_per_sec` can be held up by the gating of new
//!   visitors on a busy route (each is refused once before solving), and by a single
//!   source that keeps asking while it is challenged: it causes no 404s then, so it
//!   gets no level of its own, and rule (b) counts its refusals. Such a level should
//!   also get an `rps` threshold.
//!
//! # Combining engines and the mode ([`Adaptive::requirement`])
//!
//! Requests on `pass` and `ratelimit` routes get [`Requirement::NONE`] (the gate
//! does not apply to them). For challenge-action requests, let `Lg` be the larger of
//! the global engine's shared level and the source's own level in that engine, and `Lr`
//! the same for the route's engine (0 if the request has no route engine).
//! `bits_g(L)` / `bits_r(L)` are the `bits` of level `L` in the respective table
//! (0 for level 0).
//!
//! * [`Mode::Off`]: `level = 0`, `bits = 0` for every request.
//! * [`Mode::Auto`]: `level = max(Lg, Lr)`, `bits = max(bits_g(Lg), bits_r(Lr))`.
//! * [`Mode::Always`]: the same with `Lg' = max(Lg, 1)` and, if the request has a
//!   route engine, `Lr' = max(Lr, 1)`; so the effective level is at least 1.
//! * [`Mode::Observe`]: nothing is required either, but [`Adaptive::record_request`]
//!   also says what mode `auto` would require, and that it is not enforced
//!   ([`Demand::enforced`]).
//!
//! For a request of a suspect, the server combines the result with what is asked of every
//! suspect ([`Requirement::and`]).
//!
//! Engines keep computing levels in every mode (for `/status`); the mode only
//! affects the requirement.
//!
//! The server reads the mode exactly once for a request, and passes it to
//! [`Adaptive::record_request`] or [`Adaptive::demand`]. So a request that is decided while
//! the mode changes is treated as in the old mode or as in the new one, never by a mixture
//! of the two: with two reads, a change from `observe` to `off` could enforce what `observe`
//! only watches, and refuse a request that neither mode refuses.

#[cfg(test)]
mod bench;
#[cfg(test)]
mod reference;
mod sources;

use std::fmt;
use std::num::NonZeroUsize;
use std::str::FromStr;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use self::sources::Sources;
use crate::config::{ActionKind, AdaptiveConfig, Level, Route, RouteAction};
use crate::policy::RouteMatch;

/// Longest window an engine uses, in seconds: the upper bound `docs/CONFIG.md` sets
/// for `window`. [`Engine::new`] clamps to `1..=MAX_WINDOW_SECS`, which changes
/// nothing for a validated configuration and keeps a hand-built one from dividing
/// by zero or allocating an unbounded ring.
const MAX_WINDOW_SECS: u32 = 300;

/// Largest `source_share`. Up to here, one source alone cannot raise the shared level
/// (see the module docs).
pub const MAX_SOURCE_SHARE: f64 = 0.5;

/// Runtime protection mode (`mode:` key, admin `PUT /mode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Never challenge (rate-limit routes still apply).
    Off,
    /// A dry run of [`Mode::Auto`]: decide like it, but refuse nothing and only count
    /// what it would refuse.
    Observe,
    /// Challenge according to the adaptive levels, and suspects at any time (the default).
    #[default]
    Auto,
    /// Challenge at least at level 1 everywhere, more if the engines say so.
    Always,
}

impl Mode {
    /// Every mode, from the most permissive one to the strictest.
    pub const ALL: [Mode; 4] = [Mode::Off, Mode::Observe, Mode::Auto, Mode::Always];

    /// `"off"`, `"observe"`, `"auto"` or `"always"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Observe => "observe",
            Mode::Auto => "auto",
            Mode::Always => "always",
        }
    }

    /// What an operator must not overlook about this mode, if there is anything: for the
    /// log and for `--check-config`.
    pub fn warning(self) -> Option<&'static str> {
        match self {
            Mode::Observe => Some(
                "mode observe is a dry run: nothing is challenged. powgate forwards what mode \
                 auto would refuse and only counts it; ratelimit routes and the resource limits \
                 apply as always",
            ),
            Mode::Off | Mode::Auto | Mode::Always => None,
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error for a string that is not exactly `off`, `observe`, `auto` or `always`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid mode {0:?}: expected \"off\", \"observe\", \"auto\" or \"always\"")]
pub struct ParseModeError(pub String);

impl FromStr for Mode {
    type Err = ParseModeError;

    /// Exact, case-sensitive match; no trimming.
    fn from_str(s: &str) -> Result<Mode, ParseModeError> {
        Mode::ALL
            .into_iter()
            .find(|mode| mode.as_str() == s)
            .ok_or_else(|| ParseModeError(s.to_owned()))
    }
}

/// Something the server observed about a challenge-action request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Event {
    /// A request (counted before the decision).
    Request,
    /// The upstream answered the forwarded request with this status code.
    /// Only `404` is counted.
    UpstreamStatus(u16),
    /// The gate refused the request for lack of a satisfying token
    /// (`503` challenge page or `429 challenge_required`, JSON or HTML).
    Challenged,
}

impl Event {
    /// What the event counts as; `None` for statuses that nothing depends on.
    fn metric(self) -> Option<Metric> {
        match self {
            Event::Request => Some(Metric::Requests),
            Event::UpstreamStatus(404) => Some(Metric::NotFound),
            Event::UpstreamStatus(_) => None,
            Event::Challenged => Some(Metric::Challenged),
        }
    }
}

/// The three things an engine counts.
#[derive(Clone, Copy, Debug)]
enum Metric {
    /// [`Event::Request`].
    Requests,
    /// [`Event::UpstreamStatus`] with status 404.
    NotFound,
    /// [`Event::Challenged`].
    Challenged,
}

/// What a request has to prove, after mode and engines are combined.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Requirement {
    /// Effective protection level; 0 means the gate is open.
    pub level: u8,
    /// Total proof-of-work difficulty a token must have; 0 when `level` is 0.
    pub bits: u8,
}

impl Requirement {
    /// Level 0: nothing to prove.
    pub const NONE: Requirement = Requirement { level: 0, bits: 0 };

    /// Whether the gate is closed (`level > 0`).
    pub fn is_active(self) -> bool {
        self.level > 0
    }

    /// What has to be proved to meet both: the larger level, and the larger difficulty.
    pub fn and(self, other: Requirement) -> Requirement {
        Requirement {
            level: self.level.max(other.level),
            bits: self.bits.max(other.bits),
        }
    }
}

/// What the gate asks of a request: what it has to prove, and whether it is held to it.
/// Both come from one read of the mode (see the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Demand {
    /// What the request has to prove; in mode `observe`, what it would have to prove in
    /// mode `auto`.
    pub requirement: Requirement,
    /// Whether the gate may refuse the request for it. `false` only in mode `observe`.
    pub enforced: bool,
}

impl Demand {
    /// For requests that the gate has nothing to do with.
    pub const NONE: Demand = Demand {
        requirement: Requirement::NONE,
        enforced: true,
    };

    /// What the request really has to prove: nothing if it is not enforced.
    fn required(self) -> Requirement {
        if self.enforced {
            self.requirement
        } else {
            Requirement::NONE
        }
    }
}

/// A level transition reported by [`Engine::tick`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LevelChange {
    /// Level before the tick.
    pub from: u8,
    /// Level after the tick.
    pub to: u8,
}

/// Metrics of one engine, for logging and `/status`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EngineSnapshot {
    /// Current shared level (mode not applied).
    pub level: u8,
    /// Requests per second over the window, those of every source included.
    pub rps: f64,
    /// Upstream 404s per second over the window, likewise.
    pub not_found_per_sec: f64,
    /// Challenged requests (`Event::Challenged`) per second over the window, likewise.
    pub gated_per_sec: f64,
    /// The part of these rates that the shared level is computed from: all of it
    /// without a `source_share`, else what met no level of its source's own.
    pub counted: CountedRates,
    /// The sources (all 0 without a `source_share`).
    pub sources: SourcesSnapshot,
    /// Seconds the shared level has been calm, if it is calm.
    pub calm_for_secs: Option<u64>,
}

/// The rates that the shared level of an engine is computed from.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CountedRates {
    /// Requests per second over the window.
    pub rps: f64,
    /// Upstream 404s per second over the window.
    pub not_found_per_sec: f64,
    /// Challenged requests per second over the window.
    pub gated_per_sec: f64,
}

/// How many sources an engine tracks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SourcesSnapshot {
    /// Sources in the table right now.
    pub tracked: usize,
    /// Sources that had a level of their own at the last tick.
    pub gated: usize,
    /// Events since the engine was created whose source found the table full (they
    /// count towards the shared level).
    pub untracked_hits: u64,
}

/// What one tick changed in an engine, for the log.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tick {
    /// The transition of the shared level, if it changed.
    pub change: Option<LevelChange>,
    /// The sources that got a level of their own since the last tick.
    pub newly_gated: NewlyGated,
}

/// The sources that got a level of their own since the last tick.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NewlyGated {
    /// How many there are.
    pub count: usize,
    /// The [`NewlyGated::MAX_EXAMPLES`] with the highest request rates, in that order.
    pub examples: Vec<GatedSource>,
}

impl NewlyGated {
    /// Most examples kept, however many sources there are.
    pub const MAX_EXAMPLES: usize = 3;

    /// Counts `source` and keeps it as an example if it is one of the busiest so far.
    fn add(&mut self, source: GatedSource) {
        self.count = self.count.saturating_add(1);
        let rank = self
            .examples
            .iter()
            .position(|example| source.rps > example.rps)
            .unwrap_or(self.examples.len());
        if rank < Self::MAX_EXAMPLES {
            self.examples.insert(rank, source);
            self.examples.truncate(Self::MAX_EXAMPLES);
        }
    }
}

/// A source with a level of its own.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GatedSource {
    /// The key of its network ([`IpBlock::key`](crate::clientip::IpBlock::key)).
    pub source: u128,
    /// Its own level.
    pub level: u8,
    /// Its requests per second (moving average).
    pub rps: f64,
    /// Its upstream 404s per second (moving average).
    pub not_found_per_sec: f64,
}

/// Event counts of one one-second bucket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    requests: u64,
    not_found: u64,
    challenged: u64,
}

impl Counts {
    fn saturating_add(self, other: Counts) -> Counts {
        Counts {
            requests: self.requests.saturating_add(other.requests),
            not_found: self.not_found.saturating_add(other.not_found),
            challenged: self.challenged.saturating_add(other.challenged),
        }
    }
}

/// An open bucket, which recording increments between two ticks: one of an engine's
/// two, or that of one source.
///
/// The counters are drained by every tick, so they cannot realistically wrap
/// (that would take 2^64 events between two ticks); `fetch_add` keeps counting an
/// event a single atomic instruction.
#[derive(Debug, Default)]
struct OpenBucket {
    requests: AtomicU64,
    not_found: AtomicU64,
    challenged: AtomicU64,
}

impl OpenBucket {
    /// Counts one event.
    fn add(&self, metric: Metric) {
        let counter = match metric {
            Metric::Requests => &self.requests,
            Metric::NotFound => &self.not_found,
            Metric::Challenged => &self.challenged,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// The counts so far. A thread's own events are always included.
    fn load(&self) -> Counts {
        Counts {
            requests: self.requests.load(Ordering::Relaxed),
            not_found: self.not_found.load(Ordering::Relaxed),
            challenged: self.challenged.load(Ordering::Relaxed),
        }
    }

    /// Takes the counts and resets them to 0. Each counter is swapped atomically,
    /// so no event is lost or counted twice: an event recorded concurrently with
    /// the swap lands in this bucket or in the next one.
    fn take(&self) -> Counts {
        Counts {
            requests: self.requests.swap(0, Ordering::Relaxed),
            not_found: self.not_found.swap(0, Ordering::Relaxed),
            challenged: self.challenged.swap(0, Ordering::Relaxed),
        }
    }
}

/// The two open buckets of an engine. Every event goes to exactly one of them.
#[derive(Debug, Default)]
struct OpenBuckets {
    /// What the shared level is computed from.
    counted: OpenBucket,
    /// Events of sources that had a level of their own.
    attributed: OpenBucket,
}

/// Events per second.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Rates {
    requests: f64,
    not_found: f64,
    gated: f64,
}

/// The averaging window: `W` seconds, `1..=MAX_WINDOW_SECS`.
#[derive(Clone, Copy, Debug)]
struct Window {
    secs: f64,
    /// `d = 1 - 1/W`: what is left of a source's moving average after a second.
    decay: f64,
}

impl Window {
    fn new(secs: u32) -> Window {
        let secs = f64::from(secs);
        Window {
            secs,
            decay: 1.0 - 1.0 / secs,
        }
    }

    /// Step 3 of a tick: the rates of a window that holds `counts` in all.
    fn rates(&self, counts: Counts) -> Rates {
        Rates {
            requests: counts.requests as f64 / self.secs,
            not_found: counts.not_found as f64 / self.secs,
            gated: counts.challenged as f64 / self.secs,
        }
    }

    /// `d^(e-1)`: what `elapsed - 1` seconds without events leave of an average.
    fn idle_decay(&self, elapsed: u64) -> f64 {
        self.decay.powf(elapsed.saturating_sub(1) as f64)
    }

    /// `avg * idle * d + open / W`: a source's moving averages when the second that
    /// brought `open` ends, after a gap that left `idle` of them ([`Window::idle_decay`],
    /// 1 for none). Recording and ticking both evaluate a source with this function,
    /// so that they cannot disagree about a threshold.
    fn advance(&self, average: &Rates, idle: f64, open: Counts) -> Rates {
        let new = self.rates(open);
        Rates {
            requests: average.requests * idle * self.decay + new.requests,
            not_found: average.not_found * idle * self.decay + new.not_found,
            gated: average.gated * idle * self.decay + new.gated,
        }
    }
}

/// A level table and the rules by which a level moves in it. An engine has one for
/// its shared level and, with a `source_share`, a second one with scaled thresholds
/// for its sources.
#[derive(Clone, Debug)]
struct Rules {
    /// `levels[i]` is level `i + 1`; at most 255 entries (levels are `u8`).
    levels: Vec<Level>,
    cooldown_secs: u64,
    hysteresis: f64,
}

impl Rules {
    fn new(config: &AdaptiveConfig) -> Rules {
        Rules {
            levels: config
                .levels
                .iter()
                .take(usize::from(u8::MAX))
                .copied()
                .collect(),
            cooldown_secs: config.cooldown.as_secs(),
            hysteresis: config.hysteresis,
        }
    }

    /// These rules with every threshold multiplied by `share`.
    fn scaled(&self, share: f64) -> Rules {
        let mut rules = self.clone();
        for level in &mut rules.levels {
            level.rps = level.rps.map(|threshold| threshold * share);
            level.not_found_per_sec = level.not_found_per_sec.map(|threshold| threshold * share);
        }
        rules
    }

    /// The table entry of `level` (1-based), levels above the table clamped to the
    /// last entry; `None` for level 0 and for an empty table.
    fn spec(&self, level: u8) -> Option<&Level> {
        let index = usize::from(level).min(self.levels.len()).checked_sub(1)?;
        self.levels.get(index)
    }

    /// Step 4: the highest triggered level, or 0.
    fn target(&self, rates: &Rates) -> u8 {
        (1..=u8::MAX)
            .zip(&self.levels)
            .filter(|(_, spec)| {
                spec.rps.is_some_and(|t| rates.requests >= t)
                    || spec.not_found_per_sec.is_some_and(|t| rates.not_found >= t)
            })
            .map(|(level, _)| level)
            .max()
            .unwrap_or(0)
    }

    /// Step 6: whether `level` (at least 1) is calm. Thresholds that are not set
    /// impose nothing.
    fn is_calm(&self, level: u8, rates: &Rates) -> bool {
        let Some(spec) = self.spec(level) else {
            return true;
        };
        let below = |rate: f64, threshold: Option<f64>| {
            threshold.is_none_or(|t| rate < self.hysteresis * t)
        };
        let largest = match (spec.rps, spec.not_found_per_sec) {
            (Some(rps), Some(nf)) => Some(rps.max(nf)),
            (rps, nf) => rps.or(nf),
        };
        // (a) every metric below `h ×` its own threshold, and
        below(rates.requests, spec.rps)
            && below(rates.not_found, spec.not_found_per_sec)
            // (b) the gated rate below `h ×` the largest threshold of the level.
            && below(rates.gated, largest)
    }

    /// Steps 4 to 6: what a tick at `now` that finds `rates` makes of a level that
    /// has been calm since `calm_since`.
    fn step(
        &self,
        level: u8,
        calm_since: Option<u64>,
        rates: &Rates,
        now: u64,
    ) -> (u8, Option<u64>) {
        // Fast escalation.
        let target = self.target(rates);
        if target > level {
            return (target, None);
        }
        // Slow de-escalation, judged against the current level.
        let Some(lower) = level.checked_sub(1) else {
            return (level, None);
        };
        if !self.is_calm(level, rates) {
            return (level, None);
        }
        let since = calm_since.unwrap_or(now);
        if now.saturating_sub(since) >= self.cooldown_secs {
            (lower, None)
        } else {
            (level, Some(since))
        }
    }
}

/// The ring of the last `W` closed one-second buckets.
#[derive(Debug)]
struct Ring {
    /// Exactly `W >= 1` buckets.
    buckets: Vec<Counts>,
    /// Index of the oldest bucket, which the next push overwrites.
    oldest: usize,
}

impl Ring {
    fn new(len: usize) -> Ring {
        Ring {
            buckets: vec![Counts::default(); len.max(1)],
            oldest: 0,
        }
    }

    /// Appends `counts` as the newest bucket; the oldest one falls out.
    fn push(&mut self, counts: Counts) {
        if let Some(slot) = self.buckets.get_mut(self.oldest) {
            *slot = counts;
        }
        self.oldest = match self.oldest.checked_add(1) {
            Some(next) if next < self.buckets.len() => next,
            _ => 0,
        };
    }

    /// Appends `n` empty buckets. Only the last `W` of them matter, so a long gap
    /// costs at most `W` steps.
    fn push_empty(&mut self, n: u64) {
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        if n >= self.buckets.len() {
            self.buckets.fill(Counts::default());
        } else {
            for _ in 0..n {
                self.push(Counts::default());
            }
        }
    }

    /// Sum of every bucket of the window.
    fn sums(&self) -> Counts {
        self.buckets
            .iter()
            .fold(Counts::default(), |sum, bucket| sum.saturating_add(*bucket))
    }
}

/// The part of an engine that only [`Engine::tick`] changes (behind a mutex, which
/// it holds from start to end).
#[derive(Debug)]
struct TickState {
    /// The closed buckets of [`OpenBuckets::counted`].
    counted: Ring,
    /// The closed buckets of [`OpenBuckets::attributed`].
    attributed: Ring,
    last_tick: u64,
    calm_since: Option<u64>,
}

/// One sliding-window engine. All methods take `&self`; the type is `Send + Sync`.
pub struct Engine {
    /// The rules of the shared level.
    rules: Rules,
    window: Window,
    /// Incremented by recording, drained by `tick`.
    open: OpenBuckets,
    /// The table of sources; `None` without a `source_share`.
    sources: Option<Sources>,
    /// The shared level. Read lock-free; written only by `tick`, under `state`.
    level: AtomicU8,
    state: Mutex<TickState>,
    /// The metrics as of the last tick. Apart from `state`, so that `/status` does
    /// not wait for a tick that is visiting every source.
    published: Mutex<EngineSnapshot>,
}

impl Engine {
    /// Creates an engine at level 0 whose first window starts at `now`, and which
    /// tracks at most `max_sources` sources (none without a `source_share`).
    ///
    /// `window` and `cooldown` are used in whole seconds. Values outside the range
    /// that configuration validation enforces cannot make the engine panic: the
    /// window is clamped to 1..=300 seconds, only the first 255 levels are used (a
    /// level is a `u8`), and a `source_share` above [`MAX_SOURCE_SHARE`] is lowered to
    /// it, while one that is not above 0 counts as none.
    pub fn new(config: &AdaptiveConfig, max_sources: NonZeroUsize, now: u64) -> Engine {
        let window_secs = u32::try_from(config.window.as_secs())
            .unwrap_or(u32::MAX)
            .clamp(1, MAX_WINDOW_SECS);
        let ring_len = usize::try_from(window_secs).unwrap_or(1);
        let rules = Rules::new(config);
        let window = Window::new(window_secs);
        let sources = config
            .source_share
            .filter(|share| *share > 0.0)
            .map(|share| {
                let rules = rules.scaled(share.min(MAX_SOURCE_SHARE));
                Sources::new(rules, window, max_sources)
            });
        Engine {
            rules,
            window,
            open: OpenBuckets::default(),
            sources,
            level: AtomicU8::new(0),
            state: Mutex::new(TickState {
                counted: Ring::new(ring_len),
                attributed: Ring::new(ring_len),
                last_tick: now,
                calm_since: None,
            }),
            published: Mutex::new(EngineSnapshot::default()),
        }
    }

    /// Records `event` of `source` (see the module docs). For the arrival of a
    /// request, [`Engine::record_request`] also says what the source is up to.
    pub fn record(&self, event: Event, source: u128) {
        // Most upstream statuses end here, before the source is looked up.
        if let Some(metric) = event.metric() {
            self.count(metric, source);
        }
    }

    /// Records [`Event::Request`] of `source` and returns the level that the source
    /// then has of its own, 0 if it has none. The request is counted towards the
    /// shared level if and only if that is 0.
    pub fn record_request(&self, source: u128) -> u8 {
        self.count(Metric::Requests, source)
    }

    /// Counts an event and returns its source's own level. Lock-free without a
    /// `source_share`; otherwise see [`Sources::record`].
    fn count(&self, metric: Metric, source: u128) -> u8 {
        match &self.sources {
            Some(sources) => sources.record(metric, source, &self.open),
            None => {
                self.open.counted.add(metric);
                0
            }
        }
    }

    /// Closes the open buckets, updates every source and recomputes the shared level
    /// (see the module docs). The time this takes grows with the number of tracked
    /// sources. Returns what changed.
    pub fn tick(&self, now: u64) -> Tick {
        let mut state = lock(&self.state);

        // Step 1: `now` must be later than the last tick (the open buckets keep
        // their events until then).
        let Some(elapsed) = now.checked_sub(state.last_tick).filter(|&e| e > 0) else {
            return Tick::default();
        };
        state.last_tick = now;

        // Step 2.
        let sources = match &self.sources {
            Some(sources) => sources.tick(now, elapsed),
            None => sources::Scan::default(),
        };

        // Step 3.
        let TickState {
            counted,
            attributed,
            ..
        } = &mut *state;
        for (ring, open) in [
            (&mut *counted, &self.open.counted),
            (&mut *attributed, &self.open.attributed),
        ] {
            ring.push_empty(elapsed.saturating_sub(1));
            ring.push(open.take());
        }
        let counted = counted.sums();
        let total = self.window.rates(counted.saturating_add(attributed.sums()));
        let counted = self.window.rates(counted);

        // Steps 4 to 6. The level only changes under the lock, which we hold.
        let from = self.level.load(Ordering::Relaxed);
        let (to, calm_since) = self.rules.step(from, state.calm_since, &counted, now);
        state.calm_since = calm_since;
        self.level.store(to, Ordering::Release);

        *lock(&self.published) = EngineSnapshot {
            level: to,
            rps: total.requests,
            not_found_per_sec: total.not_found,
            gated_per_sec: total.gated,
            counted: CountedRates {
                rps: counted.requests,
                not_found_per_sec: counted.not_found,
                gated_per_sec: counted.gated,
            },
            sources: SourcesSnapshot {
                gated: sources.gated,
                // Filled in by `snapshot`.
                ..SourcesSnapshot::default()
            },
            calm_for_secs: calm_since.map(|since| now.saturating_sub(since)),
        };
        Tick {
            change: (from != to).then_some(LevelChange { from, to }),
            newly_gated: sources.newly_gated,
        }
    }

    /// The current shared level (0..=number of configured levels). Lock-free.
    pub fn level(&self) -> u8 {
        self.level.load(Ordering::Acquire)
    }

    /// The level that `source` has of its own, 0 if it has none.
    pub fn source_level(&self, source: u128) -> u8 {
        self.sources
            .as_ref()
            .map_or(0, |sources| sources.level(source))
    }

    /// How many sources are in the table.
    pub fn tracked_sources(&self) -> usize {
        self.sources.as_ref().map_or(0, Sources::tracked)
    }

    /// `bits` of `level` in this engine's table: 0 for level 0; levels above the
    /// table are clamped to the last level.
    pub fn bits_at(&self, level: u8) -> u8 {
        self.rules.spec(level).map_or(0, |spec| spec.bits)
    }

    /// Current metrics.
    ///
    /// The rates, the levels and the number of gated sources are those of the last
    /// tick (all 0 before the first one), and `calm_for_secs` is measured up to that
    /// tick; the other two numbers about sources are current.
    pub fn snapshot(&self) -> EngineSnapshot {
        let mut snapshot = lock(&self.published).clone();
        if let Some(sources) = &self.sources {
            snapshot.sources.tracked = sources.tracked();
            snapshot.sources.untracked_hits = sources.untracked_hits();
        }
        snapshot
    }
}

/// Locks `mutex`. The critical sections of this module cannot panic, but a poisoned
/// lock is recovered rather than propagated anyway: the state stays consistent
/// between statements.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The global engine, the per-route engines and the runtime mode.
/// All methods take `&self`; the type is `Send + Sync`.
pub struct Adaptive {
    /// [`Mode`] encoded by [`mode_to_u8`].
    mode: AtomicU8,
    global: Engine,
    /// One entry per configured route (index = route id); `Some` for routes with
    /// their own engine.
    routes: Vec<Option<Engine>>,
}

fn mode_to_u8(mode: Mode) -> u8 {
    match mode {
        Mode::Off => 0,
        Mode::Auto => 1,
        Mode::Always => 2,
        Mode::Observe => 3,
    }
}

fn mode_from_u8(value: u8) -> Mode {
    match value {
        0 => Mode::Off,
        2 => Mode::Always,
        3 => Mode::Observe,
        _ => Mode::Auto,
    }
}

/// Metrics of every engine, for `/status`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AdaptiveSnapshot {
    /// Current mode.
    pub mode: Mode,
    /// The global engine.
    pub global: EngineSnapshot,
    /// `(route index, snapshot)` for every route with its own engine, by index.
    pub routes: Vec<(usize, EngineSnapshot)>,
}

impl Adaptive {
    /// Creates the global engine from `global` and one engine for every route whose
    /// action is `Challenge { adaptive: Some(_) }` (route ids are indices into
    /// `routes`). Each of them tracks at most `max_sources` sources.
    pub fn new(
        global: &AdaptiveConfig,
        routes: &[Route],
        max_sources: NonZeroUsize,
        mode: Mode,
        now: u64,
    ) -> Adaptive {
        Adaptive {
            mode: AtomicU8::new(mode_to_u8(mode)),
            global: Engine::new(global, max_sources, now),
            routes: routes
                .iter()
                .map(|route| match &route.action {
                    RouteAction::Challenge {
                        adaptive: Some(config),
                    } => Some(Engine::new(config, max_sources, now)),
                    _ => None,
                })
                .collect(),
        }
    }

    /// The current mode.
    pub fn mode(&self) -> Mode {
        mode_from_u8(self.mode.load(Ordering::Acquire))
    }

    /// Changes the mode (takes effect for the next request).
    pub fn set_mode(&self, mode: Mode) {
        self.mode.store(mode_to_u8(mode), Ordering::Release);
    }

    /// Records the arrival of a request of `source` that matched `route`, in the
    /// engines that [`Adaptive::record`] names, and returns what the request has to
    /// prove in `mode` and whether that is enforced. One step for all of it, so that the
    /// request which takes its source over a threshold is itself the first one that is
    /// gated, and no tick can come between what the engines counted and what the gate does.
    ///
    /// The mode is a parameter, because the caller has to know it before that, and must not
    /// read it twice (see the module docs).
    pub fn record_request(&self, mode: Mode, route: RouteMatch, source: u128) -> Demand {
        self.combine(mode, route, |engine| engine.record_request(source))
    }

    /// What [`Adaptive::record_request`] would return at this moment, if the request did not
    /// count itself. Records nothing.
    pub fn demand(&self, mode: Mode, route: RouteMatch, source: u128) -> Demand {
        self.combine(mode, route, |engine| engine.source_level(source))
    }

    /// Records `event` of a request of `source` that matched `route`: ignored for
    /// `pass` and `ratelimit` routes; otherwise recorded in the global engine and, if
    /// the route has its own engine, in that engine too.
    pub fn record(&self, route: RouteMatch, event: Event, source: u128) {
        let Some(route_engine) = self.challenge_route_engine(route) else {
            return;
        };
        self.global.record(event, source);
        if let Some(engine) = route_engine {
            engine.record(event, source);
        }
    }

    /// Ticks every engine. Returns what changed, for the engines in which something
    /// did (`None` = global engine).
    pub fn tick(&self, now: u64) -> Vec<(Option<usize>, Tick)> {
        let routes = self
            .routes
            .iter()
            .enumerate()
            .filter_map(|(index, engine)| Some((Some(index), engine.as_ref()?)));
        std::iter::once((None, &self.global))
            .chain(routes)
            .map(|(route, engine)| (route, engine.tick(now)))
            .filter(|(_, tick)| *tick != Tick::default())
            .collect()
    }

    /// The requirement for a request of `source` that matched `route`; see the module
    /// docs. [`Requirement::NONE`] for `pass` and `ratelimit` routes, and for every
    /// route in the modes that require nothing (`off`, `observe`). Records nothing.
    pub fn requirement(&self, route: RouteMatch, source: u128) -> Requirement {
        self.demand(self.mode(), route, source).required()
    }

    /// The requirement in `mode` for a request that matched `route` and whose source has
    /// no level of its own. Lock-free. The mode is a parameter so that a caller who asks
    /// about several routes gets answers for one and the same mode.
    pub fn shared_requirement(&self, mode: Mode, route: RouteMatch) -> Requirement {
        self.combine(mode, route, |_| 0).required()
    }

    /// Combines `mode`, the shared levels and the source's own levels. `own_level`
    /// tells the latter; it is called once for every engine that measures `route`,
    /// whatever the mode.
    fn combine(&self, mode: Mode, route: RouteMatch, own_level: impl Fn(&Engine) -> u8) -> Demand {
        let Some(route_engine) = self.challenge_route_engine(route) else {
            return Demand::NONE;
        };
        let mut requirement = Requirement::NONE;
        for engine in std::iter::once(&self.global).chain(route_engine) {
            let level = own_level(engine).max(engine.level());
            let level = match mode {
                Mode::Off => 0,
                Mode::Observe | Mode::Auto => level,
                Mode::Always => level.max(1),
            };
            let bits = engine.bits_at(level);
            requirement = requirement.and(Requirement { level, bits });
        }
        Demand {
            requirement,
            enforced: mode != Mode::Observe,
        }
    }

    /// The global engine.
    pub fn global(&self) -> &Engine {
        &self.global
    }

    /// The engine of route `route`, if it has one.
    pub fn route_engine(&self, route: usize) -> Option<&Engine> {
        self.routes.get(route).and_then(Option::as_ref)
    }

    /// Metrics of every engine.
    pub fn snapshot(&self) -> AdaptiveSnapshot {
        AdaptiveSnapshot {
            mode: self.mode(),
            global: self.global.snapshot(),
            routes: self
                .routes
                .iter()
                .enumerate()
                .filter_map(|(index, engine)| {
                    engine.as_ref().map(|engine| (index, engine.snapshot()))
                })
                .collect(),
        }
    }

    /// `None` for requests on `pass` and `ratelimit` routes, which neither the
    /// engines nor the gate consider; otherwise `Some` of the route's own engine,
    /// if it has one.
    fn challenge_route_engine(&self, route: RouteMatch) -> Option<Option<&Engine>> {
        match route {
            RouteMatch::Default => Some(None),
            RouteMatch::Route {
                index,
                action: ActionKind::Challenge,
            } => Some(self.route_engine(index)),
            RouteMatch::Route {
                action: ActionKind::Pass | ActionKind::RateLimit,
                ..
            } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_round_trip() {
        let a = adaptive(&default_config(), &[], Mode::Auto);
        for m in Mode::ALL {
            assert_eq!(m.as_str().parse::<Mode>(), Ok(m));
            assert_eq!(m.to_string(), m.as_str());
            assert_eq!(mode_from_u8(mode_to_u8(m)), m);
            a.set_mode(m);
            assert_eq!((a.mode(), a.snapshot().mode), (m, m));
        }
        assert_eq!(
            Mode::ALL.map(Mode::as_str),
            ["off", "observe", "auto", "always"]
        );
        for invalid in ["Auto", " auto", "Observe", "observed", ""] {
            let error = invalid.parse::<Mode>().unwrap_err().to_string();
            for m in Mode::ALL {
                assert!(error.contains(&format!("\"{m}\"")), "{error}");
            }
        }
        assert_eq!(Mode::default(), Mode::Auto);
    }

    #[test]
    fn requirement_none() {
        assert_eq!(Requirement::default(), Requirement::NONE);
        assert!(!Requirement::NONE.is_active());
        assert!(Requirement { level: 1, bits: 16 }.is_active());
    }

    #[test]
    fn two_requirements_together_ask_for_the_larger_of_each() {
        for (a, b, both) in [
            (req(1, 20), req(2, 16), req(2, 20)),
            (req(1, 16), req(1, 16), req(1, 16)),
            (req(3, 8), Requirement::NONE, req(3, 8)),
            (Requirement::NONE, Requirement::NONE, Requirement::NONE),
        ] {
            assert_eq!((a.and(b), b.and(a)), (both, both));
        }
    }

    #[test]
    fn shared_types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Engine>();
        assert_send_sync::<Adaptive>();
    }

    use super::reference::V01;
    use proptest::prelude::*;
    use std::num::NonZeroU32;
    use std::ops::RangeInclusive;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    const NO_CHANGES: [(u64, LevelChange); 0] = [];

    /// The source of the traffic where nothing depends on it.
    const SOURCE: u128 = 7;

    pub(super) const MAX_SOURCES: NonZeroUsize = NonZeroUsize::new(1000).unwrap();

    pub(super) fn lvl(bits: u8, rps: Option<f64>, not_found_per_sec: Option<f64>) -> Level {
        Level {
            bits,
            rps,
            not_found_per_sec,
        }
    }

    /// A configuration without a `source_share`: the tests of this module are about
    /// the shared level, those of `sources` about sources.
    pub(super) fn config(
        window: u64,
        cooldown: u64,
        hysteresis: f64,
        levels: Vec<Level>,
    ) -> AdaptiveConfig {
        AdaptiveConfig {
            window: Duration::from_secs(window),
            cooldown: Duration::from_secs(cooldown),
            hysteresis,
            source_share: None,
            max_bits: 22,
            levels,
        }
    }

    /// The default configuration without a `source_share`: window 10 s, cooldown 300 s,
    /// hysteresis 0.7, level 1 = { bits 16, rps 200, not_found_per_sec 30 },
    /// level 2 = { bits 20, rps 800 }.
    fn default_config() -> AdaptiveConfig {
        AdaptiveConfig {
            source_share: None,
            ..AdaptiveConfig::default()
        }
    }

    fn engine(config: &AdaptiveConfig, now: u64) -> Engine {
        Engine::new(config, MAX_SOURCES, now)
    }

    fn default_engine(now: u64) -> Engine {
        engine(&default_config(), now)
    }

    fn adaptive(global: &AdaptiveConfig, routes: &[Route], mode: Mode) -> Adaptive {
        Adaptive::new(global, routes, MAX_SOURCES, mode, 0)
    }

    /// The level changes of `ticks`.
    fn changes(ticks: Vec<(Option<usize>, Tick)>) -> Vec<(Option<usize>, LevelChange)> {
        ticks
            .into_iter()
            .filter_map(|(route, tick)| Some((route, tick.change?)))
            .collect()
    }

    pub(super) fn change(from: u8, to: u8) -> LevelChange {
        LevelChange { from, to }
    }

    /// Records `(requests, upstream 404s, challenged)` events.
    fn feed(engine: &Engine, (requests, not_found, challenged): (u64, u64, u64)) {
        for _ in 0..requests {
            engine.record(Event::Request, SOURCE);
        }
        for _ in 0..not_found {
            engine.record(Event::UpstreamStatus(404), SOURCE);
        }
        for _ in 0..challenged {
            engine.record(Event::Challenged, SOURCE);
        }
    }

    /// For every second in `ticks`: feeds `per_sec`, then ticks. Returns the level
    /// changes with the time of the tick that made them.
    fn run(
        engine: &Engine,
        ticks: RangeInclusive<u64>,
        per_sec: (u64, u64, u64),
    ) -> Vec<(u64, LevelChange)> {
        let mut changes = Vec::new();
        for now in ticks {
            feed(engine, per_sec);
            if let Some(c) = engine.tick(now).change {
                changes.push((now, c));
            }
        }
        changes
    }

    #[test]
    fn escalation_is_immediate_at_the_threshold() {
        let e = default_engine(0);
        feed(&e, (1999, 0, 0));
        assert_eq!(e.tick(1).change, None, "199.9 rps");
        assert_eq!(e.level(), 0);
        feed(&e, (1, 0, 0));
        assert_eq!(
            e.tick(2).change,
            Some(change(0, 1)),
            "exactly 200 rps triggers"
        );
        assert_eq!(e.level(), 1);

        // The 404 threshold triggers on its own.
        let e = default_engine(0);
        feed(&e, (300, 300, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 1)));
    }

    #[test]
    fn escalation_jumps_to_the_highest_triggered_level() {
        let e = default_engine(0);
        feed(&e, (8000, 0, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 2)));
        assert_eq!(e.bits_at(e.level()), 20);

        // From level 1 straight to level 2 too.
        let e = default_engine(0);
        feed(&e, (2000, 0, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 1)));
        feed(&e, (6000, 0, 0));
        assert_eq!(e.tick(2).change, Some(change(1, 2)));

        // A higher level can trigger while a lower one does not.
        let cfg = config(
            1,
            60,
            0.7,
            vec![lvl(16, None, Some(10.0)), lvl(20, Some(100.0), None)],
        );
        let e = engine(&cfg, 0);
        feed(&e, (100, 0, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 2)));
    }

    #[test]
    fn de_escalation_waits_for_a_full_calm_cooldown() {
        let e = default_engine(0);
        feed(&e, (2000, 0, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 1)));
        // The burst stays in the window until tick 10: still triggered, not calm.
        assert_eq!(run(&e, 2..=10, (0, 0, 0)), NO_CHANGES);
        assert_eq!(e.snapshot().calm_for_secs, None);
        // Calm from tick 11 on; level 1 holds until the whole cooldown has passed.
        assert_eq!(run(&e, 11..=310, (0, 0, 0)), NO_CHANGES);
        assert_eq!(e.snapshot().calm_for_secs, Some(299));
        assert_eq!(e.level(), 1);
        assert_eq!(e.tick(311).change, Some(change(1, 0)));
        assert_eq!(e.snapshot().calm_for_secs, None);
        assert_eq!(run(&e, 312..=1000, (0, 0, 0)), NO_CHANGES);
    }

    #[test]
    fn each_step_down_needs_its_own_cooldown() {
        let e = default_engine(0);
        feed(&e, (8000, 0, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 2)));
        // Calm (for level 2) from tick 11.
        assert_eq!(run(&e, 2..=310, (0, 0, 0)), NO_CHANGES);
        assert_eq!(e.tick(311).change, Some(change(2, 1)));
        // Level 1 is calm at once, but needs a new full cooldown: calm from 312.
        assert_eq!(run(&e, 312..=611, (0, 0, 0)), NO_CHANGES);
        assert_eq!(e.tick(612).change, Some(change(1, 0)));
    }

    #[test]
    fn calm_is_reset_by_a_single_non_calm_tick() {
        // A 1 s window makes each tick's rate exactly that second's traffic.
        let cfg = config(1, 10, 0.5, vec![lvl(16, Some(100.0), None)]);
        let e = engine(&cfg, 0);
        feed(&e, (100, 0, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 1)));
        assert_eq!(run(&e, 2..=10, (10, 0, 0)), NO_CHANGES);
        assert_eq!(e.snapshot().calm_for_secs, Some(8));
        // One tick at exactly h × rps (not below it): not calm, though not
        // triggered either.
        feed(&e, (50, 0, 0));
        assert_eq!(e.tick(11).change, None);
        assert_eq!(e.snapshot().calm_for_secs, None);
        // Without that tick, the level would have dropped at 12; now at 12 + 10.
        assert_eq!(run(&e, 12..=21, (10, 0, 0)), NO_CHANGES);
        feed(&e, (10, 0, 0));
        assert_eq!(e.tick(22).change, Some(change(1, 0)));
    }

    #[test]
    fn gated_traffic_holds_a_not_found_only_level() {
        let cfg = config(1, 5, 0.7, vec![lvl(16, None, Some(10.0))]);
        let e = engine(&cfg, 0);
        // A 404 scanner triggers level 1.
        feed(&e, (20, 20, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 1)));
        // The gate absorbs it: nothing reaches the upstream, so there are no 404s,
        // but every request is challenged. Rule (b) keeps the level up.
        assert_eq!(run(&e, 2..=60, (20, 0, 20)), NO_CHANGES);
        let s = e.snapshot();
        assert_eq!(
            (
                s.level,
                s.not_found_per_sec,
                s.gated_per_sec,
                s.calm_for_secs
            ),
            (1, 0.0, 20.0, None)
        );
        // The scanner gives up; a few new visitors are still challenged.
        assert_eq!(run(&e, 61..=65, (3, 0, 3)), NO_CHANGES);
        feed(&e, (3, 0, 3));
        assert_eq!(e.tick(66).change, Some(change(1, 0)));

        // Known effect (CONFIG.md): with an rps threshold as well, (b) compares
        // against the largest threshold, so the absorbed scanner counts as calm.
        let cfg = config(1, 5, 0.7, vec![lvl(16, Some(100.0), Some(10.0))]);
        let e = engine(&cfg, 0);
        feed(&e, (20, 20, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 1)));
        assert_eq!(run(&e, 2..=6, (20, 0, 20)), NO_CHANGES);
        feed(&e, (20, 0, 20));
        assert_eq!(e.tick(7).change, Some(change(1, 0)));
    }

    #[test]
    fn default_level_one_drops_on_a_busy_site_below_140_rps() {
        let e = default_engine(0);
        // An attack at 250 rps: the 10 s average reaches 200 at tick 8.
        assert_eq!(run(&e, 1..=10, (250, 0, 0)), [(8, change(0, 1))]);
        // Then a busy site: 130 rps, 5 upstream 404s and 20 challenged new visitors
        // per second. The window average is 142 at tick 19 and 130 from tick 20.
        assert_eq!(run(&e, 11..=19, (130, 5, 20)), NO_CHANGES);
        assert_eq!(e.snapshot().calm_for_secs, None);
        assert_eq!(run(&e, 20..=319, (130, 5, 20)), NO_CHANGES);
        let s = e.snapshot();
        assert_eq!(
            (s.rps, s.not_found_per_sec, s.gated_per_sec, s.calm_for_secs),
            (130.0, 5.0, 20.0, Some(299))
        );
        feed(&e, (130, 5, 20));
        assert_eq!(e.tick(320).change, Some(change(1, 0)));
        // 130 rps does not trigger level 1, so the site stays at level 0.
        assert_eq!(run(&e, 321..=1000, (130, 5, 20)), NO_CHANGES);

        // At exactly h × rps = 140 the level never calms down.
        let e = default_engine(0);
        assert_eq!(run(&e, 1..=10, (250, 0, 0)), [(8, change(0, 1))]);
        assert_eq!(run(&e, 11..=2000, (140, 0, 0)), NO_CHANGES);
        assert_eq!((e.level(), e.snapshot().calm_for_secs), (1, None));
    }

    #[test]
    fn not_found_rate_must_fall_below_h_times_its_own_threshold() {
        // Default level 1: calm needs fewer than 0.7 × 30 = 21 upstream 404s per
        // second, even with the request rate far below its own bound.
        let e = default_engine(0);
        feed(&e, (300, 300, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 1)));
        assert_eq!(run(&e, 2..=1000, (25, 21, 0)), NO_CHANGES);
        assert_eq!((e.level(), e.snapshot().calm_for_secs), (1, None));
        // One second with 20 makes the window average 20.9: calm from tick 1001.
        assert_eq!(run(&e, 1001..=1300, (25, 20, 0)), NO_CHANGES);
        feed(&e, (25, 20, 0));
        assert_eq!(e.tick(1301).change, Some(change(1, 0)));
    }

    #[test]
    fn gated_rate_must_fall_below_h_times_the_largest_threshold() {
        // A not_found-only level with h = 0.5 (exact arithmetic): calm needs fewer
        // than 0.5 × 10 = 5 challenged requests per second.
        let cfg = config(1, 3, 0.5, vec![lvl(16, None, Some(10.0))]);
        let e = engine(&cfg, 0);
        feed(&e, (20, 20, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 1)));
        assert_eq!(run(&e, 2..=50, (5, 0, 5)), NO_CHANGES);
        assert_eq!(e.snapshot().calm_for_secs, None);
        // 4 per second is calm (from tick 51).
        assert_eq!(run(&e, 51..=53, (4, 0, 4)), NO_CHANGES);
        feed(&e, (4, 0, 4));
        assert_eq!(e.tick(54).change, Some(change(1, 0)));
    }

    #[test]
    fn skipped_ticks_and_window_gaps() {
        let e = default_engine(0);
        feed(&e, (2000, 0, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 1)));
        // Ticks 2..=4 are skipped: they count as empty seconds, and the burst of
        // tick 1 is still in the window.
        assert_eq!(e.tick(5).change, None);
        assert_eq!(e.snapshot().rps, 200.0);
        // A gap longer than the window empties it.
        assert_eq!(e.tick(100).change, None);
        assert_eq!(e.snapshot().rps, 0.0);
        assert_eq!(e.snapshot().calm_for_secs, Some(0));
        // Calm time is measured in `now`, whether or not ticks happen meanwhile.
        assert_eq!(e.tick(399).change, None);
        assert_eq!(e.tick(400).change, Some(change(1, 0)));

        // Events recorded during a gap all land in the newest bucket.
        let e = default_engine(0);
        assert_eq!(e.tick(1).change, None);
        feed(&e, (2000, 0, 0));
        assert_eq!(e.tick(31).change, Some(change(0, 1)));
        assert_eq!(e.snapshot().rps, 200.0);

        // A `now` that does not advance is ignored; the open bucket keeps its events.
        let e = default_engine(50);
        feed(&e, (2000, 0, 0));
        assert_eq!(e.tick(49).change, None);
        assert_eq!(e.tick(50).change, None);
        assert_eq!(e.tick(0).change, None);
        assert_eq!((e.level(), e.snapshot().rps), (0, 0.0));
        assert_eq!(e.tick(51).change, Some(change(0, 1)));
        feed(&e, (8000, 0, 0));
        assert_eq!(e.tick(40).change, None);
        assert_eq!(e.level(), 1);

        // Extreme times neither panic nor overflow.
        let e = default_engine(0);
        feed(&e, (2000, 0, 0));
        assert_eq!(e.tick(u64::MAX).change, Some(change(0, 1)));
        assert_eq!(e.tick(u64::MAX).change, None);
        let e = default_engine(u64::MAX);
        feed(&e, (8000, 0, 0));
        assert_eq!(e.tick(u64::MAX).change, None);
        assert_eq!(e.level(), 0);
    }

    #[test]
    fn only_404_counts_as_not_found() {
        let e = default_engine(0);
        for status in [0, 200, 301, 403, 410, 429, 500, 503, u16::MAX] {
            for _ in 0..1000 {
                e.record(Event::UpstreamStatus(status), SOURCE);
            }
        }
        for _ in 0..10 {
            e.record(Event::UpstreamStatus(404), SOURCE);
        }
        assert_eq!(e.tick(1).change, None);
        let s = e.snapshot();
        assert_eq!(
            (s.rps, s.not_found_per_sec, s.gated_per_sec),
            (0.0, 1.0, 0.0)
        );
    }

    #[test]
    fn snapshot_reports_window_rates() {
        let e = default_engine(7);
        assert_eq!(e.snapshot(), EngineSnapshot::default());
        feed(&e, (100, 20, 30));
        assert_eq!(e.tick(8).change, None);
        assert_eq!(
            e.snapshot(),
            EngineSnapshot {
                level: 0,
                rps: 10.0,
                not_found_per_sec: 2.0,
                gated_per_sec: 3.0,
                // Without a `source_share` everything counts, and nobody is tracked.
                counted: CountedRates {
                    rps: 10.0,
                    not_found_per_sec: 2.0,
                    gated_per_sec: 3.0,
                },
                sources: SourcesSnapshot::default(),
                calm_for_secs: None,
            }
        );
    }

    #[test]
    fn bits_at_clamps_to_the_table() {
        let e = default_engine(0);
        assert_eq!(
            [0, 1, 2, 3, u8::MAX].map(|l| e.bits_at(l)),
            [0, 16, 20, 20, 20]
        );
        let empty = engine(&config(10, 300, 0.7, vec![]), 0);
        assert_eq!([0, 1, u8::MAX].map(|l| empty.bits_at(l)), [0, 0, 0]);
        // Without levels nothing triggers.
        feed(&empty, (1_000_000, 1_000_000, 1_000_000));
        assert_eq!(empty.tick(1).change, None);
    }

    #[test]
    fn out_of_range_configs_do_not_panic() {
        // Zero window and cooldown, 300 levels, NaN hysteresis.
        let levels = (1..=300)
            .map(|i| lvl(16, Some(f64::from(i)), None))
            .collect();
        let e = engine(&config(0, 0, f64::NAN, levels), 0);
        feed(&e, (1000, 0, 0));
        // The window is clamped to 1 s, and only the first 255 levels exist.
        assert_eq!(e.tick(1).change, Some(change(0, 255)));
        assert_eq!(e.bits_at(255), 16);
        // With a NaN hysteresis nothing is ever calm.
        assert_eq!(e.tick(2).change, None);
        assert_eq!(e.level(), 255);
        // A window above 300 s is clamped to 300 s.
        let e = engine(
            &config(1_000_000, 1, 0.7, vec![lvl(16, Some(1.0), None)]),
            0,
        );
        feed(&e, (300, 0, 0));
        assert_eq!(e.tick(1).change, Some(change(0, 1)));
        assert_eq!(e.snapshot().rps, 1.0);
    }

    /// Level tables with thresholds so low that a few events move them.
    pub(super) fn arb_config(
        source_share: impl Strategy<Value = Option<f64>>,
    ) -> impl Strategy<Value = AdaptiveConfig> {
        let threshold = || proptest::option::of((1u32..=40).prop_map(|t| f64::from(t) / 4.0));
        let thresholds = (threshold(), threshold())
            .prop_filter("a level needs a threshold", |(rps, nf)| {
                rps.is_some() || nf.is_some()
            });
        let levels = proptest::collection::vec(thresholds, 1..=4);
        (1u64..=12, 1u64..=15, 0.05f64..=1.0, levels, source_share).prop_map(
            |(window, cooldown, hysteresis, levels, source_share)| {
                let levels = (16..)
                    .zip(levels)
                    .map(|(bits, (rps, nf))| lvl(bits, rps, nf))
                    .collect();
                AdaptiveConfig {
                    source_share,
                    ..config(window, cooldown, hysteresis, levels)
                }
            },
        )
    }

    /// How many seconds after the last tick the next one comes, and what is recorded
    /// before it: source, event, how often.
    pub(super) type Step = (u64, Vec<(u128, Event, u32)>);

    /// Traffic of `sources` sources in phases of silence, light and heavy traffic, with
    /// at most `most` equal events in a row, so that levels rise and fall. Mostly there
    /// is a tick every second; some do not advance, are late, or follow a long gap.
    pub(super) fn arb_steps(sources: u128, most: u32) -> impl Strategy<Value = Vec<Step>> {
        let advance = prop_oneof![
            24 => Just(1u64),
            1 => Just(0),
            2 => 2u64..=5,
            1 => 6u64..=40,
        ];
        let event = prop_oneof![
            4 => Just(Event::Request),
            2 => Just(Event::UpstreamStatus(404)),
            1 => Just(Event::UpstreamStatus(200)),
            2 => Just(Event::Challenged),
        ];
        let phase =
            prop_oneof![Just(0), Just(most.div_ceil(30)), Just(most)].prop_flat_map(move |most| {
                let events = proptest::collection::vec((0..sources, event.clone(), 0..=most), 0..6);
                proptest::collection::vec((advance.clone(), events), 1..25)
            });
        proptest::collection::vec(phase, 1..7).prop_map(|phases| phases.concat())
    }

    proptest! {
        /// `source_share: null` is v0.1, whoever sends the traffic.
        #[test]
        fn without_a_source_share_the_engine_is_that_of_v01(
            config in arb_config(Just(None)),
            steps in arb_steps(5, 60),
        ) {
            let mut now = 100;
            let e = engine(&config, now);
            let mut v01 = V01::new(&config, now);
            for (advance, events) in steps {
                for (source, event, count) in events {
                    for _ in 0..count {
                        e.record(event, source);
                        v01.record(event);
                    }
                }
                now += advance;
                let expected = Tick { change: v01.tick(now), ..Tick::default() };
                prop_assert_eq!(e.tick(now), expected);
                let s = e.snapshot();
                prop_assert_eq!((e.level(), s.level), (v01.level(), v01.level()));
                prop_assert_eq!([s.rps, s.not_found_per_sec, s.gated_per_sec], v01.rates());
                let counted = s.counted;
                prop_assert_eq!(
                    [counted.rps, counted.not_found_per_sec, counted.gated_per_sec],
                    v01.rates()
                );
                prop_assert_eq!(s.calm_for_secs, v01.calm_for_secs());
                prop_assert_eq!(s.sources, SourcesSnapshot::default());
            }
        }
    }

    fn route(prefix: &str, action: RouteAction) -> Route {
        Route::new(prefix, action)
    }

    /// Window 10 s; level 1 = { bits 18, rps 10 }, level 2 = { bits 21, rps 1000 }.
    fn search_config() -> AdaptiveConfig {
        config(
            10,
            300,
            0.7,
            vec![lvl(18, Some(10.0), None), lvl(21, Some(1000.0), None)],
        )
    }

    /// Route 0: pass, 1: ratelimit, 2: challenge with its own engine
    /// ([`search_config`]), 3: challenge without one.
    fn routes() -> Vec<Route> {
        vec![
            route("/hooks/", RouteAction::Pass),
            route(
                "/api/",
                RouteAction::RateLimit {
                    per_ip_rps: NonZeroU32::MIN,
                    burst: NonZeroU32::MIN,
                },
            ),
            route(
                "/search",
                RouteAction::Challenge {
                    adaptive: Some(search_config()),
                },
            ),
            route("/blog", RouteAction::Challenge { adaptive: None }),
        ]
    }

    const PASS: RouteMatch = RouteMatch::Route {
        index: 0,
        action: ActionKind::Pass,
    };
    const RATELIMIT: RouteMatch = RouteMatch::Route {
        index: 1,
        action: ActionKind::RateLimit,
    };
    const SEARCH: RouteMatch = RouteMatch::Route {
        index: 2,
        action: ActionKind::Challenge,
    };
    const BLOG: RouteMatch = RouteMatch::Route {
        index: 3,
        action: ActionKind::Challenge,
    };

    fn record_n(a: &Adaptive, route: RouteMatch, event: Event, n: u64) {
        for _ in 0..n {
            a.record(route, event, SOURCE);
        }
    }

    fn req(level: u8, bits: u8) -> Requirement {
        Requirement { level, bits }
    }

    /// What [`Adaptive::record_request`] returns in the modes that enforce it.
    fn enforced(level: u8, bits: u8) -> Demand {
        Demand {
            requirement: req(level, bits),
            enforced: true,
        }
    }

    #[test]
    fn pass_and_ratelimit_traffic_is_ignored() {
        let a = adaptive(&default_config(), &routes(), Mode::Auto);
        for route in [PASS, RATELIMIT] {
            for event in [
                Event::Request,
                Event::UpstreamStatus(404),
                Event::Challenged,
            ] {
                record_n(&a, route, event, 10_000);
            }
        }
        assert!(a.tick(1).is_empty());
        let s = a.snapshot();
        assert_eq!(s.global, EngineSnapshot::default());
        assert_eq!(s.routes, [(2, EngineSnapshot::default())]);

        // Challenge-action traffic counts globally, and in the route's own engine
        // if it has one.
        record_n(&a, SEARCH, Event::Request, 100);
        record_n(&a, BLOG, Event::Request, 900);
        record_n(&a, RouteMatch::Default, Event::Request, 1000);
        assert_eq!(
            changes(a.tick(2)),
            [(None, change(0, 1)), (Some(2), change(0, 1))]
        );
        let s = a.snapshot();
        assert_eq!((s.global.level, s.global.rps), (1, 200.0));
        assert_eq!(
            s.routes,
            [(
                2,
                EngineSnapshot {
                    level: 1,
                    rps: 10.0,
                    counted: CountedRates {
                        rps: 10.0,
                        ..CountedRates::default()
                    },
                    ..EngineSnapshot::default()
                }
            )]
        );
        for index in [0, 1, 3, 4, usize::MAX] {
            assert!(a.route_engine(index).is_none(), "{index}");
        }
        assert!(a.route_engine(2).is_some());
    }

    #[test]
    fn modes() {
        let a = adaptive(&default_config(), &routes(), Mode::Auto);
        let gated = [RouteMatch::Default, SEARCH, BLOG];
        assert_eq!(a.mode(), Mode::Auto);
        for r in gated {
            assert_eq!(a.requirement(r, SOURCE), Requirement::NONE);
        }
        a.set_mode(Mode::Always);
        assert_eq!(a.mode(), Mode::Always);
        assert_eq!(a.requirement(RouteMatch::Default, SOURCE), req(1, 16));
        // No route engine: the global table alone.
        assert_eq!(a.requirement(BLOG, SOURCE), req(1, 16));
        // The route engine is lifted to its level 1 as well.
        assert_eq!(a.requirement(SEARCH, SOURCE), req(1, 18));
        a.set_mode(Mode::Off);
        assert_eq!(a.mode(), Mode::Off);
        for r in gated {
            assert_eq!(a.requirement(r, SOURCE), Requirement::NONE);
        }

        // The engines keep working in mode off.
        record_n(&a, RouteMatch::Default, Event::Request, 8000);
        assert_eq!(changes(a.tick(1)), [(None, change(0, 2))]);
        assert_eq!(a.global().level(), 2);
        assert_eq!(a.snapshot().mode, Mode::Off);
        for r in gated {
            assert_eq!(a.requirement(r, SOURCE), Requirement::NONE);
            assert_eq!(a.record_request(a.mode(), r, SOURCE), enforced(0, 0));
        }
        // Mode observe requires nothing either, but tells what auto would.
        a.set_mode(Mode::Observe);
        for (r, bits) in [(RouteMatch::Default, 20), (SEARCH, 20), (BLOG, 20)] {
            assert_eq!(a.requirement(r, SOURCE), Requirement::NONE);
            assert_eq!(a.shared_requirement(Mode::Observe, r), Requirement::NONE);
            assert_eq!(a.shared_requirement(Mode::Auto, r), req(2, bits));
            let observed = Demand {
                requirement: req(2, bits),
                enforced: false,
            };
            assert_eq!(a.record_request(a.mode(), r, SOURCE), observed);
        }
        a.set_mode(Mode::Auto);
        assert_eq!(a.requirement(RouteMatch::Default, SOURCE), req(2, 20));
        assert_eq!(a.requirement(SEARCH, SOURCE), req(2, 20));
        a.set_mode(Mode::Always);
        assert_eq!(a.requirement(RouteMatch::Default, SOURCE), req(2, 20));

        // The gate never applies to pass and ratelimit routes.
        for mode in Mode::ALL {
            a.set_mode(mode);
            for r in [PASS, RATELIMIT] {
                assert_eq!(a.requirement(r, SOURCE), Requirement::NONE);
                assert_eq!(a.record_request(a.mode(), r, SOURCE), Demand::NONE);
            }
        }
    }

    /// What the gate does for clients on a list of suspects: it asks what the levels are at
    /// this moment, and the engines do not hear of it, however often it asks.
    #[test]
    fn a_demand_says_the_same_as_for_a_recorded_request_and_records_nothing() {
        // A source gets level 1 with its 10th request at once, everybody with 40.
        let config = AdaptiveConfig {
            levels: vec![lvl(16, Some(4.0), None)],
            ..AdaptiveConfig::default()
        };
        let routes = routes();
        let a = adaptive(&config, &routes, Mode::Auto);
        let ask = |mode, route, source| {
            let demand = a.demand(mode, route, source);
            for _ in 0..100 {
                assert_eq!(a.demand(mode, route, source), demand);
            }
            demand
        };
        let everywhere = |source| {
            for route in [PASS, RATELIMIT, RouteMatch::Default, SEARCH, BLOG] {
                for mode in Mode::ALL {
                    ask(mode, route, source);
                }
            }
        };
        everywhere(SOURCE);
        assert_eq!(a.global().tracked_sources(), 0);
        assert!(a.tick(1).is_empty());
        assert_eq!(a.snapshot().global, EngineSnapshot::default());

        // With one of these questions among them, the ninth request would be the tenth.
        for _ in 0..9 {
            let request = a.record_request(Mode::Auto, RouteMatch::Default, SOURCE);
            assert_eq!(request, Demand::NONE);
            everywhere(SOURCE);
        }
        let tenth = a.record_request(Mode::Auto, RouteMatch::Default, SOURCE);
        assert_eq!(tenth, enforced(1, 16));

        // Now the answers differ, by source, route and mode, as those for requests do.
        let observed = Demand {
            requirement: req(1, 16),
            enforced: false,
        };
        const OTHER: u128 = SOURCE + 1;
        for (mode, route, source, demand) in [
            (Mode::Off, RouteMatch::Default, SOURCE, enforced(0, 0)),
            (Mode::Observe, RouteMatch::Default, SOURCE, observed),
            (Mode::Auto, RouteMatch::Default, SOURCE, enforced(1, 16)),
            (Mode::Always, RouteMatch::Default, SOURCE, enforced(1, 16)),
            (Mode::Always, SEARCH, SOURCE, enforced(1, 18)),
            (Mode::Auto, RouteMatch::Default, OTHER, enforced(0, 0)),
            (Mode::Always, RouteMatch::Default, OTHER, enforced(1, 16)),
            (Mode::Always, PASS, SOURCE, Demand::NONE),
            (Mode::Always, RATELIMIT, SOURCE, Demand::NONE),
        ] {
            assert_eq!(
                ask(mode, route, source),
                demand,
                "{mode} {route:?} {source}"
            );
            assert_eq!(a.record_request(mode, route, source), demand);
        }
        // Ten requests, and those of the last loop on routes that are measured.
        a.tick(2);
        assert_eq!(a.snapshot().global.rps, 1.7);
    }

    /// The engines hear and do the same in mode `observe` as in `auto`, whatever the
    /// traffic: levels, rates, sources, and what each request would have to prove.
    #[test]
    fn observe_computes_what_auto_does() {
        let routes = routes();
        let config = AdaptiveConfig::default();
        let [auto, observe] =
            [Mode::Auto, Mode::Observe].map(|mode| adaptive(&config, &routes, mode));
        let mut levels = Vec::new();
        for now in 1..=30 {
            // A flood from one source, load from many small ones, and 404s.
            for (route, source, n) in [(SEARCH, 1, 40), (BLOG, 2, 90)]
                .into_iter()
                .chain((10..60).map(|source| (RouteMatch::Default, source, now % 12)))
            {
                for _ in 0..n {
                    let demand = auto.record_request(auto.mode(), route, source);
                    let observed = observe.record_request(observe.mode(), route, source);
                    assert!(demand.enforced && !observed.enforced);
                    assert_eq!(demand.requirement, observed.requirement);
                    for a in [&auto, &observe] {
                        a.record(route, Event::UpstreamStatus(404), source);
                    }
                }
            }
            assert_eq!(auto.tick(now), observe.tick(now));
            let (a, o) = (auto.snapshot(), observe.snapshot());
            assert_eq!((&a.global, &a.routes), (&o.global, &o.routes));
            levels.push((a.global.level, a.global.sources.gated));
        }
        // The traffic was one that both kinds of level react to.
        assert!(levels.iter().any(|&(level, _)| level == 0), "{levels:?}");
        assert!(
            levels.iter().any(|&(level, gated)| level > 0 && gated > 0),
            "{levels:?}"
        );
    }

    /// Neither `off` nor `observe` refuses anything, so nothing may be refused while the
    /// mode changes from one to the other either: a demand that is enforced (as in `off`)
    /// and asks for something (as `observe` computes it) would be a mixture of the two.
    #[test]
    fn a_change_of_mode_never_mixes_two_modes() {
        let a = adaptive(&default_config(), &[], Mode::Off);
        record_n(&a, RouteMatch::Default, Event::Request, 8000);
        a.tick(1);
        assert_eq!(a.global().level(), 2);
        let done = AtomicBool::new(false);
        let (mut open, mut observed, mut mixed) = (0, 0, 0);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    a.set_mode(Mode::Observe);
                    a.set_mode(Mode::Off);
                }
            });
            // Until both modes were met often enough, however the threads are scheduled.
            let started = std::time::Instant::now();
            while mixed == 0
                && (open < 100_000 || observed < 100_000)
                && started.elapsed() < Duration::from_secs(30)
            {
                match a.record_request(a.mode(), RouteMatch::Default, SOURCE) {
                    Demand::NONE => open += 1,
                    Demand {
                        requirement: Requirement { level: 2, bits: 20 },
                        enforced: false,
                    } => observed += 1,
                    _ => mixed += 1,
                }
            }
            done.store(true, Ordering::Relaxed);
        });
        assert_eq!(
            mixed, 0,
            "next to {open} in mode off and {observed} in observe"
        );
        assert!(open > 1000 && observed > 1000, "{open}, {observed}");
    }

    #[test]
    fn requirement_is_the_max_over_global_and_route_engines() {
        // Route 1's table has fewer bits than the global one.
        let low_bits = AdaptiveConfig {
            levels: vec![lvl(10, Some(1.0), None), lvl(12, Some(2.0), None)],
            ..default_config()
        };
        let routes = [
            route(
                "/search",
                RouteAction::Challenge {
                    adaptive: Some(search_config()),
                },
            ),
            route(
                "/cheap",
                RouteAction::Challenge {
                    adaptive: Some(low_bits),
                },
            ),
        ];
        let search = RouteMatch::Route {
            index: 0,
            action: ActionKind::Challenge,
        };
        let cheap = RouteMatch::Route {
            index: 1,
            action: ActionKind::Challenge,
        };
        let a = adaptive(&default_config(), &routes, Mode::Auto);

        // Only the route engine is up: its level and bits.
        record_n(&a, search, Event::Request, 100);
        assert_eq!(changes(a.tick(1)), [(Some(0), change(0, 1))]);
        assert_eq!(a.requirement(search, SOURCE), req(1, 18));
        assert_eq!(
            a.requirement(RouteMatch::Default, SOURCE),
            Requirement::NONE
        );
        assert_eq!(a.requirement(cheap, SOURCE), Requirement::NONE);

        // Global level 2 (20 bits) beats the route's level 1 (18 bits).
        record_n(&a, RouteMatch::Default, Event::Request, 8000);
        assert_eq!(changes(a.tick(2)), [(None, change(0, 2))]);
        assert_eq!(a.requirement(search, SOURCE), req(2, 20));

        // Level and bits are maximized separately: the route engine's level 2 has
        // fewer bits than the global level 1.
        let a = adaptive(&default_config(), &routes, Mode::Auto);
        record_n(&a, cheap, Event::Request, 2000);
        assert_eq!(
            changes(a.tick(1)),
            [(None, change(0, 1)), (Some(1), change(0, 2))]
        );
        assert_eq!(a.requirement(cheap, SOURCE), req(2, 16));
        assert_eq!(a.requirement(RouteMatch::Default, SOURCE), req(1, 16));

        // In mode always both engines are lifted to level 1 first.
        let a = adaptive(&default_config(), &routes, Mode::Always);
        assert_eq!(a.requirement(cheap, SOURCE), req(1, 16));
        assert_eq!(a.requirement(search, SOURCE), req(1, 18));
    }

    #[test]
    fn requirement_includes_the_levels_of_the_source() {
        const FLOODER: u128 = 1;
        const VISITOR: u128 = 2;
        // The global table: a source gets level 1 at 50 requests/s (500 at once) and
        // level 2 at 200. The table of /search: level 1 at 2.5 (25 at once).
        let routes = [route(
            "/search",
            RouteAction::Challenge {
                adaptive: Some(AdaptiveConfig {
                    source_share: Some(0.25),
                    ..search_config()
                }),
            },
        )];
        let search = RouteMatch::Route {
            index: 0,
            action: ActionKind::Challenge,
        };
        let a = adaptive(&AdaptiveConfig::default(), &routes, Mode::Auto);

        // The 25th request on /search is the first that has to prove something: what
        // the route's own table asks for.
        for _ in 0..24 {
            assert_eq!(a.record_request(a.mode(), search, FLOODER), Demand::NONE);
        }
        assert_eq!(a.record_request(a.mode(), search, FLOODER), enforced(1, 18));
        // Only the flooder, and only on that route.
        assert_eq!(a.requirement(search, FLOODER), req(1, 18));
        assert_eq!(a.requirement(search, VISITOR), Requirement::NONE);
        assert_eq!(
            a.requirement(RouteMatch::Default, FLOODER),
            Requirement::NONE
        );

        // The global engine has seen the same 25 requests; the 500th in all takes the
        // flooder to level 1 there, the 2000th to level 2.
        for _ in 0..474 {
            assert_eq!(
                a.record_request(a.mode(), RouteMatch::Default, FLOODER),
                Demand::NONE
            );
        }
        assert_eq!(
            a.record_request(a.mode(), RouteMatch::Default, FLOODER),
            enforced(1, 16)
        );
        // Level and bits are maximized over both engines.
        assert_eq!(a.requirement(search, FLOODER), req(1, 18));
        for _ in 0..1500 {
            a.record(RouteMatch::Default, Event::Request, FLOODER);
        }
        assert_eq!(a.requirement(RouteMatch::Default, FLOODER), req(2, 20));
        assert_eq!(a.requirement(search, FLOODER), req(2, 20));

        // Nobody else is concerned, before and after the tick, which reports the
        // flooder for both engines but changes no shared level.
        for route in [RouteMatch::Default, search] {
            assert_eq!(a.requirement(route, VISITOR), Requirement::NONE);
            assert_eq!(a.shared_requirement(Mode::Auto, route), Requirement::NONE);
        }
        let ticks = a.tick(1);
        let gated = ticks
            .iter()
            .map(|(route, tick)| (*route, tick.newly_gated.count))
            .collect::<Vec<_>>();
        assert_eq!(gated, [(None, 1), (Some(0), 1)]);
        assert_eq!(changes(ticks), []);
        assert_eq!(a.record_request(a.mode(), search, VISITOR), Demand::NONE);

        // The mode applies to the source's levels as to the shared ones.
        a.set_mode(Mode::Off);
        assert_eq!(a.record_request(a.mode(), search, FLOODER), Demand::NONE);
        a.set_mode(Mode::Observe);
        let observed = Demand {
            requirement: req(2, 20),
            enforced: false,
        };
        assert_eq!(a.record_request(a.mode(), search, FLOODER), observed);
        assert_eq!(a.requirement(search, FLOODER), Requirement::NONE);
        a.set_mode(Mode::Always);
        assert_eq!(a.requirement(search, FLOODER), req(2, 20));
        assert_eq!(a.requirement(RouteMatch::Default, VISITOR), req(1, 16));
        assert_eq!(a.shared_requirement(Mode::Always, search), req(1, 18));
        // The gate never applies to these routes, and nothing is recorded there.
        for route in [PASS, RATELIMIT] {
            assert_eq!(a.record_request(a.mode(), route, FLOODER), Demand::NONE);
            assert_eq!(a.requirement(route, FLOODER), Requirement::NONE);
        }
        a.tick(2);
        assert_eq!(a.snapshot().global.rps, 200.3);
    }

    #[test]
    fn concurrent_record_tick_and_read() {
        const THREADS: u64 = 4;
        const PER_THREAD: u64 = 20_000;
        const TICKS: u64 = 250;
        // The 300 s windows outlast every tick of the test, so the final window
        // sums must equal everything recorded. The global thresholds are out of
        // reach; the route engine escalates while the test runs.
        let global = config(300, 1, 0.7, vec![lvl(16, Some(1e12), None)]);
        let busy = config(
            300,
            1,
            0.7,
            vec![lvl(16, Some(1.0), None), lvl(20, Some(5.0), None)],
        );
        let routes = [
            route(
                "/r",
                RouteAction::Challenge {
                    adaptive: Some(busy),
                },
            ),
            route("/p", RouteAction::Pass),
        ];
        let challenge = RouteMatch::Route {
            index: 0,
            action: ActionKind::Challenge,
        };
        let pass = RouteMatch::Route {
            index: 1,
            action: ActionKind::Pass,
        };
        let a = adaptive(&global, &routes, Mode::Auto);
        let done = AtomicBool::new(false);
        // Recorders bump `progress` every 100 iterations; the tickers derive `now`
        // from it, so ticks are spread over the whole recording (at most
        // 4 × 20 000 / 100 / 4 + 1 = 201 of them, inside the 300 s windows).
        let progress = AtomicU64::new(0);
        std::thread::scope(|s| {
            let recorders: Vec<_> = (0..THREADS)
                .map(|_| {
                    s.spawn(|| {
                        for i in 0..PER_THREAD {
                            a.record(challenge, Event::Request, SOURCE);
                            let status = if i % 2 == 0 { 404 } else { 200 };
                            a.record(challenge, Event::UpstreamStatus(status), SOURCE);
                            a.record(RouteMatch::Default, Event::Challenged, SOURCE);
                            a.record(pass, Event::Request, SOURCE);
                            if i % 100 == 99 {
                                progress.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    })
                })
                .collect();
            // Two tickers: concurrent ticks serialize, and one that is not newer
            // than the last tick does nothing.
            for _ in 0..2 {
                s.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        let now = progress.load(Ordering::Relaxed) / 4 + 1;
                        assert!(now <= TICKS);
                        for (route, change) in changes(a.tick(now)) {
                            assert_eq!(route, Some(0), "the global engine stays at level 0");
                            assert!(change.from <= 2 && change.to <= 2);
                        }
                        std::thread::yield_now();
                    }
                });
            }
            s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let r = a.requirement(challenge, SOURCE);
                    assert!(r.level <= 2 && matches!(r.bits, 0 | 16 | 20), "{r:?}");
                    assert_eq!(a.requirement(pass, SOURCE), Requirement::NONE);
                    assert_eq!(a.snapshot().global.level, 0);
                    a.set_mode(Mode::Auto);
                    std::thread::yield_now();
                }
            });
            for recorder in recorders {
                recorder.join().unwrap();
            }
            done.store(true, Ordering::Relaxed);
        });
        // A last tick closes the open buckets.
        a.tick(TICKS + 1);
        let total = THREADS * PER_THREAD;
        let global_sums = lock(&a.global().state).counted.sums();
        assert_eq!(
            global_sums,
            Counts {
                requests: total,
                not_found: total / 2,
                challenged: total,
            }
        );
        let route_sums = lock(&a.route_engine(0).unwrap().state).counted.sums();
        assert_eq!(
            route_sums,
            Counts {
                requests: total,
                not_found: total / 2,
                challenged: 0,
            }
        );
        assert_eq!(a.route_engine(0).unwrap().level(), 2);
    }
}
